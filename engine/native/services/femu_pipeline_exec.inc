#include "femu_fs_pipeline_dml_rules.h"
#ifdef FEMU_TEST_ALLOC_COUNTERS
bool (*const femu_test_pipeline_literal)(const femu_json_val_t *, femu_arena_t *, femu_value_t *, bool *) = fs_pipeline_literal;
bool (*const femu_pipeline_test_allocation)(unsigned) = fs_fail_allocation;
#endif
#include "femu_fs_scalar.h"
#include "femu_svc_ascii.h"

#include "femu_rtdb_json.h"
#include "femu_fs_pipeline.h"
#include "femu_pipeline_value_wire.h"
#include "femu_pipeline_option_names.h"
#include "femu_pipeline_remove.h"
#include "femu_pipeline_sort_name.h"
#include "femu_fs_pipeline_args.h"

#include "femu_pipeline_row_decisions.h"
#include "femu_pipeline_plan_decisions.h"
#include "femu_pipeline_result_decisions.h"
#include "femu_pipeline_path_decisions.h"
#include "femu_pipeline_envelope_decisions.h"

/* Initial ExecutePipeline source: documents in the reference's CRC32 scan order. */
static int fs_pipeline_scan_cmp(const void *a, const void *b) {
  const femu_fs_doc_t *x = a, *y = b;
  size_t xi = femu_pipeline_last_segment(x->name.ptr, x->name.len);
  size_t yi = femu_pipeline_last_segment(y->name.ptr, y->name.len);
  femu_slice_t xp = femu_slice_from_bytes(x->name.ptr, fs_source_parent(x->name.ptr, xi));
  femu_slice_t yp = femu_slice_from_bytes(y->name.ptr, fs_source_parent(y->name.ptr, yi));
  int parent = femu_slice_cmp(xp, yp);
  if (parent) return parent;
  uint32_t cx = femu_crc32_ieee(femu_slice_from_bytes(x->name.len ? x->name.ptr + xi : NULL, x->name.len - xi));
  uint32_t cy = femu_crc32_ieee(femu_slice_from_bytes(y->name.len ? y->name.ptr + yi : NULL, y->name.len - yi));
  int tie = cx == cy ? femu_slice_cmp(x->name, y->name) : 0;
  return femu_row_scan_order(tie, cx, cy);
}

typedef struct fs_pipeline_order {
  const struct fs_pipeline_order *next;
  const femu_json_val_t *args;
  const femu_json_val_t *expression;
  bool descending;
} fs_pipeline_order_t;

typedef struct {
  femu_fs_doc_t doc;
  const fs_pipeline_order_t *orders;
  femu_slice_t *keys;
  size_t width;
  size_t ordinal;
} fs_pipeline_sort_item_t;

static int fs_pipeline_sort_cmp(const void *a, const void *b) {
  const fs_pipeline_sort_item_t *x = a, *y = b;
  for (size_t k = 0U; k < x->width; k++) {
    int order = femu_compare_order_keys(x->keys[k], y->keys[k]);
    if (order != 0) return femu_pipeline_stable_order(order, x->orders[k].descending, x->ordinal, y->ordinal);
  }
  return femu_pipeline_stable_order(0, false, x->ordinal, y->ordinal);
}

/* Values that stages derive can share subtrees, so a short request can describe exponentially many nodes.
 * One evaluation may use a fixed amount of memory and more for each document it reads, and so may its answer.
 * A node takes at least 16 bytes of JSON or of memory. */
#define FS_PIPELINE_EMPTY_BUDGET (UINT64_C(32) << 20)
#define FS_PIPELINE_BASE_MEMORY (UINT64_C(256) << 20)
#define FS_PIPELINE_BASE_RESPONSE (UINT64_C(64) << 20)
enum {
  FS_PIPELINE_NODE_BYTES = 16,
  FS_PIPELINE_DOCUMENT_BYTES = 1024, /* a row beside its fields */
  FS_PIPELINE_MEMORY_RATIO = 64,
  FS_PIPELINE_RESPONSE_RATIO = 8
};

typedef struct fs_size_frame {
  struct fs_size_frame *parent, *child;
  const femu_value_t *value;
  size_t next;
} fs_size_frame_t;

_Static_assert(FS_PIPELINE_MEMORY_RATIO == 64 && FS_PIPELINE_RESPONSE_RATIO == 8, "The budget ratios must agree with femu_result_budget.");
_Static_assert(FS_PIPELINE_NODE_BYTES == 16, "The byte budget must agree with femu_row_take.");
_Static_assert(sizeof(size_t) <= sizeof(uint64_t), "A pipeline count must fit in the row budget.");

/* Take the size of a value from what is left, without recursion: derived values nest without a limit. */
static femu_svc_err_t fs_value_take(const femu_value_t *v, femu_arena_t *arena, fs_size_frame_t *root, uint64_t *left, bool *fits) {
  fs_size_frame_t *frame = NULL;
  uint64_t extra = 0;
  *fits = false;
  for (;;) {
    bool payload = v->kind == FEMU_VAL_STRING || v->kind == FEMU_VAL_BYTES || v->kind == FEMU_VAL_REFERENCE;
    uint64_t bytes = payload ? v->u.slice_val.len : 0U;
    uint64_t elements = v->kind == FEMU_VAL_VECTOR ? v->u.vector_val.count : 0U;
    if (!femu_row_take(extra, bytes, elements, left)) return FEMU_SVC_OK;
    bool array = v->kind == FEMU_VAL_ARRAY, map_value = v->kind == FEMU_VAL_MAP;
    size_t children = fs_value_children(array, map_value, array ? v->u.array_val.count : 0U, map_value ? v->u.map_val.count : 0U);
    if (children) {
      fs_size_frame_t *inner = frame ? frame->child : root;
      if (!inner) {
        inner = femu_arena_calloc(arena, 1, sizeof(*inner));
        if (!inner) return FEMU_SVC_ERR_OOM;
        inner->parent = frame;
        frame->child = inner;
      }
      inner->value = v;
      inner->next = 0;
      frame = inner;
    }
    while (frame) {
      const femu_value_t *parent = frame->value;
      bool list = parent->kind == FEMU_VAL_ARRAY, object = parent->kind == FEMU_VAL_MAP;
      size_t total = fs_value_children(list, object, list ? parent->u.array_val.count : 0U, object ? parent->u.map_val.count : 0U);
      if (frame->next != total) break;
      frame = frame->parent;
    }
    if (!frame) break;
    size_t i = frame->next++;
    bool map = frame->value->kind == FEMU_VAL_MAP;
    extra = map ? frame->value->u.map_val.entries[i].key.len : 0;
    v = map ? frame->value->u.map_val.entries[i].value : &frame->value->u.array_val.items[i];
  }
  *fits = true;
  return FEMU_SVC_OK;
}

static bool fs_pipeline_encode_doc(const femu_fs_doc_t *doc, svc_buf_t *b) {
  bool ok = doc->name.len == 0U || (sbuf_put_tag_len(b, 1U, doc->name.len) && sbuf_put(b, doc->name.ptr, doc->name.len));
  for (size_t i = 0U; i < doc->fields_map.u.map_val.count && ok; i++)
    ok = encode_pb_map_entry_mode(b, doc->fields_map.u.map_val.entries[i].key, doc->fields_map.u.map_val.entries[i].value, 2U, 0U, true);
  if (femu_row_timestamps(ok, doc->name.ptr != NULL, doc->omit_timestamps))
    ok = encode_pb_timestamp_msg(b, 3U, doc->create_time) && encode_pb_timestamp_msg(b, 4U, doc->update_time);

  return ok;
}

static bool fs_pipeline_document_size(const femu_fs_doc_t *doc, femu_arena_t *arena, size_t *size) {
  svc_buf_t b;
  sbuf_init(&b, arena, 256U);
  bool ok = fs_pipeline_encode_doc(doc, &b) && !b.oom;
  if (ok) *size = b.len;
  sbuf_free(&b);
  return ok;
}

typedef struct {
  fs_json_read_kind_t kind;
  parsed_tx_opts_t options;
  femu_slice_t token;
  femu_timestamp_t stamp;
  bool commit;
} fs_pg_input_t;

struct femu_grpc_producer {
  /* Input is borrowed only during evaluation. Cancellation data lives until the first pull. */
  const fs_pg_input_t *input;
  femu_svc_err_t admission;
  femu_services_t *owner;
  femu_slice_t project, database;
  femu_i128_t opened;
  uint8_t token[FEMU_TX_TOKEN_BYTES];
  femu_arena_t arena;
  femu_cow_btree_t view;
  femu_fs_doc_t *docs;
  size_t count;
  size_t index;
  bool emitted;
  femu_timestamp_t at;
};

static bool fs_pipeline_empty_options(const femu_json_val_t *object, size_t required) {
  if (!object || object->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *options = femu_json_object_get(object, femu_slice_from_cstr("options"));
  bool map = options && options->kind == FEMU_JSON_OBJECT;
  bool empty = options && femu_pipeline_empty_map(options->kind == FEMU_JSON_NULL, map, map ? options->u.object_val.count : 0U);
  return femu_row_options(required, object->u.object_val.count, options != NULL, empty);
}

static bool fs_pipeline_plain_path(femu_slice_t path) {
  if (!path.ptr || path.len == 0U) return false;
  for (size_t start = 0U;;) {
    size_t end = femu_svc_find(path.ptr, start, path.len, '.');
    if (!femu_pipeline_plain_name(path.ptr + start, end - start)) return false;
    if (end == path.len) return true;
    start = end + 1U;
  }
}

static bool fs_pipeline_width_recorded(const femu_json_val_t *fields, const femu_json_val_t *stages) {
  if (!femu_row_width(fields->u.object_val.count, stages->u.array_val.count)) return false;
  for (size_t i = 0U; i < fields->u.object_val.count; i++) {
    const femu_json_member_t *entry = &fields->u.object_val.members[i];
    if (!femu_pipeline_plain_name(entry->key.ptr, entry->key.len)) return false;
    const femu_json_val_t *field = fs_value_payload(entry->value, "fieldReferenceValue");
    if (!field || field->kind != FEMU_JSON_STRING || !fs_pipeline_plain_path(field->u.str_val)) return false;
  }
  return true;
}

static const char kDmlNonlinear[] =
    "The non-transactional DML operation was rejected because it was impossible to guarantee document-level atomicity.\n"
    "\n"
    "Firestore guarantees that all non-transactional writes to a document are applied atomically by requiring that all field transforms (e.g. add_fields(...)) & filters (e.g. where(...)) reference only a single document at a time. For example the following is supported outside of a transaction:\n"
    "\n"
    "  collection_group('users')\n"
    "    | where(x = 1)\n"
    "    | where(y != 2)\n"
    "    | add_fields(add(z, 1) as z)\n"
    "    | update(add(a, 1) as a)\n"
    "\n"
    "Even though there are multiple different field transformations and filters, they all can be applied to a single document at one time. Conversely, DML operations that have preconditions across multiple documents cannot be supported outside of a transaction while ensuring this document-level atomicity. The most common way this happens is when attempting to perform an aggregation, unnest, union, search, or subquery as part of the non-transactional DML operation.\n"
    "\n"
    "To work around this, either refactor the DML operation to not require these stages, perform the entire DML operation within a transaction, or use the 'atomic' setting provided by the SDKs.";

static bool fs_pipeline_error_detail(femu_services_t *svc, femu_arena_t *arena, femu_slice_t message, femu_slice_t function,
    femu_slice_t overlap, bool strict_refusal, const char *suffix, bool nontransactional_insert, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  svc_buf_t text, b;
  sbuf_init(&text, arena, 256U);
  bool too_long = overlap.len && message.len >= sizeof("The field reference") - 1 &&
                  !memcmp(message.ptr, "The field reference", sizeof("The field reference") - 1);
  static const char nested_prefix[] = "The nested field reference";
  bool nested = message.len >= sizeof(nested_prefix) - 1 && !memcmp(message.ptr, nested_prefix, sizeof(nested_prefix) - 1);
  (void)sbuf_put(&text, message.ptr, message.len);
  if (suffix) (void)sbuf_puts(&text, suffix);
  femu_slice_t msg;
  if (!sbuf_finish_arena(&text, &msg))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  sbuf_init(&b, arena, 512U);
  (void)sbuf_puts(&b, strict_refusal ? "[{\"error\":{\"code\":501,\"message\":" :
                                    "[{\"error\":{\"code\":400,\"message\":");
  (void)sbuf_put_json_str(&b, msg);
  (void)sbuf_puts(&b, strict_refusal ? ",\"status\":\"UNIMPLEMENTED\"" : ",\"status\":\"INVALID_ARGUMENT\"");
  static const uint8_t out_of_range[] = "(...) received a timestamp value that is out of range.";
  bool timestamp = !strict_refusal &&
      femu_fs_json_syntax_ends_with(message.ptr, message.len, out_of_range, sizeof(out_of_range) - 1U);
  uint32_t details = femu_envelope_details(strict_refusal, function.len != 0U, timestamp, overlap.len != 0U);
  if (message.ptr == (const uint8_t *)kDmlNonlinear)
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":"
                        "\"NON_TRANSACTIONAL_DML_NOT_LINEARIZABLE\",\"domain\":\"firestore.googleapis.com\"}]");
  if (nontransactional_insert)
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":"
                        "\"NON_TRANSACTIONAL_INSERT_NOT_LINEARIZABLE\",\"domain\":\"firestore.googleapis.com\"}]");
  if (details & 1U) {
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"firestore.googleapis.com\",\"metadata\":{\"function_name\":");
    (void)sbuf_put_json_str(&b, function);
    (void)sbuf_puts(&b, "},\"reason\":\"FUNCTION_WRONG_TYPE\"}]");
  }
  if (details & 2U)
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":"
                        "\"firestore.googleapis.com\",\"reason\":\"INVALID_TIMESTAMP_OUT_OF_RANGE\"}]");
  uint32_t field_error = femu_envelope_overlap((details & 4U) != 0U, too_long, nested);
  if (field_error) {
    (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"firestore.googleapis.com\",\"metadata\":{\"field\":");
    (void)sbuf_put_json_str(&b, overlap);
    (void)sbuf_puts(&b, field_error == 1U ? ",\"limit\":\"1500\"},\"reason\":\"PROPERTY_PATH_TOO_LONG\"}]" : field_error == 2U ? "},\"reason\":\"TOP_LEVEL_PROPERTY_PATH_ONLY\"}]" : "},\"reason\":\"OVERLAPPING_PROPERTY_PATHS\"}]");
  }
  (void)sbuf_puts(&b, "}}]");
  if (!sbuf_finish_arena(&b, out))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *status = strict_refusal ? 501U : 400U;
  *reason = strict_refusal ? "Not Implemented" : "Bad Request"; *ct = "application/json";
  return true;
}

static bool fs_pipeline_error(femu_services_t *svc, femu_arena_t *arena, femu_slice_t message,
    femu_slice_t overlap, bool strict_refusal, const char *suffix, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  return fs_pipeline_error_detail(svc, arena, message, (femu_slice_t){0}, overlap, strict_refusal, suffix, false, status, reason, ct, out);
}

static bool fs_pipeline_invalid(femu_services_t *svc, femu_arena_t *arena, femu_slice_t message,
    femu_slice_t overlap, bool unobserved, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  bool strict = unobserved && svc->profile.kind == FEMU_PROFILE_STRICT;
  const char *suffix = strict ? "; production has not refused a request of this shape with this text, so this refusal is not observed locally" : NULL;
  return fs_pipeline_error(svc, arena, message, overlap, strict, suffix, status, reason, ct, out);
}

typedef struct {
  uint64_t start, end;
} fs_pipeline_window_t;

/* Validate the entire stage even when an earlier window yields no documents. */
static bool fs_pipeline_remove_valid(const femu_json_val_t *params) {
  for (size_t i = 0U; i < params->u.array_val.count; i++) {
    const femu_json_val_t *arg = &params->u.array_val.items[i];
    const femu_json_val_t *field = femu_pipeline_get(arg, "fieldReferenceValue");
    bool string = field && field->kind == FEMU_JSON_STRING;
    if (!femu_row_removal(arg->kind == FEMU_JSON_OBJECT, field != NULL, string,
                          arg->kind == FEMU_JSON_OBJECT && string && fs_field_path_is_valid(field->u.str_val))) return false;
  }
  return params->u.array_val.count != 0U;
}

/* Split a valid path. Escapes exist only in quoted segments: `\\` and a backslash before a backtick. */
static bool fs_pipeline_split(femu_slice_t path, femu_slice_t *parts, size_t *count, femu_arena_t *arena) {
  *count = 0;
  if (femu_svc_find(path.ptr, 0U, path.len, '\\') == path.len) {
    *count = fs_split_segments(path, parts, FS_PIPELINE_PATH_PARTS, NULL, 0U);
    return true;
  }
  uint8_t *text = fs_fail_allocation(13) ? NULL : femu_arena_alloc(arena, path.len);
  if (!text) {
    arena->allocation_failed = true;
    return false;
  }
  for (size_t i = 0, used = 0; i < path.len && *count < FS_PIPELINE_PATH_PARTS;) {
    bool quoted = path.ptr[i] == '`';
    size_t lo = quoted ? i + 1U : i;
    size_t hi = femu_path_raw_end(path.ptr, path.len, lo, quoted ? '`' : '.');
    size_t decoded = femu_fs_fp_unescape(path.ptr, lo, hi, text + used);
    parts[(*count)++] = femu_slice_from_bytes(text + used, decoded);
    used += decoded;
    i = femu_path_next(hi, path.len, quoted);
  }
  return true;
}

/* lookup_field_path for a valid path that may hold escapes. */
static const femu_value_t *fs_pipeline_lookup(const femu_value_t *map, femu_slice_t path) {
  if (!path.len || femu_svc_find(path.ptr, 0U, path.len, '\\') == path.len) return lookup_field_path(map, path);
  for (size_t i = 0; i < path.len;) {
    if (map->kind != FEMU_VAL_MAP) return NULL;
    bool quoted = path.ptr[i] == '`';
    size_t lo = quoted ? i + 1U : i;
    size_t hi = femu_path_raw_end(path.ptr, path.len, lo, quoted ? '`' : '.');
    const femu_value_t *next = NULL;
    for (size_t j = 0; j < map->u.map_val.count; ++j) {
      femu_slice_t key = map->u.map_val.entries[j].key;
      if (femu_path_key_matches(path.ptr, lo, hi, key.ptr, key.len)) {
        next = map->u.map_val.entries[j].value;
        break;
      }
    }
    if (!next) return NULL;
    map = next;
    i = femu_path_next(hi, path.len, quoted);
  }
  return map;
}

/* Save borrowed parents on descent and rebuild only the edited path, from leaf to root.
 * The parser bounds the number of segments by the field path byte limit. */
static bool fs_pipeline_set_path(femu_value_t *map, const femu_slice_t *parts, size_t count,
                                 const femu_value_t *value, femu_arena_t *arena) {
  uint32_t mode = femu_row_path_mode(count, FS_PIPELINE_PATH_PARTS);
  if (mode == 1U) return map_set_path(map, parts, count, value, arena);
  if (!mode) return false;
  const femu_value_t empty = {.kind = FEMU_VAL_MAP};
  const femu_value_t *parents[FS_PIPELINE_PATH_PARTS];
  parents[0] = map;
  for (size_t i = 1; i < count; ++i) {
    const femu_value_t *parent = parents[i-1];
    const femu_value_t *next = NULL;
    for (size_t j = 0; j < parent->u.map_val.count; ++j) {
      const femu_map_entry_t *entry = &parent->u.map_val.entries[j];
      if (femu_slice_eq(entry->key, parts[i-1])) {
        next = entry->value;
        break;
      }
    }
    uint32_t action = femu_row_parent(next != NULL, next && next->kind == FEMU_VAL_MAP, value == NULL);
    if (!action) return true;
    parents[i] = action == 1U ? next : &empty;
  }
  femu_value_t child = *parents[count-1];
  if (!map_set_path(&child, parts + count - 1, 1, value, arena)) return false;
  if (child.u.map_val.entries == parents[count-1]->u.map_val.entries) return true;
  for (size_t i = count - 1; i; --i) {
    femu_value_t parent = *parents[i-1];
    if (!map_set_path(&parent, parts + i - 1, 1, &child, arena)) return false;
    child = parent;
  }
  *map = child;
  return true;
}

static bool fs_pipeline_remove_field(femu_fs_doc_t *doc, femu_slice_t path, femu_arena_t *arena) {
  femu_slice_t segments[FS_PIPELINE_PATH_PARTS];
  size_t depth;
  if (!fs_pipeline_split(path, segments, &depth, arena)) return false;
  /* An earlier transform may have created a deep alias even though stored documents cannot have one. */
  if (depth >= 32U) return fs_pipeline_set_path(&doc->fields_map, segments, depth, NULL, arena);
  bool name = depth && femu_slice_eq(segments[0], femu_slice_from_cstr("__name__"));
  switch (femu_pipeline_remove_target(depth, name)) {
    /* Projected rows have a null name pointer. Removing a document name preserves its timestamps. */
    case 2U: doc->name.len = 0; return true;
    case 1U: return fs_pipeline_set_path(&doc->fields_map, segments, depth, NULL, arena);
    default: return false;
  }
}

typedef struct {
  const femu_json_val_t *stages;
  size_t sort;
  size_t select;
  bool has_removals;
} fs_pipeline_plan_t;

/* Deletion preserves cardinality, so each window can run first. Sorting must see exactly the earlier deletions. */
static bool fs_pipeline_apply_removals(const fs_pipeline_plan_t *plan, bool before, femu_fs_doc_t *docs,
                                       size_t count, femu_arena_t *arena) {
  /* Borrow the validated stages for both passes. No second index or fixed stage limit is needed. */
  for (size_t i = 1U; i < plan->stages->u.array_val.count; i++) {
    if (!femu_pipeline_remove_due(i, plan->sort, before)) continue;
    const femu_json_val_t *step = &plan->stages->u.array_val.items[i];
    const femu_json_val_t *op = femu_json_object_get(step, femu_slice_from_cstr("name"));
    if (!femu_slice_eq(op->u.str_val, femu_slice_from_cstr("remove_fields"))) continue;
    const femu_json_val_t *params = femu_json_object_get(step, femu_slice_from_cstr("args"));
    for (size_t j = 0U; j < params->u.array_val.count; j++) {
      const femu_json_val_t *arg = &params->u.array_val.items[j];
      const femu_json_val_t *field = femu_pipeline_get(arg, "fieldReferenceValue");
      for (size_t k = 0U; k < count; k++)
        if (!fs_pipeline_remove_field(&docs[k], field->u.str_val, arena)) return false;
    }
  }
  return true;
}

/* Selecting an absent leaf still creates its parent maps. */
bool femu_pipeline_set_key(femu_value_t *map, femu_slice_t key, const femu_value_t *value, femu_arena_t *arena) {
  return fs_pipeline_set_path(map, &key, 1, value, arena);
}

/* Stage validation refused a reserved first segment. Below another field the name is an ordinary key. */
static bool fs_assignable_path(femu_slice_t path) {
  fs_fp_fault_t fault;
  return fs_field_path_scan(path, &fault, false) || fault.kind == FS_FP_RESERVED;
}

femu_svc_err_t femu_pipeline_select_missing(femu_value_t *fields, femu_slice_t path, femu_arena_t *arena) {
  femu_slice_t segments[FS_PIPELINE_PATH_PARTS];
  if (!fs_assignable_path(path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  size_t parts = 0U;
  bool split = fs_pipeline_split(path, segments, &parts, arena);
  uint32_t action = femu_row_missing(split, parts);
  if (action == 3U) return FEMU_SVC_ERR_OOM;
  if (!action) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (action == 1U) return FEMU_SVC_OK;
  const femu_value_t empty = {.kind = FEMU_VAL_MAP};
  if (!fs_pipeline_set_path(fields, segments, parts, &empty, arena) ||
      !fs_pipeline_set_path(fields, segments, parts, NULL, arena)) return FEMU_SVC_ERR_OOM;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_pipeline_assign(femu_value_t *map, femu_slice_t path,
    const femu_value_t *value, femu_arena_t *arena);

/* Resolve every source against the original row before publishing any aliases. */
static femu_svc_err_t fs_pipeline_project(femu_fs_doc_t *doc, const femu_json_val_t *selection, femu_arena_t *arena) {
  femu_value_t fields = {.kind = FEMU_VAL_MAP};
  for (size_t j = 0U; j < selection->u.object_val.count; j++) {
    const femu_json_member_t *entry = &selection->u.object_val.members[j];
    const femu_json_val_t *source = fs_value_payload(entry->value, "fieldReferenceValue");
    const femu_value_t *value = fs_pipeline_lookup(&doc->fields_map, source->u.str_val);
    femu_svc_err_t err = value ? fs_pipeline_assign(&fields, entry->key, value, arena) :
        femu_pipeline_select_missing(&fields, entry->key, arena);
    if (err != FEMU_SVC_OK) return err;
  }
  *doc = (femu_fs_doc_t){.fields_map = fields};
  return FEMU_SVC_OK;
}

static bool fs_pipeline_json_time(svc_buf_t *b, femu_timestamp_t ts) {
  char text[FEMU_RFC3339_MAX_BYTES];
  return femu_format_rfc3339(femu_i128_from_sec_nanos(ts.seconds, ts.nanos), true, text, NULL) == FEMU_CLOCK_OK &&
         sbuf_put_json_str(b, femu_slice_from_cstr(text));
}

/* The recorded root-member diagnostic is specific to a collection-only pipeline.
 * The reference records the name of the additional key, but not its value. */
static bool fs_pipeline_recorded_member(const femu_json_val_t *root, const femu_json_val_t *stages) {
  bool array = stages && stages->kind == FEMU_JSON_ARRAY;
  if (!femu_envelope_root(root->u.object_val.count, femu_json_object_get(root, femu_slice_from_cstr("bogus")) != NULL,
                          array, array ? stages->u.array_val.count : 0U)) return false;
  const femu_json_val_t *structured = femu_json_object_get(root, femu_slice_from_cstr("structuredPipeline"));
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  bool object = pipeline && pipeline->kind == FEMU_JSON_OBJECT;
  if (!femu_envelope_structured(fs_pipeline_empty_options(structured, 1U), object, object ? pipeline->u.object_val.count : 0U)) return false;
  const femu_json_val_t *step = &stages->u.array_val.items[0];
  const femu_json_val_t *name = femu_json_object_get(step, femu_slice_from_cstr("name"));
  const femu_json_val_t *args = femu_json_object_get(step, femu_slice_from_cstr("args"));
  bool string = name && name->kind == FEMU_JSON_STRING, list = args && args->kind == FEMU_JSON_ARRAY;
  bool collection = string && femu_slice_eq(name->u.str_val, femu_slice_from_cstr("collection"));
  if (!femu_envelope_step(fs_pipeline_empty_options(step, 2U), string, collection, list, list ? args->u.array_val.count : 0U)) return false;
  const femu_json_val_t *arg = &args->u.array_val.items[0];
  const femu_json_val_t *ref = femu_json_object_get(arg, femu_slice_from_cstr("referenceValue"));
  return femu_envelope_argument(ref != NULL, ref && ref->kind == FEMU_JSON_STRING, ref ? arg->u.object_val.count : 0U);
}

/* Check malformed envelopes against the same schema as the REST query transcoder.
 * A recorded refusal includes the entire BadRequest. Other strict errors carry only the description. */
static bool fs_shape_recorded(const femu_json_val_t *root, const char *message, bool grpc);

static const char *fs_pipeline_decode_problem(const femu_json_val_t *node, unsigned depth, bool call, bool *geo_error, bool defer_options);

static bool fs_pipeline_wire_error(femu_services_t *svc, femu_arena_t *arena, const femu_json_val_t *root,
                                   const femu_json_val_t *stages, size_t stage_count, bool grpc, const char **problem,
                                   uint16_t *status, const char **reason,
                                   const char **ct, femu_slice_t *out) {
  /* Classify invalid distance coordinates before the generic TYPE_DOUBLE refusal. */
  for (size_t i = 0; !*problem && i < stage_count; ++i) {
    const femu_json_val_t *step = &stages->u.array_val.items[i];
    bool defer = svc->profile.production_exact && (femu_pipeline_search_kinds(step, 0) & SEARCH_GEO);
    bool geo_error = false;
    *problem = fs_pipeline_decode_problem(step, 0, true, &geo_error, defer);
    if (geo_error) {
      char message[128];
      snprintf(message, sizeof(message), "FS_GEO_QUERY: %s", *problem);
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), false, status, reason, ct, out);
    }
    /* gRPC already decoded all other literals. */
    if (grpc) *problem = NULL;
  }
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool recorded = strict && root->kind == FEMU_JSON_OBJECT && fs_pipeline_recorded_member(root, stages);
  bool unobserved = femu_pipeline_envelope_status(strict, recorded) == 501U;
  if (strict && !unobserved)
    return fs_reply_schema_refusal(root, &kTcExecutePipeline, true, arena, status, reason, ct, out);
  fs_tc_checker_t *c = femu_arena_alloc(arena, sizeof(*c));
  if (!c) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *c = (fs_tc_checker_t){.arena = arena};
  fs_tc_root(c, &kTcExecutePipeline, root);
  uint32_t action = femu_envelope_reply(c->oom, c->count, unobserved);
  if (action == 1U) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  if (!action) return false;
  femu_slice_t message = femu_slice_from_cstr(kFsPayloadInvalid);
  if (action == 2U && !fs_tc_descriptions(c, &message))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  if (strict && c->count == 1U && fs_shape_recorded(root, (const char *)message.ptr, false))
    return fs_reply_schema_refusal(root, &kTcExecutePipeline, true, arena, status, reason, ct, out);
  return fs_pipeline_invalid(svc, arena, message, femu_slice_from_cstr(""), unobserved,
                             status, reason, ct, out);
}

static const femu_json_val_t *fs_pipeline_member(const femu_json_val_t *object, const char *json, const char *proto) {
  const femu_json_val_t *v = femu_json_object_get(object, femu_slice_from_cstr(json));
  const femu_json_val_t *alias = proto ? femu_json_object_get(object, femu_slice_from_cstr(proto)) : NULL;
  switch (femu_pipeline_option_spelling(v && v->kind != FEMU_JSON_NULL, alias && alias->kind != FEMU_JSON_NULL)) {
    case 1U: return v;
    case 2U: return alias;
    default: return NULL;
  }
}

/* Pipeline literal bytes use the emulator alphabet and padding rules, distinct from transaction tokens.
 * Check the entire normalized request before converting selectors or individual expressions. */
static bool fs_pipeline_bytes_problem(const femu_json_val_t *value) {
  if (value->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < value->u.object_val.count; ++i) {
      const femu_json_member_t *member = &value->u.object_val.members[i];
      const femu_json_val_t *item = member->value;
      if (femu_envelope_literal(item->kind == FEMU_JSON_STRING, femu_slice_eq(member->key, femu_slice_from_cstr("bytesValue")),
                                femu_slice_eq(member->key, femu_slice_from_cstr("bytes_value"))) &&
          !femu_pipeline_digits_valid(item->u.str_val.ptr, femu_pipeline_unpadded(item->u.str_val.ptr, item->u.str_val.len))) return true;
      if (fs_pipeline_bytes_problem(item)) return true;
    }
  } else if (value->kind == FEMU_JSON_ARRAY) {
    for (size_t i = 0U; i < value->u.array_val.count; ++i)
      if (fs_pipeline_bytes_problem(&value->u.array_val.items[i])) return true;
  }
  return false;
}

static const char *fs_pipeline_transaction_problem(const femu_json_val_t *options, femu_arena_t *arena, bool *oom) {
  const femu_json_val_t *ro = fs_pipeline_member(options, "readOnly", "read_only");
  const femu_json_val_t *rw = fs_pipeline_member(options, "readWrite", "read_write");
  const femu_json_val_t *stamp = fs_pipeline_member(ro, "readTime", "read_time");
  if (stamp) return fs_json_timestamp_value_problem(arena, NULL, stamp, oom);
  const femu_json_val_t *retry = fs_pipeline_member(rw, "retryTransaction", "retry_transaction");
  bool string = retry && retry->kind == FEMU_JSON_STRING;
  if (femu_envelope_retry(retry != NULL, string, string && femu_fs_create_bytes_text(retry->u.str_val.ptr, retry->u.str_val.len))) {
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_bytes_problem(&message, "new_transaction.read_write.retry_transaction", retry->u.str_val);
    return fs_finish_value_problem(&message, oom);
  }
  return NULL;
}

/* In ExecutePipeline JSON, Rust's transcoder drops null fields before decoding, so null lat/lng act as omitted 0. */
static const char *fs_pipeline_geopoint_problem(const femu_json_val_t *value) {
  if (value->kind != FEMU_JSON_OBJECT) return "geoPointValue must be an object";
  static const struct {
    const char *key;
    const char *type_problem;
    const char *range_problem;
    double bound;
  } coordinates[] = {
    {"latitude", "geoPointValue.latitude must be a number", "geoPointValue.latitude out of range", 90.0},
    {"longitude", "geoPointValue.longitude must be a number", "geoPointValue.longitude out of range", 180.0},
  };
  for (size_t i = 0U; i < sizeof(coordinates) / sizeof(coordinates[0]); i++) {
    const femu_json_val_t *item = femu_json_object_get(value, femu_slice_from_cstr(coordinates[i].key));
    bool given = item && item->kind != FEMU_JSON_NULL;
    bool integer = given && item->kind == FEMU_JSON_INT64;
    bool decimal = given && item->kind == FEMU_JSON_DOUBLE;
    double number = integer ? (double)item->u.int64_val : decimal ? item->u.double_val : 0.0;
    uint32_t problem = femu_envelope_coordinate(given, integer || decimal, isfinite(number), number < -coordinates[i].bound,
                                                 number > coordinates[i].bound);
    if (problem == 1U) return coordinates[i].type_problem;
    if (problem == 2U) return coordinates[i].range_problem;
  }
  return NULL;
}

#include "femu_pipeline_shape.inc"
#include "femu_fs_utf16.h"
#include <limits.h>
#include "femu_pipeline_spelling_decisions.h"
#include "femu_pipeline_operand_decisions.h"
#include "femu_pipeline_stage_decisions.h"
#include "femu_pipeline_echo_decisions.h"

static bool fs_stage_is(femu_slice_t name, const char *expected) {
  return femu_svc_same(name.ptr, name.len, (const uint8_t *)expected, strlen(expected));
}

static const char *fs_pipeline_options_problem(const femu_json_val_t *object, femu_arena_t *arena, bool *oom, bool strict);
static const char *fs_pipeline_args_problem(const femu_json_val_t *stage, bool is_stage, bool where, femu_arena_t *arena, bool *oom, bool strict);

static const char *fs_pipeline_expression_kind(const femu_json_val_t *value) {
  const femu_json_member_t *only = NULL;
  if (fs_effective_value_keys(value, &only) != 1U) return NULL;
  if (femu_svc_same(only->key.ptr, only->key.len, (const uint8_t *)"fieldReferenceValue", sizeof("fieldReferenceValue") - 1U) ||
      femu_svc_same(only->key.ptr, only->key.len, (const uint8_t *)"field_reference_value", sizeof("field_reference_value") - 1U)) return "FIELD_REFERENCE_VALUE";
  if (femu_svc_same(only->key.ptr, only->key.len, (const uint8_t *)"functionValue", sizeof("functionValue") - 1U) ||
      femu_svc_same(only->key.ptr, only->key.len, (const uint8_t *)"function_value", sizeof("function_value") - 1U)) return "FUNCTION_VALUE";
  return NULL;
}

_Static_assert(FEMU_MAX_VECTOR_DIMENSIONS == 2048, "The vector limit must agree with femu_envelope_vector_error.");

/* A type tag holds a string, and the vector's tag announces exactly one array of doubles beside it. The
 * rule belongs to the request, so a stage that sees no document applies it too (reference `vector_error`). */
static const char *fs_pipeline_type_tag_problem(const femu_json_val_t *fields, bool direct, femu_arena_t *arena, bool *oom, bool strict) {
  static const struct { const char *key, *name; } kTypes[] = {
      {"nullValue", "NULL"}, {"booleanValue", "BOOLEAN"}, {"integerValue", "LONG"}, {"doubleValue", "DOUBLE"},
      {"timestampValue", "TIMESTAMP"}, {"bytesValue", "BYTES"}, {"referenceValue", "ENTITY_REF"},
      {"geoPointValue", "GEO_POINT"}, {"arrayValue", "ARRAY"}, {"mapValue", "MAP"}};
  const femu_json_val_t *tag = femu_json_object_get(fields, femu_slice_from_cstr("__type__"));
  if (!tag) return NULL;
  const femu_json_val_t *text = fs_value_payload(tag, "stringValue");
  if (text && !femu_slice_eq(text->u.str_val, femu_slice_from_cstr("__vector__"))) return NULL;
  const femu_json_val_t *value = femu_json_object_get(fields, femu_slice_from_cstr("value"));
  const femu_json_val_t *array = value ? fs_value_payload(value, "arrayValue") : NULL;
  const femu_json_val_t *items = fs_pipeline_member(array, "values", NULL);
  size_t count = items && items->kind == FEMU_JSON_ARRAY ? items->u.array_val.count : 0U;
  const char *expression = NULL;
  for (size_t i = 0U; i < fields->u.object_val.count && !expression; ++i)
    expression = fs_pipeline_expression_kind(fields->u.object_val.members[i].value);
  for (size_t i = 0U; i < count && !expression; ++i) expression = fs_pipeline_expression_kind(&items->u.array_val.items[i]);
  uint32_t shape = femu_envelope_vector_shape(expression != NULL, text != NULL, value != NULL, array != NULL,
                                               fields->u.object_val.count, count);
  const char *message = NULL;
  if (shape == 1U) {
    message = fs_fmt(arena, "Value type is not supported: %s", expression);
  } else if (shape == 2U) {
    const femu_json_member_t *only = NULL;
    const char *name = "UNKNOWN";
    (void)fs_effective_value_keys(tag, &only);
    for (size_t i = 0U; i < sizeof(kTypes) / sizeof(kTypes[0]); ++i)
      if (only && fs_value_key_is(only->key, kTypes[i].key)) name = kTypes[i].name;
    message = fs_fmt(arena, "Field __type__ must be a string; founds %s.", name);
  }
  if (shape == 1U || shape == 2U) {
    if (!message) *oom = true;
    return message;
  }
  if (shape == 3U) return "Vector map is missing key 'value'.";
  if (shape == 4U) return "Vector value type must be an array.";
  if (shape == 5U) return "Vector value map has extraneous entries.";
  if (shape == 6U) return "Cannot have a zero length vector.";
  bool nan = false, unrecorded = false;
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *number = fs_value_payload(&items->u.array_val.items[i], "doubleValue");
    double parsed;
    if (!number) return "Vector must only contain values of type 'double'";
    if (number->kind == FEMU_JSON_DOUBLE) parsed = number->u.double_val;
    else if (number->kind != FEMU_JSON_STRING || !femu_parse_f64(number->u.str_val.ptr, number->u.str_val.len, &parsed)) continue;
    if (isnan(parsed)) nan = true;
    bool observed = false, infinite = isinf(parsed);
    if (strict && infinite) {
      for (size_t j = 0; direct && count == 1 && j < sizeof(fs_direct_infinities)/sizeof(*fs_direct_infinities); ++j)
        if (!!signbit(parsed) == (fs_direct_infinities[j][0] == '-')) observed = true;
    }
    if (!femu_envelope_vector_observed(strict, strict && parsed == 0.0 && signbit(parsed), infinite, observed)) unrecorded = true;
  }
  uint32_t problem = femu_envelope_vector_error(nan, count, unrecorded);
  if (problem == 1U) return "Vectors cannot contain NaN values.";
  if (problem == 2U) return "Vectors must be at most 2048 dimensions.";
  return problem == 3U ? "a literal of this shape is not observed locally" : NULL;
}

/* Walk Value containers only. A user map key may itself be a discriminator.
 * Wire types, timestamps and base64 have already passed the transcoder. */
static const char *fs_pipeline_decode_problem(const femu_json_val_t *node, unsigned depth, bool call, bool *geo_error, bool defer_options) {
  if (!node) return NULL;
  if (!call) {
    bool object = node->kind == FEMU_JSON_OBJECT;
    size_t keys = object && depth < 100U ? fs_effective_value_keys(node, NULL) : 0U;
    uint32_t problem = femu_operand_depth(depth, object, keys);
    if (problem == 1U) return "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH has maximum 100, got 101";
    if (problem == 2U) return "a value must be an object with exactly one *Value key";
    if (problem == 3U) return "a value must have exactly one *Value key";
    ++depth;
    const femu_json_val_t *geo = fs_pipeline_member(node, "geoPointValue", "geo_point_value");
    if (geo) return fs_pipeline_geopoint_problem(geo);
  }
  const femu_json_val_t *fn = call ? node : femu_pipeline_get(node, "functionValue");
  const femu_json_val_t *nested = call ? NULL : femu_pipeline_get(node, "pipelineValue");
  const femu_json_val_t *list = fn ? fs_jget(fn, "args") : nested ? fs_jget(nested, "stages") :
      fs_jget(femu_pipeline_get(node, "arrayValue"), "values");
  const femu_json_val_t *map = fn ? fs_jget(fn, "options") : call ? NULL :
      fs_jget(femu_pipeline_get(node, "mapValue"), "fields");
  for (size_t i = 0; list && list->kind == FEMU_JSON_ARRAY && i < list->u.array_val.count; ++i) {
    const char *error = fs_pipeline_decode_problem(&list->u.array_val.items[i], depth, nested != NULL, geo_error, false);
    if (error && geo_error && !call && fn && !strncmp(error, "geoPointValue", 13)) {
      const femu_json_val_t *name = fs_jget(fn, "name");
      if (name && name->kind == FEMU_JSON_STRING && fs_stage_is(name->u.str_val, "geo_distance")) *geo_error = true;
    }
    if (error) return error;
  }
  /* Exact geospatial options are refused by search_stage before evaluation. */
  if (defer_options) return NULL;
  for (size_t i = 0; map && map->kind == FEMU_JSON_OBJECT && i < map->u.object_val.count; ++i) {
    const char *error = fs_pipeline_decode_problem(map->u.object_val.members[i].value, depth, false, geo_error, false);
    if (error) return error;
  }
  return NULL;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
const char *femu_test_pipeline_depth(const femu_json_val_t *value, unsigned depth) {
  return fs_pipeline_decode_problem(value, depth, false, NULL, false);
}
#endif

static const femu_json_val_t *fs_alias_fields(const femu_json_val_t *step, size_t arg);

/* The transcoder leaves the shape of each Value map entry to the expression decoder.
 * A map field name is user data, even when it happens to spell a Value discriminator. */
static const char *fs_pipeline_value_problem(const femu_json_val_t *value, bool aliases, bool direct, bool where, femu_arena_t *arena, bool *oom, bool strict) {
  const femu_json_member_t *member = NULL;
  if (value->kind != FEMU_JSON_OBJECT)
    return fs_json_value_problem_ex(value, NULL, arena, oom, NULL);
  if (fs_effective_value_keys(value, &member) != 1U)
    return "a value must have exactly one *Value key";
  const femu_json_val_t *point = fs_pipeline_member(value, "geoPointValue", "geo_point_value");
  if (point) return fs_pipeline_geopoint_problem(point);
  const femu_json_val_t *stamp = fs_pipeline_member(value, "timestampValue", "timestamp_value");
  if (stamp) return fs_json_timestamp_value_problem(arena, NULL, stamp, oom);
  const femu_json_val_t *fn_val = fs_pipeline_member(value, "functionValue", "function_value");
  if (fn_val && fn_val->kind == FEMU_JSON_OBJECT) {
    /* Validate the source and projection before decoding nested aliases. */
    const femu_json_val_t *name = fs_jget(fn_val, "name"), *args = fs_jget(fn_val, "args");
    bool named = name && name->kind == FEMU_JSON_STRING, list = args && args->kind == FEMU_JSON_ARRAY;
    if (femu_operand_nested(named, named && fs_stage_is(name->u.str_val, "array"), list, list ? args->u.array_val.count : 0U)) {
      const femu_json_val_t *pipeline = femu_pipeline_get(args->u.array_val.items, "pipelineValue");
      const femu_json_val_t *stages = fs_jget(pipeline, "stages");
      if (stages && stages->kind == FEMU_JSON_ARRAY) {
        if (stages->u.array_val.count < 2U) return "unsupported nested pipeline";
        const femu_json_val_t *source = fs_jget(stages->u.array_val.items, "name");
        const femu_json_val_t *last = stages->u.array_val.items + stages->u.array_val.count - 1U;
        const femu_json_val_t *output = fs_jget(last, "name");
        bool input_name = source && source->kind == FEMU_JSON_STRING, output_name = output && output->kind == FEMU_JSON_STRING;
        bool collection = input_name && (fs_stage_is(source->u.str_val, "collection") ||
                                         fs_stage_is(source->u.str_val, "collection_group"));
        /* Keep standalone constant projections outside the observed join forms. */
        const femu_json_val_t *fields = fs_alias_fields(last, 0U);
        bool projects_field = stages->u.array_val.count > 2U;
        for (size_t i = 0; fields && !projects_field && i < fields->u.object_val.count; ++i)
          projects_field = fs_value_payload(fields->u.object_val.members[i].value, "fieldReferenceValue") != NULL;
        collection = collection && projects_field;
        if (!femu_operand_pair(input_name, collection || (input_name && stages->u.array_val.count == 2U &&
                                                          fs_stage_is(source->u.str_val, "subcollection")),
                               output_name, output_name && fs_stage_is(output->u.str_val, "select")))
          return "unsupported nested pipeline";
      }
    }
    const char *error = fs_pipeline_args_problem(fn_val, false, where, arena, oom, strict);
    if (error || *oom) return error;
    return fs_pipeline_options_problem(fn_val, arena, oom, strict);
  }
  const femu_json_val_t *pipe_val = fs_pipeline_member(value, "pipelineValue", "pipeline_value");
  if (pipe_val && pipe_val->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *nested = fs_pipeline_member(pipe_val, "stages", NULL);
    if (nested && nested->kind == FEMU_JSON_ARRAY) {
      for (size_t i = 0U; i < nested->u.array_val.count; ++i) {
        const femu_json_val_t *inner = &nested->u.array_val.items[i];
        const char *error = fs_pipeline_args_problem(inner, true, false, arena, oom, strict);
        if (error || *oom) return error;
        error = fs_pipeline_options_problem(&nested->u.array_val.items[i], arena, oom, strict);
        if (error || *oom) return error;
      }
    }
    return NULL;
  }
  const femu_json_val_t *map = fs_pipeline_member(value, "mapValue", "map_value");
  const femu_json_val_t *array = fs_pipeline_member(value, "arrayValue", "array_value");
  const femu_json_val_t *items = map ? fs_pipeline_member(map, "fields", NULL) : fs_pipeline_member(array, "values", NULL);
  if (femu_operand_container(map != NULL, items != NULL, items && items->kind == FEMU_JSON_OBJECT,
                             items && items->kind == FEMU_JSON_ARRAY, false, 0U) != 2U) return NULL;
  size_t count = map ? items->u.object_val.count : items->u.array_val.count;
  if (map && !aliases) {
    const char *tag_error = fs_pipeline_type_tag_problem(items, direct, arena, oom, strict);
    if (tag_error || *oom) return tag_error;
    const femu_json_member_t *first = NULL, *sorted = NULL;
    bool repeated = false;
    for (size_t i = 0; i < count; ++i) {
      const femu_json_member_t *entry = &items->u.object_val.members[i];
      if (((const femu_json_obj_node_t *)entry->value)->repeated) repeated = true;
      if (!femu_fs_reserved_name(entry->key.ptr, entry->key.len) || femu_slice_eq(entry->key, femu_slice_from_cstr("__type__"))) continue;
      if (!sorted) sorted = entry;
      if (!first || femu_json_parsed_member_source_cmp(entry, first) < 0) first = entry;
    }
    if (first && !repeated) {
      for (size_t i = 0; i < count; ++i) {
        const femu_json_member_t *entry = &items->u.object_val.members[i];
        if (femu_json_parsed_member_source_cmp(entry, first) >= 0) continue;
        const char *error = fs_pipeline_value_problem(entry->value, false, false, false, arena, oom, strict);
        if (error || *oom) return error;
      }
    }
    if (first) {
      /* Duplicate keys invalidate the source order used by the reference decoder. */
      const char *saved = s_fs_map_detail;
      fs_map_key_refusal(arena, 4U, repeated ? sorted->key : first->key);
      const char *msg = s_fs_map_detail;
      s_fs_map_detail = saved;
      if (!msg) *oom = true;
      return msg;
    }
  }
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *entry = map ? items->u.object_val.members[i].value : &items->u.array_val.items[i];
    const char *error = fs_pipeline_value_problem(entry, false, aliases, false, arena, oom, strict);
    if (error || *oom) return error;
    if (map && !aliases && !items->u.object_val.members[i].key.len && !fs_pipeline_expression_kind(entry))
      return "Property names cannot be empty.";
  }
  return NULL;
}

static const char *fs_pipeline_args_problem(const femu_json_val_t *stage, bool is_stage, bool where, femu_arena_t *arena, bool *oom, bool strict) {
  const femu_json_val_t *args = fs_pipeline_member(stage, "args", NULL);
  if (!args || args->kind != FEMU_JSON_ARRAY) return NULL;
  /* These stages take a map of output names; the stage check refuses the reserved ones. */
  const femu_json_val_t *name = fs_pipeline_member(stage, "name", NULL);
  /* The ordering map is a stage descriptor, not a Firestore literal. */
  bool named = is_stage && name && name->kind == FEMU_JSON_STRING;
  femu_slice_t op = named ? name->u.str_val : (femu_slice_t){0};
  uint32_t action = femu_operand_stage(named, named && fs_stage_is(op, "sort"),
      named && (fs_stage_is(op, "select") || fs_is_alias_stage(op.ptr, op.len)), named && fs_stage_is(op, "where"));
  if (action == 1U) return NULL;
  for (size_t i = 0U; i < args->u.array_val.count; ++i) {
    const femu_json_val_t *arg = &args->u.array_val.items[i];
    const char *error = fs_pipeline_value_problem(arg, action == 2U, where, action == 3U, arena, oom, strict);
    if (error || *oom) return error;
  }
  return NULL;
}

static const char *fs_pipeline_options_problem(const femu_json_val_t *object, femu_arena_t *arena, bool *oom, bool strict) {
  const femu_json_val_t *options = fs_pipeline_member(object, "options", NULL);
  if (femu_operand_container(true, options != NULL, options && options->kind == FEMU_JSON_OBJECT, false, false, 0U) != 2U) return NULL;
  for (size_t i = 0U; i < options->u.object_val.count; ++i) {
    const char *error = fs_pipeline_value_problem(options->u.object_val.members[i].value, false, false, false, arena, oom, strict);
    if (error || *oom) return error;
  }
  return NULL;
}

/* The JSON parser sorts object keys in the same UTF-8 order as stage validation.
 * Structured index_mode has a production-specific refusal. */
static const femu_json_member_t *fs_pipeline_bad_option(const femu_json_val_t *options) {
  if (!options || options->kind != FEMU_JSON_OBJECT) return NULL;
  return options->u.object_val.count ? options->u.object_val.members : NULL;
}

typedef struct { const char *name; size_t count; const char *signature; bool emulator; } fs_stage_t;

static const fs_stage_t kStages[] = {
    {"let", 1, NULL, true}, {"select", 1, NULL, true}, {"limit", 1, NULL, true}, {"offset", 1, NULL, true},
    {"where", 1, NULL, true}, {"add_fields", 1, NULL, true},
    {"remove_fields", 1, "remove_fields(fields: FieldReference*)", false},
    {"aggregate", 2, "aggregate(accumulators: Map[FieldPath, Expr], groups: Map[FieldPath, Expr])", true},
    {"distinct", 1, "distinct(fields: Map[FieldPath, Expr])", true},
    {"unnest", 2, "unnest(field: Expr, alias: FieldReference, index_field: FieldReference?)", false},
    {"replace_with", 1, NULL, false}, {"sample", 2, "sample(size: int64 | double, mode: SampleMode)", false},
    {"union", 1, "union(other: Pipeline)", false}, {"find_nearest", 3, NULL, false}, {"search", 0, NULL, true}
};
static const fs_stage_t *fs_stage_lookup(femu_slice_t name) {
  for (size_t i = sizeof(kStages) / sizeof(*kStages); i; --i)
    if (femu_svc_same(name.ptr, name.len, (const uint8_t *)kStages[i-1].name, strlen(kStages[i-1].name))) return &kStages[i-1];
  return NULL;
}

const femu_json_val_t *femu_pipeline_get(const femu_json_val_t *object, const char *key) {
  const femu_json_val_t *v = fs_jget(object, key);
  uint32_t action = femu_operand_member(v != NULL, v && v->kind == FEMU_JSON_NULL,
                                         (!v || v->kind == FEMU_JSON_NULL) && !strcmp(key, "nullValue"));
  if (action == 1U) return v;
  for (size_t i = kTcValue.count; i; --i) {
    const fs_tc_field_t *field = &kTcValue.fields[i-1];
    if (!strcmp(field->json, key)) {
      if (action == 2U) return fs_jget(object, field->proto);
      return fs_pipeline_member(object, key, field->proto);
    }
  }
  return v;
}

static femu_slice_t fs_pipeline_echo(femu_slice_t input, uint8_t text[1027]) {
  bool cut;
  size_t n = femu_fs_echo_len(input.ptr, input.len, &cut);
  if (!cut) return input;
  size_t written = femu_operand_ellipsis(input.ptr, n, text);
  return femu_slice_from_bytes(text, written);
}

const char *femu_pipeline_suffix(femu_arena_t *arena, const char *prefix, femu_slice_t suffix) {
  uint8_t text[1027];
  suffix = fs_pipeline_echo(suffix, text);
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128);
  (void)sbuf_puts(&buf, prefix);
  for (size_t i = 0; i < suffix.len; ++i) {
    uint8_t ch = suffix.ptr[i];
    if (femu_fs_fp_control_at(suffix.ptr, suffix.len, i)) {
      if (ch == 0xc2U) ch = suffix.ptr[++i];
      char escape[7];
      snprintf(escape, sizeof(escape), "\\u%04x", ch);
      (void)sbuf_puts(&buf, escape);
    } else (void)sbuf_put_byte(&buf, ch);
  }
  (void)sbuf_put_byte(&buf, 0);
  femu_slice_t result;
  return sbuf_finish_arena(&buf, &result) ? (const char *)result.ptr : NULL;
}

static bool fs_pipeline_option_refusal(femu_services_t *svc, femu_arena_t *arena, const femu_json_member_t *bad,
    const femu_json_val_t *stage_name, bool grpc, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  svc_buf_t message;
  sbuf_init(&message, arena, 128U);
  uint32_t refusal = 0U;
  uint8_t echo[1027];
  if (stage_name) {
    femu_slice_t stage = stage_name->u.str_val;
    const fs_stage_t *spec = fs_stage_lookup(stage);
    bool unsupported = spec ? !spec->emulator : femu_slice_eq(stage, femu_slice_from_cstr("sort"));
    refusal = femu_pipeline_stage_option_refusal(svc->profile.kind == FEMU_PROFILE_STRICT, unsupported);
    (void)sbuf_puts(&message, refusal == 1U ? "pipeline stage " : "stage ");
    fs_put_rust_debug_str(&message, stage);
    if (refusal == 1U) {
      (void)sbuf_puts(&message, " is unsupported locally");
    } else {
      (void)sbuf_puts(&message, ": option ");
      fs_put_rust_debug_str(&message, fs_pipeline_echo(bad->key, echo));
      (void)sbuf_puts(&message, ": no such option");
    }
  } else {
    const femu_json_val_t *text = fs_pipeline_member(bad->value, "stringValue", "string_value");
    if (femu_pipeline_index_mode(fs_stage_is(bad->key, "index_mode"), text && text->kind == FEMU_JSON_STRING))
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("Unsupported option: index_mode"), (femu_slice_t){0}, false, status, reason, ct, out);
    (void)sbuf_puts(&message, "pipeline option ");
    fs_put_rust_debug_str(&message, fs_pipeline_echo(bad->key, echo));
    (void)sbuf_puts(&message, " is not one of index_mode (a string)");
  }
  femu_slice_t text;
  if (!sbuf_finish_arena(&message, &text))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  if (!stage_name)
    return fs_pipeline_invalid(svc, arena, text, femu_slice_from_cstr(""), true, status, reason, ct, out);
  if (grpc && refusal == 2U) refusal = 0U;
  return fs_pipeline_error(svc, arena, text, femu_slice_from_cstr(""), refusal != 0U,
                           refusal == 2U ? "; this text is not observed locally" : NULL, status, reason, ct, out);
}

static const char *fs_stage_kind(const femu_json_val_t *arg, bool proto) {
  static const struct { const char *key, *label, *wire; } types[] = {
    {"nullValue", "null", "NULL"}, {"booleanValue", "a boolean", "BOOLEAN"},
    {"integerValue", "an integer", "INTEGER"}, {"doubleValue", "a double", "DOUBLE"},
    {"stringValue", "a string", "STRING"}, {"bytesValue", "bytes", "BYTES"},
    {"timestampValue", "a timestamp", "TIMESTAMP"}, {"referenceValue", "a reference", "REFERENCE"},
    {"geoPointValue", "a geo point", "GEO_POINT"}, {"mapValue", "a map", "MAP"},
    {"arrayValue", "an array", "ARRAY"}, {"fieldReferenceValue", "a field reference", "FIELD_REFERENCE"},
    {"variableReferenceValue", "a variable reference", "VARIABLE_REFERENCE"},
    {"functionValue", "a function", "FUNCTION"}, {"pipelineValue", "a pipeline", "PIPELINE"}
  };
  const char *wire = "UNSET", *label = "null";
  for (size_t n = sizeof(types) / sizeof(*types); n; --n) {
    if (!femu_pipeline_get(arg, types[n-1].key)) continue;
    wire = types[n-1].wire;
    label = types[n-1].label;
    break;
  }
  return proto ? wire : label;
}

/* Whether `step` is a limit of another type, in a request recorded with that refusal. It precedes every other check of
 * the stages; the others are answered in stage order. */
static bool fs_limit_type_recorded(const femu_json_val_t *step, const femu_json_val_t *root, bool grpc, char message[128]) {
  const femu_json_val_t *name = fs_jget(step, "name"), *args = fs_pipeline_member(step, "args", NULL);
  bool limit = name && name->kind == FEMU_JSON_STRING && fs_stage_is(name->u.str_val, "limit");
  bool array = args && args->kind == FEMU_JSON_ARRAY;
  size_t count = array ? args->u.array_val.count : 0U;
  bool integer = limit && count == 1U && fs_value_payload(args->u.array_val.items, "integerValue");
  if (!femu_stage_limit(limit, array, count, integer)) return false;
  snprintf(message, 128U, "Expected limit to be INTEGER_VALUE, but was %s_VALUE.", fs_stage_kind(args->u.array_val.items, true));
  return fs_shape_recorded(root, message, grpc);
}

/* Signature errors precede registry checks. Only recorded diagnostics carry a 400 in strict mode. */
static bool fs_stage_problem(femu_services_t *svc, femu_arena_t *arena, const femu_json_val_t *step,
    bool signature, size_t stage_count, const femu_json_val_t *root, bool grpc, uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  /* An explicit null is an absent field (proto3 JSON). */
  const femu_json_val_t *name = fs_jget(step, "name"), *args = fs_pipeline_member(step, "args", NULL);
  const femu_json_val_t *opts = fs_pipeline_member(step, "options", NULL);
  if (!femu_stage_inputs(name != NULL, name && name->kind == FEMU_JSON_STRING, args != NULL, args && args->kind == FEMU_JSON_ARRAY)) return false;
  char message[128];
  if (signature && fs_limit_type_recorded(step, root, grpc, message))
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), false, status, reason, ct, out);
  const fs_stage_t *spec = fs_stage_lookup(name->u.str_val);
  if (!spec || (signature && !spec->signature)) return false;
  const char *op = spec->name;
  bool plain = !opts || (opts->kind == FEMU_JSON_OBJECT && !opts->u.object_val.count);
  /* The recordings spell both members out: a request with a null is not one of them. */
  bool spelled = args == fs_jget(step, "args") && opts == fs_jget(step, "options");
  bool recorded_shape = femu_stage_recording(stage_count, plain, spelled);
  size_t n = args ? args->u.array_val.count : 0, count = spec->count;
  const femu_json_val_t *a = n ? args->u.array_val.items : NULL;
  bool remove = !strcmp(op, "remove_fields"), replace = !strcmp(op, "replace_with");
  bool nearest = !strcmp(op, "find_nearest"), unnest = !strcmp(op, "unnest"), search = !strcmp(op, "search");
  char msg[384] = {0};
  femu_slice_t empty = femu_slice_from_cstr("");
  if (femu_stage_wrong_count(signature, spec->signature != NULL, n, count, remove, replace)) {
    if (spec->signature) {
      const char *range = remove ? "[1..+∞)" : count == 1 ? "[1..1]" : "[2..2]";
      snprintf(msg, sizeof(msg), "Stage '%s' takes %s argument(s), received %zu.", spec->signature, range, n);
      bool sample = !strcmp(op, "sample");
      bool integer = sample && n && femu_pipeline_get(a, "integerValue");
      bool modes = integer && n == 3U && femu_pipeline_get(a + 1, "stringValue") && femu_pipeline_get(a + 2, "stringValue");
      bool recorded = recorded_shape && femu_stage_wrong_sample(n, count, sample, integer, modes);
      if (!recorded || !strcmp(op, "aggregate") || !strcmp(op, "distinct"))
        recorded = fs_shape_recorded(root, msg, grpc);
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(msg), empty, !grpc && !recorded, status, reason, ct, out);
    }
    snprintf(msg, sizeof(msg), "stage \"%s\" takes %s argument(s), got %zu", op,
             replace ? "1..=2" : nearest ? "3" : search ? "0" : "1", n);
  } else {
    if (signature && !strcmp(op, "sample")) {
      const char *detail = NULL;
      femu_pipeline_env_t env = {.arena = arena, .detail = &detail, .literal = fs_pipeline_literal};
      femu_value_t size;
      femu_svc_err_t err = femu_pipeline_sample_args(&env, args, &size);
      if (detail) {
        /* The sample corpus records numeric ranges, string sizes and integer mode errors. */
        const femu_json_val_t *mode = femu_pipeline_get(a + 1, "stringValue");
        bool known_mode = mode && mode->kind == FEMU_JSON_STRING &&
            (fs_stage_is(mode->u.str_val, "documents") || fs_stage_is(mode->u.str_val, "percent"));
        bool integer = femu_pipeline_get(a, "integerValue") != NULL;
        bool recorded = femu_stage_sample_shape(integer, mode != NULL, integer && !mode && femu_pipeline_get(a + 1, "integerValue"),
            known_mode, !integer && known_mode && (femu_pipeline_get(a, "doubleValue") || femu_pipeline_get(a, "stringValue")));
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(detail), empty, !grpc && (!recorded_shape || !recorded), status, reason, ct, out);
      }
      if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
    }
    bool check_args = femu_stage_validate_arguments(signature, spec->signature != NULL, unnest);
    for (size_t j = 0; check_args && j < n; ++j) {
      const femu_json_val_t *v = a + j, *s = femu_pipeline_get(v, "stringValue");
      femu_slice_t text = s && s->kind == FEMU_JSON_STRING ? s->u.str_val : empty;
      const char *expected = NULL, *proto = NULL;
      char field[64];
      if (remove && !femu_pipeline_get(v, "fieldReferenceValue")) {
        snprintf(field, sizeof(field), "fields[%zu] to be FIELD_REFERENCE_VALUE", j);
        proto = field;
      } else if (!strcmp(op, "aggregate") && !femu_pipeline_get(v, "mapValue"))
        proto = j ? "groups to be MAP_VALUE" : "accumulators to be MAP_VALUE";
      else if (!strcmp(op, "distinct") && !femu_pipeline_get(v, "mapValue")) proto = "fields to be MAP_VALUE";
      else if (!strcmp(op, "union") && !femu_pipeline_get(v, "pipelineValue")) proto = "other to be PIPELINE_VALUE";
      else if ((!strcmp(op, "add_fields") || !strcmp(op, "select") || !strcmp(op, "let"))) {
        const femu_json_val_t *map = femu_pipeline_get(v, "mapValue"), *fields = fs_jget(map, "fields");
        const femu_json_val_t *wrong = map ? NULL : v;
        for (size_t k = 0; !wrong && fields && fields->kind == FEMU_JSON_OBJECT && k < fields->u.object_val.count; ++k)
          if (femu_pipeline_get(fields->u.object_val.members[k].value, "pipelineValue")) wrong = fields->u.object_val.members[k].value;
        if (wrong) {
          expected = "a map of aliases to expressions";
          v = wrong;
        }
      }
      else if (nearest) {
        bool measure = j == 2U && (fs_stage_is(text, "cosine") || fs_stage_is(text, "euclidean") || fs_stage_is(text, "dot_product"));
        uint32_t problem = femu_stage_nearest(j, !j && femu_pipeline_get(v, "fieldReferenceValue"), !j && femu_pipeline_get(v, "functionValue"),
            j == 1U && femu_pipeline_get(v, "mapValue"), j == 1U && femu_pipeline_get(v, "arrayValue"), measure);
        if (problem == 1U) expected = "a vector field";
        if (problem == 2U) expected = "a vector value";
        if (problem == 3U) expected = "a distance measure (euclidean, cosine, dot_product)";
      } else if (unnest && j && !s && !femu_pipeline_get(v, "fieldReferenceValue")) expected = "an alias";
      else if (replace && j && femu_stage_mode(replace, j, fs_stage_is(text, "full_replace"), fs_stage_is(text, "merge_prefer_nest"),
               fs_stage_is(text, "merge_prefer_parent"), fs_stage_is(text, "merge_overwrite_existing"), fs_stage_is(text, "merge_keep_existing")))
        expected = "a replace mode (full_replace, merge_prefer_nest, merge_prefer_parent)";
      else {
        uint32_t problem = femu_stage_pipeline_arg(j, !j && femu_pipeline_get(v, "pipelineValue"), unnest, replace, !strcmp(op, "where"));
        if (problem) expected = problem == 1U ? "an array expression" : problem == 2U ? "a map expression" : "a boolean expression";
      }
      if (proto) {
        snprintf(msg, sizeof(msg), "Expected %s, but was %s_VALUE.", proto, fs_stage_kind(v, true));
        bool integer = femu_pipeline_get(v, "integerValue") != NULL;
        bool recorded = femu_stage_recorded_type(remove, n, integer, remove && s != NULL,
                                                 remove && n == 1U && femu_pipeline_get(v, "functionValue"), recorded_shape);
        if (!strcmp(op, "aggregate") || !strcmp(op, "distinct"))
          recorded = fs_shape_recorded(root, msg, grpc);
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(msg), empty, !grpc && !recorded, status, reason, ct, out);
      }
      if (expected) {
        snprintf(msg, sizeof(msg), "stage \"%s\": argument %zu must be %s, got %s", op, j, expected, fs_stage_kind(v, false));
        break;
      }
    }
    if (signature || (search && (femu_pipeline_search_kinds(step, 0) & SEARCH_GEO))) return false;
    if (!*msg && opts && opts->kind == FEMU_JSON_OBJECT) {
      for (size_t j = 0; j < opts->u.object_val.count; ++j) {
        const femu_json_member_t *entry = opts->u.object_val.members + j;
        femu_slice_t key = entry->key;
        const femu_json_val_t *v = entry->value, *num = femu_pipeline_get(v, "integerValue");
        int64_t amount = 0;
        bool numeric = num && (num->kind == FEMU_JSON_INT64 ? (amount = num->u.int64_val, true) :
            num->kind == FEMU_JSON_STRING && fs_rust_parse_int(num->u.str_val, true, &amount));
        if (nearest && fs_stage_is(key, "limit")) {
          if (femu_stage_quantity(true, numeric, amount)) continue;
          strcpy(msg, "stage \"find_nearest\": option \"limit\": must be a positive integer");
        } else if ((nearest && fs_stage_is(key, "distance_field")) || (unnest && fs_stage_is(key, "index_field"))) {
          const femu_json_val_t *field = femu_pipeline_get(v, "fieldReferenceValue");
          if ((nearest && field && field->kind == FEMU_JSON_STRING) ||
              (unnest && (field || femu_pipeline_get(v, "stringValue")))) continue;
          snprintf(msg, sizeof(msg), "stage \"%s\": option \"%s\": must be a field name", op, nearest ? "distance_field" : "index_field");
        } else if (search) {
          const char *expected = NULL;
          uint32_t kind = femu_stage_search_key(fs_stage_is(key, "query"),
              fs_stage_is(key, "offset") || fs_stage_is(key, "limit") || fs_stage_is(key, "retrieval_depth"),
              fs_stage_is(key, "sort"), fs_stage_is(key, "select") || fs_stage_is(key, "add_fields"),
              fs_stage_is(key, "language_code") || fs_stage_is(key, "query_enhancement"));
          if (kind == 1U) {
            if (!femu_pipeline_get(v, "pipelineValue")) continue;
            expected = "an expression";
          } else if (kind == 2U) {
            if (femu_stage_quantity(false, numeric, amount)) continue;
            expected = "a nonnegative integer";
          } else if (kind == 3U) {
            if (femu_pipeline_get(v, "arrayValue")) continue;
            expected = "an ordering array";
          } else if (kind == 4U) {
            if (femu_pipeline_get(v, "mapValue")) continue;
            expected = "an alias map";
          } else if (kind == 5U) {
            if (femu_pipeline_get(v, "stringValue")) continue;
            expected = "a string";
          } else return fs_pipeline_option_refusal(svc, arena, entry, name, grpc, status, reason, ct, out);
          femu_format_bounded(msg, sizeof(msg), "stage \"search\": option \"%.*s\": must be %s", (int)key.len, key.ptr, expected);
        } else return fs_pipeline_option_refusal(svc, arena, entry, name, grpc, status, reason, ct, out);
        break;
      }
    }
  }
  if (!*msg) return false;
  uint32_t refusal = femu_pipeline_stage_option_refusal(svc->profile.kind == FEMU_PROFILE_STRICT, !spec->emulator);
  if (grpc && refusal == 2U) refusal = 0U;
  if (refusal == 1U) snprintf(msg, sizeof(msg), "pipeline stage \"%s\" is unsupported locally", op);
  return fs_pipeline_error(svc, arena, femu_slice_from_cstr(msg), empty, refusal != 0U,
      refusal == 2U ? "; this text is not observed locally" : NULL, status, reason, ct, out);
}


/* The schema accepts exactly the native booleans and their lowercase JSON strings. */
static bool fs_pipeline_commit_enabled(const femu_json_val_t *value) {
  bool boolean = value && value->kind == FEMU_JSON_BOOL;
  bool string = value && value->kind == FEMU_JSON_STRING;
  return femu_stage_commit(boolean, boolean && value->u.bool_val, string, string && fs_stage_is(value->u.str_val, "true"));
}

static bool parse_database_resource_name(femu_slice_t db_res, femu_slice_t *out_proj, femu_slice_t *out_db);

static const char kPipelineEmptyEmulator[] = "a pipeline needs at least an input stage";
static const char kPipelineEmptyStrict[] = "a pipeline needs at least an input stage; this text is not observed locally";

typedef struct {
  uint8_t minted[FEMU_TX_TOKEN_BYTES];
  femu_slice_t token;
  femu_tx_entry_t *entry;
  bool owned;
  bool commit;
  fs_write_op_t *ops;
  size_t count;
  femu_svc_err_t row_error;
} fs_pipeline_tx_t;

/* Acquire only after the full pipeline has been validated. Keep the raw token until the response is complete. */
static femu_svc_err_t fs_pipeline_acquire(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    const femu_json_val_t *existing, const femu_json_val_t *options, bool admin, femu_i128_t now,
    femu_arena_t *arena, fs_pipeline_tx_t *tx, const femu_cow_btree_t **view, femu_i128_t *instant) {
  uint32_t selector = femu_fs_selector_case(existing != NULL, options != NULL, false);
  if (selector == 4U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (selector == FS_READ_TRANSACTION) {
    if (existing->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    femu_svc_err_t err = fs_decode_rest_transaction(svc, existing->u.str_val, arena, &tx->token, "transaction");
    if (err != FEMU_SVC_OK) return err;
  } else {
    parsed_tx_opts_t opts;
    if (!parse_json_tx_options(svc, options, true, arena, &opts)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    femu_svc_err_t err = tx_begin(svc, admin, opts.mode_read_only, proj, db, opts.concurrency_mode, opts.is_read_only,
                                  opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tx->minted);
    if (err != FEMU_SVC_OK) return err;
    tx->owned = true;
    tx->token = femu_slice_from_bytes(tx->minted, sizeof(tx->minted));
  }
  femu_svc_err_t err = tx_touch_for_read(svc, proj, db, tx->token, now, &tx->entry, view, instant);
  if (err == FEMU_SVC_ERR_ABORTED) return fs_record_error(svc, err, kFsTxGone);
  return err;
}

static femu_svc_err_t fs_pg_acquire(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    const fs_pg_input_t *input, bool admin, femu_i128_t now, fs_pipeline_tx_t *tx,
    const femu_cow_btree_t **view, femu_i128_t *instant);

static femu_svc_err_t fs_pipeline_order_rows(const femu_pipeline_env_t *env, femu_fs_doc_t *docs,
    size_t count, const fs_pipeline_order_t *orders, size_t width, const femu_json_val_t *selection) {
  if (!count) return FEMU_SVC_OK;
  femu_arena_t *arena = env->arena;
  if (!femu_stage_sort_fit(count, width, SIZE_MAX, sizeof(fs_pipeline_sort_item_t), sizeof(femu_slice_t))) return FEMU_SVC_ERR_OOM;
  fs_pipeline_sort_item_t *items = fs_fail_allocation(6) ? NULL : femu_arena_calloc(arena, count, sizeof(*items));
  if (!items) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0; i < count; ++i) {
    if (selection) {
      femu_svc_err_t err = fs_pipeline_project(&docs[i], selection, arena);
      if (err != FEMU_SVC_OK) return err;
    }
    items[i].doc = docs[i];
    items[i].ordinal = i;
    items[i].orders = orders;
    items[i].width = width;
    items[i].keys = fs_fail_allocation(7) ? NULL : femu_arena_calloc(arena, width, sizeof(*items[i].keys));
    if (!items[i].keys) return FEMU_SVC_ERR_OOM;
    for (size_t k = 0; k < width; ++k) {
      femu_value_t value;
      femu_svc_err_t err = femu_pipeline_sort_value(env, &docs[i], orders[k].expression, &value);
      if (err != FEMU_SVC_OK) return err;
      /* Reference keys encode each path component separately, including across a union. */
      err = femu_pipeline_value_key(env, &value, &items[i].keys[k]);
      if (err != FEMU_SVC_OK) return err;
    }
  }
  qsort(items, count, sizeof(*items), fs_pipeline_sort_cmp);
  for (size_t i = 0; i < count; ++i) docs[i] = items[i].doc;
  return FEMU_SVC_OK;
}

const char *femu_pipeline_kind_name(femu_val_kind_t kind) {
  static const char *const types[] = {
    "NULL", "BOOLEAN", "LONG", "DOUBLE", "TIMESTAMP", "STRING", "BYTES",
    "REFERENCE", "GEO_POINT", "ARRAY", "VECTOR", "MAP"
  };
  return types[kind];
}

femu_svc_err_t femu_pipeline_wrong_type(const femu_pipeline_env_t *env, const char *name, const char *expected, femu_val_kind_t kind) {
  const char *text = fs_fail_allocation(11) ? NULL :
      fs_fmt(env->arena, "The function %s(...) requires `%s` but got `%s`.", name, expected, femu_pipeline_kind_name(kind));
  uint32_t output = femu_operand_wrong_output(text != NULL, env->wrong_type != NULL, env->detail != NULL);
  if (!output) return FEMU_SVC_ERR_OOM;
  if (output & 2U) *env->wrong_type = femu_slice_from_cstr(name);
  if (output & 4U) *env->detail = text;
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

/* Zero denotes a name absent from the reference function registry. */
static size_t fs_function_index(femu_slice_t op) {
  size_t n = sizeof(fs_pipeline_functions)/sizeof(*fs_pipeline_functions);
  while (n) {
    const char *name = fs_pipeline_functions[n-1].name;
    if (femu_svc_same(op.ptr, op.len, (const uint8_t *)name, strlen(name))) break;
    --n;
  }
  return n;
}

static femu_svc_err_t fs_function_refusal(femu_arena_t *arena, femu_slice_t op, bool options, femu_slice_t *message) {
  if (fs_fail_allocation(9)) return FEMU_SVC_ERR_OOM;
  svc_buf_t text;
  sbuf_init(&text, arena, 128);
  (void)sbuf_puts(&text, "function ");
  fs_put_rust_debug_str(&text, op);
  (void)sbuf_puts(&text, options ? " options are not observed locally" : " is unsupported locally");
  return sbuf_finish_arena(&text, message) ? FEMU_SVC_ERR_UNIMPLEMENTED : FEMU_SVC_ERR_OOM;
}

femu_svc_err_t femu_pipeline_unknown_function(const femu_pipeline_env_t *env, femu_slice_t op) {
  if (fs_function_index(op)) return FEMU_SVC_ERR_UNIMPLEMENTED;
  femu_slice_t message = {0};
  femu_svc_err_t err = fs_function_refusal(env->arena, op, false, &message);
  if (err == FEMU_SVC_ERR_UNIMPLEMENTED) *env->detail = (const char *)message.ptr;
  return err;
}

typedef struct fs_alias_scope {
  const struct fs_alias_scope *outer;
  femu_slice_t name;
} fs_alias_scope_t;

/* Search options have a separate expression checker. Preserve recorded arity errors. */
#define FEMU_GEO_PLACEMENT "The 'geo_distance' function can only be used in the search(...) stage."
static femu_svc_err_t fs_check_function_arity(const fs_function_spec_t *spec, femu_slice_t op,
    size_t argc, bool strict, bool exact, femu_arena_t *arena, femu_slice_t *message) {
  if ((strict || exact) && argc == 2 && fs_stage_is(op, "geo_distance")) {
    *message = femu_slice_from_cstr(FEMU_GEO_PLACEMENT);
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint32_t problem = femu_fs_arity_problem(argc, spec->low, spec->high, fs_stage_is(op, "array_reverse"),
                                           fs_stage_is(op, "map"), fs_stage_is(op, "map_set"));
  if (problem == 1U) {
    if (!strict) return fs_function_refusal(arena, op, false, message);
    *message = femu_slice_from_cstr("An internal error occurred.");
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  const char *error = NULL;
  if (problem == 2U) {
    uint32_t format = femu_operand_arity_format(*spec->options != 0, spec->low, spec->high, *spec->signature != 0);
    if (format == 1U)
      error = fs_fmt(arena, "The function '%s' does not accept %zu argument(s). Valid options are:%s",
                     spec->name, argc, spec->options);
    else if (format == 2U)
      error = fs_fmt(arena, "function \"%s\" takes %u to %u argument(s), got %zu argument(s)",
                     spec->name, spec->low, spec->high, argc);
    else if (format == 3U)
      error = fs_fmt(arena, "function \"%s\" takes %u argument(s), got %zu argument(s)", spec->name, spec->low, argc);
    else {
      char range[40];
      if (spec->high == UINT32_MAX) snprintf(range, sizeof(range), "[%u..+∞)", spec->low);
      else snprintf(range, sizeof(range), "[%u..%u]", spec->low, spec->high);
      error = fs_fail_allocation(10) ? NULL : fs_fmt(arena, "The function '%s' takes %s argument(s), but %zu %s provided.",
          spec->signature, range, argc, argc == 1 ? "was" : "were");
    }
  } else if (problem == 3U)
    error = "'map' function must have an even number of arguments";
  else if (problem == 4U)
    error = "'map_set' function must have an odd number of arguments";
  else return FEMU_SVC_OK;
  if (!error) return FEMU_SVC_ERR_OOM;
  *message = femu_slice_from_cstr(error);
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

/* A literal container never introduces another operand, even inside a function. */
typedef struct {
  const fs_alias_scope_t *variables;
  struct fs_check *pipeline;
  bool answered, destination;
  bool strict, grpc, predicate, defer_constant, production_exact;
  unsigned value_depth;
  femu_slice_t wrong_type;
} fs_operand_check_t;

enum { FS_OPERAND_LIMIT = sizeof("The argument ") - 1 + 8192 + 2 };
_Static_assert(FS_OPERAND_LIMIT == 8207, "The operand bound must agree with femu_operand_amount and femu_operand_start.");

static bool fs_operand_slice(svc_buf_t *buf, femu_slice_t text) {
  if (buf->len > FS_OPERAND_LIMIT) return true;
  return sbuf_put(buf, text.ptr, femu_operand_amount(buf->len, text.len));
}

/* Diagnostic text is built from byte slices so even embedded NULs survive JSON quoting. It stops at FS_OPERAND_LIMIT,
   so an operand of an unobserved form behind it is not looked for: the call is refused with the same status. */
static bool fs_operand_text(svc_buf_t *buf, const femu_json_val_t *arg, femu_arena_t *arena, unsigned depth, bool grpc, bool *oom) {
  uint32_t action = femu_operand_start(buf->len, depth);
  if (action) return action == 1U;
  const femu_json_val_t *s = fs_value_payload(arg, "stringValue");
  if (s && s->kind == FEMU_JSON_STRING)
    return sbuf_put_byte(buf, '"') && fs_operand_slice(buf, s->u.str_val) && sbuf_put_byte(buf, '"');
  const femu_json_val_t *field = fs_value_payload(arg, "fieldReferenceValue");
  if (field && field->kind == FEMU_JSON_STRING) return fs_operand_slice(buf, field->u.str_val);
  const femu_json_val_t *map = fs_value_payload(arg, "mapValue"), *array = fs_value_payload(arg, "arrayValue");
  const femu_json_val_t *fn = fs_value_payload(arg, "functionValue");
  if (map || array || fn) {
    const femu_json_val_t *items = map ? fs_jget(map, "fields") : array ? fs_jget(array, "values") : fs_jget(fn, "args");
    /* Protobuf maps with multiple entries have no stable request order. */
    bool object = items && items->kind == FEMU_JSON_OBJECT;
    if (femu_operand_container(map != NULL, items != NULL, object, items && items->kind == FEMU_JSON_ARRAY, grpc,
                               object ? items->u.object_val.count : 0U) == 1U) return false;
    if (fn) {
      const femu_json_val_t *name = fs_jget(fn, "name");
      if (!name || name->kind != FEMU_JSON_STRING || !fs_operand_slice(buf, name->u.str_val)) return false;
    }
    if (!sbuf_put_byte(buf, map ? '{' : array ? '[' : '(')) return false;
    size_t count = !items ? 0 : map ? items->u.object_val.count : items->u.array_val.count;
    for (size_t i = 0; i < count; ++i) {
      if (buf->len > FS_OPERAND_LIMIT) return true;
      if (i && !sbuf_puts(buf, ", ")) return false;
      const femu_json_member_t *member = map ? &items->u.object_val.members[i] : NULL;
      if (member && (!fs_operand_slice(buf, member->key) || !sbuf_put_byte(buf, '='))) return false;
      if (!fs_operand_text(buf, member ? member->value : &items->u.array_val.items[i], arena, depth + 1, grpc, oom)) return false;
    }
    return sbuf_put_byte(buf, map ? '}' : array ? ']' : ')');
  }
  femu_value_t value;
  if (!fs_pipeline_literal(arg, arena, &value, oom)) return false;
  if (value.kind == FEMU_VAL_NULL) return sbuf_puts(buf, "null");
  if (value.kind == FEMU_VAL_BOOL) return sbuf_puts(buf, value.u.bool_val ? "true" : "false");
  char text[64];
  if (value.kind == FEMU_VAL_INT64) {
    snprintf(text, sizeof(text), "%lldL", (long long)value.u.int64_val);
    return sbuf_puts(buf, text);
  }
  if (value.kind != FEMU_VAL_DOUBLE) return false;
  double d = value.u.double_val;
  if (!femu_operand_number(isfinite(d), d != 0.0, fabs(d) < 0.001, fabs(d) >= 1e7)) return false;
  size_t len = femu_rtdb_java_double(d == 0 ? 0 : d, text);
  return len && sbuf_put(buf, text, len) && sbuf_put_byte(buf, 'D');
}

static femu_svc_err_t fs_require_reference(const femu_json_val_t *arg, const char *name, const fs_operand_check_t *check,
    femu_arena_t *arena, femu_slice_t *message) {
  svc_buf_t buf;
  sbuf_init(&buf, arena, 128);
  bool oom = false;
  (void)sbuf_puts(&buf, "The argument ");
  if (fs_operand_text(&buf, arg, arena, 0, check->grpc, &oom)) {
    if (buf.len > FS_OPERAND_LIMIT) {
      bool quoted = fs_value_payload(arg, "stringValue") != NULL;
      buf.len = femu_operand_cut(buf.buf, FS_OPERAND_LIMIT - (quoted ? 1U : 0U));
      (void)sbuf_puts(&buf, quoted ? "...\"" : "...");
    }
    (void)sbuf_puts(&buf, " for function '");
  } else {
    femu_slice_t unused;
    uint32_t fallback = femu_operand_fallback(oom, !oom && sbuf_finish_arena(&buf, &unused), check->strict);
    if (fallback == 1U) return FEMU_SVC_ERR_OOM;
    if (fallback == 2U) {
      *message = femu_slice_from_cstr("this operand of exists or is_absent is not observed locally");
      return FEMU_SVC_ERR_UNIMPLEMENTED;
    }
    sbuf_init(&buf, arena, 128);
    (void)sbuf_puts(&buf, "The argument of function '");
  }
  (void)sbuf_puts(&buf, name);
  (void)sbuf_puts(&buf, "' is required to be a constant field reference.");
  return sbuf_finish_arena(&buf, message) ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_ERR_OOM;
}

static femu_svc_err_t fs_check_scalar(const femu_json_val_t *fn, const femu_json_val_t *args, femu_arena_t *arena,
    femu_slice_t *message, fs_operand_check_t *check, const fs_alias_scope_t *scope);

static femu_svc_err_t fs_decode_operand(const femu_json_val_t *expr, femu_arena_t *arena,
    femu_slice_t *message, fs_operand_check_t *check, const fs_alias_scope_t *scope, unsigned depth, bool literal) {
  bool strict = check->strict;
  if (depth > 100U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (depth >= 32U && fs_value_payload(expr, "functionValue")) {
    *message = femu_slice_from_cstr("Expressions can be at most 32 levels deep.");
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (check->value_depth >= 20U && (fs_value_payload(expr, "arrayValue") || fs_value_payload(expr, "mapValue"))) {
    *message = femu_slice_from_cstr("Values can be at most 20 levels deep.");
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  const char *kind = literal ? fs_pipeline_expression_kind(expr) : NULL;
  if (kind) {
    const char *error = fs_fmt(arena, "Value type is not supported: %s", kind);
    if (!error) return FEMU_SVC_ERR_OOM;
    *message = femu_slice_from_cstr(error);
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  const femu_json_val_t *map = fs_jget(fs_value_payload(expr, "mapValue"), "fields");
  const femu_json_val_t *array = fs_jget(fs_value_payload(expr, "arrayValue"), "values");
  size_t count = map && map->kind == FEMU_JSON_OBJECT ? map->u.object_val.count :
      array && array->kind == FEMU_JSON_ARRAY ? array->u.array_val.count : 0;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *child = map ? map->u.object_val.members[i].value : &array->u.array_val.items[i];
    ++check->value_depth;
    femu_svc_err_t err = fs_decode_operand(child, arena, message, check, scope, depth + 1, true);
    --check->value_depth;
    if (err != FEMU_SVC_OK) return err;
  }
  const femu_json_val_t *reference = fs_value_payload(expr, "referenceValue");
  if (reference && reference->kind == FEMU_JSON_STRING && reference->u.str_val.len <= INT_MAX) {
    femu_slice_t path = reference->u.str_val;
    const char *s = path.len ? (const char *)path.ptr : "";
    const char *error = NULL;
    size_t slashes;
    size_t end = femu_pipeline_reference_scan(path.ptr, path.len, &slashes);
    if (path.len < 9U || memcmp(s, "projects/", 9U))
      error = fs_fmt(arena, "Document parent name \"%.*s\" lacks \"projects\" at index 0.", (int)path.len, s);
    else if (end < path.len)
      error = fs_fmt(arena, "Document parent name \"%.*s\" lacks a resource id at index %zu.",
                     (int)path.len, s, (size_t)femu_fs_utf16_units(path.ptr, end));
    else if (slashes >= 5U && slashes % 2U)
      error = fs_fmt(arena, "Document parent name \"%.*s\" lacks \"/\" at index %zu.",
                     (int)path.len, s, (size_t)femu_fs_utf16_units(path.ptr, path.len));
    if (arena->allocation_failed) return FEMU_SVC_ERR_OOM;
    if (error) {
      *message = femu_slice_from_cstr(error);
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  const femu_json_val_t *path = fs_value_payload(expr, "fieldReferenceValue");
  if (path && path->kind == FEMU_JSON_STRING) {
    fs_fp_fault_t fault;
    if ((check->destination || (!fs_stage_is(path->u.str_val, "__create_time__") && !fs_stage_is(path->u.str_val, "__update_time__"))) && !fs_field_path_scan(path->u.str_val, &fault, false)) {
      const char *reason = fault.kind == FS_FP_EMPTY_SEGMENT ?
          fs_fmt(arena, "field path segment %zu is empty", (size_t)fault.segment) :
          fs_rest_mask_fault_message(arena, path->u.str_val, fault);
      if (!reason) return FEMU_SVC_ERR_OOM;
      const char prefix[] = "invalid field path: ";
      if (!strncmp(reason, prefix, sizeof(prefix)-1)) reason += sizeof(prefix)-1;
      *message = femu_slice_from_cstr(reason);
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  const femu_json_val_t *fn = fs_value_payload(expr, "functionValue");
  const femu_json_val_t *var = fs_value_payload(expr, "variableReferenceValue");
  for (const fs_alias_scope_t *a = scope; var && var->kind == FEMU_JSON_STRING && a; a = a->outer)
    if (femu_slice_eq(a->name, var->u.str_val)) return FEMU_SVC_OK;
  if (fs_value_payload(expr, "pipelineValue") || var) {
    *message = femu_slice_from_cstr("variable and pipeline operands are unsupported locally");
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  if (!fn) return FEMU_SVC_OK;
  const femu_json_val_t *name = fs_jget(fn, "name"), *args = fs_jget(fn, "args");
  femu_slice_t op = name && name->kind == FEMU_JSON_STRING ? name->u.str_val : femu_slice_from_cstr("");
  bool array_query = fs_stage_is(op, "array") && args && args->kind == FEMU_JSON_ARRAY &&
                     args->u.array_val.count == 1U && fs_value_payload(args->u.array_val.items, "pipelineValue");
  if (array_query || fs_stage_is(op, "scalar")) return fs_check_scalar(fn, args, arena, message, check, scope);
  size_t n = fs_function_index(op);
  if (!n) {
    if (!check->predicate) return fs_function_refusal(arena, op, false, message);
    *message = femu_slice_from_cstr("where expression is unsupported locally");
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  const femu_json_val_t *options = fs_jget(fn, "options");
  if (strict && options && options->kind == FEMU_JSON_OBJECT && options->u.object_val.count && !fs_stage_is(op, "document_id"))
    return fs_function_refusal(arena, op, true, message);
  size_t argc = args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
  const fs_function_spec_t *spec = &fs_pipeline_functions[n-1];
  femu_svc_err_t arity = fs_check_function_arity(spec, op, argc, strict, check->production_exact, arena, message);
  if (arity != FEMU_SVC_OK) return arity;
  bool exists = argc == 1U && fs_stage_is(op, "exists"), absent = argc == 1U && fs_stage_is(op, "is_absent");
  if (femu_operand_reference(argc, exists, absent, (exists || absent) && fs_value_payload(args->u.array_val.items, "fieldReferenceValue")))
    return fs_require_reference(args->u.array_val.items, spec->name, check, arena, message);
  fs_alias_scope_t aliases[2];
  const fs_alias_scope_t *body = scope;
  bool transform = (argc == 3U || argc == 4U) && fs_stage_is(op, "array_transform");
  size_t bindings = femu_operand_scope(argc, argc == 3U && fs_stage_is(op, "array_filter"), transform);
  if (bindings) {
    for (size_t i = 1; i <= bindings; ++i) {
      const femu_json_val_t *alias = fs_value_payload(&args->u.array_val.items[i], "stringValue");
      bool string = alias && alias->kind == FEMU_JSON_STRING;
      bool field = !string && i == 1U && transform && fs_value_payload(&args->u.array_val.items[i], "fieldReferenceValue");
      uint32_t bad = femu_operand_bad_alias(string, i, transform, field);
      if (bad) {
        if (bad == 1U) {
          *message = femu_slice_from_cstr("The 'element_alias' argument of the 'array_transform' function must be a literal value, found: a property reference");
          return FEMU_SVC_ERR_INVALID_ARGUMENT;
        }
        *message = femu_slice_from_cstr("array callback aliases must be literal strings");
        return FEMU_SVC_ERR_UNIMPLEMENTED;
      }
      aliases[i-1] = (fs_alias_scope_t){body, alias->u.str_val};
      body = &aliases[i-1];
    }
  }
  /* Branches still need syntactic checks. Only the enclosing call may evaluate them. */
  bool deferred = check->defer_constant;
  check->defer_constant = femu_operand_deferred(deferred, body != scope,
      fs_stage_is(op, "if_error") || fs_stage_is(op, "if_null") || fs_stage_is(op, "if_absent"),
      fs_stage_is(op, "switch_on") || fs_stage_is(op, "conditional"), fs_stage_is(op, "coalesce"));
  for (size_t i = 0; i < argc; ++i) {
    femu_svc_err_t err = fs_decode_operand(&args->u.array_val.items[i], arena, message, check,
        i + 1 == argc ? body : scope, depth + 1, false);
    if (err != FEMU_SVC_OK) return err;
  }
  check->defer_constant = deferred;
  if (argc == 2 && fs_stage_is(op, "is_type")) {
    static const char *const names[] = {"null", "array", "boolean", "bytes", "timestamp", "geo_point", "number", "int32", "int64",
        "float64", "decimal128", "map", "reference", "string", "vector", "max_key", "min_key", "object_id", "regex", "bson_timestamp"};
    const femu_json_val_t *type = fs_value_payload(&args->u.array_val.items[1], "stringValue");
    if (type && type->kind == FEMU_JSON_STRING)
      for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (fs_stage_is(type->u.str_val, names[i])) return FEMU_SVC_OK;
    *message = femu_slice_from_cstr("The argument 'type' for function 'is_type' must be a literal of type string from the following list: [null, array, boolean, bytes, timestamp, geo_point, number, int32, int64, float64, decimal128, map, reference, string, vector, max_key, min_key, object_id, regex, bson_timestamp]");
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (strict && !deferred) {
    const char *detail = NULL;
    femu_pipeline_env_t env = {.arena = arena, .literal = fs_pipeline_literal, .assign = fs_pipeline_assign, .lookup = fs_pipeline_lookup,
                               .strict = true, .detail = &detail, .wrong_type = &check->wrong_type};
    femu_svc_err_t err = femu_pipeline_constant_error(&env, expr);
    if (detail) *message = femu_slice_from_cstr(detail);
    return err;
  }
  return FEMU_SVC_OK;
}

/* The keys of every map(...) call of an operand, outer calls first. They are looked at after all else in the stage,
 * so fs_decode_operand has already bounded the depth and refused a variable that no function binds. */
static femu_svc_err_t fs_check_map_keys(const femu_json_val_t *expr, femu_arena_t *arena, femu_slice_t *message) {
  const femu_json_val_t *fn = fs_value_payload(expr, "functionValue");
  const femu_json_val_t *name = fs_jget(fn, "name"), *args = fs_jget(fn, "args");
  size_t argc = args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
  bool map = name && name->kind == FEMU_JSON_STRING && fs_stage_is(name->u.str_val, "map");
  for (size_t i = 0; map && i < argc; i += 2)
    if (fs_pipeline_expression_kind(&args->u.array_val.items[i]) ||
        fs_value_payload(&args->u.array_val.items[i], "variableReferenceValue")) {
      *message = femu_slice_from_cstr("map keys must be constants/literals");
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  for (size_t i = 0; map && i < argc; i += 2) {
    bool oom = false;
    femu_value_t key;
    bool literal = fs_pipeline_literal(&args->u.array_val.items[i], arena, &key, &oom);
    uint32_t action = femu_plan_map_key(literal, oom, literal && key.kind == FEMU_VAL_STRING, literal && key.kind == FEMU_VAL_REFERENCE);
    if (!action) continue;
    if (action == 1U) return FEMU_SVC_ERR_OOM;
    const char *text = fs_fmt(arena, "map key must be of type STRING, given type is %s",
        action == 2U ? "ENTITY_REF" : femu_pipeline_kind_name(key.kind));
    if (!text) return FEMU_SVC_ERR_OOM;
    *message = femu_slice_from_cstr(text);
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  for (size_t i = 0; i < argc; ++i) {
    femu_svc_err_t err = fs_check_map_keys(&args->u.array_val.items[i], arena, message);
    if (err != FEMU_SVC_OK) return err;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_decode_keyed_operand(const femu_json_val_t *expr, femu_arena_t *arena, femu_slice_t *message,
    fs_operand_check_t *check) {
  femu_svc_err_t err = fs_decode_operand(expr, arena, message, check, check->variables, 0, false);
  return err == FEMU_SVC_OK ? fs_check_map_keys(expr, arena, message) : err;
}

static femu_svc_err_t fs_decode_sort(const femu_json_val_t *args, femu_arena_t *arena, bool strict,
    fs_pipeline_order_t **out, femu_slice_t *message, fs_operand_check_t *check) {
  size_t width = args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
  if (!width) {
    *message = femu_slice_from_cstr("Stage 'sort(ordering: Order*)' takes [1..+∞) argument(s), received 0.");
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  fs_pipeline_order_t *orders = fs_fail_allocation(5) ? NULL : femu_arena_calloc(arena, width, sizeof(*orders));
  if (!orders) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0; i < width; ++i) {
    const femu_json_val_t *arg = &args->u.array_val.items[i];
    const femu_json_val_t *map = fs_value_payload(arg, "mapValue");
    const femu_json_val_t *fields = fs_jget(map, "fields");
    const femu_json_val_t *expr = fs_jget(fields, "expression"), *dir = fs_jget(fields, "direction");
    const femu_json_val_t *v = dir ? fs_value_payload(dir, "stringValue") : NULL;
    const char *error;
    uint32_t shape = femu_plan_order_shape(map != NULL, expr != NULL, dir != NULL, v && v->kind == FEMU_JSON_STRING);
    if (shape == 1U) error = fs_fmt(arena, "Expected ordering[%zu] to be MAP_VALUE, but was %s_VALUE.", i, fs_stage_kind(arg, true));
    else if (shape == 2U) error = "Order is missing 'expression' field.";
    else if (shape == 3U) error = "Order is missing 'direction' field.";
    else if (shape == 4U)
      error = fs_fmt(arena, "Expected Order.direction to be STRING_VALUE, but was %s_VALUE.", fs_stage_kind(dir, true));
    else {
      bool descending = fs_stage_is(v->u.str_val, "descending");
      uint32_t direction = femu_plan_direction(descending, fs_stage_is(v->u.str_val, "ascending"), fields->u.object_val.count);
      if (direction == 1U) {
        svc_buf_t text;
        sbuf_init(&text, arena, 128);
        (void)sbuf_puts(&text, "Unsupported direction '");
        (void)sbuf_put(&text, v->u.str_val.ptr, v->u.str_val.len);
        (void)sbuf_puts(&text, "'. Valid options are: [ascending, descending].");
        return sbuf_finish_arena(&text, message) ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_ERR_OOM;
      }
      if (direction == 2U) {
        if (fs_fail_allocation(8)) return FEMU_SVC_ERR_OOM;
        svc_buf_t text;
        sbuf_init(&text, arena, 128);
        (void)sbuf_puts(&text, "Order has unexpected fields: [");
        bool first = true;
        for (size_t j = 0; j < fields->u.object_val.count; ++j) {
          femu_slice_t key = fields->u.object_val.members[j].key;
          if (fs_stage_is(key, "direction") || fs_stage_is(key, "expression")) continue;
          if (!first) (void)sbuf_puts(&text, ", ");
          (void)sbuf_put(&text, key.ptr, key.len);
          first = false;
        }
        (void)sbuf_puts(&text, "].");
        return sbuf_finish_arena(&text, message) ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_ERR_OOM;
      }
      bool oom = false;
      const char *problem = fs_pipeline_value_problem(expr, false, true, false, arena, &oom, strict);
      uint32_t issue = femu_plan_order_problem(oom, problem != NULL, !oom && problem && !strcmp(problem, "unsupported nested pipeline"));
      if (issue == 1U) return FEMU_SVC_ERR_OOM;
      if (issue) {
        *message = femu_slice_from_cstr(problem);
        return issue == 2U ? FEMU_SVC_ERR_UNIMPLEMENTED : FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      femu_svc_err_t err = fs_decode_operand(expr, arena, message, check, check->variables, 0, false);
      if (err != FEMU_SVC_OK) return err;
      orders[i] = (fs_pipeline_order_t){.expression = expr, .descending = descending};
      continue;
    }
    if (!error) return FEMU_SVC_ERR_OOM;
    *message = femu_slice_from_cstr(error);
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  orders->args = args;
  *out = orders;
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_pipeline_order_stage(const femu_pipeline_env_t *env, femu_fs_doc_t *docs,
    size_t count, const femu_json_val_t *args) {
  const fs_pipeline_order_t *prepared = *env->sort_cursor;
  if (!prepared || prepared->args != args) return FEMU_SVC_ERR_UNIMPLEMENTED;
  *env->sort_cursor = prepared->next;
  return fs_pipeline_order_rows(env, docs, count, prepared, args->u.array_val.count, NULL);
}

/* Append the decoded orders. Branches are visited where their union runs, so this is the execution order. */
static femu_svc_err_t fs_prepare_expressions(const femu_json_val_t *step, femu_arena_t *arena, bool strict,
    const fs_pipeline_order_t ***tail, femu_slice_t *message, fs_operand_check_t *check) {
  const femu_json_val_t *name = fs_jget(step, "name"), *args = fs_jget(step, "args");
  if (!name || name->kind != FEMU_JSON_STRING) return FEMU_SVC_OK;
  femu_slice_t op = name->u.str_val;
  check->predicate = fs_stage_is(op, "where");
  size_t count = args && args->kind == FEMU_JSON_ARRAY ? args->u.array_val.count : 0;
  /* Short comparison names such as lte are search-only and have no scalar signature. */
  if (check->predicate && (strict || check->production_exact) && count == 1U &&
      (femu_pipeline_search_kinds(fs_value_payload(args->u.array_val.items, "functionValue"), 1) & SEARCH_GEO)) {
    *message = femu_slice_from_cstr(FEMU_GEO_PLACEMENT);
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  bool sort = fs_stage_is(op, "sort");
  if (femu_plan_sort(sort, args != NULL, args && args->kind == FEMU_JSON_NULL, args && args->kind == FEMU_JSON_ARRAY,
                     count, sort && count && fs_pipeline_empty_options(step, 2U))) {
    fs_pipeline_order_t *orders = NULL;
    femu_svc_err_t err = fs_decode_sort(args, arena, strict, &orders, message, check);
    if (err != FEMU_SVC_OK) return err;
    **tail = orders;
    *tail = &orders->next;
    return FEMU_SVC_OK;
  }
  uint32_t action = femu_plan_inputs(count, check->predicate, fs_stage_is(op, "remove_fields"),
                                     fs_stage_is(op, "unnest"), fs_stage_is(op, "replace_with"));
  if (action == 1U) return fs_decode_keyed_operand(args->u.array_val.items, arena, message, check);
  if (action == 2U) {
    for (size_t i = 0; i < count; ++i) {
      const femu_json_val_t *arg = &args->u.array_val.items[i];
      if (!fs_value_payload(arg, "fieldReferenceValue")) continue;
      femu_svc_err_t err = fs_decode_operand(arg, arena, message, check, check->variables, 0, false);
      if (err != FEMU_SVC_OK) return err;
    }
    return FEMU_SVC_OK;
  }
  uint32_t kind = femu_plan_alias_kind(count, fs_stage_is(op, "aggregate"), fs_stage_is(op, "distinct"),
                                        fs_stage_is(op, "select") || fs_stage_is(op, "add_fields") || fs_stage_is(op, "let") || fs_stage_is(op, "update"));
  if (!kind) return FEMU_SVC_OK;
  bool aggregate = kind == 1U;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *fields = fs_jget(fs_value_payload(&args->u.array_val.items[i], "mapValue"), "fields");
    if (!fields || fields->kind != FEMU_JSON_OBJECT) continue;
    for (size_t j = 0; j < fields->u.object_val.count; ++j) {
      const femu_json_val_t *expr = fields->u.object_val.members[j].value;
      const femu_json_val_t *inputs = aggregate && !i ? fs_jget(fs_value_payload(expr, "functionValue"), "args") : NULL;
      bool array = inputs && inputs->kind == FEMU_JSON_ARRAY;
      size_t width = femu_plan_width(aggregate, i, array, array ? inputs->u.array_val.count : 0U);
      for (size_t k = 0; k < width; ++k) {
        femu_svc_err_t err = fs_decode_operand(inputs ? &inputs->u.array_val.items[k] : expr, arena, message, check, check->variables, 0, false);
        if (err != FEMU_SVC_OK) return err;
      }
    }
    for (size_t j = 0; kind == 3U && j < fields->u.object_val.count; ++j) {
      femu_svc_err_t err = fs_check_map_keys(fields->u.object_val.members[j].value, arena, message);
      if (err != FEMU_SVC_OK) return err;
    }
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_pipeline_assign(femu_value_t *map, femu_slice_t path,
    const femu_value_t *value, femu_arena_t *arena) {
  femu_slice_t parts[FS_PIPELINE_PATH_PARTS];
  if (!fs_assignable_path(path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  size_t depth = 0U;
  bool split = fs_pipeline_split(path, parts, &depth, arena);
  uint32_t action = femu_row_missing(split, depth);
  if (action == 3U) return FEMU_SVC_ERR_OOM;
  if (!action) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (!value && depth > 1U) return femu_pipeline_select_missing(map, path, arena);
  return fs_pipeline_set_path(map, parts, depth, value, arena) ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

typedef struct {
  femu_services_t *svc;
  femu_slice_t proj, db;
  const femu_cow_btree_t *view;
  const femu_cel_auth_t *auth;
  bool admin;
  femu_i128_t now;
  femu_arena_t *arena;
  fs_pipeline_tx_t *tx;
  const char *refusal;
  uint64_t read; /* size of the documents read so far */
  size_t ceiling; /* the arena's own limit while an evaluation has a lower one */
} fs_pipeline_source_t;


/* Reading a document raises the memory limit by its copy and by what stages may derive from it. */
static femu_svc_err_t fs_pipeline_count_documents(fs_pipeline_source_t *src, const femu_fs_doc_t *docs, size_t count, uint64_t *size) {
  fs_size_frame_t root = {0};
  *size = 0;
  for (size_t i = 0; i < count; ++i) {
    uint64_t left = UINT64_MAX;
    bool fits;
    femu_svc_err_t err = fs_value_take(&docs[i].fields_map, src->arena, &root, &left, &fits);
    if (err != FEMU_SVC_OK) return err;
    uint64_t payload = fits ? UINT64_MAX - left : UINT64_MAX;
    *size = femu_pipeline_sat_add(*size, femu_pipeline_sat_add(payload, FS_PIPELINE_DOCUMENT_BYTES));
  }
  src->read = femu_pipeline_sat_add(src->read, *size);
  return FEMU_SVC_OK;
}

static femu_structured_query_t fs_source_query(const femu_json_val_t *stage) {
  const femu_json_val_t *args = fs_jget(stage, "args");
  femu_slice_t name = fs_jget(stage, "name")->u.str_val;
  femu_structured_query_t q = {0};
  if (fs_stage_is(name, "collection")) {
    femu_slice_t path = fs_value_payload(args->u.array_val.items, "referenceValue")->u.str_val;
    size_t pos = femu_pipeline_last_segment(path.ptr, path.len);
    q.collection_id = femu_slice_from_bytes(path.ptr + pos, path.len - pos);
    if (pos > 1) q.parent_doc = femu_slice_from_bytes(path.ptr + 1, pos - 2);
  } else if (fs_stage_is(name, "collection_group")) {
    /* The ancestor is checked and then ignored, as production does: every collection of the id is read. */
    q.collection_id = fs_value_payload(args->u.array_val.items + 1, "stringValue")->u.str_val;
    q.all_descendants = true;
  } else {
    /* Every document at any depth. The reference reads only the root's collections over REST and in a union branch. */
    q.all_descendants = true;
  }
  return q;
}

static int fs_source_name_cmp(const void *a, const void *b) {
  const femu_fs_doc_t *x = a, *y = b;
  return femu_slice_cmp(x->name, y->name);
}

static femu_svc_err_t fs_source_get(fs_pipeline_source_t *src, femu_slice_t name, svc_read_budget_t *budget,
                                    femu_fs_doc_t *doc, bool *exists) {
  femu_doc_path_view_t path;
  bool parsed = femu_firestore_parse_document_path(name, &path) == FEMU_PATH_OK;
  const femu_cow_btree_t *tree = src->view ? src->view : src->svc->firestore_store;
  bool loaded = parsed && load_stored_doc(tree, name, src->arena, exists, doc);
  uint32_t action = femu_plan_load(parsed, loaded, loaded && *exists);
  if (action == 1U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (action == 2U) return FEMU_SVC_ERR_OOM;
  femu_svc_err_t err = check_firestore_rules_query(src->svc, &path, FEMU_CEL_METHOD_GET, src->auth, src->admin, src->now,
      action == 3U ? &doc->fields_map : NULL, false, NULL, false, 0, false, 0, tree, NULL, FEMU_CEL_DOC_READS_SINGLE, budget, false, NULL, NULL, src->arena);
  return err;
}

/* Full names of the documents of a `documents` source. Every path is judged before any document is read. */
static femu_svc_err_t fs_source_names(fs_pipeline_source_t *src, const femu_json_val_t *args, femu_slice_t *names) {
  for (size_t i = 0; i < args->u.array_val.count; ++i) {
    femu_slice_t path = fs_value_payload(args->u.array_val.items + i, "referenceValue")->u.str_val;
    const char *name = fs_fmt(src->arena, "projects/%.*s/databases/%.*s/documents%.*s", (int)src->proj.len,
        (const char *)src->proj.ptr, (int)src->db.len, (const char *)src->db.ptr, (int)path.len, (const char *)path.ptr);
    if (!name) return FEMU_SVC_ERR_OOM;
    names[i] = femu_slice_from_cstr(name);
    if ((src->refusal = fs_doc_name_refusal(src->arena, names[i], true)) != NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  return FEMU_SVC_OK;
}

/* Records every name in the transaction, or none of them. */
static bool fs_source_record_reads(femu_tx_entry_t *tx, const femu_slice_t *names, size_t n) {
  size_t before = tx->read_key_count;
  for (size_t i = 0; i < n; ++i) {
    if (!(i && fs_fail_allocation(15)) && tx_record_doc_read(tx, names[i])) continue;
    while (femu_plan_pop(before, &tx->read_key_count)) tx->read_keys[tx->read_key_count] = NULL;
    return false;
  }
  return true;
}

static femu_svc_err_t fs_source_documents(fs_pipeline_source_t *src, const femu_json_val_t *args, femu_fs_doc_t **docs, size_t *count) {
  svc_read_budget_t budget = {0};
  size_t n = args->u.array_val.count;
  *docs = femu_arena_calloc(src->arena, n, sizeof(**docs));
  femu_slice_t *names = femu_arena_calloc(src->arena, n, sizeof(*names));
  if (!*docs || !names) return FEMU_SVC_ERR_OOM;
  *count = 0;
  femu_svc_err_t err = fs_source_names(src, args, names);
  if (err != FEMU_SVC_OK) return err;
  for (size_t i = 0; i < n; ++i) {
    bool exists = false;
    err = fs_source_get(src, names[i], &budget, *docs + *count, &exists);
    if (err != FEMU_SVC_OK) return err;
    *count = femu_plan_document_count(*count, n, exists);
  }
  /* A source that fails leaves the caller's transaction as it was. */
  if (src->tx->entry && !fs_source_record_reads(src->tx->entry, names, n)) return FEMU_SVC_ERR_OOM;
  if (femu_plan_order(true, false, *count) == 1U) qsort(*docs, *count, sizeof(**docs), fs_source_name_cmp);
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_pipeline_read(fs_pipeline_source_t *src, const femu_json_val_t *stage, femu_fs_doc_t **docs, size_t *count) {
  if (fs_stage_is(fs_jget(stage, "name")->u.str_val, "documents"))
    return fs_source_documents(src, fs_jget(stage, "args"), docs, count);
  femu_structured_query_t q = fs_source_query(stage);
  femu_svc_err_t err = femu_fs_run_query_ex(src->svc, src->proj, src->db, &q, src->view, true,
      src->auth, src->admin, src->now, src->arena, docs, count, NULL);
  if (err != FEMU_SVC_OK) return err;
  if (src->tx->entry && !tx_record_query_read(src->svc, src->tx->entry, src->proj, src->db, &q, src->now, src->arena))
    return FEMU_SVC_ERR_OOM;
  if (femu_plan_order(false, q.collection_id.len != 0U, *count) == 2U)
    qsort(*docs, *count, sizeof(**docs), fs_pipeline_scan_cmp);
  return FEMU_SVC_OK;
}

/* A byte count in size_t, saturated. */
static size_t fs_pipeline_bytes(uint64_t value) {
  return value > (uint64_t)SIZE_MAX ? SIZE_MAX : (size_t)value;
}

static femu_svc_err_t fs_pipeline_scan(void *context, const femu_json_val_t *stage, femu_fs_doc_t **docs, size_t *count) {
  fs_pipeline_source_t *src = context;
  size_t limit = src->arena->max_total_bytes, before = src->arena->total_used;
  uint64_t size = 0;
  src->arena->max_total_bytes = src->ceiling;
  femu_svc_err_t err = fs_pipeline_read(src, stage, docs, count);
  if (err == FEMU_SVC_OK) {
    for (size_t i = 0; i < *count; ++i) (*docs)[i].pipeline_vars = NULL;
    err = fs_pipeline_count_documents(src, *docs, *count, &size);
  }
  limit = femu_fs_budget_raise(limit, src->arena->total_used - before, src->ceiling);
  src->arena->max_total_bytes = femu_fs_budget_raise(limit, fs_pipeline_bytes(femu_result_budget(size, 0U, true)), src->ceiling);
  return err;
}

static bool fs_pipeline_internal(uint16_t *status, const char **reason, const char **ct, femu_slice_t *out) {
  *status = 500U; *reason = "Internal Server Error"; *ct = "application/json";
  *out = femu_slice_from_cstr("[{\"error\":{\"code\":500,\"message\":\"An internal error occurred.\",\"status\":\"INTERNAL\"}}]");
  return true;
}

static const char kDmlMissingName[] =
    "The 'select' stage must have a '__name__' field in a non-transactional DML context.";

#include "femu_pipeline_check.inc"

typedef struct {
  bool insert, writing, update, deleting, terminal_position;
  const femu_json_val_t *terminal;
  femu_slice_t collection;
  const femu_json_val_t *id, *fields;
} fs_dml_t;

static bool fs_dml_update_conflicts(fs_check_t *c, bool update, const femu_json_val_t *fields) {
  size_t count = update && fields ? fields->u.object_val.count : 0U;
  if (count <= 1U) return false;
  fs_alias_t *aliases = femu_arena_calloc(c->arena, count, sizeof(*aliases));
  if (!aliases) return fs_check_error(c, FEMU_SVC_ERR_OOM);
  for (size_t i = 0; i < count; ++i) {
    const femu_json_member_t *m = fields->u.object_val.members + i;
    if (fs_read_alias(c, m->key, m->value, &aliases[i])) return true;
  }
  qsort(aliases, count, sizeof(*aliases), fs_alias_path_cmp);
  for (size_t i = 1U; i < count; ++i)
    if (femu_alias_overlap(fs_alias_overlaps(&aliases[i - 1U], &aliases[i]), aliases[i - 1U].depth, aliases[i].depth))
      return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  return false;
}

static bool fs_dml_decode(fs_check_t *c, femu_json_val_t *prefix, fs_dml_t *dml, bool timed) {
  if (!dml->terminal) return dml->writing && fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  const femu_json_val_t *step = dml->terminal;
  prefix->u.array_val.count--;
  const femu_json_val_t *args = fs_jget(step, "args"), *opts = fs_jget(step, "options");
  if ((args && args->kind != FEMU_JSON_ARRAY) || (opts && opts->kind != FEMU_JSON_OBJECT))
    return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  size_t n = args ? args->u.array_val.count : 0;
  const femu_json_val_t *collection = fs_jget(opts, "collection");
  const femu_json_val_t *path = fs_value_payload(collection, "referenceValue");
  const femu_json_val_t *changes = fs_jget(opts, "transformations");
  dml->id = c->strict ? fs_jget(opts, "document_id") : fs_pipeline_member(opts, "documentId", "document_id");
  const femu_json_val_t *map = fs_value_payload(n ? args->u.array_val.items : changes, "mapValue");
  dml->fields = fs_jget(map, "fields");
  bool existing = dml->update || dml->deleting;
  c->existing_dml = existing;
  fs_operand_check_t check = {.strict = c->strict, .grpc = c->grpc};
  if (existing) {
    c->deleting = dml->deleting;
    c->terminal = step;
    uint32_t problem = femu_dml_problem(dml->update, n, n && map && map->kind == FEMU_JSON_OBJECT, dml->terminal_position);
    if (problem) {
      const char *error = problem == 2U ? "Only transforms are allowed in the middle of a pipeline." :
          fs_fmt(c->arena, "Stage '%s' takes %s argument(s), received %zu.",
                 dml->update ? "update(transforms: Map[FieldPath, Expr])" : "delete()", dml->update ? "[1..1]" : "[0..0]", n);
      if (!error) return fs_check_error(c, FEMU_SVC_ERR_OOM);
      return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(error), (femu_slice_t){0}, false,
                                 c->status, c->reason, c->ct, c->out);
    }
    if (timed || (opts && opts->u.object_val.count)) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  uint32_t signature = existing ? 0U : femu_dml_signature(c->strict, dml->insert, n, map != NULL, changes != NULL);
  if (signature) {
    const char *stage = dml->insert ? "insert(collection: Collection?, document_id: Expr?)" :
        "upsert(transforms: Map[FieldPath, Expr], collection: Collection?, document_id: Expr?)";
    const char *error = fs_fail_allocation(16) ? NULL :
        signature == 1U ? fs_fmt(c->arena, "Stage '%s' does not support option(s) [transformations].", stage) :
        signature == 2U ? fs_fmt(c->arena, "Stage '%s' takes %s argument(s), received %zu.", stage, dml->insert ? "[0..0]" : "[1..1]", n) :
        fs_fmt(c->arena, "Stage '%s' requires a map for transforms.", stage);
    if (!error) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_pipeline_invalid(c->svc, c->arena, femu_slice_from_cstr(error), (femu_slice_t){0}, false,
                               c->status, c->reason, c->ct, c->out);
  }
  if (!femu_dml_shape(n, map != NULL, changes != NULL, collection != NULL, dml->id != NULL,
                      opts ? opts->u.object_val.count : 0) ||
      (collection && (!path || path->kind != FEMU_JSON_STRING || !path->u.str_val.len)) ||
      (changes && !map) || (map && map->kind != FEMU_JSON_OBJECT) ||
      (dml->fields && dml->fields->kind != FEMU_JSON_OBJECT))
    return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  const femu_json_val_t *first_name = prefix->u.array_val.count ? fs_jget(&prefix->u.array_val.items[0], "name") : NULL;
  bool known_source = first_name && first_name->kind == FEMU_JSON_STRING &&
                      fs_is_source(first_name->u.str_val.ptr, first_name->u.str_val.len);
  if (!existing && known_source && femu_dml_needs_transaction(c->strict, c->selector, timed)) {
    const char *operation = dml->insert ? "Insert" : "Upsert";
    const char *error = fs_fail_allocation(17) ? NULL : fs_fmt(c->arena,
        "The non-transactional %s operation was rejected. Only the literals(...) input stage is allowed in a non-transactional context to guarantee atomicity.\n"
        "\n"
        "Firestore guarantees that all non-transactional writes are applied atomically by requiring that all stages reference only a single document at a time. For example the following is supported outside of a transaction:\n"
        "\n"
        "  literals({ name: \"joe\", age: 10 }, { name: \"bob\", age: 30 }, { name: \"alice\", age: 40 })\n"
        "    | where(field(\"age\").lessThan(35))\n"
        "    | add_fields(add(foo, 1) as foo)\n"
        "    | %s(collection=\"newCol\")\n"
        "  \n"
        "Even though there are multiple different field transformations and filters, they all can be applied to a single document at one time. %s operations that have preconditions across multiple documents cannot be supported outside of a transaction while ensuring this document-level atomicity.\n"
        "\n"
        "To work around this, either refactor the %s operation to not require these stages, perform the entire %s operation within a transaction, or use the 'atomic' setting provided by the SDKs.",
        operation, dml->insert ? "insert" : "upsert", operation, operation, operation);
    if (!error) return fs_check_error(c, FEMU_SVC_ERR_OOM);
    return fs_pipeline_error_detail(c->svc, c->arena, femu_slice_from_cstr(error), (femu_slice_t){0}, (femu_slice_t){0},
                                    false, NULL, dml->insert, c->status, c->reason, c->ct, c->out);
  }
  if (timed) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (path) {
    dml->collection = path->u.str_val;
    if (memchr(dml->collection.ptr, 0, dml->collection.len)) return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    if (fs_source_path(c, dml->collection, true) || fs_source_ids(c, dml->collection)) return true;
  }
  size_t count = dml->fields ? dml->fields->u.object_val.count : 0;
  for (size_t i = 0; i < count + (dml->id != NULL); ++i) {
    const femu_json_member_t *member = i < count ? dml->fields->u.object_val.members + i : NULL;
    if (member && (!fs_assignable_path(member->key) || femu_fs_reserved_name(member->key.ptr, member->key.len)))
      return fs_check_error(c, FEMU_SVC_ERR_INVALID_ARGUMENT);
    if (dml->update) continue; /* Resolve let bindings after the prefix has been checked. */
    femu_slice_t message = {0};
    femu_svc_err_t err = fs_decode_keyed_operand(member ? member->value : dml->id, c->arena, &message, &check);
    if (err != FEMU_SVC_OK) return check.answered || fs_check_error(c, err);
  }
  return fs_dml_update_conflicts(c, dml->update, dml->fields);
}

#define FS_DML_STAGE(op) (fs_stage_is((op), "insert") || fs_stage_is((op), "upsert") || \
                          fs_stage_is((op), "update") || fs_stage_is((op), "delete"))

/* Inspect only top-level names before applying the owner-only read gate. */
static size_t fs_dml_plan(const femu_json_val_t *stages, fs_dml_t *dml) {
  size_t count = stages && stages->kind == FEMU_JSON_ARRAY ? stages->u.array_val.count : 0U;
  for (size_t i = 0; i < count; ++i) {
    const femu_json_val_t *name = fs_jget(stages->u.array_val.items + i, "name");
    if (!name || name->kind != FEMU_JSON_STRING) continue;
    if (!FS_DML_STAGE(name->u.str_val)) continue;
    dml->update = fs_stage_is(name->u.str_val, "update");
    dml->deleting = fs_stage_is(name->u.str_val, "delete");
    dml->writing = true;
    dml->insert = fs_stage_is(name->u.str_val, "insert");
    dml->terminal_position = femu_dml_terminal(i, count, 0);
    if (dml->terminal_position || dml->update || dml->deleting) dml->terminal = stages->u.array_val.items + i;
    break;
  }
  return count;
}

static femu_svc_err_t fs_dml_rows(const femu_pipeline_env_t *env, const fs_dml_t *dml,
    femu_fs_doc_t **docs, size_t *count, fs_pipeline_tx_t *tx) {
  femu_arena_t *arena = env->arena;
  if (tx->entry && tx->entry->state == FEMU_TX_SLOT_ACTIVE_RO) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  fs_pipeline_source_t *src = env->source;
  /* Validate every target before the first nontransactional publication. */
  if (dml->update || dml->deleting) {
    for (size_t i = 0; i < *count; ++i) {
      if (femu_dml_named((*docs)[i].name.len)) continue;
      *env->detail = kDmlMissingName;
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
  }
  size_t width = dml->update && dml->fields ? dml->fields->u.object_val.count : 0U;
  femu_slice_t *paths = width ? femu_arena_calloc(arena, width, sizeof(*paths)) : NULL;
  if (width && !paths) return FEMU_SVC_ERR_OOM;
  for (size_t j = 0; j < width; ++j) paths[j] = dml->fields->u.object_val.members[j].key;
  tx->ops = femu_arena_calloc(arena, tx->entry && *count ? *count : 1U, sizeof(*tx->ops));
  if (!tx->ops) return FEMU_SVC_ERR_OOM;
  /* Index staged deletes by full document name, preserving first-seen order and its exists precondition. */
  size_t slots = 0;
  size_t *seen = NULL;
  if (tx->entry && dml->deleting && *count > 1U) {
    if (*count > SIZE_MAX / 2U) return FEMU_SVC_ERR_OOM;
    slots = 2U * *count;
    seen = femu_arena_calloc(arena, slots, sizeof(*seen));
    if (!seen) return FEMU_SVC_ERR_OOM;
  }
  tx->count = 0;
  for (size_t i = 0; i < *count; ++i) {
    const femu_fs_doc_t *row = *docs + i;
    if (seen) {
      size_t slot = fs_partition_key_hash((const uint8_t *)"delete", 6U, row->name.ptr, row->name.len) % slots;
      while (seen[slot] && !femu_slice_eq(tx->ops[seen[slot] - 1U].doc_name, row->name))
        slot = slot + 1U == slots ? 0U : slot + 1U;
      if (seen[slot]) continue;
      seen[slot] = tx->count + 1U;
    }
    fs_write_op_t *op = tx->ops + tx->count;
    if (tx->entry) ++tx->count;
    *op = (fs_write_op_t){0};
    op->kind = dml->deleting ? FEMU_WOP_DELETE : FEMU_WOP_UPDATE;
    op->has_update_mask = femu_dml_masked(dml->update, width);
    op->update_mask = (femu_fs_mask_t){.field_paths = paths, .count = width};
    op->has_precond = femu_dml_create_only(dml->insert, !dml->insert);
    if (dml->update || dml->deleting) op->has_precond = op->precond.exists = true;
    op->precond.has_exists = op->has_precond;
    uint32_t target = femu_dml_target(dml->insert, dml->collection.len != 0, dml->id != NULL, row->name.len != 0);
    if (!target) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    femu_slice_t id = {0};
    femu_svc_err_t err = femu_pipeline_write_row(env, row, dml->id, dml->fields, &id, &op->update_fields);
    if (err != FEMU_SVC_OK) return err;
    if (target == 1U) {
      op->doc_name = row->name;
    } else {
      char generated[FEMU_FS_AUTO_ID_LEN];
      if (target == 2U) {
        if (!fs_generate_auto_id(generated)) return FEMU_SVC_ERR_OOM;
        id = femu_slice_from_bytes((const uint8_t *)generated, sizeof(generated));
      } else if (target == 3U) {
        size_t start = femu_svc_after_last(row->name.ptr, 0, row->name.len, '/');
        id = femu_slice_from_bytes(row->name.ptr + start, row->name.len - start);
      }
      uint64_t key;
      if (!id.len || !femu_fs_query_key_segment(femu_firestore_validate_id(id), false, femu_ok_numeric_id(id.ptr, id.len, &key)))
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      const char *name = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents%.*s/%.*s",
          (int)env->project.len, (const char *)env->project.ptr, (int)env->database.len, (const char *)env->database.ptr,
          (int)dml->collection.len, (const char *)dml->collection.ptr, (int)id.len, (const char *)id.ptr);
      if (!name) return FEMU_SVC_ERR_OOM;
      op->doc_name = femu_slice_from_cstr(name);
    }
    /* Publish before evaluating the next target. A later expression or write
     * error leaves this row and its notifications visible. */
    if (!tx->entry) {
      femu_cow_btree_t tree;
      fs_staged_write_t *writes;
      femu_i128_t commit_ns = src->now;
      bool mutated;
      femu_tx_entry_t *entry;
      err = stage_write_batch(src->svc, FEMU_FS_ROUTE_COMMIT, src->proj, src->db, op, 1U, false, tx->token,
                              src->auth, src->admin, src->now, arena, &tree, &writes, &commit_ns, &mutated, &entry, NULL, true);
      /* Waiting would redispatch the whole pipeline, including already published rows. */
      src->svc->tx_wait_contended = false;
      if (err != FEMU_SVC_OK) return err;
      err = try_commit_staged_write_batch(src->svc, src->proj, src->db, &tree, writes, 1U, src->auth, src->admin,
                                          mutated, src->now, commit_ns, entry);
      if (err != FEMU_SVC_OK) return err;
    }
  }
  femu_fs_doc_t *result = femu_arena_calloc(arena, 1, sizeof(*result));
  if (!result) return FEMU_SVC_ERR_OOM;
  result->omit_timestamps = true;
  result->fields_map.kind = FEMU_VAL_MAP;
  femu_value_t modified = {.kind = FEMU_VAL_INT64, .u.int64_val = (int64_t)(tx->entry ? tx->count : *count)};
  if (!femu_pipeline_set_key(&result->fields_map, femu_slice_from_cstr("documents_modified"), &modified, arena))
    return FEMU_SVC_ERR_OOM;
  *docs = result;
  *count = 1;
  return FEMU_SVC_OK;
}

/* Buffer only owned values, never pointers into a REST request or gRPC producer. */
static femu_svc_err_t fs_dml_buffer(fs_pipeline_tx_t *tx) {
  femu_tx_entry_t *entry = tx->entry;
  if (!entry->has_tx_arena) {
    if (!femu_arena_init(&entry->tx_arena, 4096U)) return FEMU_SVC_ERR_OOM;
    entry->has_tx_arena = true;
  }
  femu_arena_t *dst = &entry->tx_arena;
  if (!femu_dml_fits(0, tx->count, SIZE_MAX / sizeof(fs_write_op_t))) return FEMU_SVC_ERR_OOM;
  fs_write_op_t *ops = femu_arena_calloc(dst, tx->count, sizeof(*ops));
  if (!ops) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0; i < tx->count; ++i) {
    ops[i] = tx->ops[i];
    if (ops[i].update_mask.count) {
      /* All rows in this pipeline share a single transform mask. */
      if (!i) {
        femu_slice_t *paths = femu_arena_calloc(dst, ops[i].update_mask.count, sizeof(*paths));
        if (!paths) return FEMU_SVC_ERR_OOM;
        for (size_t j = 0; j < ops[i].update_mask.count; ++j) {
          paths[j] = femu_svc_arena_dup(dst, ops[i].update_mask.field_paths[j]);
          if (!paths[j].ptr) return FEMU_SVC_ERR_OOM;
        }
        ops[i].update_mask.field_paths = paths;
      } else ops[i].update_mask = ops[0].update_mask;
    }
    ops[i].doc_name = femu_svc_arena_dup(dst, tx->ops[i].doc_name);
    if (!ops[i].doc_name.ptr || !clone_value_to_arena(&tx->ops[i].update_fields, dst, &ops[i].update_fields))
      return FEMU_SVC_ERR_OOM;
  }
  entry->pipeline_count = tx->count;
  entry->pipeline_writes = ops;
  return FEMU_SVC_OK;
}


static bool fs_pipeline_evaluate(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t body, const femu_json_val_t *parsed_body, const femu_cel_auth_t *auth, bool admin, femu_i128_t now, femu_arena_t *arena,
    uint16_t *status, const char **reason, const char **ct, femu_slice_t *out, femu_grpc_producer_t *producer, fs_pipeline_tx_t *tx) {
  femu_json_val_t root;
  if (parsed_body != NULL) {
    root = *parsed_body;
  } else {
    /* A translated gRPC request: 100 protobuf levels take more JSON levels than REST admits. */
    femu_json_err_t je = femu_json_parse_ex(body, arena, (femu_json_parse_opts_t){.max_depth = FEMU_JSON_HARD_MAX_DEPTH}, &root, NULL);
    if (je != FEMU_JSON_OK)
      return reply_svc_err_stream(svc, je == FEMU_JSON_ERR_OOM ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT,
                                  arena, status, reason, ct, out);
  }
  const femu_json_val_t *structured = fs_pipeline_member(&root, "structuredPipeline", "structured_pipeline");
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  const femu_json_val_t *stages = femu_json_object_get(pipeline, femu_slice_from_cstr("stages"));
  fs_dml_t dml = {0};
  size_t stage_count = fs_dml_plan(stages, &dml);
  if (!dml.writing && fs_owner_only_refuses(svc, proj, db, admin))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_PERMISSION_DENIED, arena, status, reason, ct, out);
  const femu_json_val_t *opts = fs_pipeline_member(structured, "options", NULL);
  if (fs_pipeline_member(&root, "explainOptions", "explain_options") ||
      fs_pipeline_member(opts, "explainOptions", "explain_options") || fs_pipeline_member(opts, "explain", NULL))
    return fs_pipeline_error(svc, arena, femu_slice_from_cstr("explainOptions is not supported on ExecutePipeline"),
                             (femu_slice_t){0}, true, NULL, status, reason, ct, out);
  const char *problem = NULL;
  if (fs_pipeline_wire_error(svc, arena, &root, stages, stage_count, producer != NULL, &problem, status, reason, ct, out)) return true;
  if (producer && producer->input->kind == FS_READ_TIME && producer->input->commit)
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("auto_commit_transaction requires a transaction or new_transaction consistency selector"),
                               femu_slice_from_cstr(""), !producer, status, reason, ct, out);
  const femu_json_val_t *read_time = NULL, *existing = NULL, *options_tx = NULL;
  if (!producer && (fs_pipeline_bytes_problem(&root) ||
      !fs_tx_field(&root, "transaction", NULL, true, &existing) ||
      !fs_tx_field(&root, "newTransaction", "new_transaction", true, &options_tx) ||
      !fs_tx_field(&root, "readTime", "read_time", true, &read_time) ||
      femu_fs_rest_selectors_conflict(existing != NULL, read_time != NULL, options_tx != NULL)))
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(kFsPayloadInvalid), femu_slice_from_cstr(""), true,
                               status, reason, ct, out);
  const femu_json_val_t *options = fs_pipeline_member(structured, "options", NULL);
  bool option_map = options && options->kind == FEMU_JSON_OBJECT;
  bool has_options = femu_result_options(producer != NULL, options != NULL, option_map, option_map ? options->u.object_val.count : 0U);
  bool object = pipeline && pipeline->kind == FEMU_JSON_OBJECT;
  bool valid_structure = femu_result_structure(has_options, !has_options && fs_pipeline_empty_options(structured, 1U), object,
      object ? pipeline->u.object_val.count : 0U, stages != NULL, stages && (stages->kind == FEMU_JSON_ARRAY || stages->kind == FEMU_JSON_NULL));
  bool oom = false;
  bool strict_profile = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!producer && !problem) problem = fs_pipeline_decode_problem(structured, 0, true, NULL, false);
  for (size_t i = 0U; i < stage_count && !problem && !oom; ++i) {
    const femu_json_val_t *step = &stages->u.array_val.items[i];
    const femu_json_val_t *op = fs_pipeline_member(step, "name", NULL);
    const femu_json_val_t *args = fs_pipeline_member(step, "args", NULL);
    const fs_stage_t *spec = op && op->kind == FEMU_JSON_STRING ? fs_stage_lookup(op->u.str_val) : NULL;
    bool list = args && args->kind == FEMU_JSON_ARRAY;
    if (femu_result_skip(i, spec && spec->signature, list, list ? args->u.array_val.count : 0U, spec ? spec->count : 0U,
                         spec && fs_stage_is(op->u.str_val, "remove_fields"))) continue;
    problem = fs_pipeline_args_problem(step, true, false, arena, &oom, strict_profile);
    if (!problem && !oom && !(svc->profile.production_exact && (femu_pipeline_search_kinds(step, 0) & SEARCH_GEO)))
      problem = fs_pipeline_options_problem(step, arena, &oom, strict_profile);
  }
  if (!problem && !oom) problem = fs_pipeline_options_problem(structured, arena, &oom, strict_profile);
  if (oom) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  /* The recorded refusals have no consistency selector. gRPC keeps it outside the JSON body. */
  const femu_json_val_t *shape_root = producer && producer->input->kind != FS_READ_LATEST ? NULL : &root;
  bool invalid_database = !producer && !femu_fs_database_id(db.ptr, db.len);
  if (femu_result_outer(has_options, problem != NULL, valid_structure, root.kind == FEMU_JSON_OBJECT,
                        root.kind == FEMU_JSON_OBJECT ? root.u.object_val.count : 0U, invalid_database)) {
    const femu_json_val_t *database = fs_pipeline_member(&root, "database", NULL);
    const femu_json_val_t *commit = fs_pipeline_member(&root, "autoCommitTransaction", "auto_commit_transaction");
    tx->commit = fs_pipeline_commit_enabled(commit);
    femu_slice_t project_id, database_id;
    bool string = database && database->kind == FEMU_JSON_STRING;
    bool parsed = string && parse_database_resource_name(database->u.str_val, &project_id, &database_id);
    bool matches = femu_result_database(database != NULL, string, parsed, parsed && femu_slice_eq(project_id, proj),
                                        parsed && femu_slice_eq(database_id, db));
    if (matches && !producer) {
      if (!problem && existing && existing->kind == FEMU_JSON_STRING && !femu_fs_create_bytes_text(existing->u.str_val.ptr, existing->u.str_val.len))
        problem = "invalid base64";
      if (!problem && options_tx) problem = fs_pipeline_transaction_problem(options_tx, arena, &oom);
      if (!problem && read_time) problem = fs_json_timestamp_value_problem(arena, NULL, read_time, &oom);
      if (oom) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
    }
    if (matches && problem) {
      if (strict_profile && stage_count > 1U) {
        fs_check_t early = {.svc = svc, .arena = arena, .project = proj, .database = db, .root = shape_root,
                            .grpc = producer != NULL, .strict = true, .status = status, .reason = reason, .ct = ct, .out = out};
        for (size_t i = 1; i < stage_count; ++i) {
          const femu_json_val_t *step = &stages->u.array_val.items[i];
          const femu_json_val_t *name = fs_jget(step, "name");
          if (!name || name->kind != FEMU_JSON_STRING || !fs_stage_is(name->u.str_val, "select")) continue;
          const femu_json_val_t *fields = fs_alias_fields(step, 0U);
          if (!fields || fields->kind != FEMU_JSON_OBJECT) continue;
          for (size_t j = 0; j < fields->u.object_val.count; ++j) {
            fs_alias_t alias;
            femu_json_member_t member = fields->u.object_val.members[j];
            if (fs_read_alias(&early, member.key, member.value, &alias)) return true;
          }
        }
      }
      if (strict_profile && fs_shape_recorded(shape_root, problem, producer != NULL))
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(problem), femu_slice_from_cstr(""), false, status, reason, ct, out);
      uint32_t label = femu_result_local(strict_profile,
          !strcmp(problem, "unsupported nested pipeline") || !strcmp(problem, "a literal of this shape is not observed locally"),
          strict_profile && !strncmp(problem, "Value type is not supported: ", sizeof("Value type is not supported: ") - 1U),
          strict_profile && !strcmp(problem, "Vectors must be at most 2048 dimensions."),
          strict_profile && (!strcmp(problem, "Cannot have a zero length vector.") || !strcmp(problem, "Vectors cannot contain NaN values.")));
      const char *local = NULL;
      if (label == 1U) local = problem;
      if (label == 2U) local = "a literal holding an expression with this key is not observed locally";
      if (label == 3U) local = "a vector over 2048 dimensions is not observed locally";
      if (label == 4U) local = "a malformed vector or __type__ is not observed locally";
      if (local) return fs_pipeline_error(svc, arena, femu_slice_from_cstr(local), femu_slice_from_cstr(""), true, NULL,
                                          status, reason, ct, out);
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(problem), femu_slice_from_cstr(""), !producer,
                                 status, reason, ct, out);
    }
    if (matches && invalid_database) {
      svc_buf_t resource, message;
      femu_slice_t name, text;
      sbuf_init(&resource, arena, 128U);
      (void)sbuf_puts(&resource, "projects/");
      (void)sbuf_put(&resource, proj.ptr, proj.len);
      (void)sbuf_puts(&resource, "/databases/");
      (void)sbuf_put(&resource, db.ptr, db.len);
      if (!sbuf_finish_arena(&resource, &name)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      sbuf_init(&message, arena, 128U);
      (void)sbuf_puts(&message, "database ");
      fs_put_rust_debug_str(&message, name);
      (void)sbuf_puts(&message, " must be projects/{project}/databases/{database}");
      if (!sbuf_finish_arena(&message, &text)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      return fs_pipeline_invalid(svc, arena, text, femu_slice_from_cstr(""), !producer, status, reason, ct, out);
    }
    switch (femu_pipeline_option_error(matches, existing || options_tx, tx->commit)) {
      case 1U: {
        const char *message = fs_fmt(arena, "database must be \"projects/%.*s/databases/%.*s\", the database the URL names",
                                     (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
        if (!message) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), !producer, status, reason, ct, out);
      }
      case 2U:
        if (producer) return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
        if (existing && existing->kind == FEMU_JSON_STRING && existing->u.str_val.len == 0U)
          return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("transaction must not be empty"),
                                     femu_slice_from_cstr(""), !producer, status, reason, ct, out);
        break;
      case 3U:
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("auto_commit_transaction requires a transaction or new_transaction consistency selector"),
                                   femu_slice_from_cstr(""), !producer, status, reason, ct, out);
    }
    if (!structured)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("Pipeline cannot be empty."), femu_slice_from_cstr(""), false,
                                 status, reason, ct, out);
    if (has_options) {
      const femu_json_member_t *bad = fs_pipeline_bad_option(options);
      if (bad) return fs_pipeline_option_refusal(svc, arena, bad, NULL, producer != NULL, status, reason, ct, out);
    }
    if (!pipeline || pipeline->kind == FEMU_JSON_NULL)
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr("structured_pipeline requires a pipeline"), femu_slice_from_cstr(""), !producer,
                                 status, reason, ct, out);
    if (!valid_structure)
      return reply_svc_err_stream(svc, FEMU_SVC_ERR_UNIMPLEMENTED, arena, status, reason, ct, out);
  }
  uint32_t source_status = femu_pipeline_source_status(stage_count, !producer && svc->profile.kind == FEMU_PROFILE_STRICT);
  if (source_status != 0U) {
    const char *message = source_status == 501U ? kPipelineEmptyStrict : kPipelineEmptyEmulator;
    return fs_pipeline_error(svc, arena, femu_slice_from_cstr(message), femu_slice_from_cstr(""), source_status == 501U, NULL,
                             status, reason, ct, out);
  }
  const femu_json_val_t *stage = &stages->u.array_val.items[0];
  const fs_pipeline_order_t *sort_cursor = NULL;
  fs_check_t check = {.svc = svc, .arena = arena, .project = proj, .database = db, .root = shape_root, .grpc = producer != NULL, .strict = strict_profile,
                      .sorts = &sort_cursor, .status = status, .reason = reason, .ct = ct, .out = out};
  check.transaction = existing || options_tx || (producer && (producer->input->kind == FS_READ_TRANSACTION ||
                                                        producer->input->kind == FS_READ_NEW_TRANSACTION));
  femu_json_val_t prefix = *stages;
  bool timed = read_time || (producer && producer->input->kind == FS_READ_TIME);
  check.selector = check.transaction || timed;
  if (fs_dml_decode(&check, &prefix, &dml, timed)) return true;
  stages = &prefix;
  bool writing = dml.writing;
  size_t saved_ceiling = arena->max_total_bytes;
  arena->max_total_bytes = femu_fs_budget_raise(arena->total_used, (size_t)FS_PIPELINE_EMPTY_BUDGET, saved_ceiling);
  bool check_failed = fs_check_stages(&check, stages, 0);
  arena->max_total_bytes = saved_ceiling;
  if (check_failed || (check.scalars && !admin && fs_check_error(&check, FEMU_SVC_ERR_PERMISSION_DENIED))) return true;
  bool extended = check.scalars || writing || femu_pipeline_extended(stages);
  fs_pipeline_window_t before = {0U, UINT64_MAX}, after = {0U, UINT64_MAX};
  fs_pipeline_plan_t plan = {.stages = stages};
  if (!extended) fs_pipeline_make_plan(&plan, &before, &after);
  size_t width = plan.sort ? fs_jget(&stages->u.array_val.items[plan.sort], "args")->u.array_val.count : 0U;
  const femu_json_val_t *selection = plan.select ? fs_alias_fields(&stages->u.array_val.items[plan.select], 0) : NULL;
  if (has_options)
    return fs_pipeline_error(svc, arena, femu_slice_from_cstr("pipeline options are unsupported locally"),
                             femu_slice_from_cstr(""), true, NULL, status, reason, ct, out);
  bool live = false;
  femu_svc_err_t admission = producer && svc->profile.kind != FEMU_PROFILE_STRICT
      ? fs_admin_refusal(svc, proj, db, arena, &live) : fs_admit_database(svc, proj, db, arena);
  if (admission != FEMU_SVC_OK) {
    if (producer) producer->admission = admission;
    return reply_svc_err_stream(svc, admission, arena, status, reason, ct, out);
  }
  femu_structured_query_t input_query = fs_source_query(stage);
  femu_fs_doc_t *docs = NULL;
  size_t count = 0U;
  const femu_cow_btree_t *view = NULL;
  femu_i128_t instant = eff_firestore_now(svc, proj, db, now);
  uint32_t selector = femu_result_selector(producer && producer->input->kind != FS_READ_LATEST, existing != NULL,
                                           options_tx != NULL, read_time != NULL);
  femu_svc_err_t acquired = FEMU_SVC_OK;
  if (selector == 1U) {
    acquired = fs_pg_acquire(svc, proj, db, producer->input, admin, now, tx, &view, &instant);
    producer->admission = acquired;
  } else if (selector == 2U) {
    acquired = fs_pipeline_acquire(svc, proj, db, existing, options_tx, admin, now, arena, tx, &view, &instant);
  } else if (selector == 3U) {
    if (read_time->kind != FEMU_JSON_STRING || femu_parse_rfc3339(read_time->u.str_val, &instant, NULL) != FEMU_CLOCK_OK)
      return fs_check_error(&check, FEMU_SVC_ERR_INVALID_ARGUMENT);
    acquired = resolve_read_time_tree(svc, proj, db, instant, now, &view);
  }
  if (femu_result_timed_error(acquired == FEMU_SVC_ERR_INVALID_ARGUMENT, timed, svc->fs_err_detail != NULL))
    return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(svc->fs_err_detail), (femu_slice_t){0}, !producer,
                               status, reason, ct, out);
  if (acquired != FEMU_SVC_OK) return fs_check_error(&check, acquired);
  if (producer) {
    /* Auto-commit may close the transaction before the transport pulls any frame. */
    femu_btree_fork_view(view ? view : svc->firestore_store, &producer->view);
    view = &producer->view;
  }
  fs_pipeline_source_t source = {.svc = svc, .proj = proj, .db = db, .view = view, .auth = auth, .admin = admin, .now = now,
                                 .arena = arena, .tx = tx, .ceiling = arena->max_total_bytes};
  femu_svc_err_t err = fs_pipeline_scan(&source, stage, &docs, &count);
  if (source.refusal) return fs_source_invalid(&check, source.refusal);
  if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  count = (size_t)fs_pipeline_apply_window(before.start, before.end, count);
  if (count) docs += (size_t)before.start;
  if (plan.sort && plan.has_removals && !fs_pipeline_apply_removals(&plan, true, docs, count, arena))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  /* Even a singleton evaluates every ordering on the materialized projection. */
  bool projected = femu_pipeline_project_before_sort(plan.select, plan.sort, count);
  uint64_t daemon_seed = svc->fs_sample_seed_set ? svc->fs_sample_seed : 42;
  uint64_t expression_rng = femu_pipeline_expression_seed(daemon_seed, svc->fs_expression_requests++);
  {
    const char *detail = NULL;
    femu_slice_t wrong_type = {0};
    size_t scalar_remaining = 65536U;
    femu_pipeline_env_t env = {
      .scalars = check.scalars, .scalar_remaining = &scalar_remaining,
      .sort_cursor = &sort_cursor, .wrong_type = &wrong_type,
      .recorded_array_sum = fs_shape_recorded(shape_root, "The function array_sum(...) requires `Array` but got `LONG`.", producer != NULL),
      /* Sample the server virtual clock once for all expressions, independently of the read snapshot. */
      .now = femu_services_i128_to_ts(svc->auth_now_fn ? svc->auth_now_fn(svc->auth_now_ctx) : now), .daemon_seed = daemon_seed,
      .expression_rng = &expression_rng, .sample_requests = &svc->fs_sample_requests, .detail = &detail,
      .preserve_replace_name = dml.update, .allow_subquery = admin, .arena = arena, .source = &source, .indexes = svc->fs_text_indexes,
      .lexical_note_pending = &svc->fs_lexical_note_pending,
      .project = proj, .database = db, .collection = input_query.collection_id, .production_exact = svc->profile.production_exact,
      .strict = svc->profile.kind == FEMU_PROFILE_STRICT,
      .scan = fs_pipeline_scan, .lookup = fs_pipeline_lookup, .assign = fs_pipeline_assign,
      .remove = fs_pipeline_remove_field, .sort = fs_pipeline_order_stage, .literal = fs_pipeline_literal
    };
    bool failed_before = arena->allocation_failed;
    arena->max_total_bytes = femu_fs_budget_raise(arena->total_used, fs_pipeline_bytes(femu_result_budget(source.read, FS_PIPELINE_BASE_MEMORY, true)),
                                               source.ceiling);
    if (extended) err = femu_pipeline_transform(&env, stages, &docs, &count);
    else if (plan.sort) err = fs_pipeline_order_rows(&env, docs, count, sort_cursor, width, projected ? selection : NULL);
    if (writing && err == FEMU_SVC_OK) {
      err = fs_dml_rows(&env, &dml, &docs, &count, tx);
      tx->row_error = err;
    }
    arena->max_total_bytes = source.ceiling;
    uint32_t failure = femu_result_failure(err == FEMU_SVC_ERR_OOM, arena->allocation_failed, failed_before, detail != NULL,
                                            err == FEMU_SVC_ERR_UNIMPLEMENTED, err == FEMU_SVC_ERR_INVALID_ARGUMENT);
    if (failure == 1U) {
      arena->allocation_failed = false;
      return fs_pipeline_error(svc, arena, femu_slice_from_cstr(FEMU_PIPELINE_TOO_LARGE), (femu_slice_t){0}, true, NULL, status, reason, ct, out);
    }
    if (failure == 2U)
      return fs_pipeline_error(svc, arena, femu_slice_from_cstr(detail), femu_slice_from_cstr(""), true, NULL, status, reason, ct, out);
    if (failure == 3U) {
      bool recorded = wrong_type.len && strict_profile && fs_shape_recorded(shape_root, detail, producer != NULL);
      uint32_t typed = femu_result_wrong_type(wrong_type.len != 0U, strict_profile, recorded);
      if (typed == 1U)
        return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(detail), (femu_slice_t){0}, !producer, status, reason, ct, out);
      if (typed == 2U)
        return fs_pipeline_error_detail(svc, arena, femu_slice_from_cstr(detail), wrong_type, (femu_slice_t){0}, false, NULL, false, status, reason, ct, out);
      bool unobserved = !strncmp(detail, "FS_TEXT_QUERY: ", 15);
      if (strict_profile && !unobserved && detail != kDmlMissingName && strcmp(detail, "Subpipeline returned multiple results.") && strncmp(detail, "FS_GEO_QUERY:", 13))
        unobserved = !fs_shape_recorded(shape_root, detail, producer != NULL);
      return fs_pipeline_invalid(svc, arena, femu_slice_from_cstr(detail), femu_slice_from_cstr(""), !producer && unobserved, status, reason, ct, out);
    }
    if (err == FEMU_SVC_ERR_FAILED_PRECONDITION && tx->row_error == FEMU_SVC_OK) {
      svc->fs_err_detail_code = err;
      svc->fs_err_detail = detail;
      if (producer) producer->admission = err;
    }
    if (err != FEMU_SVC_OK) return reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
  }
  count = (size_t)fs_pipeline_apply_window(after.start, after.end, count);
  if (count) docs += (size_t)after.start;
  if (plan.has_removals && !fs_pipeline_apply_removals(&plan, false, docs, count, arena))
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  char at[FEMU_RFC3339_MAX_BYTES];
  if (!producer && femu_format_rfc3339(instant, true, at, NULL) != FEMU_CLOCK_OK)
    return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  svc_buf_t b;
  sbuf_init(&b, arena, 0U);
  if (!producer) {
    (void)sbuf_puts(&b, "[{");
    if (femu_pipeline_transaction_action(tx->owned, tx->commit, true) == 1U) {
      femu_slice_t encoded;
      if (femu_base64_std_encode(tx->token, arena, &encoded) != FEMU_CRYPTO_OK) {
        sbuf_free(&b);
        return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
      }
      (void)sbuf_puts(&b, "\"transaction\":");
      (void)sbuf_put_json_str(&b, encoded);
      (void)sbuf_put_byte(&b, ',');
    }
  }
  size_t batch_count = 0U;
  uint64_t batch_bytes = 0U, left = femu_result_budget(source.read, FS_PIPELINE_BASE_RESPONSE, false);
  fs_size_frame_t size_root = {0};
  for (size_t i = 0U; i < count; i++) {
    femu_fs_doc_t encoded_doc = docs[i];
    femu_value_t fields = {.kind = FEMU_VAL_MAP};
    uint32_t action = femu_result_fields(extended, plan.has_removals, selection != NULL, projected);
    if (action == 2U) {
      err = fs_pipeline_project(&encoded_doc, selection, arena);
      if (err != FEMU_SVC_OK) { sbuf_free(&b); return reply_svc_err_stream(svc, err, arena, status, reason, ct, out); }
    }
    if (action) fields = encoded_doc.fields_map;
    bool fits;
    err = fs_value_take(&encoded_doc.fields_map, arena, &size_root, &left, &fits);
    if (err != FEMU_SVC_OK) { sbuf_free(&b); return reply_svc_err_stream(svc, err, arena, status, reason, ct, out); }
    if (!fits) {
      sbuf_free(&b);
      return fs_pipeline_error(svc, arena, femu_slice_from_cstr(FEMU_PIPELINE_TOO_LARGE), (femu_slice_t){0}, true, NULL,
                               status, reason, ct, out);
    }
    if (producer) {
      docs[i] = encoded_doc;
      continue;
    }
    size_t pb_size;
    if (!fs_pipeline_document_size(&encoded_doc, arena, &pb_size)) {
      sbuf_free(&b); return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
    }
    uint64_t weight = femu_pipeline_sat_add((uint64_t)pb_size, 11U);
    if (femu_pipeline_batch_cut(batch_bytes, weight, batch_count > 0U)) {
      (void)sbuf_puts(&b, "],\"executionTime\":\"");
      (void)sbuf_puts(&b, at);
      (void)sbuf_puts(&b, "\"},{");
      batch_count = 0U; batch_bytes = 0U;
    }
    if (batch_count == 0U) (void)sbuf_puts(&b, "\"results\":[");
    else (void)sbuf_put_byte(&b, ',');
    batch_bytes = femu_pipeline_sat_add(batch_bytes, weight);
    batch_count++;
    uint32_t representation = femu_result_document(encoded_doc.name.len != 0U, encoded_doc.name.ptr != NULL, encoded_doc.omit_timestamps);
    if (representation == 1U) {
      femu_slice_t doc;
      if (!femu_fs_doc_to_json(&encoded_doc, NULL, arena, &doc)) { sbuf_free(&b); return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out); }
      (void)sbuf_put(&b, doc.ptr, doc.len);
    } else {
      (void)sbuf_put_byte(&b, '{');
      if (fields.u.map_val.count > 0U) {
        (void)sbuf_puts(&b, "\"fields\":{");
        for (size_t j = 0U; j < fields.u.map_val.count; j++) {
          if (j > 0U) (void)sbuf_put_byte(&b, ',');
          (void)sbuf_put_json_str(&b, fields.u.map_val.entries[j].key);
          (void)sbuf_put_byte(&b, ':');
          if (!write_value_json(&b, fields.u.map_val.entries[j].value)) b.oom = true;
        }
        (void)sbuf_put_byte(&b, '}');
      }
      if (representation == 2U) {
        if (fields.u.map_val.count > 0U) (void)sbuf_put_byte(&b, ',');
        (void)sbuf_puts(&b, "\"name\":");
        (void)sbuf_put_json_str(&b, encoded_doc.name);
      } else if (representation == 3U) {
        if (fields.u.map_val.count > 0U) (void)sbuf_put_byte(&b, ',');
        if (!sbuf_puts(&b, "\"createTime\":") || !fs_pipeline_json_time(&b, encoded_doc.create_time) ||
            !sbuf_puts(&b, ",\"updateTime\":") || !fs_pipeline_json_time(&b, encoded_doc.update_time)) b.oom = true;
      }
      (void)sbuf_put_byte(&b, '}');
    }
  }
  if (producer) {
    sbuf_free(&b);
    producer->docs = docs;
    producer->count = count;
    producer->at = femu_services_i128_to_ts(instant);
    *status = 200U;
    return true;
  }
  if (count > 0U) (void)sbuf_puts(&b, "],");
  (void)sbuf_puts(&b, "\"executionTime\":\"");
  (void)sbuf_puts(&b, at);
  (void)sbuf_puts(&b, "\"}]");
  if (!sbuf_finish_arena(&b, out)) return reply_svc_err_stream(svc, FEMU_SVC_ERR_OOM, arena, status, reason, ct, out);
  *status = 200U; *reason = "OK"; *ct = "application/json";
  return true;
}


/* Transactional writes are staged only once the complete answer fits.
 * A failure before handoff releases only the transaction this request opened. */
static bool fs_pipeline_collection(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t body, const femu_json_val_t *parsed_body, const femu_cel_auth_t *auth, bool admin, femu_i128_t now, femu_arena_t *arena,
    uint16_t *status, const char **reason, const char **ct, femu_slice_t *out, femu_grpc_producer_t *producer) {
  fs_pipeline_tx_t tx = {0};
  bool ok = fs_pipeline_evaluate(svc, proj, db, body, parsed_body, auth, admin, now, arena, status, reason, ct, out, producer, &tx);
  if (producer && tx.row_error != FEMU_SVC_OK) producer->admission = tx.row_error;
  bool write = tx.count && ok && *status == 200U;
  if (!tx.token.len && !write) return ok;
  uint32_t action = femu_pipeline_transaction_action(tx.owned, tx.commit, ok && *status == 200U);
  /* Keep a newly minted token cancellable until the transport queues the full
   * response (REST) or first message (gRPC), including a partial HTTP/2 send. */
  if (action == 1U && svc->rest_handoff) *svc->rest_handoff = tx.entry->tx_id;
  if (action == 1U && producer) {
    producer->owner = svc;
    producer->opened = now;
    memcpy(producer->token, tx.minted, sizeof(tx.minted));
  }
  if (action == 2U || write) {
    femu_cow_btree_t tree;
    fs_staged_write_t *writes;
    femu_i128_t commit_ns = now;
    bool mutated;
    femu_tx_entry_t *entry;
    femu_svc_err_t err = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT, proj, db, tx.ops, tx.count, tx.token.len != 0, tx.token,
                                           auth, admin, now, arena, &tree, &writes, &commit_ns, &mutated, &entry, NULL, true);
    if (err == FEMU_SVC_OK && entry && !tx.commit) {
      femu_btree_destroy(&tree);
      err = fs_dml_buffer(&tx);
    } else if (err == FEMU_SVC_OK) {
      err = try_commit_staged_write_batch(svc, proj, db, &tree, writes, tx.count, auth, admin, mutated, now, commit_ns, entry);
    }
    if (err == FEMU_SVC_OK) return ok;
    if (producer) producer->admission = err;
    ok = reply_svc_err_stream(svc, err, arena, status, reason, ct, out);
    action = femu_pipeline_transaction_action(tx.owned, tx.commit, false);
  }
  if (action == 3U) (void)tx_rollback(svc, proj, db, tx.token, now);
  return ok;
}
