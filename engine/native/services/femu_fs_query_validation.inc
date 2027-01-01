/* --- StructuredQuery validation (reference `decode.rs` decode_structured_query_in and
 * `query.rs` canonicalize_emulator). Every refusal here is INVALID_ARGUMENT. --- */

#define FEMU_FS_MAX_DISJUNCTIONS 30U

bool femu_services_canonical_field_path(femu_slice_t field_path, femu_arena_t *arena, femu_slice_t *out) {
  return fs_field_path_is_valid(field_path) && canonical_field_path(field_path, arena, out);
}

/* `FieldPath::parse` (`field_path.rs`): dot-separated segments, each either
 * `[A-Za-z_][A-Za-z0-9_]*` or backtick-quoted with only `` \` `` and `\\` as escapes. */
#include "femu_fs_query_fault.h"
#include "femu_fs_query_paths.h"
#include "femu_fs_query_reference.h"

_Static_assert(SIZE_MAX <= UINT64_MAX, "Path positions must fit in the diagnostic record");
_Static_assert(FS_FP_OK == 0 && FS_FP_EMPTY == 1 && FS_FP_EMPTY_SEGMENT == 2 && FS_FP_UNQUOTED == 3 &&
               FS_FP_UNTERMINATED == 4 && FS_FP_CONTROL == 5 && FS_FP_RESERVED == 6 &&
               FS_FP_SEGMENT_TOO_LONG == 7 && FS_FP_TOO_LONG == 8 && FEMU_FS_MAX_PATH_BYTES == 1500,
               "Path diagnostics follow the scanner's fault codes and decoded length limit");
_Static_assert(FEMU_MAX_NESTING_DEPTH == 20, "Timestamp descent follows the value decoder's limit");

static bool fs_field_path_scan(femu_slice_t fp, fs_fp_fault_t *fault, bool rest_mask) {
  fs_fp_fault_t ignored;
  if (fault == NULL) fault = &ignored;
  fault->kind = FS_FP_OK;
  if (fp.len == 0U) return fs_fp_fail(fault, (fs_fp_fault_t){.kind = FS_FP_EMPTY});
  size_t i = 0U;
  size_t segment = 0U;
  size_t total = 0U;
  fs_fp_fault_t first_invalid_segment = {.kind = FS_FP_OK};
  for (;;) {
    // tmt:ignore[comparison-boundary,comparison-margin] i > len differs only by reading past the trailing segment
    if (i >= fp.len || fp.ptr[i] == '.') {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_EMPTY_SEGMENT, segment, i, 0U});
    }
    size_t st = i;
    size_t seg_len;
    size_t raw_len;
    size_t control = SIZE_MAX;
    if (fp.ptr[i] == '`') {
      st = ++i;
      size_t escapes, control_at, control_escapes;
      i = femu_fs_fp_quoted_scan(fp.ptr, fp.len, st, &escapes, &control_at, &control_escapes);
      /* The scan stops at a backslash that escapes nothing, after the first control character it passed. */
      uint32_t quote_fault = femu_fs_query_quote_fault(rest_mask, control_at < fp.len, i < fp.len && fp.ptr[i] == 92U, i == fp.len);
      if (quote_fault != FS_FP_OK) {
        size_t offset = quote_fault == FS_FP_CONTROL ? control_at : quote_fault == FS_FP_UNTERMINATED ? st - 1U : i;
        return fs_fp_fail(fault, (fs_fp_fault_t){(fs_fp_fault_kind_t)quote_fault, segment, offset, 0U});
      }
      if (control_at < fp.len) control = control_at - st - control_escapes;
      raw_len = i - st;
      seg_len = raw_len - escapes;
      i++; /* closing backtick */
      if (i < fp.len && fp.ptr[i] != '.') return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_UNQUOTED, segment, i, 0U});
    } else {
      i = femu_fs_fp_ident_end(fp.ptr, fp.len, st);
      if (i < fp.len && fp.ptr[i] != '.') {
        fs_fp_fault_kind_t kind = femu_fs_fp_control_at(fp.ptr, fp.len, i) ? FS_FP_CONTROL : FS_FP_UNQUOTED;
        return fs_fp_fail(fault, (fs_fp_fault_t){kind, segment, i, 0U});
      }
      seg_len = i - st;
      raw_len = seg_len;
    }

    /* Escapes cannot change the underscores delimiting a reserved segment. */
    bool reserved = raw_len > 0U && femu_fs_reserved_name(fp.ptr + st, raw_len);
    uint32_t kind = femu_fs_query_segment_fault(seg_len, control != SIZE_MAX, reserved,
                                                reserved && femu_fs_query_name(fp.ptr + st, raw_len));
    uint32_t action = femu_fs_query_segment_action(kind, rest_mask, first_invalid_segment.kind);
    if (action != 0U) {
      fs_fp_fault_t invalid = {(fs_fp_fault_kind_t)kind, segment, kind == FS_FP_CONTROL ? control : st,
                               kind == FS_FP_SEGMENT_TOO_LONG ? seg_len : 0U};
      if (action == 1U) return fs_fp_fail(fault, invalid);
      first_invalid_segment = invalid;
    }
    total += seg_len;
    if (!rest_mask && total > FEMU_FS_MAX_PATH_BYTES) {
      return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, st, total});
    }
    if (i == fp.len) break;
    i++; /* dot */
    total++;
    segment++;
  }
  if (first_invalid_segment.kind != FS_FP_OK) return fs_fp_fail(fault, first_invalid_segment);
  if (rest_mask && !femu_fs_rest_mask_length_allowed(total)) {
    return fs_fp_fail(fault, (fs_fp_fault_t){FS_FP_TOO_LONG, segment, i, total});
  }
  fault->bytes = total;
  return true;
}

static bool fs_field_path_is_valid(femu_slice_t fp) { return fs_field_path_scan(fp, NULL, false); }

/* Use the complete grammar pass for FieldPath::parse. Unlike a REST mask, a stored path may be exactly 1500 bytes. */
bool femu_services_config_field_path(femu_slice_t path, femu_arena_t *arena, femu_slice_t *out, char *reason, size_t cap) {
  fs_fp_fault_t fault;
  bool ok = fs_field_path_scan(path, &fault, true);
  if (femu_fs_query_config_path(ok, fault.kind, (size_t)fault.bytes)) {
    if (canonical_field_path(path, arena, out)) return true;
    snprintf(reason, cap, "out of memory");
    return false;
  }
  switch (fault.kind) {
    case FS_FP_EMPTY: snprintf(reason, cap, "field path is empty"); break;
    case FS_FP_EMPTY_SEGMENT: snprintf(reason, cap, "field path segment %zu is empty", (size_t)fault.segment); break;
    case FS_FP_UNQUOTED: snprintf(reason, cap, "character at byte %zu must be backtick-quoted", (size_t)fault.offset); break;
    case FS_FP_UNTERMINATED: snprintf(reason, cap, "unterminated backtick quote at byte %zu", (size_t)fault.offset); break;
    case FS_FP_CONTROL: snprintf(reason, cap, "control character at byte %zu", (size_t)fault.offset); break;
    case FS_FP_RESERVED: snprintf(reason, cap, "segment %zu matches the reserved pattern __.*__", (size_t)fault.segment); break;
    case FS_FP_SEGMENT_TOO_LONG:
      snprintf(reason, cap, "segment %zu is %zu bytes, maximum is 1500", (size_t)fault.segment, (size_t)fault.bytes);
      break;
    case FS_FP_TOO_LONG: snprintf(reason, cap, "field path is %zu bytes, maximum is 1500", (size_t)fault.bytes); break;
    case FS_FP_OK: break;
  }
  return false;
}


static const char *fs_property_path_grammar_error(femu_arena_t *arena, femu_slice_t fp, bool limit_echo) {
  bool cut = false;
  int n = limit_echo ? (int)femu_fs_echo_len(fp.ptr, fp.len, &cut) : (int)fp.len;
  return fs_fmt(arena,
                "Invalid property path \"%.*s%s\". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), "
                "and quoted property paths must match regex (`(?:[^`\\\\]|(?:\\\\.))+`)",
                n, (const char *)fp.ptr, cut ? "..." : "");
}

/* Production's refusal of a property path (`query_messages.rs` `property_path_error`); NULL for a path that parses. */
static const char *fs_field_path_refusal(femu_arena_t *arena, femu_slice_t fp) {
  fs_fp_fault_t fault;
  if (fs_field_path_scan(fp, &fault, false)) return NULL;
  bool cut = false;
  int n;
  uint32_t message = femu_fs_query_path_message(fault.kind, fault.offset < fp.len && fp.ptr[fault.offset] == '[');
  if (message == 1U) return "Invalid empty property path string.";
  if (message == 2U) return "property path is longer than 1500 bytes.";
  if (message == 3U) {
    /* Quote the raw dot-delimited piece with the reported index, including any backticks. */
    size_t st = 0U;
    for (size_t k = 0U; st <= fp.len; k++) {
      size_t end = femu_fs_fp_dot_at(fp.ptr, fp.len, st);
      if (k == fault.segment) {
        femu_slice_t piece = femu_slice_from_bytes(fp.ptr + st, end - st);
        n = (int)femu_fs_echo_len(piece.ptr, piece.len, &cut);
        return fs_fmt(arena, "Invalid reserved name in field path %.*s%s", n, (const char *)piece.ptr, cut ? "..." : "");
      }
      if (end == fp.len) break;
      st = end + 1U;
    }
  }
  if (message == 4U) return "Invalid property path";
  return fs_property_path_grammar_error(arena, fp, true);
}

const char *femu_fs_admin_field_error(femu_arena_t *arena, femu_slice_t path) {
  return fs_field_path_refusal(arena, path);
}

/* REST GetDocument and writes use the shared decoder; list syntax is checked separately below. */
static const char *fs_rest_mask_fault_message(femu_arena_t *arena, femu_slice_t path, fs_fp_fault_t fault) {
  switch (femu_fs_query_mask_message(fault.kind, path.len)) {
    case FS_FP_EMPTY: return "invalid field path: field path is empty";
    case 9U: return fs_property_path_grammar_error(arena, path, false);
    case FS_FP_EMPTY_SEGMENT:
      return fs_fmt(arena, "invalid field path: field path segment %zu is empty", (size_t)fault.segment);
    case FS_FP_UNQUOTED: return fs_fmt(arena, "invalid field path: character at byte %zu must be backtick-quoted", (size_t)fault.offset);
    case FS_FP_UNTERMINATED: return fs_fmt(arena, "invalid field path: unterminated backtick quote at byte %zu", (size_t)fault.offset);
    case FS_FP_CONTROL: return fs_fmt(arena, "invalid field path: control character at byte %zu", (size_t)fault.offset);
    case FS_FP_RESERVED: return fs_fmt(arena, "invalid field path: segment %zu matches the reserved pattern __.*__", (size_t)fault.segment);
    case FS_FP_SEGMENT_TOO_LONG:
      return fs_fmt(arena, "invalid field path: segment %zu is %zu bytes, maximum is 1500", (size_t)fault.segment, (size_t)fault.bytes);
    case FS_FP_TOO_LONG: return "property path is longer than 1500 bytes.";
    case FS_FP_OK: return NULL;
  }
  return NULL;
}

static femu_svc_err_t fs_rest_mask_check(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask, bool list) {
  fs_fp_fault_t first_length_fault = {.kind = FS_FP_OK};
  for (size_t i = 0U; i < mask->count; i++) {
    femu_slice_t path = mask->field_paths[i];
    fs_fp_fault_t fault;
    if (fs_field_path_scan(path, &fault, true)) continue;
    uint32_t action = femu_fs_query_mask_action(list, fault.kind, first_length_fault.kind);
    if (action == 1U) first_length_fault = fault;
    if (action == 1U || action == 2U) continue;
    if (action == 3U || action == 4U) {
      const char *problem = action == 3U ? "Invalid empty property path string." : fs_property_path_grammar_error(arena, path, true);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    }
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_rest_mask_fault_message(arena, path, fault));
  }
  if (first_length_fault.kind != FS_FP_OK) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_rest_mask_fault_message(arena, (femu_slice_t){0}, first_length_fault));
  }
  return FEMU_SVC_OK;
}

/* Whether the strict profile refuses a write's update mask, leaving production's text: a path that does not parse
 * (`fs_field_path_refusal`), or one of 1,500 decoded bytes or more (reference adapter-grpc `encode.rs`
 * `decode_mask`: "Production accepts 1,499 decoded field-path bytes in a mask but rejects 1,500; the stored-field
 * path limit is a distinct inclusive boundary"). The emulator profile keeps its own bound and text. */
static bool fs_update_mask_refused(femu_services_t *svc, femu_arena_t *arena, const femu_fs_mask_t *mask) {
  if (svc->profile.kind != FEMU_PROFILE_STRICT) return false;
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    femu_slice_t fp = mask->field_paths[i];
    fs_fp_fault_t fault;
    if (!fs_field_path_scan(fp, &fault, false)) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, fp));
      return true;
    }
    if (!femu_fs_rest_mask_length_allowed((size_t)fault.bytes)) {
      (void)fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "property path is longer than 1500 bytes.");
      return true;
    }
  }
  return false;
}

static bool fs_mask_paths_are_valid(const femu_fs_mask_t *mask) {
  for (size_t i = 0U; mask != NULL && i < mask->count; i++) {
    if (!fs_field_path_is_valid(mask->field_paths[i])) return false;
  }
  return true;
}

/* The document a query, listing or collection-id listing hangs below: empty for the database
 * root, else `collection/document` pairs whose every segment is a valid id. */
static bool fs_parent_doc_is_valid(femu_slice_t rel) {
  if (rel.len == 0U) return true;
  size_t start = 0U;
  bool document = false;
  for (;;) {
    size_t end = femu_fs_byte_at(rel.ptr, rel.len, start, '/');
    femu_slice_t id = femu_slice_from_bytes(rel.ptr + start, end - start);
    uint64_t key;
    bool valid = femu_fs_query_key_segment(femu_firestore_validate_id(id), !document, femu_ok_numeric_id(id.ptr, id.len, &key));
    uint32_t step = femu_fs_query_parent_step(valid, end == rel.len, document);
    if (step != 1U) return step == 2U;
    start = end + 1U;
    document = !document;
  }
}

static bool fs_value_timestamps_in_range(const femu_value_t *v, uint32_t depth) {
  if (v == NULL) return true;
  uint32_t action = femu_fs_query_timestamp_action(v->kind, depth);
  if (action == 1U) return femu_fs_timestamp_seconds_ok(v->u.timestamp_val.seconds);
  if (action == 2U) {
    // tmt:ignore[comparison-boundary,comparison-margin] i <= count only reads one item past the array
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      if (!fs_value_timestamps_in_range(&v->u.array_val.items[i], depth + 1U)) return false;
    }
  } else if (action == 3U) {
    for (size_t i = 0U; i < v->u.map_val.count; i++) {
      if (!fs_value_timestamps_in_range(v->u.map_val.entries[i].value, depth + 1U)) return false;
    }
  }
  return true;
}

/* Whether a reference names something below the documents of the database the request addresses. */
static bool fs_reference_within(femu_slice_t name, femu_slice_t project, femu_slice_t database) {
  const femu_slice_t parts[] = {femu_slice_from_cstr("projects/"), project, femu_slice_from_cstr("/databases/"), database,
                                femu_slice_from_cstr("/documents/")};
  size_t at = 0U;
  for (size_t i = 0U; i < sizeof(parts) / sizeof(*parts); ++i) {
    if (parts[i].len == 0U) continue;
    if (name.len == 0U || !femu_fs_query_reference_piece(name.ptr, name.len, at, parts[i].ptr, parts[i].len)) return false;
    at += parts[i].len;
  }
  return true;
}

/* The database part of a caller's reference, as a refusal may quote it: everything before the fourth `/`. One that is
 * longer than any real name, or holds a control character, is not repeated, so that no caller writes our log lines. */
static femu_slice_t fs_quotable_database(femu_slice_t name) {
  size_t end = name.len == 0U ? 0U : femu_fs_query_database_end(name.ptr, name.len);
  if (end == 161U) return femu_slice_from_cstr("[unprintable reference]");
  return femu_slice_from_bytes(name.ptr, end);
}

/* Whether `name`, already known to lie in a database, has the shape of a document name: pairs of a collection and an ID,
 * or one of the two bounds of a collection that the Admin SDK's `recursiveDelete` compares with. */
static bool fs_reference_names_document(femu_slice_t name) {
  _Static_assert(FEMU_PATH_OK == 0 && FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED == 7, "femu_fs_query_key_segment names these faults");
  size_t after_database;
  size_t start = femu_svc_document_start(name.ptr, name.len, &after_database);
  if (start == 0U) return false;
  size_t segments = femu_svc_document_segments(name.ptr, start, name.len);
  if (segments % 2U != 0U || femu_svc_name_limit(segments, name.len - start) != 0U) return false;
  bool collection = true;
  for (size_t at = start; at <= name.len; ++at) {
    size_t end = femu_svc_find(name.ptr, at, name.len, '/');
    const uint8_t *segment = name.ptr + at;
    size_t bytes = femu_fs_query_key_bytes(segment, end - at, collection);
    uint64_t number;
    uint32_t fault = (uint32_t)femu_firestore_validate_id(femu_slice_from_bytes(segment, bytes));
    if (!femu_fs_query_key_segment(fault, collection, femu_ok_numeric_id(segment, bytes, &number))) return false;
    collection = !collection;
    at = end;
  }
  return true;
}

/* A reference used as a document key must lie in the database the request addresses. Production also refuses one that
 * names no document; the emulator profile compares it as it is. */
static bool fs_reference_in_database(const femu_value_t *value, femu_slice_t project, femu_slice_t database, bool production,
                                     femu_arena_t *arena, const char **why) {
  bool is_reference = value->kind == FEMU_VAL_REFERENCE;
  femu_slice_t name = is_reference ? value->u.slice_val : (femu_slice_t){0};
  bool same_database = is_reference && fs_reference_within(name, project, database);
  bool parsed = same_database && production && fs_reference_names_document(name);
  uint32_t action = femu_fs_query_reference_action(is_reference, same_database, production, parsed);
  if (action == 0U) return true;
  if (action == 1U) {
    *why = "__key__ filter value must be a Key";
    return false;
  }
  if (action == 2U) {
    femu_slice_t other = fs_quotable_database(name);
    *why = fs_fmt(arena, "The request was for database 'projects/%.*s/databases/%.*s' but was attempting to access database '%.*s'",
                  (int)project.len, (const char *)project.ptr, (int)database.len, (const char *)database.ptr,
                  (int)other.len, (const char *)other.ptr);
    return false;
  }
  static const char kName[] = "Document name ";
  *why = fs_doc_name_refusal(arena, name, true);
  if (*why && strncmp(*why, kName, sizeof(kName) - 1U) == 0 && strstr(*why, "\" lacks \"/\" "))
    *why = fs_fmt(arena, "Document parent name %s", *why + sizeof(kName) - 1U);
  return false;
}

/* Cursor values that stand where `__name__` is ordered are document keys too. */
static const char *fs_cursor_key_refusal(const femu_structured_query_t *query, const femu_query_order_t *orders, size_t order_count,
                                         femu_slice_t project, femu_slice_t database) {
  const femu_query_cursor_t *const cursors[] = {&query->start_at, &query->end_at};
  for (size_t c = 0U; c < sizeof(cursors) / sizeof(*cursors); ++c) {
    if (!cursors[c]->present) continue;
    size_t count = femu_fs_query_cursor_prefix(order_count, cursors[c]->value_count);
    for (size_t i = 0U; i < count; ++i) {
      const femu_value_t *value = &cursors[c]->values[i];
      femu_slice_t field = orders[i].field_path;
      if (field.len > 0U && femu_fs_query_name(field.ptr, field.len) && value->kind == FEMU_VAL_REFERENCE &&
          !fs_reference_within(value->u.slice_val, project, database))
        return "The cursor key is in a different database than the query";
    }
  }
  return NULL;
}

/* Production's refusal of a cursor key that is no document of the database: a collection in its own words. */
static const char *fs_cursor_document_refusal(const femu_value_t *value, femu_arena_t *arena) {
  static const char *const kNotDocument = "Cursor __key__ value is not a document reference.";
  if (value->kind != FEMU_VAL_REFERENCE) return kNotDocument;
  femu_slice_t name = value->u.slice_val;
  femu_doc_path_view_t view;
  if (femu_firestore_parse_document_path(name, &view) == FEMU_PATH_OK) return NULL;
  if (name.len == 0U || !femu_fs_query_cursor_collection(name.ptr, name.len)) return kNotDocument;
  bool cut;
  int n = (int)femu_fs_echo_len(name.ptr, name.len, &cut);
  const char *text = fs_fmt(arena, "Document parent name \"%.*s%s\" lacks \"/\" at index %zu.", n, (const char *)name.ptr, cut ? "..." : "", name.len);
  return text ? text : kNotDocument;
}

static bool fs_value_structural_eq(const femu_value_t *a, const femu_value_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_VAL_NULL: return true;
    case FEMU_VAL_BOOL: return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64: return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: return a->u.double_val == b->u.double_val;
    case FEMU_VAL_TIMESTAMP:
      return femu_fs_query_timestamp_equal(a->u.timestamp_val.seconds, a->u.timestamp_val.nanos,
                                            b->u.timestamp_val.seconds, b->u.timestamp_val.nanos);
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE: return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!fs_value_structural_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        if (a->u.vector_val.dims[i] != b->u.vector_val.dims[i]) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        const femu_value_t *bv = NULL;
        for (size_t j = 0U; j < b->u.map_val.count; j++) {
          if (femu_slice_eq(a->u.map_val.entries[i].key, b->u.map_val.entries[j].key)) {
            bv = b->u.map_val.entries[j].value;
            break;
          }
        }
        if (bv == NULL || a->u.map_val.entries[i].value == NULL ||
            !fs_value_structural_eq(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
    default: return femu_fs_stored_equal(a, b);
  }
}

static bool fs_filter_leaf_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a->kind != b->kind || !femu_fs_query_leaf_kind(a->kind) || cmp_field_path_canonical(a->field_path, b->field_path) != 0) return false;
  if (a->kind == FEMU_FILTER_UNARY) return a->uop == b->uop;
  return a->fop == b->fop && fs_value_structural_eq(&a->value, &b->value);
}

/* Canonicalization drops a leaf that repeats an earlier sibling. */
static bool fs_filter_child_is_duplicate(const femu_query_filter_t *parent, size_t idx) {
  if (!femu_fs_query_leaf_kind(parent->subfilters[idx].kind)) return false;
  for (size_t k = 0U; k < idx; k++) {
    if (fs_filter_leaf_eq(&parent->subfilters[k], &parent->subfilters[idx])) return true;
  }
  return false;
}

typedef struct {
  size_t negations;   /* NOT_EQUAL, NOT_IN, IS_NOT_NAN, IS_NOT_NULL over the whole tree */
  bool has_not_in;
  bool has_in_or_any; /* IN or ARRAY_CONTAINS_ANY */
  bool has_or;        /* an OR that keeps two or more distinct children */
  bool kindless;
  bool production;    /* given: production's own refusals apply */
} fs_filter_census_t;

/* Indexed by the proved diagnostic slot for a field operator. */
static const char *const kFsQueryOperatorNames[] = {"ARRAY_CONTAINS", "IN", "NOT_IN", "ARRAY_CONTAINS_ANY"};
_Static_assert(sizeof(kFsQueryOperatorNames) / sizeof(*kFsQueryOperatorNames) == 4U, "Array operator diagnostics");
_Static_assert(FEMU_MAX_FIELD_NAME_BYTES == 1500, "Nested map keys use the stored field name limit");

/* `*why`: production's text for the refusal (NULL: none recorded), formatted in `arena`. */
static bool fs_value_has_overlong_key(const femu_value_t *value, size_t key_len) {
  uint32_t action = femu_fs_query_key_walk(key_len <= FEMU_MAX_FIELD_NAME_BYTES && value != NULL ? value->kind : 0U, key_len);
  if (action == 1U) return true;
  if (action == 3U) {
    for (size_t i = 0U; i < value->u.map_val.count; i++) {
      const femu_map_entry_t *entry = &value->u.map_val.entries[i];
      if (fs_value_has_overlong_key(entry->value, entry->key.len)) return true;
    }
  } else if (action == 2U) {
    for (size_t i = 0U; i < value->u.array_val.count; i++) {
      if (fs_value_has_overlong_key(&value->u.array_val.items[i], 0U)) return true;
    }
  }
  return false;
}

static bool fs_query_map_size_valid(femu_slice_t path, const femu_value_t *value, femu_arena_t *arena) {
  if (!fs_value_has_overlong_key(value, 0U)) return true;
  if (!fs_field_path_is_valid(path)) return true;
  femu_slice_t field;
  if (canonical_field_path(path, arena, &field))
    s_fs_map_detail = fs_fmt(arena, "value for %.*s is too large to be used in a query", (int)field.len, (const char *)field.ptr);
  return false;
}

static bool fs_validate_filter_node(const femu_query_filter_t *f,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    uint32_t depth,
                                    fs_filter_census_t *census,
                                    femu_arena_t *arena,
                                    const char **why) {
  if (f == NULL) return true;
  // tmt:ignore[comparison-boundary,integer-threshold] parse_json_filter and pb_parse_filter_msg refuse filters nested more than 16 deep
  if (depth > 32U) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    size_t distinct = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      distinct++;
      if (!fs_validate_filter_node(&f->subfilters[i], proj, db, depth + 1U, census, arena, why)) return false;
    }
    census->has_or = femu_fs_query_disjunction(f->kind, distinct, census->has_or);
    return true;
  }
  if (!fs_field_path_is_valid(f->field_path)) {
    *why = fs_field_path_refusal(arena, f->field_path);
    return false;
  }
  if (census->production) {
    bool key = cmp_field_path_canonical(f->field_path, femu_slice_from_cstr("__name__")) == 0;
    if (key && f->kind == FEMU_FILTER_UNARY) {
      *why = "__key__ filter value must be a Key";
      return false;
    }
    if (key && (f->fop == FEMU_QOP_ARRAY_CONTAINS || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY)) {
      *why = "the name __key__ is reserved";
      return false;
    }
    if (!key && census->kindless) {
      *why = fs_fmt(arena, "kind is required for filter: %.*s", (int)f->field_path.len, (const char *)f->field_path.ptr);
      return false;
    }
  }
  uint32_t effect = femu_fs_query_census(f->kind, f->kind == FEMU_FILTER_UNARY ? (uint32_t)f->uop : (uint32_t)f->fop);
  if (f->kind == FEMU_FILTER_UNARY) {
    if (effect == 1U) census->negations++;
    return true;
  }
  if (!fs_value_timestamps_in_range(&f->value, 0U)) return false;
  bool array = f->value.kind == FEMU_VAL_ARRAY;
  uint32_t operand = femu_fs_query_operand(f->fop, array, array ? f->value.u.array_val.count : 0U);
  if (operand == 1U) {
    *why = fs_fmt(arena, "'%s' requires an ArrayValue.", kFsQueryOperatorNames[femu_fs_query_operator_slot(f->fop)]);
    return false;
  }
  if (operand == 2U) {
    *why = fs_fmt(arena, "'%s' requires an non-empty ArrayValue.", kFsQueryOperatorNames[femu_fs_query_operator_slot(f->fop)]);
    return false;
  }
  if (femu_slice_eq(f->field_path, femu_slice_from_cstr("__name__"))) {
    /* "__key__ filter value must be a Key", and a key of this database. */
    if (f->value.kind == FEMU_VAL_ARRAY) {
      const femu_value_t *items = f->value.u.array_val.items;
      const size_t count = f->value.u.array_val.count;
      /* The references of a list are checked before the kinds of its other items. */
      bool keys = operand == 3U;
      for (size_t i = 0U; i < count; i++) {
        if (items[i].kind != FEMU_VAL_REFERENCE) keys = false;
        else if (!fs_reference_in_database(&items[i], proj, db, census->production, arena, why)) return false;
      }
      if (!keys) {
        *why = "__key__ filter value must be a Key";
        return false;
      }
    } else if (!fs_reference_in_database(&f->value, proj, db, census->production, arena, why)) {
      return false;
    }
  }
  if (effect == 1U || effect == 2U) census->negations++;
  if (effect == 2U) census->has_not_in = true;
  if (effect == 3U) census->has_in_or_any = true;
  return true;
}

/* A long IN or ARRAY_CONTAINS_ANY takes priority over any NOT_IN violation. Remember an excessive NOT_IN during the same traversal. */
static const femu_query_filter_t *fs_filter_overfull_in(const femu_query_filter_t *f, bool *overfull_not_in) {
  if (f == NULL) return NULL;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      const femu_query_filter_t *hit = fs_filter_overfull_in(&f->subfilters[i], overfull_not_in);
      if (hit != NULL) return hit;
    }
    return NULL;
  }
  if (f->kind != FEMU_FILTER_FIELD) return NULL;
  bool in = f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY;
  if ((!in && f->fop != FEMU_QOP_NOT_IN) || f->value.kind != FEMU_VAL_ARRAY) return NULL;
  size_t count = f->value.u.array_val.count;
  if (!in && !femu_fs_query_not_in_ok(count)) *overfull_not_in = true;
  return in && femu_fs_in_values_overfull(count) ? f : NULL;
}

/* The most filters of operator `op` that any one disjunction holds. */
static size_t fs_filter_max_per_disjunction(const femu_query_filter_t *f, femu_query_fop_t op) {
  if (f == NULL) return 0U;
  if (f->kind == FEMU_FILTER_AND) {
    size_t sum = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_child_is_duplicate(f, i)) continue;
      sum = femu_fs_query_width(true, sum, fs_filter_max_per_disjunction(&f->subfilters[i], op), SIZE_MAX);
    }
    return sum;
  }
  if (f->kind == FEMU_FILTER_OR) {
    size_t best = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      size_t m = fs_filter_max_per_disjunction(&f->subfilters[i], op);
      best = femu_fs_query_width(false, best, m, SIZE_MAX);
    }
    return best;
  }
  return (f->kind == FEMU_FILTER_FIELD && f->fop == op) ? 1U : 0U;
}

static bool fs_filter_tree_eq(const femu_query_filter_t *a, const femu_query_filter_t *b) {
  if (a == b) return true;
  if (a == NULL || b == NULL) return false;
  bool equal_count = a->kind == b->kind && !femu_fs_query_leaf_kind(a->kind) && a->sub_count == b->sub_count;
  uint32_t action = femu_fs_query_tree_action(a->kind, b->kind, equal_count);
  if (action == 0U) return false;
  if (action == 1U) return fs_filter_leaf_eq(a, b);
  for (size_t i = 0U; i < a->sub_count; i++) {
    bool found = false;
    for (size_t j = 0U; j < b->sub_count; j++) {
      if (fs_filter_tree_eq(&a->subfilters[i], &b->subfilters[j])) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

static bool fs_canonicalize_filter(const femu_query_filter_t *f,
                                   femu_arena_t *arena,
                                   const femu_query_filter_t **out) {
  *out = NULL;
  if (f == NULL) return true;
  if (femu_fs_query_leaf_kind(f->kind)) {
    *out = f;
    return true;
  }
  size_t cap = 0U;
  const femu_query_filter_t **kids = NULL;
  if (f->sub_count > 0U) {
    if (!femu_fs_query_array_fits(f->sub_count, 0U, SIZE_MAX / sizeof(*kids))) return false;
    kids = (const femu_query_filter_t **)femu_arena_alloc(arena, f->sub_count * sizeof(*kids));
    if (kids == NULL) return false;
  }
  size_t flat_cap = 0U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (!fs_canonicalize_filter(&f->subfilters[i], arena, &kids[i])) return false;
    if (kids[i] == NULL) continue;
    size_t width = femu_fs_query_flat_width(f->kind, kids[i]->kind, kids[i]->kind == f->kind ? kids[i]->sub_count : 0U);
    if (!femu_fs_query_array_fits(flat_cap, width, SIZE_MAX / sizeof(femu_query_filter_t))) return false;
    flat_cap += width;
  }
  if (flat_cap == 0U) return true;
  femu_query_filter_t *flat =
      (femu_query_filter_t *)femu_arena_alloc(arena, flat_cap * sizeof(femu_query_filter_t));
  if (flat == NULL) return false;
  for (size_t i = 0U; i < f->sub_count; i++) {
    const femu_query_filter_t *c = kids[i];
    if (c == NULL) continue;
    bool flatten = c->kind == f->kind;
    const femu_query_filter_t *items = flatten ? c->subfilters : c;
    size_t count = femu_fs_query_flat_width(f->kind, c->kind, flatten ? c->sub_count : 0U);
    for (size_t j = 0U; j < count; j++) {
      bool dup = false;
      if (flat_cap <= 256U) {
        for (size_t k = 0U; k < cap; k++) {
          if (fs_filter_tree_eq(&flat[k], &items[j])) {
            dup = true;
            break;
          }
        }
      }
      if (!dup) flat[cap++] = items[j];
    }
  }
  if (cap == 0U) return true;
  if (cap == 1U) {
    *out = &flat[0];
    return true;
  }
  femu_query_filter_t *node = (femu_query_filter_t *)femu_arena_alloc(arena, sizeof(femu_query_filter_t));
  if (node == NULL) return false;
  memset(node, 0, sizeof(*node));
  node->kind = f->kind;
  node->subfilters = flat;
  node->sub_count = cap;
  *out = node;
  return true;
}

/* Exact DNF disjunction count and total filter occurrences across all disjunctions on a canonical filter. */
static void fs_filter_dnf_stats(const femu_query_filter_t *f, uint64_t *out_disj, uint64_t *out_comps) {
  if (f == NULL) {
    *out_disj = 1U;
    *out_comps = 0U;
    return;
  }
  if (f->kind == FEMU_FILTER_AND) {
    uint64_t d = 1U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      c = femu_fs_dnf_and_comps(c, d, cc, cd);
      d = femu_fs_sat_mul_u64(d, cd);
    }
    *out_disj = d;
    *out_comps = c;
    return;
  }
  if (f->kind == FEMU_FILTER_OR) {
    uint64_t d = 0U;
    uint64_t c = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t cd = 1U, cc = 0U;
      fs_filter_dnf_stats(&f->subfilters[i], &cd, &cc);
      d = femu_fs_sat_add_u64(d, cd);
      c = femu_fs_sat_add_u64(c, cc);
    }
    *out_disj = d == 0U ? 1U : d;
    *out_comps = c;
    return;
  }
  bool field = f->kind == FEMU_FILTER_FIELD;
  bool array = field && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) && f->value.kind == FEMU_VAL_ARRAY;
  uint64_t rows = femu_fs_query_leaf_rows(field, field ? f->fop : 0U, array, array ? f->value.u.array_val.count : 0U);
  *out_disj = rows;
  *out_comps = rows;
}

/* Per-disjunction counts for (total, has_ac, has_aca, has_both) in a canonical filter's DNF. */
static void fs_filter_ac_combo_stats(const femu_query_filter_t *f,
                                     uint64_t *out_total,
                                     uint64_t *out_ac,
                                     uint64_t *out_aca,
                                     uint64_t *out_both) {
  if (f == NULL) {
    *out_total = 1U;
    *out_ac = 0U;
    *out_aca = 0U;
    *out_both = 0U;
    return;
  }
  if (f->kind == FEMU_FILTER_OR) {
    uint64_t t = 0U, ac = 0U, aca = 0U, both = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t ct = 0U, cac = 0U, caca = 0U, cboth = 0U;
      fs_filter_ac_combo_stats(&f->subfilters[i], &ct, &cac, &caca, &cboth);
      t = femu_fs_sat_add_u64(t, ct);
      ac = femu_fs_sat_add_u64(ac, cac);
      aca = femu_fs_sat_add_u64(aca, caca);
      both = femu_fs_sat_add_u64(both, cboth);
    }
    *out_total = t == 0U ? 1U : t;
    *out_ac = ac;
    *out_aca = aca;
    *out_both = both;
    return;
  }
  if (f->kind == FEMU_FILTER_AND) {
    /* Track counts of disjunctions in 4 disjoint classes: none, only_ac, only_aca, both. */
    uint64_t n0 = 1U, nac = 0U, naca = 0U, nboth = 0U;
    for (size_t i = 0U; i < f->sub_count; i++) {
      uint64_t ct = 0U, cac = 0U, caca = 0U, cboth = 0U;
      fs_filter_ac_combo_stats(&f->subfilters[i], &ct, &cac, &caca, &cboth);
      uint64_t co_ac = cac >= cboth ? (cac - cboth) : 0U;
      uint64_t co_aca = caca >= cboth ? (caca - cboth) : 0U;
      uint64_t c0 = femu_fs_query_remaining(ct, co_ac, co_aca, cboth);
      uint64_t next0 = femu_fs_sat_mul_u64(n0, c0);
      uint64_t next_ac = femu_fs_sat_add_u64(
          femu_fs_sat_add_u64(femu_fs_sat_mul_u64(n0, co_ac), femu_fs_sat_mul_u64(nac, c0)),
          femu_fs_sat_mul_u64(nac, co_ac));
      uint64_t next_aca = femu_fs_sat_add_u64(
          femu_fs_sat_add_u64(femu_fs_sat_mul_u64(n0, co_aca), femu_fs_sat_mul_u64(naca, c0)),
          femu_fs_sat_mul_u64(naca, co_aca));
      uint64_t next_tot = femu_fs_sat_mul_u64(femu_fs_sat_add_u64(femu_fs_sat_add_u64(n0, nac), femu_fs_sat_add_u64(naca, nboth)), ct);
      uint64_t non_both = femu_fs_sat_add_u64(femu_fs_sat_add_u64(next0, next_ac), next_aca);
      uint64_t next_both = next_tot >= non_both ? (next_tot - non_both) : 0U;
      n0 = next0;
      nac = next_ac;
      naca = next_aca;
      nboth = next_both;
    }
    *out_total = femu_fs_sat_add_u64(femu_fs_sat_add_u64(n0, nac), femu_fs_sat_add_u64(naca, nboth));
    *out_ac = femu_fs_sat_add_u64(nac, nboth);
    *out_aca = femu_fs_sat_add_u64(naca, nboth);
    *out_both = nboth;
    return;
  }
  bool field = f->kind == FEMU_FILTER_FIELD;
  bool array = field && (f->fop == FEMU_QOP_IN || f->fop == FEMU_QOP_ARRAY_CONTAINS_ANY) && f->value.kind == FEMU_VAL_ARRAY;
  *out_total = femu_fs_query_array_rows(field, field ? f->fop : 0U, array, array ? f->value.u.array_val.count : 0U,
                                        out_ac, out_aca);
  *out_both = 0U;
}

_Static_assert(FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS == 64 && FEMU_FS_MAX_DISJUNCTIONS == 30, "Standard query reporting limits");

static void fs_record_observed_limit_warning(femu_services_t *svc, uint8_t kind) {
  if (svc != NULL && femu_fs_query_warning_room(svc->observed_limit_warning_count, 1U) != 0U) {
    svc->observed_limit_warnings[svc->observed_limit_warning_count++] = kind;
  }
}


static void fs_append_normalized_field_path(femu_sbuf_t *sb, femu_slice_t fp) {
  size_t position = 0U;
  uint8_t scratch[FS_PATH_SCRATCH];
  while (position < fp.len) {
    if (position) (void)femu_sbuf_put_byte(sb, '.');
    femu_slice_t segment, raw;
    if (!fs_next_field_segment(fp, &position, scratch, sizeof(scratch), &segment, &raw)) {
      /* Its escapes are already the canonical ones: put it back as written. */
      (void)femu_sbuf_put_byte(sb, '`');
      (void)femu_sbuf_put(sb, raw.ptr, raw.len);
      (void)femu_sbuf_put_byte(sb, '`');
      continue;
    }
    if (femu_fs_simple_ident(segment.ptr, segment.len)) {
      (void)femu_sbuf_put(sb, segment.ptr, segment.len);
    } else {
      (void)femu_sbuf_put_byte(sb, '`');
      for (size_t j = 0U; j < segment.len; j++) {
        uint8_t b = segment.ptr[j];
        if (femu_fs_segment_escape(b)) (void)femu_sbuf_put_byte(sb, '\\');
        (void)femu_sbuf_put_byte(sb, b);
      }
      (void)femu_sbuf_put_byte(sb, '`');
    }
  }
}

/* Production's refusal of a collection id in a query's `from` (`query_messages.rs` `collection_id_error`); NULL when
 * production's text is not known. */
static const char *fs_collection_id_refusal(femu_arena_t *arena, femu_slice_t id) {
  bool cut = false;
  int n = (int)femu_fs_echo_len(id.ptr, id.len, &cut);
  switch (femu_fs_collection_refusal(id.ptr, id.len)) {
    case 1U: return "The query kind is longer than 1500 bytes.";
    case 2U:
      return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it contains \"/\".", n, (const char *)id.ptr,
                    cut ? "..." : "");
    case 3U:
      return fs_fmt(arena, "Collection id \"%.*s%s\" is invalid because it is reserved.", n, (const char *)id.ptr,
                    cut ? "..." : "");
    default: return NULL;
  }
}

/* Whether `f` holds an `or` without sub-filters (bounded by the parsers' nesting limit). */
static bool fs_filter_has_empty_or(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  uint32_t action = femu_fs_query_empty_action(f->kind, f->kind == FEMU_FILTER_OR ? f->sub_count : 0U);
  if (action != 2U) return action == 1U;
  for (size_t i = 0U; i < f->sub_count; i++) {
    if (fs_filter_has_empty_or(&f->subfilters[i])) return true;
  }
  return false;
}

static bool fs_filter_has_key_equality(const femu_query_filter_t *f) {
  if (f == NULL) return false;
  if (f->kind == FEMU_FILTER_AND || f->kind == FEMU_FILTER_OR) {
    for (size_t i = 0U; i < f->sub_count; i++) {
      if (fs_filter_has_key_equality(&f->subfilters[i])) return true;
    }
    return false;
  }
  return femu_fs_query_key_equality(f->kind, f->kind == FEMU_FILTER_FIELD ? f->fop : 0U) &&
         cmp_field_path_canonical(f->field_path, femu_slice_from_cstr("__name__")) == 0;
}

static femu_svc_err_t validate_structured_query_shape(femu_services_t *svc,
                                                      femu_arena_t *arena,
                                                      const femu_structured_query_t *q,
                                                      femu_slice_t proj,
                                                      femu_slice_t db) {
  /* The empty collection ID is the kindless selector. */
  if (q->collection_id.len != 0U && femu_firestore_validate_id(q->collection_id) != FEMU_PATH_OK) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_collection_id_refusal(arena, q->collection_id));
  }
  if (!fs_parent_doc_is_valid(q->parent_doc)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  /* Production refuses an empty `or`; an empty `and` constrains nothing (reference `query.rs` canonicalize_composite). */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && fs_filter_has_empty_or(q->where)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Composite filter must have at least one sub-filter.");
  }
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  fs_filter_census_t census;
  memset(&census, 0, sizeof(census));
  census.production = svc->profile.kind == FEMU_PROFILE_STRICT;
  census.kindless = q->collection_id.len == 0U;
  const char *why = NULL;
  if (!fs_validate_filter_node(canon, proj, db, 0U, &census, arena, &why)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, why);
  }
  for (size_t i = 0U; i < q->order_count; i++) {
    femu_slice_t field = q->order_by[i].field_path;
    if (census.production && fs_field_path_is_valid(field)) {
      if (census.kindless && (q->order_by[i].descending || cmp_field_path_canonical(field, femu_slice_from_cstr("__name__")) != 0))
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
      for (size_t j = 0U; j < i; j++) {
        if (cmp_field_path_canonical(field, q->order_by[j].field_path) == 0)
          return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
              fs_fmt(arena, "order by clause cannot contain duplicate fields %.*s", (int)field.len, (const char *)field.ptr));
      }
    }
    if (!fs_field_path_is_valid(field)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->order_by[i].field_path));
    }
  }
  for (size_t i = 0U; i < q->select_mask.count; i++) {
    if (!fs_field_path_is_valid(q->select_mask.field_paths[i])) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, fs_field_path_refusal(arena, q->select_mask.field_paths[i]));
    }
  }
  for (size_t i = 0U; i < q->start_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->start_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  for (size_t i = 0U; i < q->end_at.value_count; i++) {
    if (!fs_value_timestamps_in_range(&q->end_at.values[i], 0U)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  uint32_t conflict = femu_fs_query_conflict(census.negations, census.has_not_in, census.has_in_or_any, census.has_or);
  if (conflict == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "Only a single 'NOT_EQUAL', 'NOT_IN', 'IS_NOT_NAN', or 'IS_NOT_NULL' filter allowed per query.");
  }
  if (conflict == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "'NOT_IN' cannot be used in the same query with 'IN', 'ARRAY_CONTAINS_ANY' or 'OR'.");
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query_limits(femu_services_t *svc,
                                                       femu_arena_t *arena,
                                                       const femu_structured_query_t *q,
                                                       size_t explicit_order_count) {
  const femu_query_filter_t *canon = NULL;
  if (!fs_canonicalize_filter(q->where, arena, &canon)) return FEMU_SVC_ERR_OOM;
  uint64_t disj = 1U;
  uint64_t filter_comps = 0U;
  fs_filter_dnf_stats(canon, &disj, &filter_comps);
  uint32_t expansion = femu_fs_query_expansion_limit(disj, svc->profile.firestore_enterprise);
  if (expansion == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "query expands to %llu disjunctions (bound 4096)",
                                  (unsigned long long)disj));
  }
  if (expansion == 2U) return FEMU_SVC_OK;

  femu_slice_t *ineq_fps = NULL;
  size_t ineq_cnt = 0U;
  if (!fs_sorted_inequality_fields(canon, arena, &ineq_fps, &ineq_cnt)) return FEMU_SVC_ERR_OOM;
  if (ineq_cnt > 0U && fs_filter_has_key_equality(canon)) {
    bool key_in_ineq = false;
    for (size_t i = 0U; i < ineq_cnt; i++) {
      if (cmp_field_path_canonical(ineq_fps[i], femu_slice_from_cstr("__name__")) == 0) {
        key_in_ineq = true;
        break;
      }
    }
    if (!key_in_ineq) {
      return fs_record_error(
          svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
          "Equality on key is not allowed if there are other inequality fields and key does not appear in inequalities.");
    }
  }

  bool enforce = femu_fs_query_limit_refuses(svc->profile.enforce_limits, 2U);
  bool overfull_not_in = false;
  const femu_query_filter_t *overfull = fs_filter_overfull_in(canon, &overfull_not_in);
  if (overfull != NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "'%s' supports up to 30 comparison values.", kFsQueryOperatorNames[femu_fs_query_operator_slot(overfull->fop)]));
  }
  if (overfull_not_in) {
    if (femu_fs_query_limit_refuses(enforce, svc->profile.kind == FEMU_PROFILE_EMULATOR ? 1U : 2U)) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "'NOT_IN' supports up to 10 comparison values.");
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_NOT_IN);
  }
  if (expansion == 3U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           fs_fmt(arena, "Too many disjunctions after normalization. Result had %llu disjunctions which is more than the maximum of 30",
                                  (unsigned long long)disj));
  }
  if (fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS) > 1U ||
      fs_filter_max_per_disjunction(canon, FEMU_QOP_ARRAY_CONTAINS_ANY) > 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
  }
  {
    uint64_t ac_tot = 0U, ac_cnt = 0U, aca_cnt = 0U, combo_cnt = 0U;
    fs_filter_ac_combo_stats(canon, &ac_tot, &ac_cnt, &aca_cnt, &combo_cnt);
    if (combo_cnt > 0U) {
      if (enforce) {
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                               "A maximum of 1 'ARRAY_CONTAINS' filter is allowed per disjunction.");
      }
      uint64_t warnings = femu_fs_query_warning_room(svc->observed_limit_warning_count, combo_cnt);
      for (uint64_t wi = 0U; wi < warnings; wi++) {
        fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_ARRAY_COMBO);
      }
    }
  }
  if (!femu_fs_query_inequality_ok(ineq_cnt)) {
    if (enforce) {
      femu_sbuf_t sb;
      femu_sbuf_init(&sb, arena, 256U);
      for (size_t i = 0U; i < ineq_cnt; i++) {
        if (i != 0U) (void)femu_sbuf_puts(&sb, ", ");
        fs_append_normalized_field_path(&sb, ineq_fps[i]);
      }
      femu_slice_t joined;
      if (!femu_sbuf_finish_arena(&sb, &joined)) return FEMU_SVC_ERR_OOM;
      bool cut = false;
      int n = (int)femu_fs_echo_len(joined.ptr, joined.len, &cut);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query contains %zu distinct inequality fields: [%.*s%s]. A query may not have "
                                    "more than 10 distinct inequality fields.",
                                    ineq_cnt, n, (const char *)joined.ptr, cut ? "..." : ""));
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS);
  }
  uint64_t parent_path = q->parent_doc.len > 0U ? 1ULL : 0ULL;
  uint64_t total_comps = femu_fs_sat_add_u64(femu_fs_sat_add_u64(filter_comps, (uint64_t)explicit_order_count), parent_path);
  if (!femu_fs_query_components_ok(total_comps)) {
    if (enforce) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             fs_fmt(arena,
                                    "The query may not have more than 100 filters + sort orders + ancestor total. "
                                    "Currently there are %llu filters, %zu sort orders, and %s ancestor filter.",
                                    (unsigned long long)filter_comps, explicit_order_count,
                                    parent_path == 0ULL ? "no" : "one"));
    }
    fs_record_observed_limit_warning(svc, FEMU_FS_LIMIT_WARN_COMPONENTS);
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t validate_structured_query(femu_services_t *svc,
                                                femu_arena_t *arena,
                                                const femu_structured_query_t *q,
                                                femu_slice_t proj,
                                                femu_slice_t db) {
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, q, proj, db);
  if (err != FEMU_SVC_OK) return err;
  return validate_structured_query_limits(svc, arena, q, q->order_count);
}
