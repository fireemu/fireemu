/* --- Listings: ListDocuments, ListCollectionIds, and BatchWrite (reference `local.rs`) --- */

#include "femu_fs_listing_hash.h"
#include "femu_fs_listing_token.h"
#include "femu_fs_listing_policy.h"
#include "femu_fs_listing_order.h"
#include "femu_fs_listing_names.h"
#include "femu_fs_listing_span.h"
#include "femu_fs_batch_rules.h"
#include "femu_fs_query_input.h"
#include "femu_fs_query_debug.h"
#include "femu_fs_transcoder_rules.h"
#include "femu_fs_transcoder_shape.h"
#include "femu_fs_transcoder_reply.h"
#include "femu_fs_transcoder_time.h"
#include "femu_fs_transcoder_path.h"
#include "femu_fs_partition_request.h"

_Static_assert(FEMU_SVC_OK == 0 && FEMU_SVC_ERR_OOM == 1 && FEMU_SVC_ERR_INVALID_ARGUMENT == 2 && FEMU_SVC_ERR_PERMISSION_DENIED == 7,
               "Query refusal codes must match the service status codes.");

_Static_assert(FEMU_JSON_NULL == FEMU_FS_Q_NULL && FEMU_JSON_BOOL == FEMU_FS_Q_BOOL && FEMU_JSON_INT64 == FEMU_FS_Q_INT &&
               FEMU_JSON_DOUBLE == FEMU_FS_Q_DOUBLE && FEMU_JSON_STRING == FEMU_FS_Q_STRING && FEMU_JSON_ARRAY == FEMU_FS_Q_ARRAY &&
               FEMU_JSON_OBJECT == FEMU_FS_Q_OBJECT && FEMU_JSON_UINT64 == FEMU_FS_Q_UINT, "Query classification must use the JSON decoder's tags.");

#define FEMU_FS_DEFAULT_LIST_PAGE_SIZE 100U
#define FEMU_FS_MAX_LIST_PAGE_SIZE 300U

static uint32_t svc_err_to_grpc_code(const femu_services_t *svc, femu_svc_err_t err, const char **out_msg);

static bool pb_parse_array_value_msg(femu_slice_t pb, femu_arena_t *arena, femu_value_t *out_arr);

/* A page token names the last entry of the page it follows and the listing it belongs to:
 * base64url(16 hex digits of the listing identity, '\n', the entry). An ordered `ListDocuments`
 * page adds '\n' and base64url of a `Cursor` message holding the order values that entry had
 * (`order_values`, an array, or NULL), so the next page continues after them whatever became of
 * the document; values past the bound are left out. A token is client-supplied text: anything
 * that does not decode to exactly that for this listing is refused. */
static bool fs_page_token_encode(uint64_t identity,
                                 femu_slice_t last,
                                 const femu_value_t *order_values,
                                 femu_arena_t *arena,
                                 femu_slice_t *out) {
  svc_buf_t raw;
  if (!femu_fs_listing_groups_fit(last.len, 24U, SIZE_MAX)) return false;
  sbuf_init(&raw, arena, last.len + 24U);
  char hex[20];
  int hn = snprintf(hex, sizeof(hex), "%016" PRIx64 "\n", identity);
  (void)sbuf_put(&raw, hex, (size_t)hn);
  (void)sbuf_put(&raw, last.ptr, last.len);
  if (order_values != NULL && order_values->kind == FEMU_VAL_ARRAY && order_values->u.array_val.count > 0U) {
    svc_buf_t cur;
    sbuf_init(&cur, arena, 64U);
    bool ok = true;
    for (size_t i = 0U; ok && i < order_values->u.array_val.count; i++) {
      svc_buf_t one;
      sbuf_init(&one, arena, 32U);
      ok = encode_pb_value_mode(&one, &order_values->u.array_val.items[i], 0U, false) &&
           sbuf_put_tag_len(&cur, 1U, one.len) && sbuf_put(&cur, one.buf, one.len);
      sbuf_free(&one);
    }
    if (femu_fs_listing_cursor_size(ok, false, cur.len)) {
      femu_slice_t cur_b64;
      if (femu_base64url_encode(femu_slice_from_bytes(cur.buf, cur.len), arena, &cur_b64) != FEMU_CRYPTO_OK) {
        sbuf_free(&cur);
        sbuf_free(&raw);
        return false;
      }
      (void)sbuf_put_byte(&raw, '\n');
      (void)sbuf_put(&raw, cur_b64.ptr, cur_b64.len);
    }
    sbuf_free(&cur);
    if (!ok) {
      sbuf_free(&raw);
      return false;
    }
  }
  femu_slice_t raw_sl;
  if (!sbuf_finish_arena(&raw, &raw_sl)) return false;
  return femu_base64url_encode(raw_sl, arena, out) == FEMU_CRYPTO_OK;
}

/* `out_values` (may be NULL: the listing takes no order values, and a token that carries any is
 * refused) receives the decoded order values as an array, with no items when the token has none. */
/* Production's refusals of a page token (reference adapter-grpc `local.rs`): one it did not issue, and one it issued
 * for another listing (another collection, order, mask or `show_missing`). */
static const char kFsTokenMalformed[] = "invalid page token";
static const char kFsTokenForeign[] = "Invalid page token.";

/* Whether `token` has the shape `fs_page_token_decode` reads (a listing identity, a newline, a name), whatever the
 * listing it was issued for. */
static bool fs_page_token_is_ours(femu_slice_t token, femu_arena_t *arena) {
  femu_slice_t raw;
  return femu_fs_listing_token_size(token.len) &&
         femu_base64url_decode(token, arena, &raw) == FEMU_CRYPTO_OK &&
         raw.len != 0U && femu_fs_listing_token_frame(raw.ptr, raw.len);
}

static bool fs_page_token_decode(femu_slice_t token,
                                 uint64_t identity,
                                 femu_arena_t *arena,
                                 femu_slice_t *out_last,
                                 femu_value_t *out_values) {
  if (out_values != NULL) {
    memset(out_values, 0, sizeof(*out_values));
    out_values->kind = FEMU_VAL_ARRAY;
  }
  if (!femu_fs_listing_token_size(token.len)) return false;
  femu_slice_t raw;
  if (femu_base64url_decode(token, arena, &raw) != FEMU_CRYPTO_OK) return false;
  char hex[20];
  int hn = snprintf(hex, sizeof(hex), "%016" PRIx64 "\n", identity);
  if (raw.len <= (size_t)hn || memcmp(raw.ptr, hex, (size_t)hn) != 0) return false;
  size_t last_end;
  if (!femu_fs_listing_token_body(raw.ptr, (size_t)hn, raw.len, &last_end)) return false;
  *out_last = femu_slice_from_bytes(raw.ptr + (size_t)hn, last_end - (size_t)hn);
  if (last_end == raw.len) return true;
  femu_slice_t cur_b64 = femu_slice_from_bytes(raw.ptr + last_end + 1U, raw.len - last_end - 1U);
  femu_slice_t cur;
  if (!femu_fs_listing_cursor_size(out_values != NULL, true, cur_b64.len) ||
      femu_base64url_decode(cur_b64, arena, &cur) != FEMU_CRYPTO_OK ||
      !femu_fs_listing_cursor_size(true, false, cur.len)) {
    return false;
  }
  return pb_parse_array_value_msg(cur, arena, out_values) && out_values->u.array_val.count > 0U;
}

/* Collects the distinct first path segments below a key prefix. Keys sharing a segment are
 * contiguous in the tree, so comparing with the last one kept is enough. */
static bool fs_child_scan_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  (void)val;
  fs_child_scan_t *ctx = (fs_child_scan_t *)user_ctx;
  if (key.len <= ctx->prefix_len) return true;
  const uint8_t *rest = key.ptr + ctx->prefix_len;
  size_t rest_len = key.len - ctx->prefix_len;
  size_t seg_len = femu_fs_slash_at(rest, rest_len);
  if (!femu_fs_listing_child(seg_len, rest_len, ctx->nested_only)) return true;
  femu_slice_t id = femu_slice_from_bytes(rest, seg_len);
  if (ctx->count > 0U && femu_slice_eq(ctx->ids[ctx->count - 1U], id)) return true;
  if (ctx->count == ctx->cap) {
    size_t ncap = (size_t)femu_fs_listing_child_capacity(ctx->cap, SIZE_MAX / sizeof(femu_slice_t));
    if (ncap == 0U) {
      ctx->oom = true;
      return false;
    }
    femu_slice_t *grown = (femu_slice_t *)realloc(ctx->ids, ncap * sizeof(femu_slice_t));
    if (grown == NULL) {
      ctx->oom = true;
      return false;
    }
    ctx->ids = grown;
    ctx->cap = ncap;
  }
  femu_slice_t owned = femu_svc_arena_dup(ctx->arena, id);
  if (owned.ptr == NULL) {
    ctx->oom = true;
    return false;
  }
  ctx->ids[ctx->count++] = owned;
  return true;
}

/* Scans `projects/{p}/databases/{d}/documents/{rel}/` (`rel` may be empty) for the distinct child
 * segments. The caller frees `out->ids`. */
static bool fs_scan_children(const femu_cow_btree_t *tree,
                             femu_slice_t proj,
                             femu_slice_t db,
                             femu_slice_t rel,
                             bool nested_only,
                             femu_arena_t *arena,
                             fs_child_scan_t *out,
                             femu_slice_t *out_prefix) {
  memset(out, 0, sizeof(*out));
  svc_buf_t pb;
  sbuf_init(&pb, arena, 256U);
  (void)sbuf_puts(&pb, "projects/");
  (void)sbuf_put(&pb, proj.ptr, proj.len);
  (void)sbuf_puts(&pb, "/databases/");
  (void)sbuf_put(&pb, db.ptr, db.len);
  (void)sbuf_puts(&pb, "/documents/");
  if (rel.len > 0U) {
    (void)sbuf_put(&pb, rel.ptr, rel.len);
    (void)sbuf_put_byte(&pb, '/');
  }
  femu_slice_t prefix;
  if (!sbuf_finish_arena(&pb, &prefix)) return false;
  uint8_t *hi = (uint8_t *)femu_arena_alloc(arena, prefix.len);
  if (hi == NULL) return false;
  memcpy(hi, prefix.ptr, prefix.len);
  if (!femu_fs_listing_upper_bound(hi, prefix.len)) return false;
  out->arena = arena;
  out->prefix_len = prefix.len;
  out->nested_only = nested_only;
  femu_range_bound_t lo_b = {FEMU_BOUND_INCLUDED, prefix};
  femu_range_bound_t hi_b = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi, prefix.len)};
  (void)femu_btree_range_scan(tree, lo_b, hi_b, false, 0U, 0U, fs_child_scan_cb, out);
  if (out->oom) {
    free(out->ids);
    out->ids = NULL;
    return false;
  }
  *out_prefix = prefix;
  return true;
}


/* `ListDocuments.order_by`: comma-separated `field [asc|desc]` clauses (`local.rs` list_order_by). */
static bool fs_parse_list_order_by(femu_slice_t text, femu_query_order_t *orders, size_t cap, size_t *out_count) {
  *out_count = 0U;
  if (text.len == 0U) return true;
  size_t pos = 0U;
  for (;;) {
    size_t end = femu_fs_byte_at(text.ptr, text.len, pos, ',');
    femu_slice_t words[2];
    size_t wc = 0U;
    size_t i = pos;
    while (i < end) {
      size_t st = femu_fs_listing_span(text.ptr, end, i, true);
      if (st == end) break;
      if (wc == 2U) return false;
      i = femu_fs_listing_span(text.ptr, end, st, false);
      words[wc++] = femu_slice_from_bytes(text.ptr + st, i - st);
    }
    if (wc == 0U && pos == 0U && end == text.len) return true;
    if (!femu_fs_listing_clause_fits(wc, *out_count, cap)) return false;
    if (!fs_field_path_is_valid(words[0])) return false;
    bool desc = false;
    if (wc == 2U) {
      if (fs_ascii_word(words[1].ptr, words[1].len, "desc")) {
        desc = true;
      } else if (!fs_ascii_word(words[1].ptr, words[1].len, "asc")) {
        return false;
      }
    }
    /* The query engine denotes the document key by its canonical field path. */
    orders[*out_count].field_path = femu_slice_eq(words[0], femu_slice_from_cstr("`__name__`"))
        ? femu_slice_from_cstr("__name__") : words[0];
    orders[*out_count].descending = desc;
    (*out_count)++;
    if (end >= text.len) return true;
    pos = end + 1U;
  }
}

typedef struct {
  femu_slice_t name;
  femu_slice_t order_key;
  const femu_fs_doc_t *doc; /* NULL: a missing document that has descendants */
} fs_listed_doc_t;

static int fs_listed_doc_cmp(const void *a, const void *b) {
  return femu_compare_order_keys(((const fs_listed_doc_t *)a)->order_key, ((const fs_listed_doc_t *)b)->order_key);
}

#define FS_LIST_FAIL(err) return reply_svc_err(svc, (err), arena, out_status, out_reason, out_content_type, out_body)

/* A `ListDocuments` request, decoded from either transport. */
typedef struct {
  int64_t page_size;      /* as requested; 0 asks for the default */
  bool show_missing;
  bool rest_diagnostics;
  bool grpc;
  bool database_missing;
  femu_slice_t order_by;  /* comma-separated `field [asc|desc]` clauses */
  femu_fs_mask_t mask;
  femu_slice_t page_token; /* empty: the first page */
  bool has_transaction;
  femu_slice_t transaction; /* the raw token */
  bool has_read_time;
  femu_i128_t read_time;
  femu_timestamp_t grpc_read_time;
} fs_list_documents_req_t;

/* One page of a listing: its entries, and the token of the next page (empty when none follows). */
typedef struct {
  const fs_listed_doc_t *entries;
  size_t count;
  femu_slice_t next_page_token;
} fs_list_documents_page_t;

static femu_svc_err_t fs_list_input_error(femu_services_t *svc, const fs_list_documents_req_t *req, const char *message) {
  if (femu_fs_listing_record_error(svc->profile.kind == FEMU_PROFILE_STRICT, req->grpc, req->rest_diagnostics,
                                   message == kFsTokenForeign)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message);
  }
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

/* `ListDocuments` of collection `col_id` below `parent_rel`. Authorization is the same `list`
 * proof a query gets, with the page size as the limit the rules see; the names of missing
 * documents are part of that listing. */
static femu_svc_err_t fs_list_documents(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        femu_slice_t parent_rel,
                                        femu_slice_t col_id,
                                        const fs_list_documents_req_t *req,
                                        const femu_cel_auth_t *auth,
                                        bool admin_bypass,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        fs_list_documents_page_t *out_page) {
  memset(out_page, 0, sizeof(*out_page));
  out_page->next_page_token = femu_slice_from_cstr("");
  size_t page_size = 0U;
  if (!femu_fs_page_size(req->page_size, FEMU_FS_MAX_LIST_PAGE_SIZE, &page_size)) {
    return fs_list_input_error(svc, req, "Page size must be nonnegative.");
  }
  bool kindless = col_id.len == 0U;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  femu_slice_t order_text = req->order_by;
  /* Show-missing listings refuse any nonempty order text before parsing it. */
  uint32_t missing = femu_fs_listing_missing(req->show_missing, strict, kindless, order_text.len);
  if (missing == FEMU_FS_LIST_MISSING_ORDER) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "cannot specify an order when show_missing is true");
  }
  if (missing == FEMU_FS_LIST_MISSING_KIND) {
    return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "collection id must be set when show_missing is true");
  }
  bool show_missing = missing == FEMU_FS_LIST_MISSING_INCLUDE;
  const femu_fs_mask_t mask = req->mask;

  /* The listing a token belongs to: parent, collection, mask, order, `showMissing` and session. */
  uint64_t identity = fs_fnv1a(0xCBF29CE484222325ULL, (const uint8_t *)"ListDocuments", sizeof("ListDocuments") - 1U);
  identity = fs_fnv1a_session(identity, fs_database_generation(svc, proj, db));
  identity = fs_fnv1a(identity, proj.ptr, proj.len);
  identity = fs_fnv1a(identity, db.ptr, db.len);
  identity = fs_fnv1a(identity, parent_rel.ptr, parent_rel.len);
  identity = fs_fnv1a(identity, col_id.ptr, col_id.len);
  for (size_t i = 0U; i < mask.count; i++) identity = fs_fnv1a(identity, mask.field_paths[i].ptr, mask.field_paths[i].len);
  identity = fs_fnv1a(identity, order_text.ptr, order_text.len);
  identity = fs_fnv1a(identity, (const uint8_t *)(show_missing ? "1" : "0"), 1U);

  svc_buf_t cb;
  sbuf_init(&cb, arena, 256U);
  (void)sbuf_puts(&cb, "projects/");
  (void)sbuf_put(&cb, proj.ptr, proj.len);
  (void)sbuf_puts(&cb, "/databases/");
  (void)sbuf_put(&cb, db.ptr, db.len);
  (void)sbuf_puts(&cb, "/documents/");
  size_t relative_start = cb.len;
  // tmt:ignore[integer-threshold] a parent document path is at least three bytes (a/b)
  if (parent_rel.len > 0U) {
    (void)sbuf_put(&cb, parent_rel.ptr, parent_rel.len);
    (void)sbuf_put_byte(&cb, '/');
  }
  if (!kindless) {
    (void)sbuf_put(&cb, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&cb, '/');
  }
  femu_slice_t col_prefix;
  if (!sbuf_finish_arena(&cb, &col_prefix)) return FEMU_SVC_ERR_OOM;

  bool has_after = false;
  femu_slice_t after = femu_slice_from_cstr("");
  femu_value_t after_values;
  memset(&after_values, 0, sizeof(after_values));
  after_values.kind = FEMU_VAL_ARRAY;
  if (req->page_token.len > 0U) {
    if (!fs_page_token_decode(req->page_token, identity, arena, &after, &after_values)) {
      if (!fs_page_token_is_ours(req->page_token, arena)) return fs_list_input_error(svc, req, kFsTokenMalformed);
      return fs_list_input_error(svc, req, kFsTokenForeign);
    }
    if (after.len <= col_prefix.len || memcmp(after.ptr, col_prefix.ptr, col_prefix.len) != 0) {
      return fs_list_input_error(svc, req, kFsTokenForeign);
    }
    if (kindless) {
      /* Under the parent prefix, a kindless cursor must name one collection and one document. */
      femu_doc_path_view_t cursor_doc;
      if (femu_firestore_parse_document_path(after, &cursor_doc) != FEMU_PATH_OK ||
          !doc_matches_collection_scope(&cursor_doc, parent_rel, col_id, false)) {
        return fs_list_input_error(svc, req, kFsTokenForeign);
      }
    } else if (femu_fs_byte_at(after.ptr, after.len, col_prefix.len, '/') != after.len) {
      return fs_list_input_error(svc, req, kFsTokenForeign);
    }
    has_after = true;
  }

  if (femu_fs_rest_selectors_conflict(req->has_transaction, req->has_read_time, false)) {
    femu_slice_t text = femu_google_description(arena, FEMU_GOOGLE_ONEOF, (femu_slice_t){0}, femu_slice_from_cstr("consistency_selector"),
                                                FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("transaction"));
    if (!text.ptr) return FEMU_SVC_ERR_OOM;
    return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, (const char *)text.ptr);
  }
  femu_i128_t read_ns;
  if (req->has_read_time) {
    femu_timestamp_t stamp = req->rest_diagnostics ? femu_services_i128_to_ts(req->read_time) : req->grpc_read_time;
    femu_svc_err_t err = fs_check_read_time(svc, proj, db, stamp, now, &read_ns);
    if (err != FEMU_SVC_OK) return err;
  } else if (req->database_missing && req->has_transaction) {
    return tx_refuse_missing_database_read(svc, proj, db, req->transaction);
  }

  /* As many clauses as the text has commas plus one, with no other bound (`local.rs` list_order_by). */
  size_t order_cap = femu_fs_listing_order_slots(order_text.ptr, order_text.len, SIZE_MAX / sizeof(femu_query_order_t));
  if (order_cap == 0U) return FEMU_SVC_ERR_OOM;
  femu_query_order_t *orders = (femu_query_order_t *)femu_arena_alloc(arena, order_cap * sizeof(femu_query_order_t));
  if (orders == NULL) return FEMU_SVC_ERR_OOM;
  size_t order_cnt = 0U;
  if (!fs_parse_list_order_by(order_text, orders, order_cap, &order_cnt)) {
    return fs_list_input_error(svc, req,
                               fs_fmt(arena, "Invalid order by clause \"%.*s\".", (int)order_text.len, (const char *)order_text.ptr));
  }
  femu_structured_query_t sq;
  memset(&sq, 0, sizeof(sq));
  sq.parent_doc = parent_rel;
  sq.collection_id = col_id;
  sq.order_by = orders;
  sq.order_count = order_cnt;
  femu_svc_err_t shape_err = validate_structured_query(svc, arena, &sq, proj, db);
  if (shape_err != FEMU_SVC_OK) return shape_err;

  /* Production refuses a field ordered twice (`order-and-mask#order-by-duplicate`); the emulator profile orders by
   * the first. */
  if (strict) {
    for (size_t i = 1U; i < order_cnt; i++) {
      for (size_t j = 0U; j < i; j++) {
        if (femu_slice_eq(orders[i].field_path, orders[j].field_path)) {
          return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                         fs_fmt(arena, "order by clause cannot contain duplicate fields %.*s",
                                (int)orders[i].field_path.len, (const char *)orders[i].field_path.ptr));
        }
      }
    }
    if (kindless) {
      for (size_t i = 0U; i < order_cnt; i++) {
        if (!femu_fs_listing_key_order(femu_slice_eq(orders[i].field_path, femu_slice_from_cstr("__name__")), orders[i].descending)) {
          return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
        }
      }
    }
  }

  /* The order a cursor follows: the explicit clauses, then `__name__` unless one of them is it. */
  bool explicit_name = false;
  for (size_t i = 0U; i < order_cnt; i++) {
    if (femu_slice_eq(orders[i].field_path, femu_slice_from_cstr("__name__"))) {
      explicit_name = true;
      break;
    }
  }
  size_t cursor_arity = (size_t)femu_fs_listing_arity(order_cnt, explicit_name, SIZE_MAX / sizeof(femu_value_t));
  if (order_cnt != 0U && cursor_arity == 0U) return FEMU_SVC_ERR_OOM;

  size_t given = after_values.u.array_val.count;
  if (given > 0U) {
    /* Order values, when the token has them: one per clause of the order, ending in the name of
     * the entry itself. */
    const femu_value_t *last_value = &after_values.u.array_val.items[given - 1U];
    bool same_reference = last_value->kind == FEMU_VAL_REFERENCE && femu_slice_eq(last_value->u.slice_val, after);
    if (!femu_fs_listing_values_fit(order_cnt, cursor_arity, given, same_reference)) {
      return fs_list_input_error(svc, req, kFsTokenForeign);
    }
  }
  if (req->database_missing) return FEMU_SVC_ERR_NOT_FOUND;

  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_tx_entry_t *rtx = NULL;
  if (req->has_transaction) {
    femu_svc_err_t te = tx_touch_for_read(svc, proj, db, req->transaction, now, &rtx, &rtree, &read_ns);
    if (te != FEMU_SVC_OK) return te;
  } else if (req->has_read_time) {
    femu_svc_err_t rte = lookup_read_time_tree(svc, proj, db, read_ns, &rtree);
    if (rte != FEMU_SVC_OK) return rte;
  }

  if (order_cnt && femu_fs_list_index_required(strict, order_cnt, orders[0].descending,
                                                femu_slice_eq(orders[0].field_path, femu_slice_from_cstr("__name__")))) {
    femu_svc_err_t index_err =
        fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
    if (index_err != FEMU_SVC_OK) return index_err;
  }

  /* The rules judge the page (`request.query.limit` = page size); `page_query` caps the scan at
   * `page_size + 1` whenever no local cursor or missing-parent merge is required. */
  femu_structured_query_t proof = sq;
  proof.has_limit = true;
  proof.limit = (uint32_t)page_size;
  femu_svc_err_t auth_err =
      authorize_query_from_constraints(svc, proj, db, &proof, rtree, auth, admin_bypass, now, arena, kindless);
  if (auth_err != FEMU_SVC_OK) return auth_err;

  /* A token with order values continues after them (`local.rs`: `page_query.start_at`); the proof
   * above and the read a transaction records are of the listing without the cursor. */
  femu_structured_query_t page_query = sq;
  femu_value_t implicit_name = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = after};
  uint32_t resume = femu_fs_listing_resume(has_after, show_missing, order_cnt, given);
  /* Keep one lookahead row for the token only when the query handles the cursor and all parents. */
  page_query.limit = femu_fs_listing_lookahead(show_missing, femu_fs_listing_local_cursor(resume), page_size);
  page_query.has_limit = page_query.limit != 0U;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  page_query.has_limit = page_query.has_limit && !s_fs_query_reference;
#endif
  if (resume == FEMU_FS_LIST_RESUME_IMPLICIT) {
    /* The query orders document references by path segment, including across collection IDs. */
    after_values.u.array_val.items = &implicit_name;
    after_values.u.array_val.count = 1U;
  }
  if (femu_fs_listing_query_cursor(resume)) {
    page_query.start_at.present = true;
    page_query.start_at.before = false;
    page_query.start_at.values = after_values.u.array_val.items;
    page_query.start_at.value_count = after_values.u.array_val.count;
    /* The token's values include the document name: state the implied `__name__` order (in the last order's
     * direction) explicitly, since the strict profile positions a cursor against the explicit order only. */
    if (page_query.start_at.value_count > sq.order_count) {
      if (!femu_fs_listing_groups_fit(sq.order_count, 1U, SIZE_MAX / sizeof(femu_query_order_t))) return FEMU_SVC_ERR_OOM;
      femu_query_order_t *ords =
          (femu_query_order_t *)femu_arena_alloc(arena, (sq.order_count + 1U) * sizeof(femu_query_order_t));
      if (ords == NULL) return FEMU_SVC_ERR_OOM;
      memcpy(ords, orders, sq.order_count * sizeof(*ords));
      ords[sq.order_count].field_path = femu_slice_from_cstr("__name__");
      ords[sq.order_count].descending = sq.order_count > 0U && sq.order_by[sq.order_count - 1U].descending;
      page_query.order_by = ords;
      page_query.order_count = sq.order_count + 1U;
    }
  }
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  femu_svc_err_t qerr =
      femu_fs_run_query_ex(svc, proj, db, &page_query, rtree, false, auth, true, now, arena, &docs, &dcnt, NULL);
  if (qerr != FEMU_SVC_OK) return qerr;
  femu_slice_t rel_sl = {0};

  fs_child_scan_t parents;
  memset(&parents, 0, sizeof(parents));
  if (show_missing) {
    /* The collection prefix ends in '/' and includes the complete parent path. */
    rel_sl = femu_slice_from_bytes(col_prefix.ptr + relative_start, col_prefix.len - relative_start - 1U);
    femu_slice_t scan_prefix;
    if (!fs_scan_children(rtree, proj, db, rel_sl, true, arena, &parents, &scan_prefix)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  if (!femu_fs_listing_groups_fit(dcnt, parents.count, SIZE_MAX / sizeof(fs_listed_doc_t)) ||
      (rtx && !tx_record_query_read_ex(svc, rtx, proj, db, &sq, NULL, 0U, rel_sl, now, arena))) {
    free(parents.ids);
    return FEMU_SVC_ERR_OOM;
  }
  size_t total_cap = dcnt + parents.count;
  fs_listed_doc_t *listed = NULL;
  size_t listed_cnt = 0U;
  // tmt:ignore[comparison-boundary] the arena gives a usable pointer for a zero-size request, and nothing is written to it
  if (total_cap > 0U) {
    listed = (fs_listed_doc_t *)femu_arena_alloc(arena, total_cap * sizeof(fs_listed_doc_t));
    if (listed == NULL) {
      free(parents.ids);
      return FEMU_SVC_ERR_OOM;
    }
  }
  for (size_t i = 0U; i < dcnt; i++) {
    listed[listed_cnt].name = docs[i].name;
    listed[listed_cnt].doc = &docs[i];
    listed_cnt++;
  }
  for (size_t i = 0U; i < parents.count; i++) {
    svc_buf_t nb;
    if (!femu_fs_listing_groups_fit(col_prefix.len, parents.ids[i].len, SIZE_MAX - 1U)) {
      free(parents.ids);
      return FEMU_SVC_ERR_OOM;
    }
    sbuf_init(&nb, arena, col_prefix.len + parents.ids[i].len + 1U);
    (void)sbuf_put(&nb, col_prefix.ptr, col_prefix.len);
    (void)sbuf_put(&nb, parents.ids[i].ptr, parents.ids[i].len);
    femu_slice_t full;
    bool exists = false;
    femu_fs_doc_t probe;
    if (!sbuf_finish_arena(&nb, &full) || !load_stored_doc(rtree, full, arena, &exists, &probe)) {
      free(parents.ids);
      return FEMU_SVC_ERR_OOM;
    }
    if (exists) continue;
    listed[listed_cnt].name = full;
    listed[listed_cnt].doc = NULL;
    listed_cnt++;
  }
  free(parents.ids);
  if (show_missing) {
    for (size_t i = 0U; i < listed_cnt; i++) {
      femu_value_t ref = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = listed[i].name};
      if (femu_encode_order_key(&ref, arena, &listed[i].order_key) != FEMU_CODEC_OK) return FEMU_SVC_ERR_OOM;
    }
    // tmt:ignore[comparison-boundary] sorting one entry changes nothing
    if (listed_cnt > 1U) qsort(listed, listed_cnt, sizeof(fs_listed_doc_t), fs_listed_doc_cmp);
  }

  size_t first = 0U;
  if (femu_fs_listing_local_cursor(resume)) {
    if (resume == FEMU_FS_LIST_RESUME_NAME) {
      femu_slice_t key;
      if (femu_encode_order_key(&implicit_name, arena, &key) != FEMU_CODEC_OK) return FEMU_SVC_ERR_OOM;
      while (first < listed_cnt && femu_compare_order_keys(listed[first].order_key, key) <= 0) first++;
    } else {
      /* A token whose order values were past the bound: after the named document at its place in
       * the order; one that left the result restarts (`local.rs` cursor_after_document). */
      for (size_t i = 0U; i < listed_cnt; i++) {
        if (femu_slice_eq(listed[i].name, after)) {
          first = i + 1U;
          break;
        }
      }
    }
  }
  size_t remaining = listed_cnt - first;
  size_t emit = femu_fs_listing_emit(listed_cnt, first, page_size);

  out_page->entries = emit > 0U ? &listed[first] : NULL;
  out_page->count = emit;
  /* A token only while something follows the page. */
  // tmt:ignore[comparison-boundary] a page size is at least one, so emit is 0 only when nothing remains
  if (emit > 0U && remaining > emit) {
    const fs_listed_doc_t *last_entry = &listed[first + emit - 1U];
    femu_value_t order_values;
    memset(&order_values, 0, sizeof(order_values));
    order_values.kind = FEMU_VAL_ARRAY;
    // tmt:ignore[comparison-boundary] without clauses the arity is 0 and the token gets an empty value list, which is written as none
    if (order_cnt > 0U && last_entry->doc != NULL) {
      femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, cursor_arity * sizeof(femu_value_t));
      if (items == NULL) return FEMU_SVC_ERR_OOM;
      size_t filled = 0U;
      for (size_t i = 0U; i < cursor_arity; i++) {
        femu_value_t name_tmp;
        const femu_value_t *ov = resolve_doc_field_or_name(
            last_entry->doc, i < order_cnt ? orders[i].field_path : femu_slice_from_cstr("__name__"), &name_tmp);
        if (ov == NULL) break;
        items[filled++] = *ov;
      }
      if (filled == cursor_arity) {
        order_values.u.array_val.items = items;
        order_values.u.array_val.count = filled;
      }
    }
    if (!fs_page_token_encode(identity, last_entry->name, &order_values, arena, &out_page->next_page_token)) {
      return FEMU_SVC_ERR_OOM;
    }
  }
  return FEMU_SVC_OK;
}

/* ListDocuments and the assertion gate must see the same complete set of decoded selectors. */
static bool fs_expand_query_parameters(fs_query_parameters_t *params, femu_slice_t raw, femu_arena_t *arena) {
  if (params->count < sizeof(((femu_qparams_t *)0)->keys) / sizeof(femu_slice_t)) return !arena->allocation_failed;
  size_t count = femu_svc_count_qparams(raw);
  if (count <= params->count) return !arena->allocation_failed;
  femu_slice_t *storage = femu_arena_calloc(arena, count, 2U * sizeof(*storage));
  if (!storage) return false;
  size_t parsed = femu_svc_parse_qparams_into(raw, arena, storage, storage + count, count);
  *params = (fs_query_parameters_t){storage, storage + count, parsed};
  return !arena->allocation_failed;
}

/* Rust binds sorted names, so a strict proto alias outranks the camel-case spelling.
 * Within either spelling the last occurrence wins, even when its value is empty. */
static bool fs_list_query_scalar(const fs_query_parameters_t *qp, const char *name, const char *alias, femu_slice_t *out) {
  femu_slice_t canonical = femu_slice_from_cstr(name);
  femu_slice_t proto = alias != NULL ? femu_slice_from_cstr(alias) : femu_slice_from_bytes(NULL, 0U);
  bool found = false;
  for (size_t i = qp->count; i > 0U; i--) {
    size_t index = i - 1U;
    bool is_alias = alias && femu_slice_eq(qp->keys[index], proto);
    bool is_canonical = !found && !is_alias && femu_slice_eq(qp->keys[index], canonical);
    uint32_t action = femu_fs_listing_bind(found, is_canonical, is_alias);
    if (action != 0U) {
      *out = qp->vals[index];
      if (action == FEMU_FS_LIST_PARAMETER_FINAL) return true;
      found = true;
    }
  }
  return found;
}

static bool fs_reply_list_diagnostic(svc_buf_t *message,
                                     const char *field,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_ct,
                                     femu_slice_t *out_body) {
  femu_arena_t *arena = message->arena;
  femu_slice_t text;
  if (sbuf_finish_arena(message, &text)) {
    svc_buf_t b;
    sbuf_init(&b, arena, 256U);
    (void)sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
    (void)sbuf_put_json_str(&b, text);
    (void)sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\"");
    uint32_t detail = femu_fs_listing_detail(field != NULL, field && field[0] != '\0');
    if (detail != 0U) {
      (void)sbuf_puts(&b, ",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\","
                         "\"fieldViolations\":[{");
      if (detail == 2U) {
        (void)sbuf_puts(&b, "\"field\":");
        (void)sbuf_put_json_str(&b, femu_slice_from_cstr(field));
        (void)sbuf_put_byte(&b, ',');
      }
      (void)sbuf_puts(&b, "\"description\":");
      (void)sbuf_put_json_str(&b, text);
      (void)sbuf_puts(&b, "}]}]");
    }
    (void)sbuf_puts(&b, "}}");
    if (sbuf_finish_arena(&b, out_body)) {
      *out_status = 400U;
      *out_reason = "Bad Request";
      *out_ct = "application/json";
      return true;
    }
  }
  return reply_svc_err(NULL, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
}

/* The strict parameter dictionary is a sequence of complete NUL-terminated spellings. */
static const uint8_t kFsListingNames[] =
    "pageSize\0pageToken\0orderBy\0mask.fieldPaths\0showMissing\0transaction\0readTime\0"
    "page_size\0page_token\0order_by\0mask.field_paths\0show_missing\0read_time\0"
    "requestOptions.requestTags\0request_options.request_tags\0$.xgafv\0$alt\0access_token\0alt\0callback\0"
    "fields\0key\0oauth_token\0prettyPrint\0quotaUser\0uploadType\0upload_protocol";

/* REST `ListDocuments`: the request from the query string, the page as JSON. */
static bool rest_list_documents(femu_services_t *svc,
                                femu_slice_t proj,
                                femu_slice_t db,
                                femu_slice_t parent_rel,
                                femu_slice_t col_id,
                                fs_query_parameters_t params,
                                const femu_cel_auth_t *auth,
                                bool admin_bypass,
                                bool database_missing,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  fs_list_documents_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.rest_diagnostics = true;
  lreq.database_missing = database_missing;
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (strict) {
    const femu_slice_t *unknown = NULL;
    for (size_t i = 0; i < params.count; i++) {
      const femu_slice_t *key = &params.keys[i];
      bool known = key->len != 0U && fs_list_known_parameter(key->ptr, key->len, kFsListingNames, sizeof(kFsListingNames));
      int cmp = !known && unknown ? femu_slice_cmp(*key, *unknown) : 0;
      if (femu_fs_request_first_unknown(known, unknown != NULL, cmp)) unknown = key;
    }
    if (unknown) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_google_problem(&message, FEMU_GOOGLE_QUERY, NULL, NULL, FEMU_GOOGLE_BOUNDED, *unknown);
      return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
    }
  }
  femu_slice_t v;
  if (fs_list_query_scalar(&params, "pageSize", strict ? "page_size" : NULL, &v)) {
    /* The transcoder reads a signed int32 in either profile, with one optional sign. */
    size_t skip;
    if (!v.len || !femu_fs_listing_size_prefix(v.ptr, v.len, &skip) ||
        !femu_svc_request_integer(v.ptr + skip, v.len - skip, &lreq.page_size) ||
        !femu_fs_int32_ok(lreq.page_size)) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_google_problem(&message, FEMU_GOOGLE_INVALID, "page_size", "TYPE_INT32", FEMU_GOOGLE_BOUNDED, v);
      return fs_reply_list_diagnostic(&message, "page_size", out_status, out_reason, out_content_type, out_body);
    }
  }
  bool show_missing = lreq.show_missing;
  if (fs_list_query_scalar(&params, "showMissing", strict ? "show_missing" : NULL, &v) &&
      !femu_fs_bool_param(v.ptr, v.len, &show_missing)) {
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_google_problem(&message, FEMU_GOOGLE_INVALID, "show_missing", "TYPE_BOOL", FEMU_GOOGLE_BOUNDED, v);
    return fs_reply_list_diagnostic(&message, "show_missing", out_status, out_reason, out_content_type, out_body);
  }
  lreq.show_missing = show_missing;
  lreq.order_by = femu_slice_from_cstr("");
  (void)fs_list_query_scalar(&params, "orderBy", strict ? "order_by" : NULL, &lreq.order_by);
  femu_fs_precond_t pc_unused;
  if (!extract_query_mask_entries(svc, &params, "mask.fieldPaths", strict ? "mask.field_paths" : NULL, arena, &lreq.mask, &pc_unused, false, NULL, false)) {
    FS_LIST_FAIL(arena->allocation_failed ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  femu_svc_err_t mask_err = fs_rest_mask_check(svc, arena, &lreq.mask, true);
  if (mask_err != FEMU_SVC_OK) FS_LIST_FAIL(mask_err);
  lreq.page_token = femu_slice_from_cstr("");
  (void)fs_list_query_scalar(&params, "pageToken", strict ? "page_token" : NULL, &lreq.page_token);
  femu_slice_t q_tx = femu_slice_from_cstr("");
  femu_slice_t q_rt = femu_slice_from_cstr("");
  lreq.has_transaction = fs_list_query_scalar(&params, "transaction", NULL, &q_tx);
  lreq.has_read_time = fs_list_query_scalar(&params, "readTime", strict ? "read_time" : NULL, &q_rt);
  size_t offset = 0U;
  bool bad_time = lreq.has_read_time && femu_parse_rfc3339(q_rt, &lreq.read_time, &offset) != FEMU_CLOCK_OK;
  size_t first_dash, first_dot;
  const char *problem = strict && bad_time
      ? fs_tc_timestamp_problem(q_rt.len ? q_rt.ptr : (const uint8_t *)"", q_rt.len, &first_dash, &first_dot)
      : NULL;
  if (problem != NULL || femu_fs_rest_selectors_conflict(lreq.has_transaction, lreq.has_read_time, false)) {
    svc_buf_t message;
    sbuf_init(&message, arena, 256U);
    if (problem != NULL) {
      fs_google_problem(&message, FEMU_GOOGLE_INVALID, "read_time", "type.googleapis.com/google.protobuf.Timestamp",
                        FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("Field 'read_time', "));
      (void)sbuf_puts(&message, problem);
      return fs_reply_list_diagnostic(&message, "read_time", out_status, out_reason, out_content_type, out_body);
    }
    fs_google_problem(&message, FEMU_GOOGLE_ONEOF, NULL, "consistency_selector", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr("transaction"));
    return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
  }
  if (lreq.has_transaction) {
    if (q_tx.len == 0U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "missing transaction",
                            out_status, out_reason, out_content_type, out_body);
    }
    femu_crypto_err_t result = fs_json_bytes_decode(q_tx, arena, &lreq.transaction);
    if (result == FEMU_CRYPTO_ERR_OOM) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
    if (result != FEMU_CRYPTO_OK) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_bytes_problem(&message, "transaction", q_tx);
      return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
    }
  }
  if (bad_time) {
    svc_buf_t message;
    sbuf_init(&message, arena, 256U);
    (void)sbuf_puts(&message, "invalid timestamp ");
    fs_put_rust_debug_str(&message, q_rt);
    const char *suffix = fs_fmt(arena, ": invalid RFC 3339 timestamp at byte %zu: expected %s",
                               offset, femu_rfc3339_expected(q_rt, offset));
    if (suffix == NULL) message.oom = true;
    else (void)sbuf_puts(&message, suffix);
    return fs_reply_list_diagnostic(&message, NULL, out_status, out_reason, out_content_type, out_body);
  }
  /* The reference reads the parent (noted by the route) before the listing's own checks. */
  if (s_fs_refused_name.ptr != NULL) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  fs_list_documents_page_t page;
  femu_svc_err_t lerr =
      fs_list_documents(svc, proj, db, parent_rel, col_id, &lreq, auth, admin_bypass, now, arena, &page);
  if (lerr != FEMU_SVC_OK) FS_LIST_FAIL(lerr);

  svc_buf_t rb;
  sbuf_init(&rb, arena, 256U);
  (void)sbuf_put_byte(&rb, '{');
  if (page.count > 0U) {
    (void)sbuf_puts(&rb, "\"documents\":[");
    for (size_t i = 0U; i < page.count; i++) {
      const fs_listed_doc_t *entry = &page.entries[i];
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      if (entry->doc == NULL) {
        (void)sbuf_puts(&rb, "{\"name\":");
        (void)sbuf_put_json_str(&rb, entry->name);
        (void)sbuf_put_byte(&rb, '}');
        continue;
      }
      femu_slice_t dj;
      // tmt:ignore[comparison-boundary] apply_projection_mask treats a mask with no paths as none
      if (!femu_fs_doc_to_json(entry->doc, lreq.mask.count > 0U ? &lreq.mask : NULL, arena, &dj)) {
        sbuf_free(&rb);
        FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
      }
      (void)sbuf_put(&rb, dj.ptr, dj.len);
    }
    (void)sbuf_put_byte(&rb, ']');
    // tmt:ignore[integer-threshold] a page token is base64 of a hash and a name, never one character
    if (page.next_page_token.len > 0U) {
      (void)sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)sbuf_put_json_str(&rb, page.next_page_token);
    }
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* A JSON int32 as proto3 JSON writes it: a number or its decimal text. Absent and null are 0. */
static bool fs_json_int32(const femu_json_val_t *jv, int64_t *out) {
  *out = 0LL;
  if (jv == NULL || jv->kind == FEMU_JSON_NULL) return true;
  int64_t n = 0LL;
  if (jv->kind == FEMU_JSON_INT64) {
    n = jv->u.int64_val;
  } else if (jv->kind == FEMU_JSON_STRING) {
    if (!femu_svc_request_integer(jv->u.str_val.ptr, jv->u.str_val.len, &n)) return false;
  } else {
    return false;
  }
  if (!femu_fs_int32_ok(n)) return false;
  *out = n;
  return true;
}

/* 通常のキー検査とbatchWriteで、デーモンごとに最初の未知フィールドだけを案内する。 */
static atomic_flag fs_unknown_field_noted = ATOMIC_FLAG_INIT;

static bool fs_json_keys_within(const femu_json_val_t *obj, const char *const *allowed, size_t allowed_cnt) {
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    femu_slice_t key = obj->u.object_val.members[i].key;
    bool known = false;
    for (size_t k = 0U; k < allowed_cnt && !known; k++) {
      femu_slice_t name = femu_slice_from_cstr(allowed[k]);
      known = key.len == 0U ? name.len == 0U : name.len != 0U && femu_fs_qinput_name(key.ptr, key.len, name.ptr, name.len, false);
    }
    if (!known) {
      if (!atomic_flag_test_and_set(&fs_unknown_field_noted)) {
        fputs("note: firestore: unknown request field ", stderr);
        fs_rules_fput_quoted(stderr, "", key, femu_svc_log_prefix(true, key.len));
        fputc('\n', stderr);
      }
      return false;
    }
  }
  return true;
}

static bool fs_resource_database(femu_slice_t resource, femu_slice_t *out_proj, femu_slice_t *out_db);

/* These methods have no Security Rules method of their own. With a ruleset loaded only the owner
 * may call them, whatever the rules allow; without one, anyone may, unless requests without a
 * ruleset are refused (strict). Only the requested database participates. */
static bool fs_owner_only_refuses(femu_services_t *svc, femu_slice_t project, femu_slice_t database, bool admin_bypass) {
  bool loaded = !admin_bypass && femu_services_firestore_ruleset(svc, project, database) != NULL;
  bool denied = !admin_bypass && !loaded && svc->profile.refuse_without_ruleset;
  if (denied) svc->unruled_denials.firestore++;
  return femu_fs_listing_refused(admin_bypass, loaded, denied);
}

/* The same for a gRPC message that names its database or a document in it. */
static bool fs_owner_only_refuses_resource(femu_services_t *svc, femu_slice_t resource, bool admin_bypass) {
  femu_slice_t project = {0}, database = femu_slice_from_cstr("(default)");
  (void)fs_resource_database(resource, &project, &database);
  return fs_owner_only_refuses(svc, project, database, admin_bypass);
}

/* The listing a `ListCollectionIds` token belongs to: a cursor of collection ids within one
 * database and session, which the reference continues under another parent. */
static uint64_t fs_collection_ids_identity(const femu_services_t *svc, femu_slice_t proj, femu_slice_t db) {
  uint64_t identity = fs_fnv1a(0xCBF29CE484222325ULL, (const uint8_t *)"ListCollectionIds", sizeof("ListCollectionIds") - 1U);
  identity = fs_fnv1a_session(identity, fs_database_generation(svc, proj, db));
  return fs_fnv1a(fs_fnv1a(identity, proj.ptr, proj.len), db.ptr, db.len);
}

/* One page of the collection ids directly below `parent_rel` (empty: the database root) in
 * `rtree`, after `after` when `has_after`. `*out_token` is empty unless more ids follow. */
static femu_svc_err_t fs_collection_ids_page(const femu_services_t *svc,
                                             const femu_cow_btree_t *rtree,
                                             femu_slice_t proj,
                                             femu_slice_t db,
                                             femu_slice_t parent_rel,
                                             size_t page_size,
                                             bool has_after,
                                             femu_slice_t after,
                                             femu_arena_t *arena,
                                             femu_slice_t **out_ids,
                                             size_t *out_count,
                                             femu_slice_t *out_token) {
  *out_ids = NULL;
  *out_count = 0U;
  *out_token = femu_slice_from_cstr("");
  fs_child_scan_t ids;
  femu_slice_t scan_prefix;
  if (!fs_scan_children(rtree, proj, db, parent_rel, false, arena, &ids, &scan_prefix)) return FEMU_SVC_ERR_OOM;
  // tmt:ignore[comparison-boundary] sorting one id changes nothing
  if (ids.count > 1U) qsort(ids.ids, ids.count, sizeof(femu_slice_t), fs_slice_qsort_cmp);
  size_t first = 0U;
  while (has_after && first < ids.count && femu_slice_cmp(ids.ids[first], after) <= 0) first++;
  size_t remaining = ids.count - first;
  size_t emit = femu_fs_listing_emit(ids.count, first, page_size);
  bool ok = true;
  // tmt:ignore[comparison-boundary] an empty page copies nothing and gets no token either way
  if (emit > 0U) {
    femu_slice_t *page = (femu_slice_t *)femu_arena_alloc(arena, emit * sizeof(femu_slice_t));
    ok = page != NULL;
    if (ok) {
      memcpy(page, ids.ids + first, emit * sizeof(femu_slice_t));
      *out_ids = page;
      *out_count = emit;
      if (remaining > emit) {
        ok = fs_page_token_encode(fs_collection_ids_identity(svc, proj, db), page[emit - 1U], NULL, arena, out_token);
      }
    }
  }
  free(ids.ids);
  return ok ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

/* REST `:listCollectionIds` below the database root (`parent_rel` empty) or a document. */
static bool fs_tc_integer(const femu_json_val_t *v, int64_t min, int64_t max, int64_t *out);
typedef struct fs_tc_field fs_tc_field_t;
typedef struct fs_tc_schema {
  const char *type_url;
  const fs_tc_field_t *fields;
  size_t count;
} fs_tc_schema_t;

static const fs_tc_schema_t kTcListCollectionIds;
static const fs_tc_schema_t kTcPartitionQuery;
static bool fs_reply_schema_refusal(const femu_json_val_t *body,
                                    const fs_tc_schema_t *schema,
                                    bool streaming,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_ct,
                                    femu_slice_t *out_body);

static bool rest_list_collection_ids(femu_services_t *svc,
                                     femu_slice_t proj,
                                     femu_slice_t db,
                                     femu_slice_t parent_rel,
                                     const femu_json_val_t *parsed_body,
                                     fs_query_parameters_t params,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
  /* 正規化後のメンバーはこの順で二分探索される。別名も同じ添字に置く。 */
  static const char *const kKeys[] = {"pageSize", "pageToken", "parent", "readTime", "requestOptions"};
  static const char *const kProtoKeys[] = {"page_size", "page_token", NULL, "read_time", "request_options"};
  femu_json_val_t jbody = *parsed_body;
  if (jbody.kind != FEMU_JSON_OBJECT) {
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsPayloadInvalid,
                          out_status, out_reason, out_content_type, out_body);
  }
  const bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (strict && fs_reply_schema_refusal(&jbody, &kTcListCollectionIds, false, arena, out_status, out_reason,
                                        out_content_type, out_body)) {
    return true;
  }
  static const uint8_t names[] = "pageSize\0pageToken\0page_size\0page_token\0readTime\0read_time\0" FS_GOOGLE_SYSTEM_QPARAMS;
  if (strict) {
    for (size_t i = 0U; i < params.count; ++i) {
      femu_slice_t key = params.keys[i];
      if (key.len && fs_list_known_parameter(key.ptr, key.len, names, sizeof(names))) continue;
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_google_problem(&message, FEMU_GOOGLE_QUERY, NULL, NULL, FEMU_GOOGLE_BOUNDED, key);
      return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
    }
  }
  femu_json_val_t pagination[2];
  femu_json_member_t normalized[sizeof(kKeys) / sizeof(kKeys[0])];
  if (!strict && !fs_json_keys_within(&jbody, kKeys, sizeof(kKeys) / sizeof(*kKeys)))
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsPayloadInvalid,
                          out_status, out_reason, out_content_type, out_body);
  size_t recognized = 0U;
  size_t field_count = 0U;
  for (size_t i = 0U; i < sizeof(kKeys) / sizeof(kKeys[0]); i++) {
    femu_slice_t key = femu_slice_from_cstr(kKeys[i]);
    const femu_json_val_t *canonical = femu_json_object_get(&jbody, key);
    const femu_json_val_t *proto = strict && kProtoKeys[i] ? femu_json_object_get(&jbody, femu_slice_from_cstr(kProtoKeys[i])) : NULL;
    recognized += femu_fs_listing_spellings(canonical != NULL, proto != NULL);
    /* The transcoder skips nulls and visits canonical keys before their proto aliases. */
    const femu_json_val_t *value = proto != NULL && proto->kind != FEMU_JSON_NULL ? proto : canonical;
    femu_slice_t query;
    if (femu_fs_listing_query_default(i, value != NULL, value ? value->kind : 0U) &&
        fs_list_query_scalar(&params, kKeys[i], strict ? kProtoKeys[i] : NULL, &query)) {
      pagination[i] = (femu_json_val_t){.kind = FEMU_JSON_STRING, .u.str_val = query};
      value = &pagination[i];
    }
    if (value != NULL) normalized[field_count++] = (femu_json_member_t){key, value};
  }
  if (recognized != jbody.u.object_val.count) {
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsPayloadInvalid,
                          out_status, out_reason, out_content_type, out_body);
  }
  jbody.u.object_val.members = normalized;
  jbody.u.object_val.count = field_count;
  if (strict && !fs_parent_doc_is_valid(parent_rel) && femu_fs_document_name_quotable(parent_rel.len)) {
    const char *path = fs_fmt(arena, "projects/%.*s/databases/%.*s/documents/%.*s",
                              (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr,
                              (int)parent_rel.len, (const char *)parent_rel.ptr);
    if (!path) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
    const femu_value_t reference = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = femu_slice_from_cstr(path)};
    if (femu_fs_query_cursor_collection(reference.u.slice_val.ptr, reference.u.slice_val.len))
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", fs_cursor_document_refusal(&reference, arena),
                            out_status, out_reason, out_content_type, out_body);
  }
  if (!fs_parent_doc_is_valid(parent_rel)) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  if (fs_owner_only_refuses(svc, proj, db, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);

  int64_t requested = 0LL;
  size_t page_size = 0U;
  const femu_json_val_t *jsize = femu_json_object_get(&jbody, femu_slice_from_cstr("pageSize"));
  const bool size_ok = strict ? (jsize == NULL || jsize->kind == FEMU_JSON_NULL ||
                                fs_tc_integer(jsize, INT32_MIN, INT32_MAX, &requested))
                              : fs_json_int32(jsize, &requested);
  if (strict && size_ok && requested < 0)
    return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", "page_size must be greater than or equal to zero.",
                          out_status, out_reason, out_content_type, out_body);
  if (!size_ok || !femu_fs_page_size(requested, 0U, &page_size)) {
    FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  bool has_after = false;
  femu_slice_t after = femu_slice_from_cstr("");
  const femu_json_val_t *jtok = femu_json_object_get(&jbody, femu_slice_from_cstr("pageToken"));
  if (jtok != NULL && jtok->kind != FEMU_JSON_NULL) {
    if (jtok->kind != FEMU_JSON_STRING) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    if (jtok->u.str_val.len > 0U) {
      if (!fs_page_token_decode(jtok->u.str_val, fs_collection_ids_identity(svc, proj, db), arena, &after, NULL)) {
        if (fs_page_token_is_ours(jtok->u.str_val, arena)) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsTokenForeign,
                                out_status, out_reason, out_content_type, out_body);
        }
        if (strict) return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", kFsTokenMalformed,
                                          out_status, out_reason, out_content_type, out_body);
        FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
      }
      has_after = true;
    }
  }
  femu_tx_entry_t *rtx = NULL;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_i128_t read_ns;
  femu_slice_t new_tx_b64 = femu_slice_from_cstr("");
  /* Latest listings sample the current snapshot without advancing the write floor. */
  femu_svc_err_t cerr =
      parse_json_read_consistency(svc, admin_bypass, proj, db, &jbody, false, now, arena, &rtx, &rtree, &read_ns, &new_tx_b64);
  if (cerr != FEMU_SVC_OK) FS_LIST_FAIL(cerr);

  femu_slice_t *ids = NULL;
  size_t count = 0U;
  femu_slice_t tok;
  femu_svc_err_t perr =
      fs_collection_ids_page(svc, rtree, proj, db, parent_rel, page_size, has_after, after, arena, &ids, &count, &tok);
  if (perr != FEMU_SVC_OK) FS_LIST_FAIL(perr);

  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  (void)sbuf_put_byte(&rb, '{');
  if (count > 0U) {
    (void)sbuf_puts(&rb, "\"collectionIds\":[");
    for (size_t i = 0U; i < count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_put_json_str(&rb, ids[i]);
    }
    (void)sbuf_put_byte(&rb, ']');
    if (tok.len > 0U) {
      (void)sbuf_puts(&rb, ",\"nextPageToken\":");
      (void)sbuf_put_json_str(&rb, tok);
    }
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}
