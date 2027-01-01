/* --- gRPC ListCollectionIds, ListDocuments and BatchWrite: the REST operations of the same names
 * (reference `service.rs`), decoded from and encoded to protobuf --- */

#include "femu_fs_grpc_fields.h"
#include "femu_fs_grpc_policy.h"

_Static_assert(FEMU_GRPC_OK == 0U && FEMU_GRPC_INVALID_ARGUMENT == 3U && FEMU_GRPC_UNIMPLEMENTED == 12U &&
               FEMU_GRPC_INTERNAL == 13U, "The Firestore gRPC policy uses canonical status codes");

/* One field of a protobuf message: a length-delimited payload or a varint value. */
typedef struct {
  uint32_t number;
  uint8_t wire_type;
  femu_slice_t bytes;
  uint64_t varint;
} grpc_pb_field_t;

/* Reads the field at `*pos` and moves past it; false when the message does not decode. */
static bool grpc_pb_next_field(femu_slice_t msg, uint32_t *pos, grpc_pb_field_t *out) {
  uint8_t *p = (uint8_t *)(uintptr_t)msg.ptr;
  uint32_t lim = (uint32_t)msg.len;
  uint32_t next = 0U;
  memset(out, 0, sizeof(*out));
  if (femu_pb_tag_depth(p, lim, *pos, lim, FEMU_MAX_WIRE_RECURSION, &out->number, &out->wire_type, &next) != 0U) return false;
  uint32_t kind = femu_fs_grpc_payload_kind(out->wire_type);
  if (kind == FEMU_FS_GRPC_VARINT) {
    uint32_t after = 0U;
    if (FemuPbWire_pb_read_varint64(p, lim, next, lim, &out->varint, &after) != 0U) return false;
    *pos = after;
    return true;
  }
  if (kind == FEMU_FS_GRPC_BYTES) {
    uint32_t pf = 0U, pl = 0U;
    if (FemuPbWire_pb_read_len_delim(p, lim, next, lim, &pf, &pl) != 0U) return false;
    out->bytes = femu_slice_from_bytes(msg.ptr + pf, (size_t)(pl - pf));
    *pos = pl;
    return true;
  }
  uint32_t after = 0U;
  if (femu_pb_skip(p, lim, out->wire_type, next, lim, &after) != 0U) return false;
  *pos = after;
  return true;
}

#include "femu_pb_diag.h"
#include "femu_pb_schema.inc"

/* Keep the shared admin entry point. A wire failure precedes resource lookup and semantic validation. */
bool femu_grpc_invalid_string(femu_slice_t path, femu_slice_t pb, bool assertion, femu_arena_t *arena,
                              uint32_t *status, const char **message) {
  uint32_t method = assertion ? FEMU_FS_ASSERTION_GRPC(path) : 0U;
  if (assertion && !method) {
    *status = FEMU_GRPC_FAILED_PRECONDITION;
    *message = FEMU_FS_ASSERTION_ERROR;
    return true;
  }
  for (size_t i = 0; i < sizeof roots / sizeof roots[0]; ++i) {
    if (!femu_slice_eq(path, femu_slice_from_cstr(roots[i].rpc))) continue;
    femu_pb_diag diag;
    if (femu_pb_diagnose(fields, roots[i].root, pb.ptr, pb.len, &diag) == PB_OK) break;
    char text[8192];
    *message = femu_pb_render(&diag, text, sizeof text) ? fs_fmt(arena, "%s", text) : NULL;
    *status = femu_fs_grpc_decode_status(diag.cause == PB_DEPTH, *message != NULL);
    if (!*message) *message = "Out of memory";
    return true;
  }
  if (assertion) {
    uint32_t cursor = 0U;
    while (cursor < pb.len) {
      grpc_pb_field_t field;
      if (!grpc_pb_next_field(pb, &cursor, &field) || !femu_fs_assertion_field(method, field.number)) {
        *status = FEMU_GRPC_FAILED_PRECONDITION;
        *message = FEMU_FS_ASSERTION_ERROR;
        return true;
      }
    }
  }
  return false;
}

/* The pipeline hands off a frame after releasing scratch. Its encoders still need
 * the arena for nested values, independently of the output buffer's lifetime. */
#define sbuf_init(b, scratch_arena, cap) do { \
  sbuf_init((b), NULL, (cap)); \
  (b)->arena = (scratch_arena); \
  (b)->own_heap = true; \
} while (0)
/* Keep the pipeline pull implementation local to this include. Both protocols use
 * the same snapshot, cursor, completion and cancellation routines. */
#define femu_grpc_producer_next fs_pipeline_producer_next
#include "femu_pipeline_grpc.inc"
#undef femu_grpc_producer_next
#undef sbuf_init

/* Pipeline clears its borrowed input before handoff. This static marker has no
 * request lifetime and distinguishes query frames from pipeline messages. */
static const fs_pg_input_t kQueryProducer = {0};

static bool fs_grpc_query_rows(svc_buf_t *wire, const femu_fs_doc_t *docs, size_t count, femu_timestamp_t at,
                               const fs_explain_metrics_t *metrics, femu_arena_t *fallback, size_t *pulled) {
  femu_arena_t scratch;
  bool owned = count && femu_arena_init(&scratch, 4096U);
  femu_arena_t *storage = owned ? &scratch : fallback;
  bool ok = true;
  for (size_t i = 0U; ok && i < count; i++) {
    femu_slice_t doc;
    svc_buf_t row;
    sbuf_init(&row, storage, 128U);
    if (femu_fs_grpc_query_metrics(metrics != NULL, i + 1U, count)) fs_explain_put_pb(&row, 11U, metrics);
    ok = !row.oom && femu_fs_doc_to_pb(&docs[i], NULL, storage, &doc) &&
         sbuf_put_tag_len(&row, 1U, doc.len) && sbuf_put(&row, doc.ptr, doc.len) &&
         encode_pb_timestamp_msg(&row, 3U, at) && sbuf_put_grpc_frame(wire, row.buf, row.len);
    sbuf_free(&row);
    if (owned) femu_arena_reset_state(&scratch);
    /* Finish the current frame even when one document alone exceeds the pull budget. */
    if (ok && pulled) {
      *pulled = i + 1U;
      if (wire->len >= 256U * 1024U) break;
    }
  }
  if (owned) femu_arena_destroy(&scratch);
  return ok;
}

bool femu_grpc_producer_next(femu_grpc_producer_t *producer, uint8_t **frame, size_t *len, size_t *capacity) {
  if (producer->input != &kQueryProducer) return fs_pipeline_producer_next(producer, frame, len, capacity);
  *frame = NULL;
  *len = 0U;
  if (capacity) *capacity = 0U;
  if (femu_grpc_producer_done(producer)) return true;
  size_t end = (size_t)femu_fs_pull_end(producer->index, producer->count);
  svc_buf_t wire;
  sbuf_init(&wire, NULL, 256U);
  size_t pulled = 0U;
  if (!fs_grpc_query_rows(&wire, producer->docs + producer->index, end - producer->index, producer->at, NULL, &producer->arena, &pulled)) {
    sbuf_free(&wire);
    return false;
  }
  size_t cap = wire.cap;
  if (!sbuf_finish_heap(&wire, frame, len)) return false;
  if (capacity) *capacity = cap;
  producer->index += pulled;
  producer->emitted = true;
  return true;
}

/* Frames `msg` as the one message of a unary answer. */
static void grpc_reply(svc_buf_t *msg,
                       femu_arena_t *arena,
                       uint32_t *out_grpc_status,
                       const char **out_grpc_msg,
                       uint8_t **out_framed_heap,
                       size_t *out_framed_len) {
  svc_buf_t wire;
  (void)arena;
  sbuf_init(&wire, NULL, femu_fs_grpc_hint(msg->len, 16U, SIZE_MAX));
  if (msg->oom || !sbuf_put_grpc_frame(&wire, msg->buf, msg->len) ||
      !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(msg);
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return;
  }
  sbuf_free(msg);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
}

/* `ListCollectionIds` (`1: parent, 2: page_size, 3: page_token, 4: read_time`). With a ruleset
 * loaded only the owner may call it, checked before the request is read (`service.rs`). */
static void grpc_list_collection_ids(femu_services_t *svc,
                                     femu_slice_t pb_req,
                                     bool admin_bypass,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t token = femu_slice_from_cstr("");
  int64_t requested = 0LL;
  bool has_rt = false;
  femu_timestamp_t rts = {0};
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_collection_ids_wire(f.number, f.wire_type);
    if (ok) {
      if (f.number == 1U) parent = f.bytes;
      if (f.number == 2U) requested = femu_fs_pb_int32(f.varint);
      if (f.number == 3U) token = f.bytes;
      if (f.number == 4U) ok = has_rt = pb_parse_timestamp(f.bytes, true, &rts);
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListCollectionIdsRequest";
      return;
    }
  }
  if (fs_owner_only_refuses_resource(svc, parent, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }

  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !femu_fs_database_id(db.ptr, db.len) ||
      !fs_parent_doc_is_valid(parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    if (svc->profile.kind == FEMU_PROFILE_STRICT && femu_fs_query_cursor_collection(parent.ptr, parent.len)) {
      const femu_value_t reference = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = parent};
      *out_grpc_msg = fs_cursor_document_refusal(&reference, arena);
    }
    if (parse_database_resource_name(parent, &proj, &db) && femu_fs_document_name_quotable(parent.len) && !memchr(parent.ptr, 0, parent.len)) {
      *out_grpc_msg = fs_fmt(arena, "invalid parent: %.*s", (int)parent.len, (const char *)parent.ptr);
      if (!*out_grpc_msg) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
      }
    }
    return;
  }
  size_t page_size = 0U;
  if (!femu_fs_page_size(requested, 0U, &page_size)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "page_size must be greater than or equal to zero.";
    return;
  }
  femu_tx_entry_t *rtx = NULL;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  femu_i128_t read_ns = now;
  bool unused_mint = false;
  uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
  femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, false, femu_slice_from_bytes(NULL, 0U), false, NULL,
                                                    has_rt, rts, now, &rtx, &rtree, &read_ns, &unused_mint, unused_tok);
  if (cerr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
    return;
  }
  femu_slice_t after = femu_slice_from_cstr("");
  if (token.len > 0U && !fs_page_token_decode(token, fs_collection_ids_identity(svc, proj, db), arena, &after, NULL)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = svc->profile.kind == FEMU_PROFILE_STRICT ? kFsTokenMalformed : "Invalid page token";
    return;
  }
  femu_slice_t *ids = NULL;
  size_t count = 0U;
  femu_slice_t next_token;
  femu_svc_err_t perr = fs_collection_ids_page(
      // tmt:ignore[comparison-boundary,integer-threshold] an empty after sorts before every id, and a one-byte token never decodes (refused above)
      svc, rtree, proj, db, parent_rel, page_size, token.len > 0U, after, arena, &ids, &count, &next_token);
  if (perr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, perr, out_grpc_msg);
    return;
  }

  /* `ListCollectionIdsResponse { 1: repeated string collection_ids, 2: next_page_token }` */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 64U);
  for (size_t i = 0U; i < count; i++) {
    (void)sbuf_put_tag_len(&msg, 1U, ids[i].len);
    (void)sbuf_put(&msg, ids[i].ptr, ids[i].len);
  }
  // tmt:ignore[integer-threshold] a page token is base64 of a hash and a name, never one character
  if (next_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, next_token.len);
    (void)sbuf_put(&msg, next_token.ptr, next_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `PartitionQuery` (`1: parent, 2: structured_query, 3: partition_count, 4: page_token, 5: page_size,
 * 6: read_time`): the request is decoded, then only the owner may call it while a ruleset is loaded (`service.rs`
 * partition_query), then `local.rs` partition_query runs as for REST (`fs_partition_precheck`, the query, then
 * `fs_partition_page`). */
static void grpc_partition_query(femu_services_t *svc,
                                 femu_slice_t pb_req,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint32_t *out_grpc_status,
                                 const char **out_grpc_msg,
                                 uint8_t **out_framed_heap,
                                 size_t *out_framed_len) {
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t sq_pb = femu_slice_from_cstr("");
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_partition_wire(f.number, f.wire_type);
    if (ok) {
      if (f.number == 1U) parent = f.bytes;
      if (f.number == 2U) {
        req.has_query = true;
        sq_pb = f.bytes;
      }
      if (f.number == 3U) req.count = (int64_t)f.varint;
      if (f.number == 4U) req.page_token = f.bytes;
      if (f.number == 5U) req.page_size = femu_fs_pb_int32(f.varint);
      if (f.number == 6U) {
        femu_timestamp_t ts = {0};
        ok = pb_parse_timestamp_msg(f.bytes, &ts);
        req.has_read_time = ok;
        req.read_time = femu_i128_from_sec_nanos(ts.seconds, ts.nanos);
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed PartitionQueryRequest";
      return;
    }
  }
  if (fs_owner_only_refuses_resource(svc, parent, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_parent_resource_name(parent, &proj, &db, &req.parent_rel)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    return;
  }
  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  femu_structured_query_t sq;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  size_t selectors = 0U;
  bool parsed = pb_parse_structured_query_counted(sq_pb, req.parent_rel, arena, &sq, &selectors, false);
  uint32_t scope = femu_partition_grpc_scope(selectors, sq.all_descendants);
  if (!parsed) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    uint32_t detail = femu_fs_grpc_partition_detail(scope == FEMU_PARTITION_MULTIPLE, s_fs_map_detail != NULL,
                                                    s_fs_decode_detail != NULL);
    if (detail == FEMU_FS_GRPC_MULTI_SELECTOR)
      *out_grpc_msg = "StructuredQuery.from cannot have more than one collection selector.";
    else if (detail == FEMU_FS_GRPC_MAP_ERROR) *out_grpc_msg = s_fs_map_detail;
    else if (detail == FEMU_FS_GRPC_DECODE_ERROR) *out_grpc_msg = s_fs_decode_detail;
    else *out_grpc_msg = "Invalid PartitionQueryRequest";
    return;
  }
  sq.all_descendants = scope == FEMU_PARTITION_DESCENDANTS;
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  if (refusal != NULL) {
    *out_grpc_status = err == FEMU_SVC_ERR_UNIMPLEMENTED ? FEMU_GRPC_UNIMPLEMENTED : FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = refusal;
    return;
  }
  if (err != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
    return;
  }

  /* `PartitionQueryResponse { 1: repeated Cursor partitions, 2: next_page_token }`, each cursor
   * `{ 1: values [{ 5: reference_value }] }` with `before` false (left out). */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 128U);
  for (size_t i = 0U; i < page.name_count; i++) {
    svc_buf_t value, cursor;
    sbuf_init(&value, arena, femu_fs_grpc_hint(page.names[i].len, 8U, SIZE_MAX));
    (void)sbuf_put_tag_len(&value, 5U, page.names[i].len);
    (void)sbuf_put(&value, page.names[i].ptr, page.names[i].len);
    sbuf_init(&cursor, arena, femu_fs_grpc_hint(page.names[i].len, 16U, SIZE_MAX));
    fs_pb_put_msg(&cursor, 1U, &value);
    fs_pb_put_msg(&msg, 1U, &cursor);
  }
  if (page.next_token_len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_token_len);
    (void)sbuf_put(&msg, (const uint8_t *)page.next_token, page.next_token_len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `ListDocuments` (`1: parent, 2: collection_id, 3: page_size, 4: page_token, 6: order_by,
 * 7: mask, 8: transaction, 10: read_time, 12: show_missing`): a `list` query the rules judge. */
static void grpc_list_documents(femu_services_t *svc,
                                femu_slice_t pb_req,
                                const femu_cel_auth_t *auth,
                                bool admin_bypass,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint32_t *out_grpc_status,
                                const char **out_grpc_msg,
                                uint8_t **out_framed_heap,
                                size_t *out_framed_len) {
  fs_list_documents_req_t lreq;
  memset(&lreq, 0, sizeof(lreq));
  lreq.grpc = true;
  lreq.order_by = femu_slice_from_cstr("");
  lreq.page_token = femu_slice_from_cstr("");
  femu_slice_t parent = femu_slice_from_cstr("");
  femu_slice_t col_id = femu_slice_from_cstr("");
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_documents_wire(f.number, f.wire_type);
    if (ok) {
      switch (f.number) {
        case 1U: parent = f.bytes; break;
        case 2U: col_id = f.bytes; break;
        case 3U: lreq.page_size = femu_fs_pb_int32(f.varint); break;
        case 4U: lreq.page_token = f.bytes; break;
        case 6U: lreq.order_by = f.bytes; break;
        case 7U: ok = pb_parse_mask_msg(f.bytes, arena, &lreq.mask); break;
        /* `transaction` and `read_time` are one oneof: the last one given stands. */
        case 8U:
          lreq.has_transaction = true;
          lreq.has_read_time = false;
          lreq.transaction = f.bytes;
          break;
        case 10U: {
          ok = pb_parse_timestamp(f.bytes, true, &lreq.grpc_read_time);
          lreq.has_transaction = false;
          lreq.has_read_time = true;
          break;
        }
        case 12U: lreq.show_missing = f.varint != 0U; break;
        default: break;
      }
    }
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListDocumentsRequest";
      /* A mask path that does not parse: production's text under the strict profile. */
      for (size_t i = 0U; svc->profile.kind == FEMU_PROFILE_STRICT && i < lreq.mask.count; i++) {
        const char *why = fs_field_path_refusal(arena, lreq.mask.field_paths[i]);
        if (why != NULL) {
          *out_grpc_msg = why;
          break;
        }
      }
      return;
    }
  }
  femu_slice_t proj, db, parent_rel;
  if (!parse_parent_resource_name(parent, &proj, &db, &parent_rel) || !femu_fs_database_id(db.ptr, db.len)) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Invalid parent";
    if (svc->profile.kind == FEMU_PROFILE_STRICT && femu_fs_query_cursor_collection(parent.ptr, parent.len)) {
      const femu_value_t reference = {.kind = FEMU_VAL_REFERENCE, .u.slice_val = parent};
      *out_grpc_msg = fs_cursor_document_refusal(&reference, arena);
    }
    return;
  }
  fs_list_documents_page_t page;
  femu_svc_err_t lerr =
      fs_list_documents(svc, proj, db, parent_rel, col_id, &lreq, auth, admin_bypass, now, arena, &page);
  if (lerr != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, lerr, out_grpc_msg);
    return;
  }

  /* `ListDocumentsResponse { 1: repeated Document documents, 2: next_page_token }`; a missing
   * document is its name alone. */
  svc_buf_t msg;
  sbuf_init(&msg, arena, 256U);
  for (size_t i = 0U; i < page.count; i++) {
    const fs_listed_doc_t *entry = &page.entries[i];
    if (entry->doc == NULL) {
      svc_buf_t name_only;
      sbuf_init(&name_only, arena, femu_fs_grpc_hint(entry->name.len, 8U, SIZE_MAX));
      (void)sbuf_put_tag_len(&name_only, 1U, entry->name.len);
      (void)sbuf_put(&name_only, entry->name.ptr, entry->name.len);
      if (name_only.oom || !sbuf_put_tag_len(&msg, 1U, name_only.len) ||
          !sbuf_put(&msg, name_only.buf, name_only.len)) {
        msg.oom = true;
      }
      sbuf_free(&name_only);
      continue;
    }
    femu_slice_t doc_pb;
    if (!femu_fs_doc_to_pb(entry->doc, lreq.mask.count > 0U ? &lreq.mask : NULL, arena, &doc_pb)) {
      msg.oom = true;
      break;
    }
    (void)sbuf_put_tag_len(&msg, 1U, doc_pb.len);
    (void)sbuf_put(&msg, doc_pb.ptr, doc_pb.len);
  }
  if (page.next_page_token.len > 0U) {
    (void)sbuf_put_tag_len(&msg, 2U, page.next_page_token.len);
    (void)sbuf_put(&msg, page.next_page_token.ptr, page.next_page_token.len);
  }
  grpc_reply(&msg, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

/* `BatchWrite` (`1: database, 2: repeated Write writes, 3: labels`): each write is its own commit
 * with its own status. With a ruleset loaded only the owner may call it, checked before the
 * writes are read (`service.rs`). */
static void grpc_batch_write(femu_services_t *svc,
                             femu_slice_t pb_req,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint32_t *out_grpc_status,
                             const char **out_grpc_msg,
                             uint8_t **out_framed_heap,
                             size_t *out_framed_len) {
  femu_slice_t database = femu_slice_from_cstr("");
  size_t wcnt = 0U;
  uint32_t pos = 0U;
  while (pos < pb_req.len) {
    grpc_pb_field_t f;
    bool ok = grpc_pb_next_field(pb_req, &pos, &f);
    if (ok) ok = femu_fs_grpc_batch_write_wire(f.number, f.wire_type);
    if (!ok) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed BatchWriteRequest";
      return;
    }
    if (f.number == 1U) database = f.bytes;
    if (f.number == 2U) wcnt++;
  }
  if (fs_owner_only_refuses_resource(svc, database, admin_bypass)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
    return;
  }
  femu_slice_t proj, db;
  if (!parse_database_resource_name(database, &proj, &db) || !femu_fs_database_id(db.ptr, db.len)) {
    grpc_database_refusal(arena, database, "Invalid database name", out_grpc_status, out_grpc_msg);
    return;
  }
  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
    ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
    if (ops == NULL) {
      *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_OOM, out_grpc_msg);
      return;
    }
  }
  size_t wi = 0U;
  pos = 0U;
  // tmt:ignore[comparison-boundary,comparison-margin] every write was counted in the first pass, so neither bound decides where the second one stops
  while (pos < pb_req.len && wi < wcnt) {
    grpc_pb_field_t f;
    (void)grpc_pb_next_field(pb_req, &pos, &f); /* decoded above */
    if (f.number != 2U) continue;
    if (!pb_parse_write_msg(f.bytes, arena, &ops[wi])) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
      return;
    }
    wi++;
  }
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, false);
  if (check_err != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, check_err, out_grpc_msg);
    return;
  }

  /* `BatchWriteResponse { 1: repeated WriteResult write_results, 2: repeated Status status }` */
  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 128U);
  sbuf_init(&statuses, arena, 64U);
  femu_fs_charge_cache_t cache = {0};
  femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
  femu_fs_charge_cache = &cache;
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, true, &results, &statuses);
  femu_fs_charge_cache = previous;
  femu_arena_destroy(&cache.arena);
  // tmt:ignore[comparison-boundary,integer-threshold] appending nothing changes nothing, and a status is at least two bytes
  if (!statuses.oom && statuses.len > 0U) (void)sbuf_put(&results, statuses.buf, statuses.len);
  if (statuses.oom) results.oom = true;
  sbuf_free(&statuses);
  grpc_reply(&results, arena, out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len);
}

static const char kPipelineStandardEmulator[] = "pipelines require firestore.edition = enterprise (Enterprise Native)";
static const char kPipelineStandardStrict[] =
    "Pipeline Operations are only available for Firestore databases in Enterprise edition.\n\n"
    "Please switch to an Enterprise edition database to take advantage of such functionality.";

size_t femu_services_grpc_error_headers(const char *path, uint32_t status, const char *message, femu_http_header_t headers[2]) {
  /* Static google.rpc.Status trailers survive the transport's scratch-arena reset. */
  if (message == kDmlNonlinear && status == FEMU_GRPC_INVALID_ARGUMENT) {
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), femu_slice_from_cstr(
        "CAMSpglUaGUgbm9uLXRyYW5zYWN0aW9uYWwgRE1MIG9wZXJhdGlvbiB3YXMgcmVqZWN0ZWQgYmVjYXVzZSBpdCB3YXMgaW1wb3NzaWJsZSB0byBn"
        "dWFyYW50ZWUgZG9jdW1lbnQtbGV2ZWwgYXRvbWljaXR5LgoKRmlyZXN0b3JlIGd1YXJhbnRlZXMgdGhhdCBhbGwgbm9uLXRyYW5zYWN0aW9uYWwg"
        "d3JpdGVzIHRvIGEgZG9jdW1lbnQgYXJlIGFwcGxpZWQgYXRvbWljYWxseSBieSByZXF1aXJpbmcgdGhhdCBhbGwgZmllbGQgdHJhbnNmb3JtcyAo"
        "ZS5nLiBhZGRfZmllbGRzKC4uLikpICYgZmlsdGVycyAoZS5nLiB3aGVyZSguLi4pKSByZWZlcmVuY2Ugb25seSBhIHNpbmdsZSBkb2N1bWVudCBh"
        "dCBhIHRpbWUuIEZvciBleGFtcGxlIHRoZSBmb2xsb3dpbmcgaXMgc3VwcG9ydGVkIG91dHNpZGUgb2YgYSB0cmFuc2FjdGlvbjoKCiAgY29sbGVj"
        "dGlvbl9ncm91cCgndXNlcnMnKQogICAgfCB3aGVyZSh4ID0gMSkKICAgIHwgd2hlcmUoeSAhPSAyKQogICAgfCBhZGRfZmllbGRzKGFkZCh6LCAx"
        "KSBhcyB6KQogICAgfCB1cGRhdGUoYWRkKGEsIDEpIGFzIGEpCgpFdmVuIHRob3VnaCB0aGVyZSBhcmUgbXVsdGlwbGUgZGlmZmVyZW50IGZpZWxk"
        "IHRyYW5zZm9ybWF0aW9ucyBhbmQgZmlsdGVycywgdGhleSBhbGwgY2FuIGJlIGFwcGxpZWQgdG8gYSBzaW5nbGUgZG9jdW1lbnQgYXQgb25lIHRp"
        "bWUuIENvbnZlcnNlbHksIERNTCBvcGVyYXRpb25zIHRoYXQgaGF2ZSBwcmVjb25kaXRpb25zIGFjcm9zcyBtdWx0aXBsZSBkb2N1bWVudHMgY2Fu"
        "bm90IGJlIHN1cHBvcnRlZCBvdXRzaWRlIG9mIGEgdHJhbnNhY3Rpb24gd2hpbGUgZW5zdXJpbmcgdGhpcyBkb2N1bWVudC1sZXZlbCBhdG9taWNp"
        "dHkuIFRoZSBtb3N0IGNvbW1vbiB3YXkgdGhpcyBoYXBwZW5zIGlzIHdoZW4gYXR0ZW1wdGluZyB0byBwZXJmb3JtIGFuIGFnZ3JlZ2F0aW9uLCB1"
        "bm5lc3QsIHVuaW9uLCBzZWFyY2gsIG9yIHN1YnF1ZXJ5IGFzIHBhcnQgb2YgdGhlIG5vbi10cmFuc2FjdGlvbmFsIERNTCBvcGVyYXRpb24uCgpU"
        "byB3b3JrIGFyb3VuZCB0aGlzLCBlaXRoZXIgcmVmYWN0b3IgdGhlIERNTCBvcGVyYXRpb24gdG8gbm90IHJlcXVpcmUgdGhlc2Ugc3RhZ2VzLCBw"
        "ZXJmb3JtIHRoZSBlbnRpcmUgRE1MIG9wZXJhdGlvbiB3aXRoaW4gYSB0cmFuc2FjdGlvbiwgb3IgdXNlIHRoZSAnYXRvbWljJyBzZXR0aW5nIHBy"
        "b3ZpZGVkIGJ5IHRoZSBTREtzLhpuCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEkIKJk5PTl9UUkFOU0FDVElPTkFM"
        "X0RNTF9OT1RfTElORUFSSVpBQkxFEhhmaXJlc3RvcmUuZ29vZ2xlYXBpcy5jb20")};
    return 1U;
  }
  if (message == kReadAfterWrite && status == FEMU_GRPC_FAILED_PRECONDITION) {
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), femu_slice_from_cstr(
        "CAkSQ0Nhbm5vdCBoYXZlIHJlYWRzIGFmdGVyIHRoZSBmaXJzdCB3cml0ZSBpbiBhIEZpcmVzdG9yZSB0cmFuc2FjdGlvbi4aZQoodHlwZS5nb29n"
        "bGVhcGlzLmNvbS9nb29nbGUucnBjLkVycm9ySW5mbxI5Ch1SRUFEU19BRlRFUl9XUklURV9OT1RfQUxMT1dFRBIYZmlyZXN0b3JlLmdvb2dsZWFw"
        "aXMuY29t")};
    return 1U;
  }
  bool cosine = message == kCosineZero;
  bool standard = message == kPipelineStandardEmulator;
  bool strict = message == kPipelineStandardStrict;
  bool pipeline = !cosine && !standard && !strict && !strcmp(path, "/google.firestore.v1.Firestore/ExecutePipeline");
  uint32_t action = femu_fs_grpc_headers(cosine, standard, strict, pipeline, status);
  if (action == FEMU_FS_GRPC_COSINE_DETAILS) {
    /* google.rpc.Status(FAILED_PRECONDITION) with firestore.googleapis.com ErrorInfo. */
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"),
        femu_slice_from_cstr("CAkSSUNhbm5vdCBjb21wdXRlIGNvc2luZSBkaXN0YW5jZSBhZ2FpbnN0IGEgdmVjdG9yIHdpdGggYSBtYWduaXR1ZGUgb2YgemVyby4aZgoodHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUucnBjLkVycm9ySW5mbxI6Ch5DT1NJTkVfRElTVEFOQ0VfT05fWkVST19WRUNUT1ISGGZpcmVzdG9yZS5nb29nbGVhcGlzLmNvbQ")};
    return 1U;
  }
  if (action == FEMU_FS_GRPC_BAD_PIPE || action == FEMU_FS_GRPC_UNSUPPORTED_STAGE) {
    const char *code = action == FEMU_FS_GRPC_BAD_PIPE ? "FS_PIPE_INVALID" : "FS_PIPE_UNSUPPORTED_STAGE";
    headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr(code)};
    return 1U;
  }
  if (action == 0U) return 0U;
  headers[0] = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr("FS_PIPE_EDITION")};
  if (action == FEMU_FS_GRPC_EDITION) return 1U;
  /* Unpadded Base64 of the production google.rpc.Status with a PIPELINE_REQUIRES_ENTERPRISE_EDITION ErrorInfo
   * and the Firestore database editions Help link. The public differential fixture compares its decoded bytes. */
  headers[1] = (femu_http_header_t){
      femu_slice_from_cstr("grpc-status-details-bin"),
      femu_slice_from_cstr(
          "CAkSrwFQaXBlbGluZSBPcGVyYXRpb25zIGFyZSBvbmx5IGF2YWlsYWJsZSBmb3IgRmlyZXN0b3JlIGRhdGFiYXNl"
          "cyBpbiBFbnRlcnByaXNlIGVkaXRpb24uCgpQbGVhc2Ugc3dpdGNoIHRvIGFuIEVudGVycHJpc2UgZWRpdGlvbiBk"
          "YXRhYmFzZSB0byB0YWtlIGFkdmFudGFnZSBvZiBzdWNoIGZ1bmN0aW9uYWxpdHkuGmwKKHR5cGUuZ29vZ2xlYXBp"
          "cy5jb20vZ29vZ2xlLnJwYy5FcnJvckluZm8SQAokUElQRUxJTkVfUkVRVUlSRVNfRU5URVJQUklTRV9FRElUSU9O"
          "EhhmaXJlc3RvcmUuZ29vZ2xlYXBpcy5jb20aiQEKI3R5cGUuZ29vZ2xlYXBpcy5jb20vZ29vZ2xlLnJwYy5IZWxw"
          "EmIKYAosTGVhcm4gbW9yZSBhYm91dCBGaXJlc3RvcmUgZGF0YWJhc2UgZWRpdGlvbnMSMGh0dHBzOi8vY2xvdWQu"
          "Z29vZ2xlLmNvbS9maXJlc3RvcmUvZG9jcy9lZGl0aW9ucw")};
  return 2U;
}

bool femu_services_grpc_admit_appcheck(femu_services_t *svc, femu_grpc_appcheck_context_t *context,
                                      femu_slice_t auth_header, femu_slice_t project, femu_i128_t now,
                                      femu_arena_t *arena, uint32_t *status, const char **message) {
  if (!context) return true;
  bool operation = context->operation != NULL;
  if (!femu_fs_grpc_needs_check(operation, operation && context->decided)) return true;
  /* Two field instances classify as malformed regardless of their bytes. */
  femu_slice_t values[2] = {femu_slice_from_bytes(context->value, context->value_len), {0}};
  bool owner = femu_slice_eq(auth_header, femu_slice_from_cstr("Bearer owner"));
  bool allowed = femu_appcheck_gate_firestore_grpc_with_reason(svc->appcheck, project, owner, context->operation,
      values, context->value_count, now, arena, status, message, &context->denial_reason);
  free(context->value);
  context->value = NULL;
  context->value_len = 0U;
  context->decided = allowed;
  return allowed;
}
