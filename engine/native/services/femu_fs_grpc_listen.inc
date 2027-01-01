/* --- Bidirectional gRPC `Listen` Stream (`google.firestore.v1.Firestore/Listen`) --- */

#include "femu_fs_listen_policy.h"

typedef struct {
  char *doc_name;
  size_t doc_name_len;
  uint8_t *raw_val;
  size_t raw_val_len;
} listen_doc_snap_t;

typedef struct {
  bool active;
  bool assigned;
  int32_t target_id;
  bool is_docs_target;
  char **doc_names;
  size_t *doc_name_lens;
  size_t doc_count;
  bool has_q_arena;
  femu_arena_t q_arena;
  femu_structured_query_t sq;
  uint64_t tag_generation;
  uint8_t target_identity[8];
  uint8_t target_tag8[8];
  bool replay;
  listen_doc_snap_t *view;
  size_t view_count;
} listen_target_t;

struct femu_grpc_listen_stream {
  bool assertion_session;
  femu_grpc_listen_stream_t **link;
  femu_grpc_listen_stream_t *next;
  femu_grpc_appcheck_context_t *appcheck;
  bool webchannel;
  bool id_refused;
  bool has_opened_at;
  bool is_end_user;
  femu_i128_t opened_at;
  uint8_t wc_database_identity[8];
  uint8_t wc_database_tag[8];
  uint64_t wc_seen_version;
  bool bound_db;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char *auth_hdr;
  size_t auth_hdr_len;
  uint32_t target_capacity;
  listen_target_t *targets;
};

bool femu_services_stream_matches_database(const femu_grpc_listen_stream_t *ls, const femu_grpc_write_stream_t *ws,
                                           femu_slice_t project, femu_slice_t database) {
  if (!ls && !ws) return false;
  const char *proj = ls ? ls->project_id : ws->project_id;
  const char *db = ls ? ls->database_id : ws->database_id;
  return proj && db &&
         femu_svc_same(project.ptr, project.len, (const uint8_t *)proj, ls ? ls->project_id_len : ws->project_id_len) &&
         femu_svc_same(database.ptr, database.len, (const uint8_t *)db, ls ? ls->database_id_len : ws->database_id_len);
}

void femu_services_grpc_stream_bind_appcheck(femu_grpc_listen_stream_t *listen, femu_grpc_write_stream_t *write,
                                           femu_grpc_appcheck_context_t *context) {
  if (listen) listen->appcheck = context;
  if (write) write->appcheck = context;
}

static void listen_free_view(listen_doc_snap_t *view, size_t cnt) {
  if (view == NULL) return;
  for (size_t i = 0U; i < cnt; i++) {
    free(view[i].doc_name);
    free(view[i].raw_val);
  }
  free(view);
}

static void listen_target_clear(listen_target_t *t) {
  if (t->doc_names != NULL) {
    for (size_t i = 0U; i < t->doc_count; i++) free(t->doc_names[i]);
    free(t->doc_names);
  }
  free(t->doc_name_lens);
  if (t->has_q_arena) {
    femu_arena_destroy(&t->q_arena);
  }
  listen_free_view(t->view, t->view_count);
  memset(t, 0, sizeof(*t));
}

void femu_services_listen_stream_open(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t default_project,
                                      femu_i128_t opened_at,
                                      femu_arena_t *arena) {
  if (ls == NULL) return;
  ls->opened_at = opened_at;
  ls->has_opened_at = true;
  if (svc != NULL && femu_fs_listen_probe(svc->rules_disabled, ls->webchannel, auth_header.len, arena != NULL)) {
    femu_cel_auth_t auth;
    bool admin_bypass = false;
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (fs_extract_bearer(svc, auth_header, default_project, opened_at, arena, &auth, &admin_bypass, &auth_err, true, NULL)) {
      ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
      return;
    }
    /* Named-session ID tokens carry their own project in `aud` (`rules.rs:960`). */
    if (auth_header.len > 7U && fs_ascii_word(auth_header.ptr, 7U, "bearer ")) {
      femu_slice_t tok = femu_slice_from_bytes(auth_header.ptr + 7U, auth_header.len - 7U);
      femu_jwt_verified_t jv;
      if (femu_jwt_decode_and_verify(tok, femu_slice_from_bytes(NULL, 0U), true, arena, &jv) == FEMU_CRYPTO_OK &&
          jv.payload.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jaud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
        if (jaud != NULL && jaud->kind == FEMU_JSON_STRING && jaud->u.str_val.len > 0U &&
            !femu_slice_eq(jaud->u.str_val, default_project) &&
            fs_extract_bearer(svc, auth_header, jaud->u.str_val, opened_at, arena, &auth, &admin_bypass, &auth_err,
                              true, NULL)) {
          ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
        }
      }
    }
  }
}

bool femu_services_listen_stream_is_end_user(const femu_grpc_listen_stream_t *ls) {
  return ls != NULL && !ls->webchannel && ls->is_end_user;
}

bool femu_services_listen_stream_deadline_reached(const femu_services_t *svc,
                                                  const femu_grpc_listen_stream_t *ls,
                                                  femu_i128_t now) {
  if (svc == NULL || ls == NULL) return false;
  if (!femu_fs_listen_deadline(svc->rules_disabled, svc->profile.listen_stream_lifetime_one_hour,
                               femu_services_listen_stream_is_end_user(ls), ls->has_opened_at)) {
    return false;
  }
  femu_i128_t deadline;
  if (!femu_i128_checked_add(ls->opened_at, femu_i128_from_sec_nanos(3600, 0U), &deadline)) return false;
  return femu_i128_cmp(now, deadline) >= 0;
}

femu_grpc_listen_stream_t *femu_services_listen_stream_create_scoped(femu_services_t *svc, bool web, bool assertion, bool worker) {
  femu_grpc_listen_stream_t *ls =
      (femu_grpc_listen_stream_t *)calloc(1U, sizeof(femu_grpc_listen_stream_t));
  if (ls == NULL) return NULL;
  if (svc != NULL) {
    ls->link = &svc->listeners;
    ls->next = svc->listeners;
    if (ls->next) ls->next->link = &ls->next;
    svc->listeners = ls;
  }
  ls->webchannel = web;
  ls->assertion_session = femu_fs_assertion_listen(assertion, worker);
  ls->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  return ls;
}

femu_grpc_listen_stream_t *femu_services_listen_stream_create(femu_services_t *svc) {
  return femu_services_listen_stream_create_scoped(svc, false, false, false);
}

femu_grpc_listen_stream_t *femu_services_wc_listen_stream_create(femu_services_t *svc) {
  return femu_services_listen_stream_create_scoped(svc, true, false, false);
}

/* The token authenticates a version and, in strict mode, the issuance timestamp
 * and a nonce. The scope tag is an HMAC input rather than a client-visible field. */
enum {
  WC_TOKEN_BODY = 32U,
  WC_TOKEN_MAC = 16U,
  WC_TOKEN_BYTES = WC_TOKEN_BODY + WC_TOKEN_MAC,
};

static void wc_listen_token_mac(const femu_services_t *svc, const uint8_t *body,
                                const uint8_t scope[8], uint8_t mac[32]) {
  uint8_t signed_data[8U + WC_TOKEN_BODY + 8U] = {0};
  memcpy(signed_data, "wclisten", 8U);
  _Static_assert(WC_TOKEN_BODY == 32U, "The scoped token has a 32-byte body");
  femu_fs_listen_token_suffix(signed_data + 8U, body, scope);
  femu_hmac_sha256(femu_slice_from_bytes(svc->wc_resume_key, sizeof svc->wc_resume_key),
                   femu_slice_from_bytes(signed_data, sizeof(signed_data)), mac);
}

static bool wc_listen_token_issue(const femu_services_t *svc, uint64_t version, const uint8_t scope[8],
                                  femu_timestamp_t read_time, uint8_t out[WC_TOKEN_BYTES]) {
  memset(out, 0, WC_TOKEN_BODY);
  femu_tx_pack_u64_be(out, version);
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    femu_tx_pack_u64_be(out + 8U, (uint64_t)read_time.seconds);
    femu_tx_pack_u64_be(out + 16U, (uint64_t)read_time.nanos);
    if (!femu_crypto_random_bytes(out + 24U, 8U)) return false;
  }
  uint8_t mac[32];
  wc_listen_token_mac(svc, out, scope, mac);
  memcpy(out + WC_TOKEN_BODY, mac, WC_TOKEN_MAC);
  return true;
}

static bool wc_listen_token_matches(const femu_services_t *svc, femu_slice_t token, const uint8_t scope[8]) {
  if (token.len != WC_TOKEN_BYTES) return false;
  uint8_t mac[32];
  wc_listen_token_mac(svc, token.ptr, scope, mac);
  return femu_ct_slice_eq(femu_slice_from_bytes(token.ptr + WC_TOKEN_BODY, WC_TOKEN_MAC),
                          femu_slice_from_bytes(mac, WC_TOKEN_MAC));
}

static void unlink_listener(femu_grpc_listen_stream_t *ls) {
  if (ls->link == NULL) return;
  *ls->link = ls->next;
  if (ls->next) ls->next->link = ls->link;
  ls->link = NULL;
  ls->next = NULL;
}

static void detach_listeners(femu_services_t *svc) {
  while (svc->listeners) unlink_listener(svc->listeners);
}

/* Keep the reset on each existing target until the transport can drain it. A target added during backpressure already sees the replacement. */
void femu_services_replace_project(femu_services_t *svc, femu_slice_t project) {
  femu_svc_replace_generation(svc->db_incarnation, svc->mutation_seq, &svc->db_incarnation, &svc->mutation_seq);
  uint64_t owner = tx_project_hash(project);
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    femu_tx_entry_t *tx = &svc->txs[i];
    if (femu_tx_replaced(tx->state != FEMU_TX_SLOT_FREE, tx->project_hash64, owner)) tx_slot_clear(svc, tx);
  }
  for (femu_grpc_listen_stream_t *ls = svc->listeners; ls; ls = ls->next) {
    uint32_t match = femu_fs_listen_match(ls->bound_db, ls->project_id_len, project.len);
    if (!match || (match == FEMU_FS_LISTEN_COMPARE && memcmp(ls->project_id, project.ptr, project.len) != 0)) continue;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active) ls->targets[i].replay = true;
    }
  }
}

void femu_services_listen_stream_destroy(femu_grpc_listen_stream_t *ls) {
  if (ls == NULL) return;
  unlink_listener(ls);
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].active) listen_target_clear(&ls->targets[i]);
  }
  free(ls->targets);
  free(ls->project_id);
  free(ls->database_id);
  free(ls->auth_hdr);
  free(ls);
}

/* Encode `ListenResponse { 2: TargetChange { 1: type, 2: target_ids, 3?: Status, 4?: resume_token, 6?: read_time } }` */
static bool encode_listen_target_change_frame(svc_buf_t *wire,
                                              femu_arena_t *arena,
                                              uint32_t change_type,
                                              const int32_t *tids,
                                              size_t tid_cnt,
                                              bool has_cause,
                                              uint32_t cause_code,
                                              const char *cause_msg,
                                              femu_slice_t resume_tok,
                                              bool has_read_time,
                                              femu_timestamp_t read_ts) {
  svc_buf_t tc;
  sbuf_init(&tc, arena, 96U);
  if (change_type != 0U) {
    (void)sbuf_put_byte(&tc, 0x08U);
    (void)sbuf_put_varint(&tc, (uint64_t)change_type);
  }
  for (size_t i = 0U; i < tid_cnt; i++) {
    (void)sbuf_put_byte(&tc, 0x10U); /* `2: repeated int32 target_ids` */
    (void)sbuf_put_varint(&tc, femu_fs_listen_varint(tids[i]));
  }
  if (has_cause) {
    /* `3: google.rpc.Status { 1: int32 code, 2: string message }` */
    svc_buf_t st;
    sbuf_init(&st, arena, 48U);
    if (cause_code != 0U) {
      (void)sbuf_put_byte(&st, 0x08U);
      (void)sbuf_put_varint(&st, (uint64_t)cause_code);
    }
    size_t mlen = cause_msg != NULL ? strlen(cause_msg) : 0U;
    if (mlen > 0U) {
      (void)sbuf_put_tag_len(&st, 2U, mlen);
      (void)sbuf_put(&st, cause_msg, mlen);
    }
    (void)sbuf_put_tag_len(&tc, 3U, st.len);
    (void)sbuf_put(&tc, st.buf, st.len);
    tc.oom |= st.oom;
    sbuf_free(&st);
  }
  if (resume_tok.len > 0U) {
    (void)sbuf_put_tag_len(&tc, 4U, resume_tok.len);
    (void)sbuf_put(&tc, resume_tok.ptr, resume_tok.len);
  }
  if (has_read_time) {
    /* `read_time = 6` (note: NO field 5 on `TargetChange`!) */
    (void)encode_pb_timestamp_msg(&tc, 6U, read_ts);
  }

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(tc.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 2U, tc.len); /* `ListenResponse.target_change = 2` */
  (void)sbuf_put(&lr, tc.buf, tc.len);
  bool ok = !tc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&tc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 3: DocumentChange { 1: Document, 5: target_ids, 6: removed_target_ids } }` */
static bool encode_listen_doc_change_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           const femu_fs_doc_t *doc,
                                           const int32_t *added_tids,
                                           size_t added_cnt,
                                           const int32_t *removed_tids,
                                           size_t removed_cnt) {
  femu_slice_t doc_pb;
  if (!femu_fs_doc_to_pb(doc, NULL, arena, &doc_pb)) return false;
  svc_buf_t dc;
  sbuf_init(&dc, arena, femu_fs_grpc_hint(doc_pb.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dc, 1U, doc_pb.len);
  (void)sbuf_put(&dc, doc_pb.ptr, doc_pb.len);
  for (size_t i = 0U; i < added_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x28U); /* `5: repeated int32 target_ids` (`(5 << 3) | 0 = 0x28`) */
    (void)sbuf_put_varint(&dc, femu_fs_listen_varint(added_tids[i]));
  }
  for (size_t i = 0U; i < removed_cnt; i++) {
    (void)sbuf_put_byte(&dc, 0x30U); /* `6: repeated int32 removed_target_ids` (`(6 << 3) | 0 = 0x30`) */
    (void)sbuf_put_varint(&dc, femu_fs_listen_varint(removed_tids[i]));
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dc.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 3U, dc.len); /* `ListenResponse.document_change = 3` */
  (void)sbuf_put(&lr, dc.buf, dc.len);
  bool ok = !dc.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dc);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 4: DocumentDelete { 1: string document, 4: read_time, 6: removed_target_ids } }` */
static bool encode_listen_doc_delete_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dd;
  sbuf_init(&dd, arena, femu_fs_grpc_hint(doc_name.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dd, 1U, doc_name.len);
  (void)sbuf_put(&dd, doc_name.ptr, doc_name.len);
  (void)encode_pb_timestamp_msg(&dd, 4U, read_ts);
  (void)sbuf_put_byte(&dd, 0x30U); /* `6: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dd, femu_fs_listen_varint(removed_tid));

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dd.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 4U, dd.len); /* `ListenResponse.document_delete = 4` */
  (void)sbuf_put(&lr, dd.buf, dd.len);
  bool ok = !dd.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dd);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 5: ExistenceFilter { 1: int32 target_id, 2: int32 count } }` */
static bool encode_listen_existence_filter_frame(svc_buf_t *wire,
                                                 femu_arena_t *arena,
                                                 int32_t tid,
                                                 size_t doc_count) {
  svc_buf_t ef;
  sbuf_init(&ef, arena, 24U);
  (void)sbuf_put_byte(&ef, 0x08U);
  (void)sbuf_put_varint(&ef, femu_fs_listen_varint(tid));
  if (doc_count > 0U) {
    (void)sbuf_put_byte(&ef, 0x10U);
    (void)sbuf_put_varint(&ef, (uint64_t)doc_count);
  }
  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(ef.len, 8U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 5U, ef.len); /* `ListenResponse.filter = 5` */
  (void)sbuf_put(&lr, ef.buf, ef.len);
  bool ok = !ef.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&ef);
  sbuf_free(&lr);
  return ok;
}

/* Encode `ListenResponse { 6: DocumentRemove { 1: string document, 2: repeated int32 removed_target_ids, 4: read_time } }` */
static bool encode_listen_doc_remove_frame(svc_buf_t *wire,
                                           femu_arena_t *arena,
                                           femu_slice_t doc_name,
                                           int32_t removed_tid,
                                           femu_timestamp_t read_ts) {
  svc_buf_t dr;
  sbuf_init(&dr, arena, femu_fs_grpc_hint(doc_name.len, 32U, SIZE_MAX));
  (void)sbuf_put_tag_len(&dr, 1U, doc_name.len);
  (void)sbuf_put(&dr, doc_name.ptr, doc_name.len);
  (void)sbuf_put_byte(&dr, 0x10U); /* `2: repeated int32 removed_target_ids` */
  (void)sbuf_put_varint(&dr, femu_fs_listen_varint(removed_tid));
  (void)encode_pb_timestamp_msg(&dr, 4U, read_ts);

  svc_buf_t lr;
  sbuf_init(&lr, arena, femu_fs_grpc_hint(dr.len, 16U, SIZE_MAX));
  (void)sbuf_put_tag_len(&lr, 6U, dr.len); /* `ListenResponse.document_remove = 6` */
  (void)sbuf_put(&lr, dr.buf, dr.len);
  bool ok = !dr.oom && !lr.oom && sbuf_put_grpc_frame(wire, lr.buf, lr.len);
  sbuf_free(&dr);
  sbuf_free(&lr);
  return ok;
}

static femu_svc_err_t eval_listen_target_view(femu_services_t *svc,
                                              const femu_grpc_listen_stream_t *ls,
                                              const listen_target_t *t,
                                              const femu_cel_auth_t *auth,
                                              bool admin_bypass,
                                              femu_i128_t now,
                                              femu_arena_t *arena,
                                              femu_fs_doc_t **out_docs,
                                              listen_doc_snap_t **out_snaps,
                                              size_t *out_cnt) {
  *out_docs = NULL;
  *out_snaps = NULL;
  *out_cnt = 0U;
  femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);

  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;

  if (t->is_docs_target) {
    if (t->doc_count > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(t->doc_count, sizeof(*docs), SIZE_MAX);
      docs = bytes ? (femu_fs_doc_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (docs == NULL) return FEMU_SVC_ERR_OOM;
    }
    svc_read_budget_t budget;
    memset(&budget, 0, sizeof(budget));
    for (size_t i = 0U; i < t->doc_count; i++) {
      femu_slice_t dn = femu_slice_from_bytes((const uint8_t *)t->doc_names[i], t->doc_name_lens[i]);
      femu_doc_path_view_t dvw;
      if (fs_parse_doc_name(arena, dn, &dvw) != FEMU_PATH_OK ||
          !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
        return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
      bool exists = false;
      femu_fs_doc_t doc;
      if (!load_stored_doc(svc->firestore_store, dn, arena, &exists, &doc)) {
        return FEMU_SVC_ERR_OOM;
      }
      femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     NULL,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &budget,
                                                     false, NULL, NULL,
                                                     arena);
      if (rerr != FEMU_SVC_OK) return rerr;
      if (exists) {
        docs[dcnt++] = doc;
      }
    }
  } else {
    if (femu_fs_listen_ordered_query(svc->profile.kind == FEMU_PROFILE_STRICT, t->sq.order_count)) {
      femu_svc_err_t gate = fs_partition_strict_order(svc, arena, &t->sq);
      if (gate != FEMU_SVC_OK) return gate;
    }
    if (femu_fs_listen_index_gate(svc->profile.kind == FEMU_PROFILE_STRICT, t->sq.order_count != 0U, t->sq.where != NULL)) {
      femu_svc_err_t gate = fs_index_gate(svc, ls->assertion_session, false, proj, db, &t->sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
      if (gate != FEMU_SVC_OK) return gate;
    }
    femu_svc_err_t qerr = femu_fs_run_query_ex(
        svc, proj, db, &t->sq, NULL, true, auth, admin_bypass, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
  }

  listen_doc_snap_t *snaps = NULL;
  if (dcnt > 0U) {
    snaps = (listen_doc_snap_t *)calloc(dcnt, sizeof(listen_doc_snap_t));
    if (snaps == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) {
      femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
      (void)femu_btree_get(svc->firestore_store, docs[i].name, &raw);
      size_t name_bytes = femu_fs_grpc_hint(docs[i].name.len, 1U, SIZE_MAX);
      snaps[i].doc_name = name_bytes ? (char *)malloc(name_bytes) : NULL;
      snaps[i].raw_val = (uint8_t *)malloc(raw.len == 0U ? 1U : raw.len);
      if (snaps[i].doc_name == NULL || snaps[i].raw_val == NULL) {
        listen_free_view(snaps, dcnt);
        return FEMU_SVC_ERR_OOM;
      }
      memcpy(snaps[i].doc_name, docs[i].name.ptr, docs[i].name.len);
      snaps[i].doc_name[docs[i].name.len] = '\0';
      snaps[i].doc_name_len = docs[i].name.len;
      if (raw.len > 0U) memcpy(snaps[i].raw_val, raw.ptr, raw.len);
      snaps[i].raw_val_len = raw.len;
    }
  }
  *out_docs = docs;
  *out_snaps = snaps;
  *out_cnt = dcnt;
  return FEMU_SVC_OK;
}

static void listen_bind_tag(uint64_t generation, const uint8_t identity[8], uint8_t tag[8]) {
  uint8_t input[16], digest[32];
  femu_tx_pack_u64_be(input, generation);
  memcpy(input + 8U, identity, 8U);
  femu_sha256(femu_slice_from_bytes(input, sizeof(input)), digest);
  memcpy(tag, digest, 8U);
}

static femu_svc_err_t listen_snapshot(femu_services_t *svc, femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now, uint64_t *version, femu_i128_t *read_ns) {
  femu_slice_t project = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
  femu_slice_t database = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
  femu_fs_timeline_t *timeline = fs_timeline_get(svc, project, database);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  /* 両トランスポートで世代を版に含める。WebChannelのMACは置換後も同じスコープで検証する。 */
  uint8_t packed[8], snapshot[8];
  femu_tx_pack_u64_be(packed, timeline->wc_version);
  listen_bind_tag(timeline->generation, packed, snapshot);
  /* 同じ世代と書き込み回数でも別起動の再開トークンは受け付けない。 */
  uint8_t boot_version[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(snapshot, sizeof snapshot), boot_version);
  *version = femu_tx_unpack_u64_be(boot_version);
  if (ls->webchannel) {
    memcpy(ls->wc_database_tag, ls->wc_database_identity, 8U);
  } else {
    listen_bind_tag(*version, ls->wc_database_identity, ls->wc_database_tag);
  }
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    listen_target_t *t = &ls->targets[i];
    if (ls->webchannel && t->active) {
      memcpy(t->target_tag8, t->target_identity, 8U);
    } else if (t->active && t->is_docs_target) {
      listen_bind_tag(*version, t->target_identity, t->target_tag8);
    } else if (femu_fs_listen_rebind(t->active, t->tag_generation, timeline->generation)) {
      listen_bind_tag(timeline->generation, t->target_identity, t->target_tag8);
      t->tag_generation = timeline->generation;
    }
  }
  /* Listen snapshots (both WebChannel and gRPC) sample the database clock without raising the commit floor. */
  *read_ns = fs_timeline_read_instant(timeline, now);
  return FEMU_SVC_OK;
}

bool femu_services_listen_stream_step(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_step_to(svc, ls, auth_header, pb_msg, now, arena, out_grpc_status,
                                             out_grpc_msg, out_framed_heap, out_framed_len, NULL);
}

bool femu_services_listen_id_refused(const femu_grpc_listen_stream_t *ls) {
  return ls->id_refused;
}

/* The token of an answer that names no target: `own`, the only target's, or one of the whole database in `buffer`,
 * which every target of the stream resumes from. */
static femu_slice_t listen_global_token(const femu_grpc_listen_stream_t *ls, uint64_t version, femu_slice_t own,
                                        uint8_t buffer[16]) {
  size_t active = 0U;
  for (size_t i = 0U; i < ls->target_capacity; i++) active += ls->targets[i].active ? 1U : 0U;
  if (!femu_fs_listen_shared_token(ls->webchannel, active)) return own;
  femu_tx_pack_u64_be(buffer, version);
  memcpy(buffer + 8U, ls->wc_database_tag, 8U);
  return femu_slice_from_bytes(buffer, 16U);
}

bool femu_services_listen_stream_step_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_slice_t auth_header,
                                      femu_slice_t pb_msg,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  ls->id_refused = false;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;

  if (femu_grpc_invalid_string(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"), pb_msg, false, arena,
                               out_grpc_status, out_grpc_msg)) return true;
  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  /* Save caller auth header for live `sync` re-evaluations */
  if (ls->auth_hdr == NULL && auth_header.len > 0U) {
    size_t auth_hdr_bytes = femu_fs_grpc_hint(auth_header.len, 1U, SIZE_MAX);
    ls->auth_hdr = auth_hdr_bytes ? (char *)malloc(auth_hdr_bytes) : NULL;
    if (ls->auth_hdr == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->auth_hdr, auth_header.ptr, auth_header.len);
    ls->auth_hdr[auth_header.len] = '\0';
    ls->auth_hdr_len = auth_header.len;
  }

  /* `ListenRequest { 1: string database, 2: Target add_target, 3: int32 remove_target, 4: labels }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  bool has_add = false, has_rem = false;
  femu_slice_t add_pb = femu_slice_from_cstr("");
  int32_t rem_tid = 0;

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed ListenRequest";
      return true;
    }
    pos = next;
    uint32_t field = femu_fs_grpc_listen_field(fno, wt);
    bool conflict = femu_fs_listen_id_conflict(field, has_add, has_rem);
    if (field == 1U) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed database";
        return true;
      }
      db_res = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (field == 2U) {
      uint32_t pf = 0U, pl = 0U;
      if (conflict ||
          FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed add_target";
        return true;
      }
      has_add = true;
      add_pb = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      pos = pl;
    } else if (field == 3U) {
      uint64_t rv = 0ULL;
      uint32_t vn = 0U;
      if (conflict ||
          FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &rv, &vn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed remove_target";
        return true;
      }
      has_rem = true;
      rem_tid = (int32_t)femu_fs_pb_int32(rv);
      pos = vn;
    } else {
      uint32_t sn = 0U;
      if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      pos = sn;
    }
  }

  femu_slice_t proj, db;
  /* firedart uses the documents root. Only accept that exact parent on emulator gRPC streams. */
  femu_slice_t relative;
  if ((has_add || (ls->bound_db && has_rem)) && !ls->webchannel && svc->profile.kind == FEMU_PROFILE_EMULATOR &&
      parse_parent_resource_name(db_res, &proj, &db, &relative) && !relative.len) {
    db_res.len -= sizeof("/documents") - 1U;
  }
  if (!ls->bound_db) {
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Listen requires database on first request", out_grpc_status, out_grpc_msg);
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ls->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  femu_slice_t ls_project = ls->bound_db ? femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)
                                         : proj;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_header, ls_project, now, arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  if (!ls->bound_db) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    /* Both transports bind once. Later changes affect new streams only. */
    femu_fs_admin_db_state_t state = femu_fs_admin_database_state(svc, proj, db);
    bool disabled = state == FEMU_FS_ADMIN_DB_REALTIME_DISABLED;
    if (!femu_fs_realtime_admit(svc->profile.kind == FEMU_PROFILE_STRICT, svc->profile.production_exact, disabled)) {
      *out_grpc_status = FEMU_GRPC_FAILED_PRECONDITION;
      static atomic_flag noted = ATOMIC_FLAG_INIT;
      if (!atomic_flag_test_and_set(&noted)) {
        fputs("note: firestore: Listen refused for database ", stderr);
        fs_rules_fput_quoted(stderr, "", db, db.len);
        fputs(" because realtimeUpdatesMode=DISABLED. Enable realtime updates to use Listen.\n", stderr);
      }
      *out_grpc_msg = "Realtime updates are disabled for this database.";
      return true;
    }
    size_t project_id_bytes = femu_fs_grpc_hint(proj.len, 1U, SIZE_MAX);
    ls->project_id = project_id_bytes ? (char *)malloc(project_id_bytes) : NULL;
    size_t database_id_bytes = femu_fs_grpc_hint(db.len, 1U, SIZE_MAX);
    ls->database_id = database_id_bytes ? (char *)malloc(database_id_bytes) : NULL;
    if (ls->project_id == NULL || ls->database_id == NULL) {
      free(ls->project_id);
      free(ls->database_id);
      ls->project_id = NULL;
      ls->database_id = NULL;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ls->project_id, proj.ptr, proj.len);
    ls->project_id[proj.len] = '\0';
    ls->project_id_len = proj.len;
    memcpy(ls->database_id, db.ptr, db.len);
    ls->database_id[db.len] = '\0';
    ls->database_id_len = db.len;
    ls->bound_db = true;
  } else if (db_res.len && (!parse_database_resource_name(db_res, &proj, &db) ||
        !femu_slice_eq(proj, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len)) ||
        !femu_slice_eq(db, femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len)))) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "Listen database mismatch";
    return true;
  }

  if (has_add && fs_grpc_fault(svc, ls_project, "firestore.read", ls->webchannel, &now, out_grpc_status, out_grpc_msg))
    return true;

  svc_buf_t wire;
  sbuf_init(&wire, NULL, 256U);
  wire.listen_sink = sink;

  if (has_rem) {
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      if (ls->targets[i].active && ls->targets[i].target_id == rem_tid) {
        listen_target_clear(&ls->targets[i]);
        if (!encode_listen_target_change_frame(&wire,
                                               arena,
                                               2U, /* REMOVE */
                                               &rem_tid,
                                               1U,
                                               false,
                                               0U,
                                               NULL,
                                               femu_slice_from_bytes(NULL, 0U),
                                               false,
                                               (femu_timestamp_t){0})) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        break;
      }
    }
    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (has_add) {
    /* Parse `Target { 2: QueryTarget, 3: DocumentsTarget, 4: resume_token, 5: target_id, 6: once, 11: read_time }` */
    int32_t tid = 0;
    bool once = false;
    bool has_qt = false, has_dt = false;
    bool has_resume_tok = false, has_resume_rt = false;
    femu_slice_t qt_pb = femu_slice_from_cstr("");
    femu_slice_t dt_pb = femu_slice_from_cstr("");
    femu_slice_t resume_tok_sl = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t resume_rts = {0};

    uint32_t tp = 0U, tlim = (uint32_t)add_pb.len;
    while (tp < tlim) {
      uint32_t tf = 0U, tn = 0U;
      uint8_t tw = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tf, &tw, &tn) != 0U) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed Target";
        return true;
      }
      tp = tn;
      uint32_t target_field = femu_fs_grpc_target_field(tf, tw);
      bool conflict = femu_fs_listen_conflict(target_field, has_dt, has_qt, has_resume_tok, has_resume_rt);
      if (target_field == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        has_qt = true;
        qt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 3U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        has_dt = true;
        dt_pb = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 4U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed resume_token";
          return true;
        }
        has_resume_tok = (pl > pf);
        resume_tok_sl = femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf));
        tp = pl;
      } else if (target_field == 11U) {
        uint32_t pf = 0U, pl = 0U;
        if (conflict ||
            FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &pf, &pl) != 0U ||
            !pb_parse_timestamp_msg(femu_slice_from_bytes(add_pb.ptr + pf, (size_t)(pl - pf)), &resume_rts)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target read_time";
          return true;
        }
        has_resume_rt = true;
        tp = pl;
      } else if (target_field == 5U) {
        uint64_t tv = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &tv, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed target_id";
          return true;
        }
        tid = (int32_t)femu_fs_pb_int32(tv);
        tp = vn;
      } else if (target_field == 6U) {
        uint64_t ov = 0ULL;
        uint32_t vn = 0U;
        if (FemuPbWire_pb_read_varint64((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tp, tlim, &ov, &vn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed once";
          return true;
        }
        once = (ov != 0ULL);
        tp = vn;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)add_pb.ptr, tlim, tw, tp, tlim, &sn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed Target field";
          return true;
        }
        tp = sn;
      }
    }

    /* Track only IDs up to the slot count. Larger explicit IDs cannot affect the first gap. */
    bool automatic = tid == 0;
    bool has_assigned = false, duplicate = false;
    uint8_t used[FEMU_MAX_LISTEN_TARGETS];
    if (automatic) memset(used, 0, ls->target_capacity);
    listen_target_t *slot = NULL;
    for (size_t i = 0U; i < ls->target_capacity; i++) {
      listen_target_t *current = &ls->targets[i];
      if (!current->active) {
        if (slot == NULL) slot = current;
        continue;
      }
      if (current->assigned) has_assigned = true;
      if (current->target_id == tid) duplicate = true;
      uint32_t occupied = femu_fs_listen_occupied(automatic, current->target_id, ls->target_capacity);
      if (occupied < ls->target_capacity) used[occupied] = 1U;
    }
    uint32_t decision = femu_listen_admission(tid, svc->profile.kind == FEMU_PROFILE_STRICT, has_assigned,
                                               duplicate, slot == NULL && ls->target_capacity == FEMU_MAX_LISTEN_TARGETS,
                                               !has_qt && !has_dt);
    if (decision == FEMU_LISTEN_NEGATIVE_ID || decision == FEMU_LISTEN_MIXED_IDS) {
      sbuf_free(&wire);
      ls->id_refused = true;
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = decision == FEMU_LISTEN_NEGATIVE_ID ? "target_id must not be negative" :
          "an explicit target_id cannot follow a server-assigned one on this stream";
      return true;
    }
    if (decision == FEMU_LISTEN_FULL) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *out_grpc_msg = "this Listen stream already holds 1000 targets";
      return true;
    }
    if (automatic) tid = 1 + (int32_t)femu_listen_first_gap(used, ls->target_capacity);
    if (decision == FEMU_LISTEN_DUPLICATE_ID || decision == FEMU_LISTEN_MISSING_TYPE) {
      char message[64];
      const char *cause = "target without target_type";
      uint32_t code = FEMU_GRPC_INVALID_ARGUMENT;
      if (decision == FEMU_LISTEN_DUPLICATE_ID) {
        (void)snprintf(message, sizeof(message), "Target ID already exists: %" PRId32, tid);
        cause = message;
        code = FEMU_GRPC_ALREADY_EXISTS;
      }
      if (!encode_listen_target_change_frame(&wire, arena, 2U, &tid, 1U, true, code, cause,
                                             femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0}) ||
          !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    if (slot == NULL) {
      /* Document buffers, query arena chunks and views live outside the relocatable slot table. */
      uint32_t previous = ls->target_capacity;
      listen_target_t *grown = femu_wc_grow_targets(ls->targets, &ls->target_capacity, sizeof(*grown));
      if (grown == NULL) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      ls->targets = grown;
      slot = &grown[previous];
    }
    memset(slot, 0, sizeof(*slot));
    slot->target_id = tid;
    slot->assigned = automatic;
    const char *query_refusal = NULL;
    static const char unsupported_nearest[] = "Listen does not support findNearest targets";

    if (has_dt) {
      /* `DocumentsTarget { repeated string documents = 2 }` (note: field 2, NOT 1!) */
      slot->is_docs_target = true;
      size_t dcnt = 0U;
      uint32_t dp = 0U, dlim = (uint32_t)dt_pb.len;
      while (dp < dlim) {
        uint32_t df = 0U, dn = 0U;
        uint8_t dw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn) != 0U) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed DocumentsTarget";
          return true;
        }
        dp = dn;
        if (df == 2U && dw == 2U) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed document name";
            return true;
          }
          dcnt++;
          dp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn) != 0U) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed field";
            return true;
          }
          dp = sn;
        }
      }
      if (dcnt > 0U) {
        slot->doc_names = (char **)calloc(dcnt, sizeof(char *));
        slot->doc_name_lens = (size_t *)calloc(dcnt, sizeof(size_t));
        if (slot->doc_names == NULL || slot->doc_name_lens == NULL) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        size_t di = 0U;
        dp = 0U;
        while (dp < dlim) {
          uint32_t df = 0U, dn = 0U;
          uint8_t dw = 0U;
          (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &df, &dw, &dn);
          dp = dn;
          if (df == 2U && dw == 2U) {
            uint32_t pf = 0U, pl = 0U;
            (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dp, dlim, &pf, &pl);
            size_t slen = (size_t)(pl - pf);
            size_t name_bytes = femu_fs_grpc_hint(slen, 1U, SIZE_MAX);
            slot->doc_names[di] = name_bytes ? (char *)malloc(name_bytes) : NULL;
            if (slot->doc_names[di] == NULL) {
              slot->doc_count = di;
              listen_target_clear(slot);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            if (slen > 0U) memcpy(slot->doc_names[di], dt_pb.ptr + pf, slen);
            slot->doc_names[di][slen] = '\0';
            slot->doc_name_lens[di] = slen;
            di++;
            dp = pl;
          } else {
            uint32_t sn = 0U;
            (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)dt_pb.ptr, dlim, dw, dp, dlim, &sn);
            dp = sn;
          }
        }
        slot->doc_count = di;
      }
    } else {
      /* `QueryTarget { 1: string parent, 2: StructuredQuery structured_query }` */
      femu_slice_t q_parent = femu_slice_from_cstr("");
      femu_slice_t sq_pb = femu_slice_from_cstr("");
      bool has_sq = false;
      uint32_t qp = 0U, qlim = (uint32_t)qt_pb.len;
      while (qp < qlim) {
        uint32_t qf = 0U, qn = 0U;
        uint8_t qw = 0U;
        if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &qf, &qw, &qn) != 0U) {
          listen_target_clear(slot);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed QueryTarget";
          return true;
        }
        qp = qn;
        if (femu_fs_grpc_range_field(qf, qw, 2U)) {
          uint32_t pf = 0U, pl = 0U;
          if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qp, qlim, &pf, &pl) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          if (qf == 1U) q_parent = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          else {
            has_sq = true;
            sq_pb = femu_slice_from_bytes(qt_pb.ptr + pf, (size_t)(pl - pf));
          }
          qp = pl;
        } else {
          uint32_t sn = 0U;
          if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)qt_pb.ptr, qlim, qw, qp, qlim, &sn) != 0U) {
            listen_target_clear(slot);
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed QueryTarget field";
            return true;
          }
          qp = sn;
        }
      }
      femu_slice_t proj = femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len);
      femu_slice_t db = femu_slice_from_bytes((const uint8_t *)ls->database_id, ls->database_id_len);
      femu_slice_t parent_rel = femu_slice_from_cstr("");
      bool parent_valid = false, same_project = false, same_database = false;
      if (q_parent.len > 0U) {
        femu_slice_t qproj, qdb;
        parent_valid = parse_parent_resource_name(q_parent, &qproj, &qdb, &parent_rel);
        same_project = parent_valid && femu_slice_eq(qproj, proj);
        same_database = parent_valid && femu_slice_eq(qdb, db);
      }
      if (!femu_arena_init(&slot->q_arena, 2048U)) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      slot->has_q_arena = true;
      size_t selectors = 0U;
      s_fs_decode_detail = s_fs_map_detail = NULL;
      bool decoded = !has_sq || pb_parse_structured_query_counted(sq_pb, parent_rel, &slot->q_arena, &slot->sq, &selectors, true);
      {
        uint32_t scope = femu_listen_query_scope(parent_valid, same_project, same_database, has_sq, selectors,
                                                 slot->sq.all_descendants);
        if (scope == FEMU_QUERY_BAD_PARENT) {
          query_refusal = fs_doc_name_refusal(arena, q_parent, false);
          if (!query_refusal && femu_fs_document_name_quotable(q_parent.len))
            query_refusal = fs_fmt(arena, "invalid parent: %.*s", (int)q_parent.len, (const char *)q_parent.ptr);
          if (!query_refusal) query_refusal = "invalid parent";
        } else if (scope == FEMU_QUERY_FOREIGN_PARENT) {
          query_refusal = "query parent does not belong to the stream database";
        } else if (scope == FEMU_QUERY_MISSING) {
          query_refusal = "query target requires a structured_query";
        } else if (scope == FEMU_QUERY_MULTIPLE) {
          query_refusal = "StructuredQuery.from cannot have more than one collection selector.";
        } else {
          slot->sq.all_descendants = scope == FEMU_QUERY_DESCENDANTS;
        }
      }
      const bool scope_refusal = query_refusal != NULL;
      /* A decoded filter refusal belongs to this target. Malformed wire data still ends the stream. */
      if (!decoded && !query_refusal) query_refusal = pb_query_reason(NULL);
      if (!decoded && !query_refusal) {
        const bool exhausted = slot->q_arena.allocation_failed;
        listen_target_clear(slot);
        sbuf_free(&wire);
        if (exhausted) {
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed StructuredQuery";
        return true;
      }
      if (!scope_refusal && slot->sq.find_nearest.present) query_refusal = unsupported_nearest;
    }

    femu_fs_doc_t *docs = NULL;
    listen_doc_snap_t *snaps = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t verr = query_refusal ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, query_refusal) :
        eval_listen_target_view(svc, ls, slot, &auth, admin_bypass, now, arena, &docs, &snaps, &dcnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      /* Per-target rules denial or invalid target keeps stream alive and emits `REMOVE` with `cause` */
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      if (query_refusal == unsupported_nearest) ccode = FEMU_GRPC_UNIMPLEMENTED;
      /* A path diagnostic may borrow its text from the target's query arena. */
      /* Missing indexes fail during execution, after admission of the target. */
      bool admitted = femu_fs_listen_admitted(ls->webchannel, has_dt, verr == FEMU_SVC_ERR_FAILED_PRECONDITION);
      bool encoded = (!admitted || encode_listen_target_change_frame(&wire, arena, 1U, &tid, 1U, false, 0U, NULL,
                                                                    (femu_slice_t){0}, false, (femu_timestamp_t){0})) &&
                     encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true, ccode, cmsg,
                                                        femu_slice_from_bytes(NULL, 0U), false, (femu_timestamp_t){0});
      listen_target_clear(slot);
      if (!encoded || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      *out_grpc_status = FEMU_GRPC_OK;
      *out_grpc_msg = "";
      return true;
    }

    slot->active = true;
    slot->view = snaps;
    slot->view_count = dcnt;

    /* Keep the target identity independent of the database generation so live targets can rebind on replay. */
    {
      uint8_t pre[32] = {0};
      femu_tx_pack_u64_be(pre, has_dt || ls->webchannel ? 0U : svc->stream_epoch);
      uint32_t pl = (uint32_t)ls->project_id_len, dl = (uint32_t)ls->database_id_len;
      femu_fs_listen_pack_length(pre + 8U, pl);
      femu_fs_listen_pack_length(pre + 12U, dl);
      pre[16] = has_dt ? 1U : 0U;
      femu_slice_t raw_t = has_dt ? dt_pb : qt_pb;
      size_t tot = femu_fs_grpc_name_size(ls->project_id_len, ls->database_id_len, raw_t.len, 17U, SIZE_MAX);
      uint8_t *tbuf = tot ? (uint8_t *)femu_arena_alloc(arena, tot) : NULL;
      if (tbuf == NULL) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      memcpy(tbuf, pre, 17U);
      if (ls->project_id_len > 0U) memcpy(tbuf + 17U, ls->project_id, ls->project_id_len);
      if (ls->database_id_len > 0U) memcpy(tbuf + 17U + ls->project_id_len, ls->database_id, ls->database_id_len);
      {
        uint8_t db_hash[32];
        /* A reserved discriminator keeps global and document scopes distinct. A gRPC token outlives the stream's epoch,
         * as that of a document does: its version already names the generation. */
        tbuf[16] = 2U;
        if (!ls->webchannel) memset(tbuf, 0, 8U);
        femu_sha256(femu_slice_from_bytes(tbuf, tot - raw_t.len), db_hash);
        memcpy(ls->wc_database_identity, db_hash, sizeof(ls->wc_database_identity));
        memcpy(tbuf, pre, 17U);
      }
      if (raw_t.len > 0U) memcpy(tbuf + (tot - raw_t.len), raw_t.ptr, raw_t.len);
      uint8_t thash[32];
      femu_sha256(femu_slice_from_bytes(tbuf, tot), thash);
      memcpy(slot->target_identity, thash, 8U);
    }

    femu_i128_t read_ns;
    uint64_t snapshot_version;
    femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
    if (clock_error != FEMU_SVC_OK) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
      return true;
    }
    femu_timestamp_t read_ts = femu_services_i128_to_ts(read_ns);
    uint8_t rtok_buf[16];
    femu_tx_pack_u64_be(rtok_buf, snapshot_version);
    memcpy(rtok_buf + 8U, slot->target_tag8, 8U);
    femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);
    uint8_t shared_buf[16];

    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    uint8_t wc_current_buf[WC_TOKEN_BYTES];
    femu_slice_t current_token = rtok;
    femu_slice_t global_token = listen_global_token(ls, snapshot_version, rtok, shared_buf);
    femu_timestamp_t resume_time = read_ts;
    bool skip_all_initial = false;
    bool emit_reset_first = false;
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    uint32_t resume = femu_fs_listen_resume(ls->webchannel, has_dt, has_resume_tok, has_resume_rt);
    if (resume == FEMU_FS_LISTEN_WEB || resume == FEMU_FS_LISTEN_DOC_TOKEN) {
      if (resume_tok_sl.ptr != NULL) {
        uint64_t version = resume_tok_sl.len >= 8U ? femu_tx_unpack_u64_be(resume_tok_sl.ptr) : 0U;
        bool valid = false;
        if (ls->webchannel) {
          valid = wc_listen_token_matches(svc, resume_tok_sl, ls->wc_database_tag) ||
                  (!strict && wc_listen_token_matches(svc, resume_tok_sl, slot->target_tag8));
        } else if (resume_tok_sl.len == 16U) {
          /* Accept both database-scoped global tokens (multi-target gRPC Listen) and per-target tokens. */
          uint8_t expected[8], db_expected[8];
          listen_bind_tag(version, slot->target_identity, expected);
          listen_bind_tag(version, ls->wc_database_identity, db_expected);
          valid = memcmp(resume_tok_sl.ptr + 8U, db_expected, sizeof(db_expected)) == 0 ||
                  memcmp(resume_tok_sl.ptr + 8U, expected, sizeof(expected)) == 0;
        }
        uint32_t action = femu_wc_resume_action(valid, strict && has_resume_tok,
                                                version, snapshot_version);
        if (action == FEMU_WC_RESUME_REFUSE) {
          listen_target_clear(slot);
          if (!encode_listen_target_change_frame(&wire, arena, 2U /* REMOVE */, &tid, 1U, true,
                  FEMU_GRPC_INVALID_ARGUMENT, "bad resume token", (femu_slice_t){0}, false, read_ts) ||
              !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
            sbuf_free(&wire);
            *out_grpc_status = FEMU_GRPC_INTERNAL;
            *out_grpc_msg = "Out of memory";
          } else {
            *out_grpc_status = FEMU_GRPC_OK;
            *out_grpc_msg = "";
          }
          return true;
        }
        skip_all_initial = action == FEMU_WC_RESUME_ACCEPT;
        emit_reset_first = action == FEMU_WC_RESUME_RESET;
        if (ls->webchannel && skip_all_initial && strict) {
          uint64_t seconds = femu_tx_unpack_u64_be(resume_tok_sl.ptr + 8U);
          resume_time.seconds = femu_fs_listen_signed(seconds);
          resume_time.nanos = (int32_t)femu_fs_pb_int32(femu_tx_unpack_u64_be(resume_tok_sl.ptr + 16U));
        }
      }
    }
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf) ||
          (!strict && !wc_listen_token_issue(svc, snapshot_version, slot->target_tag8, read_ts, wc_current_buf))) {
        listen_target_clear(slot);
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      ls->wc_seen_version = snapshot_version;
      global_token = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
      current_token = strict ? global_token : femu_slice_from_bytes(wc_current_buf, sizeof(wc_current_buf));
    } else if (resume == FEMU_FS_LISTEN_QUERY_TOKEN) {
      if (resume_tok_sl.len == 16U &&
          femu_tx_unpack_u64_be(resume_tok_sl.ptr) == snapshot_version &&
          (memcmp(resume_tok_sl.ptr + 8U, slot->target_tag8, 8U) == 0 ||
           memcmp(resume_tok_sl.ptr + 8U, ls->wc_database_tag, 8U) == 0)) {
        skip_all_initial = true;
      } else {
        /* Mutations/deletions or target/DB mismatch: emit RESET so the client synchronizes. */
        emit_reset_first = true;
      }
    }
    /* The view at an earlier read time is not kept: RESET makes the client replace what it holds, including documents
     * deleted since then. */
    if (resume == FEMU_FS_LISTEN_READ_TIME) emit_reset_first = true;

    bool ok_frames = encode_listen_target_change_frame(
        &wire, arena, 1U /* ADD */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    if (ok_frames && emit_reset_first) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 4U /* RESET */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    uint32_t marker = femu_fs_listen_marker(ls->webchannel, has_dt, skip_all_initial, has_resume_tok, has_resume_rt);
    if (ok_frames && marker == FEMU_FS_LISTEN_NO_CHANGE) {
      femu_slice_t origin = svc->profile.kind == FEMU_PROFILE_STRICT ? resume_tok_sl : global_token;
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, origin, true, resume_time);
    }
    if (!skip_all_initial) {
      for (size_t i = 0U; ok_frames && i < dcnt; i++) {
        ok_frames = encode_listen_doc_change_frame(&wire, arena, &docs[i], &tid, 1U, NULL, 0U);
      }
    }
    if (ok_frames && marker == FEMU_FS_LISTEN_FILTER) {
      ok_frames = encode_listen_existence_filter_frame(&wire, arena, tid, dcnt);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current_token, true, read_ts);
    }
    if (ok_frames) {
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, global_token, true, read_ts);
    }
    if (once && ok_frames) {
      listen_target_clear(slot);
      ok_frames = encode_listen_target_change_frame(
          &wire, arena, 2U /* REMOVE */, &tid, 1U, false, 0U, NULL, femu_slice_from_bytes(NULL, 0U), false, read_ts);
    }
    if (!ok_frames || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      listen_target_clear(slot);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Heartbeat / labels-only `ListenRequest` */
  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_listen_stream_sync(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len) {
  return femu_services_listen_stream_sync_to(svc, ls, now, arena, out_grpc_status, out_grpc_msg,
                                             out_framed_heap, out_framed_len, NULL);
}

/* A zero slot ends a probe. In linear mode the position is the old row itself. */
static size_t listen_find_old(const listen_doc_snap_t *view, size_t count, const listen_doc_snap_t *doc,
                              const size_t *slots, size_t cap, size_t *position) {
  femu_slice_t key = femu_slice_from_bytes((const uint8_t *)doc->doc_name, doc->doc_name_len);
  size_t pos = slots ? femu_crc32c(key) & (cap - 1U) : 0U;
  for (;;) {
    *position = pos;
    if (slots && !slots[pos]) return count;
    size_t oi = slots ? slots[pos] - 1U : pos;
    if (oi == count) return count;
    uint32_t name = femu_fs_listen_match(true, view[oi].doc_name_len, key.len);
    if (name == FEMU_FS_LISTEN_EMPTY || (name == FEMU_FS_LISTEN_COMPARE &&
        !memcmp(view[oi].doc_name, key.ptr, key.len))) return oi;
    pos = slots ? (pos + 1U) & (cap - 1U) : pos + 1U;
  }
}

/* The trailing bytes record membership. Duplicates require the original first-match and removal scans. */
static size_t *listen_index_old(const listen_target_t *t, const listen_doc_snap_t *rows, size_t incoming,
                                bool *same_order, size_t *capacity, uint8_t **matched) {
  const listen_doc_snap_t *view = t->view;
  size_t count = t->view_count;
  /* A documents target may repeat names. Only query rows are known to be unique. */
  *same_order = !t->is_docs_target && incoming == count;
  for (size_t i = 0; *same_order && i < count; i++) {
    *same_order = view[i].doc_name_len == rows[i].doc_name_len &&
                  (!rows[i].doc_name_len || !memcmp(view[i].doc_name, rows[i].doc_name, rows[i].doc_name_len));
  }
  if (*same_order) return NULL;
  uint64_t need = femu_fs_listen_capacity(count, incoming);
  if (!need || need > (SIZE_MAX - count) / sizeof(size_t)) return NULL;
  size_t cap = (size_t)need;
  size_t *slots = calloc(1U, cap * sizeof(*slots) + count);
  if (!slots) return NULL;
  for (size_t i = 0; i < count; i++) {
    size_t pos;
    if (listen_find_old(view, count, &view[i], slots, cap, &pos) != count) {
      free(slots);
      return NULL;
    }
    slots[pos] = i + 1U;
  }
  *capacity = cap;
  *matched = (uint8_t *)(slots + cap);
  return slots;
}

bool femu_services_listen_stream_sync_to(femu_services_t *svc,
                                      femu_grpc_listen_stream_t *ls,
                                      femu_i128_t now,
                                      femu_arena_t *arena,
                                      uint32_t *out_grpc_status,
                                      const char **out_grpc_msg,
                                      uint8_t **out_framed_heap,
                                      size_t *out_framed_len,
                                      const femu_listen_sink_t *sink) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (svc == NULL || ls == NULL) return false;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;
  if (!ls->bound_db) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  if (!femu_tx_incarnation_matches(ls->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }
  if (!ls->has_opened_at) {
    ls->opened_at = now;
    ls->has_opened_at = true;
  }
  if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "the stream reached its one-hour lifetime";
    return true;
  }

  femu_slice_t auth_sl = ls->auth_hdr != NULL
                             ? femu_slice_from_bytes((const uint8_t *)ls->auth_hdr, ls->auth_hdr_len)
                             : femu_slice_from_bytes(NULL, 0U);
  femu_cel_auth_t auth;
  memset(&auth, 0, sizeof(auth));
  bool admin_bypass = false;
  if (svc->rules_disabled) {
    admin_bypass = true;
    ls->is_end_user = false;
  } else {
    femu_svc_err_t auth_err = FEMU_SVC_OK;
    if (!fs_extract_bearer(svc, auth_sl, femu_slice_from_bytes((const uint8_t *)ls->project_id, ls->project_id_len), now,
                           arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
      return true;
    }
    ls->is_end_user = femu_listen_is_end_user_grpc(ls->webchannel, auth.present, admin_bypass);
    if (femu_services_listen_stream_deadline_reached(svc, ls, now)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "the stream reached its one-hour lifetime";
      return true;
    }
  }

  femu_i128_t read_ns;
  uint64_t snapshot_version;
  femu_svc_err_t clock_error = listen_snapshot(svc, ls, now, &snapshot_version, &read_ns);
  if (clock_error != FEMU_SVC_OK) {
    *out_grpc_status = svc_err_to_grpc_code(svc, clock_error, out_grpc_msg);
    return true;
  }
  bool replaced = false;
  for (size_t i = 0U; i < ls->target_capacity; i++) {
    if (ls->targets[i].replay) replaced = true;
  }
  if (femu_listen_skip_refresh(ls->webchannel, replaced, ls->wc_seen_version, snapshot_version)) {
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }
  femu_timestamp_t read_ts = femu_services_i128_to_ts(read_ns);
  uint8_t rtok_buf[16];
  femu_tx_pack_u64_be(rtok_buf, snapshot_version);
  memcpy(rtok_buf + 8U, ls->wc_database_tag, 8U);
  uint32_t ids[FEMU_MAX_LISTEN_TARGETS] = {0};
  uint32_t slots[FEMU_MAX_LISTEN_TARGETS] = {0};
  size_t count = 0U;
  for (uint32_t i = 0U; i < ls->target_capacity; i++) {
    if (!ls->targets[i].active) continue;
    (void)femu_wc_insert_target(ids, slots, count, (uint32_t)ls->targets[i].target_id, i);
    count++;
  }
  if (!femu_fs_listen_shared_token(ls->webchannel, count)) {
    memcpy(rtok_buf + 8U, ls->targets[slots[0]].target_tag8, 8U);
  }
  if (count && fs_grpc_fault(svc, femu_slice_from_cstr(ls->project_id), "firestore.read",
                             ls->webchannel, &now, out_grpc_status, out_grpc_msg)) return true;
  femu_slice_t rtok = femu_slice_from_bytes(rtok_buf, 16U);

  svc_buf_t wire;
  sbuf_init(&wire, NULL, 128U);
  wire.listen_sink = sink;
  bool emitted_any = false;
  bool has_targets = false;

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];
    if (!t->replay) continue;
    if (!encode_listen_target_change_frame(&wire, arena, 4U /* RESET */, &t->target_id, 1U, false, 0U, NULL,
                                            (femu_slice_t){0}, false, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    listen_free_view(t->view, t->view_count);
    t->view = NULL;
    t->view_count = 0U;
    emitted_any = true;
  }

  for (size_t i = 0U; i < count; i++) {
    listen_target_t *t = &ls->targets[slots[i]];

    femu_fs_doc_t *new_docs = NULL;
    listen_doc_snap_t *new_snaps = NULL;
    size_t new_cnt = 0U;
    femu_svc_err_t verr = eval_listen_target_view(
        svc, ls, t, &auth, admin_bypass, now, arena, &new_docs, &new_snaps, &new_cnt);
    if (verr == FEMU_SVC_ERR_OOM) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (verr != FEMU_SVC_OK) {
      int32_t tid = t->target_id;
      const char *cmsg = NULL;
      uint32_t ccode = svc_err_to_grpc_code(svc, verr, &cmsg);
      listen_target_clear(t);
      if (!encode_listen_target_change_frame(&wire,
                                             arena,
                                             2U /* REMOVE */,
                                             &tid,
                                             1U,
                                             true,
                                             ccode,
                                             cmsg,
                                             femu_slice_from_bytes(NULL, 0U),
                                             false,
                                             read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      emitted_any = true;
      continue;
    }

    has_targets = true;
    int32_t tid = t->target_id;
    size_t old_cnt = t->view_count, cap = 0U;
    bool same_order;
    uint8_t *matched = NULL;
    size_t *slots = listen_index_old(t, new_snaps, new_cnt, &same_order, &cap, &matched);

    /* 1. Emit changes in new query order, independently of hash bucket order. */
    for (size_t ni = 0U; ni < new_cnt; ni++) {
      size_t pos;
      size_t oi = same_order ? ni : listen_find_old(t->view, old_cnt, &new_snaps[ni], slots, cap, &pos);
      if (matched && oi < old_cnt) matched[oi] = 1U;
      bool unchanged = false;
      if (oi < old_cnt) {
        uint32_t value = femu_fs_listen_match(true, t->view[oi].raw_val_len, new_snaps[ni].raw_val_len);
        unchanged = value == FEMU_FS_LISTEN_EMPTY || (value == FEMU_FS_LISTEN_COMPARE &&
            memcmp(t->view[oi].raw_val, new_snaps[ni].raw_val, new_snaps[ni].raw_val_len) == 0);
      }
      if (!unchanged) {
        if (!encode_listen_doc_change_frame(&wire, arena, &new_docs[ni], &tid, 1U, NULL, 0U)) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    /* 2. Emit `DocumentChange(removed_target_ids=[tid])` if doc left query filter, or `DocumentDelete` if deleted */
    for (size_t oi = 0U; !same_order && oi < old_cnt; oi++) {
      bool still_in_target = matched && matched[oi];
      for (size_t ni = 0U; !matched && ni < new_cnt; ni++) {
        uint32_t name = femu_fs_listen_match(true, t->view[oi].doc_name_len, new_snaps[ni].doc_name_len);
        if (name == FEMU_FS_LISTEN_EMPTY || (name == FEMU_FS_LISTEN_COMPARE &&
            memcmp(t->view[oi].doc_name, new_snaps[ni].doc_name, new_snaps[ni].doc_name_len) == 0)) {
          still_in_target = true;
          break;
        }
      }
      if (!still_in_target) {
        femu_slice_t odn = femu_slice_from_bytes(
            (const uint8_t *)t->view[oi].doc_name, t->view[oi].doc_name_len);
        bool exists_in_db = false;
        femu_fs_doc_t cur_doc;
        if (!load_stored_doc(svc->firestore_store, odn, arena, &exists_in_db, &cur_doc)) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        bool ok_rem = false;
        if (!exists_in_db) {
          ok_rem = encode_listen_doc_delete_frame(&wire, arena, odn, tid, read_ts);
        } else {
          /* Check whether Security Rules still permit the listener to view `cur_doc`.
           * If read access was revoked (e.g. `public: true -> false`), emit `DocumentRemove`
           * (field 6, path + `removed_target_ids` only) so private fields are NEVER leaked! */
          femu_doc_path_view_t dvw;
          bool parsed = femu_firestore_parse_document_path(odn, &dvw) == FEMU_PATH_OK;
          femu_slice_t ldb = parsed ? dvw.database_id : femu_slice_from_cstr("(default)");
          bool can_read_cur =
              admin_bypass || (parsed && femu_services_firestore_ruleset(svc, dvw.project_id, ldb) == NULL &&
                               !fs_unruled_refuses(svc, dvw.project_id, ldb));
          if (!can_read_cur && parsed) {
            femu_cel_method_t mth = t->is_docs_target ? FEMU_CEL_METHOD_GET : FEMU_CEL_METHOD_LIST;
            /* A query target is judged as its `list` was: with the nine-key `request.query` of the
             * target's query, not `limit` / `offset` alone. */
            femu_cel_val_t request_query;
            if (!t->is_docs_target && !build_request_query_value(dvw.database_id, &t->sq, arena, &request_query)) {
              free(slots);
              listen_free_view(new_snaps, new_cnt);
              sbuf_free(&wire);
              *out_grpc_status = FEMU_GRPC_INTERNAL;
              *out_grpc_msg = "Out of memory";
              return true;
            }
            bool has_limit, has_offset;
            int64_t limit, offset;
            femu_fs_listen_query_context(t->is_docs_target, t->sq.has_limit, t->sq.limit, t->sq.offset,
                                         &has_limit, &limit, &has_offset, &offset);
            can_read_cur = (check_firestore_rules_query(svc,
                                                        &dvw,
                                                        mth,
                                                        &auth,
                                                        false,
                                                        now,
                                                        &cur_doc.fields_map,
                                                        false,
                                                        NULL,
                                                        has_limit,
                                                        limit,
                                                        has_offset,
                                                        offset,
                                                        NULL,
                                                        NULL,
                                                        FEMU_CEL_DOC_READS_SINGLE,
                                                        NULL,
                                                        false,
                                                        t->is_docs_target ? NULL : &request_query, NULL,
                                                        arena) == FEMU_SVC_OK);
          }
          uint32_t departure = femu_fs_listen_departure(can_read_cur, t->is_docs_target, t->sq.select_present, t->sq.select_mask.count);
          if (departure == FEMU_FS_LISTEN_REMOVE) {
            ok_rem = encode_listen_doc_remove_frame(&wire, arena, odn, tid, read_ts);
          } else {
            if (departure == FEMU_FS_LISTEN_PROJECT) {
              femu_value_t pmap;
              uint32_t proj = femu_fs_query_projection(t->sq.select_present, t->sq.select_mask.count);
              if (!apply_query_projection(&t->sq, proj, &cur_doc.fields_map, arena, &pmap)) {
                free(slots);
                listen_free_view(new_snaps, new_cnt);
                sbuf_free(&wire);
                *out_grpc_status = FEMU_GRPC_INTERNAL;
                *out_grpc_msg = "Out of memory";
                return true;
              }
              cur_doc.fields_map = pmap;
            }
            ok_rem = encode_listen_doc_change_frame(&wire, arena, &cur_doc, NULL, 0U, &tid, 1U);
          }
        }
        if (!ok_rem) {
          free(slots);
          listen_free_view(new_snaps, new_cnt);
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
          return true;
        }
        emitted_any = true;
      }
    }

    free(slots);
    listen_free_view(t->view, t->view_count);
    t->view = new_snaps;
    t->view_count = new_cnt;
    if (t->replay) {
      uint8_t token[WC_TOKEN_BYTES], own[16];
      femu_tx_pack_u64_be(own, snapshot_version);
      memcpy(own + 8U, t->target_tag8, 8U);
      femu_slice_t current = femu_slice_from_bytes(own, sizeof(own));
      if (ls->webchannel) {
        const uint8_t *scope = svc->profile.kind == FEMU_PROFILE_STRICT ? ls->wc_database_tag : t->target_tag8;
        if (!wc_listen_token_issue(svc, snapshot_version, scope, read_ts, token)) {
          sbuf_free(&wire);
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Could not issue Listen token";
          return true;
        }
        current = femu_slice_from_bytes(token, sizeof(token));
      }
      if (!encode_listen_target_change_frame(&wire, arena, 3U /* CURRENT */, &tid, 1U, false, 0U, NULL, current, true, read_ts)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      t->replay = false;
    }
  }

  if (femu_wc_refresh_boundary(ls->webchannel, has_targets, emitted_any)) {
    uint8_t wc_global_buf[WC_TOKEN_BYTES];
    if (ls->webchannel) {
      if (!wc_listen_token_issue(svc, snapshot_version, ls->wc_database_tag, read_ts, wc_global_buf)) {
        sbuf_free(&wire);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Could not issue Listen token";
        return true;
      }
      rtok = femu_slice_from_bytes(wc_global_buf, sizeof(wc_global_buf));
    }
    if (!encode_listen_target_change_frame(
            &wire, arena, 0U /* NO_CHANGE */, NULL, 0U, false, 0U, NULL, rtok, true, read_ts)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
  }

  if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
    return true;
  }
  if (ls->webchannel) ls->wc_seen_version = snapshot_version;
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}
