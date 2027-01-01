/* --- Bidirectional gRPC `Write` Stream (`google.firestore.v1.Firestore/Write`) --- */

#include "femu_fs_write_policy.h"

_Static_assert(FEMU_WRITE_TERMINAL_ORDINARY == 0 && FEMU_WRITE_TERMINAL_FIRST_TOKEN == 1 &&
               FEMU_WRITE_TERMINAL_EMPTY_OPERATION == 2, "The transport and Write terminal classifications must agree");
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_ARRAY == 5 && FEMU_GRPC_RESOURCE_EXHAUSTED == 8,
               "The Write policy uses the JSON and gRPC wire constants");

struct femu_grpc_write_stream {
  femu_write_terminal_t terminal;
  femu_grpc_appcheck_context_t *appcheck;
  bool handshake_done;
  uint64_t incarnation;
  char *project_id;
  size_t project_id_len;
  char *database_id;
  size_t database_id_len;
  char stream_id[48];
  size_t stream_id_len;
  uint8_t token_prefix[8];
  uint64_t issued_seq;
  uint64_t acked_seq;
};

femu_grpc_write_stream_t *femu_services_write_stream_create(const femu_services_t *svc) {
  femu_grpc_write_stream_t *ws =
      (femu_grpc_write_stream_t *)calloc(1U, sizeof(femu_grpc_write_stream_t));
  if (ws == NULL) return NULL;
  ws->incarnation = svc != NULL ? svc->stream_epoch : 1ULL;
  /* Stream tokens begin with these bytes: a stream is not opened with a prefix the CSPRNG did not give. */
  if (!femu_crypto_random_bytes(ws->token_prefix, sizeof(ws->token_prefix))) {
    free(ws);
    return NULL;
  }
  return ws;
}

void femu_services_write_stream_destroy(femu_grpc_write_stream_t *ws) {
  if (ws == NULL) return;
  free(ws->project_id);
  free(ws->database_id);
  free(ws);
}

femu_write_terminal_t femu_services_write_terminal(const femu_grpc_write_stream_t *ws) {
  return ws->terminal;
}

static bool write_has_no_operation(femu_slice_t write) {
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < write.len) {
    if (!grpc_pb_next_field(write, &pos, &field)) return false;
    if (femu_fs_write_operation(field.number)) return false;
  }
  return true;
}

static bool wc_listen_known_keys(const femu_json_val_t *object, const char *const *known, size_t count);

static bool wc_write_result(femu_arena_t *arena, const char *id, const uint8_t token[16],
                            const fs_staged_write_t *staged, size_t count, femu_i128_t commit_ns,
                            uint8_t **bytes, size_t *len) {
  femu_slice_t encoded;
  if (femu_base64_std_encode(femu_slice_from_bytes(token, 16U), arena, &encoded) != FEMU_CRYPTO_OK) return false;
  svc_buf_t b;
  sbuf_init(&b, NULL, 256U);
  b.arena = arena;
  b.own_heap = true;
  (void)sbuf_puts(&b, "[{\"streamToken\":");
  (void)sbuf_put_json_str(&b, encoded);
  if (id) {
    (void)sbuf_puts(&b, ",\"streamId\":");
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(id));
  }
  if (count) {
    char stamp[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(commit_ns, true, stamp, NULL);
    (void)sbuf_puts(&b, ",\"commitTime\":");
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(stamp));
  }
  (void)sbuf_puts(&b, ",\"writeResults\":[");
  for (size_t i = 0; i < count; i++) {
    if (i) (void)sbuf_put_byte(&b, ',');
    fs_put_write_result_json(&b, &staged[i]);
  }
  (void)sbuf_puts(&b, "]}]");
  return sbuf_finish_heap(&b, bytes, len);
}

static bool write_stream_step(bool web, femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  if (out_mutated != NULL) *out_mutated = false;
  if (svc == NULL || ws == NULL) return false;
  ws->terminal = FEMU_WRITE_TERMINAL_ORDINARY;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;
  svc->fs_err_detail = NULL;

  if (!web && femu_grpc_invalid_string(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write"), pb_msg, false, arena,
                               out_grpc_status, out_grpc_msg)) return true;
  if (!femu_tx_incarnation_matches(ws->incarnation, svc->stream_epoch)) {
    *out_grpc_status = FEMU_GRPC_ABORTED;
    *out_grpc_msg = "the session was reset";
    return true;
  }

  /* `WriteRequest { 1: string database, 2: string stream_id, 3: repeated Write writes, 4: bytes stream_token }` */
  femu_slice_t db_res = femu_slice_from_cstr("");
  femu_slice_t stream_id = femu_slice_from_cstr("");
  femu_slice_t stream_tok = femu_slice_from_bytes(NULL, 0U);
  size_t wcnt = 0U;
  bool empty_operation = false;
  uint8_t raw[17];

  uint32_t pos = 0U, lim = (uint32_t)pb_msg.len;
  const femu_json_val_t *writes = NULL;
  femu_json_val_t root;
  if (web) {
    static const char *const keys[] = {"database", "streamId", "writes", "streamToken", "labels", "requestOptions"};
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "WriteRequest must be an object";
    femu_json_err_t error = femu_json_parse(pb_msg, arena, &root);
    uint32_t status = femu_fs_write_json_status(error == FEMU_JSON_ERR_OOM, error == FEMU_JSON_OK,
                                                 error == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT);
    if (status != FEMU_GRPC_OK) {
      *out_grpc_status = status;
      if (status == FEMU_GRPC_RESOURCE_EXHAUSTED) *out_grpc_msg = "Out of memory";
      return true;
    }
    if (!wc_listen_known_keys(&root, keys, sizeof(keys) / sizeof(keys[0]))) {
      *out_grpc_msg = "Payload isn't valid for request.";
      return true;
    }
    const femu_json_val_t *database = femu_json_object_get(&root, femu_slice_from_cstr("database"));
    const femu_json_val_t *id = femu_json_object_get(&root, femu_slice_from_cstr("streamId"));
    const femu_json_val_t *token = femu_json_object_get(&root, femu_slice_from_cstr("streamToken"));
    if (database && database->kind == FEMU_JSON_STRING) db_res = database->u.str_val;
    if (id && id->kind == FEMU_JSON_STRING) stream_id = id->u.str_val;
    writes = femu_json_object_get(&root, femu_slice_from_cstr("writes"));
    uint32_t shape = femu_fs_write_json_array(writes != NULL, writes ? writes->kind : FEMU_JSON_NULL);
    if (shape == FEMU_FS_WRITE_BAD_ARRAY) {
      *out_grpc_msg = "writes must be an array";
      return true;
    }
    if (shape == FEMU_FS_WRITE_ARRAY) wcnt = writes->u.array_val.count;
    if (token && token->kind == FEMU_JSON_STRING) {
      femu_slice_t encoded = token->u.str_val;
      if (!femu_fs_create_bytes_text(encoded.ptr, encoded.len)) {
        *out_grpc_msg = "invalid base64";
        return true;
      }
      /* Only a 16-byte token can match. Retain one extra byte to distinguish longer inputs. */
      size_t used = 0U;
      uint32_t bits = 0U;
      uint8_t previous = 0U;
      for (size_t i = 0; i < encoded.len && used < sizeof(raw); i++) {
        uint32_t c = femu_fs_write_char(encoded.ptr[i]);
        if (c == FEMU_FS_WRITE_NO_BYTE) continue;
        uint8_t digit = FemuCrypto_b64std_decode_byte((uint8_t)c);
        uint32_t octet = femu_fs_write_octet(previous, digit, &bits);
        previous = digit;
        if (octet != FEMU_FS_WRITE_NO_BYTE) raw[used++] = (uint8_t)octet;
      }
      stream_tok = femu_slice_from_bytes(raw, used);
    }
    pos = lim;
  }
  while (pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "Malformed WriteRequest";
      return true;
    }
    pos = next;
    if (femu_fs_grpc_range_field(fno, wt, 4U)) {
      uint32_t pf = 0U, pl = 0U;
      if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed field";
        return true;
      }
      femu_slice_t sl = femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf));
      if (fno == 1U) db_res = sl;
      else if (fno == 2U) stream_id = sl;
      else if (fno == 3U) {
        wcnt++;
        if (ws->handshake_done && write_has_no_operation(sl)) empty_operation = true;
      } else stream_tok = sl;
      pos = pl;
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
  ws->terminal = (femu_write_terminal_t)femu_fs_write_terminal(ws->handshake_done, empty_operation, stream_id.len,
                                                               stream_tok.len, wcnt);
  if (ws->terminal == FEMU_WRITE_TERMINAL_EMPTY_OPERATION) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "empty write operation";
    return true;
  }
  if (!ws->handshake_done) {
    uint32_t opening = femu_fs_write_handshake(db_res.len, stream_id.len, stream_tok.len, wcnt);
    if (opening == FEMU_FS_WRITE_MISSING_DATABASE) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "the first Write request must name the database";
      return true;
    }
    if (opening == FEMU_FS_WRITE_RESUME_ID) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "write stream resumption is not supported; start a new stream";
      return true;
    }
    if (opening == FEMU_FS_WRITE_RESUME_TOKEN) {
      *out_grpc_status = FEMU_GRPC_ABORTED;
      *out_grpc_msg = "resuming a stream not supported";
      return true;
    }
    if (opening == FEMU_FS_WRITE_NONEMPTY_BATCH || !parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Write handshake requires database and empty writes", out_grpc_status, out_grpc_msg);
      return true;
    }
    if (!grpc_stream_parent_ids(proj, db, arena, out_grpc_status, out_grpc_msg)) return true;
    if (!femu_services_grpc_admit_appcheck(svc, ws->appcheck, auth_header, proj, now, arena,
                                         out_grpc_status, out_grpc_msg)) return true;
  }
  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_slice_t ws_project = ws->project_id != NULL ? femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len)
                                                   : proj;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  if (!fs_extract_bearer(svc, auth_header, ws_project, now, arena, &auth, &admin_bypass, &auth_err, false, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }

  if (!ws->handshake_done) {
    {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, proj, db, arena)
                                                                      : fs_admin_refusal(svc, proj, db, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
    size_t project_id_bytes = femu_fs_grpc_hint(proj.len, 1U, SIZE_MAX);
    ws->project_id = project_id_bytes ? (char *)malloc(project_id_bytes) : NULL;
    size_t database_id_bytes = femu_fs_grpc_hint(db.len, 1U, SIZE_MAX);
    ws->database_id = database_id_bytes ? (char *)malloc(database_id_bytes) : NULL;
    if (ws->project_id == NULL || ws->database_id == NULL) {
      free(ws->project_id);
      free(ws->database_id);
      ws->project_id = NULL;
      ws->database_id = NULL;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    memcpy(ws->project_id, proj.ptr, proj.len);
    ws->project_id[proj.len] = '\0';
    ws->project_id_len = proj.len;
    memcpy(ws->database_id, db.ptr, db.len);
    ws->database_id[db.len] = '\0';
    ws->database_id_len = db.len;

    int sn = snprintf(ws->stream_id, sizeof(ws->stream_id), "fireemu-%" PRIu64, svc->next_write_stream_seq++);
    ws->stream_id_len = femu_fs_grpc_print_length(sn, sizeof(ws->stream_id));
    if (ws->stream_id_len == 0U) {
      free(ws->project_id);
      free(ws->database_id);
      ws->project_id = NULL;
      ws->database_id = NULL;
      ws->project_id_len = 0U;
      ws->database_id_len = 0U;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Could not format Write stream ID";
      return true;
    }
    ws->issued_seq = 1ULL;
    ws->acked_seq = 1ULL;
    ws->handshake_done = true;

    uint8_t tok16[16];
    memcpy(tok16, ws->token_prefix, 8U);
    femu_tx_pack_u64_be(tok16 + 8U, ws->issued_seq);

    if (web) {
      if (!wc_write_result(arena, ws->stream_id, tok16, NULL, 0U, now, out_framed_heap, out_framed_len)) {
        *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
        *out_grpc_msg = "Out of memory";
      } else {
        *out_grpc_status = FEMU_GRPC_OK;
        *out_grpc_msg = "";
      }
      return true;
    }
    /* `WriteResponse { 1: stream_id, 2: stream_token }` */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, 96U);
    (void)sbuf_put_tag_len(&resp_pb, 1U, ws->stream_id_len);
    (void)sbuf_put(&resp_pb, ws->stream_id, ws->stream_id_len);
    (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
    (void)sbuf_put(&resp_pb, tok16, 16U);

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* Subsequent `WriteRequest` frames (`ws->handshake_done == true`) */
  uint32_t ack = femu_fs_write_ack(db_res.len, stream_id.len, stream_tok.len);
  if (ack == FEMU_FS_WRITE_NAMED_ACK) {
    *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
    *out_grpc_msg = "database and stream_id must be omitted after handshake";
    return true;
  }
  uint64_t next_acked_seq = ws->acked_seq;
  if (ack != 0U) {
    if (ack == FEMU_FS_WRITE_SHORT_OR_LONG ||
        !femu_ct_slice_eq(femu_slice_from_bytes(stream_tok.ptr, 8U),
                          femu_slice_from_bytes(ws->token_prefix, 8U))) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    uint64_t tok_seq = femu_tx_unpack_u64_be(stream_tok.ptr + 8U);
    if (!FemuTxAggSpec_tx_write_seq_valid(ws->acked_seq, ws->issued_seq, tok_seq)) {
      *out_grpc_status = 9U; /* FAILED_PRECONDITION */
      *out_grpc_msg = "unknown write stream token";
      return true;
    }
    next_acked_seq = tok_seq;
  }

  proj = femu_slice_from_bytes((const uint8_t *)ws->project_id, ws->project_id_len);
  db = femu_slice_from_bytes((const uint8_t *)ws->database_id, ws->database_id_len);
  uint64_t prev_mut = svc->mutation_seq;

  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
    ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
    if (ops == NULL) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (web) {
      femu_svc_err_t err = fs_rest_parse_writes(svc, writes, ops, wcnt, arena, false);
      if (err != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
        return true;
      }
      /* fs_rest_decode_writes already rejects FEMU_WOP_NONE before staging. */
    }
    size_t wi = 0U;
    pos = web ? lim : 0U;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      (void)FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &fno, &wt, &next);
      pos = next;
      if (fno == 3U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_msg.ptr, lim, pos, lim, &pf, &pl);
        if (!pb_parse_write_msg(
                femu_slice_from_bytes(pb_msg.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
          return true;
        }
        wi++;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        (void)FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_msg.ptr, lim, wt, pos, lim, &sn);
        pos = sn;
      }
    }
  }

  femu_cow_btree_t final_tree;
  fs_staged_write_t *staged = NULL;
  femu_i128_t commit_ns = eff_firestore_now(svc, proj, db, now);
  bool has_mut = false;
  femu_tx_entry_t *unused_tx = NULL;
  if (wcnt > 0U) {
    if (fs_grpc_fault(svc, proj, "firestore.commit", web, &now, out_grpc_status, out_grpc_msg)) return true;
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_WRITE_STREAM,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            false,
                                            femu_slice_from_bytes(NULL, 0U),
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &unused_tx, NULL, false);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }
  }

  uint64_t previous_seq = ws->issued_seq;
  ws->issued_seq = femu_fs_write_advance(previous_seq);
  uint8_t next_tok[16];
  memcpy(next_tok, ws->token_prefix, 8U);
  femu_tx_pack_u64_be(next_tok + 8U, ws->issued_seq);

  if (web) {
    if (!wc_write_result(arena, NULL, next_tok, staged, wcnt, commit_ns, out_framed_heap, out_framed_len)) {
      if (wcnt) femu_btree_destroy(&final_tree);
      ws->issued_seq = previous_seq;
      *out_grpc_status = FEMU_GRPC_RESOURCE_EXHAUSTED;
      *out_grpc_msg = "Out of memory";
      return true;
    }
  } else {
    /* `WriteResponse { 2: bytes stream_token, 3: repeated WriteResult, 4?: Timestamp commit_time }` */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, 128U);
    (void)sbuf_put_tag_len(&resp_pb, 2U, 16U);
    (void)sbuf_put(&resp_pb, next_tok, 16U);
    for (size_t i = 0U; i < wcnt; i++) {
      if (!encode_pb_write_result_msg(&resp_pb, 3U, &staged[i])) {
        resp_pb.oom = true;
      }
    }
    if (wcnt > 0U && !encode_pb_timestamp_msg(&resp_pb, 4U, femu_services_i128_to_ts(commit_ns))) {
      resp_pb.oom = true;
    }

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      if (wcnt > 0U) femu_btree_destroy(&final_tree);
      ws->issued_seq = previous_seq;
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);

  }

  if (wcnt > 0U) {
    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, now, commit_ns, NULL);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      ws->issued_seq = previous_seq;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      return true;
    }
  }
  ws->acked_seq = next_acked_seq;
  if (out_mutated != NULL) *out_mutated = (svc->mutation_seq != prev_mut);
  *out_grpc_status = FEMU_GRPC_OK;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_write_stream_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t pb_msg,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  return write_stream_step(false, svc, ws, auth_header, pb_msg, now, arena, out_grpc_status, out_grpc_msg,
                           out_framed_heap, out_framed_len, out_mutated);
}

bool femu_services_wc_write_step(femu_services_t *svc,
                                     femu_grpc_write_stream_t *ws,
                                     femu_slice_t auth_header,
                                     femu_slice_t json,
                                     femu_i128_t now,
                                     femu_arena_t *arena,
                                     uint32_t *out_grpc_status,
                                     const char **out_grpc_msg,
                                     uint8_t **out_framed_heap,
                                     size_t *out_framed_len,
                                     bool *out_mutated) {
  return write_stream_step(true, svc, ws, auth_header, json, now, arena, out_grpc_status, out_grpc_msg,
                           out_framed_heap, out_framed_len, out_mutated);
}
