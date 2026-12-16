/* Translate supported pipeline values into the shared REST engine's input. */
static bool fs_pg_plain_field(svc_buf_t *out, femu_slice_t value) {
  return sbuf_puts(out, "{\"fieldReferenceValue\":\"") && sbuf_put(out, value.ptr, value.len) && sbuf_puts(out, "\"}");
}

static bool fs_pg_atom(svc_buf_t *out, const grpc_pb_field_t *value) {
  if (value->number == 2U) {
    char number[64];
    int64_t signed_value;
    memcpy(&signed_value, &value->varint, sizeof(signed_value));
    int n = snprintf(number, sizeof(number), "{\"integerValue\":\"%lld\"}", (long long)signed_value);
    return n > 0 && (size_t)n < sizeof(number) && sbuf_put(out, number, (size_t)n);
  }
  if (value->number == 17U) {
    if (femu_slice_eq(value->bytes, femu_slice_from_cstr("ascending")))
      return sbuf_puts(out, "{\"stringValue\":\"ascending\"}");
    if (femu_slice_eq(value->bytes, femu_slice_from_cstr("descending")))
      return sbuf_puts(out, "{\"stringValue\":\"descending\"}");
    return false;
  }
  if (value->number == 19U && fs_pipeline_plain_path(value->bytes))
    return fs_pg_plain_field(out, value->bytes);
  if (value->number == 5U || value->number == 19U)
    return sbuf_puts(out, value->number == 5U ? "{\"referenceValue\":" : "{\"fieldReferenceValue\":") &&
           sbuf_put_json_str(out, value->bytes) && sbuf_put_byte(out, '}');
  return false;
}

static bool fs_pg_map_entry(femu_slice_t pb, femu_slice_t *key, femu_slice_t *entry) {
  if (pb.len > UINT32_MAX) return false;
  *key = femu_slice_from_cstr("");
  *entry = femu_slice_from_bytes(NULL, 0U);
  uint32_t pos = 0U;
  while (pos < pb.len) {
    grpc_pb_field_t f;
    if (!grpc_pb_next_field(pb, &pos, &f) || f.wire_type != 2U) return false;
    if (f.number == 1U) *key = f.bytes;
    else if (f.number == 2U) *entry = f.bytes;
    else return false;
  }
  return entry->ptr != NULL;
}

/* Keep the original field-only sort decoder strict about direction literals. */
static bool fs_pg_supported_value(const grpc_pb_field_t *field, unsigned depth, bool sort) {
  if (field->number == 2U) return field->wire_type == 0U;
  if (field->wire_type != 2U) return false;
  if (field->number == 17U) return sort && depth == 1U;
  return field->number == 5U || field->number == 6U || field->number == 19U;
}

static bool fs_pg_call(svc_buf_t *out, femu_slice_t pb, unsigned depth);
static bool fs_pg_pipeline(svc_buf_t *out, femu_slice_t pb, unsigned depth);

static bool fs_pg_value_impl(svc_buf_t *out, femu_slice_t pb, unsigned depth, bool sort) {
  if (depth > 8U || pb.len > UINT32_MAX) return false;
  uint32_t pos = 0U; grpc_pb_field_t f, value = {0}; bool found = false;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) return false;
    if (!fs_pg_supported_value(&f, depth, sort)) {
      if (f.number == 22U && f.wire_type == 2U)
        return !found && pos == pb.len && sbuf_puts(out, "{\"variableReferenceValue\":") &&
               sbuf_put_json_str(out, f.bytes) && sbuf_put_byte(out, '}');
      if (f.number == 9U && f.wire_type == 2U) {
        if (found || pos != pb.len || !sbuf_puts(out, "{\"arrayValue\":{\"values\":[")) return false;
        uint32_t offset = 0;
        while (offset < f.bytes.len) {
          grpc_pb_field_t item;
          if ((offset && !sbuf_put_byte(out, ',')) || !grpc_pb_next_field(f.bytes, &offset, &item) ||
              item.number != 1U || item.wire_type != 2U || !fs_pg_value_impl(out, item.bytes, depth + 1, false)) return false;
        }
        return sbuf_puts(out, "]}}");
      }
      if ((f.number == 20U || f.number == 21U) && f.wire_type == 2U) {
        if (pos != pb.len || found) return false;
        if (f.number == 20U)
          return sbuf_puts(out, "{\"functionValue\":") && fs_pg_call(out, f.bytes, depth + 1U) && sbuf_put_byte(out, '}');
        return sbuf_puts(out, "{\"pipelineValue\":") && fs_pg_pipeline(out, f.bytes, depth + 1U) && sbuf_put_byte(out, '}');
      }
      femu_value_t literal;
      return !found && pos == pb.len && femu_pb_decode_firestore_value(pb, out->arena, &literal) == FEMU_CODEC_OK &&
             write_value_json(out, &literal);
    }
    value = f;
    found = true;
  }
  if (!found) return false;
  if (value.number != 6U) return fs_pg_atom(out, &value);
  if (!sbuf_puts(out, "{\"mapValue\":{\"fields\":{")) return false;
  uint32_t mp = 0U; size_t count = 0U;
  while (mp < value.bytes.len) {
    if (!grpc_pb_next_field(value.bytes, &mp, &f) || f.number != 1U || f.wire_type != 2U) return false;
    femu_slice_t key, entry;
    if (!fs_pg_map_entry(f.bytes, &key, &entry) || (count++ && !sbuf_put_byte(out, ',')) || !sbuf_put_json_str(out, key) ||
        !sbuf_put_byte(out, ':')) return false;
    bool direction = sort && femu_slice_eq(key, femu_slice_from_cstr("direction"));
    if (!fs_pg_value_impl(out, entry, depth + 1U, direction)) return false;
  }
  return sbuf_puts(out, "}}}");
}

static bool fs_pg_value(svc_buf_t *out, femu_slice_t pb, unsigned depth) {
  return fs_pg_value_impl(out, pb, depth, false);
}

/* Stage and Function share name, repeated args and the options map on the wire. */
static bool fs_pg_call(svc_buf_t *out, femu_slice_t pb, unsigned depth) {
  if (depth > 8U || pb.len > UINT32_MAX) return false;
  femu_slice_t name = {0};
  grpc_pb_field_t f;
  uint32_t pos = 0;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f) || f.wire_type != 2U) return false;
    if (f.number == 1U) name = f.bytes;
    else if (f.number != 2U && f.number != 3U) return false;
  }
  if (!name.ptr || !sbuf_puts(out, "{\"name\":") || !sbuf_put_json_str(out, name) || !sbuf_puts(out, ",\"args\":[")) return false;
  bool sort = femu_slice_eq(name, femu_slice_from_cstr("sort"));
  size_t count = 0;
  pos = 0;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) return false;
    if (f.number != 2U) continue;
    if (count++ && !sbuf_put_byte(out, ',')) return false;
    if (sort) {
      if (!fs_pg_value_impl(out, f.bytes, depth, true)) return false;
    } else if (!fs_pg_value(out, f.bytes, depth)) return false;
  }
  if (!sbuf_put_byte(out, ']')) return false;
  count = 0;
  pos = 0;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) return false;
    if (f.number != 3U) continue;
    femu_slice_t key, value;
    if (!fs_pg_map_entry(f.bytes, &key, &value) || !sbuf_puts(out, count++ ? "," : ",\"options\":{") ||
        !sbuf_put_json_str(out, key) || !sbuf_put_byte(out, ':') || !fs_pg_value(out, value, depth)) return false;
  }
  return sbuf_puts(out, count ? "}}" : "}");
}

static bool fs_pg_pipeline(svc_buf_t *out, femu_slice_t pb, unsigned depth) {
  if (depth > 8U || pb.len > UINT32_MAX || !sbuf_puts(out, "{\"stages\":[")) return false;
  uint32_t pos = 0;
  size_t count = 0;
  while (pos < pb.len) {
    grpc_pb_field_t f;
    if (!grpc_pb_next_field(pb, &pos, &f) || f.number != 1U || f.wire_type != 2U ||
        (count++ && !sbuf_put_byte(out, ',')) || !fs_pg_call(out, f.bytes, depth)) return false;
  }
  return sbuf_puts(out, "]}");
}

static bool fs_pg_stages(svc_buf_t *out, femu_slice_t pb) {
  return sbuf_puts(out, "{\"structuredPipeline\":{\"pipeline\":") && fs_pg_pipeline(out, pb, 0U) && sbuf_puts(out, "}}");
}

static femu_svc_err_t fs_pg_acquire(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    const fs_pg_input_t *input, bool admin, femu_i128_t now, fs_pipeline_tx_t *tx,
    const femu_cow_btree_t **view, femu_i128_t *instant) {
  tx->commit = input->commit;
  femu_svc_err_t err = pb_resolve_read_consistency(svc, admin, proj, db,
      input->kind == FS_READ_TRANSACTION, input->token, input->kind == FS_READ_NEW_TRANSACTION, &input->options,
      input->kind == FS_READ_TIME, input->stamp, now, &tx->entry, view, instant, &tx->owned, tx->minted);
  tx->token = tx->owned ? femu_slice_from_bytes(tx->minted, sizeof(tx->minted)) : input->token;
  if (err == FEMU_SVC_ERR_ABORTED) return fs_record_error(svc, err, kFsTxGone);
  return err;
}

void femu_grpc_producer_free(femu_grpc_producer_t *producer) {
  if (!producer) return;
  if (femu_pipeline_stream_action(producer->owner != NULL, producer->emitted, true) == 2U)
    (void)tx_rollback(producer->owner, producer->project, producer->database,
                      femu_slice_from_bytes(producer->token, sizeof(producer->token)), producer->opened);
  femu_btree_destroy(&producer->view);
  femu_arena_destroy(&producer->arena);
  free(producer);
}

bool femu_grpc_producer_done(const femu_grpc_producer_t *producer) {
  return producer->emitted && producer->index == producer->count;
}

bool femu_grpc_producer_next(femu_grpc_producer_t *producer, uint8_t **frame, size_t *len, size_t *capacity) {
  *frame = NULL;
  *len = 0U;
  if (capacity != NULL) *capacity = 0U;
  if (femu_grpc_producer_done(producer)) return true;
  /* Reserve the gRPC prefix in the output itself; no second batch buffer is needed. */
  femu_arena_t scratch;
  if (!femu_arena_init(&scratch, 4096U)) return false;
  svc_buf_t msg;
  sbuf_init(&msg, &scratch, 256U);
  static const uint8_t prefix[5] = {0};
  bool ok = sbuf_put(&msg, prefix, sizeof(prefix));
  if (femu_pipeline_stream_action(producer->owner != NULL, producer->emitted, false) == 1U)
    ok = ok && sbuf_put_tag_len(&msg, 1U, sizeof(producer->token)) && sbuf_put(&msg, producer->token, sizeof(producer->token));
  uint64_t bytes = 0U;
  size_t index = producer->index;
  while (ok && index < producer->count) {
    const femu_fs_doc_t *doc = &producer->docs[index];
    svc_buf_t encoded;
    sbuf_init(&encoded, &scratch, 256U);
    ok = fs_pipeline_encode_doc(doc, &encoded) && !encoded.oom;
    uint64_t weight = femu_pipeline_sat_add((uint64_t)encoded.len, 11U);
    if (ok && femu_pipeline_batch_cut(bytes, weight, index != producer->index)) {
      sbuf_free(&encoded);
      break;
    }
    ok = ok && sbuf_put_tag_len(&msg, 2U, encoded.len) && sbuf_put(&msg, encoded.buf, encoded.len);
    sbuf_free(&encoded);
    bytes = femu_pipeline_sat_add(bytes, weight);
    index++;
  }
  ok = ok && encode_pb_timestamp_msg(&msg, 3U, producer->at);
  femu_arena_destroy(&scratch);
  if (!ok || msg.len - sizeof(prefix) > UINT32_MAX) {
    sbuf_free(&msg);
    return false;
  }
  femu_grpc_write_frame_header(msg.buf, 0U, (uint32_t)(msg.len - sizeof(prefix)));
  size_t frame_capacity = msg.cap;
  if (!sbuf_finish_heap(&msg, frame, len)) return false;
  if (capacity != NULL) *capacity = frame_capacity;
  producer->index = index;
  producer->emitted = true;
  producer->owner = NULL;
  return true;
}

/* Strict gRPC admits only the exact recorded 65-field request, apart from its database. */
static bool fs_pg_recorded_width(femu_slice_t json, femu_arena_t *arena, bool *recorded) {
  *recorded = false;
  femu_json_val_t root;
  femu_json_err_t parsed = femu_json_parse(json, arena, &root);
  if (parsed != FEMU_JSON_OK) return parsed != FEMU_JSON_ERR_OOM;
  const femu_json_val_t *structured = femu_json_object_get(&root, femu_slice_from_cstr("structuredPipeline"));
  const femu_json_val_t *pipeline = femu_json_object_get(structured, femu_slice_from_cstr("pipeline"));
  const femu_json_val_t *stages = femu_json_object_get(pipeline, femu_slice_from_cstr("stages"));
  if (!stages || stages->kind != FEMU_JSON_ARRAY || stages->u.array_val.count != 2U) return true;
  const femu_json_val_t *source_args = femu_json_object_get(&stages->u.array_val.items[0], femu_slice_from_cstr("args"));
  if (!source_args || source_args->kind != FEMU_JSON_ARRAY || source_args->u.array_val.count != 1U) return true;
  const femu_json_val_t *ref = femu_json_object_get(&source_args->u.array_val.items[0], femu_slice_from_cstr("referenceValue"));
  if (!ref || ref->kind != FEMU_JSON_STRING || !femu_slice_eq(ref->u.str_val, femu_slice_from_cstr("/wide"))) return true;
  const femu_json_val_t *args = femu_json_object_get(&stages->u.array_val.items[1], femu_slice_from_cstr("args"));
  if (!args || args->kind != FEMU_JSON_ARRAY || args->u.array_val.count != 1U) return true;
  const femu_json_val_t *map = femu_json_object_get(&args->u.array_val.items[0], femu_slice_from_cstr("mapValue"));
  const femu_json_val_t *fields = femu_json_object_get(map, femu_slice_from_cstr("fields"));
  if (!fields || fields->kind != FEMU_JSON_OBJECT || fields->u.object_val.count != 65U) return true;
  for (size_t i = 0U; i < 65U; i++) {
    char name[4] = {'a', (char)('0' + i / 10U), (char)('0' + i % 10U), 0};
    const femu_json_val_t *entry = femu_json_object_get(fields, femu_slice_from_cstr(name));
    const femu_json_val_t *field = femu_json_object_get(entry, femu_slice_from_cstr("fieldReferenceValue"));
    if (!entry || entry->kind != FEMU_JSON_OBJECT || entry->u.object_val.count != 1U || !field ||
        field->kind != FEMU_JSON_STRING || !femu_slice_eq(field->u.str_val, femu_slice_from_cstr("i"))) return true;
  }
  *recorded = true;
  return true;
}

static void grpc_execute_pipeline(femu_services_t *svc, femu_slice_t pb, const femu_cel_auth_t *auth, bool admin,
    femu_i128_t now, femu_arena_t *arena, uint32_t *status, const char **message, femu_grpc_producer_t **out_producer) {
  femu_grpc_producer_t *producer = NULL;
  fs_pg_input_t input = {0};
  femu_slice_t selector = {0};
  femu_slice_t database = femu_slice_from_bytes(NULL, 0U), structured = database, pipeline = database;
  uint32_t pos = 0U; grpc_pb_field_t f;
  if (pb.len > UINT32_MAX) goto invalid;
  while (pos < pb.len) {
    if (!grpc_pb_next_field(pb, &pos, &f)) goto invalid;
    if (f.number == 1U && f.wire_type == 2U) database = f.bytes;
    else if (f.number == 2U && f.wire_type == 2U) structured = f.bytes;
    else if (f.number >= 5U && f.number <= 7U && f.wire_type == 2U) {
      input.kind = f.number == 5U ? FS_READ_TRANSACTION : f.number == 6U ? FS_READ_NEW_TRANSACTION : FS_READ_TIME;
      selector = f.bytes;
    } else if (f.number == 9U && f.wire_type == 0U) input.commit = f.varint != 0U;
    else goto unsupported;
  }
  if (!database.ptr || !structured.ptr) goto invalid;
  pos = 0U;
  while (pos < structured.len) {
    if (!grpc_pb_next_field(structured, &pos, &f)) goto invalid;
    if (f.number == 1U && f.wire_type == 2U) pipeline = f.bytes;
    else goto unsupported;
  }
  if (!pipeline.ptr) goto invalid;
  femu_slice_t proj, db;
  if (!fs_resource_database(database, &proj, &db)) goto invalid;
  if (input.kind == FS_READ_TRANSACTION) {
    if (selector.len == 0U) {
      *status = FEMU_GRPC_INVALID_ARGUMENT;
      *message = "missing transaction";
      return;
    }
    input.token = selector;
  } else if (input.kind == FS_READ_NEW_TRANSACTION) {
    if (!pb_parse_tx_options_msg(selector, true, arena, &input.options)) goto invalid;
  } else if (input.kind == FS_READ_TIME) {
    if (!pb_parse_timestamp(selector, true, &input.stamp)) goto invalid;
  }
  if (input.commit && input.kind == FS_READ_LATEST) {
    *status = FEMU_GRPC_INVALID_ARGUMENT;
    *message = "'auto_commit_transaction' must be used with a transaction.";
    return;
  }
  if (input.commit && input.kind == FS_READ_TIME) {
    bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
    *status = strict ? FEMU_GRPC_UNIMPLEMENTED : FEMU_GRPC_INVALID_ARGUMENT;
    *message = strict
                   ? "auto_commit_transaction requires a transaction or new_transaction consistency selector; production has not refused a request of this shape with this text, so this refusal is not observed locally"
                   : "auto_commit_transaction requires a transaction or new_transaction consistency selector";
    return;
  }
  svc_buf_t request; sbuf_init(&request, arena, 256U);
  if (!fs_pg_stages(&request, pipeline)) {
    bool out_of_memory = request.oom || arena->allocation_failed;
    sbuf_free(&request);
    if (out_of_memory) goto oom;
    goto unsupported;
  }
  femu_slice_t json;
  if (!sbuf_finish_arena(&request, &json)) goto oom;
  uint16_t http_status; const char *reason, *ct; femu_slice_t reply;
  producer = calloc(1U, sizeof(*producer));
  if (!producer || !femu_arena_init(&producer->arena, 4096U)) goto oom;
  producer->input = &input;
  if (input.kind == FS_READ_NEW_TRANSACTION && !input.commit) {
    producer->project = svc_arena_dup(&producer->arena, proj);
    producer->database = svc_arena_dup(&producer->arena, db);
    if (!producer->project.ptr || !producer->database.ptr) goto oom;
  }
  if (!fs_pipeline_collection(svc, proj, db, json, NULL, auth, admin, now, &producer->arena, &http_status,
                              &reason, &ct, &reply, producer)) goto oom;
  producer->input = NULL;
  if (producer->arena.allocation_failed) goto oom;
  if (http_status == 200U) {
    *out_producer = producer;
    *status = FEMU_GRPC_OK;
    *message = "";
    return;
  }
  /* Preserve the static diagnostic identity for trailers only after the shared admission checks. */
  if (pipeline.len == 0U && (http_status == 400U || http_status == 501U)) {
    *status = http_status == 501U ? FEMU_GRPC_UNIMPLEMENTED : FEMU_GRPC_INVALID_ARGUMENT;
    *message = http_status == 501U ? kPipelineEmptyStrict : kPipelineEmptyEmulator;
    femu_grpc_producer_free(producer);
    return;
  }
  femu_json_val_t root;
  if (femu_json_parse(reply, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_ARRAY) goto oom;
  if (root.u.array_val.count != 1U) goto unsupported;
  const femu_json_val_t *error = femu_json_object_get(&root.u.array_val.items[0], femu_slice_from_cstr("error"));
  const femu_json_val_t *text = femu_json_object_get(error, femu_slice_from_cstr("message"));
  if (!text || text->kind != FEMU_JSON_STRING) goto unsupported;
  static const char width_prefix[] = "The 'select(...)' stage is limited to ";
  bool width_refusal = svc->profile.kind == FEMU_PROFILE_STRICT && http_status == 400U &&
      text->u.str_val.len >= sizeof(width_prefix) - 1U &&
      memcmp(text->u.str_val.ptr, width_prefix, sizeof(width_prefix) - 1U) == 0;
  bool recorded_width = false;
  if (width_refusal && !fs_pg_recorded_width(json, arena, &recorded_width)) goto oom;
  bool unrecorded_width = width_refusal && !recorded_width;
  const char *suffix = "; production has not refused a request of this shape with this text, so this refusal is not observed locally";
  size_t extra = unrecorded_width ? strlen(suffix) : 0U;
  if (text->u.str_val.len > SIZE_MAX - extra - 1U) goto oom;
  char *copy = femu_arena_alloc(arena, text->u.str_val.len + extra + 1U);
  if (!copy) goto oom;
  memcpy(copy, text->u.str_val.ptr, text->u.str_val.len);
  if (extra) memcpy(copy + text->u.str_val.len, suffix, extra);
  copy[text->u.str_val.len + extra] = 0;
  *status = unrecorded_width || http_status == 501U ? FEMU_GRPC_UNIMPLEMENTED :
            http_status == 400U ? FEMU_GRPC_INVALID_ARGUMENT :
            http_status == 401U ? FEMU_GRPC_UNAUTHENTICATED :
            http_status == 403U ? FEMU_GRPC_PERMISSION_DENIED :
            http_status == 404U ? FEMU_GRPC_NOT_FOUND :
            http_status == 409U ? FEMU_GRPC_ABORTED :
            http_status == 429U ? FEMU_GRPC_RESOURCE_EXHAUSTED : FEMU_GRPC_INTERNAL;
  if (producer->admission != FEMU_SVC_OK) {
    /* The response text now lives in the request arena. Preserve the original gRPC status,
     * including FAILED_PRECONDITION, which shares HTTP 400 with INVALID_ARGUMENT. */
    const char *unused;
    *status = svc_err_to_grpc_code(svc, producer->admission, &unused);
  }
  *message = copy;
  femu_grpc_producer_free(producer);
  return;
invalid:
  *status = FEMU_GRPC_INVALID_ARGUMENT; *message = "Malformed ExecutePipelineRequest"; return;
unsupported:
  femu_grpc_producer_free(producer);
  *status = FEMU_GRPC_UNIMPLEMENTED; *message = "Unsupported ExecutePipeline request"; return;
oom:
  femu_grpc_producer_free(producer);
  *status = FEMU_GRPC_INTERNAL; *message = "Out of memory";
}
