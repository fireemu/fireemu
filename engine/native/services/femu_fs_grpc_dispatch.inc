/* Stream admission follows database_parent: ill-formed IDs fail while resolving the
 * opening request, before an App Check observation or any user credential check. */
static bool grpc_stream_parent_ids(femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                                   uint32_t *status, const char **message) {
  if (!femu_fs_lowercase_id(project.ptr, project.len)) {
    *status = FEMU_GRPC_INVALID_ARGUMENT;
    if (project.len > 63U) {
      *message = fs_fmt(arena, "invalid parent: identifier is %zu UTF-8 bytes, maximum is 63", project.len);
    } else {
      *message = "invalid parent: identifier starts or ends with '-'";
      size_t i = project.len ? femu_fs_grpc_bad_id_byte(project.ptr, project.len) : 0U;
      if (i < project.len) *message = fs_fmt(arena, "invalid parent: invalid character at byte offset %zu", i);
    }
  } else if (!femu_fs_database_id(database.ptr, database.len)) {
    *status = FEMU_GRPC_NOT_FOUND;
    *message = fs_unknown_database_text(arena, project, database);
  } else {
    return true;
  }
  if (!*message) {
    *status = FEMU_GRPC_INTERNAL;
    *message = "Out of memory";
  }
  return false;
}

/* A singular protobuf resource takes the last supplied value. Repeated message fields merge:
 * an UpdateDocument fragment that omits the name preserves the earlier fragment's name. */
static femu_slice_t grpc_request_resource(femu_slice_t operation, femu_slice_t message) {
  femu_slice_t resource = femu_slice_from_bytes(NULL, 0U);
  bool nested = femu_slice_eq(operation, femu_slice_from_cstr("UpdateDocument"));
  uint32_t pos = 0U;
  grpc_pb_field_t field;
  while (pos < message.len && grpc_pb_next_field(message, &pos, &field)) {
    uint32_t action = femu_fs_grpc_resource_action(field.number, field.wire_type, nested);
    if (action == 0U) continue;
    if (action == FEMU_FS_GRPC_SET_RESOURCE) {
      resource = field.bytes;
      continue;
    }
    uint32_t inner = 0U;
    grpc_pb_field_t member;
    while (inner < field.bytes.len && grpc_pb_next_field(field.bytes, &inner, &member)) {
      if (femu_fs_grpc_resource_action(member.number, member.wire_type, false) == FEMU_FS_GRPC_SET_RESOURCE)
        resource = member.bytes;
    }
  }
  return resource;
}

femu_slice_t femu_firestore_grpc_appcheck_project(const char *operation, femu_slice_t message) {
  return fs_resource_project(grpc_request_resource(femu_slice_from_cstr(operation), message));
}

/* Borrow only until the synchronous encoder finishes. A nested mask, legacy row or
 * noncanonical payload still goes through the ordinary decoder and projection. */
static bool fs_grpc_load_read(const femu_cow_btree_t *tree, femu_slice_t name, const femu_fs_mask_t *mask, bool raw_allowed,
                              femu_arena_t *arena, bool *exists, femu_fs_doc_t *doc) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) raw_allowed = false;
#endif
  if (!raw_allowed) return load_stored_doc(tree, name, arena, exists, doc);
  for (size_t i = 0U; i < mask->count; i++) {
    femu_slice_t path = mask->field_paths[i];
    if (!path.len || memchr(path.ptr, '.', path.len) || memchr(path.ptr, '`', path.len))
      return load_stored_doc(tree, name, arena, exists, doc);
  }
  femu_slice_t raw;
  *exists = femu_btree_get(tree, name, &raw);
  if (!*exists) return true;
  if (femu_svc_document_format(raw.ptr, raw.len) != 2U ||
      !fs_raw_row(femu_slice_from_bytes(raw.ptr + 28U, raw.len - 28U), true,
                  mask->count ? mask->field_paths : NULL, mask->count, arena, &doc->fields_map))
    return decode_stored_doc_bytes_ex(name, raw, arena, doc, NULL);
  doc->name = name;
  femu_svc_read_stamp(raw.ptr, 4U, (uint8_t *)&doc->create_time.seconds, (uint8_t *)&doc->create_time.nanos);
  femu_svc_read_stamp(raw.ptr, 16U, (uint8_t *)&doc->update_time.seconds, (uint8_t *)&doc->update_time.nanos);
  return true;
}

/* Match fs_batch_get_order: sorted unique hits followed by sorted unique misses. */
static bool fs_grpc_batch_read(const femu_cow_btree_t *tree, femu_slice_t *names, size_t *count,
                               const femu_fs_mask_t *mask, bool raw, femu_arena_t *arena,
                               femu_fs_doc_t **docs, size_t *found) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (s_fs_query_reference) raw = false;
#endif
  if (!raw || !*count) return fs_batch_get_order(tree, names, count, arena, docs, found);
  qsort(names, *count, sizeof(*names), fs_slice_qsort_cmp);
  size_t unique = 1U;
  for (size_t i = 1U; i < *count; i++) {
    if (!femu_slice_eq(names[unique - 1U], names[i])) names[unique++] = names[i];
  }
  *count = unique;
  if (unique > SIZE_MAX / sizeof(**docs)) return false;
  *docs = femu_arena_alloc(arena, unique * sizeof(**docs));
  femu_slice_t *missing = femu_arena_alloc(arena, unique * sizeof(*missing));
  if (!*docs || !missing) return false;
  *found = 0U;
  for (size_t i = 0U; i < unique; i++) {
    bool exists;
    if (!fs_grpc_load_read(tree, names[i], mask, raw, arena, &exists, &(*docs)[*found])) return false;
    size_t dest = femu_fs_partition_step(i, *found, unique, exists, found);
    if (dest == unique) return false;
    if (exists) names[dest] = names[i];
    else missing[dest] = names[i];
  }
  if (*found < unique) memcpy(names + *found, missing, (unique - *found) * sizeof(*missing));
  return true;
}

bool femu_services_dispatch_grpc_streaming(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated,
                                        femu_grpc_producer_t **out_producer) {
  *out_producer = NULL;
  *out_framed_heap = NULL;
  *out_framed_len = 0U;
  bool ignored_mutation;
  if (!out_mutated) out_mutated = &ignored_mutation;
  *out_mutated = false;
  fs_note_request_time(&svc->has_fs_created_ns, &svc->fs_created_ns, now);

  static const char kPfx[] = "/google.firestore.v1.Firestore/";
  size_t pfx_len = sizeof(kPfx) - 1U;
  if (grpc_path.len <= pfx_len || memcmp(grpc_path.ptr, kPfx, pfx_len) != 0) {
    return false;
  }
  femu_slice_t rpc = femu_slice_from_bytes(grpc_path.ptr + pfx_len, grpc_path.len - pfx_len);
  uint64_t prev_mut = svc->mutation_seq;
  svc->fs_err_detail = NULL;
  s_fs_map_detail = NULL;
  s_fs_decode_detail = NULL;

  femu_cel_auth_t auth;
  bool admin_bypass = false;
  femu_svc_err_t auth_err = FEMU_SVC_OK;
  if (femu_grpc_invalid_string(grpc_path, pb_req, svc->assertion_firestore, arena, out_grpc_status, out_grpc_msg)) {
    FEMU_TRIAGE_COUNT_IF(svc, assertion_port_write, svc->assertion_firestore && *out_grpc_status == FEMU_GRPC_FAILED_PRECONDITION);
    if (*out_grpc_status == FEMU_GRPC_INVALID_ARGUMENT && svc->profile.kind == FEMU_PROFILE_STRICT &&
        femu_slice_eq(rpc, femu_slice_from_cstr("ExecutePipeline")))
      *out_grpc_msg = "Request contains an invalid argument.";
    return true;
  }
  femu_slice_t resource = grpc_request_resource(rpc, pb_req);
  if (!fs_extract_bearer(svc, auth_header, fs_resource_project(resource), now, arena, &auth, &admin_bypass,
                         &auth_err, false, NULL)) {
    *out_grpc_status = svc_err_to_grpc_code(svc, auth_err, out_grpc_msg);
    return true;
  }
  if (fs_grpc_fault(svc, fs_resource_project(resource), fs_fault_operation(rpc), false, &now, out_grpc_status, out_grpc_msg))
    return true;
  /* The Standard pipeline refusal precedes opening the requested database. */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ExecutePipeline"))) {
    if (!svc->profile.firestore_enterprise && fs_owner_only_refuses_resource(svc, resource, admin_bypass)) {
      *out_grpc_status = svc_err_to_grpc_code(svc, FEMU_SVC_ERR_PERMISSION_DENIED, out_grpc_msg);
      return true;
    }
    if (!svc->profile.firestore_enterprise) {
      fs_edition_note(svc);
      *out_grpc_status = FEMU_GRPC_FAILED_PRECONDITION;
      *out_grpc_msg = svc->profile.kind == FEMU_PROFILE_STRICT ? kPipelineStandardStrict : kPipelineStandardEmulator;
      return true;
    }
    /* Pipeline validation precedes database admission, even for a missing database. */
    grpc_execute_pipeline(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg,
                          out_producer);
    *out_mutated = svc->mutation_seq != prev_mut;
    return true;
  }

  {
    /* The database every method names in its field 1 (`UpdateDocument`: its document's name) must exist. */
    femu_slice_t rproj, rdb;
    /* Under the emulator profile every method keeps its own reading of a malformed name. */
    if (fs_resource_database(resource, &rproj, &rdb)) {
      bool live = false;
      femu_svc_err_t admit = svc->profile.kind == FEMU_PROFILE_STRICT ? fs_admit_database(svc, rproj, rdb, arena)
                                                                      : fs_admin_refusal(svc, rproj, rdb, arena, &live);
      if (admit != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, admit, out_grpc_msg);
        return true;
      }
    }
  }

  /* 1. `GetDocument` (`1: name`, `2: mask`, `3: transaction`, `5: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("GetDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed GetDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_get_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) doc_name = sl;
        else if (fno == 2U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 3U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_doc_path_view_t dvw;
    if (fs_parse_doc_name(arena, doc_name, &dvw) != FEMU_PATH_OK) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      const char *detail = fs_doc_name_refusal(arena, doc_name, true);
      *out_grpc_msg = detail ? detail : fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
      return true;
    }
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool unused_mint = false;
    uint8_t unused_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass,
                                                      dvw.project_id,
                                                      dvw.database_id,
                                                      has_tx,
                                                      tx_tok,
                                                      false,
                                                      NULL,
                                                      has_rt,
                                                      rts,
                                                      now,
                                                      &rtx,
                                                      &rtree,
                                                      &read_ns,
                                                      &unused_mint,
                                                      unused_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }
    bool exists = false;
    femu_fs_doc_t doc;
    bool raw = femu_fs_read_raw(admin_bypass, !admin_bypass &&
        femu_services_firestore_ruleset(svc, dvw.project_id, dvw.database_id) != NULL,
        femu_fs_default_budget(arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U));
    if (!fs_grpc_load_read(rtree, doc_name, &mask, raw, arena, &exists, &doc)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                   &dvw,
                                                   FEMU_CEL_METHOD_GET,
                                                   &auth,
                                                   admin_bypass,
                                                   now,
                                                   exists ? &doc.fields_map : NULL,
                                                   false,
                                                   NULL,
                                                   false,
                                                   0LL,
                                                   false,
                                                   0LL,
                                                   rtree,
                                                   NULL,
                                                   FEMU_CEL_DOC_READS_SINGLE,
                                                   NULL,
                                                   false, NULL, NULL,
                                                   arena);
    if (rerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_doc_read(rtx, doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    if (!exists) {
      *out_grpc_status = FEMU_GRPC_NOT_FOUND;
      *out_grpc_msg = fs_doc_not_found_msg(arena, doc_name);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&doc, mask.count && doc.fields_map.kind != FEMU_VAL_BYTES ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 2. `CreateDocument` (`1: parent`, `2: collection_id`, `3: document_id`, `4: document`, `5: mask`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("CreateDocument"))) {
    femu_slice_t parent = femu_slice_from_cstr("");
    femu_slice_t col_id = femu_slice_from_cstr("");
    femu_slice_t doc_id = femu_slice_from_cstr("");
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CreateDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 5U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) parent = sl;
        else if (fno == 2U) col_id = sl;
        else if (fno == 3U) doc_id = sl;
        else if (fno == 4U) doc_pb = sl;
        else if (!pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    if (doc_id.len == 0U) {
      char auto_id[FEMU_FS_AUTO_ID_LEN];
      if (!fs_generate_auto_id(auto_id)) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Random source unavailable";
        return true;
      }
      doc_id = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)auto_id, sizeof(auto_id)));
    }
    svc_buf_t dn;
    sbuf_init(&dn, arena, femu_fs_grpc_name_size(parent.len, col_id.len, doc_id.len, 4U, SIZE_MAX));
    (void)sbuf_put(&dn, parent.ptr, parent.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, col_id.ptr, col_id.len);
    (void)sbuf_put_byte(&dn, '/');
    (void)sbuf_put(&dn, doc_id.ptr, doc_id.len);
    femu_slice_t doc_name;
    if (!sbuf_finish_arena(&dn, &doc_name)) {
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    femu_slice_t ignored_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &ignored_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t created;
    femu_svc_err_t err = femu_fs_create_doc(
        svc, doc_name, &fields, &auth, admin_bypass, now, arena, &created);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      if (err == FEMU_SVC_ERR_INVALID_ARGUMENT && !col_id.len) *out_grpc_msg = "identifier is empty";
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&created, mask.count > 0U ? &mask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 3. `UpdateDocument` (`1: document`, `2: update_mask`, `3: mask`, `4: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("UpdateDocument"))) {
    femu_slice_t doc_pb = femu_slice_from_cstr("");
    femu_fs_mask_t umask = {NULL, 0U};
    bool has_umask = false;
    femu_fs_mask_t rmask = {NULL, 0U};
    femu_fs_precond_t pc = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed UpdateDocumentRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 4U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed length";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) doc_pb = sl;
        else if (fno == 2U) {
          if (!pb_parse_mask_msg(sl, arena, &umask)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed update_mask";
            return true;
          }
          has_umask = true;
        } else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &rmask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U && !pb_parse_precond_msg(sl, &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t doc_name;
    femu_value_t fields;
    if (!femu_fs_pb_to_doc_fields(doc_pb, arena, &doc_name, &fields)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Document";
      return true;
    }
    femu_fs_doc_t updated;
    femu_svc_err_t err = femu_fs_update_doc(
        svc,
        doc_name,
        &fields,
        has_umask ? &umask : NULL,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena,
        &updated);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      return true;
    }
    femu_slice_t pb_doc;
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);
    if (!femu_fs_doc_to_pb(&updated, rmask.count > 0U ? &rmask : NULL, arena, &pb_doc) ||
        !sbuf_put_grpc_frame(&wire, pb_doc.ptr, pb_doc.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Failed to encode Document";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 4. `DeleteDocument` (`1: name`, `2: current_document`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("DeleteDocument"))) {
    femu_slice_t doc_name = femu_slice_from_bytes(NULL, 0U);
    femu_fs_precond_t pc = {0};
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed DeleteDocumentRequest";
        return true;
      }
      pos = next;
      if (fno == 1U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed name";
          return true;
        }
        doc_name = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
      } else if (fno == 2U && wt == 2U) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U ||
            !pb_parse_precond_msg(femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), &pc)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed current_document";
          return true;
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed payload";
          return true;
        }
        pos = sn;
      }
    }

    femu_svc_err_t err = femu_fs_delete_doc(
        svc,
        doc_name,
        (pc.has_exists || pc.has_update_time) ? &pc : NULL,
        &auth,
        admin_bypass,
        now,
        arena);
    if (err != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, err, out_grpc_msg);
      if (err == FEMU_SVC_ERR_INVALID_ARGUMENT && doc_name.len && !memchr(doc_name.ptr, 0, doc_name.len)) {
        const char *detail = fs_doc_name_refusal(arena, doc_name, true);
        if (detail) *out_grpc_msg = detail;
        if (arena->allocation_failed) {
          *out_grpc_status = FEMU_GRPC_INTERNAL;
          *out_grpc_msg = "Out of memory";
        }
      }
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&wire);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 5. `BeginTransaction` (`1: database`, `2: TransactionOptions options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BeginTransaction"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    parsed_tx_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.is_read_only = false; /* Default on `BeginTransaction` is `ReadWrite` */

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BeginTransactionRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (!pb_parse_tx_options_msg(sl, false, arena, &opts)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed TransactionOptions";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts.mode_read_only, proj, db, opts.concurrency_mode, opts.is_read_only, opts.has_read_time, opts.read_time_ns, opts.retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, be, out_grpc_msg);
      return true;
    }
    /* `BeginTransactionResponse { 1: bytes transaction }` */
    uint8_t resp_pb[2U + FEMU_TX_TOKEN_BYTES];
    resp_pb[0] = 0x0AU;
    resp_pb[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
    memcpy(resp_pb + 2U, tok32, FEMU_TX_TOKEN_BYTES);
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 64U);
    if (!sbuf_put_grpc_frame(&wire, resp_pb, sizeof(resp_pb)) ||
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

  /* 6. `Rollback` (`1: database`, `2: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Rollback"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RollbackRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 2U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        if (fno == 1U) db_res = sl;
        else tx_tok = sl;
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }
    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db) || tx_tok.len == 0U) {
      grpc_database_refusal(arena, db_res, "Invalid RollbackRequest", out_grpc_status, out_grpc_msg);
      return true;
    }
    femu_svc_err_t re = tx_rollback(svc, proj, db, tx_tok, now);
    if (re != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, re, out_grpc_msg);
      if (re == FEMU_SVC_ERR_ABORTED) *out_grpc_msg = fs_err_text(svc, re, *out_grpc_msg);
      return true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 16U);
    if (!sbuf_put_grpc_frame(&wire, NULL, 0U) ||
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

  /* 7. `Commit` (`1: database`, `2: repeated Write writes`, `3: bytes transaction`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("Commit"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    bool has_tx = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    size_t wcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed CommitRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_range_field(fno, wt, 3U)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        if (fno == 1U) db_res = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        else if (fno == 2U) wcnt++;
        else if (pl > pf) {
          has_tx = true;
          tx_tok = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        }
        pos = pl;
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }

    fs_write_op_t *ops = NULL;
    if (wcnt > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(wcnt, sizeof(*ops), SIZE_MAX);
      ops = bytes ? (fs_write_op_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (ops == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t wi = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          if (!pb_parse_write_msg(
                  femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf)), arena, &ops[wi])) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = s_fs_map_detail ? s_fs_map_detail : "Malformed Write";
            return true;
          }
          wi++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    femu_fs_charge_cache_t cache = {0};
    femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
    femu_fs_charge_cache = &cache;
    femu_svc_err_t serr = stage_write_batch(svc, FEMU_FS_ROUTE_COMMIT,
                                            proj,
                                            db,
                                            ops,
                                            wcnt,
                                            has_tx,
                                            tx_tok,
                                            &auth,
                                            admin_bypass,
                                            now,
                                            arena,
                                            &final_tree,
                                            &staged,
                                            &commit_ns,
                                            &has_mut,
                                            &matched_tx, NULL, false);
    femu_fs_charge_cache = previous;
    femu_arena_destroy(&cache.arena);
    if (serr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, serr, out_grpc_msg);
      return true;
    }

    /* Encode `CommitResponse { 1: repeated WriteResult write_results, 2: Timestamp commit_time }` */
    svc_buf_t pb_resp;
    sbuf_init(&pb_resp, arena, 128U);
    for (size_t i = 0U; i < wcnt; i++) {
      if (!encode_pb_write_result_msg(&pb_resp, 1U, &staged[fs_pipeline_pending(matched_tx) + i])) {
        pb_resp.oom = true;
      }
    }
    if ((wcnt != 0U || (matched_tx && matched_tx->pipeline_count) || (svc->profile.kind == FEMU_PROFILE_STRICT && matched_tx && matched_tx->read_performed)) &&
        !encode_pb_timestamp_msg(&pb_resp, 2U, femu_services_i128_to_ts(commit_ns))) {
      pb_resp.oom = true;
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(pb_resp.len, 16U, SIZE_MAX));
    if (pb_resp.oom || !sbuf_put_grpc_frame(&wire, pb_resp.buf, pb_resp.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&pb_resp);
      sbuf_free(&wire);
      femu_btree_destroy(&final_tree);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&pb_resp);

    femu_svc_err_t publish_error = try_commit_staged_write_batch(
        svc, proj, db, &final_tree, staged, wcnt, &auth, admin_bypass, has_mut, now, commit_ns, matched_tx);
    if (publish_error != FEMU_SVC_OK) {
      free(*out_framed_heap);
      *out_framed_heap = NULL;
      *out_framed_len = 0U;
      *out_grpc_status = svc_err_to_grpc_code(svc, publish_error, out_grpc_msg);
      return true;
    }
    *out_mutated = (svc->mutation_seq != prev_mut);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 8. `BatchGetDocuments` (`1: database, 2: repeated documents, 3: mask, 4: tx, 5: new_tx, 7: read_time`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchGetDocuments"))) {
    femu_slice_t db_res = femu_slice_from_cstr("");
    femu_fs_mask_t mask = {NULL, 0U};
    bool has_tx = false, has_new_tx = false, has_rt = false;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};
    size_t dcnt = 0U;

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed BatchGetDocumentsRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_batch_get_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) db_res = sl;
        else if (fno == 2U) dcnt++;
        else if (fno == 3U && !pb_parse_mask_msg(sl, arena, &mask)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed mask";
          return true;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db;
    if (!parse_database_resource_name(db_res, &proj, &db)) {
      grpc_database_refusal(arena, db_res, "Invalid database name", out_grpc_status, out_grpc_msg);
      return true;
    }

    femu_slice_t *dnames = NULL;
    if (dcnt > 0U) {
      size_t bytes = femu_fs_grpc_array_bytes(dcnt, sizeof(*dnames), SIZE_MAX);
      dnames = bytes ? (femu_slice_t *)femu_arena_alloc(arena, bytes) : NULL;
      if (dnames == NULL) {
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      size_t di = 0U;
      pos = 0U;
      while (pos < lim) {
        uint32_t fno = 0U, next = 0U;
        uint8_t wt = 0U;
        (void)femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
        pos = next;
        if (fno == 2U && wt == 2U) {
          uint32_t pf = 0U, pl = 0U;
          (void)FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl);
          dnames[di] = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
          femu_doc_path_view_t dvw;
          if (fs_parse_doc_name(arena, dnames[di], &dvw) != FEMU_PATH_OK ||
              !femu_slice_eq(dvw.project_id, proj) || !femu_slice_eq(dvw.database_id, db)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = fs_err_text(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document path");
            return true;
          }
          di++;
          pos = pl;
        } else {
          uint32_t sn = 0U;
          (void)femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn);
          pos = sn;
        }
      }
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    femu_fs_doc_t *batch_docs;
    size_t found_count;
    bool raw = femu_fs_read_raw(admin_bypass, !admin_bypass &&
        femu_services_firestore_ruleset(svc, proj, db) != NULL,
        femu_fs_default_budget(arena->max_total_bytes, FEMU_ARENA_MAX_TOTAL_BYTES, SIZE_MAX - 16U));
    if (!fs_grpc_batch_read(rtree, dnames, &dcnt, &mask, raw, arena, &batch_docs, &found_count)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    femu_timestamp_t out_rts = femu_services_i128_to_ts(read_ns);
    svc_read_budget_t batch_budget;
    memset(&batch_budget, 0, sizeof(batch_budget));
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);

    if (minted_tx) {
      /* SDK transactions opened on the first read can await an independent write
       * inside the callback. Validate the pinned read set at commit in emulator mode. */
      rtx->optimistic_batch_read = svc->profile.kind != FEMU_PROFILE_STRICT;
      /* Frame 0: `BatchGetDocumentsResponse { 3: bytes transaction }` */
      uint8_t tx_frame[2U + FEMU_TX_TOKEN_BYTES];
      tx_frame[0] = 0x1AU;
      tx_frame[1] = (uint8_t)FEMU_TX_TOKEN_BYTES;
      memcpy(tx_frame + 2U, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, tx_frame, sizeof(tx_frame));
    }

    for (size_t i = 0U; i < dcnt; i++) {
      femu_doc_path_view_t dvw;
      (void)femu_firestore_parse_document_path(dnames[i], &dvw);
      bool exists = i < found_count;
      femu_fs_doc_t doc = exists ? batch_docs[i] : (femu_fs_doc_t){0};
      femu_svc_err_t rerr = check_firestore_rules_query(svc,
                                                     &dvw,
                                                     FEMU_CEL_METHOD_GET,
                                                     &auth,
                                                     admin_bypass,
                                                     now,
                                                     exists ? &doc.fields_map : NULL,
                                                     false,
                                                     NULL,
                                                     false,
                                                     0LL,
                                                     false,
                                                     0LL,
                                                     rtree,
                                                     NULL,
                                                     FEMU_CEL_DOC_READS_SINGLE,
                                                     &batch_budget,
                                                     false, NULL, NULL,
                                                     arena);
      if (rerr != FEMU_SVC_OK) {
        sbuf_free(&wire);
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, rerr, out_grpc_msg);
        return true;
      }
      if (rtx != NULL && !tx_record_doc_read(rtx, dnames[i])) {
        sbuf_free(&wire);
        if (minted_tx) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      svc_buf_t item_pb;
      sbuf_init(&item_pb, arena, 128U);
      if (exists) {
        femu_slice_t doc_pb;
        if (!femu_fs_doc_to_pb(&doc, mask.count && doc.fields_map.kind != FEMU_VAL_BYTES ? &mask : NULL, arena, &doc_pb) ||
            !sbuf_put_tag_len(&item_pb, 1U, doc_pb.len) ||
            !sbuf_put(&item_pb, doc_pb.ptr, doc_pb.len)) {
          item_pb.oom = true;
        }
      } else {
        if (!sbuf_put_tag_len(&item_pb, 2U, dnames[i].len) ||
            !sbuf_put(&item_pb, dnames[i].ptr, dnames[i].len)) {
          item_pb.oom = true;
        }
      }
      if (!encode_pb_timestamp_msg(&item_pb, 4U, out_rts) || item_pb.oom ||
          !sbuf_put_grpc_frame(&wire, item_pb.buf, item_pb.len)) {
        sbuf_free(&item_pb);
        sbuf_free(&wire);
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
      sbuf_free(&item_pb);
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 9. `RunQuery` (`1: parent, 2: structured_query, 5: tx, 6: new_tx, 7: read_time, 10: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t sq_pb = femu_slice_from_cstr("");
    bool has_sq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      uint8_t tag_error = femu_pb_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next);
      if (tag_error != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunQueryRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_query_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_sq = true;
          sq_pb = sl;
        } else if (fno == 5U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 6U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 7U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 10U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (femu_pb_skip((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    if (!has_sq) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = "only structured queries are supported";
      return true;
    }
    if (!parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_query_msg(sq_pb, parent_rel, arena, &sq)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = pb_query_reason("Invalid RunQueryRequest");
      return true;
    }

    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns = now;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t cerr = pb_resolve_read_consistency(svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns, &minted_tx, new_tok);
    if (cerr != FEMU_SVC_OK) {
      *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, false, NULL, 0U, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    size_t skipped = 0U;
    femu_svc_err_t qerr = fs_consume_query(
        svc, proj, db, &sq, rtree, true, &auth, admin_bypass, now, arena, &docs, &dcnt, &skipped,
        false, sq.order_count, false, rtx == NULL && explain == FS_EXPLAIN_NONE, NULL);
    if (qerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, qerr, out_grpc_msg);
      return true;
    }
    if (rtx != NULL && !tx_record_query_read(svc, rtx, proj, db, &sq, now, arena)) {
      if (minted_tx) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {(int64_t)dcnt, (uint64_t)dcnt + skipped, false, 0U, 0U};
      if (explain == FS_EXPLAIN_ANALYZE && plan.scan_count > 0U) {
        femu_svc_err_t xerr = fs_explain_index_entries(svc, proj, db, rtree, &sq, false, NULL, 0U, &plan, now, arena,
                                                       &exec.index_entries);
        if (xerr != FEMU_SVC_OK) {
          if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
          *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
          return true;
        }
        exec.has_index_entries = true;
      }
      exec.duration_ns = femu_fs_query_elapsed(explain_started, fs_monotonic_ns());
      if (!fs_explain_metrics(&sq, false, NULL, 0U, &plan, explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena,
                              &metrics)) {
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = FEMU_GRPC_INTERNAL;
        *out_grpc_msg = "Out of memory";
        return true;
      }
    }

    femu_timestamp_t out_rts = femu_services_i128_to_ts(read_ns);
    if (femu_fs_stream_rows(dcnt, rtx != NULL, explain != FS_EXPLAIN_NONE, sq.select_present, skipped) &&
        femu_fs_query_array_fits(dcnt, 0U, SIZE_MAX / sizeof(*docs))) {
      /* Only unprojected raw rows borrow both name and entries from this exact tree.
       * Mixed or decoded rows keep the synchronous path, as does a failed handoff. */
      size_t raw_count = 0U;
      for (; raw_count < dcnt; raw_count++) {
        if (docs[raw_count].fields_map.kind != FEMU_VAL_BYTES) break;
      }
      if (raw_count == dcnt) {
        femu_grpc_producer_t *p = calloc(1U, sizeof(*p));
        if (p && femu_arena_init(&p->arena, 4096U) &&
            (p->docs = femu_arena_alloc(&p->arena, dcnt * sizeof(*docs))) != NULL) {
          memcpy(p->docs, docs, dcnt * sizeof(*docs));
          femu_btree_fork_view(rtree, &p->view);
          p->count = dcnt;
          p->at = out_rts;
          p->input = &kQueryProducer;
          *out_producer = p;
          *out_grpc_status = FEMU_GRPC_OK;
          *out_grpc_msg = "";
          return true;
        }
        femu_grpc_producer_free(p);
      }
    }
    svc_buf_t wire;
    sbuf_init(&wire, NULL, 256U);

    /* Frames in the REST element order (reference `local.rs` query_responses): a new transaction
     * is a dedicated first frame that carries nothing else; a skipped count leads the documents,
     * or stands alone with the read time when no document follows. */
    if (minted_tx) {
      svc_buf_t txf;
      sbuf_init(&txf, arena, 32U);
      (void)sbuf_put_tag_len(&txf, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&txf, new_tok, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put_grpc_frame(&wire, txf.buf, txf.len);
      wire.oom |= txf.oom;
      sbuf_free(&txf);
    }
    uint32_t header = femu_fs_grpc_query_header(explain == FS_EXPLAIN_PLAN, dcnt, skipped);
    if (header == FEMU_FS_GRPC_PLAN_ONLY) {
      /* A plan-only explain answers the plan alone (`RunQueryResponse { 11: explain_metrics }`). */
      svc_buf_t mb;
      sbuf_init(&mb, arena, 128U);
      fs_explain_put_pb(&mb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, mb.buf, mb.len);
      if (mb.oom) wire.oom = true;
      sbuf_free(&mb);
      dcnt = 0U;
    } else if (header == FEMU_FS_GRPC_READ_HEADER) {
      /* `RunQueryResponse { 3: read_time, 4?: skipped_results, 11?: explain_metrics }` */
      svc_buf_t hb;
      sbuf_init(&hb, arena, 64U);
      (void)encode_pb_timestamp_msg(&hb, 3U, out_rts);
      if (skipped > 0U) {
        (void)sbuf_put_byte(&hb, 0x20U); /* field 4, varint */
        (void)sbuf_put_varint(&hb, (uint64_t)skipped);
      }
      if (femu_fs_grpc_query_metrics(explain == FS_EXPLAIN_ANALYZE, 0U, dcnt)) fs_explain_put_pb(&hb, 11U, &metrics);
      (void)sbuf_put_grpc_frame(&wire, hb.buf, hb.len);
      if (hb.oom) wire.oom = true;
      sbuf_free(&hb);
    }

    if (!fs_grpc_query_rows(&wire, docs, dcnt, out_rts, explain == FS_EXPLAIN_ANALYZE ? &metrics : NULL, arena, NULL)) {
      sbuf_free(&wire);
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    if (!sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  /* 10. `RunAggregationQuery` (`1: parent, 2: structured_aggregation_query, 4: tx, 5: new_tx, 6: read_time,
   * 8: explain_options`) */
  if (femu_slice_eq(rpc, femu_slice_from_cstr("RunAggregationQuery"))) {
    femu_slice_t parent_res = femu_slice_from_cstr("");
    femu_slice_t saq_pb = femu_slice_from_cstr("");
    bool has_saq = false, has_tx = false, has_new_tx = false, has_rt = false;
    fs_explain_t explain = FS_EXPLAIN_NONE;
    femu_slice_t tx_tok = femu_slice_from_bytes(NULL, 0U);
    parsed_tx_opts_t ntx_opts;
    memset(&ntx_opts, 0, sizeof(ntx_opts));
    femu_timestamp_t rts = {0};

    uint32_t pos = 0U, lim = (uint32_t)pb_req.len;
    while (pos < lim) {
      uint32_t fno = 0U, next = 0U;
      uint8_t wt = 0U;
      if (FemuPbWire_pb_read_tag((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &fno, &wt, &next) != 0U) {
        *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
        *out_grpc_msg = "Malformed RunAggregationQueryRequest";
        return true;
      }
      pos = next;
      if (femu_fs_grpc_aggregate_field(fno, wt)) {
        uint32_t pf = 0U, pl = 0U;
        if (FemuPbWire_pb_read_len_delim((uint8_t *)(uintptr_t)pb_req.ptr, lim, pos, lim, &pf, &pl) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        femu_slice_t sl = femu_slice_from_bytes(pb_req.ptr + pf, (size_t)(pl - pf));
        pos = pl;
        if (fno == 1U) parent_res = sl;
        else if (fno == 2U) {
          has_saq = true;
          saq_pb = sl;
        } else if (fno == 4U) {
          has_tx = true;
          tx_tok = sl;
        } else if (fno == 5U) {
          if (!pb_parse_tx_options_msg(sl, true, arena, &ntx_opts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed new_transaction";
            return true;
          }
          has_new_tx = true;
        } else if (fno == 6U) {
          if (!pb_parse_timestamp(sl, true, &rts)) {
            *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
            *out_grpc_msg = "Malformed read_time";
            return true;
          }
          has_rt = true;
        } else if (fno == 8U && !fs_pb_explain_options(sl, &explain)) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed explain_options";
          return true;
        }
      } else {
        uint32_t sn = 0U;
        if (FemuPbWire_pb_skip_payload((uint8_t *)(uintptr_t)pb_req.ptr, lim, wt, pos, lim, &sn) != 0U) {
          *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
          *out_grpc_msg = "Malformed field";
          return true;
        }
        pos = sn;
      }
    }

    femu_slice_t proj, db, parent_rel;
    femu_structured_query_t sq;
    femu_aggregation_t aggs[5];
    size_t agg_cnt = 0U;
    if (!has_saq || !parse_parent_resource_name(parent_res, &proj, &db, &parent_rel) ||
        !pb_parse_structured_agg_query_msg(saq_pb, parent_rel, arena, &sq, aggs, &agg_cnt)) {
      *out_grpc_status = FEMU_GRPC_INVALID_ARGUMENT;
      *out_grpc_msg = pb_query_reason("Invalid RunAggregationQueryRequest");
      return true;
    }

    bool zero_latest = femu_fs_grpc_latest_read(explain != FS_EXPLAIN_NONE, has_tx, has_new_tx, has_rt) &&
                       fs_all_counts_capped_at_zero(aggs, agg_cnt);
    femu_tx_entry_t *rtx = NULL;
    const femu_cow_btree_t *rtree = svc->firestore_store;
    femu_i128_t read_ns;
    bool minted_tx = false;
    uint8_t new_tok[FEMU_TX_TOKEN_BYTES];
    if (zero_latest) {
      read_ns = femu_i128_from_i64(-1000LL);
    } else {
      femu_svc_err_t cerr = pb_resolve_read_consistency(
          svc, admin_bypass, proj, db, has_tx, tx_tok, has_new_tx, &ntx_opts, has_rt, rts, now, &rtx, &rtree, &read_ns,
          &minted_tx, new_tok);
      if (cerr != FEMU_SVC_OK) {
        *out_grpc_status = svc_err_to_grpc_code(svc, cerr, out_grpc_msg);
        return true;
      }
    }

    femu_structured_query_t norm_q;
    femu_slice_t agg_req_fields[5];
    size_t agg_req_cnt = 0U;
    femu_svc_err_t perr = prepare_aggregation_query_plan(svc,
        &sq, aggs, agg_cnt, arena, &norm_q, NULL, agg_req_fields, &agg_req_cnt);
    if (perr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, perr, out_grpc_msg);
      return true;
    }

    femu_fs_plan_t plan;
    femu_svc_err_t gerr = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, &sq, true, aggs, agg_cnt, explain, now, arena, &plan);
    if (gerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, gerr, out_grpc_msg);
      return true;
    }

    uint64_t explain_started = fs_monotonic_ns();
    femu_map_entry_t *agg_ents = NULL;
    size_t agg_out_cnt = 0U;
    femu_svc_err_t aerr = femu_fs_run_aggregation_query(
        svc, proj, db, &sq, aggs, agg_cnt, rtree, &auth, admin_bypass, now, arena, &agg_ents, &agg_out_cnt);
    if (aerr != FEMU_SVC_OK) {
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = svc_err_to_grpc_code(svc, aerr, out_grpc_msg);
      return true;
    }
    fs_explain_metrics_t metrics;
    if (explain != FS_EXPLAIN_NONE) {
      fs_explain_exec_t exec = {1, 0U, false, 0U, 0U};
      femu_svc_err_t xerr = FEMU_SVC_OK;
      if (explain == FS_EXPLAIN_ANALYZE) {
        xerr = fs_explain_aggregation_exec(svc, proj, db, rtree, &sq, aggs, agg_cnt, &plan, explain_started, now, arena,
                                           &exec);
      }
      if (xerr == FEMU_SVC_OK && !fs_explain_metrics(&sq, true, aggs, agg_cnt, &plan,
                                                     explain == FS_EXPLAIN_ANALYZE ? &exec : NULL, arena, &metrics)) {
        xerr = FEMU_SVC_ERR_OOM;
      }
      if (xerr != FEMU_SVC_OK) {
        if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
        *out_grpc_status = svc_err_to_grpc_code(svc, xerr, out_grpc_msg);
        return true;
      }
    }
    if (rtx != NULL &&
        !tx_record_query_read_ex(
            svc, rtx, proj, db, &norm_q, agg_req_fields, agg_req_cnt, (femu_slice_t){0}, now, arena)) {
      if (minted_tx) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }

    /* `AggregationResult { 2: map<string, Value> aggregate_fields }` */
    svc_buf_t res_pb;
    sbuf_init(&res_pb, arena, 128U);
    for (size_t i = 0U; i < agg_out_cnt; i++) {
      if (!encode_pb_map_entry_mode(&res_pb, agg_ents[i].key, agg_ents[i].value, 2U, 0U, false)) {
        res_pb.oom = true;
      }
    }
    /* `RunAggregationQueryResponse { 1: AggregationResult result, 2?: transaction, 3: read_time,
     * 10?: explain_metrics }`: a plan-only explain answers no result and no read time. */
    svc_buf_t resp_pb;
    sbuf_init(&resp_pb, arena, femu_fs_grpc_hint(res_pb.len, 64U, SIZE_MAX));
    if (explain != FS_EXPLAIN_PLAN) {
      (void)sbuf_put_tag_len(&resp_pb, 1U, res_pb.len);
      (void)sbuf_put(&resp_pb, res_pb.buf, res_pb.len);
    }
    if (minted_tx) {
      (void)sbuf_put_tag_len(&resp_pb, 2U, FEMU_TX_TOKEN_BYTES);
      (void)sbuf_put(&resp_pb, new_tok, FEMU_TX_TOKEN_BYTES);
    }
    if (explain != FS_EXPLAIN_PLAN) (void)encode_pb_timestamp_msg(&resp_pb, 3U, femu_services_i128_to_ts(read_ns));
    if (explain != FS_EXPLAIN_NONE) fs_explain_put_pb(&resp_pb, 10U, &metrics);
    bool res_oom = res_pb.oom;
    sbuf_free(&res_pb);

    svc_buf_t wire;
    sbuf_init(&wire, NULL, femu_fs_grpc_hint(resp_pb.len, 16U, SIZE_MAX));
    if (res_oom || resp_pb.oom || !sbuf_put_grpc_frame(&wire, resp_pb.buf, resp_pb.len) ||
        !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
      sbuf_free(&resp_pb);
      sbuf_free(&wire);
      if (femu_fs_grpc_clear_read(minted_tx, rtx != NULL)) tx_slot_clear(svc, rtx);
      *out_grpc_status = FEMU_GRPC_INTERNAL;
      *out_grpc_msg = "Out of memory";
      return true;
    }
    sbuf_free(&resp_pb);
    *out_grpc_status = FEMU_GRPC_OK;
    *out_grpc_msg = "";
    return true;
  }

  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListCollectionIds"))) {
    grpc_list_collection_ids(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                             out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("PartitionQuery"))) {
    grpc_partition_query(svc, pb_req, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                         out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("ListDocuments"))) {
    grpc_list_documents(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                        out_framed_len);
    return true;
  }
  if (femu_slice_eq(rpc, femu_slice_from_cstr("BatchWrite"))) {
    grpc_batch_write(svc, pb_req, &auth, admin_bypass, now, arena, out_grpc_status, out_grpc_msg, out_framed_heap,
                     out_framed_len);
    *out_mutated = (svc->mutation_seq != prev_mut);
    return true;
  }

  *out_grpc_status = FEMU_GRPC_UNIMPLEMENTED;
  *out_grpc_msg = "";
  return true;
}

bool femu_services_dispatch_grpc_framed(femu_services_t *svc,
                                        femu_slice_t grpc_path,
                                        femu_slice_t auth_header,
                                        femu_slice_t pb_req,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        uint32_t *out_grpc_status,
                                        const char **out_grpc_msg,
                                        uint8_t **out_framed_heap,
                                        size_t *out_framed_len,
                                        bool *out_mutated) {
  femu_grpc_producer_t *producer = NULL;
  bool handled = femu_services_dispatch_grpc_streaming(svc, grpc_path, auth_header, pb_req, now, arena,
      out_grpc_status, out_grpc_msg, out_framed_heap, out_framed_len, out_mutated, &producer);
  if (!producer) return handled;
  svc_buf_t wire;
  sbuf_init(&wire, NULL, 0U);
  bool ok = true;
  while (ok && !femu_grpc_producer_done(producer)) {
    uint8_t *frame;
    size_t len;
    ok = femu_grpc_producer_next(producer, &frame, &len, NULL) && sbuf_put(&wire, frame, len);
    free(frame);
  }
  femu_grpc_producer_free(producer);
  if (!ok || !sbuf_finish_heap(&wire, out_framed_heap, out_framed_len)) {
    sbuf_free(&wire);
    *out_grpc_status = FEMU_GRPC_INTERNAL;
    *out_grpc_msg = "Out of memory";
  }
  return handled;
}

bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp) {
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  if (!femu_services_dispatch_grpc_framed(svc,
                                          grpc_path,
                                          auth_header,
                                          pb_req,
                                          now,
                                          arena,
                                          out_grpc_status,
                                          out_grpc_msg,
                                          &framed,
                                          &framed_len,
                                          NULL)) {
    return false;
  }
  if (femu_fs_grpc_unframe(*out_grpc_status, framed != NULL, framed_len)) {
    femu_slice_t unframed;
    size_t consumed = 0U;
    if (femu_grpc_parse_message(femu_slice_from_bytes(framed, framed_len), &unframed, &consumed) ==
        FEMU_WIRE_OK) {
      *out_pb_resp = femu_svc_arena_dup(arena, unframed);
    }
  } else {
    *out_pb_resp = femu_slice_from_bytes(NULL, 0U);
  }
  free(framed);
  return true;
}
