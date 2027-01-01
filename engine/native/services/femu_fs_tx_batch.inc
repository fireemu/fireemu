#include "femu_capacity.h"
#include "femu_pipeline_dml.h"

static const char kReadAfterWrite[] = "Cannot have reads after the first write in a Firestore transaction.";

/* --- HTTP/1.1 Response Formatting Helpers --- */

static bool reply_json_err_fmt(femu_arena_t *arena,
                               uint16_t code,
                               const char *reason,
                               const char *status_str,
                               const char *msg,
                               bool message_first,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_ct,
                               femu_slice_t *out_body) {
  *out_status = code;
  *out_reason = reason;
  *out_ct = "application/json";
  svc_buf_t b;
  sbuf_init(&b, arena, 192U);
  if (message_first) {
    char hdr[48];
    int n = snprintf(hdr, sizeof(hdr), "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
    if (femu_fs_header_fits(n, sizeof(hdr))) (void)sbuf_put(&b, hdr, (size_t)n);
    else b.oom = true;
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
    (void)sbuf_puts(&b, ",\"status\":\"");
    (void)sbuf_puts(&b, status_str);
    (void)sbuf_puts(&b, "\"}}");
  } else {
    char hdr[96];
    int n = snprintf(hdr, sizeof(hdr), "{\"error\":{\"code\":%u,\"status\":\"%s\",\"message\":",
                     (unsigned)code, status_str);
    if (femu_fs_header_fits(n, sizeof(hdr))) (void)sbuf_put(&b, hdr, (size_t)n);
    else b.oom = true;
    (void)sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
    (void)sbuf_puts(&b, "}}");
  }
  if (!sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_body = femu_slice_from_cstr(
        message_first ? "{\"error\":{\"code\":500,\"message\":\"Out of memory\",\"status\":\"INTERNAL\"}}"
                      : "{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Out of memory\"}}");
  }
  return true;
}

static bool reply_json_err(femu_arena_t *arena,
                           uint16_t code,
                           const char *reason,
                           const char *status_str,
                           const char *msg,
                           uint16_t *out_status,
                           const char **out_reason,
                           const char **out_ct,
                           femu_slice_t *out_body) {
  return reply_json_err_fmt(arena, code, reason, status_str, msg, true, out_status, out_reason, out_ct, out_body);
}

/* The front end's refusal of a bearer value that is no JWT, as REST answers it (reference `production_status.rs`
 * `credentials_missing`): an `ErrorInfo` with no domain naming the service and the transcoded method. */
static bool reply_fs_credentials_missing(const char *rpc,
                                         femu_arena_t *arena,
                                         uint16_t *out_status,
                                         const char **out_reason,
                                         const char **out_ct,
                                         femu_slice_t *out_body) {
  svc_buf_t b;
  sbuf_init(&b, arena, 640U);
  (void)sbuf_puts(&b, "{\"error\":{\"code\":401,\"message\":");
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(kFsInvalidCredentials));
  (void)sbuf_puts(&b, ",\"status\":\"UNAUTHENTICATED\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":"
                      "\"CREDENTIALS_MISSING\",\"metadata\":{\"method\":\"google.firestore.v1.Firestore.");
  (void)sbuf_puts(&b, rpc);
  (void)sbuf_puts(&b, "\",\"service\":\"firestore.googleapis.com\"}}]}}");
  *out_status = 401U;
  *out_reason = "Unauthorized";
  *out_ct = "application/json";
  if (!sbuf_finish_arena(&b, out_body)) {
    return reply_json_err(arena, 500U, "Internal Server Error", "INTERNAL", "Out of memory", out_status, out_reason, out_ct,
                          out_body);
  }
  return true;
}

/* `Document "<name>" not found.`: the reference's text for a get of a missing document
 * (`local.rs` encode_get_document), over gRPC and REST. `doc_name` has passed the document-name
 * check, so it holds no control character. NUL-terminated in `arena`; the plain text on OOM. */
static const char *fs_doc_not_found_msg(femu_arena_t *arena, femu_slice_t doc_name) {
  static const char kHead[] = "Document \"";
  static const char kTail[] = "\" not found.";
  size_t total = (size_t)femu_fs_response_span(doc_name.len, sizeof(kHead) - 1U + sizeof(kTail), SIZE_MAX);
  if (total == 0U) return "Document not found";
  char *msg = (char *)femu_arena_alloc(arena, total);
  if (msg == NULL) return "Document not found";
  memcpy(msg, kHead, sizeof(kHead) - 1U);
  if (doc_name.len > 0U) memcpy(msg + (sizeof(kHead) - 1U), doc_name.ptr, doc_name.len);
  memcpy(msg + (sizeof(kHead) - 1U) + doc_name.len, kTail, sizeof(kTail));
  return msg;
}

/* Detail recorded for this request and error. Unforwarded decode detail is only used in the strict profile. */
static const char *fs_err_text(const femu_services_t *svc, femu_svc_err_t err, const char *generic) {
  uint32_t detail = femu_fs_error_detail(svc != NULL, svc != NULL && svc->fs_err_detail != NULL && svc->fs_err_detail_code == err,
                                          err == FEMU_SVC_ERR_INVALID_ARGUMENT, s_fs_map_detail != NULL, s_fs_decode_detail != NULL,
                                          svc != NULL && svc->profile.kind == FEMU_PROFILE_STRICT);
  if (detail == 1U) return svc->fs_err_detail;
  if (detail == 2U) return s_fs_map_detail;
  if (detail == 3U) return s_fs_decode_detail;
  return generic;
}

static bool reply_fs_field_violation(const char *message,
                                     femu_slice_t field,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_ct,
                                     femu_slice_t *out_body) {
  svc_buf_t b;
  sbuf_init(&b, arena, 512U);
  (void)sbuf_puts(&b, "{\"error\":{\"code\":400,\"message\":");
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)sbuf_puts(&b, ",\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\","
                      "\"fieldViolations\":[{\"field\":");
  (void)sbuf_put_json_str(&b, field);
  (void)sbuf_puts(&b, ",\"description\":");
  (void)sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)sbuf_puts(&b, "}]}]}}");
  *out_status = 400U;
  *out_reason = "Bad Request";
  *out_ct = "application/json";
  if (!sbuf_finish_arena(&b, out_body)) {
    return reply_json_err(arena, 500U, "Internal Server Error", "INTERNAL", "Out of memory", out_status, out_reason, out_ct,
                          out_body);
  }
  return true;
}

_Static_assert(FEMU_SVC_ERR_INVALID_ARGUMENT == 2 && FEMU_SVC_ERR_NOT_FOUND == 3 && FEMU_SVC_ERR_ALREADY_EXISTS == 4 &&
               FEMU_SVC_ERR_FAILED_PRECONDITION == 5 && FEMU_SVC_ERR_ABORTED == 6 && FEMU_SVC_ERR_UNAUTHENTICATED == 8 &&
               FEMU_SVC_ERR_RESOURCE_EXHAUSTED == 9 && FEMU_SVC_ERR_UNIMPLEMENTED == 10 && FEMU_SVC_ERR_CONTENTION == 11 &&
               FEMU_SVC_ERR_DEADLOCK == 12, "Service error codes");

static bool reply_svc_err_fmt(const femu_services_t *svc,
                              femu_svc_err_t err,
                              bool message_first,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_ct,
                              femu_slice_t *out_body) {
  uint16_t code = femu_fs_request_error_http(err);
  switch (err) {
    case FEMU_SVC_ERR_NOT_FOUND:
      return reply_json_err_fmt(arena, code, "Not Found", "NOT_FOUND", fs_err_text(svc, err, "Document not found"),
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_ALREADY_EXISTS:
      return reply_json_err_fmt(arena, code, "Conflict", "ALREADY_EXISTS", fs_err_text(svc, err, "Document already exists"),
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_ABORTED:
      return reply_json_err_fmt(arena, code, "Conflict", "ABORTED",
                                fs_err_text(svc, err, "Transaction was aborted due to a concurrent modification or expiry."),
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_CONTENTION:
      return reply_json_err_fmt(arena, code, "Conflict", "ABORTED", FS_TX_TOO_MUCH_CONTENTION,
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_DEADLOCK:
      return reply_json_err_fmt(arena, code, "Conflict", "ABORTED", FS_TX_CROSS_TRANSACTION_CONTENTION,
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_RESOURCE_EXHAUSTED:
      return reply_json_err_fmt(arena, code, "Too Many Requests", "RESOURCE_EXHAUSTED",
                                "Resource exhausted",
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_UNIMPLEMENTED:
      return reply_json_err_fmt(arena, code, "Not Implemented", "UNIMPLEMENTED",
                                "Operation is not implemented",
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_FAILED_PRECONDITION:
      if (fs_err_text(svc, err, NULL) == kReadAfterWrite) {
        *out_status = code;
        *out_reason = "Bad Request";
        *out_ct = "application/json";
        *out_body = femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"Cannot have reads after the first write in a Firestore transaction.\",\"status\":\"FAILED_PRECONDITION\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"READS_AFTER_WRITE_NOT_ALLOWED\",\"domain\":\"firestore.googleapis.com\"}]}}");
        return true;
      }
      if (fs_err_text(svc, err, NULL) == kCosineZero) {
        *out_status = code;
        *out_reason = "Bad Request";
        *out_ct = "application/json";
        *out_body = femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"Cannot compute cosine distance against a vector with a magnitude of zero.\",\"status\":\"FAILED_PRECONDITION\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"COSINE_DISTANCE_ON_ZERO_VECTOR\",\"domain\":\"firestore.googleapis.com\"}]}}");
        return true;
      }
      return reply_json_err_fmt(arena, code, "Bad Request", "FAILED_PRECONDITION",
                                fs_err_text(svc, err, "Precondition failed"), message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_PERMISSION_DENIED:
      return reply_json_err_fmt(arena, code, "Forbidden", "PERMISSION_DENIED",
                                fs_err_text(svc, err, "Missing or insufficient permissions."),
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_UNAUTHENTICATED:
      return reply_json_err_fmt(arena, code, "Unauthorized", "UNAUTHENTICATED", fs_err_text(svc, err, "Unauthenticated"),
                                message_first, out_status, out_reason, out_ct, out_body);
    case FEMU_SVC_ERR_INVALID_ARGUMENT: {
      const char *message = fs_err_text(svc, err, NULL);
      if (femu_fs_use_name_error(svc != NULL, s_fs_refused_name.ptr != NULL, message != NULL, message == s_fs_decode_detail)) {
        message = fs_doc_name_refusal(arena, s_fs_refused_name, true);
      }
      if (message && message == s_fs_field_violation.message)
        return reply_fs_field_violation(message, s_fs_field_violation.field, arena, out_status, out_reason, out_ct, out_body);
      return reply_json_err_fmt(arena, code, "Bad Request", "INVALID_ARGUMENT", message ? message : "Invalid argument",
                                message_first, out_status, out_reason, out_ct, out_body);
    }
    default:
      return reply_json_err_fmt(arena, code, "Internal Server Error", "INTERNAL", "Internal error",
                                message_first, out_status, out_reason, out_ct, out_body);
  }
}

static bool reply_svc_err(const femu_services_t *svc,
                          femu_svc_err_t err,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_ct,
                          femu_slice_t *out_body) {
  return reply_svc_err_fmt(svc, err, true, arena, out_status, out_reason, out_ct, out_body);
}

bool femu_services_reply_json_err(femu_arena_t *arena,
                                  uint16_t code,
                                  const char *reason,
                                  const char *status_str,
                                  const char *msg,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_ct,
                                  femu_slice_t *out_body) {
  return reply_json_err_fmt(arena, code, reason, status_str, msg, false, out_status, out_reason, out_ct, out_body);
}

bool femu_services_reply_svc_err(femu_svc_err_t err,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  return reply_svc_err_fmt(NULL, err, false, arena, out_status, out_reason, out_ct, out_body);
}

/* The object of `b/{bucket}/o/{object...}`. */
static femu_slice_t storage_object_path(const femu_slice_t *path_segs, size_t path_seg_count, femu_arena_t *arena) {
  femu_slice_t path = femu_slice_from_cstr("");
  femu_sbuf_t pb;
  femu_sbuf_init(&pb, arena, 128U);
  for (size_t i = 3U; i < path_seg_count; i++) {
    if (i > 3U) (void)femu_sbuf_put_byte(&pb, '/');
    (void)femu_sbuf_put(&pb, path_segs[i].ptr, path_segs[i].len);
  }
  (void)femu_sbuf_finish_arena(&pb, &path);
  return path;
}

/* Reports a refused Storage request; `ruled` is false when no rules are loaded. */
static void storage_rules_denied(femu_services_t *svc, femu_cel_method_t method, const femu_slice_t *path_segs,
                                 size_t path_seg_count, const femu_cel_auth_t *auth, bool ruled, femu_arena_t *arena) {
  femu_slice_t bucket = (path_seg_count >= 2U) ? path_segs[1] : femu_slice_from_cstr("");
  femu_slice_t obj_path = storage_object_path(path_segs, path_seg_count, arena);
  if (ruled) fs_rules_log_denial(svc, "storage", method, obj_path, bucket, auth, "no allow rule matched");
  else femu_rules_note_denial(svc, "storage", method, obj_path, bucket, auth, FEMU_DIAG_NO_RULES);
}

bool femu_services_eval_storage_rules(femu_services_t *svc,
                                      const femu_cel_ruleset_t *st_rules,
                                      femu_slice_t owner_project,
                                      femu_cel_method_t method,
                                      const femu_slice_t *path_segs,
                                      size_t path_seg_count,
                                      bool abstract_path,
                                      const femu_cel_auth_t *auth,
                                      femu_i128_t now,
                                      bool has_existing_res,
                                      const femu_cel_val_t *existing_res,
                                      bool include_req_res,
                                      bool has_req_res,
                                      const femu_cel_val_t *req_res,
                                      femu_arena_t *arena,
                                      bool *out_allowed) {
  if (st_rules == NULL) {
    *out_allowed = svc->storage_targets == NULL;
    if (!*out_allowed) {
      svc->unruled_denials.storage++;
      storage_rules_denied(svc, method, path_segs, path_seg_count, auth, false, arena);
    }
    return true;
  }
  svc_rules_lookup_ctx_t lctx = {svc, owner_project, NULL, NULL, NULL};
  femu_cel_eval_req_t ereq;
  memset(&ereq, 0, sizeof(ereq));
  ereq.service = FEMU_CEL_SERVICE_STORAGE;
  ereq.method = method;
  ereq.path_segs = path_segs;
  ereq.path_seg_count = path_seg_count;
  ereq.request_time = now;
  if (auth != NULL) ereq.auth = *auth;
  ereq.has_existing_resource = has_existing_res;
  ereq.existing_resource = existing_res;
  ereq.include_request_resource = include_req_res;
  ereq.has_request_resource = has_req_res;
  ereq.request_resource = req_res;
  ereq.abstract_path = abstract_path;
  ereq.max_doc_reads = FEMU_CEL_DOC_READS_STORAGE;
  ereq.doc_lookup = svc_doc_lookup_cb;
  ereq.doc_lookup_ctx = &lctx;

  femu_cel_eval_res_t eres;
  bool evaluated = femu_rules_evaluate(svc, st_rules, owner_project, &ereq, arena, &eres) == FEMU_CEL_OK;
  uint32_t result = femu_fs_storage_result(evaluated, evaluated && eres.decision == FEMU_CEL_DECISION_ALLOW,
                                           evaluated && svc->rules_denial_log_active);
  *out_allowed = result == 1U;
  if (result == 0U) return false;
  if (femu_svc_storage_unruled(*out_allowed, femu_svc_storage_policy(svc->storage_targets != NULL, svc->storage_rules != NULL),
                               femu_cel_coverage(st_rules, FEMU_CEL_SERVICE_STORAGE)->storage_source.ptr != NULL))
    svc->unruled_denials.storage++;
  if (result >= 2U) storage_rules_denied(svc, method, path_segs, path_seg_count, auth, true, arena);
  return true;
}

/* --- HTTP/1.1 Auth, Storage, Security Rules, & Firestore v1 Dispatcher --- */

static bool fs_handle_put_rules(femu_services_t *svc, femu_slice_t project,
                                femu_slice_t database,
                                bool firestore_route,
                                femu_slice_t body,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_content_type,
                                femu_slice_t *out_body) {
  femu_slice_t rsrc = body;
  bool official_envelope = false;
  femu_json_val_t jr;
  bool has_jr = false;
  if (firestore_route) {
    femu_fs_json_syntax_status_t bst = femu_fs_json_syntax_parse_rest_body(
        femu_slice_from_cstr(":securityRules"), body, svc->profile.kind == FEMU_PROFILE_STRICT, arena, &jr,
        out_status, out_reason, out_content_type, out_body);
    if (bst == FEMU_FS_JSON_SYNTAX_ERR_OOM) {
      return reply_svc_err(svc, FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (bst != FEMU_FS_JSON_SYNTAX_OK) return true;
    has_jr = true;
  } else {
    has_jr = femu_json_parse(body, arena, &jr) == FEMU_JSON_OK;
  }
  if (firestore_route) {
    /* The Firestore route reads only the official envelope, in the reference's words (`fireemu-adapter-grpc`
     * `rest/mod.rs` `security_rules_route`): `rules.files` must be an array holding one file whose `content` is a
     * string. */
    const femu_json_val_t *jrules =
        jr.kind == FEMU_JSON_OBJECT ? femu_json_object_get(&jr, femu_slice_from_cstr("rules")) : NULL;
    const femu_json_val_t *jfiles = (jrules != NULL && jrules->kind == FEMU_JSON_OBJECT)
                                        ? femu_json_object_get(jrules, femu_slice_from_cstr("files"))
                                        : NULL;
    bool array = jfiles != NULL && jfiles->kind == FEMU_JSON_ARRAY;
    size_t count = array ? jfiles->u.array_val.count : 0U;
    uint32_t issue = femu_fs_rules_file_issue(array, count, count == 1U && jfiles->u.array_val.items[0].kind == FEMU_JSON_OBJECT);
    if (issue == 1U) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                            "rules.files must be an array of {name, content}",
                            out_status, out_reason, out_content_type, out_body);
    }
    if (issue == 2U) {
      char count_message[80];
      (void)snprintf(count_message, sizeof(count_message), "Cloud Firestore takes exactly one rules file, got %zu",
                     jfiles->u.array_val.count);
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", count_message,
                            out_status, out_reason, out_content_type, out_body);
    }
    const femu_json_val_t *jc = issue == 0U
                                    ? femu_json_object_get(&jfiles->u.array_val.items[0],
                                                           femu_slice_from_cstr("content"))
                                    : NULL;
    if (jc == NULL || jc->kind != FEMU_JSON_STRING) {
      return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                            "rules.files[0].content must be the rules source",
                            out_status, out_reason, out_content_type, out_body);
    }
    rsrc = jc->u.str_val;
    official_envelope = true;
  } else if (has_jr && jr.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *jsrc = femu_json_object_get(&jr, femu_slice_from_cstr("source"));
    if (jsrc != NULL && jsrc->kind == FEMU_JSON_STRING) {
      rsrc = jsrc->u.str_val;
    } else {
      const femu_json_val_t *jrules = femu_json_object_get(&jr, femu_slice_from_cstr("rules"));
      if (jrules != NULL && jrules->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jfiles = femu_json_object_get(jrules, femu_slice_from_cstr("files"));
        bool array = jfiles != NULL && jfiles->kind == FEMU_JSON_ARRAY;
        size_t count = array ? jfiles->u.array_val.count : 0U;
        if (femu_fs_rules_file_issue(array, count, count == 1U && jfiles->u.array_val.items[0].kind == FEMU_JSON_OBJECT) != 0U) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files must contain exactly one rules file",
                                out_status, out_reason, out_content_type, out_body);
        }
        const femu_json_val_t *jc =
            femu_json_object_get(&jfiles->u.array_val.items[0], femu_slice_from_cstr("content"));
        if (jc == NULL || jc->kind != FEMU_JSON_STRING) {
          return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT",
                                "rules.files[0].content must be a string",
                                out_status, out_reason, out_content_type, out_body);
        }
        rsrc = jc->u.str_val;
        official_envelope = true;
      }
    }
  }
  femu_cel_report_t report = {0};
  femu_cel_err_t cerr = fs_load_database_rules(svc, project, database, rsrc, false, NULL, NULL, &report);
  uint16_t status = femu_fs_rules_load_outcome(cerr == FEMU_CEL_OK, cerr == FEMU_CEL_ERR_OOM,
                                                !femu_slice_eq(database, femu_slice_from_cstr("(default)")));
  if (status == 429U) {
    return reply_json_err(arena, status, "Too Many Requests", "RESOURCE_EXHAUSTED",
                          "femu_cli holds no more rulesets of named databases", out_status, out_reason,
                          out_content_type, out_body);
  }
  if (status != 200U) {
    const char *message = firestore_route ? "Failed to compile security rules" : "INVALID_ARGUMENT : rules do not parse";
    char positioned[sizeof(report.message) + 64U];
    if (firestore_route && official_envelope && femu_cel_render_report(&report, true, positioned, sizeof(positioned))) {
      message = positioned;
    }
    return reply_json_err(arena, status, "Bad Request", "INVALID_ARGUMENT", message,
                          out_status, out_reason, out_content_type, out_body);
  }
  *out_status = status;
  *out_reason = "OK";
  *out_content_type = "application/json";
  *out_body = femu_slice_from_cstr("{\"status\":\"ok\"}");
  return true;
}

bool femu_services_handle_put_rules(femu_services_t *svc,
                                    femu_slice_t body,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body) {
  return fs_handle_put_rules(svc, femu_slice_from_cstr(""), femu_slice_from_cstr("(default)"), false, body, arena, out_status,
                             out_reason, out_content_type, out_body);
}

bool femu_services_handle_put_database_rules(femu_services_t *svc, femu_slice_t project,
                                             femu_slice_t database,
                                             femu_slice_t body,
                                             femu_arena_t *arena,
                                             uint16_t *out_status,
                                             const char **out_reason,
                                             const char **out_content_type,
                                             femu_slice_t *out_body) {
  return fs_handle_put_rules(svc, project, database, true, body, arena, out_status, out_reason, out_content_type, out_body);
}

typedef enum {
  FEMU_FT_SERVER_VALUE_UNSPECIFIED = 0,
  FEMU_FT_REQUEST_TIME = 1,
  FEMU_FT_INCREMENT = 2,
  FEMU_FT_MAXIMUM = 3,
  FEMU_FT_MINIMUM = 4,
  FEMU_FT_APPEND_MISSING = 5,
  FEMU_FT_REMOVE_ALL = 6
} femu_ft_kind_t;

typedef struct {
  femu_slice_t field_path;
  femu_ft_kind_t kind;
  femu_value_t operand;
} femu_field_transform_t;

_Static_assert(FEMU_CODEC_OK == 0 && FEMU_CODEC_ERR_OOM == 1, "Order key encoding status");
_Static_assert(FEMU_VAL_NULL == 0 && FEMU_VAL_INT64 == 2 && FEMU_VAL_DOUBLE == 3, "Transform operand tags");

/* The array transforms. Elements are equal by their order keys, the canonical `IndexValue` equality (`store.rs:7498-7529`):
 * `Int(1) == Double(1.0)`, `0 == +0.0 == -0.0`, and `Double(NaN) == Double(NaN)`! `out` holds the base and, to append,
 * the operands too. False when out of memory. */
static bool fs_array_transform(bool append, const femu_value_t *base, size_t base_count, const femu_value_t *operands,
                               size_t operand_count, femu_arena_t *arena, femu_value_t *out, size_t *out_count) {
  fs_value_key_t *keys;
  size_t key_count, n = 0U;
  bool oom = false;
  if (!fs_value_keys(operands, operand_count, false, arena, &keys, &key_count)) return false;
  /* The operands of APPEND_MISSING_ELEMENTS that are there already, by their place among the keys and then in the list. */
  bool *present = NULL, *skip = NULL;
  if (append && operand_count > 0U) {
    present = (bool *)femu_arena_alloc(arena, operand_count);
    skip = (bool *)femu_arena_alloc(arena, operand_count);
    if (present == NULL || skip == NULL) return false;
    memset(present, 0, operand_count);
    memset(skip, 0, operand_count);
  }
  for (size_t i = 0U; i < base_count; i++) {
    size_t found = fs_value_keys_find(keys, key_count, &base[i], arena, &oom);
    if (oom) return false;
    if (append && found < key_count) present[found] = true;
    if (femu_fs_array_keeps(append, found < key_count)) out[n++] = base[i];
  }
  if (append) {
    for (size_t k = 0U, first = 0U; k < key_count; k++) {
      if (femu_compare_order_keys(keys[first].key, keys[k].key) != 0) first = k;
      skip[keys[k].index] = !femu_fs_array_appends(k == first, present[first]);
    }
    for (size_t j = 0U; j < operand_count; j++) {
      if (!skip[j]) out[n++] = operands[j];
    }
  }
  *out_count = n;
  return true;
}

enum { FEMU_FS_MAX_FIELD_TRANSFORMS = 500U };
_Static_assert(FEMU_FS_MAX_FIELD_TRANSFORMS == 500U && FEMU_FS_MAX_FIELD_TRANSFORMS <= SIZE_MAX / sizeof(femu_value_t), "Transform result vector");

static bool apply_field_transforms_ast(const femu_field_transform_t *tfs,
                                       size_t cnt,
                                       femu_timestamp_t commit_ts,
                                       femu_value_t *io_merged,
                                       femu_arena_t *arena,
                                       femu_value_t **out_results,
                                       size_t *out_result_count,
                                       bool *out_oom,
                                       const char **out_problem) {
  if (out_oom != NULL) *out_oom = false;
  if (out_results != NULL) *out_results = NULL;
  if (out_result_count != NULL) *out_result_count = 0U;
  uint32_t state = femu_fs_transform_state(cnt);
  if (state == 0U) return true;
  if (state != 1U) return false;

  femu_value_t *results = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (results == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }

  for (size_t t = 0U; t < cnt; t++) {
    const femu_field_transform_t *tf = &tfs[t];
    femu_slice_t segs[32];
    uint8_t segs_scratch[FS_PATH_SCRATCH];
    size_t scnt = 0, pos = 0, used = 0;
    if (!femu_fs_fp_fits(tf->field_path.ptr, tf->field_path.len, FEMU_FS_MAX_PATH_BYTES)) return false;
    while (pos < tf->field_path.len) {
      femu_slice_t part;
      if (!fs_next_field_segment(tf->field_path, &pos, segs_scratch + used, FS_PATH_SCRATCH - used, &part, NULL)) {
        return false;
      }
      if (part.ptr == segs_scratch + used && !femu_fs_bounded_growth(used, part.len, FS_PATH_SCRATCH, &used)) return false;
      if (femu_firestore_validate_field_name(part, false) != FEMU_PATH_OK) {
        if (femu_slice_eq(part, femu_slice_from_cstr("__name__")))
          *out_problem = "field name '__name__' is reserved.";
        return false;
      }
      if (scnt < sizeof(segs) / sizeof(*segs)) segs[scnt] = part;
      ++scnt;
    }
    if (!scnt) return false;
    size_t nesting = femu_fs_transform_depth(scnt, tf->kind == FEMU_FT_APPEND_MISSING || tf->kind == FEMU_FT_REMOVE_ALL);
    if (nesting > FEMU_MAX_NESTING_DEPTH) {
      *out_problem = fs_fail_allocation(4) ? NULL : fs_fmt(arena, "FS-LIMIT-NESTED-MAP-ARRAY-DEPTH: %zu exceeds 20 (Exact)", nesting);
      if (!*out_problem) *out_oom = true;
      return false;
    }

    const femu_value_t *old_v = lookup_field_path(io_merged, tf->field_path);
    memset(&results[t], 0, sizeof(results[t]));

    if (tf->kind == FEMU_FT_REQUEST_TIME) {
      femu_timestamp_t req_ts = commit_ts;
      req_ts.nanos = (int32_t)femu_fs_request_time_nanos((uint32_t)commit_ts.nanos);
      femu_value_t tv = {.kind = FEMU_VAL_TIMESTAMP, .u.timestamp_val = req_ts};
      if (!map_set_path(io_merged, segs, scnt, &tv, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = tv;
    } else if (tf->kind == FEMU_FT_INCREMENT) {
      const femu_value_t *inc_v = &tf->operand;
      uint32_t mode = femu_fs_increment_mode(old_v != NULL ? old_v->kind : FEMU_VAL_NULL, inc_v->kind);
      if (mode == 0U) {
        *out_problem = "Input must be a number.";
        return false;
      }
      femu_value_t res_v = *inc_v;
      if (mode == 2U) {
        res_v.kind = FEMU_VAL_INT64;
        res_v.u.int64_val = FemuTxAggSpec_tx_i64_saturating_add(old_v->u.int64_val, inc_v->u.int64_val);
      } else if (mode == 3U) {
        double a = old_v->kind == FEMU_VAL_INT64 ? (double)old_v->u.int64_val : old_v->u.double_val;
        double b = inc_v->kind == FEMU_VAL_INT64 ? (double)inc_v->u.int64_val : inc_v->u.double_val;
        res_v.kind = FEMU_VAL_DOUBLE;
        res_v.u.double_val = a + b;
      }
      if (!map_set_path(io_merged, segs, scnt, &res_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = res_v;
    } else if (tf->kind == FEMU_FT_MAXIMUM || tf->kind == FEMU_FT_MINIMUM) {
      const femu_value_t *op_v = &tf->operand;
      uint32_t mode = femu_fs_extremum_mode(old_v != NULL ? old_v->kind : FEMU_VAL_NULL, op_v->kind,
                                             fs_val_is_nan(old_v), fs_val_is_nan(op_v));
      if (mode == 0U) {
        *out_problem = "maximum / minimum operand must be numeric";
        return false;
      }
      femu_value_t res_v = *op_v;
      if (mode == 2U) {
        res_v = *old_v;
      } else if (mode == 3U) {
        bool cmp_oom = false;
        int c = fs_cmp_values_checked(old_v, op_v, arena, &cmp_oom);
        if (cmp_oom) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
        uint8_t cmp_tag = c < 0 ? 0U : (c == 0 ? 1U : 2U);
        bool take_op = FemuTxAggSpec_tx_extremum_take_operand(tf->kind == FEMU_FT_MAXIMUM, cmp_tag);
        res_v = take_op ? *op_v : *old_v;
      }
      if (!map_set_path(io_merged, segs, scnt, &res_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      results[t] = res_v;
    } else if (tf->kind == FEMU_FT_APPEND_MISSING || tf->kind == FEMU_FT_REMOVE_ALL) {
      if (tf->operand.kind != FEMU_VAL_ARRAY) return false;
      /* An element is compared, and kept, as it would be stored. */
      femu_value_t operand = tf->operand;
      if (!fs_cut_to_micros(&operand, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      const femu_value_t *base_items =
          (old_v != NULL && old_v->kind == FEMU_VAL_ARRAY) ? old_v->u.array_val.items : NULL;
      size_t base_cnt =
          (old_v != NULL && old_v->kind == FEMU_VAL_ARRAY) ? old_v->u.array_val.count : 0U;
      const femu_value_t *op_items = operand.u.array_val.items;
      size_t op_cnt = operand.u.array_val.count;

      size_t max_out;
      if (!femu_fs_bounded_growth(base_cnt, tf->kind == FEMU_FT_APPEND_MISSING ? op_cnt : 0U,
                                  SIZE_MAX / sizeof(femu_value_t), &max_out)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      femu_value_t *out_items = NULL;
      if (max_out > 0U) {
        out_items = (femu_value_t *)femu_arena_alloc(arena, max_out * sizeof(femu_value_t));
        if (out_items == NULL) {
          if (out_oom != NULL) *out_oom = true;
          return false;
        }
      }
      size_t out_cnt = 0U;

      if (!fs_array_transform(tf->kind == FEMU_FT_APPEND_MISSING, base_items, base_cnt, op_items, op_cnt, arena, out_items,
                              &out_cnt)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }

      femu_value_t arr_v;
      memset(&arr_v, 0, sizeof(arr_v));
      arr_v.kind = FEMU_VAL_ARRAY;
      arr_v.u.array_val.items = out_cnt > 0U ? out_items : NULL;
      arr_v.u.array_val.count = out_cnt;
      if (!map_set_path(io_merged, segs, scnt, &arr_v, arena)) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      /* `write.proto:154,166` / `store.rs:7471`: array transforms ALWAYS return `Value::Null`! */
      results[t].kind = FEMU_VAL_NULL;
    } else {
      return false;
    }
  }

  if (out_results != NULL) *out_results = results;
  if (out_result_count != NULL) *out_result_count = cnt;
  return true;
}

static bool parse_json_array_value_payload(const femu_json_val_t *jav,
                                           femu_arena_t *arena,
                                           femu_value_t *out_arr,
                                           bool *io_oom, const char **problem, fs_json_value_path_t path) {
  if (jav == NULL || jav->kind != FEMU_JSON_OBJECT) return false;
  memset(out_arr, 0, sizeof(*out_arr));
  out_arr->kind = FEMU_VAL_ARRAY;
  const femu_json_val_t *jvals = femu_json_object_get(jav, femu_slice_from_cstr("values"));
  bool array = jvals != NULL && jvals->kind == FEMU_JSON_ARRAY;
  size_t cnt = array ? jvals->u.array_val.count : 0U;
  uint32_t mode = femu_fs_array_payload(jvals != NULL, array, cnt, SIZE_MAX / sizeof(femu_value_t));
  if (mode == 0U) return true;
  if (mode == 2U && io_oom != NULL) *io_oom = true;
  if (mode != 3U) return false;
  femu_value_t *items = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
  if (items == NULL) {
    if (io_oom != NULL) *io_oom = true;
    return false;
  }
  for (size_t i = 0U; i < cnt; i++) {
    if (!json_to_value_depth(&jvals->u.array_val.items[i], arena, 0U, &items[i], io_oom, false)) {
      path.index = i;
      if (!*io_oom) *problem = fs_json_value_problem_ex(&jvals->u.array_val.items[i], &path, arena, NULL, NULL);
      return false;
    }
  }
  out_arr->u.array_val.items = items;
  out_arr->u.array_val.count = cnt;
  return true;
}

static bool parse_doc_fields_object(const femu_json_val_t *root,
                                    femu_arena_t *arena,
                                    femu_value_t *out_fields_map,
                                    bool *out_is_legacy_raw,
                                    bool *out_oom,
                                    bool validate_root_names,
                                    const char **create_problem) {
  memset(out_fields_map, 0, sizeof(*out_fields_map));
  out_fields_map->kind = FEMU_VAL_MAP;
  const femu_json_val_t *jf = femu_json_object_get(root, femu_slice_from_cstr("fields"));
  bool name = jf == NULL && root->u.object_val.count == 1U && femu_json_object_get(root, femu_slice_from_cstr("name")) != NULL;
  uint32_t encoding = femu_fs_document_encoding(jf != NULL, jf != NULL && jf->kind == FEMU_JSON_OBJECT, root->u.object_val.count, name);
  if (encoding == 0U) return true;
  if (encoding == 2U) return false;
  if (encoding == 1U) {
    size_t cnt = jf->u.object_val.count;
    uint32_t extent = femu_fs_parallel_extent(cnt, SIZE_MAX / sizeof(femu_map_entry_t), SIZE_MAX / sizeof(femu_value_t));
    if (extent == 0U) return true;
    if (extent == 2U) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) {
      if (out_oom != NULL) *out_oom = true;
      return false;
    }
    for (size_t i = 0U; i < cnt; i++) {
      femu_slice_t k = jf->u.object_val.members[i].key;
      if ((validate_root_names && femu_firestore_validate_field_name(k, false) != FEMU_PATH_OK) ||
          !json_to_value_depth(jf->u.object_val.members[i].value, arena, 0U, &vs[i], out_oom, false)) {
        if (create_problem && !*out_oom)
          *create_problem = fs_document_value_problem(jf, NULL, arena, out_oom, NULL);
        return false;
      }
      ents[i].key = femu_svc_arena_dup(arena, k);
      if (ents[i].key.ptr == NULL) {
        if (out_oom != NULL) *out_oom = true;
        return false;
      }
      ents[i].value = &vs[i];
    }
    out_fields_map->u.map_val.entries = ents;
    out_fields_map->u.map_val.count = cnt;
    return true;
  }
  /* Retain support for a legacy flat JSON document. */
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = true;
  return plain_json_to_fs_value_ex(root, arena, out_fields_map, out_oom);
}

static bool parse_doc_fields_value_ex(const femu_json_val_t *jroot,
                                      bool empty_body,
                                      femu_arena_t *arena,
                                      femu_value_t *out_fields_map,
                                      bool *out_is_legacy_raw,
                                      bool *out_oom,
                                      const char **create_problem) {
  if (out_oom != NULL) *out_oom = false;
  if (out_is_legacy_raw != NULL) *out_is_legacy_raw = false;
  uint32_t body = femu_fs_document_body(empty_body, !empty_body && jroot != NULL && jroot->kind == FEMU_JSON_OBJECT);
  if (body == 1U) {
    *out_fields_map = (femu_value_t){.kind = FEMU_VAL_MAP};
    return true;
  }
  if (body == 0U) return false;
  return parse_doc_fields_object(jroot, arena, out_fields_map, out_is_legacy_raw, out_oom, true, create_problem);
}

typedef struct {
  const femu_slice_t *keys;
  const femu_slice_t *vals;
  size_t count;
} fs_query_parameters_t;

#include "femu_fs_listing_names.h"
#include "femu_fs_batch_rules.h"

#define FS_GOOGLE_SYSTEM_QPARAMS \
    "requestOptions.requestTags\0request_options.request_tags\0$.xgafv\0$alt\0access_token\0alt\0callback\0" \
    "fields\0key\0oauth_token\0prettyPrint\0quotaUser\0uploadType\0upload_protocol"

static const uint8_t kFsPatchNames[] =
    "updateMask.fieldPaths\0update_mask.field_paths\0updateMask.field_paths\0update_mask.fieldPaths\0"
    "mask.fieldPaths\0mask.field_paths\0"
    "currentDocument.exists\0current_document.exists\0"
    "currentDocument.updateTime\0current_document.update_time\0"
    "currentDocument.update_time\0current_document.updateTime\0" FS_GOOGLE_SYSTEM_QPARAMS;

static bool extract_query_mask_entries(femu_services_t *svc,
                                       const fs_query_parameters_t *qp,
                                       const char *mask_key,
                                       const char *mask_alias,
                                       femu_arena_t *arena,
                                       femu_fs_mask_t *out_mask,
                                       femu_fs_precond_t *out_precond,
                                       bool write, femu_slice_t *doc_id,
                                       bool check_patch_known) {
  memset(out_mask, 0, sizeof(*out_mask));
  if (out_precond) memset(out_precond, 0, sizeof(*out_precond));
  if (check_patch_known) {
    const femu_slice_t *unknown = NULL;
    for (size_t i = 0U; i < qp->count; i++) {
      const femu_slice_t *key = &qp->keys[i];
      bool known = key->len != 0U && fs_list_known_parameter(key->ptr, key->len,
                                                             kFsPatchNames, sizeof(kFsPatchNames));
      int cmp = !known && unknown ? femu_slice_cmp(*key, *unknown) : 0;
      if (femu_fs_request_first_unknown(known, unknown != NULL, cmp)) unknown = key;
    }
    if (unknown != NULL) {
      svc_buf_t message;
      sbuf_init(&message, arena, 128U);
      fs_google_problem(&message, FEMU_GOOGLE_QUERY, NULL, NULL, FEMU_GOOGLE_BOUNDED, *unknown);
      femu_slice_t msg = femu_slice_from_cstr("Unknown query parameter.");
      if (sbuf_put_byte(&message, 0) && sbuf_finish_arena(&message, &msg) && msg.len > 1U)
        (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, (const char *)msg.ptr);
      else
        (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Unknown query parameter.");
      return false;
    }
  }
  bool found_id = false;
  femu_slice_t small_paths[32];
  femu_slice_t *paths = small_paths;
  if (qp->count > sizeof(small_paths) / sizeof(small_paths[0])) {
    paths = femu_arena_calloc(arena, qp->count, sizeof(*paths));
    if (paths == NULL) return false;
  }
  size_t mcnt = 0U;
  for (size_t i = 0U; i < qp->count; i++) {
    femu_slice_t name = qp->keys[i];
    bool mask = femu_slice_eq(name, femu_slice_from_cstr(mask_key));
    bool exists = femu_slice_eq(name, femu_slice_from_cstr("currentDocument.exists"));
    bool time = femu_slice_eq(name, femu_slice_from_cstr("currentDocument.updateTime"));
    if (write) {
      exists |= femu_slice_eq(name, femu_slice_from_cstr("current_document.exists"));
      time |= femu_slice_eq(name, femu_slice_from_cstr("current_document.update_time")) ||
              femu_slice_eq(name, femu_slice_from_cstr("currentDocument.update_time")) ||
              femu_slice_eq(name, femu_slice_from_cstr("current_document.updateTime"));
      if (doc_id && !found_id &&
          (femu_slice_eq(name, femu_slice_from_cstr("documentId")) ||
           femu_slice_eq(name, femu_slice_from_cstr("document_id")))) {
        if (qp->vals[i].len > 0U && !femu_fs_doc_id_segment_ok(qp->vals[i].ptr, qp->vals[i].len)) {
          (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid document ID.");
          return false;
        }
        *doc_id = qp->vals[i];
        found_id = true;
        continue;
      }
    }
    uint32_t key = femu_fs_mask_target(mask, out_precond && exists, out_precond && time,
                                       out_precond && out_precond->has_exists,
                                       out_precond && out_precond->has_update_time);
    if (key == 4U) return false;
    if (key == 1U) {
      if (!femu_fs_bounded_growth(mcnt, 1U, qp->count, &mcnt)) return false;
      paths[mcnt - 1U] = qp->vals[i];
    } else if (key == 2U) {
      if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("true"))) {
        out_precond->exists = true;
      } else if (femu_slice_eq(qp->vals[i], femu_slice_from_cstr("false"))) {
        out_precond->exists = false;
      } else {
        return false;
      }
      out_precond->has_exists = true;
    } else if (key == 3U) {
      femu_i128_t inst;
      if (femu_parse_rfc3339(qp->vals[i], &inst, NULL) != FEMU_CLOCK_OK) return false;
      out_precond->has_update_time = true;
      out_precond->update_time = femu_services_i128_to_ts(inst);
    }
  }
  /* Strict alias is a separate repeated group, following the canonical group. */
  if (mask_alias != NULL) {
    femu_slice_t alias = femu_slice_from_cstr(mask_alias);
    bool mixed_update = write && mask_key[0] == 'u';
    for (size_t i = 0U; i < qp->count; i++) {
      if (femu_slice_eq(qp->keys[i], alias) ||
          (mixed_update && (femu_slice_eq(qp->keys[i], femu_slice_from_cstr("updateMask.field_paths")) ||
                            femu_slice_eq(qp->keys[i], femu_slice_from_cstr("update_mask.fieldPaths"))))) {
        if (!femu_fs_bounded_growth(mcnt, 1U, qp->count, &mcnt)) return false;
        paths[mcnt - 1U] = qp->vals[i];
      }
    }
  }
  if (mcnt > 0U && paths == small_paths) {
    paths = femu_arena_alloc(arena, mcnt * sizeof(*paths));
    if (paths == NULL) return false;
    memcpy(paths, small_paths, mcnt * sizeof(*paths));
  }
  if (mcnt > 0U) out_mask->field_paths = paths;
  out_mask->count = mcnt;
  return true;
}

static const char kFsPayloadInvalid[] = "Payload isn't valid for request.";

static const femu_json_val_t *fs_json_nonnull_field(const femu_json_val_t *obj, const char *key) {
  const femu_json_val_t *field = femu_json_object_get(obj, femu_slice_from_cstr(key));
  return field != NULL && field->kind != FEMU_JSON_NULL ? field : NULL;
}

static bool fs_json_keys_within(const femu_json_val_t *obj, const char *const *allowed, size_t allowed_cnt);

static bool parse_json_precond(const femu_json_val_t *jcd, femu_fs_precond_t *out_pc, const char **out_problem) {
  static const char *const keys[] = {"exists", "updateTime"};
  if (jcd->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(jcd, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  const femu_json_val_t *exists = fs_json_nonnull_field(jcd, "exists");
  const femu_json_val_t *update_time = fs_json_nonnull_field(jcd, "updateTime");
  uint32_t which = femu_fs_precondition_case(exists != NULL, exists != NULL && exists->kind == FEMU_JSON_BOOL,
                                              update_time != NULL, update_time != NULL && update_time->kind == FEMU_JSON_STRING);
  if (which == 1U) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  if (which == 2U) {
    *out_problem = "currentDocument.exists must be a boolean";
    return false;
  }
  if (which == 3U) return false;
  if (which == 4U) {
    out_pc->has_exists = true;
    out_pc->exists = exists->u.bool_val;
  } else if (which == 5U) {
    femu_i128_t ui;
    if (femu_parse_rfc3339(update_time->u.str_val, &ui, NULL) != FEMU_CLOCK_OK) return false;
    out_pc->has_update_time = true;
    out_pc->update_time = femu_services_i128_to_ts(ui);
  }
  return true;
}

static bool reply_svc_err_stream(const femu_services_t *svc,
                                 femu_svc_err_t err,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_ct,
                                 femu_slice_t *out_body) {
  femu_slice_t inner = femu_slice_from_cstr("");
  (void)reply_svc_err(svc, err, arena, out_status, out_reason, out_ct, &inner);
  size_t total = (size_t)femu_fs_response_span(inner.len, 3U, SIZE_MAX);
  uint8_t *wrapped = total == 0U ? NULL : (uint8_t *)femu_arena_alloc(arena, total);
  if (wrapped == NULL) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_ct = "application/json";
    *out_body = femu_slice_from_cstr(
        "[{\"error\":{\"code\":500,\"message\":\"Out of memory\",\"status\":\"INTERNAL\"}}]");
    return true;
  }
  wrapped[0] = '[';
  if (inner.len > 0U) memcpy(wrapped + 1U, inner.ptr, inner.len);
  wrapped[1U + inner.len] = ']';
  wrapped[2U + inner.len] = '\0';
  *out_body = femu_slice_from_bytes(wrapped, inner.len + 2U);
  return true;
}

/* --- MVCC Transaction Manager & Shared Atomic Write Batch Engine --- */

_Static_assert(FEMU_TX_TOKEN_BYTES == 32U && FEMU_TX_LIFETIME_SECS == 270LL && FEMU_TX_IDLE_SECS == 60LL, "Transaction token and time limits");
_Static_assert(FEMU_TX_SLOT_FREE == 0 && FEMU_TX_SLOT_ACTIVE_RW == 1 && FEMU_TX_SLOT_ACTIVE_RO == 2 &&
               FEMU_TX_SLOT_ROLLED_BACK == 3 && FEMU_TX_SLOT_TERMINATED == 4, "Transaction states");
_Static_assert(FEMU_VAL_STRING == 5 && FEMU_VAL_BYTES == 6 && FEMU_VAL_REFERENCE == 7 && FEMU_VAL_ARRAY == 9 &&
               FEMU_VAL_VECTOR == 10 && FEMU_VAL_MAP == 11, "Value clone tags");
_Static_assert(FEMU_FILTER_FIELD == 0 && FEMU_FILTER_AND == 2 && FEMU_FILTER_OR == 3, "Filter clone tags");
_Static_assert(FEMU_CRYPTO_OK == 0 && FEMU_CRYPTO_ERR_OOM == 1, "Transaction decode status");
_Static_assert(sizeof(((femu_services_t *)0)->rolled_back_ids) / sizeof(uint64_t) == 256U, "Rollback history capacity");
_Static_assert(sizeof(((femu_tx_query_rec_t *)0)->req_fields) / sizeof(femu_slice_t) == 5U, "Required query fields");

/* An instant as Firestore writes it: whole microseconds, as a read time in a request must be. */
femu_i128_t femu_fs_micros_instant(femu_i128_t at) {
  femu_timestamp_t ts = femu_services_i128_to_ts(at);
  return femu_i128_from_sec_nanos(ts.seconds, femu_svc_align_micros(ts.nanos));
}

/* When a read of the timeline happens: `now` in whole microseconds, but never before the last commit. The clock is cut
 * first, so that a commit within the same microsecond is still seen. */
static femu_i128_t fs_timeline_read_instant(femu_fs_timeline_t *item, femu_i128_t now) {
  bool committed = item != NULL && item->has_commit;
  femu_i128_t aligned = femu_fs_micros_instant(now);
  if (!item) return aligned;
  aligned = fs_timeline_now(true, item->floor_ns, aligned);
  femu_i128_t read = fs_timeline_now(committed, committed ? item->commit_ns : aligned, aligned);
  item->high_ns = fs_timeline_now(true, item->high_ns, read);
  return read;
}

static femu_i128_t eff_firestore_now(femu_services_t *svc, femu_slice_t proj, femu_slice_t db, femu_i128_t now) {
  return fs_timeline_read_instant(fs_timeline_get(svc, proj, db), now);
}

static femu_svc_err_t lookup_read_time_snapshot(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree,
                                                femu_i128_t *out_commit_ns) {
  const femu_fs_timeline_t *item = fs_timeline_lookup(svc, proj, db);
  bool committed = item != NULL && item->has_commit;
  uint32_t source = femu_fs_history_source(committed, committed ? femu_i128_cmp(req_read_ns, item->commit_ns) : 0);
  if (source != 2U) {
    *out_tree = svc->firestore_store;
    if (out_commit_ns != NULL) *out_commit_ns = source == 0U ? femu_i128_from_i64(0) : item->commit_ns;
    return FEMU_SVC_OK;
  }
  const femu_tx_history_entry_t *best = NULL;
  if (item->history != NULL) {
    for (size_t i = 0U; i < item->history_count; i++) {
      const femu_tx_history_entry_t *entry = HISTORY_AT(item, i);
      int32_t order = entry->valid ? femu_i128_cmp(entry->commit_ns, req_read_ns) : 0;
      int32_t newer = entry->valid && order <= 0 && best != NULL ? femu_i128_cmp(entry->commit_ns, best->commit_ns) : 0;
      if (femu_fs_history_better(entry->valid, order, best != NULL, newer)) {
        best = entry;
      }
    }
  }
  if (best == NULL) {
    svc->fs_err_detail = "The requested 'read_time' is no longer retained by this database.";
    svc->fs_err_detail_code = FEMU_SVC_ERR_FAILED_PRECONDITION;
    return FEMU_SVC_ERR_FAILED_PRECONDITION;
  }
  svc->history_read_view = HISTORY_VIEW(best);
  *out_tree = &svc->history_read_view;
  if (out_commit_ns != NULL) *out_commit_ns = best->commit_ns;
  return FEMU_SVC_OK;
}

static femu_svc_err_t lookup_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                           femu_i128_t req_read_ns, const femu_cow_btree_t **out_tree) {
  return lookup_read_time_snapshot(svc, proj, db, req_read_ns, out_tree, NULL);
}

/* The REST and gRPC selectors share the precision, creation and retention limits. */
static femu_svc_err_t fs_check_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns) {
  switch (femu_grpc_read_nanos_class(stamp.nanos)) {
    case 1U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "read_time: nanos out of range");
    case 2U: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "timestamp cannot have more than microseconds precision");
    default: break;
  }
  femu_i128_t at = femu_i128_from_sec_nanos(stamp.seconds, stamp.nanos);
  int32_t current = femu_i128_cmp(at, eff_firestore_now(svc, proj, db, now));
  bool has_created = svc->has_grpc_fs_created_ns || svc->has_fs_created_ns;
  /* The first request's instant is compared as an answer shows it: its own read time is not before it. */
  int32_t creation = has_created
                         ? femu_i128_cmp(at, femu_fs_micros_instant(svc->has_grpc_fs_created_ns ? svc->grpc_fs_created_ns : svc->fs_created_ns))
                         : 0;
  femu_i128_t oldest;
  bool retained = femu_i128_checked_sub(now, femu_i128_from_sec_nanos(3600, 0U), &oldest);
  bool exact = svc->fs_created_configured || svc->profile.production_exact;
  uint32_t error = femu_fs_read_window(current, has_created, exact, creation, retained, retained ? femu_i128_cmp(at, oldest) : 0);
  if (error == 1U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be in the future.");
  }
  if (error == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "The requested 'read_time' cannot be before database creation time.");
  }
  if (error == 3U) {
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, "The requested 'read_time' is too old.");
  }
  *out_ns = at;
  return FEMU_SVC_OK;
}

static femu_svc_err_t resolve_timestamp_read_time(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_timestamp_t stamp, femu_i128_t now, femu_i128_t *out_ns,
                                             const femu_cow_btree_t **out_tree) {
  femu_svc_err_t error = fs_check_read_time(svc, proj, db, stamp, now, out_ns);
  if (error != FEMU_SVC_OK) return error;
  return lookup_read_time_tree(svc, proj, db, *out_ns, out_tree);
}

static femu_svc_err_t resolve_read_time_tree(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                             femu_i128_t req_read_ns, femu_i128_t now,
                                             const femu_cow_btree_t **out_tree) {
  femu_i128_t at;
  return resolve_timestamp_read_time(svc, proj, db, femu_services_i128_to_ts(req_read_ns), now, &at, out_tree);
}

static uint64_t tx_compute_db_hash64(femu_slice_t proj, femu_slice_t db) {
  uint8_t hdr[8];
  femu_tx_pack_u64_be(hdr, femu_fs_database_frame((uint32_t)proj.len, (uint32_t)db.len));
  size_t offset, tot;
  if (!femu_fs_bounded_growth(sizeof(hdr), proj.len, SIZE_MAX, &offset) ||
      !femu_fs_bounded_growth(offset, db.len, SIZE_MAX, &tot)) return 0ULL;
  uint8_t stack_buf[256];
  uint8_t *buf = tot <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(tot);
  if (buf == NULL) return 0ULL;
  memcpy(buf, hdr, 8U);
  if (proj.len > 0U) memcpy(buf + 8U, proj.ptr, proj.len);
  if (db.len > 0U) memcpy(buf + offset, db.ptr, db.len);
  uint8_t dig[32];
  femu_sha256(femu_slice_from_bytes(buf, tot), dig);
  if (buf != stack_buf) free(buf);
  return femu_tx_unpack_u64_be(dig);
}

static uint64_t tx_project_hash(femu_slice_t project) {
  uint8_t digest[32];
  femu_sha256(project, digest);
  return femu_tx_unpack_u64_be(digest);
}

static void tx_mint_token(const femu_services_t *svc,
                          uint64_t generation,
                          uint64_t tx_id,
                          uint64_t db_hash64,
                          uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  femu_tx_pack_u64_be(out_tok, tx_id);
  femu_tx_pack_u64_be(out_tok + 8U, db_hash64);
  femu_tx_pack_u64_be(out_tok + 16U, generation);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(out_tok, 24U), mac);
  memcpy(out_tok + 24U, mac, 8U);
}

static femu_tx_entry_t *tx_find_slot(femu_services_t *svc, uint64_t tx_id) {
  size_t hint = svc->tx_hints[femu_tx_hint(tx_id)];
  if (hint < svc->tx_capacity && femu_fs_tx_slot_matches(svc->txs[hint].state, svc->txs[hint].tx_id, tx_id))
    return &svc->txs[hint];
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    if (femu_fs_tx_slot_matches(svc->txs[i].state, svc->txs[i].tx_id, tx_id)) {
      return &svc->txs[i];
    }
  }
  return NULL;
}

static femu_svc_err_t tx_verify_token_header(femu_services_t *svc,
                                             femu_slice_t proj,
                                             femu_slice_t db,
                                             femu_slice_t tok,
                                             uint64_t *out_tx_id,
                                             const femu_i128_t *now) {
  if (!femu_fs_tx_token_kind(tok.len, tok.ptr != NULL)) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(tok.ptr, 24U), mac);
  if (!femu_ct_slice_eq(femu_slice_from_bytes(tok.ptr + 24U, 8U), femu_slice_from_bytes(mac, 8U))) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
  }
  uint64_t tx_id = femu_tx_unpack_u64_be(tok.ptr);
  uint64_t tok_dbh = femu_tx_unpack_u64_be(tok.ptr + 8U);
  uint64_t tok_inc = femu_tx_unpack_u64_be(tok.ptr + 16U);
  uint64_t exp_dbh = tx_compute_db_hash64(proj, db);
  bool current = tx_id != 0ULL && tok_dbh == exp_dbh && femu_tx_incarnation_matches(tok_inc, fs_database_generation(svc, proj, db));
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    femu_tx_entry_t *entry = tx_find_slot(svc, tx_id);
    if (entry && now && femu_fs_deadline_reached(*now, entry->created_ns, 300000000000ULL))
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    if (tok_dbh != exp_dbh) {
      if (entry && entry->project_hash64 == tx_project_hash(proj))
        return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    }
  }
  uint32_t status = femu_fs_tx_identity(tx_id, tok_dbh, exp_dbh, current);
  if (status != FEMU_SVC_OK) return (femu_svc_err_t)status;
  *out_tx_id = tx_id;
  return FEMU_SVC_OK;
}

/* GetDocument and ListDocuments verify a token before opening the database. An absent database
 * cannot supply a matching live transaction, so there is no transaction to touch on this path. */
static femu_svc_err_t tx_refuse_missing_database_read(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                                     femu_slice_t tok) {
  if (tok.len == 0U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "missing transaction");
  uint64_t tx_id;
  femu_svc_err_t err = tx_verify_token_header(svc, proj, db, tok, &tx_id, NULL);
  if (err == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_record_error(svc, err, "Invalid transaction.");
  return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
}

static bool clone_value_to_arena(const femu_value_t *src, femu_arena_t *dst_arena, femu_value_t *out) {
  *out = *src;
  uint32_t kind = femu_fs_clone_kind(src->kind);
  if (kind == 1U) {
    out->u.slice_val = femu_svc_arena_dup(dst_arena, src->u.slice_val);
    return src->u.slice_val.len == 0U || out->u.slice_val.ptr != NULL;
  }
  if (kind == 2U) {
    size_t cnt = src->u.vector_val.count;
    uint32_t copy = femu_fs_clone_count(true, cnt, SIZE_MAX / sizeof(double));
    if (copy != 1U) return copy == 0U;
    double *dims = (double *)femu_arena_alloc(dst_arena, cnt * sizeof(double));
    if (dims == NULL) return false;
    memcpy(dims, src->u.vector_val.dims, cnt * sizeof(double));
    out->u.vector_val.dims = dims;
    return true;
  }
  if (kind == 3U) {
    size_t cnt = src->u.array_val.count;
    uint32_t copy = femu_fs_clone_count(true, cnt, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 0U) {
      out->u.array_val.items = NULL;
      return true;
    }
    femu_value_t *items = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (items == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      if (!clone_value_to_arena(&src->u.array_val.items[i], dst_arena, &items[i])) return false;
    }
    out->u.array_val.items = items;
    return true;
  }
  if (kind == 4U) {
    size_t cnt = src->u.map_val.count;
    uint32_t copy = femu_fs_parallel_extent(cnt, SIZE_MAX / sizeof(femu_map_entry_t), SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 0U) {
      out->u.map_val.entries = NULL;
      return true;
    }
    femu_map_entry_t *ents = (femu_map_entry_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_map_entry_t));
    femu_value_t *vs = (femu_value_t *)femu_arena_alloc(dst_arena, cnt * sizeof(femu_value_t));
    if (ents == NULL || vs == NULL) return false;
    for (size_t i = 0U; i < cnt; i++) {
      ents[i].key = femu_svc_arena_dup(dst_arena, src->u.map_val.entries[i].key);
      if (src->u.map_val.entries[i].key.len > 0U && ents[i].key.ptr == NULL) return false;
      if (!clone_value_to_arena(src->u.map_val.entries[i].value, dst_arena, &vs[i])) return false;
      ents[i].value = &vs[i];
    }
    out->u.map_val.entries = ents;
    return true;
  }
  return true;
}

static bool clone_filter_to_arena(const femu_query_filter_t *src,
                                  femu_arena_t *dst_arena,
                                  femu_query_filter_t *out) {
  *out = *src;
  if (src->field_path.len > 0U) {
    out->field_path = femu_svc_arena_dup(dst_arena, src->field_path);
    if (out->field_path.ptr == NULL) return false;
  }
  bool composite = src->kind == FEMU_FILTER_AND || src->kind == FEMU_FILTER_OR;
  uint32_t kind = femu_fs_filter_clone(src->kind, composite ? src->sub_count : 0U, SIZE_MAX / sizeof(femu_query_filter_t));
  if (kind == 1U) return clone_value_to_arena(&src->value, dst_arena, &out->value);
  if (kind == 4U) return false;
  if (kind == 2U) {
    out->subfilters = NULL;
  } else if (kind == 3U) {
    femu_query_filter_t *subs = (femu_query_filter_t *)femu_arena_alloc(dst_arena, src->sub_count * sizeof(femu_query_filter_t));
    if (subs == NULL) return false;
    for (size_t i = 0U; i < src->sub_count; i++) {
      if (!clone_filter_to_arena(&src->subfilters[i], dst_arena, &subs[i])) return false;
    }
    out->subfilters = subs;
  }
  return true;
}

static bool clone_structured_query_to_arena(const femu_structured_query_t *src,
                                            femu_arena_t *dst_arena,
                                            femu_structured_query_t *out) {
  memset(out, 0, sizeof(*out));
  if (src->parent_doc.len > 0U) {
    out->parent_doc = femu_svc_arena_dup(dst_arena, src->parent_doc);
    if (out->parent_doc.ptr == NULL) return false;
  }
  if (src->collection_id.len > 0U) {
    out->collection_id = femu_svc_arena_dup(dst_arena, src->collection_id);
    if (out->collection_id.ptr == NULL) return false;
  }
  out->all_descendants = src->all_descendants;
  if (src->where != NULL) {
    femu_query_filter_t *wf =
        (femu_query_filter_t *)femu_arena_alloc(dst_arena, sizeof(femu_query_filter_t));
    if (wf == NULL || !clone_filter_to_arena(src->where, dst_arena, wf)) return false;
    out->where = wf;
  }
  uint32_t orders = femu_fs_clone_count(true, src->order_count, SIZE_MAX / sizeof(femu_query_order_t));
  if (orders == 2U) return false;
  if (orders == 1U) {
    femu_query_order_t *ords = (femu_query_order_t *)femu_arena_alloc(
        dst_arena, src->order_count * sizeof(femu_query_order_t));
    if (ords == NULL) return false;
    for (size_t i = 0U; i < src->order_count; i++) {
      ords[i].descending = src->order_by[i].descending;
      ords[i].field_path = femu_svc_arena_dup(dst_arena, src->order_by[i].field_path);
      if (src->order_by[i].field_path.len > 0U && ords[i].field_path.ptr == NULL) return false;
    }
    out->order_by = ords;
    out->order_count = src->order_count;
    out->fields_after_key = src->fields_after_key;
  }
  if (src->start_at.present) {
    out->start_at.present = true;
    out->start_at.before = src->start_at.before;
    out->start_at.value_count = src->start_at.value_count;
    uint32_t copy = femu_fs_clone_count(true, src->start_at.value_count, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 1U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->start_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->start_at.value_count; i++) {
        if (!clone_value_to_arena(&src->start_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->start_at.values = vs;
    }
  }
  if (src->end_at.present) {
    out->end_at.present = true;
    out->end_at.before = src->end_at.before;
    out->end_at.value_count = src->end_at.value_count;
    uint32_t copy = femu_fs_clone_count(true, src->end_at.value_count, SIZE_MAX / sizeof(femu_value_t));
    if (copy == 2U) return false;
    if (copy == 1U) {
      femu_value_t *vs = (femu_value_t *)femu_arena_alloc(
          dst_arena, src->end_at.value_count * sizeof(femu_value_t));
      if (vs == NULL) return false;
      for (size_t i = 0U; i < src->end_at.value_count; i++) {
        if (!clone_value_to_arena(&src->end_at.values[i], dst_arena, &vs[i])) return false;
      }
      out->end_at.values = vs;
    }
  }
  out->offset = src->offset;
  out->select_present = src->select_present;
  out->has_limit = src->has_limit;
  out->limit = src->limit;
  if (src->find_nearest.present) {
    out->find_nearest = src->find_nearest;
    out->find_nearest.vector_field = femu_svc_arena_dup(dst_arena, src->find_nearest.vector_field);
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] femu_svc_arena_dup gives NULL only when out of memory, so the length test matters only then
    if (src->find_nearest.vector_field.len > 0U && out->find_nearest.vector_field.ptr == NULL) {
      return false;
    }
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the commit digest hashes the stored bytes of the documents selected; the distance field's name is not in it
    if (src->find_nearest.distance_result_field.len > 0U) {
      out->find_nearest.distance_result_field =
          femu_svc_arena_dup(dst_arena, src->find_nearest.distance_result_field);
      if (out->find_nearest.distance_result_field.ptr == NULL) return false;
    }
    // tmt:ignore[comparison-boundary] a query vector is never empty here (validate_find_nearest_clause refuses it)
    uint32_t copy = femu_fs_clone_count(true, src->find_nearest.query_dim_count, SIZE_MAX / sizeof(double));
    if (copy == 2U) return false;
    if (copy == 1U) {
      double *qd = (double *)femu_arena_alloc(
          dst_arena, src->find_nearest.query_dim_count * sizeof(double));
      if (qd == NULL) return false;
      memcpy(qd, src->find_nearest.query_dims, src->find_nearest.query_dim_count * sizeof(double));
      out->find_nearest.query_dims = qd;
    }
  }
  return true;
}

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  bool nested_only; /* keep only ids that have something below them */
  femu_slice_t *ids;
  size_t count;
  size_t cap;
  bool oom;
} fs_child_scan_t;

static bool fs_scan_children(const femu_cow_btree_t *tree,
                             femu_slice_t proj,
                             femu_slice_t db,
                             femu_slice_t rel,
                             bool nested_only,
                             femu_arena_t *arena,
                             fs_child_scan_t *out,
                             femu_slice_t *out_prefix);

static femu_svc_err_t compute_query_tree_digest(femu_services_t *svc,
                                                femu_slice_t proj,
                                                femu_slice_t db,
                                                const femu_structured_query_t *sq,
                                                const femu_slice_t *req_fields,
                                                size_t req_field_cnt,
                                                const femu_cow_btree_t *tree,
                                                femu_i128_t now,
                                                femu_arena_t *scratch_arena,
                                                femu_slice_t missing_collection, uint8_t out_digest[32]) {
  femu_fs_doc_t *docs = NULL;
  size_t dcnt = 0U;
  femu_svc_err_t qerr = fs_consume_query(
      svc, proj, db, sq, tree, false, NULL, true, now, scratch_arena, &docs, &dcnt, NULL, false, 0U, true, false, NULL);
  if (qerr != FEMU_SVC_OK) {
    return qerr;
  }
  size_t kept = 0U;
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (all_req) kept++;
  }
  svc_buf_t hb;
  sbuf_init(&hb, scratch_arena, 256U);
  uint8_t be8[8];
  femu_tx_pack_u64_be(be8, (uint64_t)kept);
  (void)sbuf_put(&hb, be8, 8U);
  for (size_t i = 0U; i < dcnt; i++) {
    bool all_req = true;
    for (size_t r = 0U; r < req_field_cnt; r++) {
      if (lookup_field_path(&docs[i].fields_map, req_fields[r]) == NULL) {
        all_req = false;
        break;
      }
    }
    if (!all_req) continue;
    femu_tx_pack_u64_be(be8, (uint64_t)docs[i].name.len);
    (void)sbuf_put(&hb, be8, 8U);
    (void)sbuf_put(&hb, docs[i].name.ptr, docs[i].name.len);
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    (void)femu_btree_get(tree, docs[i].name, &raw);
    femu_tx_pack_u64_be(be8, (uint64_t)raw.len);
    (void)sbuf_put(&hb, be8, 8U);
    if (raw.len > 0U) (void)sbuf_put(&hb, raw.ptr, raw.len);
  }
  if (missing_collection.len) {
    fs_child_scan_t parents;
    femu_slice_t prefix;
    if (!fs_scan_children(tree, proj, db, missing_collection, true, scratch_arena, &parents, &prefix)) {
      sbuf_free(&hb);
      return FEMU_SVC_ERR_OOM;
    }
    /* Existing parents already contribute their full document above. */
    for (size_t i = 0U; i < parents.count; ++i) {
      svc_buf_t name;
      sbuf_init(&name, scratch_arena, 128U);
      (void)sbuf_put(&name, prefix.ptr, prefix.len);
      (void)sbuf_put(&name, parents.ids[i].ptr, parents.ids[i].len);
      femu_slice_t full, raw;
      if (!sbuf_finish_arena(&name, &full)) {
        free(parents.ids);
        sbuf_free(&hb);
        return FEMU_SVC_ERR_OOM;
      }
      if (femu_btree_get(tree, full, &raw)) continue;
      femu_tx_pack_u64_be(be8, (uint64_t)parents.ids[i].len);
      (void)sbuf_put(&hb, be8, 8U);
      (void)sbuf_put(&hb, parents.ids[i].ptr, parents.ids[i].len);
    }
    free(parents.ids);
  }
  if (hb.oom) {
    sbuf_free(&hb);
    return FEMU_SVC_ERR_OOM;
  }
  femu_sha256(femu_slice_from_bytes(hb.buf, hb.len), out_digest);
  sbuf_free(&hb);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_begin(femu_services_t *svc,
                               bool admin_bypass,
                               bool mode_read_only,
                               femu_slice_t proj,
                               femu_slice_t db,
                               uint32_t concurrency_mode,
                               bool is_read_only,
                               bool has_read_time,
                               femu_i128_t read_time_ns,
                               femu_slice_t retry_tok,
                               femu_i128_t now,
                               uint8_t out_tok[FEMU_TX_TOKEN_BYTES]) {
  /* Production refuses an end user, signed in or not, a read-write transaction with its usual denial whatever the
   * rules say, and opens a read-only one (reference `rules.rs` `check_new_transaction`; the strict profile). */
  if (!femu_fs_tx_access(mode_read_only, admin_bypass, svc->profile.end_user_transactions)) {
    static atomic_flag noted = ATOMIC_FLAG_INIT;
    if (svc->profile.kind == FEMU_PROFILE_STRICT && !atomic_flag_test_and_set(&noted))
      fputs("note: firestore: strict refuses read-write beginTransaction for end users and unauthenticated clients even when rules allow writes. Use a read-only transaction or an Admin SDK.\n", stderr);
    return FEMU_SVC_ERR_PERMISSION_DENIED;
  }
  if (retry_tok.len > 0U) {
    uint64_t retry_id = 0ULL;
    bool issued = tx_verify_token_header(svc, proj, db, retry_tok, &retry_id, &now) == FEMU_SVC_OK;
    femu_tx_entry_t *previous = issued ? tx_find_slot(svc, retry_id) : NULL;
    /* An expired attempt keeps answering as an expired one; the sweep below ends it. */
    bool live = previous && previous->state == FEMU_TX_SLOT_ACTIVE_RW &&
                !tx_entry_is_expired(now, previous->created_ns, previous->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT);
    uint32_t action = femu_fs_retry_action(issued, previous != NULL, previous != NULL && previous->read_only, live);
    if (action == 1U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Invalid transaction.");
    if (action == 2U) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cannot retry a read-only transaction");
    if (action == 3U) {
      tx_slot_release_resources(svc, previous);
      previous->state = FEMU_TX_SLOT_ROLLED_BACK;
      svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, retry_id);
    }
  }

  femu_tx_entry_t *slot = NULL;
  /* Reclaim expired active transactions first, then free/terminal slots */
  for (size_t i = 0U; i < svc->tx_capacity; i++) {
    femu_tx_entry_t *e = &svc->txs[i];
    uint32_t state = femu_fs_tx_slot_kind(e->state);
    if (state == 3U && tx_entry_is_expired(now, e->created_ns, e->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
      e->expired = true;
      tx_slot_release_resources(svc, e);
      e->state = FEMU_TX_SLOT_TERMINATED;
    }
    if (slot == NULL && state == 1U) {
      slot = e;
    }
  }
  if (slot == NULL) {
    for (size_t i = 0U; i < svc->tx_capacity; i++) {
      if (femu_fs_tx_slot_kind(svc->txs[i].state) == 2U) {
        tx_slot_clear(svc, &svc->txs[i]);
        slot = &svc->txs[i];
        break;
      }
    }
  }
  if (slot == NULL && svc->tx_capacity < svc->max_active_tx) {
    size_t next = femu_capacity_next(svc->tx_capacity, svc->max_active_tx);
    if (next > SIZE_MAX / sizeof(*svc->txs)) return FEMU_SVC_ERR_OOM;
    uint64_t *active = realloc(svc->active_rw, next * sizeof(*active));
    if (active == NULL) return FEMU_SVC_ERR_OOM;
    svc->active_rw = active;
    femu_tx_entry_t *grown = (femu_tx_entry_t *)realloc(svc->txs, next * sizeof(*grown));
    if (grown == NULL) return FEMU_SVC_ERR_OOM;
    slot = grown + svc->tx_capacity;
    memset(slot, 0, (next - svc->tx_capacity) * sizeof(*slot));
    svc->txs = grown;
    svc->tx_capacity = next;
  }
  if (slot == NULL) {
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, "too many active transactions");
  }

  const femu_cow_btree_t *ro_src = NULL;
  femu_i128_t ro_ns = eff_firestore_now(svc, proj, db, now);
  uint32_t pin = femu_fs_pin_policy(is_read_only && (has_read_time || svc->profile.kind != FEMU_PROFILE_STRICT), has_read_time);
  if (pin != 0U) {
    if (pin == 2U) {
      femu_svc_err_t rte = resolve_read_time_tree(svc, proj, db, read_time_ns, now, &ro_src);
      if (rte != FEMU_SVC_OK) return rte;
      ro_ns = read_time_ns;
    } else {
      /* Isolation comes from the forked B-tree snapshot (`slot->pinned_tree`); do not advance the commit floor. */
      ro_src = svc->firestore_store;
    }
  }

  const femu_fs_timeline_t *timeline = fs_timeline_get(svc, proj, db);
  if (timeline == NULL) return FEMU_SVC_ERR_OOM;
  tx_slot_clear(svc, slot);
  uint64_t tx_id = svc->next_tx_id++;
  uint64_t db_hash = tx_compute_db_hash64(proj, db);
  slot->state = is_read_only ? FEMU_TX_SLOT_ACTIVE_RO : FEMU_TX_SLOT_ACTIVE_RW;
  slot->read_only = is_read_only;
  slot->optimistic = femu_fs_tx_optimistic(concurrency_mode, femu_fs_admin_optimistic(svc, proj, db));
  slot->tx_id = tx_id;
  size_t index = (size_t)(slot - svc->txs);
  svc->tx_hints[femu_tx_hint(tx_id)] = index;
  if (!is_read_only) {
    slot->active_rw_pos = svc->active_rw_count;
    svc->active_rw_count = femu_tx_append(svc->active_rw, svc->active_rw_count, index);
  }
  slot->db_hash64 = db_hash;
  if (db.len < sizeof(slot->database)) {
    memcpy(slot->database, db.ptr, db.len);
    slot->database[db.len] = 0;
  }
  slot->project_hash64 = tx_project_hash(proj);
  slot->incarnation = timeline->generation;
  slot->created_ns = now;
  slot->last_used_ns = now;
  if (pin != 0U) {
    femu_btree_fork_view(ro_src, &slot->pinned_tree);
    slot->pinned_read_ns = ro_ns;
    slot->snapshot_pinned = true;
  }
  tx_mint_token(svc, slot->incarnation, tx_id, db_hash, out_tok);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_rollback(femu_services_t *svc,
                                  femu_slice_t proj,
                                  femu_slice_t db,
                                  femu_slice_t tok,
                                  femu_i128_t now) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, &now);
  if (ve != FEMU_SVC_OK) return ve;
  if (tx_was_rolled_back(svc->rolled_back_ids, tx_id)) {
    return FEMU_SVC_OK; /* Idempotent rollback even after 64-slot eviction */
  }
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  /* Production accepts rollback after idle expiry until the total lifetime ends. */
  bool idle_only = tx && svc->profile.kind == FEMU_PROFILE_STRICT &&
                   !femu_fs_deadline_reached(now, tx->created_ns, 270000000000ULL);
  uint32_t action = femu_fs_rollback_action(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                           tx && (tx->commit_refused || tx->deadlock_victim || (idle_only && tx->expired)));
  if (action == 1U) {
    /* A rollback of a transaction whose refused commit ended it answers OK (reference P02). */
    tx->commit_refused = false;
    tx->state = FEMU_TX_SLOT_ROLLED_BACK;
    svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
    return FEMU_SVC_OK;
  }
  if (action == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  if (action == 3U) {
    svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
    return FEMU_SVC_OK;
  }
  if (!idle_only && tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  tx_slot_release_resources(svc, tx);
  tx->state = FEMU_TX_SLOT_ROLLED_BACK;
  svc->rolled_back_head = tx_remember_rolled_back(svc->rolled_back_ids, svc->rolled_back_head, tx_id);
  return FEMU_SVC_OK;
}

static femu_svc_err_t tx_touch_for_read(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        femu_slice_t tok,
                                        femu_i128_t now,
                                        femu_tx_entry_t **out_tx,
                                        const femu_cow_btree_t **out_tree,
                                        femu_i128_t *out_read_ns) {
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tok, &tx_id, &now);
  if (ve != FEMU_SVC_OK) return ve;
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  uint32_t error = femu_fs_read_tx_error(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                         tx != NULL && tx->commit_refused, tx != NULL && tx->deadlock_victim);
  if (error == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
  if (error == FEMU_SVC_ERR_ABORTED) return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  if (error != FEMU_SVC_OK) return (femu_svc_err_t)error;
  if (tx_entry_is_expired(now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  if (tx->pipeline_writes)
    return fs_record_error(svc, FEMU_SVC_ERR_FAILED_PRECONDITION, kReadAfterWrite);
  if (!tx->snapshot_pinned) {
    /* Pin the B-tree snapshot at the first read without raising the database's commit floor. */
    tx->pinned_read_ns = eff_firestore_now(svc, proj, db, now);
    femu_btree_fork_view(svc->firestore_store, &tx->pinned_tree);
    tx->snapshot_pinned = true;
  }
  tx->read_performed = true;
  tx->last_used_ns = now;
  if (out_tx != NULL) *out_tx = tx;
  *out_tree = &tx->pinned_tree;
  *out_read_ns = tx->pinned_read_ns;
  return FEMU_SVC_OK;
}

static bool tx_record_doc_read(femu_tx_entry_t *tx, femu_slice_t doc_name) {
  if (femu_fs_tx_record_mode(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE, 0U) == 0U) return true;
  for (size_t i = 0U; i < tx->read_key_count; i++) {
    if (tx->read_key_lens[i] == doc_name.len &&
        memcmp(tx->read_keys[i], doc_name.ptr, doc_name.len) == 0) {
      return true;
    }
  }
  if (tx->read_key_count >= tx->read_key_cap) {
    size_t width = sizeof(char *) > sizeof(size_t) ? sizeof(char *) : sizeof(size_t);
    size_t ncap = femu_fs_tx_read_capacity(tx->read_key_cap, 16U, SIZE_MAX / width);
    if (ncap <= tx->read_key_count) return false;
    char **nk = (char **)malloc(ncap * sizeof(char *));
    size_t *nl = (size_t *)malloc(ncap * sizeof(size_t));
    if (nk == NULL || nl == NULL) {
      free(nk);
      free(nl);
      return false;
    }
    if (tx->read_key_count > 0U) {
      memcpy(nk, tx->read_keys, tx->read_key_count * sizeof(char *));
      memcpy(nl, tx->read_key_lens, tx->read_key_count * sizeof(size_t));
    }
    free(tx->read_keys);
    free(tx->read_key_lens);
    tx->read_keys = nk;
    tx->read_key_lens = nl;
    tx->read_key_cap = ncap;
  }
  size_t bytes;
  if (!femu_fs_bounded_growth(doc_name.len, 1U, SIZE_MAX, &bytes)) return false;
  if (!tx->has_tx_arena) {
    if (!femu_arena_init(&tx->tx_arena, 4096U)) return false;
    tx->has_tx_arena = true;
  }
  char *copy = (char *)femu_arena_alloc(&tx->tx_arena, bytes);
  if (copy == NULL) return false;
  if (doc_name.len > 0U) memcpy(copy, doc_name.ptr, doc_name.len);
  copy[doc_name.len] = '\0';
  tx->read_keys[tx->read_key_count] = copy;
  tx->read_key_lens[tx->read_key_count] = doc_name.len;
  tx->read_key_count++;
  return true;
}

static bool tx_record_query_read_ex(femu_services_t *svc,
                                    femu_tx_entry_t *tx,
                                    femu_slice_t proj,
                                    femu_slice_t db,
                                    const femu_structured_query_t *sq,
                                    const femu_slice_t *req_fields,
                                    size_t req_field_cnt, femu_slice_t missing_collection,
                                    femu_i128_t now,
                                    femu_arena_t *scratch_arena) {
  uint32_t mode = femu_fs_tx_record_mode(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE, req_field_cnt);
  if (mode != 1U) return mode == 0U;
  if (!tx->has_tx_arena) {
    if (!femu_arena_init(&tx->tx_arena, 4096U)) return false;
    tx->has_tx_arena = true;
  }
  if (tx->query_count >= tx->query_cap) {
    size_t ncap = femu_fs_tx_read_capacity(tx->query_cap, 8U, SIZE_MAX / sizeof(femu_tx_query_rec_t));
    if (ncap <= tx->query_count) return false;
    femu_tx_query_rec_t *nq =
        (femu_tx_query_rec_t *)realloc(tx->queries, ncap * sizeof(femu_tx_query_rec_t));
    if (nq == NULL) return false;
    tx->queries = nq;
    tx->query_cap = ncap;
  }
  femu_tx_query_rec_t *rec = &tx->queries[tx->query_count];
  memset(rec, 0, sizeof(*rec));
  if (!clone_structured_query_to_arena(sq, &tx->tx_arena, &rec->sq)) return false;
  if (missing_collection.len) {
    rec->missing_collection = femu_svc_arena_dup(&tx->tx_arena, missing_collection);
    if (!rec->missing_collection.ptr) return false;
  }
  rec->req_field_count = req_field_cnt;
  for (size_t r = 0U; r < req_field_cnt; r++) {
    rec->req_fields[r] = femu_svc_arena_dup(&tx->tx_arena, req_fields[r]);
    if (req_fields[r].len > 0U && rec->req_fields[r].ptr == NULL) return false;
  }
  if (compute_query_tree_digest(svc,
                                proj,
                                db,
                                &rec->sq,
                                rec->req_fields,
                                rec->req_field_count,
                                &tx->pinned_tree,
                                now,
                                scratch_arena,
                                rec->missing_collection, rec->digest) != FEMU_SVC_OK) {
    return false;
  }
  tx->query_count++;
  return true;
}

static bool tx_record_query_read(femu_services_t *svc,
                                 femu_tx_entry_t *tx,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 const femu_structured_query_t *sq,
                                 femu_i128_t now,
                                 femu_arena_t *scratch_arena) {
  return tx_record_query_read_ex(svc, tx, proj, db, sq, NULL, 0U, (femu_slice_t){0}, now, scratch_arena);
}

/* --- Pessimistic read locks (reference `store.rs` check_contention, holder_locks_writes) ---
 *
 * Every document an active read-write transaction read, and the range of every query it ran, is
 * locked until the transaction ends. A write that touches a locked document is refused with
 * `FEMU_SVC_ERR_CONTENTION` and sets `svc->tx_wait_contended`, so the server can hold the request
 * and dispatch it again after a release, up to its wait bound (`verification/tla/FirestoreTxLocks.tla`).
 * A commit that runs into the locks of a holder whose own waiting commit collides with the
 * requester's locks closes a cycle: the younger of the two is aborted. */

/* One document a write would change: its name and the stored bytes it would leave. */
typedef struct {
  femu_slice_t name;
  bool has_after;
  femu_slice_t after;
  bool has_transform;
} tx_lock_change_t;

/* Whether stored `raw` of `name` passes `filter`; what cannot be decoded or evaluated passes, so a
 * lock is never narrower than the scan. */
static bool tx_lock_doc_passes(femu_slice_t name,
                               femu_slice_t raw,
                               const femu_query_filter_t *filter,
                               femu_arena_t *arena) {
  femu_fs_doc_t doc;
  bool oom = false;
  bool decoded = decode_stored_doc_bytes_ex(name, raw, arena, &doc, &oom);
  bool matched = decoded && eval_query_filter_checked(&doc, filter, arena, &oom, NULL);
  return femu_fs_lock_accepts(decoded, oom, matched);
}

/* Whether a query's lock covers a change (reference `range_covers_document`): the document is in
 * the query's scope and, under a filter, its stored version or the version the write leaves passes
 * it. Ordering, cursors, offset and limit are ignored; a transformed result is always covered. */
static bool tx_lock_query_covers(const femu_services_t *svc,
                                 const femu_tx_query_rec_t *rec,
                                 const tx_lock_change_t *ch,
                                 femu_arena_t *arena) {
  femu_doc_path_view_t vw;
  bool parsed = femu_firestore_parse_document_path(ch->name, &vw) == FEMU_PATH_OK;
  bool in_scope = parsed && doc_matches_collection_scope(&vw, rec->sq.parent_doc, rec->sq.collection_id, rec->sq.all_descendants);
  if (parsed && rec->missing_collection.len &&
      femu_fs_query_has_child(vw.relative_path.ptr, vw.relative_path.len, rec->missing_collection.len) &&
      !memcmp(vw.relative_path.ptr, rec->missing_collection.ptr, rec->missing_collection.len)) in_scope = true;
  uint32_t scope = femu_fs_lock_scope(parsed, in_scope, rec->sq.where != NULL, ch->has_transform);
  if (scope != 2U) return scope == 1U;
  femu_slice_t before = femu_slice_from_bytes(NULL, 0U);
  if (femu_btree_get(svc->firestore_store, ch->name, &before) &&
      tx_lock_doc_passes(ch->name, before, rec->sq.where, arena)) {
    return true;
  }
  return ch->has_after && tx_lock_doc_passes(ch->name, ch->after, rec->sq.where, arena);
}

/* Whether the locks of `holder` cover any of `chs`. */
static bool tx_locks_cover(const femu_services_t *svc,
                           const femu_tx_entry_t *holder,
                           const tx_lock_change_t *chs,
                           size_t n,
                           femu_arena_t *arena) {
  for (size_t c = 0U; c < n; c++) {
    for (size_t k = 0U; k < holder->read_key_count; k++) {
      if (holder->read_key_lens[k] == chs[c].name.len &&
          (chs[c].name.len == 0U || femu_svc_prefix((const uint8_t *)holder->read_keys[k], holder->read_key_lens[k],
                                                    chs[c].name.ptr, chs[c].name.len))) {
        return true;
      }
    }
    for (size_t q = 0U; q < holder->query_count; q++) {
      if (tx_lock_query_covers(svc, &holder->queries[q], &chs[c], arena)) return true;
    }
  }
  return false;
}

/* Whether `holder` waits to commit writes that `requester`'s locks cover: the two would wait on
 * each other. */
static bool tx_wait_collides(const femu_services_t *svc,
                             const femu_tx_entry_t *holder,
                             const femu_tx_entry_t *requester,
                             femu_arena_t *arena) {
  if (!femu_fs_tx_wait_kind(holder->wait_owner, holder->wait_write_count, SIZE_MAX / sizeof(tx_lock_change_t))) return false;
  tx_lock_change_t *pend = (tx_lock_change_t *)femu_arena_alloc(arena, holder->wait_write_count * sizeof(*pend));
  if (pend == NULL) return false;
  for (size_t i = 0U; i < holder->wait_write_count; i++) {
    const femu_tx_wait_write_t *w = &holder->wait_writes[i];
    pend[i].name = femu_slice_from_bytes((const uint8_t *)w->name, w->name_len);
    pend[i].has_after = w->has_after;
    pend[i].after = femu_slice_from_bytes(w->after, w->after_len);
    pend[i].has_transform = w->has_transform;
  }
  return tx_locks_cover(svc, requester, pend, holder->wait_write_count, arena);
}

/* Records that a commit of `tx` waits, on behalf of request `owner`, to make `chs`. Without memory
 * the record is left out: the wait still ends by its bound, only a cycle goes undetected. */
static void tx_wait_record_set(femu_tx_entry_t *tx, uint64_t owner, const tx_lock_change_t *chs, size_t n) {
  tx_wait_record_clear(tx);
  femu_tx_wait_write_t *ws = (femu_tx_wait_write_t *)calloc(n, sizeof(*ws));
  if (ws == NULL) return;
  for (size_t i = 0U; i < n; i++) {
    size_t bytes;
    if (femu_fs_bounded_growth(chs[i].name.len, 1U, SIZE_MAX, &bytes)) ws[i].name = (char *)malloc(bytes);
    if (chs[i].has_after && femu_fs_bounded_growth(chs[i].after.len, 1U, SIZE_MAX, &bytes)) {
      ws[i].after = (uint8_t *)malloc(bytes);
    }
    if (!femu_fs_tx_wait_copy(ws[i].name != NULL, chs[i].has_after, ws[i].after != NULL)) {
      for (size_t j = 0U; j <= i; j++) {
        free(ws[j].name);
        free(ws[j].after);
      }
      free(ws);
      return;
    }
    if (chs[i].name.len > 0U) memcpy(ws[i].name, chs[i].name.ptr, chs[i].name.len);
    ws[i].name_len = chs[i].name.len;
    if (chs[i].has_after && chs[i].after.len > 0U) memcpy(ws[i].after, chs[i].after.ptr, chs[i].after.len);
    ws[i].after_len = chs[i].has_after ? chs[i].after.len : 0U;
    ws[i].has_after = chs[i].has_after;
    ws[i].has_transform = chs[i].has_transform;
  }
  tx->wait_writes = ws;
  tx->wait_write_count = n;
  tx->wait_owner = owner;
}

/* Ends `tx` as the victim of a lock cycle. */
static void tx_abort_as_deadlock_victim(femu_services_t *svc, femu_tx_entry_t *tx) {
  tx_slot_release_resources(svc, tx);
  tx->state = FEMU_TX_SLOT_TERMINATED;
  tx->deadlock_victim = true;
}

/* The lock check of a write of `chs` in database `db_hash` by transaction `own` (`NULL` outside a
 * transaction). `FEMU_SVC_OK` when no other active read-write transaction's locks cover it. */
static femu_svc_err_t tx_lock_check(femu_services_t *svc,
                                    femu_tx_entry_t *own,
                                    uint64_t db_hash,
                                    const tx_lock_change_t *chs,
                                    size_t n,
                                    femu_i128_t now,
                                    femu_arena_t *arena) {
  /* Each attempt states its wait anew. */
  if (own != NULL) tx_wait_record_clear(own);
  if (n == 0U || svc->active_rw_count == 0U) return FEMU_SVC_OK;
  femu_tx_entry_t **holders = NULL;
  uint8_t *relation = NULL;
  size_t hn = 0U;
  /* Expiry swaps in the tail, which has already been examined. */
  for (size_t i = svc->active_rw_count; i > 0U; i--) {
    femu_tx_entry_t *h = &svc->txs[svc->active_rw[i - 1U]];
    if (!femu_fs_tx_holder(h == own, h->optimistic, h->state, h->db_hash64, db_hash)) continue;
    if (tx_entry_is_expired(now, h->created_ns, h->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
      h->expired = true;
      /* A holder past its budget ends here and frees its locks (reference `prune_transactions`). */
      tx_slot_release_resources(svc, h);
      h->state = FEMU_TX_SLOT_TERMINATED;
      continue;
    }
    if (own == NULL && h->optimistic_batch_read && h->query_count == 0U) continue;
    if (!tx_locks_cover(svc, h, chs, n, arena)) continue;
    if (own == NULL) {
      hn++;
      continue;
    }
    if (holders == NULL) {
      holders = (femu_tx_entry_t **)femu_arena_alloc(arena, svc->active_rw_count * sizeof(*holders));
      relation = (uint8_t *)femu_arena_alloc(arena, svc->active_rw_count);
      if (holders == NULL || relation == NULL) return FEMU_SVC_ERR_OOM;
    }
    holders[hn] = h;
    relation[hn] = 0U;
    if (tx_wait_collides(svc, h, own, arena)) {
      int32_t order = femu_i128_cmp(h->created_ns, own->created_ns);
      relation[hn] = tx_is_older(order, h->tx_id, own->tx_id) ? 2U : 1U;
    }
    hn++;
  }
  if (hn == 0U) return FEMU_SVC_OK;
  if (own != NULL) {
    uint32_t resolution = femu_fs_lock_resolution(relation, hn);
    if (resolution == 2U) {
      tx_abort_as_deadlock_victim(svc, own);
      return FEMU_SVC_ERR_DEADLOCK;
    }
    for (size_t i = 0U; i < hn; i++) {
      if (relation[i] == 1U) tx_abort_as_deadlock_victim(svc, holders[i]);
    }
    if (resolution == 0U) return FEMU_SVC_OK;
    if (svc->tx_wait_owner != 0ULL) tx_wait_record_set(own, svc->tx_wait_owner, chs, n);
  }
  svc->tx_wait_contended = true;
  return FEMU_SVC_ERR_CONTENTION;
}

/* The lock check of a single-document write outside any transaction: `staged` is the tree the
 * write would leave. */
static femu_svc_err_t tx_lock_check_single(femu_services_t *svc,
                                           const femu_doc_path_view_t *vw,
                                           femu_slice_t doc_name,
                                           const femu_cow_btree_t *staged,
                                           femu_i128_t now,
                                           femu_arena_t *arena) {
  tx_lock_change_t ch;
  ch.name = doc_name;
  ch.after = femu_slice_from_bytes(NULL, 0U);
  ch.has_after = femu_btree_get(staged, doc_name, &ch.after);
  ch.has_transform = false;
  return tx_lock_check(svc, NULL, tx_compute_db_hash64(vw->project_id, vw->database_id), &ch, 1U, now, arena);
}

typedef struct {
  uint32_t concurrency_mode;
  bool is_read_only;
  bool mode_read_only; /* the options name the read-only mode themselves (not only by default) */
  bool has_read_time;
  femu_i128_t read_time_ns;
  femu_slice_t retry_tok;
} parsed_tx_opts_t;

static femu_svc_err_t fs_decode_rest_transaction(femu_services_t *svc, femu_slice_t encoded, femu_arena_t *arena,
                                                 femu_slice_t *out, const char *field) {
  femu_crypto_err_t decoded = fs_json_bytes_decode(encoded, arena, out);
  uint32_t outcome = femu_fs_tx_decode(decoded);
  if (outcome != FEMU_SVC_ERR_INVALID_ARGUMENT) return (femu_svc_err_t)outcome;
  svc_buf_t message;
  sbuf_init(&message, arena, 128U);
  fs_bytes_problem(&message, field, encoded);
  if (!sbuf_put_byte(&message, 0)) {
    sbuf_free(&message);
    return FEMU_SVC_ERR_OOM;
  }
  femu_slice_t text;
  if (!sbuf_finish_arena(&message, &text)) return FEMU_SVC_ERR_OOM;
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, (const char *)text.ptr);
}

static const fs_tc_enum_t kFsConcurrency;

/* Do not silently drop a selector when both ProtoJSON spellings are present. */
static bool fs_tx_field(const femu_json_val_t *object, const char *name, const char *alias, bool allow_null,
                        const femu_json_val_t **out) {
  const femu_json_val_t *a = femu_json_object_get(object, femu_slice_from_cstr(name));
  const femu_json_val_t *b = alias ? femu_json_object_get(object, femu_slice_from_cstr(alias)) : NULL;
  const femu_json_val_t *val = a ? a : b;
  bool is_null = val != NULL && val->kind == FEMU_JSON_NULL;
  if (!femu_fs_tx_field_valid(a != NULL, b != NULL, allow_null, is_null)) {
    *out = NULL;
    return false;
  }
  *out = is_null ? NULL : val;
  return true;
}

static bool parse_json_tx_options(femu_services_t *svc, const femu_json_val_t *jopt,
                                  bool default_read_only,
                                  femu_arena_t *arena,
                                  parsed_tx_opts_t *out) {
  memset(out, 0, sizeof(*out));
  out->is_read_only = default_read_only;
  if (jopt == NULL || jopt->kind == FEMU_JSON_NULL) return true;
  if (jopt->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *jro, *jrw;
  if (!fs_tx_field(jopt, "readOnly", "read_only", true, &jro) ||
      !fs_tx_field(jopt, "readWrite", "read_write", true, &jrw)) return false;
  uint32_t mode = femu_fs_tx_options(jro != NULL, jro != NULL && jro->kind == FEMU_JSON_OBJECT,
                                     jrw != NULL, jrw != NULL && jrw->kind == FEMU_JSON_OBJECT);
  if (mode == 3U) return false;
  if (mode == 1U) {
    out->is_read_only = true;
    out->mode_read_only = true;
    const femu_json_val_t *jrt;
    if (!fs_tx_field(jro, "readTime", "read_time", true, &jrt)) return false;
    if (jrt != NULL) {
      if (jrt->kind != FEMU_JSON_STRING ||
          femu_parse_rfc3339(jrt->u.str_val, &out->read_time_ns, NULL) != FEMU_CLOCK_OK) {
        return false;
      }
      out->has_read_time = true;
    }
  } else if (mode == 2U) {
    out->is_read_only = false;
    const femu_json_val_t *jret, *concurrency;
    if (!fs_tx_field(jrw, "retryTransaction", "retry_transaction", true, &jret) ||
        !fs_tx_field(jrw, "concurrencyMode", "concurrency_mode", true, &concurrency)) return false;
    if (concurrency) {
      int64_t value = 0;
      if (concurrency->kind == FEMU_JSON_STRING) {
        const fs_tc_enum_value_t *entry = fs_tc_named_value(&kFsConcurrency, concurrency->u.str_val, true);
        if (!entry) return false;
        value = entry->number;
      } else if (!fs_tc_integer(concurrency, 0, 2, &value)) return false;
      if (!femu_fs_tx_mode_valid((uint64_t)value)) return false;
      out->concurrency_mode = (uint32_t)value;
    }
    bool text = jret != NULL && jret->kind == FEMU_JSON_STRING;
    uint32_t action = femu_fs_retry_token_action(jret != NULL, jret != NULL && jret->kind == FEMU_JSON_NULL, text,
                                                 text ? jret->u.str_val.len : 0U);
    if (action == 1U) return false;
    if (action == 2U && fs_decode_rest_transaction(svc, jret->u.str_val, arena, &out->retry_tok,
        default_read_only ? "new_transaction.read_write.retry_transaction" : "options.read_write.retry_transaction") != FEMU_SVC_OK) return false;
  }
  return true;
}

typedef enum { FS_READ_LATEST, FS_READ_TRANSACTION, FS_READ_NEW_TRANSACTION, FS_READ_TIME } fs_json_read_kind_t;
_Static_assert(FS_READ_LATEST == 0 && FS_READ_TRANSACTION == 1 && FS_READ_NEW_TRANSACTION == 2 && FS_READ_TIME == 3,
               "JSON read selector tags");

typedef struct {
  fs_json_read_kind_t kind;
  femu_slice_t transaction;
  parsed_tx_opts_t new_transaction;
  femu_i128_t read_time;
} fs_json_read_selector_t;

/* Returns true iff no non-null read consistency selector is present and all spellings are valid. */
static bool fs_json_agg_is_latest(const femu_json_val_t *jbody) {
  const femu_json_val_t *jtx = NULL, *jntx = NULL, *jrt = NULL;
  if (!fs_tx_field(jbody, "transaction", NULL, true, &jtx)) return false;
  if (!fs_tx_field(jbody, "newTransaction", "new_transaction", true, &jntx)) return false;
  if (!fs_tx_field(jbody, "readTime", "read_time", true, &jrt)) return false;
  return femu_fs_selector_case(jtx != NULL, jntx != NULL, jrt != NULL) == FS_READ_LATEST;
}

/* Decode the selector without acquiring a transaction or observing the read clock. */
static femu_svc_err_t fs_parse_json_read_selector(femu_services_t *svc, const femu_json_val_t *jbody,
                                                  femu_arena_t *arena, fs_json_read_selector_t *selector) {
  const femu_json_val_t *jtx, *jntx, *jrt;
  if (!fs_tx_field(jbody, "transaction", NULL, true, &jtx) ||
      !fs_tx_field(jbody, "newTransaction", "new_transaction", true, &jntx) ||
      !fs_tx_field(jbody, "readTime", "read_time", true, &jrt)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  uint32_t which = femu_fs_selector_case(jtx != NULL, jntx != NULL, jrt != NULL);
  if (which == 4U) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  selector->kind = (fs_json_read_kind_t)which;
  if (which == FS_READ_TRANSACTION) {
    if (jtx->kind != FEMU_JSON_STRING) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    return fs_decode_rest_transaction(svc, jtx->u.str_val, arena, &selector->transaction, "transaction");
  }
  if (which == FS_READ_NEW_TRANSACTION) {
    return parse_json_tx_options(svc, jntx, true, arena, &selector->new_transaction) ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  if (which == FS_READ_TIME) {
    return jrt->kind == FEMU_JSON_STRING &&
           femu_parse_rfc3339(jrt->u.str_val, &selector->read_time, NULL) == FEMU_CLOCK_OK
        ? FEMU_SVC_OK : FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t parse_json_read_consistency(femu_services_t *svc,
                                                  bool admin_bypass,
                                                  femu_slice_t proj,
                                                  femu_slice_t db,
                                                  const femu_json_val_t *jbody,
                                                  bool database_missing,
                                                  femu_i128_t now,
                                                  femu_arena_t *arena,
                                                  femu_tx_entry_t **out_tx,
                                                  const femu_cow_btree_t **out_tree,
                                                  femu_i128_t *out_read_ns,
                                                  femu_slice_t *out_new_tx_b64) {
  *out_tx = NULL;
  *out_tree = svc->firestore_store;
  *out_read_ns = eff_firestore_now(svc, proj, db, now);
  *out_new_tx_b64 = femu_slice_from_cstr("");

  fs_json_read_selector_t selector;
  femu_svc_err_t decoded = fs_parse_json_read_selector(svc, jbody, arena, &selector);
  if (decoded != FEMU_SVC_OK) return decoded;

  uint32_t route = femu_fs_read_route(selector.kind, database_missing);
  if (route == FS_READ_TIME) {
    femu_svc_err_t err = fs_check_read_time(svc, proj, db, femu_services_i128_to_ts(selector.read_time), now, out_read_ns);
    if (err != FEMU_SVC_OK) return err;
    if (database_missing) return FEMU_SVC_ERR_NOT_FOUND;
    return lookup_read_time_tree(svc, proj, db, *out_read_ns, out_tree);
  }
  if (route == 4U) return FEMU_SVC_ERR_NOT_FOUND;
  if (route == FS_READ_TRANSACTION) {
    return tx_touch_for_read(svc, proj, db, selector.transaction, now, out_tx, out_tree, out_read_ns);
  }
  if (route == FS_READ_NEW_TRANSACTION) {
    const parsed_tx_opts_t *opts = &selector.new_transaction;
    uint8_t tok32[FEMU_TX_TOKEN_BYTES];
    femu_svc_err_t be = tx_begin(svc, admin_bypass, opts->mode_read_only, proj, db, opts->concurrency_mode, opts->is_read_only,
                                opts->has_read_time, opts->read_time_ns, opts->retry_tok, now, tok32);
    if (be != FEMU_SVC_OK) return be;
    if (svc->rest_handoff) *svc->rest_handoff = svc->next_tx_id - 1U;
    femu_svc_err_t te = tx_touch_for_read(
        svc, proj, db, femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), now, out_tx, out_tree, out_read_ns);
    if (te != FEMU_SVC_OK) return te;
    if (femu_base64_std_encode(femu_slice_from_bytes(tok32, FEMU_TX_TOKEN_BYTES), arena, out_new_tx_b64) !=
        FEMU_CRYPTO_OK) {
      if (*out_tx != NULL) {
        tx_slot_clear(svc, *out_tx);
        *out_tx = NULL;
      }
      return FEMU_SVC_ERR_OOM;
    }
    return FEMU_SVC_OK;
  }
  return FEMU_SVC_OK;
}

typedef enum {
  FEMU_WOP_NONE = 0,
  FEMU_WOP_UPDATE = 1,
  FEMU_WOP_DELETE = 2,
  FEMU_WOP_TRANSFORM = 3,
  FEMU_WOP_VERIFY = 4
} fs_wop_kind_t;

typedef struct fs_write_op {
  fs_wop_kind_t kind;
  femu_slice_t doc_name;
  femu_value_t update_fields;
  bool has_update_mask;
  bool empty_document_transforms;
  femu_fs_mask_t update_mask;
  bool has_precond;
  femu_fs_precond_t precond;
  const femu_field_transform_t *transforms;
  size_t transform_count;
} fs_write_op_t;

typedef struct {
  bool omit_update_time;
  femu_timestamp_t update_time;
  femu_value_t *transform_results;
  size_t transform_result_count;
  /* Internal staging fields */
  bool is_delete;
  bool is_verify;
  femu_cel_method_t rule_method;
  femu_doc_path_view_t vw;
  bool had_existing;
  femu_fs_doc_t before_doc;
  femu_fs_doc_t after_doc;
  femu_slice_t doc_name;
  bool changed; /* This write altered the stored document (drives trigger staging) */
  bool is_first_for_doc;
  bool any_changed_for_doc;
  bool is_first_changed;
  size_t last_non_verify_idx;
  uint64_t charge; /* The create charge of the document this write leaves (strict; 0 for a delete or a verify) */
} fs_staged_write_t;

typedef struct {
  femu_slice_t name;
  size_t idx;
} fs_doc_ord_t;

static int cmp_doc_ord(const void *a, const void *b) {
  const fs_doc_ord_t *oa = (const fs_doc_ord_t *)a;
  const fs_doc_ord_t *ob = (const fs_doc_ord_t *)b;
  int ord = (int)femu_tail_cmp_key_sign(femu_svc_key_order(oa->name.ptr, oa->name.len, ob->name.ptr, ob->name.len));
  if (ord != 0) return ord;
  return oa->idx < ob->idx ? -1 : 1;
}

_Static_assert(sizeof(double) == sizeof(uint64_t), "Stored floating-point representation");
_Static_assert(FEMU_WOP_NONE == 0 && FEMU_WOP_UPDATE == 1 && FEMU_WOP_DELETE == 2 &&
               FEMU_WOP_TRANSFORM == 3 && FEMU_WOP_VERIFY == 4, "Write operation tags");
_Static_assert(FEMU_FT_SERVER_VALUE_UNSPECIFIED == 0 && FEMU_FT_REQUEST_TIME == 1 && FEMU_FT_INCREMENT == 2 &&
               FEMU_FT_MAXIMUM == 3 && FEMU_FT_MINIMUM == 4 && FEMU_FT_APPEND_MISSING == 5 && FEMU_FT_REMOVE_ALL == 6,
               "Transform operation tags");
_Static_assert(FEMU_JSON_DOUBLE == 3, "Server value wire tag");

/* Exact stored-value equality (`store.rs:4860-4868`):
 * `Int(1)` NEVER equals `Double(1.0)`, `NaN == NaN`, and `+0.0` vs `-0.0` compare by exact bits. */
bool femu_fs_stored_equal(const femu_value_t *a, const femu_value_t *b) {
  uint32_t match = femu_fs_stored_case(a != NULL, b != NULL, a != NULL ? a->kind : FEMU_VAL_NULL, b != NULL ? b->kind : FEMU_VAL_NULL);
  if (match != 2U) return match == 1U;
  switch (a->kind) {
    case FEMU_VAL_NULL:
      return true;
    case FEMU_VAL_BOOL:
      return a->u.bool_val == b->u.bool_val;
    case FEMU_VAL_INT64:
      return a->u.int64_val == b->u.int64_val;
    case FEMU_VAL_DOUBLE: {
      uint64_t ba = 0ULL, bb = 0ULL;
      memcpy(&ba, &a->u.double_val, 8U);
      memcpy(&bb, &b->u.double_val, 8U);
      return femu_fs_stored_bits(isnan(a->u.double_val), isnan(b->u.double_val), ba, bb);
    }
    case FEMU_VAL_TIMESTAMP:
      return a->u.timestamp_val.seconds == b->u.timestamp_val.seconds &&
             a->u.timestamp_val.nanos == b->u.timestamp_val.nanos;
    case FEMU_VAL_STRING:
    case FEMU_VAL_BYTES:
    case FEMU_VAL_REFERENCE:
      return femu_slice_eq(a->u.slice_val, b->u.slice_val);
    case FEMU_VAL_GEOPOINT:
      /* Stored coordinates use numerical equality, including both signs of zero. */
      return a->u.geopoint_val.latitude == b->u.geopoint_val.latitude &&
             a->u.geopoint_val.longitude == b->u.geopoint_val.longitude;
    case FEMU_VAL_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!femu_fs_stored_equal(&a->u.array_val.items[i], &b->u.array_val.items[i])) {
          return false;
        }
      }
      return true;
    case FEMU_VAL_VECTOR:
      if (a->u.vector_val.count != b->u.vector_val.count) return false;
      for (size_t i = 0U; i < a->u.vector_val.count; i++) {
        double da = a->u.vector_val.dims[i], db = b->u.vector_val.dims[i];
        uint64_t ba = 0ULL, bb = 0ULL;
        memcpy(&ba, &da, 8U);
        memcpy(&bb, &db, 8U);
        if (!femu_fs_stored_bits(isnan(da), isnan(db), ba, bb)) return false;
      }
      return true;
    case FEMU_VAL_MAP:
      if (a->u.map_val.count != b->u.map_val.count) return false;
      for (size_t i = 0U; i < a->u.map_val.count; i++) {
        const femu_value_t *bv = NULL;
        for (size_t k = 0U; k < b->u.map_val.count; k++) {
          if (femu_slice_eq(b->u.map_val.entries[k].key, a->u.map_val.entries[i].key)) {
            bv = b->u.map_val.entries[k].value;
            break;
          }
        }
        if (bv == NULL || !femu_fs_stored_equal(a->u.map_val.entries[i].value, bv)) {
          return false;
        }
      }
      return true;
  }
  return false;
}

/* A failed exists precondition names its target under strict and in REST BatchWrite row statuses. */
static const char *fs_precond_message(femu_svc_err_t err, femu_slice_t doc_name, femu_arena_t *arena) {
  uint32_t text = femu_fs_precondition_text(err);
  if (text == 1U)
    return fs_fmt(arena, "Document already exists: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  if (text == 2U)
    return fs_fmt(arena, "No document to update: %.*s", (int)doc_name.len, (const char *)doc_name.ptr);
  return NULL;
}

static femu_svc_err_t fs_precond_refusal(femu_services_t *svc, femu_svc_err_t err, const fs_write_op_t *op,
                                         const fs_staged_write_t *write, femu_arena_t *arena, femu_slice_t *out_rest_precond_target) {
  femu_slice_t doc_name = op->doc_name;
  if (femu_fs_precondition_text(err) == 3U) {
    return fs_rest_write_precond_refusal(svc, err, doc_name, false,
        write->had_existing ? write->before_doc.update_time : (femu_timestamp_t){0}, op->precond.update_time, arena);
  }
  if (out_rest_precond_target) {
    *out_rest_precond_target = doc_name;
    return err;
  }
  const char *msg = fs_precond_message(err, doc_name, arena);
  return msg ? fs_fail(svc, err, msg) : err;
}

static size_t fs_pipeline_pending(const femu_tx_entry_t *tx) {
  return tx ? tx->pipeline_count : 0U;
}

static femu_svc_err_t fs_commit_input(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
    femu_slice_t tx_tok, femu_i128_t *now, femu_arena_t *arena, femu_tx_entry_t **entry,
    const fs_write_op_t **input, size_t *count) {
  const fs_write_op_t *ops = *input;
  size_t wcnt = *count;
  uint64_t tx_id = 0ULL;
  femu_svc_err_t ve = tx_verify_token_header(svc, proj, db, tx_tok, &tx_id, now);
  if (ve != FEMU_SVC_OK) return ve;
  femu_tx_entry_t *tx = tx_find_slot(svc, tx_id);
  uint32_t error = femu_fs_read_tx_error(tx != NULL, tx != NULL ? tx->state : FEMU_TX_SLOT_FREE,
                                         tx != NULL && tx->commit_refused, tx != NULL && tx->deadlock_victim);
  if (error == FEMU_SVC_ERR_INVALID_ARGUMENT) return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsTxGone);
  if (error == FEMU_SVC_ERR_DEADLOCK) return FEMU_SVC_ERR_DEADLOCK;
  if (error != FEMU_SVC_OK) return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  if (tx_entry_is_expired(*now, tx->created_ns, tx->last_used_ns, svc->profile.kind == FEMU_PROFILE_STRICT)) {
    tx->expired = true;
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
    return fs_record_error(svc, FEMU_SVC_ERR_ABORTED, kFsTxGone);
  }
  /* Replay the buffered pipeline before explicit Commit writes. Diagnostics can
   * outlive a terminated transaction, so copy its paths to the request arena. */
  if (tx->pipeline_count) {
    size_t n = tx->pipeline_count;
    if (!femu_dml_fits(n, wcnt, SIZE_MAX / sizeof(*ops))) return FEMU_SVC_ERR_OOM;
    fs_write_op_t *all = femu_arena_calloc(arena, n + wcnt, sizeof(*all));
    if (!all) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0; i < n; ++i) {
      all[i] = tx->pipeline_writes[i];
      all[i].doc_name = femu_svc_arena_dup(arena, all[i].doc_name);
      if (!all[i].doc_name.ptr) return FEMU_SVC_ERR_OOM;
    }
    if (wcnt) memcpy(all + n, ops, wcnt * sizeof(*ops));
    wcnt += n;
    ops = all;
  }
  *entry = tx;
  *input = ops;
  *count = wcnt;
  return FEMU_SVC_OK;
}

/* `route` is the RPC the writes came through: production prices deletes per route and sums a commit's documents
 * (reference `index_usage.rs` `WriteRoute`). */
static femu_svc_err_t stage_write_batch(femu_services_t *svc,
                                        femu_fs_write_route_t route,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_write_op_t *ops,
                                        size_t wcnt,
                                        bool has_tx,
                                        femu_slice_t tx_tok,
                                        const femu_cel_auth_t *auth,
                                        bool admin_bypass,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        femu_cow_btree_t *out_final_tree,
                                        fs_staged_write_t **out_staged,
                                        femu_i128_t *out_commit_ns,
                                        bool *out_has_mutation,
                                        femu_tx_entry_t **out_tx,
                                        femu_slice_t *out_rest_precond_target,
                                        bool rest) {
  *out_staged = NULL;
  *out_has_mutation = false;
  *out_tx = NULL;

  femu_tx_entry_t *tx = NULL;
  if (has_tx) {
    femu_svc_err_t ve = fs_commit_input(svc, proj, db, tx_tok, &now, arena, &tx, &ops, &wcnt);
    if (ve != FEMU_SVC_OK) return ve;
    uint32_t mode = femu_fs_commit_tx_mode(tx->state, wcnt, svc->profile.kind == FEMU_PROFILE_STRICT, tx->snapshot_pinned);
    if (mode == 2U || mode == 3U) {
      /* Production ends the transaction it refused (reference `store.rs` `validate_transaction_commit`). */
      if (mode == 3U) {
        tx_slot_release_resources(svc, tx);
        tx->state = FEMU_TX_SLOT_TERMINATED;
        tx->commit_refused = true;
      }
      const char *detail = "Cannot modify entities in a read-only transaction.";
      return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail)
                  : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, detail);
    }
    if (mode == 1U) {
      for (size_t k = 0U; k < tx->read_key_count; k++) {
        femu_slice_t ks = femu_slice_from_bytes((const uint8_t *)tx->read_keys[k], tx->read_key_lens[k]);
        femu_slice_t p_raw = femu_slice_from_bytes(NULL, 0U);
        femu_slice_t c_raw = femu_slice_from_bytes(NULL, 0U);
        bool p_ok = femu_btree_get(&tx->pinned_tree, ks, &p_raw);
        bool c_ok = femu_btree_get(svc->firestore_store, ks, &c_raw);
        bool same = p_ok && c_ok && femu_slice_eq(p_raw, c_raw);
        if (femu_fs_snapshot_result(FEMU_SVC_OK, p_ok, c_ok, same) != FEMU_SVC_OK) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
      for (size_t q = 0U; q < tx->query_count; q++) {
        uint8_t cur_dig[32];
        femu_svc_err_t derr = compute_query_tree_digest(svc,
                                                        proj,
                                                        db,
                                                        &tx->queries[q].sq,
                                                        tx->queries[q].req_fields,
                                                        tx->queries[q].req_field_count,
                                                        svc->firestore_store,
                                                        now,
                                                        arena,
                                                        tx->queries[q].missing_collection, cur_dig);
        bool same = derr == FEMU_SVC_OK && memcmp(cur_dig, tx->queries[q].digest, sizeof(cur_dig)) == 0;
        uint32_t result = femu_fs_snapshot_result(derr, true, true, same);
        if (result == FEMU_SVC_ERR_OOM) return FEMU_SVC_ERR_OOM;
        if (result != FEMU_SVC_OK) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
          return FEMU_SVC_ERR_ABORTED;
        }
      }
    }
  }

  fs_staged_write_t *staged = NULL;
  uint32_t extent = femu_fs_parallel_extent(wcnt, SIZE_MAX / sizeof(fs_staged_write_t), SIZE_MAX / sizeof(tx_lock_change_t));
  if (extent == 2U) return FEMU_SVC_ERR_OOM;
  if (extent == 1U) {
    staged = (fs_staged_write_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_staged_write_t));
    if (staged == NULL) return FEMU_SVC_ERR_OOM;
  }

  /* Mask and transform field paths are decode-time errors in the reference (`decode.rs`): they
   * fail the whole commit before any write is looked at, and leave a transaction as it was. */
  for (size_t i = 0U; i < wcnt; i++) {
    if (fs_update_mask_refused(svc, arena, &ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!fs_mask_paths_are_valid(&ops[i].update_mask)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    if (!rest) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    } else if (femu_fs_transform_state(ops[i].transform_count) == 2U) {
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             "cannot have more than 500 field transforms on a single document");
    }
  }

  /* Every accepted commit consumes a monotonic commit time except an empty commit of a
   * transaction that has already read (`store.rs:4782-4789, 4920-4925`). */
  bool tx_empty_after_read = femu_fs_commit_keeps_clock(tx != NULL, wcnt, tx != NULL && tx->read_performed);
  femu_btree_fork_view(svc->firestore_store, out_final_tree);
  femu_i128_t commit_ns = tx_empty_after_read ? tx->pinned_read_ns : next_firestore_commit_ns(svc, proj, db, now);
  femu_timestamp_t commit_ts = femu_services_i128_to_ts(commit_ns);
  /* 復元で時計を戻しても、文書の版だけは巻き戻さない。 */
  const femu_fs_timeline_t *request_db = fs_timeline_lookup(svc, proj, db);
  femu_i128_t request_raw_ns = fs_restore_request_time(svc->profile.kind == FEMU_PROFILE_EMULATOR,
      request_db && request_db->restored_clock, femu_fs_micros_instant(now), commit_ns);
  femu_timestamp_t request_ts = femu_services_i128_to_ts(request_raw_ns);
  request_ts.nanos = (int32_t)femu_fs_request_time_nanos((uint32_t)request_ts.nanos);
  femu_i128_t request_ns = femu_i128_from_sec_nanos(request_ts.seconds, (uint32_t)request_ts.nanos);
  bool actual_mut = false;
  /* Under the strict profile a caller the rules judge is answered by the rules before any precondition (reference
   * adapter-grpc `rules.rs` `authorize_writes`: every write is judged against its preview, the precondition only
   * naming the method, and the store refuses a precondition that does not hold afterwards). The first failed
   * precondition waits here while the batch is staged as if it held; it is answered once every write passed the
   * rules, so a refused caller does not learn whether a document exists or when it changed. */
  bool judged = !admin_bypass && (femu_services_firestore_ruleset(svc, proj, db) != NULL || fs_unruled_refuses(svc, proj, db));
  uint32_t rules = femu_fs_rules_order(admin_bypass, judged, svc->profile.kind == FEMU_PROFILE_STRICT);
  femu_svc_err_t held_precond = FEMU_SVC_OK;
  size_t held_precond_index = 0U;
  bool saw_delete = false;

  for (size_t i = 0U; i < wcnt; i++) {
    const fs_write_op_t *op = &ops[i];
    memset(&staged[i], 0, sizeof(staged[i]));
    /* Validate operation shape & transaction requirement BEFORE reading document or checking preconditions */
    bool target = fs_parse_doc_name(arena, op->doc_name, &staged[i].vw) == FEMU_PATH_OK &&
                  femu_slice_eq(staged[i].vw.project_id, proj) && femu_slice_eq(staged[i].vw.database_id, db);
    uint32_t kind = femu_fs_stage_write_kind(target, op->kind, op->has_update_mask, rest, op->transform_count);
    if (kind == FEMU_WOP_NONE ||
        (kind == FEMU_WOP_UPDATE && (fs_fields_refused(svc, arena, op->doc_name, &op->update_fields, false) ||
                                     !validate_fields_map_write(&op->update_fields, svc->profile.firestore_enterprise)))) {
      goto invalid_write;
    }

    if (femu_fs_check_deleted(route == FEMU_FS_ROUTE_COMMIT, kind, saw_delete)) {
      for (size_t j = 0U; j < i; j++) {
        if (!femu_fs_deleted_target(ops[j].kind, femu_slice_eq(ops[j].doc_name, op->doc_name))) continue;
        (void)fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "Cannot delete then update an entity in the same request.");
        goto invalid_write;
      }
    }
    saw_delete |= kind == FEMU_WOP_DELETE;

    staged[i].doc_name = op->doc_name;
    if (!load_stored_doc(
            out_final_tree, op->doc_name, arena, &staged[i].had_existing, &staged[i].before_doc)) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }

    const femu_fs_precond_t *pc_ptr = op->has_precond ? &op->precond : NULL;
    femu_svc_err_t perr = femu_svc_precondition(
        pc_ptr ? *pc_ptr : (femu_fs_precond_t){0}, staged[i].had_existing, staged[i].before_doc.update_time);
    /* updateDocでは両プロファイルとも、ルールで拒否した文書の不存在を明かさない。 */
    bool requires_existing = kind == FEMU_WOP_UPDATE && pc_ptr != NULL && pc_ptr->has_exists && pc_ptr->exists;
    bool rules_first = rules == 2U || (rules == 1U && requires_existing);
    uint32_t precondition = femu_fs_stage_precondition(perr, rules_first, held_precond != FEMU_SVC_OK);
    if (precondition == 1U) {
      held_precond = perr;
      held_precond_index = i;
    } else if (precondition == 3U) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) {
        tx_slot_release_resources(svc, tx);
        tx->state = FEMU_TX_SLOT_TERMINATED;
        tx->commit_refused = svc->profile.kind == FEMU_PROFILE_STRICT;
      }
      return fs_precond_refusal(svc, perr, op, &staged[i], arena, out_rest_precond_target);
    }

    uint32_t action = femu_fs_nonupdate_action(kind, op->transform_count, perr, staged[i].had_existing);
    if (action == 1U || action == 2U) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                             action == 1U ? "a delete must not specify a update transform." : "transforms on a verify");
    }

    if (op->kind == FEMU_WOP_DELETE) {
      staged[i].is_delete = true;
      staged[i].omit_update_time = true;
      staged[i].rule_method = FEMU_CEL_METHOD_DELETE;
      /* A delete of what the batch holds is priced per route once its precondition holds (reference `store.rs`
       * `commit`: `delete_transaction_check` on the working copy). */
      femu_svc_err_t derr = action == 3U
                                ? fs_delete_charge(svc, op->doc_name, &staged[i].before_doc.fields_map, route, now, arena)
                                : FEMU_SVC_OK;
      if (derr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, derr)) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return derr;
      }
      if (staged[i].had_existing) {
        if (femu_btree_remove(out_final_tree, op->doc_name, NULL) != FEMU_STORE_OK) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
        staged[i].changed = true;
      }
    } else if (op->kind == FEMU_WOP_VERIFY) {
      staged[i].is_verify = true;
      staged[i].rule_method = FEMU_CEL_METHOD_GET;
      staged[i].omit_update_time = !staged[i].had_existing;
      staged[i].update_time = staged[i].before_doc.update_time;
    } else {

      femu_value_t merged;
      if (op->kind == FEMU_WOP_TRANSFORM) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
      } else if (op->has_update_mask) {
        merged = staged[i].had_existing ? staged[i].before_doc.fields_map
                                        : (femu_value_t){.kind = FEMU_VAL_MAP};
        for (size_t m = 0U; m < op->update_mask.count; m++) {
          femu_slice_t fp = op->update_mask.field_paths[m];
          if (!femu_fs_fp_fits(fp.ptr, fp.len, FEMU_FS_MAX_PATH_BYTES)) {
            goto invalid_write;
          }
          femu_slice_t segs[32];
          uint8_t segs_scratch[FS_PATH_SCRATCH];
          uint8_t tail_scratch[FS_PATH_SCRATCH];
          size_t pos = 0U, scnt = 0U, srem = FS_PATH_SCRATCH;
          bool deep = false;
          while (pos < fp.len) {
            femu_slice_t seg;
            uint8_t *dst = segs_scratch + (FS_PATH_SCRATCH - srem);
            bool ok = scnt < 32U
                          ? fs_next_field_segment(fp, &pos, dst, srem, &seg, NULL)
                          : fs_next_field_segment(fp, &pos, tail_scratch, sizeof(tail_scratch), &seg, NULL);
            if (!ok || femu_firestore_validate_field_name(seg, false) != FEMU_PATH_OK) {
              goto invalid_write;
            }
            if (scnt < 32U) {
              segs[scnt++] = seg;
              if (seg.ptr == dst) srem -= seg.len;
            } else {
              deep = true;
            }
          }
          if (scnt == 0U) {
            goto invalid_write;
          }
          const femu_value_t *nv = lookup_field_path(&op->update_fields, fp);
          if (deep) {
            if (nv != NULL) {
              goto invalid_write;
            }
            continue;
          }
          if (!map_set_path(&merged, segs, scnt, nv, arena)) {
            femu_btree_destroy(out_final_tree);
            return FEMU_SVC_ERR_OOM;
          }
        }
      } else {
        merged = op->update_fields;
      }
      if (!fs_cut_to_micros(&merged, arena)) {
        femu_btree_destroy(out_final_tree);
        return FEMU_SVC_ERR_OOM;
      }

      bool tf_oom = false;
      const char *problem = NULL;
      if (!apply_field_transforms_ast(op->transforms,
                                      op->transform_count,
                                      femu_services_i128_to_ts(request_ns),
                                      &merged,
                                      arena,
                                      &staged[i].transform_results,
                                      &staged[i].transform_result_count,
                                      &tf_oom,
                                      &problem)) {
        femu_btree_destroy(out_final_tree);
        bool release;
        femu_svc_err_t refusal = (femu_svc_err_t)femu_fs_transform_refusal(tf_oom, problem != NULL, tx != NULL, &release);
        if (release) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return problem != NULL ? fs_record_error(svc, refusal, problem) : refusal;
      }
      if (fs_fields_refused(svc, arena, op->doc_name, &merged, true) || !validate_fields_map_write(&merged, svc->profile.firestore_enterprise) ||
          !femu_fs_document_fits(femu_fs_document_name_size(op->doc_name), fs_value_size(&merged, 0U), svc->profile.firestore_enterprise)) {
        goto invalid_write;
      }
      femu_svc_err_t cerr = fs_index_charge(svc, op->doc_name, &merged, now, arena, &staged[i].charge);
      if (cerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, cerr)) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
        return cerr;
      }

      bool has_exists = op->has_precond && op->precond.has_exists;
      bool update = femu_fs_rule_is_update(op->has_precond, has_exists, has_exists && op->precond.exists,
                                            op->has_precond && op->precond.has_update_time, staged[i].had_existing);
      staged[i].rule_method = update ? FEMU_CEL_METHOD_UPDATE : FEMU_CEL_METHOD_CREATE;
      staged[i].after_doc.name = op->doc_name;
      staged[i].after_doc.fields_map = merged;
      staged[i].after_doc.create_time = staged[i].had_existing ? staged[i].before_doc.create_time : commit_ts;
      bool unchanged = staged[i].had_existing &&
                       femu_fs_stored_equal(&staged[i].before_doc.fields_map, &merged);
      if (unchanged) {
        staged[i].after_doc.update_time = staged[i].before_doc.update_time;
        staged[i].update_time = staged[i].before_doc.update_time;
      } else {
        staged[i].after_doc.update_time = commit_ts;
        staged[i].update_time = commit_ts;
        staged[i].changed = true;
        if (!save_stored_doc(out_final_tree, &staged[i].after_doc, arena, svc->profile.firestore_enterprise)) {
          femu_btree_destroy(out_final_tree);
          return FEMU_SVC_ERR_OOM;
        }
        actual_mut = true;
      }
    }
  }

  /* Production prices a commit, not each document (reference `check_commit_charge`): the create charges of the
   * documents the batch leaves written, each counted once by its last write (a verify leaves it as it was). Every
   * route here sums (`sums_commit_charges`); the managed chunks it exempts are not staged through this function.
   * Group writes by document name in O(W log W) so commit charge, trigger staging, and history replacement stay linear. */
  if (wcnt > 0U) {
    fs_doc_ord_t *ord = (fs_doc_ord_t *)femu_arena_alloc(arena, wcnt * sizeof(*ord));
    if (ord == NULL) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < wcnt; i++) {
      ord[i].name = staged[i].doc_name;
      ord[i].idx = i;
    }
    if (wcnt > 1U) qsort(ord, wcnt, sizeof(*ord), cmp_doc_ord);
    uint64_t total = 0U;
    for (size_t g = 0U; g < wcnt;) {
      size_t end = g + 1U;
      while (end < wcnt && femu_slice_eq(ord[end].name, ord[g].name)) end++;
      size_t first = ord[g].idx;
      size_t last_nv = first;
      bool any_changed = false;
      for (size_t k = g; k < end; k++) {
        size_t idx = ord[k].idx;
        if (staged[idx].changed) {
          if (!any_changed) staged[idx].is_first_changed = true;
          any_changed = true;
        }
        if (!staged[idx].is_verify) last_nv = idx;
      }
      staged[first].is_first_for_doc = true;
      staged[first].any_changed_for_doc = any_changed;
      staged[first].last_non_verify_idx = last_nv;
      if (!staged[last_nv].is_verify) total = femu_fs_charge_add(total, staged[last_nv].charge);
      g = end;
    }
    if (femu_fs_commit_charge(total) != FEMU_FS_CHARGE_OK) {
      femu_btree_destroy(out_final_tree);
      if (tx != NULL) { tx_slot_release_resources(svc, tx); tx->state = FEMU_TX_SLOT_TERMINATED; }
      return fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, FEMU_FS_TRANSACTION_TOO_BIG_TEXT);
    }
  }

  /* Evaluate Security Rules (`get()` = pre-batch store, `getAfter()` = `out_final_tree`) */
  if (rules != 0U && wcnt > 0U) {
    svc_read_budget_t commit_budget;
    memset(&commit_budget, 0, sizeof(commit_budget));
    for (size_t i = 0U; i < wcnt; i++) {
      uint32_t payload = femu_fs_rules_payload(staged[i].is_verify, staged[i].is_delete);
      bool inc_req = payload != 0U;
      const femu_value_t *req_f = payload == 2U ? &staged[i].after_doc.fields_map : NULL;
      femu_svc_err_t rerr = check_firestore_rules_query(
          svc,
          &staged[i].vw,
          staged[i].rule_method,
          auth,
          false,
          request_ns,
          staged[i].had_existing ? &staged[i].before_doc.fields_map : NULL,
          inc_req,
          req_f,
          false,
          0LL,
          false,
          0LL,
          NULL,
          out_final_tree,
          FEMU_CEL_DOC_READS_SINGLE,
          &commit_budget,
          false, NULL, NULL,
          arena);
      if (rerr != FEMU_SVC_OK) {
        femu_btree_destroy(out_final_tree);
        if (femu_fs_stage_terminates(tx != NULL, rerr)) {
          tx_slot_release_resources(svc, tx);
          tx->state = FEMU_TX_SLOT_TERMINATED;
        }
        return rerr;
      }
    }
  }
  if (held_precond != FEMU_SVC_OK) {
    femu_btree_destroy(out_final_tree);
    if (tx != NULL) {
      tx_slot_release_resources(svc, tx);
      tx->state = FEMU_TX_SLOT_TERMINATED;
      tx->commit_refused = svc->profile.kind == FEMU_PROFILE_STRICT;
    }
    return fs_precond_refusal(svc, held_precond, &ops[held_precond_index], &staged[held_precond_index],
                              arena, out_rest_precond_target);
  }

  /* Another active read-write transaction's locks: the write waits or is refused, and changes
   * nothing (a deadlock victim among the requester and the holders has ended already). */
  if (extent == 1U) {
    tx_lock_change_t *chs = (tx_lock_change_t *)femu_arena_alloc(arena, wcnt * sizeof(*chs));
    if (chs == NULL) {
      femu_btree_destroy(out_final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    for (size_t i = 0U; i < wcnt; i++) {
      chs[i].name = staged[i].doc_name;
      chs[i].after = femu_slice_from_bytes(NULL, 0U);
      chs[i].has_after = femu_btree_get(out_final_tree, staged[i].doc_name, &chs[i].after);
      chs[i].has_transform = ops[i].transform_count > 0U;
    }
    femu_tx_entry_t *own = (tx != NULL && tx->state == FEMU_TX_SLOT_ACTIVE_RW) ? tx : NULL;
    femu_svc_err_t lerr = tx_lock_check(svc, own, tx_compute_db_hash64(proj, db), chs, wcnt, now, arena);
    if (lerr != FEMU_SVC_OK) {
      femu_btree_destroy(out_final_tree);
      return lerr;
    }
  }

  *out_staged = staged;
  *out_commit_ns = commit_ns;
  *out_has_mutation = actual_mut;
  *out_tx = tx;
  return FEMU_SVC_OK;

invalid_write:
  femu_btree_destroy(out_final_tree);
  if (tx != NULL) {
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
  }
  return FEMU_SVC_ERR_INVALID_ARGUMENT;
}

/* Two-phase atomic batch commit: pre-stages and reserves all matching Cloud Functions trigger
 * payloads BEFORE adopting `final_tree`. If outbox reservation fails, rolls back `final_tree`
 * and returns the corresponding error without mutating `svc->firestore_store`. */
static femu_svc_err_t try_commit_staged_write_batch(femu_services_t *svc, femu_slice_t proj, femu_slice_t db,
                                          femu_cow_btree_t *final_tree,
                                          const fs_staged_write_t *staged,
                                          size_t wcnt,
                                          const femu_cel_auth_t *auth,
                                          bool admin_bypass,
                                          bool has_mutation,
                                          femu_i128_t now,
                                          femu_i128_t commit_ns,
                                          femu_tx_entry_t *tx) {
  /* stage_write_batch included this prefix in the same fork and checked the sum. */
  if (tx) wcnt += tx->pipeline_count;
  if (has_mutation) {
    femu_fs_timeline_t *timeline = fs_timeline_prepare_commit(svc, proj, db, now);
    if (timeline == NULL) {
      femu_btree_destroy(final_tree);
      return FEMU_SVC_ERR_OOM;
    }
    if (svc->on_fs_stage_mutated != NULL && staged != NULL) {
      /* One change per document, from its pre-commit state to its final state (`store.rs` stages writes in
       * a per-path map: `before` is read once, later writes to the same path see the working copy). */
      for (size_t i = 0U; i < wcnt; i++) {
        if (!staged[i].is_first_for_doc) continue;
        femu_slice_t name = staged[i].doc_name;
        bool changed = staged[i].any_changed_for_doc;
        size_t last = staged[i].last_non_verify_idx;
        const femu_fs_doc_t *before = staged[i].had_existing ? &staged[i].before_doc : NULL;
        uint32_t image = femu_fs_trigger_image(changed, before != NULL, staged[last].is_verify, staged[last].is_delete);
        if (image == 0U) continue;
        const femu_fs_doc_t *after = image == 1U ? before : image == 3U ? &staged[last].after_doc : NULL;
        if (!svc->on_fs_stage_mutated(svc->trigger_ctx, name, before, after, auth, admin_bypass, commit_ns)) {
          if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
          femu_btree_destroy(final_tree);
          /* A worker retrying a full reserve would hold the invocation needed to drain it. */
          return fs_record_error(svc, svc->worker_firestore ? FEMU_SVC_ERR_FAILED_PRECONDITION : FEMU_SVC_ERR_RESOURCE_EXHAUSTED,
                                 "Functions EventOutbox capacity exhausted");
        }
      }
    }
    if (!history_fits_live_budget(svc, final_tree, timeline->project, timeline->database)) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      femu_btree_destroy(final_tree);
      return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
    }
    for (size_t i = 0; staged && i < wcnt; i++) {
      if (staged[i].is_first_changed) history_replace(svc, timeline, staged[i].doc_name);
    }
    femu_btree_adopt_fork(svc->firestore_store, final_tree);
    record_firestore_commit(svc, timeline, commit_ns);
    /* Retain one scoped change. Lagging streams and larger batches use the full resync. */
    if (staged && wcnt == 1U && staged[0].doc_name.len < sizeof(svc->ui_change_path)) {
      memcpy(svc->ui_change_path, staged[0].doc_name.ptr, staged[0].doc_name.len);
      svc->ui_change_path[staged[0].doc_name.len] = 0;
      svc->ui_change_kind = staged[0].is_delete ? "deleted" : staged[0].had_existing ? "updated" : "created";
      svc->ui_change_seq = svc->mutation_seq;
    }
    if (svc->on_trigger_batch_commit != NULL) {
      svc->on_trigger_batch_commit(svc->trigger_ctx);
    }
  } else {
    /* A non-mutating commit still consumes its commit time unless it is an empty commit of a
     * transaction that already performed a read (`store.rs:4920-4925`). */
    if (!femu_fs_commit_keeps_clock(tx != NULL, wcnt, tx != NULL && tx->read_performed)) {
      femu_svc_err_t err = fs_advance_commit_clock(svc, proj, db, now, commit_ns);
      if (err != FEMU_SVC_OK) {
        femu_btree_destroy(final_tree);
        return err;
      }
    }
    femu_btree_destroy(final_tree);
  }
  if (tx != NULL) {
    tx_slot_release_resources(svc, tx);
    tx->state = FEMU_TX_SLOT_TERMINATED;
  }
  return FEMU_SVC_OK;
}

static bool parse_json_transforms_array(const femu_json_val_t *jarr,
                                        femu_arena_t *arena,
                                        const femu_field_transform_t **out_tfs,
                                        size_t *out_cnt,
                                        bool *out_oom,
                                        const char **out_problem,
                                        const char *bad_array_message, size_t row, const char *prefix) {
  *out_tfs = NULL;
  *out_cnt = 0U;
  if (jarr == NULL) return true;
  if (jarr->kind != FEMU_JSON_ARRAY) {
    *out_problem = bad_array_message;
    return false;
  }
  size_t cnt = jarr->u.array_val.count;
  if (cnt == 0U) return true;

  femu_field_transform_t *tfs =
      (femu_field_transform_t *)femu_arena_calloc(arena, cnt, sizeof(femu_field_transform_t));
  if (tfs == NULL) {
    if (out_oom != NULL) *out_oom = true;
    return false;
  }
  for (size_t t = 0U; t < cnt; t++) {
    const femu_json_val_t *tf = &jarr->u.array_val.items[t];
    const femu_json_val_t *jfp = femu_json_object_get(tf, femu_slice_from_cstr("fieldPath"));
    if (jfp == NULL || jfp->kind != FEMU_JSON_STRING) {
      *out_problem = "fieldTransform.fieldPath is required";
      return false;
    }
    tfs[t].field_path = jfp->u.str_val;

    const femu_json_val_t *jsv = fs_json_nonnull_field(tf, "setToServerValue");
    const femu_json_val_t *jinc = fs_json_nonnull_field(tf, "increment");
    const femu_json_val_t *jmax = fs_json_nonnull_field(tf, "maximum");
    const femu_json_val_t *jmin = fs_json_nonnull_field(tf, "minimum");
    const femu_json_val_t *japp = fs_json_nonnull_field(tf, "appendMissingElements");
    const femu_json_val_t *jrem = fs_json_nonnull_field(tf, "removeAllFromArray");
    const uint32_t operation_count = femu_fs_rest_oneof_count(jsv != NULL, jinc != NULL, jmax != NULL,
                                                            jmin != NULL, japp != NULL, jrem != NULL);
    uint32_t tag = femu_fs_transform_tag(operation_count, jsv != NULL, jinc != NULL, jmax != NULL, jmin != NULL, japp != NULL);
    if (tag == 0U || tag == 7U) {
      *out_problem = tag == 0U ? "fieldTransform without a transform" : kFsPayloadInvalid;
      return false;
    }

    const fs_json_value_path_t write = {.prefix = "writes", .index = row};
    const fs_json_value_path_t transform = {.parent = &write, .prefix = prefix, .index = t};
    fs_json_value_path_t path = {.parent = &transform, .index = SIZE_MAX};
    if (tag == FEMU_FT_REQUEST_TIME) {
      bool text = jsv->kind == FEMU_JSON_STRING;
      uint32_t value = femu_fs_server_value(jsv->kind, jsv->kind == FEMU_JSON_INT64 ? jsv->u.int64_val : 0LL,
                                            text && femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("REQUEST_TIME")),
                                            text && femu_slice_eq(jsv->u.str_val, femu_slice_from_cstr("SERVER_VALUE_UNSPECIFIED")));
      if (value > 1U) {
        *out_problem = value == 2U ? "unknown setToServerValue" : "setToServerValue must be a string or enum number";
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)value;
    } else if (tag <= FEMU_FT_MINIMUM) {
      const femu_json_val_t *jop = tag == FEMU_FT_INCREMENT ? jinc : tag == FEMU_FT_MAXIMUM ? jmax : jmin;
      if (!json_to_value_depth(jop, arena, 0U, &tfs[t].operand, out_oom, false)) {
        path.prefix = tag == FEMU_FT_INCREMENT ? "increment" : tag == FEMU_FT_MAXIMUM ? "maximum" : "minimum";
        if (!*out_oom) *out_problem = fs_json_value_problem_ex(jop, &path, arena, NULL, NULL);
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)tag;
    } else {
      const femu_json_val_t *jarr_op = tag == FEMU_FT_APPEND_MISSING ? japp : jrem;
      path.prefix = tag == FEMU_FT_APPEND_MISSING ? "append_missing_elements.values" : "remove_all_from_array.values";
      if (!parse_json_array_value_payload(jarr_op, arena, &tfs[t].operand, out_oom, out_problem, path)) {
        return false;
      }
      tfs[t].kind = (femu_ft_kind_t)tag;
    }
  }
  *out_tfs = tfs;
  *out_cnt = cnt;
  return true;
}

static bool parse_json_write_mask(const femu_json_val_t *mask, femu_arena_t *arena, fs_write_op_t *op,
                                  bool *out_oom, const char **out_problem) {
  if (mask == NULL) return true;
  static const char *const keys[] = {"fieldPaths"};
  if (mask->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(mask, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  /* The standalone transform supplies its own empty mask. JSON still validates a supplied mask. */
  op->has_update_mask = op->kind != FEMU_WOP_TRANSFORM;
  const femu_json_val_t *paths = fs_json_nonnull_field(mask, "fieldPaths");
  bool array = paths != NULL && paths->kind == FEMU_JSON_ARRAY;
  size_t count = array ? paths->u.array_val.count : 0U;
  uint32_t storage = femu_fs_mask_storage(op->kind, paths != NULL, array, count, SIZE_MAX / sizeof(femu_slice_t));
  if (storage == 1U) {
    *out_problem = "mask.fieldPaths must be an array";
    return false;
  }
  if (storage == 2U) {
    *out_oom = true;
    return false;
  }
  femu_slice_t *stored = NULL;
  if (storage == 3U) {
    stored = (femu_slice_t *)femu_arena_calloc(arena, count, sizeof(*stored));
    if (stored == NULL) {
      *out_oom = true;
      return false;
    }
    op->update_mask = (femu_fs_mask_t){.field_paths = stored, .count = count};
  }
  for (size_t i = 0U; i < count; ++i) {
    const femu_json_val_t *path = &paths->u.array_val.items[i];
    if (path->kind != FEMU_JSON_STRING) {
      *out_problem = "field paths must be strings";
      return false;
    }
    if (stored != NULL) stored[i] = path->u.str_val;
  }
  return true;
}

static bool parse_json_write_payload(const femu_json_val_t *wi, size_t row,
                                     femu_arena_t *arena,
                                     fs_write_op_t *out_op,
                                     bool *out_oom,
                                     const char **out_problem) {
  if (out_oom != NULL) *out_oom = false;
  static const char *const keys[] = {"delete", "update", "transform", "verify", "updateMask", "updateTransforms",
                                    "currentDocument"};
  if (wi == NULL || wi->kind != FEMU_JSON_OBJECT || !fs_json_keys_within(wi, keys, sizeof(keys) / sizeof(keys[0]))) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  memset(out_op, 0, sizeof(*out_op));

  const femu_json_val_t *jdel = fs_json_nonnull_field(wi, "delete");
  const femu_json_val_t *jupd = fs_json_nonnull_field(wi, "update");
  const femu_json_val_t *jtr = fs_json_nonnull_field(wi, "transform");
  const femu_json_val_t *jver = fs_json_nonnull_field(wi, "verify");

  const uint32_t operation_count = femu_fs_rest_oneof_count(jdel != NULL, jupd != NULL, jtr != NULL, jver != NULL,
                                                          false, false);
  uint32_t operation = femu_fs_write_selector(operation_count, jdel != NULL, jupd != NULL, jtr != NULL);
  if (operation == 5U) {
    *out_problem = kFsPayloadInvalid;
    return false;
  }
  const femu_field_transform_t *document_transforms = NULL;
  size_t document_count = 0U;
  if (operation == FEMU_WOP_DELETE) {
    if (jdel->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_DELETE;
    out_op->doc_name = jdel->u.str_val;
  } else if (operation == FEMU_WOP_VERIFY) {
    if (jver->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_VERIFY;
    out_op->doc_name = jver->u.str_val;
  } else if (operation == FEMU_WOP_UPDATE) {
    if (jupd->kind != FEMU_JSON_OBJECT) return false;
    const femu_json_val_t *jn = femu_json_object_get(jupd, femu_slice_from_cstr("name"));
    if (jn == NULL || jn->kind != FEMU_JSON_STRING) return false;
    out_op->kind = FEMU_WOP_UPDATE;
    out_op->doc_name = jn->u.str_val;
    /* Decoding stored root names happens after conversion of the request's JSON values. */
    if (!parse_doc_fields_object(jupd, arena, &out_op->update_fields, NULL, out_oom, false, NULL)) return false;
  } else if (operation == FEMU_WOP_TRANSFORM) {
    static const char *const transform_keys[] = {"document", "fieldTransforms"};
    if (jtr->kind != FEMU_JSON_OBJECT) {
      *out_problem = "transform must be an object";
      return false;
    }
    if (!fs_json_keys_within(jtr, transform_keys, sizeof(transform_keys) / sizeof(transform_keys[0]))) {
      *out_problem = kFsPayloadInvalid;
      return false;
    }
    const femu_json_val_t *jdn = femu_json_object_get(jtr, femu_slice_from_cstr("document"));
    out_op->kind = FEMU_WOP_TRANSFORM;
    out_op->doc_name = jdn != NULL && jdn->kind == FEMU_JSON_STRING ? jdn->u.str_val : femu_slice_from_cstr("");
    const femu_json_val_t *inner = fs_json_nonnull_field(jtr, "fieldTransforms");
    if (!parse_json_transforms_array(inner, arena, &document_transforms, &document_count, out_oom, out_problem,
                                     "fieldTransforms must be an array", row, "transform.field_transforms")) return false;
    out_op->empty_document_transforms = document_count == 0U;
  }

  if (!parse_json_write_mask(fs_json_nonnull_field(wi, "updateMask"), arena, out_op, out_oom, out_problem)) return false;
  if (!parse_json_transforms_array(fs_json_nonnull_field(wi, "updateTransforms"), arena, &out_op->transforms,
                                   &out_op->transform_count, out_oom, out_problem, "updateTransforms must be an array", row, "update_transforms")) {
    return false;
  }
  if (document_count == 0U) return true;
  if (out_op->transform_count == 0U) {
    out_op->transforms = document_transforms;
    out_op->transform_count = document_count;
    return true;
  }

  /* Decode and apply updateTransforms before the standalone operation's fieldTransforms. */
  uint64_t total = 0ULL;
  if (!femu_checked_add_u64(out_op->transform_count, document_count, SIZE_MAX / sizeof(*document_transforms), &total)) {
    *out_oom = true;
    return false;
  }
  femu_field_transform_t *combined = (femu_field_transform_t *)femu_arena_alloc(arena, (size_t)total * sizeof(*combined));
  if (combined == NULL) {
    *out_oom = true;
    return false;
  }
  memcpy(combined, out_op->transforms, out_op->transform_count * sizeof(*combined));
  memcpy(combined + out_op->transform_count, document_transforms, document_count * sizeof(*combined));
  out_op->transforms = combined;
  out_op->transform_count = (size_t)total;
  return true;
}

static bool parse_json_write_op(const femu_json_val_t *wi, size_t row, femu_arena_t *arena, fs_write_op_t *out_op,
                                bool *out_oom, const char **out_problem) {
  if (!parse_json_write_payload(wi, row, arena, out_op, out_oom, out_problem)) return false;
  const femu_json_val_t *condition = fs_json_nonnull_field(wi, "currentDocument");
  out_op->has_precond = condition != NULL;
  return condition == NULL || parse_json_precond(condition, &out_op->precond, out_problem);
}

/* A decoded write shape is checked only after the entire request converts from JSON. */
static const char *fs_rest_write_decode_problem(const fs_write_op_t *op, femu_arena_t *arena) {
  uint32_t issue = femu_fs_write_shape_issue(op->has_precond, op->has_precond && op->precond.has_exists,
                                              op->has_precond && op->precond.has_update_time, op->kind, op->empty_document_transforms);
  if (issue == 1U) {
    return "invalid query: precondition without condition_type";
  }
  for (size_t t = 0U; t < op->transform_count; t++) {
    const femu_slice_t path = op->transforms[t].field_path;
    fs_fp_fault_t fault;
    if (!fs_field_path_scan(path, &fault, false)) {
      if (fault.kind == FS_FP_EMPTY_SEGMENT) {
        return fs_fmt(arena, "invalid field path: field path segment %zu is empty", (size_t)fault.segment);
      }
      return fs_rest_mask_fault_message(arena, path, fault);
    }
    if (op->transforms[t].kind == FEMU_FT_SERVER_VALUE_UNSPECIFIED) {
      return "invalid query: set_to_server_value must be REQUEST_TIME";
    }
  }
  if (issue == 2U) return "empty write operation";
  if (issue == 3U) {
    return "invalid query: document transform without field transforms";
  }
  return NULL;
}

/* A delete or verify cannot carry an update mask, even when its list of paths is empty. */
static femu_svc_err_t fs_rest_write_mask_check(femu_services_t *svc, femu_arena_t *arena, const fs_write_op_t *op) {
  uint32_t action = femu_fs_mask_action(op->has_update_mask, op->kind);
  if (action == 0U) return FEMU_SVC_OK;
  if (action == 2U) {
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                           "invalid query: update_mask is only valid with an update operation");
  }
  return fs_rest_mask_check(svc, arena, &op->update_mask, false);
}

/* Commit decodes a root name as one stored segment, so dots in the spelling are literal. */
static const char *fs_rest_stored_root_refusal(const femu_json_val_t *write, femu_arena_t *arena) {
  const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
  const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
  if (!fields || fields->kind != FEMU_JSON_OBJECT) return NULL;
  for (size_t i = 0U; i < fields->u.object_val.count; ++i) {
    femu_slice_t key = fields->u.object_val.members[i].key;
    switch (femu_firestore_validate_field_name(key, false)) {
      case FEMU_PATH_ERR_EMPTY_ID: return "The property.name is the empty string.";
      case FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED:
        return fs_fmt(arena, "field name %.*s is reserved", (int)key.len, (const char *)key.ptr);
      case FEMU_PATH_ERR_ID_TOO_LONG:
        return fs_fmt(arena, "invalid field path: segment 0 is %zu bytes, maximum is 1500", key.len);
      case FEMU_PATH_ERR_CONTROL_CHAR:
        for (size_t j = 0U; j < key.len; ++j) {
          if (femu_fs_fp_control_at(key.ptr, key.len, j)) return fs_fmt(arena, "invalid field path: control character at byte %zu", j);
        }
        break;
      default: break;
    }
  }
  return NULL;
}

static int fs_slice_qsort_cmp(const void *a, const void *b) {
  const femu_slice_t *left = (const femu_slice_t *)a;
  const femu_slice_t *right = (const femu_slice_t *)b;
  size_t prefix = left->len < right->len ? left->len : right->len;
  int order = prefix == 0U ? 0 : memcmp(left->ptr, right->ptr, prefix);
  return femu_fs_sort_order(order, left->len, right->len);
}

/* BatchGetDocuments answers the found documents first, in name order, then the missing names in
 * name order (reference `local.rs`). Reorders `names` in place; each name is returned once. */
static bool fs_batch_get_order(const femu_cow_btree_t *tree, femu_slice_t *names, size_t *name_count,
                               femu_arena_t *arena, femu_fs_doc_t **docs, size_t *found_count) {
  *docs = NULL;
  *found_count = 0U;
  size_t count = *name_count;
  uint32_t storage = femu_fs_clone_count(count != 0U, count, SIZE_MAX / sizeof(femu_slice_t));
  if (storage != 1U) return storage == 0U;
  qsort(names, count, sizeof(femu_slice_t), fs_slice_qsort_cmp);
  size_t unique = 1U;
  for (size_t i = 1U; i < count; i++) {
    if (!femu_slice_eq(names[unique - 1U], names[i])) names[unique++] = names[i];
  }
  *name_count = count = unique;
  /* Only the found prefix has documents. Missing names follow in sorted order. */
  if (count > SIZE_MAX / sizeof(femu_fs_doc_t)) return false;
  *docs = femu_arena_alloc(arena, count * sizeof(femu_fs_doc_t));
  femu_slice_t *missing = femu_arena_alloc(arena, count * sizeof(femu_slice_t));
  if (*docs == NULL || missing == NULL) return false;
  size_t found_cnt = 0U;
  for (size_t i = 0U; i < count; i++) {
    bool exists = false;
    if (!load_stored_doc(tree, names[i], arena, &exists, &(*docs)[found_cnt])) return false;
    size_t dest = femu_fs_partition_step(i, found_cnt, count, exists, &found_cnt);
    if (dest == count) return false;
    if (exists) names[dest] = names[i];
    else missing[dest] = names[i];
  }
  if (found_cnt < count) memcpy(names + found_cnt, missing, (count - found_cnt) * sizeof(femu_slice_t));
  *found_count = found_cnt;
  return true;
}

/* One `WriteResult` as JSON: `{}` when it has neither an update time nor transform results. */
static void fs_put_write_result_json(svc_buf_t *rb, const fs_staged_write_t *w) {
  (void)sbuf_put_byte(rb, '{');
  uint32_t parts = femu_fs_write_result_parts(w->omit_update_time, w->transform_result_count);
  if (parts == 1U || parts == 3U) {
    char wtime[FEMU_RFC3339_MAX_BYTES];
    femu_i128_t w_inst = femu_i128_from_sec_nanos(w->update_time.seconds, w->update_time.nanos);
    (void)femu_format_rfc3339(w_inst, true, wtime, NULL);
    (void)sbuf_puts(rb, "\"updateTime\":\"");
    (void)sbuf_puts(rb, wtime);
    (void)sbuf_put_byte(rb, '"');
  }
  if (parts >= 2U) {
    if (parts == 3U) (void)sbuf_put_byte(rb, ',');
    (void)sbuf_puts(rb, "\"transformResults\":[");
    for (size_t t = 0U; t < w->transform_result_count; t++) {
      if (t > 0U) (void)sbuf_put_byte(rb, ',');
      if (!write_value_json(rb, &w->transform_results[t])) rb->oom = true;
    }
    (void)sbuf_put_byte(rb, ']');
  }
  (void)sbuf_put_byte(rb, '}');
}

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

/* --- PartitionQuery (reference `partition.rs`, `local.rs` partition_query, `rest/mod.rs`) ---
 *
 * A collection group ordered by `__name__` is split at sampled keys: a key is a sample when an
 * FNV-1a hash of its relative path is a multiple of 141; a request for `partitionCount` cursors
 * gets that many samples in the order of a second hash, returned in key order. A small group has no
 * sample, and so no cursor. The official emulator answers UNIMPLEMENTED; the reference serves it. */

#include "femu_fs_partition_rules.h"

#define FS_PARTITION_SHAPE_REFUSAL                                                                          \
  "PartitionQuery requires a collection group query ordered by __name__ only (no filters, order bys, limits, " \
  "offsets or cursors)"

typedef struct {
  uint64_t priority;
  size_t index; /* Position in key order */
} fs_partition_sample_t;

static int fs_partition_sample_cmp(const void *a, const void *b) {
  const fs_partition_sample_t *x = (const fs_partition_sample_t *)a;
  const fs_partition_sample_t *y = (const fs_partition_sample_t *)b;
  return femu_fs_partition_priority_cmp(x->priority, x->index, y->priority, y->index);
}

static int fs_size_cmp(const void *a, const void *b) {
  size_t x = *(const size_t *)a;
  size_t y = *(const size_t *)b;
  return femu_fs_partition_index_cmp(x, y);
}

bool femu_fs_partition_is_sample(femu_slice_t relative_path) {
  return femu_fs_partition_sample(fs_partition_key_hash((const uint8_t *)"sample", sizeof("sample") - 1U, relative_path.ptr, relative_path.len));
}

femu_svc_err_t femu_fs_partition_cursors(const femu_slice_t *names,
                                         size_t name_count,
                                         size_t count,
                                         femu_arena_t *arena,
                                         size_t **out_idx,
                                         size_t *out_n) {
  *out_idx = NULL;
  *out_n = 0U;
  if (name_count == 0U || count == 0U) return FEMU_SVC_OK;
  if (name_count > SIZE_MAX / sizeof(fs_partition_sample_t)) return FEMU_SVC_ERR_OOM;
  fs_partition_sample_t *samples =
      (fs_partition_sample_t *)femu_arena_alloc(arena, name_count * sizeof(fs_partition_sample_t));
  if (samples == NULL) return FEMU_SVC_ERR_OOM;
  size_t n = 0U;
  for (size_t i = 0U; i < name_count; i++) {
    femu_doc_path_view_t vw;
    if (femu_firestore_parse_document_path(names[i], &vw) != FEMU_PATH_OK) continue;
    if (!femu_fs_partition_is_sample(vw.relative_path)) continue;
    samples[n].priority = fs_partition_key_hash((const uint8_t *)"priority", sizeof("priority") - 1U, vw.relative_path.ptr, vw.relative_path.len);
    samples[n].index = i;
    n++;
  }
  if (n == 0U) return FEMU_SVC_OK;
  qsort(samples, n, sizeof(samples[0]), fs_partition_sample_cmp);
  size_t take = femu_fs_listing_emit(n, 0U, count);
  size_t *idx = (size_t *)femu_arena_alloc(arena, take * sizeof(size_t));
  if (idx == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < take; i++) idx[i] = samples[i].index;
  qsort(idx, take, sizeof(size_t), fs_size_cmp);
  *out_idx = idx;
  *out_n = take;
  return FEMU_SVC_OK;
}

static bool fs_partition_has_unary_key(const femu_query_filter_t *filter) {
  if (filter == NULL) return false;
  if (femu_fs_query_leaf_kind(filter->kind)) {
    femu_slice_t path = filter->field_path;
    return femu_partition_unary_key(filter->kind == FEMU_FILTER_UNARY, path.len && fs_partition_key(path.ptr, path.len));
  }
  for (size_t i = 0U; i < filter->sub_count; i++) {
    if (fs_partition_has_unary_key(&filter->subfilters[i])) return true;
  }
  return false;
}

const char *femu_fs_partition_check_query(const femu_structured_query_t *sq,
                                          bool production_refusals,
                                          bool *out_split) {
  *out_split = false;
  uint32_t shape = femu_fs_partition_shape(sq->collection_id.len == 0U, sq->all_descendants, sq->has_limit,
                                            sq->offset, production_refusals, sq->select_present, sq->start_at.present,
                                            sq->end_at.present, sq->order_count);
  switch (shape) {
    case FEMU_FS_PARTITION_EMPTY: return NULL;
    case FEMU_FS_PARTITION_DIRECT_ONLY: return "Query must select all descendant collections.";
    case FEMU_FS_PARTITION_LIMIT: return "Query limit is not supported.";
    case FEMU_FS_PARTITION_OFFSET: return "Query offset is not supported.";
    case FEMU_FS_PARTITION_MASK: return "Property masks are not supported.";
    case FEMU_FS_PARTITION_START: return "Query start cursors are not supported.";
    case FEMU_FS_PARTITION_END: return "Query end cursors are not supported.";
    default: break;
  }
  for (size_t i = 0U; i < sq->order_count; i++) {
    femu_slice_t path = sq->order_by[i].field_path;
    if (!femu_fs_listing_key_order(path.len && fs_partition_key(path.ptr, path.len), sq->order_by[i].descending)) {
      return FS_PARTITION_SHAPE_REFUSAL;
    }
  }
  if (sq->where != NULL) return FS_PARTITION_SHAPE_REFUSAL;
  *out_split = true;
  return NULL;
}

/* The request a page token is bound to: the database, the group, the count, the read time asked
 * for, and the session (a token from before a reset or a wipe is refused). `version` is folded in
 * in big-endian order, so a token cannot be edited to read another snapshot. */
static uint64_t fs_partition_fingerprint(const femu_services_t *svc,
                                         femu_slice_t proj,
                                         femu_slice_t db,
                                         femu_slice_t collection_id,
                                         size_t count,
                                         bool has_read_time,
                                         femu_i128_t read_time) {
  char nums[96];
  int n = snprintf(nums, sizeof(nums), "%zu|%d|%lld|%llu", count, has_read_time ? 1 : 0,
                   (long long)read_time.hi, (unsigned long long)read_time.lo);
  uint64_t h = fs_fnv1a(0xCBF29CE484222325ULL, (const uint8_t *)"PartitionQuery", sizeof("PartitionQuery") - 1U);
  h = fs_fnv1a(h, proj.ptr, proj.len);
  h = fs_fnv1a(h, db.ptr, db.len);
  h = fs_fnv1a(h, collection_id.ptr, collection_id.len);
  h = fs_fnv1a(h, (const uint8_t *)nums, femu_fs_partition_text_len(n, sizeof(nums)));
  return fs_fnv1a_session(h, fs_database_generation(svc, proj, db));
}

/* One page of cursors: document names in key order, and the token of the next page (empty on the last). */
typedef struct {
  const femu_slice_t *names;
  size_t name_count;
  char next_token[96];
  size_t next_token_len;
} fs_partition_page_t;

/* The first non-key leaf in a kindless filter supplies the diagnostic. Field comparisons precede unary tests. */
static const femu_query_filter_t *fs_partition_non_key_filter(const femu_query_filter_t *filter) {
  if (filter == NULL) return NULL;
  if (femu_fs_query_leaf_kind(filter->kind)) {
    femu_slice_t path = filter->field_path;
    return path.len && fs_partition_key(path.ptr, path.len) ? NULL : filter;
  }

  const femu_query_filter_t *first = NULL;
  for (size_t i = 0U; i < filter->sub_count; i++) {
    const femu_query_filter_t *leaf = fs_partition_non_key_filter(&filter->subfilters[i]);
    if (leaf == NULL) continue;
    int cmp = first && leaf->kind == first->kind ? cmp_field_path_canonical(leaf->field_path, first->field_path) : 0;
    if (femu_fs_partition_prefer(first != NULL, leaf->kind, first ? first->kind : 0U, cmp)) first = leaf;
  }
  return first;
}

typedef struct {
  femu_slice_t field;
  size_t position;
} fs_partition_order_field_t;

static int fs_partition_field_cmp(const void *left, const void *right) {
  const fs_partition_order_field_t *a = left, *b = right;
  int diff = femu_slice_cmp(a->field, b->field);
  return diff != 0 ? diff : femu_fs_partition_index_cmp(a->position, b->position);
}

static femu_svc_err_t fs_partition_field_error(femu_services_t *svc, femu_arena_t *arena, const char *reason,
                                               femu_slice_t path) {
  femu_slice_t field;
  if (!canonical_field_path(path, arena, &field)) return FEMU_SVC_ERR_OOM;
  bool cut;
  int n = (int)femu_fs_echo_len(field.ptr, field.len, &cut);
  return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT,
                         fs_fmt(arena, "%s%.*s%s", reason, n, (const char *)field.ptr, cut ? "..." : ""));
}

static femu_svc_err_t fs_partition_strict_order(femu_services_t *svc, femu_arena_t *arena, const femu_structured_query_t *sq) {
  if (fs_partition_has_unary_key(sq->where))
    return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "__key__ filter value must be a Key");
  if (sq->collection_id.len == 0U) {
    const femu_query_filter_t *filter = fs_partition_non_key_filter(sq->where);
    if (filter != NULL) return fs_partition_field_error(svc, arena, "kind is required for filter: ", filter->field_path);
    for (size_t i = 0U; i < sq->order_count; i++) {
      femu_slice_t path = sq->order_by[i].field_path;
      if (!femu_fs_listing_key_order(path.len && fs_partition_key(path.ptr, path.len), sq->order_by[i].descending))
        return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, "kind is required for all orders except __key__ ascending");
    }
  }
  if (sq->order_count < 2U) return FEMU_SVC_OK;

  /* Select the first repeated clause in request order without a quadratic scan. */
  if (sq->order_count > SIZE_MAX / sizeof(fs_partition_order_field_t)) return FEMU_SVC_ERR_OOM;
  fs_partition_order_field_t *sorted = femu_arena_alloc(arena, sq->order_count * sizeof(*sorted));
  if (sorted == NULL) return FEMU_SVC_ERR_OOM;
  for (size_t i = 0U; i < sq->order_count; i++) {
    femu_slice_t field = sq->order_by[i].field_path;
    if (memchr(field.ptr, '`', field.len) != NULL && !canonical_field_path(field, arena, &field)) return FEMU_SVC_ERR_OOM;
    sorted[i] = (fs_partition_order_field_t){field, i};
  }
  qsort(sorted, sq->order_count, sizeof(*sorted), fs_partition_field_cmp);
  size_t duplicate = sq->order_count;
  for (size_t i = 1U; i < sq->order_count; i++) {
    bool repeated = sorted[i].position < duplicate && femu_slice_eq(sorted[i - 1U].field, sorted[i].field);
    duplicate = femu_fs_partition_duplicate(duplicate, sorted[i].position, repeated);
  }
  if (duplicate == sq->order_count) return FEMU_SVC_OK;
  return fs_partition_field_error(svc, arena, "order by clause cannot contain duplicate fields ", sq->order_by[duplicate].field_path);
}

/* The rest of `local.rs` partition_query, shared by REST and gRPC: the query's shape, the page token, the version the
 * cuts are computed at, and the page. On a refusal with production's own text, returns INVALID_ARGUMENT (or
 * UNIMPLEMENTED for findNearest) with `*out_refusal` set; any other failure leaves it NULL. */
static femu_svc_err_t fs_partition_page(femu_services_t *svc,
                                        femu_slice_t proj,
                                        femu_slice_t db,
                                        const fs_partition_req_t *req,
                                        const femu_structured_query_t *sq,
                                        femu_i128_t now,
                                        femu_arena_t *arena,
                                        fs_partition_page_t *out,
                                        const char **out_refusal) {
  memset(out, 0, sizeof(*out));
  *out_refusal = NULL;
  /* Both transports pass the ordinary query checks even when the partition would be empty. */
  femu_svc_err_t err = validate_structured_query_shape(svc, arena, sq, proj, db);
  if (err != FEMU_SVC_OK) return err;
  if (svc->profile.kind == FEMU_PROFILE_STRICT) {
    err = fs_partition_strict_order(svc, arena, sq);
    if (err != FEMU_SVC_OK) return err;
  }
  femu_query_order_t *orders;
  size_t order_count;
  err = fs_prepare_query_order(svc, proj, db, sq, arena, &orders, &order_count);
  if (err != FEMU_SVC_OK) return err;
  err = validate_structured_query_limits(svc, arena, sq, sq->order_count);
  if (err != FEMU_SVC_OK) return err;
  err = fs_index_gate(svc, svc->assertion_firestore, svc->worker_firestore, proj, db, sq, false, NULL, 0U, FS_EXPLAIN_NONE, now, arena, NULL);
  if (err != FEMU_SVC_OK) return err;

  if (sq->find_nearest.present) {
    *out_refusal = "PartitionQuery does not support findNearest";
    return FEMU_SVC_ERR_UNIMPLEMENTED;
  }
  bool split = false;
  *out_refusal = femu_fs_partition_check_query(sq, svc->profile.kind == FEMU_PROFILE_STRICT, &split);
  if (*out_refusal != NULL) return FEMU_SVC_ERR_INVALID_ARGUMENT;

  uint64_t fingerprint = fs_partition_fingerprint(svc, proj, db, sq->collection_id, (size_t)req->count,
                                                  req->has_read_time, req->read_time);
  bool has_token_version = false;
  uint64_t token_version = 0U;
  uint64_t start = 0U;
  if (req->page_token.len > 0U) {
    uint64_t bound = 0U;
    size_t first_colon, second_colon;
    if (!femu_fs_partition_token(req->page_token.ptr, req->page_token.len, &first_colon, &second_colon, &token_version,
                                 &bound, &start)) {
      *out_refusal = "invalid page token";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (bound != femu_fs_fnv_word(fingerprint, token_version, false)) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    has_token_version = true;
  }
  /* New tokens pin a commit, so a write at the same clock instant cannot change a continuation. */
  femu_i128_t version_ns;
  const femu_cow_btree_t *rtree = svc->firestore_store;
  if (has_token_version) {
    version_ns.hi = 0;
    version_ns.lo = token_version;
    if (femu_i128_cmp(version_ns, eff_firestore_now(svc, proj, db, now)) > 0) {
      *out_refusal = "Invalid page token.";
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    femu_svc_err_t rerr = lookup_read_time_tree(svc, proj, db, version_ns, &rtree);
    if (rerr != FEMU_SVC_OK) return rerr;
  } else {
    femu_i128_t at = req->has_read_time ? req->read_time : eff_firestore_now(svc, proj, db, now);
    femu_svc_err_t rerr = lookup_read_time_snapshot(svc, proj, db, at, &rtree, &version_ns);
    if (rerr != FEMU_SVC_OK) return rerr;
  }

  size_t *cuts = NULL;
  size_t cut_count = 0U;
  femu_slice_t *names = NULL;
  if (split) {
    femu_fs_doc_t *docs = NULL;
    size_t dcnt = 0U;
    femu_svc_err_t qerr =
        femu_fs_run_query_ex(svc, proj, db, sq, rtree, false, NULL, true, now, arena, &docs, &dcnt, NULL);
    if (qerr != FEMU_SVC_OK) return qerr;
    if (dcnt > SIZE_MAX / sizeof(femu_slice_t)) return FEMU_SVC_ERR_OOM;
    names = (femu_slice_t *)femu_arena_alloc(arena, (dcnt > 0U ? dcnt : 1U) * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < dcnt; i++) names[i] = docs[i].name;
    femu_svc_err_t perr = femu_fs_partition_cursors(names, dcnt, (size_t)req->count, arena, &cuts, &cut_count);
    if (perr != FEMU_SVC_OK) return perr;
  }
  uint64_t page_end;
  if (!femu_fs_partition_page_end(start, cut_count, req->page_size > 0 ? (uint64_t)req->page_size : 0U, &page_end)) {
    *out_refusal = "invalid page_token";
    return FEMU_SVC_ERR_INVALID_ARGUMENT;
  }
  size_t end = (size_t)page_end;
  if (end > (size_t)start) {
    femu_slice_t *page_names = (femu_slice_t *)femu_arena_alloc(arena, (end - (size_t)start) * sizeof(femu_slice_t));
    if (page_names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = (size_t)start; i < end; i++) page_names[i - (size_t)start] = names[cuts[i]];
    out->names = page_names;
    out->name_count = end - (size_t)start;
  }
  if (end < cut_count) {
    if (version_ns.hi != 0) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    int n = snprintf(out->next_token, sizeof(out->next_token), "%llu:%llu:%zu", (unsigned long long)version_ns.lo,
                     (unsigned long long)femu_fs_fnv_word(fingerprint, version_ns.lo, false), end);
    out->next_token_len = femu_fs_partition_text_len(n, sizeof(out->next_token));
  }
  return FEMU_SVC_OK;
}

#define FS_PARTITION_REFUSE(msg)                                                                              \
  return reply_json_err(arena, 400U, "Bad Request", "INVALID_ARGUMENT", (msg), out_status, out_reason, \
                        out_content_type, out_body)

static bool fs_partition_parse_refusal(const femu_json_val_t *body,
                                       const femu_json_val_t *query,
                                       fs_rest_query_counts_t *counts,
                                       femu_arena_t *arena,
                                       uint16_t *out_status,
                                       const char **out_reason,
                                       const char **out_ct,
                                       femu_slice_t *out_body);

/* REST `:partitionQuery` on `parent_rel` (`rest/mod.rs` partition_query: the body is read whole, then
 * `local.rs` partition_query runs). */
static bool rest_partition_query(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 femu_slice_t parent_rel,
                                 const femu_json_val_t *parsed_body,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  static const char *const kKeys[] = {"structuredQuery", "partitionCount", "pageToken",
                                      "pageSize",        "readTime",       "requestOptions", "parent"};
  femu_json_val_t jbody = *parsed_body;
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  if (!strict && jbody.kind != FEMU_JSON_OBJECT) FS_PARTITION_REFUSE(kFsPayloadInvalid);
  if (strict && fs_reply_schema_refusal(&jbody, &kTcPartitionQuery, false, arena, out_status, out_reason, out_content_type, out_body)) return true;
  if (!strict && !fs_json_keys_within(&jbody, kKeys, sizeof(kKeys) / sizeof(kKeys[0]))) {
    FS_PARTITION_REFUSE(kFsPayloadInvalid);
  }
  if (fs_owner_only_refuses(svc, proj, db, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);
  const femu_json_val_t *jsq = fs_rest_member(&jbody, "structuredQuery", "structured_query", strict);
  if (jsq == NULL) FS_PARTITION_REFUSE("Query is required.");
  fs_rest_query_counts_t counts;
  if (fs_partition_parse_refusal(&jbody, jsq, strict ? &counts : NULL, arena, out_status, out_reason, out_content_type, out_body)) return true;
  fs_partition_req_t req;
  memset(&req, 0, sizeof(req));
  req.parent_rel = parent_rel;
  req.has_query = true;
  req.page_token = femu_slice_from_cstr("");
  req.read_time = femu_i128_from_sec_nanos(0, 0U);
  /* `partitionCount`: an int64, as a string or a number; absent is 0. */
  const femu_json_val_t *jcount = fs_rest_member(&jbody, "partitionCount", "partition_count", strict);
  uint32_t mode = femu_fs_partition_count_mode(jcount != NULL, strict, jcount && jcount->kind == FEMU_JSON_DOUBLE);
  if (mode == FEMU_FS_PARTITION_COUNT_REJECT ||
      (mode == FEMU_FS_PARTITION_COUNT_PARSE && !fs_tc_integer(jcount, INT64_MIN, INT64_MAX, &req.count))) {
    FS_PARTITION_REFUSE("partitionCount must be an integer");
  }
  const femu_json_val_t *jtok = fs_rest_member(&jbody, "pageToken", "page_token", strict);
  if (jtok && jtok->kind != FEMU_JSON_NULL) {
    if (jtok->kind != FEMU_JSON_STRING) FS_PARTITION_REFUSE("pageToken must be a string");
    req.page_token = jtok->u.str_val;
  }
  const femu_json_val_t *jsize = fs_rest_member(&jbody, "pageSize", "page_size", strict);
  if (jsize && !(strict ? fs_tc_integer(jsize, INT32_MIN, INT32_MAX, &req.page_size) : fs_json_int32(jsize, &req.page_size))) {
    FS_PARTITION_REFUSE("pageSize must be an int32");
  }
  const femu_json_val_t *jrt = fs_rest_member(&jbody, "readTime", "read_time", strict);
  if (jrt != NULL && jrt->kind != FEMU_JSON_NULL) {
    if (jrt->kind != FEMU_JSON_STRING ||
        femu_parse_rfc3339(jrt->u.str_val, &req.read_time, NULL) != FEMU_CLOCK_OK) {
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    req.has_read_time = true;
  }

  const char *refusal = fs_partition_precheck(&req);
  if (refusal != NULL) FS_PARTITION_REFUSE(refusal);
  /* Semantic errors follow the request preconditions. Index errors precede the partition shape and page token. */
  femu_structured_query_t sq;
  if (!parse_json_structured_query(jsq, strict, femu_slice_from_cstr(""), arena, strict ? &counts : NULL, &sq)) {
    if (s_fs_decode_detail) FS_PARTITION_REFUSE(s_fs_decode_detail);
    FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  }
  fs_partition_page_t page;
  femu_svc_err_t err = fs_partition_page(svc, proj, db, &req, &sq, now, arena, &page, &refusal);
  uint32_t status = femu_fs_partition_refusal_status(refusal != NULL, err == FEMU_SVC_ERR_UNIMPLEMENTED);
  if (status == 501U) {
    return reply_json_err(arena, 501U, "Not Implemented", "UNIMPLEMENTED", refusal, out_status, out_reason,
                          out_content_type, out_body);
  }
  if (status == 400U) FS_PARTITION_REFUSE(refusal);
  if (err != FEMU_SVC_OK) FS_LIST_FAIL(err);

  /* proto3 JSON: an empty list and a false `before` are left out. */
  svc_buf_t rb;
  sbuf_init(&rb, arena, 128U);
  (void)sbuf_put_byte(&rb, '{');
  if (page.name_count > 0U) {
    (void)sbuf_puts(&rb, "\"partitions\":[");
    for (size_t i = 0U; i < page.name_count; i++) {
      if (i > 0U) (void)sbuf_put_byte(&rb, ',');
      (void)sbuf_puts(&rb, "{\"values\":[{\"referenceValue\":");
      (void)sbuf_put_json_str(&rb, page.names[i]);
      (void)sbuf_puts(&rb, "}]}");
    }
    (void)sbuf_put_byte(&rb, ']');
  }
  if (page.next_token_len > 0U) {
    if (page.name_count > 0U) (void)sbuf_put_byte(&rb, ',');
    (void)sbuf_puts(&rb, "\"nextPageToken\":");
    (void)sbuf_put_json_str(&rb, femu_slice_from_bytes((const uint8_t *)page.next_token, page.next_token_len));
  }
  (void)sbuf_put_byte(&rb, '}');
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

static bool encode_pb_write_result_msg(svc_buf_t *b, uint32_t field_no, const fs_staged_write_t *sw);

/* `BatchWrite` refuses a request as a whole when a write names a malformed document or another
 * database, or the same document as another write. */
static femu_svc_err_t fs_batch_write_check(femu_services_t *svc,
                                           femu_slice_t proj,
                                           femu_slice_t db,
                                           const fs_write_op_t *ops,
                                           size_t wcnt,
                                           femu_arena_t *arena,
                                           bool rest) {
  for (size_t i = 0U; i < wcnt; i++) {
    femu_doc_path_view_t vw;
    if (fs_parse_doc_name(arena, ops[i].doc_name, &vw) != FEMU_PATH_OK) return FEMU_SVC_ERR_INVALID_ARGUMENT;
    uint32_t target = femu_fs_batch_target(femu_slice_eq(vw.project_id, proj), femu_slice_eq(vw.database_id, db), rest);
    if (target == 0U || fs_update_mask_refused(svc, arena, &ops[i].update_mask) ||
        !fs_mask_paths_are_valid(&ops[i].update_mask)) {
      return FEMU_SVC_ERR_INVALID_ARGUMENT;
    }
    if (target == FEMU_FS_BATCH_GRPC_TRANSFORMS) {
      for (size_t t = 0U; t < ops[i].transform_count; t++) {
        if (!fs_field_path_is_valid(ops[i].transforms[t].field_path)) return FEMU_SVC_ERR_INVALID_ARGUMENT;
      }
    }
  }
  /* "the same document cannot be written more than once in a single request". The reference sets
   * no limit on the number of writes (`local.rs` batch_write_with), so the names are sorted
   * rather than compared pairwise. */
  if (wcnt > 1U) {
    if (wcnt > SIZE_MAX / sizeof(femu_slice_t)) return FEMU_SVC_ERR_OOM;
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(arena, wcnt * sizeof(femu_slice_t));
    if (names == NULL) return FEMU_SVC_ERR_OOM;
    for (size_t i = 0U; i < wcnt; i++) names[i] = ops[i].doc_name;
    qsort(names, wcnt, sizeof(femu_slice_t), fs_slice_qsort_cmp);
    for (size_t i = 1U; i < wcnt; i++) {
      if (femu_slice_eq(names[i - 1U], names[i])) {
        const char *message = "the same document cannot be written more than once in a single request";
        return rest ? fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message)
                    : fs_fail(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, message);
      }
    }
  }
  return FEMU_SVC_OK;
}

/* Applies each write of a checked `BatchWrite` as its own commit, in order, and appends its
 * result and status to `results` and `statuses`: as JSON array elements (comma-separated), or as
 * `BatchWriteResponse` fields (`1: WriteResult`, `2: google.rpc.Status`) when `as_pb`. A write
 * that fails has an empty result and its code and message as status. */
static void fs_batch_write_apply(femu_services_t *svc,
                                 femu_slice_t proj,
                                 femu_slice_t db,
                                 fs_write_op_t *ops,
                                 size_t wcnt,
                                 const femu_cel_auth_t *auth,
                                 bool admin_bypass,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 bool as_pb,
                                 svc_buf_t *results,
                                 svc_buf_t *statuses) {
  for (size_t i = 0U; i < wcnt; i++) {
    if (i > 0U && !as_pb) {
      (void)sbuf_put_byte(results, ',');
      (void)sbuf_put_byte(statuses, ',');
    }
    femu_cow_btree_t final_tree;
    fs_staged_write_t *staged = NULL;
    femu_i128_t commit_ns = now;
    bool has_mut = false;
    femu_tx_entry_t *matched_tx = NULL;
    svc->fs_err_detail = NULL;
    s_fs_map_detail = NULL;
    femu_svc_err_t werr = stage_write_batch(svc, FEMU_FS_ROUTE_BATCH_WRITE, proj, db, &ops[i], 1U, false, femu_slice_from_bytes(NULL, 0U),
                                            auth, admin_bypass, now, arena, &final_tree, &staged, &commit_ns,
                                            &has_mut, &matched_tx, NULL, !as_pb);
    /* A batch is not atomic and does not wait: a write refused for contention keeps ABORTED in its
     * status (reference `local.rs` batch_write). */
    svc->tx_wait_contended = false;
    if (werr == FEMU_SVC_OK) {
      /* The result is formatted before the tree is adopted: `staged` stays valid either way. */
      werr = try_commit_staged_write_batch(
          svc, proj, db, &final_tree, staged, 1U, auth, admin_bypass, has_mut, now, commit_ns, matched_tx);
    }
    uint32_t response = femu_fs_batch_response(werr == FEMU_SVC_OK, as_pb, svc->profile.kind == FEMU_PROFILE_EMULATOR,
                                               ops[i].precond.has_exists);
    if (response == FEMU_FS_BATCH_JSON_OK || response == FEMU_FS_BATCH_PROTO_OK) {
      if (response == FEMU_FS_BATCH_PROTO_OK) {
        if (!encode_pb_write_result_msg(results, 1U, &staged[0])) results->oom = true;
        (void)sbuf_put_tag_len(statuses, 2U, 0U);
      } else {
        fs_put_write_result_json(results, &staged[0]);
        (void)sbuf_puts(statuses, "{}");
      }
      continue;
    }
    const char *msg = "";
    uint32_t code = svc_err_to_grpc_code(svc, werr, &msg);
    if (response == FEMU_FS_BATCH_JSON_EXISTS) {
      const char *detail = fs_precond_message(werr, ops[i].doc_name, arena);
      if (detail) msg = detail;
    }
    if (response == FEMU_FS_BATCH_PROTO_ERROR) {
      size_t msg_len = strlen(msg);
      svc_buf_t st;
      sbuf_init(&st, arena, 16U + msg_len);
      (void)sbuf_put_varint(&st, 1U << 3);
      (void)sbuf_put_varint(&st, code);
      if (msg_len > 0U) {
        (void)sbuf_put_tag_len(&st, 2U, msg_len);
        (void)sbuf_put(&st, msg, msg_len);
      }
      (void)sbuf_put_tag_len(results, 1U, 0U);
      if (st.oom || !sbuf_put_tag_len(statuses, 2U, st.len) || !sbuf_put(statuses, st.buf, st.len)) {
        statuses->oom = true;
      }
      sbuf_free(&st);
    } else {
      char head[48];
      int hn = snprintf(head, sizeof(head), "{\"code\":%" PRIu32 ",\"message\":", code);
      (void)sbuf_puts(results, "{}");
      (void)sbuf_put(statuses, head, (size_t)hn);
      (void)sbuf_put_json_str(statuses, femu_slice_from_cstr(msg));
      (void)sbuf_put_byte(statuses, '}');
    }
  }
}

/* Only invoked for a malformed REST batch. Only the outer update.fields map uses source order. */
static const char *fs_batch_value_problem(const femu_json_val_t *value, size_t row, size_t field, femu_arena_t *arena) {
  const fs_json_value_path_t write = {.prefix = "writes", .index = row};
  const fs_json_value_path_t path = {.parent = &write, .prefix = "update.fields", .index = field, .entry = true};
  const femu_json_member_t *member;
  if (fs_effective_value_keys(value, &member) == 1U) {
    const femu_json_val_t *payload = member->value;
    bool object = payload->kind == FEMU_JSON_OBJECT;
    uint32_t kind = femu_fs_batch_payload(fs_value_key_is(member->key, "timestampValue"), payload->kind == FEMU_JSON_STRING,
                                         fs_value_key_is(member->key, "arrayValue"), object, object ? payload->u.object_val.count : 0U);
    if (kind == FEMU_FS_BATCH_TIMESTAMP && femu_fs_batch_zone_missing(payload->u.str_val.ptr, payload->u.str_val.len)) {
      return fs_value_zone_problem(arena, &path, NULL);
    }
    if (kind == FEMU_FS_BATCH_ARRAY) {
      const femu_json_val_t *items = femu_json_object_get(payload, femu_slice_from_cstr("values"));
      if (items && items->kind == FEMU_JSON_STRING) {
        return fs_json_value_refusal(arena, &path, "array_value.values", "type.googleapis.com/google.firestore.v1.Value",
                                FEMU_GOOGLE_JSON, items->u.str_val, NULL);
      }
    }
  }
  return fs_json_value_problem_ex(value, &path, arena, NULL, NULL);
}

static const char *fs_batch_write_problem(const femu_json_val_t *writes, femu_arena_t *arena) {
  for (size_t i = 0U; i < writes->u.array_val.count; ++i) {
    const femu_json_val_t *write = &writes->u.array_val.items[i];
    if (write->kind != FEMU_JSON_OBJECT) continue;
    const femu_json_val_t *update = femu_json_object_get(write, femu_slice_from_cstr("update"));
    const femu_json_val_t *fields = femu_json_object_get(update, femu_slice_from_cstr("fields"));
    bool object = fields && fields->kind == FEMU_JSON_OBJECT;
    const size_t n = object ? fields->u.object_val.count : 0U;
    uint32_t scan = femu_fs_batch_scan(object, n);
    if (scan == 0U) continue;
    const femu_json_member_t *members = fields->u.object_val.members;
    if (scan == FEMU_FS_BATCH_SCAN_SORTED) {
      femu_json_member_t *ordered = femu_arena_calloc(arena, n, sizeof(*ordered));
      if (!ordered) return NULL;
      memcpy(ordered, members, n * sizeof(*ordered));
      qsort(ordered, n, sizeof(*ordered), femu_json_parsed_member_source_cmp);
      members = ordered;
    }
    for (size_t j = 0U; j < n; ++j) {
      const char *problem = fs_batch_value_problem(members[j].value, i, j, arena);
      if (problem || arena->allocation_failed) return problem;
    }
  }
  return NULL;
}

static femu_svc_err_t fs_rest_decode_writes(femu_services_t *svc, const femu_json_val_t *writes,
                                           const fs_write_op_t *ops, size_t count, femu_arena_t *arena) {
  for (size_t i = 0U; i < count; i++) {
    const char *problem = fs_rest_write_decode_problem(&ops[i], arena);
    uint32_t step = femu_fs_batch_decode_step(arena->allocation_failed, problem != NULL, ops[i].kind == FEMU_WOP_UPDATE);
    if (step == FEMU_FS_BATCH_CHECK_ROOT) {
      problem = fs_rest_stored_root_refusal(&writes->u.array_val.items[i], arena);
      step = femu_fs_batch_decode_step(arena->allocation_failed, problem != NULL, false);
    }
    if (step == FEMU_FS_BATCH_OUT_OF_MEMORY) return FEMU_SVC_ERR_OOM;
    if (step == FEMU_FS_BATCH_REPORT) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    const femu_svc_err_t mask_error = fs_rest_write_mask_check(svc, arena, &ops[i]);
    if (mask_error != FEMU_SVC_OK) return mask_error;
  }
  return FEMU_SVC_OK;
}

static femu_svc_err_t fs_rest_convert_write(femu_services_t *svc, const femu_json_val_t *writes, size_t index,
                                           fs_write_op_t *op, femu_arena_t *arena, femu_arena_t *conversion_arena,
                                           bool batch) {
  const bool temporary = conversion_arena != arena;
  const char *const saved_map_detail = s_fs_map_detail;
  const char *problem = NULL;
  bool oom = false;
  const bool converted = parse_json_write_op(&writes->u.array_val.items[index], index, conversion_arena, op, &oom, &problem);
  uint32_t action = femu_fs_batch_diagnostic(converted, oom, conversion_arena->allocation_failed, problem != NULL,
                                             temporary, batch);
  if (action == FEMU_FS_BATCH_COPY_DETAIL) {
    problem = fs_fmt(arena, "%s", problem);
  } else if (action == FEMU_FS_BATCH_INSPECT_VALUES || action == FEMU_FS_BATCH_INSPECT_WRITES) {
    problem = action == FEMU_FS_BATCH_INSPECT_VALUES ? fs_batch_write_problem(writes, arena)
                                                     : fs_writes_value_problem(writes, arena, &oom);
    if (femu_fs_batch_copy_map(temporary, problem != NULL, oom, s_fs_map_detail != NULL, s_fs_map_detail != saved_map_detail)) {
      problem = fs_fmt(arena, "%s", s_fs_map_detail);
    }
  }
  if (temporary) s_fs_map_detail = saved_map_detail;
  switch (femu_fs_batch_conversion(converted, oom, conversion_arena->allocation_failed, arena->allocation_failed, problem != NULL)) {
    case FEMU_FS_BATCH_OUT_OF_MEMORY: return FEMU_SVC_ERR_OOM;
    case FEMU_FS_BATCH_REPORT: return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
    case FEMU_FS_BATCH_REJECT: return FEMU_SVC_ERR_INVALID_ARGUMENT;
    default: return FEMU_SVC_OK;
  }
}

static femu_svc_err_t fs_rest_parse_writes(femu_services_t *svc, const femu_json_val_t *writes, fs_write_op_t *ops,
                                          size_t count, femu_arena_t *arena, bool batch) {
  femu_arena_t scratch;
  femu_arena_t *conversion_arena = arena;
  size_t decode_count = count;
  femu_svc_err_t error = FEMU_SVC_OK;
  for (size_t i = 0U; i < count; i++) {
    fs_write_op_t discarded;
    fs_write_op_t *op = i < decode_count ? &ops[i] : &discarded;
    error = fs_rest_convert_write(svc, writes, i, op, arena, conversion_arena, batch);
    if (error != FEMU_SVC_OK) break;
    if (conversion_arena != arena) {
      femu_arena_reset_state(&scratch);
      continue;
    }
    size_t keep = femu_fs_batch_decode_count(decode_count, i, op->kind == FEMU_WOP_NONE);
    if (keep < decode_count) {
      /* Later JSON refusals still take precedence, so convert the remaining rows without retaining their ASTs. */
      decode_count = keep;
      const size_t remaining = femu_fs_batch_scratch_limit(arena->max_total_bytes, arena->total_used);
      /* The original arena still permits allocation-free conversion at its limit. */
      if (remaining == 0U) continue;
      if (!femu_arena_init_bounded(&scratch, 0U, remaining)) return FEMU_SVC_ERR_OOM;
      conversion_arena = &scratch;
    }
  }
  if (conversion_arena != arena) femu_arena_destroy(&scratch);
  if (error != FEMU_SVC_OK) return error;
  for (size_t i = 0U; i < count && svc->profile.kind == FEMU_PROFILE_STRICT; i++) {
    const fs_json_value_path_t write = {.prefix = "writes", .index = i};
    bool oom = false;
    const char *problem = fs_document_typed_bytes_problem(femu_json_object_get(&writes->u.array_val.items[i], femu_slice_from_cstr("update")), &write, arena, &oom);
    if (oom) return FEMU_SVC_ERR_OOM;
    if (problem) return fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, problem);
  }
  return fs_rest_decode_writes(svc, writes, ops, decode_count, arena);
}

/* REST `:batchWrite`: every write is its own commit and reports its own status. A request that
 * does not decode, names a document twice or names another database is refused as a whole. */
static bool rest_batch_write(femu_services_t *svc,
                             femu_slice_t proj,
                             femu_slice_t db,
                             const femu_json_val_t *parsed_body,
                             const femu_cel_auth_t *auth,
                             bool admin_bypass,
                             femu_i128_t now,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  static const char *const kKeys[] = {"writes", "labels", "database"};
  femu_json_val_t jbody = *parsed_body;
  if (jbody.kind != FEMU_JSON_OBJECT) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  femu_slice_t unknown = {0};
  for (size_t i = 0U; i < jbody.u.object_val.count; i++) {
    femu_slice_t key = jbody.u.object_val.members[i].key;
    bool known = femu_slice_eq(key, femu_slice_from_cstr(kKeys[0])) ||
                 femu_slice_eq(key, femu_slice_from_cstr(kKeys[1])) ||
                 femu_slice_eq(key, femu_slice_from_cstr(kKeys[2]));
    int cmp = !known && unknown.ptr ? femu_slice_cmp(key, unknown) : 0;
    if (femu_fs_request_first_unknown(known, unknown.ptr != NULL, cmp)) unknown = key;
  }
  uint32_t issue = femu_fs_batch_unknown_kind(unknown.ptr != NULL, femu_slice_eq(unknown, femu_slice_from_cstr("transaction")));
  if (issue != 0U) {
    if (issue == 1U) {
      if (!atomic_flag_test_and_set(&fs_unknown_field_noted)) {
        fputs("note: firestore: unknown request field ", stderr);
        fs_rules_fput_quoted(stderr, "", unknown, femu_svc_log_prefix(true, unknown.len));
        fputc('\n', stderr);
      }
      fs_record_error(svc, FEMU_SVC_ERR_INVALID_ARGUMENT, kFsPayloadInvalid);
      FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
    }
    svc_buf_t message;
    sbuf_init(&message, arena, 128U);
    fs_google_problem(&message, FEMU_GOOGLE_UNKNOWN, NULL, NULL, FEMU_GOOGLE_RAW, unknown);
    return fs_reply_list_diagnostic(&message, "", out_status, out_reason, out_content_type, out_body);
  }
  if (fs_owner_only_refuses(svc, proj, db, admin_bypass)) FS_LIST_FAIL(FEMU_SVC_ERR_PERMISSION_DENIED);

  const femu_json_val_t *jwrites = femu_json_object_get(&jbody, femu_slice_from_cstr("writes"));
  if (jwrites != NULL && jwrites->kind != FEMU_JSON_ARRAY) FS_LIST_FAIL(FEMU_SVC_ERR_INVALID_ARGUMENT);
  size_t wcnt = jwrites != NULL ? jwrites->u.array_val.count : 0U;
  fs_write_op_t *ops = NULL;
  if (wcnt > 0U) {
    if (wcnt > SIZE_MAX / sizeof(fs_write_op_t)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
    ops = (fs_write_op_t *)femu_arena_alloc(arena, wcnt * sizeof(fs_write_op_t));
    if (ops == NULL) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  femu_svc_err_t parse_err = fs_rest_parse_writes(svc, jwrites, ops, wcnt, arena, true);
  if (parse_err != FEMU_SVC_OK) FS_LIST_FAIL(parse_err);
  femu_svc_err_t check_err = fs_batch_write_check(svc, proj, db, ops, wcnt, arena, true);
  if (check_err != FEMU_SVC_OK) FS_LIST_FAIL(check_err);

  svc_buf_t results;
  svc_buf_t statuses;
  sbuf_init(&results, arena, 256U);
  sbuf_init(&statuses, arena, 256U);
  femu_fs_charge_cache_t cache = {0};
  femu_fs_charge_cache_t *previous = femu_fs_charge_cache;
  femu_fs_charge_cache = &cache;
  fs_batch_write_apply(svc, proj, db, ops, wcnt, auth, admin_bypass, now, arena, false, &results, &statuses);
  femu_fs_charge_cache = previous;
  femu_arena_destroy(&cache.arena);
  femu_slice_t results_sl;
  femu_slice_t statuses_sl;
  if (!sbuf_finish_arena(&results, &results_sl) || !sbuf_finish_arena(&statuses, &statuses_sl)) {
    FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  }
  svc_buf_t rb;
  size_t capacity = (size_t)femu_fs_batch_response_capacity(results_sl.len, statuses_sl.len, SIZE_MAX);
  if (capacity == 0U) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  sbuf_init(&rb, arena, capacity);
  if (wcnt == 0U) {
    (void)sbuf_puts(&rb, "{}");
  } else {
    (void)sbuf_puts(&rb, "{\"writeResults\":[");
    (void)sbuf_put(&rb, results_sl.ptr, results_sl.len);
    (void)sbuf_puts(&rb, "],\"status\":[");
    (void)sbuf_put(&rb, statuses_sl.ptr, statuses_sl.len);
    (void)sbuf_puts(&rb, "]}");
  }
  if (!sbuf_finish_arena(&rb, out_body)) FS_LIST_FAIL(FEMU_SVC_ERR_OOM);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

#undef FS_LIST_FAIL

