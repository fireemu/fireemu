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

#include "femu_fs_transactions.inc"
#include "femu_fs_tx_locks_writes.inc"
#include "femu_fs_listings.inc"
#include "femu_fs_partition_batch.inc"
