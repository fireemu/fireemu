/* --- Request Context & Response Writers ---
 *
 * The response shapes follow the reference emulator's `profile: emulator` answers: Express-style
 * `sendStatus` plain text, `text/html` for bare strings, the minimal Firebase error envelope, the
 * JSON API envelope with its `errors` array, and the Google-fronted pretty-printed errors. */

#include "femu_triage_rules.h"
#define SE_CT_JSON "application/json; charset=utf-8"
#define SE_CT_JSON_GOOGLE "application/json; charset=UTF-8"
#define SE_CT_PLAIN "text/plain; charset=utf-8"
#define SE_CT_HTML "text/html; charset=utf-8"
#define SE_TOKENS_KEY "firebaseStorageDownloadTokens"
#define SE_MAX_DOWNLOAD_TOKENS 32U /* also in femu_storage_token_verdict */
#define SE_MAX_CUSTOM_METADATA_BYTES 8192U
_Static_assert(SE_MAX_CUSTOM_METADATA_BYTES == 8192U, "Storage metadata budget");
#define SE_MAX_OBJECT_NAME_BYTES 1024U
_Static_assert(SE_MAX_OBJECT_NAME_BYTES == 1024U, "Storage upload name unit limit");
#define SE_MAX_RULES_SOURCE_BYTES (1024U * 1024U)

typedef struct {
  femu_services_t *svc;
  bool head;
  const femu_http1_req_t *req;
  const femu_qparams_t *qp;
  femu_slice_t fields; /* GCS JSON routes only. */
  bool project_json;
  femu_slice_t project;
  femu_slice_t host;
  femu_i128_t now;
  femu_arena_t *arena;
  /* `true` on the dedicated Storage port: the reference's emulator profile (JSON API callers act
   * as the owner, preconditions are not evaluated, unsigned mock tokens are admitted). `false` on
   * the shared data port, which keeps owner-only JSON API access and evaluated preconditions. */
  bool emu;
  /* The strict profile (`svc->profile.kind`): answers as production does where the official emulator differs. */
  bool strict;
  /* The Firebase dialect (`/v0`): `production_framing` treats only the JSON API's answers further. */
  bool fb_dialect;
  bool gcs_upload_event;
  /* A move removes the source and writes the destination: the first write leaves its events for the second to commit. */
  bool hold_events;
  /* What the strict framing needs from the request (`production_shape`); `wire` stays NONE for an uncovered shape. */
  femu_st_shape_t shape;
  /* The buckets the route names, for the strict bucket checks after App Check (`invalid_bucket_refusal`,
   * `missing_bucket_refusal`, `unknown_bucket_written`): the answer shape, the bucket (and a copy's destination),
   * whether the request writes an object there, and whether it continues a session that checked its bucket. */
  int gate_surface;
  femu_slice_t gate_bucket, gate_dst;
  bool gate_writes, gate_continuation, invalid_bucket_refused;
  /* A bucket nothing declared that this request writes to, noted once the write succeeded. */
  femu_slice_t note_bucket;
  /* App Check (reference `handle_request`): the route as the reference classifies it (a Cloud Storage JSON API route,
   * the JSON API dialect, the operation label, a Firebase object read that may carry a download token), whether the
   * admission already ran, and what it admitted (a resumable session's binding). */
  bool ac_done, ac_denied, ac_json_route, ac_gcs, ac_fb_object;
  const char *ac_operation;
  femu_slice_t ac_bucket, ac_name;
  femu_appcheck_storage_admission_t ac;
  /* The origin that started the cancelled session a 499 answers for (strict; empty: none). */
  femu_slice_t session_origin;
  bool owner;
  femu_cel_auth_t auth;
  femu_slice_t raw_auth;
  uint16_t *status;
  const char **reason;
  const char **ct;
  femu_http_header_t *hdrs;
  size_t *hdr_cnt;
  size_t hdr_cap;
  bool hdr_oom; /* The arena had no room for a header or its value: the answer becomes a 500 (`se_finish_headers`) */
  femu_slice_t *body;
} se_ctx_t;

static const char *const k_se_reason_phrases[] = {
    "OK", "No Content", "Partial Content", "Not Modified", "Resume Incomplete", "Bad Request", "Unauthorized",
    "Forbidden", "Not Found", "Precondition Failed", "Payload Too Large", "Too Many Requests", "Client Closed Request",
    "Not Implemented", "Internal Server Error", "Payment Required", "Conflict", "Range Not Satisfiable", "Service Unavailable"};
_Static_assert(sizeof(k_se_reason_phrases) / sizeof(k_se_reason_phrases[0]) == 19U, "Storage reason phrases");

static bool se_reply(se_ctx_t *c, uint16_t status, const char *ct, femu_slice_t body) {
  *c->status = status;
  *c->reason = k_se_reason_phrases[femu_storage_reason_index(status)];
  *c->ct = ct;
  *c->body = body;
  return true;
}

/* Room for `more` headers after the ones held, in the request arena. */
static bool se_hdr_reserve(se_ctx_t *c, size_t more) {
  size_t capacity = femu_storage_header_capacity(*c->hdr_cnt, more, c->hdr_cap, SIZE_MAX / sizeof(femu_http_header_t));
  if (capacity != 0U && capacity == c->hdr_cap) return true;
  femu_http_header_t *grown =
      capacity == 0U ? NULL : (femu_http_header_t *)femu_arena_alloc(c->arena, capacity * sizeof(femu_http_header_t));
  if (grown == NULL) {
    c->hdr_oom = true;
    return false;
  }
  if (*c->hdr_cnt > 0U) memcpy(grown, c->hdrs, *c->hdr_cnt * sizeof(femu_http_header_t));
  c->hdrs = grown;
  c->hdr_cap = capacity;
  return true;
}

static void se_hdr_put(se_ctx_t *c, femu_slice_t name, femu_slice_t val) {
  if (!se_hdr_reserve(c, 1U)) return;
  size_t at = *c->hdr_cnt;
  size_t next = femu_storage_header_next(at, c->hdr_cap);
  if (at == next) return;
  c->hdrs[at].name = name;
  c->hdrs[at].value = val;
  *c->hdr_cnt = next;
}

static void se_hdr_out(se_ctx_t *c, const char *name_cstr, femu_slice_t val) {
  se_hdr_put(c, femu_slice_from_cstr(name_cstr), val);
}

/* A header whose value was made in the arena. It is never empty, so an empty one is an allocation that failed. */
static void se_hdr_made(se_ctx_t *c, const char *name_cstr, femu_slice_t val) {
  if (val.len == 0U) c->hdr_oom = true;
  else se_hdr_out(c, name_cstr, val);
}

static bool se_oom(se_ctx_t *c) {
  *c->hdr_cnt = 0U;
  c->hdr_oom = false;
  return se_reply(c, 500U, SE_CT_JSON,
                  femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"Out of memory\"}}"));
}

/* The exact bytes of every `%.*s`: some results are keys, and a name that differs after a NUL is another name. */
static femu_slice_t se_fmt(se_ctx_t *c, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  femu_slice_t out = femu_format(c->arena, false, fmt, ap);
  va_end(ap);
  return out.ptr != NULL ? out : femu_slice_from_cstr("");
}

/* `res.sendStatus(status)`: the status text as plain text. */
static bool se_plain_status(se_ctx_t *c, uint16_t status) {
  const char *text = "";
  if (femu_storage_status_has_text(status)) text = k_se_reason_phrases[femu_storage_reason_index(status)];
  return se_reply(c, status, SE_CT_PLAIN, femu_slice_from_cstr(text));
}

static bool se_plain_text(se_ctx_t *c, uint16_t status, const char *text) {
  return se_reply(c, status, SE_CT_PLAIN, femu_slice_from_cstr(text));
}

/* `res.status(status).send(text)`: Express types a bare string as HTML. */
static bool se_html_text(se_ctx_t *c, uint16_t status, femu_slice_t text) {
  return se_reply(c, status, SE_CT_HTML, text);
}

/* The Firebase dialect's envelope: `{"error":{"code","message"}}`. */
static bool se_fb_err(se_ctx_t *c, uint16_t status, femu_slice_t msg) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(96U, msg.len, 1U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* The google.rpc envelope used where no official response shape exists. */
static bool se_rpc_err(se_ctx_t *c, uint16_t status, femu_slice_t msg, const char *status_name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(128U, msg.len, 1U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\"status\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(status_name));
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* Match serde_json key order. Strict framing rearranges the fields for the Google JSON layout. */
static bool se_gcs_err(se_ctx_t *c, uint16_t status, femu_slice_t msg, const char *gcs_reason) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(160U, msg.len, 2U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"domain\":\"global\",\"message\":");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\"reason\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(gcs_reason));
  (void)femu_sbuf_puts(&b, "}],\"message\":");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* The 501 of an operation this server does not have, naming it. A path that is no plain text or is long is left out. */
static bool se_not_implemented(se_ctx_t *c) {
  femu_slice_t method = c->req->method, path = c->req->path_raw, msg;
  if (method.len <= 32U && path.len <= 512U && femu_storage_batch_target_text(path.ptr, path.len)) {
    msg = se_fmt(c, "Unsupported Storage operation: %.*s %.*s", (int)method.len, (const char *)method.ptr, (int)path.len,
                 (const char *)path.ptr);
  } else {
    msg = femu_slice_from_cstr("Unsupported Storage operation");
  }
  return c->fb_dialect ? se_fb_err(c, 501U, msg) : se_gcs_err(c, 501U, msg, "notImplemented");
}

/* A Google-fronted error: two-space pretty JSON and an upper-case charset. */
static bool se_prod_err(se_ctx_t *c, uint16_t status, const char *msg) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(96U, strlen(msg), 1U, SIZE_MAX));
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
  (void)femu_sbuf_puts(&b, "\n  }\n}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON_GOOGLE, out);
}

/* A Google-fronted JSON API error with one `errors` entry, ending in a line feed. */
static bool se_prod_gcs_err(se_ctx_t *c,
                            uint16_t status,
                            femu_slice_t msg,
                            const char *gcs_reason,
                            const char *location_type,
                            const char *location) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, msg.len, 2U, SIZE_MAX));
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\n    \"errors\": [\n      {\n        \"message\": ");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\n        \"domain\": \"global\",\n        \"reason\": ");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(gcs_reason));
  if (location_type != NULL) {
    (void)femu_sbuf_puts(&b, ",\n        \"locationType\": ");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(location_type));
    (void)femu_sbuf_puts(&b, ",\n        \"location\": ");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(location));
  }
  (void)femu_sbuf_puts(&b, "\n      }\n    ]\n  }\n}\n");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON_GOOGLE, out);
}

static const char k_storage_not_found[] = "Not Found.";
static const char k_storage_empty_segment[] = "The path may not end with '/' or contain two consecutive '/'s";

static bool se_gcs_no_such_object(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool media) {
  femu_slice_t msg = se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                            (int)name.len, (const char *)name.ptr);
  return media ? se_html_text(c, 404U, msg) : se_gcs_err(c, 404U, msg, "notFound");
}

static bool se_fb_denied(se_ctx_t *c, femu_cel_method_t method) {
  uint32_t kind = femu_storage_denial_kind(c->strict, method == FEMU_CEL_METHOD_GET, method == FEMU_CEL_METHOD_LIST);
  if (kind == 0U) return se_prod_err(c, 403U, "Permission denied.");
  const char *msg = "Permission denied. No WRITE permission.";
  if (kind == 1U) msg = "Permission denied. No READ permission.";
  if (kind == 2U) msg = "Permission denied. No LIST permission.";
  return se_fb_err(c, 403U, femu_slice_from_cstr(msg));
}

/* --- Name Validation --- */

/* Mirrors the reference's `ObjectName::try_new` (refuses NUL, LF and CR), and additionally refuses malformed UTF-8. */
static const char *se_object_name_violation(femu_slice_t name) {
  static const char k_reserved[] = ".well-known/acme-challenge/";
  bool utf8 = name.len == 0U || name.len > SE_MAX_OBJECT_NAME_BYTES || femu_utf8_validate(name.ptr, name.len);
  switch (femu_storage_object_name_violation(name.ptr, name.len, utf8, (const uint8_t *)k_reserved,
                                             sizeof(k_reserved) - 1U)) {
    case 1U: return "name is empty";
    case 2U: return "name is too long";
    case 3U: return "name contains a control character";
    case 4U: return "name is '.' or '..'";
    case 5U: return "name uses the reserved .well-known/acme-challenge/ prefix";
    default: return NULL;
  }
}



/* `HeaderValue::to_str`: visible ASCII and tab only. A value that is not text is left out, as the reference does. */

/* Returns `false` (after writing the 400) when the bucket or the object name is refused. */
static bool se_names_ok(se_ctx_t *c, femu_slice_t bucket, const femu_slice_t *opt_name) {
  const char *bv = femu_storage_bucket_violation(bucket);
  const char *ov = bv == NULL && opt_name != NULL ? se_object_name_violation(*opt_name) : NULL;
  uint32_t fault = femu_storage_name_fault(bv != NULL, opt_name != NULL, ov != NULL);
  if (fault == 1U) {
    (void)se_gcs_err(c, 400U, se_fmt(c, "invalid bucket name: %s", bv), "invalid");
    return false;
  }
  if (fault == 2U) {
    (void)se_gcs_err(c, 400U, se_fmt(c, "invalid object name: %s", ov), "invalid");
    return false;
  }
  return true;
}

/* `se_names_ok` for a read or a delete, for the names that `femu_storage_names_refused` refuses: every other name keeps its
 * route's own answer. */
static bool se_no_control_name(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  bool get = femu_slice_eq(c->req->method, femu_slice_from_cstr("GET"));
  return !femu_storage_names_refused(bucket.ptr, bucket.len, name.ptr, name.len, get) || se_names_ok(c, bucket, &name);
}

/* The name of an upload. Under strict, production refuses a name on the Firebase dialect with the bare `Bad Request.`
 * (reference `fb_upload_object_name`) and on the JSON API with its recorded words, a JSON error served as `text/html`
 * (`upload_object_name`, `production_name_refusal`, `production_name_error`): a line feed or carriage return is
 * "Disallowed unicode characters", a name over 1,024 UTF-16 units names its length and its first 77 characters.
 * `false` after writing the refusal. */
static bool se_upload_name_ok(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool firebase) {
  if (!c->strict) return se_names_ok(c, bucket, &name);
  if (!se_names_ok(c, bucket, NULL)) return false;
  if (firebase) {
    if (se_object_name_violation(name) == NULL) return true;
    (void)se_fb_err(c, 400U, femu_slice_from_cstr("Bad Request."));
    return false;
  }
  femu_slice_t msg = femu_slice_from_cstr("");
  size_t units = 0U;
  bool utf8 = femu_utf8_utf16_units(name.ptr, name.len, &units);
  bool lf = femu_svc_find(name.ptr, 0U, name.len, '\n') != name.len;
  bool cr = !lf && femu_svc_find(name.ptr, 0U, name.len, '\r') != name.len;
  uint32_t fault = femu_storage_upload_fault(lf, cr, utf8, units);
  if (fault == 1U) {
    msg = se_fmt(c, "Disallowed unicode characters present in object name '%.*s'", (int)name.len,
                 (const char *)name.ptr);
  } else if (fault == 2U) {
    /* The first 77 characters (Unicode scalar values), then an ellipsis. */
    size_t cut = femu_storage_utf8_prefix(name.ptr, name.len, 77U);
    msg = se_fmt(c, "The maximum object length is 1024 characters, but got a name with %zu characters: '%.*s...'",
                 units, (int)cut, (const char *)name.ptr);
  }
  if (msg.len == 0U) return se_names_ok(c, bucket, &name);
  (void)se_prod_gcs_err(c, 400U, msg, "invalid", NULL, NULL);
  *c->ct = "text/html; charset=UTF-8";
  return false;
}

static void se_blob_retain(femu_btree_attachment_t *a) {
  femu_ref_retain(&((se_blob_t *)a)->references);
}

static void se_blob_release(femu_btree_attachment_t *a) {
  se_blob_t *blob = (se_blob_t *)a;
  if (!femu_ref_release(&blob->references)) return;
  (void)close(blob->fd);
  (void)unlink(blob->path);
  free(blob);
}

static void se_session_release_spill(femu_services_t *svc, femu_storage_upload_t *u) {
  if (u->spill == NULL) return;
  svc->retained_upload_spill_bytes -= (uint64_t)u->spill->len;
  se_blob_release(&u->spill->attachment);
  u->spill = NULL;
}

static se_blob_t *se_blob_open(void) {
  char user_tmp[PATH_MAX];
  const char *root = femu_hub_temp_dir(user_tmp, sizeof(user_tmp));
  const char suffix[] = "/femu-storage-blob.XXXXXX";
  size_t len = strlen(root);
  size_t capacity = femu_storage_blob_capacity(len, sizeof(se_blob_t), sizeof(suffix), SIZE_MAX);
  if (capacity == 0U) return NULL;
  se_blob_t *blob = malloc(capacity);
  if (blob == NULL) return NULL;
  memcpy(blob->path, root, len);
  memcpy(blob->path + len, suffix, sizeof(suffix));
  blob->fd = mkstemp(blob->path);
  if (blob->fd < 0) {
    free(blob);
    return NULL;
  }
  femu_ref_init(&blob->references, 1U);
  blob->len = 0U;
  blob->attachment = (femu_btree_attachment_t){se_blob_retain, se_blob_release, 0U};
  if (fcntl(blob->fd, F_SETFD, FD_CLOEXEC) == 0) return blob;
  se_blob_release(&blob->attachment);
  return NULL;
}

/* A short failed write may leave uncommitted bytes past len. The next append overwrites them. */
static bool se_blob_append(se_blob_t *blob, femu_slice_t bytes) {
  _Static_assert(sizeof(off_t) >= sizeof(int64_t), "Storage uses signed 64-bit file offsets");
  if (!femu_storage_spill_range_ok((uint64_t)blob->len, (uint64_t)bytes.len) || bytes.len > SIZE_MAX - blob->len) {
    return false;
  }
  for (size_t done = 0U; done < bytes.len;) {
    ssize_t n = pwrite(blob->fd, bytes.ptr + done, bytes.len - done, (off_t)(blob->len + done));
    if (n > 0) done += (size_t)n;
    else if (n == 0 || errno != EINTR) return false;
  }
  blob->len += bytes.len;
  blob->attachment.retained_bytes = (uint64_t)blob->len;
  return true;
}

static se_blob_t *se_blob_write(femu_slice_t bytes) {
  se_blob_t *blob = se_blob_open();
  if (blob == NULL) return NULL;
  if (se_blob_append(blob, bytes)) return blob;
  se_blob_release(&blob->attachment);
  return NULL;
}

static bool se_blob_read(const se_blob_t *blob, size_t offset, size_t length, femu_arena_t *arena, femu_slice_t *out) {
  if (!femu_storage_span_held(offset, length, blob->len)) return false;
  if (length == 0U) {
    *out = femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  uint8_t *bytes = femu_arena_alloc(arena, length);
  if (bytes == NULL) return false;
  for (size_t done = 0U; done < length;) {
    ssize_t n = pread(blob->fd, bytes + done, length - done, (off_t)(offset + done));
    if (n > 0) done += (size_t)n;
    else if (n == 0 || errno != EINTR) return false;
  }
  *out = femu_slice_from_bytes(bytes, length);
  return true;
}

/* --- Stored Object Metadata --- */

static bool se_custom_reserve(femu_arena_t *arena, se_obj_meta_t *m, size_t extra) {
  size_t slots = femu_storage_custom_capacity(m->custom_count, extra, SIZE_MAX / sizeof(se_kv_t));
  if (slots == 0U) return false;
  se_kv_t *grown = (se_kv_t *)femu_arena_alloc(arena, slots * sizeof(se_kv_t));
  if (grown == NULL) return false;
  if (m->custom_count > 0U) memcpy(grown, m->custom, m->custom_count * sizeof(se_kv_t));
  m->custom = grown;
  return true;
}

static se_kv_t *se_custom_find(const se_obj_meta_t *m, femu_slice_t key) {
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (femu_slice_eq(m->custom[i].key, key)) return &m->custom[i];
  }
  return NULL;
}

static void se_custom_remove(se_obj_meta_t *m, femu_slice_t key) {
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (femu_slice_eq(m->custom[i].key, key)) {
      size_t tail = femu_storage_custom_tail(i, m->custom_count);
      if (tail != 0U) memmove(&m->custom[i], &m->custom[i + 1U], tail * sizeof(se_kv_t));
      m->custom_count--;
      return;
    }
  }
}

/* The caller reserved room with `se_custom_reserve`. */
static void se_custom_set(se_obj_meta_t *m, femu_slice_t key, femu_slice_t val) {
  se_kv_t *hit = se_custom_find(m, key);
  if (hit != NULL) {
    hit->val = val;
    return;
  }
  m->custom[m->custom_count].key = key;
  m->custom[m->custom_count].val = val;
  m->custom_count++;
}

static size_t se_metadata_budget_size(const se_obj_meta_t *m) {
  size_t total = m->download_tokens.len;
  for (size_t i = 0U; i < m->custom_count; i++) {
    total = femu_storage_custom_size(total, m->custom[i].key.len, m->custom[i].val.len);
    if (total > SE_MAX_CUSTOM_METADATA_BYTES) break;
  }
  return total;
}

static bool se_csv_contains(femu_slice_t csv, femu_slice_t tok, bool constant_time) {
  if (tok.len == 0U || csv.len == 0U) return false;
  bool matched = false;
  size_t p = 0U;
  while (p <= csv.len) {
    size_t st = p;
    p = femu_svc_find(csv.ptr, st, csv.len, ',');
    femu_slice_t item = femu_slice_from_bytes(csv.ptr + st, p - st);
    if (constant_time) {
      if (item.len == tok.len && femu_ct_slice_eq(item, tok)) matched = true;
    } else if (femu_slice_eq(item, tok)) {
      return true;
    }
    if (!femu_storage_delimiter_next(p, csv.len, &p)) break;
  }
  return matched;
}


/* Moves the reserved download-token key out of the custom metadata into the token list: empty and
 * over-long entries are dropped, duplicates collapse and at most 32 tokens are kept. */
static bool se_extract_download_tokens(femu_arena_t *arena, se_obj_meta_t *m) {
  se_kv_t *hit = se_custom_find(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  if (hit == NULL) return true;
  femu_slice_t joined = hit->val;
  se_custom_remove(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_link_size(2U, m->download_tokens.len, joined.len, 0U, SIZE_MAX));
  (void)femu_sbuf_put(&b, m->download_tokens.ptr, m->download_tokens.len);
  size_t count = (size_t)femu_storage_csv_count(m->download_tokens.ptr, m->download_tokens.len);
  for (size_t p = 0U; p < joined.len;) {
    size_t st = p, end;
    p = femu_svc_split_next(joined.ptr, st, joined.len, 44U, &end);
    femu_slice_t tok = femu_slice_from_bytes(joined.ptr + st, end - st);
    uint32_t verdict = femu_storage_token_verdict(tok.len, count);
    if (verdict == 2U) break;
    if (verdict == 0U) continue;
    if (se_csv_contains(femu_slice_from_bytes(b.buf, b.len), tok, false)) continue;
    if (count > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, tok.ptr, tok.len);
    count++;
  }
  return femu_sbuf_finish_arena(&b, &m->download_tokens);
}

static bool se_extract_stored_meta(femu_slice_t bucket,
                                   femu_slice_t name,
                                   const femu_json_val_t *jobj,
                                   femu_arena_t *arena,
                                   se_obj_meta_t *out) {
  femu_storage_init_record(out, bucket, name, femu_slice_from_cstr("application/octet-stream"));
  out->generation = 1ULL;
  out->metageneration = 1ULL;
  if (jobj == NULL || jobj->kind != FEMU_JSON_OBJECT) return true;

  femu_slice_t num = femu_slice_from_cstr("");
  st_str_member(jobj, "generation", &num);
  out->generation = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "metageneration", &num);
  out->metageneration = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "size", &num);
  out->size = femu_storage_saved_number(num.ptr, num.len, 0ULL);

  const femu_json_val_t *count = femu_json_object_get(jobj, femu_slice_from_cstr("componentCount"));
  if (count && count->kind == FEMU_JSON_INT64 && count->u.int64_val > 0) out->component_count = (uint64_t)count->u.int64_val;
  se_load_content_type(jobj, &out->content_type);
  out->gcs_unset_content_type = se_load_flag(jobj, "gcsUnsetContentType");
  st_str_member(jobj, "contentDisposition", &out->content_disposition);
  out->has_content_encoding = st_str_member(jobj, "contentEncoding", &out->content_encoding);
  out->has_content_language = st_str_member(jobj, "contentLanguage", &out->content_language);
  st_str_member(jobj, "cacheControl", &out->cache_control);
  out->empty_content_disposition = se_load_flag(jobj, "gcsEmptyContentDisposition");
  out->gcs_empty_cache_control = se_load_flag(jobj, "gcsEmptyCacheControl");
  st_str_member(jobj, "crc32c", &out->crc32c_b64);
  st_str_member(jobj, "multipartTag", &out->mpu_tag);
  st_str_member(jobj, "storageClass", &out->storage_class);
  st_str_member(jobj, "customTime", &out->custom_time);
  st_str_member(jobj, "md5Hash", &out->md5_b64);
  st_str_member(jobj, "gcsIdempotencyToken", &out->idempotency_token);
  st_str_member(jobj, "timeCreated", &out->time_created);
  st_str_member(jobj, "eventHoldReleased", &out->event_hold_released);
  st_str_member(jobj, "updated", &out->updated);
  st_str_member(jobj, "downloadTokens", &out->download_tokens);
  st_str_member(jobj, "dataB64", &out->data_b64);
  st_str_member(jobj, "timeDeleted", &out->time_deleted);
  if (femu_json_object_get(jobj, femu_slice_from_cstr("temporaryHold")))
    out->temporary_hold = se_load_flag(jobj, "temporaryHold") ? 2U : 1U;
  if (femu_json_object_get(jobj, femu_slice_from_cstr("eventBasedHold")))
    out->event_hold = se_load_flag(jobj, "eventBasedHold") ? 2U : 1U;
  out->public_read = se_load_flag(jobj, "publicRead");

  const femu_json_val_t *jm = femu_json_object_get(jobj, femu_slice_from_cstr("metadata"));
  if (jm != NULL && jm->kind == FEMU_JSON_OBJECT) {
    out->custom_defined = true;
    size_t jcount = jm->u.object_val.count;
    if (!se_custom_reserve(arena, out, jcount)) return false;
    if (jcount <= 16U) {
      for (size_t i = 0U; i < jcount; i++) {
        const femu_json_member_t *mem = &jm->u.object_val.members[i];
        if (mem->value->kind != FEMU_JSON_STRING) continue;
        se_custom_set(out, mem->key, mem->value->u.str_val);
      }
    } else {
      size_t nslots = 1U;
      while (nslots < jcount || (nslots / 2U) < jcount) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) return false;
        nslots *= 2U;
      }
      size_t *slots = (size_t *)femu_arena_alloc(arena, nslots * sizeof(size_t));
      if (slots == NULL) return false;
      memset(slots, 0, nslots * sizeof(size_t));
      uint8_t seed[8];
      uint64_t base = 0U;
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      size_t mask = nslots - 1U;
      for (size_t i = 0U; i < jcount; i++) {
        const femu_json_member_t *mem = &jm->u.object_val.members[i];
        if (mem->value->kind != FEMU_JSON_STRING) continue;
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(out->custom[slots[at] - 1U].key, mem->key)) at = (at + 1U) & mask;
        if (slots[at] != 0U) {
          out->custom[slots[at] - 1U].val = mem->value->u.str_val;
        } else {
          size_t idx = out->custom_count++;
          out->custom[idx].key = mem->key;
          out->custom[idx].val = mem->value->u.str_val;
          slots[at] = idx + 1U;
        }
      }
    }
  }
  uint32_t source = femu_storage_digest_source(out->component_count != 0, out->md5_b64.len, out->data_b64.len);
  if (source != 0U) {
    /* Objects stored before the digest was recorded: derive it from the bytes. */
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    if (source == 2U && femu_base64_std_decode(out->data_b64, arena, &raw) != FEMU_CRYPTO_OK) {
      return false;
    }
    uint8_t digest[16];
    femu_md5_digest(raw.ptr, raw.len, digest);
    if (femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), arena, &out->md5_b64) != FEMU_CRYPTO_OK) {
      return false;
    }
  }
  return true;
}

static void se_time_ms(femu_slice_t ts, char out[40]);

static femu_slice_t se_etag(femu_arena_t *arena, const se_obj_meta_t *m) {
  char buf[64];
  int n = snprintf(buf, sizeof(buf), "\"%" PRIu64 "-%" PRIu64 "\"", m->generation, m->metageneration);
  return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, femu_storage_format_length(n, sizeof(buf))));
}

static void se_put_field(femu_sbuf_t *b, const char *key, femu_slice_t val) {
  (void)femu_sbuf_puts(b, ",\"");
  (void)femu_sbuf_puts(b, key);
  (void)femu_sbuf_puts(b, "\":");
  (void)femu_sbuf_put_json_str(b, val);
}

static void se_put_u64_field(femu_sbuf_t *b, const char *key, uint64_t val) {
  char buf[32];
  int n = snprintf(buf, sizeof(buf), "%" PRIu64, val);
  se_put_field(b, key, femu_slice_from_bytes((const uint8_t *)buf, femu_storage_format_length(n, sizeof(buf))));
}

static void se_put_opt_field(femu_sbuf_t *b, const char *key, femu_slice_t val, bool marked_empty) {
  if (femu_storage_event_text(marked_empty, val.len)) se_put_field(b, key, val);
}

static void se_put_time_field(femu_sbuf_t *b, const char *key, femu_slice_t rfc3339) {
  char ms[40];
  se_time_ms(rfc3339, ms);
  se_put_field(b, key, femu_slice_from_cstr(ms));
}

/* Writes `,"metadata":{...}` when there is a key to show; the token list joins it on request. */
static void se_put_custom(femu_sbuf_t *b, const se_obj_meta_t *m, bool with_tokens) {
  uint32_t form = femu_storage_custom_wire(m->custom_count, with_tokens, m->download_tokens.len, false);
  if (form == 0U) return;
  bool tokens = form == 2U;
  (void)femu_sbuf_puts(b, ",\"metadata\":{");
  size_t emitted = 0U;
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_put_json_str(b, m->custom[i].key);
    (void)femu_sbuf_put_byte(b, ':');
    (void)femu_sbuf_put_json_str(b, m->custom[i].val);
    emitted++;
  }
  if (tokens) {
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, "\"" SE_TOKENS_KEY "\":");
    (void)femu_sbuf_put_json_str(b, m->download_tokens);
  }
  (void)femu_sbuf_put_byte(b, '}');
}

/* The record kept in the object tree (never served as is: it carries the bytes). */
static bool se_serialize_stored(const se_obj_meta_t *m, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_wire_size(384U, m->data_b64.len, 1U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_u64_field(&b, "size", m->size);
  se_put_field(&b, "contentType", m->content_type);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, false);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  se_put_opt_field(&b, "cacheControl", m->cache_control, false);
  /* Keep the historical marker name so old snapshots and newly written records have the same format. */
  if (m->content_type.len == 0U) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentType\":true");
  if (m->gcs_unset_content_type) (void)femu_sbuf_puts(&b, ",\"gcsUnsetContentType\":true");
  if (m->empty_content_disposition) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentDisposition\":true");
  if (m->gcs_empty_cache_control) (void)femu_sbuf_puts(&b, ",\"gcsEmptyCacheControl\":true");
  se_put_opt_field(&b, "gcsIdempotencyToken", m->idempotency_token, false);
  se_put_field(&b, "timeCreated", m->time_created);
  if (m->event_hold_released.len) se_put_field(&b, "eventHoldReleased", m->event_hold_released);
  se_put_field(&b, "updated", m->updated);
  st_put_components(&b, m->component_count);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_opt_field(&b, "multipartTag", m->mpu_tag, false);
  if (m->temporary_hold) (void)femu_sbuf_puts(&b, m->temporary_hold == 2U ? ",\"temporaryHold\":true" : ",\"temporaryHold\":false");
  if (m->event_hold) (void)femu_sbuf_puts(&b, m->event_hold == 2U ? ",\"eventBasedHold\":true" : ",\"eventBasedHold\":false");
  se_put_opt_field(&b, "storageClass", m->storage_class, false);
  se_put_opt_field(&b, "customTime", m->custom_time, false);
  if (!m->component_count) se_put_field(&b, "md5Hash", m->md5_b64);
  if (femu_storage_custom_wire(m->custom_count, false, 0U, m->custom_defined) == 3U) {
    (void)femu_sbuf_puts(&b, ",\"metadata\":{}");
  } else {
    se_put_custom(&b, m, false);
  }
  se_put_opt_field(&b, "downloadTokens", m->download_tokens, false);
  se_put_field(&b, "dataB64", m->data_b64);
  se_put_opt_field(&b, "timeDeleted", m->time_deleted, false);
  if (m->public_read) (void)femu_sbuf_puts(&b, ",\"publicRead\":true");
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* The Firebase dialect's object resource. */
static bool se_firebase_json(const se_obj_meta_t *m, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_field(&b, "contentType", m->content_type);
  se_put_time_field(&b, "timeCreated", m->time_created);
  se_put_time_field(&b, "updated", m->updated);
  se_put_field(&b, "storageClass", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  se_put_opt_field(&b, "customTime", m->custom_time, false);
  se_put_u64_field(&b, "size", m->size);
  if (!m->mpu_tag.len && !m->component_count) se_put_field(&b, "md5Hash", m->md5_b64);
  st_put_components(&b, m->component_count);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_field(&b, "contentEncoding",
               m->has_content_encoding ? m->content_encoding : femu_slice_from_cstr("identity"));
  se_put_opt_field(&b, "downloadTokens", m->download_tokens, false);
  se_put_custom(&b, m, false);
  se_put_opt_field(&b, "cacheControl", m->cache_control, m->gcs_empty_cache_control);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, m->empty_content_disposition);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}


/* The JSON API's object resource. `host` is the request's authority; the trigger payload passes
 * an empty one and gets the production hosts. */
static bool se_gcs_json(const se_obj_meta_t *m, femu_slice_t host, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_wire_size(768U, m->name.len, 8U, SIZE_MAX));
  char gen[32];
  int printed = snprintf(gen, sizeof(gen), "/%" PRIu64, m->generation);
  size_t gn = femu_storage_format_length(printed, sizeof(gen));
  if (gn == 0U) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#object\",\"id\":");
  {
    femu_sbuf_t idb;
    femu_slice_t id;
    femu_sbuf_init(&idb, arena, femu_storage_link_size(32U, m->bucket.len, m->name.len, 0U, SIZE_MAX));
    (void)femu_sbuf_put(&idb, m->bucket.ptr, m->bucket.len);
    (void)femu_sbuf_put_byte(&idb, '/');
    (void)femu_sbuf_put(&idb, m->name.ptr, m->name.len);
    (void)femu_sbuf_put(&idb, gen, gn);
    if (!femu_sbuf_finish_arena(&idb, &id)) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, id);
  }

  femu_sbuf_t lb;
  femu_slice_t link;
  femu_sbuf_init(&lb, arena, femu_storage_link_size(96U, host.len, m->bucket.len, m->name.len, SIZE_MAX));
  if (host.len > 0U) {
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host.ptr, host.len);
  } else {
    (void)femu_sbuf_puts(&lb, "https://www.googleapis.com");
  }
  (void)femu_sbuf_puts(&lb, "/storage/v1/b/");
  (void)femu_sbuf_put(&lb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&lb, "/o/");
  st_sbuf_put_pct_enc(&lb, m->name);
  if (!femu_sbuf_finish_arena(&lb, &link)) {
    femu_sbuf_free(&b);
    return false;
  }
  se_put_field(&b, "selfLink", link);

  femu_sbuf_init(&lb, arena, femu_storage_link_size(128U, host.len, m->bucket.len, m->name.len, SIZE_MAX));
  if (host.len > 0U) {
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host.ptr, host.len);
  } else {
    (void)femu_sbuf_puts(&lb, "https://storage.googleapis.com");
  }
  (void)femu_sbuf_puts(&lb, "/download/storage/v1/b/");
  (void)femu_sbuf_put(&lb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&lb, "/o/");
  st_sbuf_put_pct_enc(&lb, m->name);
  (void)femu_sbuf_puts(&lb, "?generation=");
  (void)femu_sbuf_put(&lb, gen + 1, gn - 1U);
  (void)femu_sbuf_puts(&lb, "&alt=media");
  if (!femu_sbuf_finish_arena(&lb, &link)) {
    femu_sbuf_free(&b);
    return false;
  }
  se_put_field(&b, "mediaLink", link);

  se_put_field(&b, "name", m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_u64_field(&b, "generation", m->generation);
  if (m->temporary_hold) (void)femu_sbuf_puts(&b, m->temporary_hold == 2U ? ",\"temporaryHold\":true" : ",\"temporaryHold\":false");
  if (m->event_hold) (void)femu_sbuf_puts(&b, m->event_hold == 2U ? ",\"eventBasedHold\":true" : ",\"eventBasedHold\":false");
  se_put_u64_field(&b, "metageneration", m->metageneration);
  if (!m->gcs_unset_content_type) se_put_field(&b, "contentType", m->content_type);
  se_put_field(&b, "storageClass", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  se_put_opt_field(&b, "customTime", m->custom_time, false);
  se_put_u64_field(&b, "size", m->size);
  if (!m->mpu_tag.len && !m->component_count) se_put_field(&b, "md5Hash", m->md5_b64);
  st_put_components(&b, m->component_count);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_time_field(&b, "timeCreated", m->time_created);
  se_put_time_field(&b, "updated", m->updated);
  se_put_time_field(&b, "timeStorageClassUpdated", m->time_created);
  se_put_time_field(&b, "timeFinalized", m->time_created);
  /* `gcs_json_version`: a noncurrent generation carries its archive time. */
  if (m->time_deleted.len > 0U) se_put_time_field(&b, "timeDeleted", m->time_deleted);
  se_put_custom(&b, m, true);
  se_put_opt_field(&b, "cacheControl", m->cache_control, m->gcs_empty_cache_control);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, m->empty_content_disposition);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* --- Rules Values --- */

/* `resource` / `request.resource` as the reference hands them to the rules runtime: `crc32c` is
 * the decimal checksum, `metadata` never shows the download tokens. `metadata` is a map, except that
 * `null_empty_metadata` makes an empty one `null` (reference `incoming_rules_value`: production's shape for an upload
 * without custom metadata under strict, recorded stage 3 v9 `incoming-upload-simple-metadata-true`). */
static bool se_cel_resource(const se_obj_meta_t *m, bool null_empty_metadata, femu_arena_t *arena,
                            femu_cel_val_t *out_map) {
  enum { K_FIELDS = 16 };
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, K_FIELDS * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vs = (femu_cel_val_t *)femu_arena_alloc(arena, K_FIELDS * sizeof(femu_cel_val_t));
  if (ents == NULL || vs == NULL) return false;
  memset(vs, 0, K_FIELDS * sizeof(femu_cel_val_t));

  uint32_t crc = 0U;
  femu_slice_t crc_raw = femu_slice_from_bytes(NULL, 0U);
  if (m->crc32c_b64.len > 0U && femu_base64_std_decode(m->crc32c_b64, arena, &crc_raw) == FEMU_CRYPTO_OK &&
      crc_raw.len == 4U) {
    crc = femu_storage_cel_crc(crc_raw.ptr);
  }
  char crc_dec[16];
  int cn = snprintf(crc_dec, sizeof(crc_dec), "%" PRIu32, crc);
  femu_slice_t crc_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)crc_dec, femu_storage_format_length(cn, sizeof(crc_dec))));
  femu_slice_t etag = se_etag(arena, m);
  if (crc_sl.ptr == NULL || etag.ptr == NULL) return false;

  se_cel_str(&vs[0], m->name);
  se_cel_str(&vs[1], m->bucket);
  vs[2].kind = FEMU_CEL_VAL_INT;
  vs[2].u.int_v = femu_storage_cel_number(m->generation);
  vs[3].kind = FEMU_CEL_VAL_INT;
  vs[3].u.int_v = femu_storage_cel_number(m->metageneration);
  vs[4].kind = FEMU_CEL_VAL_INT;
  vs[4].u.int_v = femu_storage_cel_number(m->size);
  femu_i128_t created = femu_i128_zero(), updated = femu_i128_zero();
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  (void)femu_parse_rfc3339(m->updated, &updated, NULL);
  se_cel_time(&vs[5], created);
  se_cel_time(&vs[6], updated);
  se_cel_str(&vs[7], m->md5_b64);
  se_cel_str(&vs[8], crc_sl);
  se_cel_str(&vs[9], etag);
  se_cel_str(&vs[10], m->content_type);
  se_cel_opt_str(&vs[11], m->cache_control);
  se_cel_opt_str(&vs[12], m->content_disposition);
  se_cel_opt_str(&vs[13], m->content_encoding);
  se_cel_opt_str(&vs[14], m->content_language);

  femu_cel_kv_t *ments = NULL;
  size_t mc = 0U;
  if (m->custom_count > 0U) {
    ments = (femu_cel_kv_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_kv_t));
    femu_cel_val_t *mvs = (femu_cel_val_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_val_t));
    if (ments == NULL || mvs == NULL) return false;
    memset(mvs, 0, m->custom_count * sizeof(femu_cel_val_t));
    for (size_t i = 0U; i < m->custom_count; i++) {
      if (femu_slice_eq(m->custom[i].key, femu_slice_from_cstr(SE_TOKENS_KEY))) continue;
      se_cel_str(&mvs[mc], m->custom[i].val);
      ments[mc].key = m->custom[i].key;
      ments[mc].val = &mvs[mc];
      mc++;
    }
  }
  if (femu_storage_cel_custom(true, mc, null_empty_metadata) == 0U) {
    vs[15].kind = FEMU_CEL_VAL_NULL;
  } else {
    vs[15].kind = FEMU_CEL_VAL_MAP;
    vs[15].u.map_v.entries = ments;
    vs[15].u.map_v.count = mc;
  }

  static const char *const k_names[K_FIELDS] = {
      "name", "bucket", "generation", "metageneration", "size", "timeCreated", "updated", "md5Hash",
      "crc32c", "etag", "contentType", "cacheControl", "contentDisposition", "contentEncoding",
      "contentLanguage", "metadata"};
  for (size_t i = 0U; i < K_FIELDS; i++) {
    ents[i].key = femu_slice_from_cstr(k_names[i]);
    ents[i].val = &vs[i];
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_CEL_VAL_MAP;
  out_map->u.map_v.entries = ents;
  out_map->u.map_v.count = K_FIELDS;
  return true;
}

/* --- Request Helpers --- */

static bool se_hdr(const se_ctx_t *c, const char *name, femu_slice_t *out) {
  for (size_t i = 0U; i < c->req->header_count; i++) {
    if (ascii_ieq_cstr(c->req->headers[i].name, name)) {
      *out = c->req->headers[i].value;
      return true;
    }
  }
  return false;
}

/* A header as the reference's Storage service sees it (`storage_server.rs` forwards a fixed set, read with `to_str`). */
static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out);

static bool se_is(femu_slice_t s, const char *lit) {
  femu_slice_t other = femu_slice_from_cstr(lit);
  return femu_svc_same(s.ptr, s.len, other.ptr, other.len);
}

static femu_slice_t se_now_rfc3339(se_ctx_t *c) {
  char buf[FEMU_RFC3339_MAX_BYTES];
  buf[0] = '\0';
  (void)femu_format_rfc3339(c->now, true, buf, NULL);
  return femu_svc_arena_dup(c->arena, femu_slice_from_cstr(buf));
}

/* An RFC 3339 instant with exactly three fractional digits, as the reference prints object times. */
static void se_time_ms(femu_slice_t ts, char out[40]) {
  femu_i128_t inst = femu_i128_zero();
  char full[FEMU_RFC3339_MAX_BYTES + 1U];
  size_t n = 0U;
  if (ts.len == 0U || femu_parse_rfc3339(ts, &inst, NULL) != FEMU_CLOCK_OK ||
      femu_format_rfc3339(inst, false, full, &n) != FEMU_CLOCK_OK || n == 0U || n >= sizeof(full)) {
    (void)snprintf(out, 40U, "1970-01-01T00:00:00.000Z");
    return;
  }
  full[n] = '\0';
  uint8_t millis[3];
  size_t zone;
  size_t seconds = femu_storage_millis((const uint8_t *)full, n, &zone, millis);
  (void)snprintf(out, 40U, "%.*s.%c%c%cZ", (int)(seconds < 30U ? seconds : 30U), full, millis[0], millis[1], millis[2]);
}

/* RFC 5987 `attr-char` encoding of a file name. */
static void se_put_rfc5987(femu_sbuf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t esc[3] = {s.ptr[i], 0U, 0U};
    bool keep = femu_storage_rfc5987_keeps(s.ptr[i]);
    if (!keep) femu_storage_percent_put(s.ptr[i], esc);
    (void)femu_sbuf_put(b, esc, keep ? 1U : 3U);
  }
}

static femu_slice_t se_basename(femu_slice_t name) {
  size_t st = femu_svc_after_last(name.ptr, 0U, name.len, '/');
  return femu_slice_from_bytes(name.ptr + st, name.len - st);
}

femu_slice_t femu_storage_default_disposition(femu_arena_t *arena, femu_slice_t name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_link_size(32U, 0U, 0U, name.len, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "inline; filename*=utf-8''");
  se_put_rfc5987(&b, se_basename(name));
  femu_slice_t out = femu_slice_from_cstr("");
  (void)femu_sbuf_finish_arena(&b, &out);
  return out;
}

bool femu_storage_read_disposition(femu_arena_t *arena, bool has_stored, femu_slice_t stored, femu_slice_t name,
                                   femu_slice_t *out) {
  femu_sbuf_t d;
  femu_sbuf_init(&d, arena, femu_storage_link_size(64U, stored.len, 0U, name.len, SIZE_MAX));
  if (has_stored) {
    static const char k_marker[] = "; filename*=";
    size_t cut = femu_storage_form_find(stored.ptr, stored.len, (const uint8_t *)k_marker, sizeof(k_marker) - 1U);
    (void)femu_sbuf_put(&d, stored.ptr, cut);
  } else {
    (void)femu_sbuf_puts(&d, "attachment");
  }
  (void)femu_sbuf_puts(&d, "; filename*=");
  se_put_rfc5987(&d, se_basename(name));
  return femu_sbuf_finish_arena(&d, out);
}

static bool se_reply_json(se_ctx_t *c, uint16_t status, femu_slice_t json) {
  c->project_json = c->fields.len && status < 300U;
  return se_reply(c, status, SE_CT_JSON, json);
}

/* --- Object Store Access --- */

/* Read the live record first, then try the requested archive once. Invalid names are absent and allocation failures return false. */
static bool se_load(se_ctx_t *c, bool selected, uint64_t generation, femu_slice_t bucket, femu_slice_t name,
                    se_obj_meta_t *out, bool *found) {
  *found = false;
  bool invalid_bucket = femu_storage_bucket_violation(bucket) != NULL;
  if (femu_storage_name_fault(invalid_bucket, true, !invalid_bucket && se_object_name_violation(name) != NULL) != 0U) return true;
  bool archived = false;
  for (;;) {
    femu_slice_t key, ref;
    bool valid = archived ? femu_st_version_key(bucket, name, generation, c->arena, &key)
                          : build_storage_key(bucket, name, c->arena, &key);
    if (!valid) return false;
    femu_btree_attachment_t *attachment;
    bool present = femu_btree_get_attached(&c->svc->storage_store, key, &ref, &attachment);
    if (present) {
      /* Listings serialize borrowed fields before any store mutation. */
      femu_slice_t copy = c->shape.list ? ref : femu_svc_arena_dup(c->arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK) return false;
      if (!se_extract_stored_meta(bucket, name, root, c->arena, out)) return false;
      out->blob = (se_blob_t *)attachment;
    }
    if (femu_storage_record_step(selected, archived, present, present ? out->generation : 0ULL, generation) == 0U) {
      *found = present;
      return true;
    }
    archived = true;
  }
}

typedef enum { SE_EV_NONE = -1, SE_EV_FINALIZE = 0, SE_EV_DELETE = 1, SE_EV_METADATA = 2, SE_EV_ARCHIVE = 3 } se_event_t;

/* Stages one Cloud Functions storage event; `false` after aborting the trigger batch. */
static bool se_stage_event(se_ctx_t *c, se_event_t kind, const se_obj_meta_t *m, femu_slice_t stored_json) {
  femu_services_t *svc = c->svc;
  bool stamp;
  if (!femu_storage_event_metadata(kind, svc->on_st_stage_event != NULL, m->time_deleted.len, &stamp)) return true;
  femu_json_val_t root;
  st_obj_meta_t legacy;
  femu_slice_t ev_json;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, stored_json);
  bool ok = copy.ptr != NULL && femu_json_parse(copy, c->arena, &root) == FEMU_JSON_OK;
  if (ok) {
    extract_stored_obj_meta(m->bucket, m->name, &root, &legacy);
    ok = serialize_storage_event_obj_json(&legacy, m->md5_b64, c->arena, &ev_json);
  }
  femu_i128_t created = c->now;
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  femu_i128_t deleted = femu_i128_zero();
  bool has_deleted = stamp && femu_parse_rfc3339(m->time_deleted, &deleted, NULL) == FEMU_CLOCK_OK;
  if (!ok || !svc->on_st_stage_event(svc->trigger_ctx, (uint8_t)kind, m->bucket, m->name, ev_json, created,
                                     has_deleted, has_deleted ? deleted : femu_i128_zero(), c->now, c->gcs_upload_event)) {
    if (!c->hold_events && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return false;
  }
  return true;
}

static bool se_bucket_conf(se_ctx_t *c, femu_slice_t bucket, femu_st_bucket_conf_t *conf);

static bool se_spill_refusal(se_ctx_t *c) {
  const femu_slice_t message = femu_slice_from_cstr("spill storage unavailable");
  se_hdr_out(c, "retry-after", femu_slice_from_cstr("1"));
  return c->fb_dialect ? se_fb_err(c, 503U, message) : se_gcs_err(c, 503U, message, "backendError");
}

/* What a receiving session holds before a chunk is appended (`upload_checkpoint`). */
typedef struct {
  size_t received;
  bool has_declared_total;
  uint64_t declared_total;
  uint32_t run_md5[4];
  uint8_t run_md5_tail[64];
  size_t run_md5_len;
  uint32_t run_crc32c;
  size_t run_crc_len;
} se_session_mark_t;

static se_session_mark_t se_session_mark(const femu_storage_upload_t *u) {
  se_session_mark_t mark = {.received = u->received, .has_declared_total = u->has_declared_total,
                            .declared_total = u->declared_total, .run_md5_len = u->run_md5_len,
                            .run_crc32c = u->run_crc32c, .run_crc_len = u->run_crc_len};
  femu_storage_checkpoint_words(mark.run_md5, u->run_md5);
  femu_storage_checkpoint_bytes(mark.run_md5_tail, u->run_md5_tail, sizeof(mark.run_md5_tail));
  return mark;
}

/* A quota or precondition refusal rolls back the finalizing chunk and its digests. */
static void se_session_rollback(se_ctx_t *c, femu_storage_upload_t *u, const se_session_mark_t *mark) {
  bool changed = mark->has_declared_total != u->has_declared_total || mark->declared_total != u->declared_total;
  if (!femu_storage_rollback_due(*c->status, u->state == FEMU_ST_UPLOAD_ACTIVE, mark->received, u->received, changed)) return;
  if (u->spill != NULL && mark->received != u->received) {
    if (ftruncate(u->spill->fd, (off_t)mark->received) != 0) {
      (void)se_spill_refusal(c);
      return;
    }
    c->svc->retained_upload_spill_bytes -= (uint64_t)(u->received - mark->received);
    u->spill->len = mark->received;
    u->spill->attachment.retained_bytes = (uint64_t)mark->received;
  }
  u->has_declared_total = mark->has_declared_total;
  u->declared_total = mark->declared_total;
  u->received = mark->received;
  femu_storage_checkpoint_words(u->run_md5, mark->run_md5);
  femu_storage_checkpoint_bytes(u->run_md5_tail, mark->run_md5_tail, sizeof(u->run_md5_tail));
  u->run_md5_len = mark->run_md5_len;
  u->run_crc32c = mark->run_crc32c;
  u->run_crc_len = mark->run_crc_len;
}

/* `storage.maxStoredBytes` (`check_stored_bytes`): whether a new generation of `m->size` bytes at `key` fits. The
 * object it replaces is freed unless it is kept as a noncurrent generation. On refusal the 402 is written: no
 * Retry-After, the Firebase dialect's minimal envelope or the JSON API's (adapter `core_err`). */
static bool se_stored_bytes_admit(se_ctx_t *c, femu_slice_t key, uint64_t size, bool keeps_replaced, bool finalize) {
  const femu_cow_btree_t *store = &c->svc->storage_store;
  uint64_t limit = c->svc->profile.storage_max_stored_bytes;
  uint32_t mode = femu_storage_quota_mode(limit, keeps_replaced, finalize);
  if (mode == 0U) return true;
  uint64_t freed = mode == 1U ? femu_storage_quota_key_size(store, key) : 0U;
  if (femu_storage_quota_admits(limit, femu_storage_quota_stored_bytes(store), freed, size)) return true;
  femu_slice_t msg = femu_slice_from_cstr(FEMU_STORAGE_QUOTA_MESSAGE);
  (void)(c->fb_dialect ? se_fb_err(c, 402U, msg) : se_gcs_err(c, 402U, msg, FEMU_STORAGE_QUOTA_REASON));
  return false;
}

static bool se_prepare_archive(se_ctx_t *c, const se_obj_meta_t *live, se_obj_meta_t *archived,
                               femu_slice_t *version_key, femu_slice_t *version_record) {
  *archived = *live;
  archived->time_deleted = se_now_rfc3339(c);
  return archived->time_deleted.ptr != NULL &&
         femu_st_version_key(archived->bucket, archived->name, archived->generation, c->arena, version_key) &&
         se_serialize_stored(archived, c->arena, version_record);
}

/* The live and noncurrent records share one root. Either both writes become visible or the fork is dropped. */
static femu_store_err_t se_put_value(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, se_blob_t *blob) {
  return femu_btree_upsert_attached(store, key, value, blob != NULL ? &blob->attachment : NULL, NULL);
}

/* A managed batch already owns a fork. A standalone pair needs a private fork until both changes succeed. */
static bool se_put_with_archive(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, se_blob_t *blob,
                               femu_slice_t version_key, femu_slice_t version_record, se_blob_t *archived_blob,
                               bool archive, bool managed, bool deleting) {
  uint32_t second;
  uint32_t first = femu_storage_write_order(archive, managed, deleting, &second);
  femu_cow_btree_t staged;
  bool fork = !managed && second != 0U;
  if (fork) femu_btree_fork_view(store, &staged);
  femu_cow_btree_t *target = fork ? &staged : store;
  for (size_t i = 0U; i < 2U; i++) {
    uint32_t operation = i == 0U ? first : second;
    if (operation == 0U) break;
    femu_store_err_t result;
    if (operation == 1U) result = se_put_value(target, key, value, blob);
    else if (operation == 2U) result = se_put_value(target, version_key, version_record, archived_blob);
    else result = femu_btree_remove(target, key, NULL);
    if (result != FEMU_STORE_OK) {
      if (fork) femu_btree_destroy(&staged);
      return false;
    }
  }
  if (fork) femu_btree_adopt_fork(store, &staged);
  return true;
}

enum { SE_SURFACE_NONE = 0, SE_SURFACE_FIREBASE, SE_SURFACE_JSON, SE_SURFACE_XML };
static bool se_xml_error(se_ctx_t *c, uint16_t status, const char *code, const char *message, femu_slice_t details,
                         bool has_details);

static bool se_hold_refused(se_ctx_t *c, const se_obj_meta_t *m) {
  uint32_t hold = femu_storage_hold(m->temporary_hold, m->event_hold);
  if (!hold) return false;
  femu_slice_t msg = se_fmt(c, "Object '%.*s/%.*s' is under active %s hold and cannot be deleted, overwritten or archived until hold is removed.",
                            (int)m->bucket.len, (const char *)m->bucket.ptr, (int)m->name.len, (const char *)m->name.ptr,
                            hold == 1U ? "Temporary" : "Event-Based");
  if (c->gate_surface == SE_SURFACE_XML)
    (void)se_xml_error(c, 403U, "AccessDenied", "Access denied.", msg, true);
  else if (c->fb_dialect)
    (void)se_fb_err(c, 403U, msg);
  else
    (void)se_gcs_err(c, 403U, msg, "forbidden");
  return true;
}

/* Firebase has already loaded the previous generation for authorization. Reuse it for the event batch. */
static bool se_put_materialized(se_ctx_t *c, const se_obj_meta_t *m, se_event_t kind, const se_obj_meta_t *previous) {
  femu_services_t *svc = c->svc;
  if ((kind == SE_EV_METADATA || kind == SE_EV_NONE) && m->time_deleted.len > 0U) {
    femu_slice_t key, stored;
    if (!femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key) ||
        !se_serialize_stored(m, c->arena, &stored) ||
        se_put_value(&c->svc->storage_store, key, stored, m->blob) != FEMU_STORE_OK) {
      (void)se_oom(c);
      return false;
    }
    return true;
  }
  femu_slice_t key, stored;
  if (!build_storage_key(m->bucket, m->name, c->arena, &key) || !se_serialize_stored(m, c->arena, &stored)) {
    (void)se_oom(c);
    return false;
  }
  /* A new generation over a live object of a versioned bucket keeps the replaced one as noncurrent, announced after
   * the new one (reference `StorageState::put` with versioning: Finalized, then Archived). */
  se_obj_meta_t loaded;
  uint32_t action = 0U;
  bool archive = false;
  femu_slice_t ref = {0};
  femu_btree_attachment_t *attachment;
  if (kind == SE_EV_FINALIZE && femu_btree_get_attached(&svc->storage_store, key, &ref, &attachment)) {
    femu_st_bucket_conf_t conf;
    if (!se_bucket_conf(c, m->bucket, &conf)) {
      (void)se_oom(c);
      return false;
    }
    action = femu_storage_event_previous(conf.versioning > 0, svc->on_st_stage_event != NULL);
    if (previous == NULL) {
      femu_slice_t copy = femu_svc_arena_dup(c->arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK ||
          !se_extract_stored_meta(m->bucket, m->name, root, c->arena, &loaded)) {
        (void)se_oom(c);
        return false;
      }
      loaded.blob = (se_blob_t *)attachment;
      previous = &loaded;
    }
    if (se_hold_refused(c, previous)) return false;
    if (action != 0U)
      action = femu_storage_replaced_action(action, previous->generation, m->generation, &archive);
  }
  /* A new generation is held to the bound before anything is announced or written. */
  if (!se_stored_bytes_admit(c, key, m->size, archive, kind == SE_EV_FINALIZE)) return false;
  se_obj_meta_t archived;
  femu_slice_t version_key = {0}, version_record = {0};
  if (archive && !se_prepare_archive(c, previous, &archived, &version_key, &version_record)) {
    (void)se_oom(c);
    return false;
  }
  int first, second;
  uint32_t events = femu_storage_event_slots(kind, action, &first, &second);
  for (uint32_t i = 0U; i < events; i++) {
    int event = i == 0U ? first : second;
    bool staged;
    if (action == SE_EV_DELETE && event == SE_EV_DELETE) staged = se_stage_event(c, SE_EV_DELETE, previous, ref);
    else if (archive && event == SE_EV_ARCHIVE) staged = se_stage_event(c, SE_EV_ARCHIVE, &archived, version_record);
    else staged = se_stage_event(c, kind, m, stored);
    if (!staged) {
      (void)se_oom(c);
      return false;
    }
  }
  bool written = se_put_with_archive(&svc->storage_store, key, stored, m->blob, version_key, version_record,
                                     archive ? archived.blob : NULL, archive, false, false);
  uint32_t signal = femu_storage_batch_signal(kind, written, svc->on_trigger_batch_abort != NULL, svc->on_trigger_batch_commit != NULL);
  if (!written) {
    if (signal == 1U && !c->hold_events) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  svc->next_storage_gen = femu_storage_generation_advance(kind, written, svc->next_storage_gen, m->generation);
  if (signal == 2U && !c->hold_events) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return true;
}

static bool se_put(se_ctx_t *c, const se_obj_meta_t *m, se_event_t kind, const se_obj_meta_t *previous) {
  if (m->spill_bytes.len == 0U) return se_put_materialized(c, m, kind, previous);
  se_obj_meta_t stored = *m;
  stored.blob = se_blob_write(m->spill_bytes);
  if (stored.blob == NULL) {
    (void)se_spill_refusal(c);
    return false;
  }
  bool ok = se_put_materialized(c, &stored, kind, previous);
  se_blob_release(&stored.blob->attachment);
  return ok;
}

/* An explicit generation removes only that record. An unqualified delete can preserve the live version as an archive. */
static bool se_remove(se_ctx_t *c, const se_obj_meta_t *m, bool archived, bool selected, bool supports_versions) {
  femu_services_t *svc = c->svc;
  femu_st_bucket_conf_t conf;
  if (se_hold_refused(c, m)) return false;
  bool versioned = !archived && !selected && supports_versions && se_bucket_conf(c, m->bucket, &conf) && conf.versioning > 0;
  uint32_t action = femu_storage_delete_target(archived, selected, supports_versions, versioned);
  femu_slice_t key, stored = {0};
  bool written;
  if (action == 1U) {
    se_obj_meta_t kept;
    femu_slice_t vkey;
    if (!se_prepare_archive(c, m, &kept, &vkey, &stored) ||
        !build_storage_key(kept.bucket, kept.name, c->arena, &key) ||
        !se_stage_event(c, SE_EV_ARCHIVE, &kept, stored)) {
      (void)se_oom(c);
      return false;
    }
    written = se_put_with_archive(&svc->storage_store, key, stored, NULL, vkey, stored, kept.blob, true, false, true);
  } else {
    bool valid = action == 2U ? femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key)
                              : build_storage_key(m->bucket, m->name, c->arena, &key);
    if (!valid || !se_serialize_stored(m, c->arena, &stored) || !se_stage_event(c, SE_EV_DELETE, m, stored)) {
      (void)se_oom(c);
      return false;
    }
    written = femu_btree_remove(&svc->storage_store, key, NULL) == FEMU_STORE_OK;
  }
  uint32_t signal = femu_storage_batch_signal(action == 1U ? SE_EV_ARCHIVE : SE_EV_DELETE, written,
                                             svc->on_trigger_batch_abort != NULL, svc->on_trigger_batch_commit != NULL);
  if (signal == 1U && !c->hold_events) svc->on_trigger_batch_abort(svc->trigger_ctx);
  if (signal == 2U && !c->hold_events) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (!written) (void)se_oom(c);
  return written;
}

/* --- Object Versioning (strict; reference `store.rs` `noncurrent`, `versioning`) --- */

/* The configuration of `bucket` (the defaults when nothing was stored). `false`: out of memory. */
static bool se_bucket_conf(se_ctx_t *c, femu_slice_t bucket, femu_st_bucket_conf_t *conf) {
  femu_slice_t key, ref;
  femu_st_bucket_conf_init(conf);
  if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return false;
  if (!femu_btree_get(&c->svc->storage_store, key, &ref)) return true;
  return femu_st_bucket_conf_parse(ref, c->arena, conf);
}

/* Fills the server-assigned fields of a new generation holding `bytes`. */
static bool se_finish_digested(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes, se_blob_t *blob,
                               const uint8_t digest[16], const uint8_t crc_be[4]) {
  /* Resolve the bucket default once, when this generation is created. */
  if (!m->storage_class.len || !m->event_hold) {
    femu_st_bucket_conf_t conf;
    if (!se_bucket_conf(c, m->bucket, &conf)) return false;
    if (!m->storage_class.len) m->storage_class = conf.storage_class;
    m->event_hold = femu_storage_initial_hold(m->event_hold, conf.default_hold);
  }
  m->size = (uint64_t)(blob != NULL ? blob->len : bytes.len);
  /* Copies and moves must not inherit a previous generation's retry identity. */
  m->idempotency_token = (femu_slice_t){0};
  m->generation = c->svc->next_storage_gen;
  if (c->strict) {
    /* Production draws a microsecond timestamp that never repeats or runs backwards (reference
     * `next_generation_preview` with `production_order`). */
    __int128 micros = femu_i128_to_native(c->now) / (__int128)1000;
    bool usable = micros > 0 && micros <= (__int128)INT64_MAX;
    m->generation = femu_storage_draw_generation(m->generation, usable ? (uint64_t)micros : 0U);
  }
  m->metageneration = 1ULL;
  m->event_hold_released = (femu_slice_t){0};
  m->time_created = se_now_rfc3339(c);
  m->updated = m->time_created;
  m->data_b64 = femu_slice_from_cstr("");
  m->spill_bytes = femu_storage_spills(c->svc->profile.storage_spill_object_bytes, (uint64_t)bytes.len)
                       ? bytes : (femu_slice_t){0};
  m->blob = blob;
  return m->time_created.ptr != NULL &&
         femu_base64_std_encode(femu_slice_from_bytes(crc_be, 4U), c->arena, &m->crc32c_b64) == FEMU_CRYPTO_OK &&
         (m->component_count || femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), c->arena, &m->md5_b64) == FEMU_CRYPTO_OK) &&
         (bytes.len == 0U || m->spill_bytes.len != 0U || femu_base64_std_encode(bytes, c->arena, &m->data_b64) == FEMU_CRYPTO_OK);
}

static bool se_finish_new(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes) {
  uint8_t crc_be[4];
  femu_storage_be32_put(femu_crc32c(bytes), crc_be);
  uint8_t digest[16] = {0};
  if (!m->component_count) femu_md5_digest(bytes.ptr, bytes.len, digest);
  return se_finish_digested(c, m, bytes, NULL, digest, crc_be);
}

static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]);

static bool se_finish_session(se_ctx_t *c, se_obj_meta_t *m, femu_storage_upload_t *u) {
  uint32_t place = femu_storage_finish_place(u->spill != NULL, u->received, c->svc->profile.storage_spill_object_bytes);
  if (place == 0U) return se_finish_new(c, m, femu_slice_from_bytes(u->buf, u->received));
  if (place == 1U) {
    femu_slice_t bytes;
    if (!se_blob_read(u->spill, 0U, u->received, c->arena, &bytes)) {
      (void)se_spill_refusal(c);
      return false;
    }
    return se_finish_new(c, m, bytes);
  }
  uint8_t md5[16], crc[4];
  se_session_digests(u, md5, crc);
  return se_finish_digested(c, m, femu_slice_from_bytes(NULL, 0U), u->spill, md5, crc);
}

static bool se_object_bytes(se_ctx_t *c, const se_obj_meta_t *m, femu_slice_t *out) {
  *out = femu_slice_from_bytes((const uint8_t *)"", 0U);
  uint32_t place = femu_storage_read_place(m->blob != NULL, m->data_b64.len);
  if (place == 2U) return se_blob_read(m->blob, 0U, m->blob->len, c->arena, out);
  if (place == 0U) return true;
  return femu_base64_std_decode(m->data_b64, c->arena, out) == FEMU_CRYPTO_OK;
}

/* --- Caller Identity --- */

static bool se_json_to_cel(const femu_json_val_t *j, femu_arena_t *arena, femu_cel_val_t *out, unsigned depth) {
  memset(out, 0, sizeof(*out));
  if (depth > 16U) return false;
  switch (j->kind) {
    case FEMU_JSON_NULL:
      out->kind = FEMU_CEL_VAL_NULL;
      return true;
    case FEMU_JSON_BOOL:
      out->kind = FEMU_CEL_VAL_BOOL;
      out->u.bool_v = j->u.bool_val;
      return true;
    case FEMU_JSON_INT64:
      out->kind = FEMU_CEL_VAL_INT;
      out->u.int_v = j->u.int64_val;
      return true;
    case FEMU_JSON_DOUBLE:
      out->kind = FEMU_CEL_VAL_FLOAT;
      out->u.float_v = j->u.double_val;
      return true;
    case FEMU_JSON_STRING:
      out->kind = FEMU_CEL_VAL_STRING;
      out->u.slice_v = j->u.str_val;
      return true;
    case FEMU_JSON_ARRAY: {
      size_t n = j->u.array_val.count;
      size_t slots = femu_storage_claim_slots(n, SIZE_MAX / sizeof(femu_cel_val_t), SIZE_MAX);
      if (slots == 0U) return false;
      femu_cel_val_t *items = (femu_cel_val_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_val_t));
      if (items == NULL) return false;
      for (size_t i = 0U; i < n; i++) {
        if (!se_json_to_cel(&j->u.array_val.items[i], arena, &items[i], depth + 1U)) return false;
      }
      out->kind = FEMU_CEL_VAL_LIST;
      out->u.list_v.items = items;
      out->u.list_v.count = n;
      return true;
    }
    case FEMU_JSON_OBJECT: {
      size_t n = j->u.object_val.count;
      size_t slots = femu_storage_claim_slots(n, SIZE_MAX / sizeof(femu_cel_val_t), SIZE_MAX / sizeof(femu_cel_kv_t));
      if (slots == 0U) return false;
      femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_kv_t));
      femu_cel_val_t *vals = (femu_cel_val_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_val_t));
      if (ents == NULL || vals == NULL) return false;
      for (size_t i = 0U; i < n; i++) {
        if (!se_json_to_cel(j->u.object_val.members[i].value, arena, &vals[i], depth + 1U)) return false;
        ents[i].key = j->u.object_val.members[i].key;
        ents[i].val = &vals[i];
      }
      out->kind = FEMU_CEL_VAL_MAP;
      out->u.map_v.entries = ents;
      out->u.map_v.count = n;
      return true;
    }
    default:
      return false;
  }
}

/* Writes the 401 of a token that was read and refused: the reference's reason, never the token. */
static bool se_refuse_token(se_ctx_t *c, const femu_bearer_result_t *refused) {
  femu_slice_t why = femu_bearer_refusal_text(refused, c->arena);
  (void)se_rpc_err(c, 401U, se_fmt(c, "invalid ID token: %.*s", (int)why.len, (const char *)why.ptr), "UNAUTHENTICATED");
  return false;
}

/* The project that owns the request's bucket (`project_of_bucket`): the session registry's answer, or this
 * service's project when there is none. */
static femu_slice_t se_owner_project(const se_ctx_t *c, const femu_slice_t *explicit_bucket) {
  if (explicit_bucket == NULL && c->gate_bucket.len == 0U) return c->svc->project_id;
  return femu_services_bucket_project(c->svc, explicit_bucket == NULL ? c->gate_bucket : *explicit_bucket);
}

/* Whether the claims' audience is not `owner` (`foreign`; a token without a string `aud` names none). */
static bool se_foreign_audience(const femu_json_val_t *claims, femu_slice_t owner) {
  const femu_json_val_t *aud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING) return true;
  return !femu_svc_same(aud->u.str_val.ptr, aud->u.str_val.len, owner.ptr, owner.len);
}

/* The claims as the caller of the request (`request.auth`). `false`: out of memory, or no string `sub`. */
static bool se_adopt_claims(se_ctx_t *c, const femu_json_val_t *token_claims) {
  const femu_json_val_t *sub = femu_json_object_get(token_claims, femu_slice_from_cstr("sub"));
  femu_cel_val_t *claims = (femu_cel_val_t *)femu_arena_alloc(c->arena, sizeof(femu_cel_val_t));
  if (!femu_storage_claim_fields(false, false, 0U, sub != NULL && sub->kind == FEMU_JSON_STRING, claims != NULL) ||
      !se_json_to_cel(token_claims, c->arena, claims, 0U)) {
    return false;
  }
  c->auth.present = true;
  c->auth.uid = sub->u.str_val;
  c->auth.token_map = claims;
  return true;
}

static bool st_default_bucket_project(femu_slice_t bucket, femu_slice_t *out_proj);

/* The caller a token names where a token is verified: every session that signs its tokens
 * (`auth.idTokenSigning: session-rsa`), and the strict profile's unsigned session (reference `storage.rs`
 * `principal_or_message` 2684-2801; `jwt.rs` `verify_for_project`, `mock_fallback`), in the reference's order:
 *   1. the header and the signature (`SignatureCheckedToken::decode`): a signing session takes only a token its key
 *      signed, any other only an unsigned one. A value that does not stand is 401 under strict, except the recorded
 *      anonymous shape (the `Firebase` scheme and a non-empty value), and no caller in the emulator
 *      profile;
 *   2. another project's audience is a plain 403 under strict;
 *   3. a token that names a tenant is judged against that tenant, which must exist now (`unknown tenant`);
 *   4. the claims (issuer, audience, a named session's lifecycle epoch, expiry with no allowance, the times) and the
 *      account of that store (known, not disabled; revoked refresh tokens are honoured). Steps 3 and 4 read the store
 *      of the bucket's project (`store_for`): a named session's own, the daemon's for its own buckets;
 *   5. failing 4, an unsigned session that allows unsigned ID tokens still takes the SDK's mock token, in its exact
 *      shape only, for this project and a subject.
 * Any other refusal is 401 with the reference's reason. The token is never written to the answer.
 * Returns `false` after writing the refusal. */
static bool se_resolve_verified_principal(se_ctx_t *c, femu_slice_t tok, bool firebase_scheme) {
  const femu_services_t *svc = c->svc;
  bool signs = femu_bearer_session_signs(svc);
  femu_bearer_result_t verified;
  femu_bearer_verdict_t verdict = signs ? femu_bearer_decode(svc, tok, c->arena, &verified)
                                        : femu_bearer_decode_unsigned(tok, c->arena, &verified);
  if (verdict != FEMU_BEARER_OK) {
    if (femu_storage_anonymous(c->strict, firebase_scheme, tok.len)) return true;
    return se_refuse_token(c, &verified);
  }
  femu_slice_t owner = se_owner_project(c, NULL);
  /* An explicit bucket assignment takes precedence over the conventional default bucket name. */
  bool inferred = (signs || (c->strict && svc->profile.auth_allow_cross_project_id_tokens)) && c->gate_bucket.len &&
                  (!svc->storage_bucket_project || !svc->storage_bucket_project(svc->storage_bucket_project_ctx, c->gate_bucket)) &&
                  st_default_bucket_project(c->gate_bucket, &owner) && !femu_session_is_named(svc, owner);
  bool foreign = se_foreign_audience(&verified.claims, owner);
  if (foreign && svc->profile.auth_allow_cross_project_id_tokens) {
    const femu_json_val_t *aud = femu_json_object_get(&verified.claims, femu_slice_from_cstr("aud"));
    if (!aud || aud->kind != FEMU_JSON_STRING || !aud->u.str_val.len) {
      (void)se_prod_err(c, 403U, "Permission denied.");
      return false;
    }
    owner = aud->u.str_val;
    verified.cross_project = true;
    foreign = false;
  }
  if (c->strict && foreign) {
    (void)se_prod_err(c, 403U, "Permission denied.");
    return false;
  }
  /* Named sessions retain their own accounts. A signed token for an unregistered default bucket
   * uses the shared store only after the audience matches. Explicit assignments without a store
   * keep their existing refusal. */
  bool shared = signs && (verified.cross_project || (inferred && !foreign));
  bool has_store = shared || femu_slice_eq(owner, svc->project_id) || femu_session_is_named(svc, owner);
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, owner, c->arena, &store)) {
    verified.verdict = FEMU_BEARER_MALFORMED;
    return se_refuse_token(c, &verified);
  }
  verdict = femu_bearer_route_storage_tenant(svc, foreign, has_store, c->arena, &verified);
  if (verdict != FEMU_BEARER_OK) {
    femu_session_store_leave(scoped, &store);
    return se_refuse_token(c, &verified);
  }
  if (has_store) {
    femu_bearer_policy_t policy = {owner, femu_services_i128_to_ts(c->now).seconds, 0, c->strict || verified.cross_project};
    verdict = femu_bearer_check_claims(svc, &policy, c->arena, &verified);
    if (verdict == FEMU_BEARER_OK) verdict = femu_bearer_check_account(svc, c->arena, &verified);
  } else {
    verified.actual = owner;
    verified.verdict = FEMU_BEARER_NO_STORE;
    verdict = FEMU_BEARER_NO_STORE;
  }
  femu_session_store_leave(scoped, &store);
  uint32_t source = femu_storage_claim_source(verdict == FEMU_BEARER_OK, signs, svc->profile.auth_allow_unsigned_id_tokens);
  if (source == 1U ||
      (source == 2U && (!verified.cross_project || svc->profile.auth_allow_cross_project_id_tokens) &&
       femu_bearer_is_sdk_mock_token(tok, c->arena))) {
    if (se_adopt_claims(c, &verified.claims)) return true;
    /* A mock token without a subject keeps the refusal of its verification (`mock_fallback`). */
    if (verdict == FEMU_BEARER_OK) verified.verdict = FEMU_BEARER_MALFORMED;
  }
  return se_refuse_token(c, &verified);
}

/* The emulator profile's unsigned session takes an unsigned token as the mock user it names
 * (`se_resolve_principal`), but routes it first as the reference does: one that names a tenant must name a tenant
 * that exists, and be of this project. While `auth.allowCrossProjectIdTokens` is set, another project's token that is
 * refused here is verified against its own project. `false` after writing the refusal. */
static bool se_route_mock_tenant(se_ctx_t *c, femu_slice_t tok, bool *out_resolved) {
  *out_resolved = false;
  femu_bearer_result_t decoded;
  if (femu_bearer_decode_unsigned(tok, c->arena, &decoded) != FEMU_BEARER_OK) return true;
  femu_slice_t owner = se_owner_project(c, NULL);
  /* The bucket's project's tenants (`store_for`). */
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)c->svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, owner, c->arena, &store)) {
    decoded.verdict = FEMU_BEARER_MALFORMED;
    return se_refuse_token(c, &decoded);
  }
  bool has_store = femu_slice_eq(owner, c->svc->project_id) || femu_session_is_named(c->svc, owner);
  femu_bearer_verdict_t routed =
      femu_bearer_route_storage_tenant(c->svc, se_foreign_audience(&decoded.claims, owner), has_store, c->arena, &decoded);
  femu_session_store_leave(scoped, &store);
  uint32_t route = femu_storage_mock_route(routed == FEMU_BEARER_OK, c->svc->profile.auth_allow_cross_project_id_tokens,
                                           femu_bearer_names_other_project(c->svc, tok, owner, c->arena));
  if (route == 0U) return true;
  if (route == 1U) return se_refuse_token(c, &decoded);
  *out_resolved = se_resolve_verified_principal(c, tok, false);
  return *out_resolved;
}

/* Resolves the caller from an `Authorization` value. `Bearer owner` is the owner; a token the Auth
 * emulator issued is its user; an unsigned (`alg: none`) token is the mock user its `sub` names, expiry
 * not checked, as the official emulator admits them, and is refused when it lacks `aud` or `sub`;
 * anything undecodable is anonymous.
 * Returns `false` after writing the 401. */
static bool se_resolve_principal(se_ctx_t *c, bool has_header, femu_slice_t header) {
  c->owner = false;
  memset(&c->auth, 0, sizeof(c->auth));
  if (!has_header) return true;
  size_t offset = femu_storage_auth_prefix(header.ptr, header.len);
  if (offset == 0U) {
    (void)se_rpc_err(c, 401U,
                     femu_slice_from_cstr("authorization must be 'Bearer <token>' or 'Firebase <token>'"),
                     "UNAUTHENTICATED");
    return false;
  }
  femu_slice_t tok = femu_slice_from_bytes(header.ptr + offset, header.len - offset);
  if (se_is(tok, "owner")) {
    c->owner = true;
    return true;
  }
  /* A signing session reads a token of any length as a token (and refuses a longer one); an unsigned session's
   * over-long value is no token at all, in either profile, as before. */
  uint32_t path = femu_storage_token_path(femu_bearer_session_signs(c->svc), c->strict,
                                          c->svc->profile.auth_allow_unsigned_id_tokens, tok.len);
  if (path == 0U) return se_resolve_verified_principal(c, tok, offset == 9U);
  bool resolved = false;
  if (path == 1U && !se_route_mock_tenant(c, tok, &resolved)) return false;
  if (resolved) return true;
  femu_slice_t bearer = se_fmt(c, "Bearer %.*s", (int)(tok.len > 8192U ? 0U : tok.len), (const char *)tok.ptr);
  bool admin = false;
  if (tok.len <= 8192U && femu_auth_extract_bearer(c->svc, bearer, c->now, c->arena, &c->auth, &admin) && !admin &&
      c->auth.present) {
    return true;
  }
  memset(&c->auth, 0, sizeof(c->auth));
  femu_jwt_verified_t jv;
  if (tok.len > 8192U ||
      femu_jwt_decode_and_verify(tok, c->svc->jwt_secret, true, c->arena, &jv) != FEMU_CRYPTO_OK ||
      !se_is(jv.alg, "none") || jv.payload.kind != FEMU_JSON_OBJECT) {
    return true; /* Anonymous */
  }
  /* A decoded unsigned token must name an audience (any project: the official emulator never reads which) and a
   * subject. One that does not is refused, not demoted to an anonymous caller and not read through `user_id`:
   * the reference answers 401 here, and rules written for signed-out callers must not admit it. An empty `sub`
   * is a signed-in caller whose uid is empty. */
  const femu_json_val_t *aud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
  const femu_json_val_t *sub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  femu_cel_val_t *claims = (femu_cel_val_t *)femu_arena_alloc(c->arena, sizeof(femu_cel_val_t));
  bool audience = aud != NULL && aud->kind == FEMU_JSON_STRING;
  if (!femu_storage_claim_fields(true, audience, audience ? aud->u.str_val.len : 0U,
                                 sub != NULL && sub->kind == FEMU_JSON_STRING, claims != NULL) ||
      !se_json_to_cel(&jv.payload, c->arena, claims, 0U)) {
    (void)se_rpc_err(c, 401U, femu_slice_from_cstr("invalid ID token: malformed token"), "UNAUTHENTICATED");
    return false;
  }
  c->auth.present = true;
  c->auth.uid = sub->u.str_val;
  c->auth.token_map = claims;
  return true;
}

/* Reference `looks_like_firebase_id_token`: three dot-separated parts whose middle one is unpadded Base64url of a JSON
 * object with a `firebase` object or an `iss` of Firebase Auth. */
static bool se_looks_like_id_token(se_ctx_t *c, femu_slice_t token) {
  size_t from, to;
  if (!femu_svc_token_middle(token.ptr, token.len, &from, &to)) return false;
  femu_slice_t b64 = femu_slice_from_bytes(token.ptr + from, to - from), raw;
  if (femu_base64url_decode_ex(b64, false, c->arena, &raw) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, raw);
  if (raw.len == 0U || copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK ||
      root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *fb = femu_json_object_get(&root, femu_slice_from_cstr("firebase"));
  if (fb != NULL && fb->kind == FEMU_JSON_OBJECT) return true;
  const femu_json_val_t *iss = femu_json_object_get(&root, femu_slice_from_cstr("iss"));
  static const char k_issuer[] = "https://securetoken.google.com/";
  return iss != NULL && iss->kind == FEMU_JSON_STRING &&
         femu_svc_prefix(iss->u.str_val.ptr, iss->u.str_val.len, (const uint8_t *)k_issuer, sizeof(k_issuer) - 1U);
}

/* `production_invalid_credentials`: the recorded 401 of a `Bearer` that is no OAuth access token. */
static bool se_invalid_credentials(se_ctx_t *c) {
  *c->hdr_cnt = 0U;
  se_hdr_out(c, "vary", femu_slice_from_cstr("Origin"));
  se_hdr_out(c, "vary", femu_slice_from_cstr("X-Origin"));
  se_hdr_out(c, "cache-control", femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
  se_hdr_out(c, "expires", femu_slice_from_cstr("Mon, 01 Jan 1990 00:00:00 GMT"));
  return se_reply(c, 401U, SE_CT_JSON_GOOGLE,
                  femu_slice_from_cstr("{\n  \"error\": {\n    \"code\": 401,\n    \"message\": \"Invalid Credentials\",\n"
                                       "    \"errors\": [\n      {\n        \"message\": \"Invalid Credentials\",\n"
                                       "        \"domain\": \"global\",\n        \"reason\": \"authError\",\n"
                                       "        \"locationType\": \"header\",\n        \"location\": \"Authorization\"\n"
                                       "      }\n    ]\n  }\n}\n"));
}

/* Strict refuses, before App Check and anything else about the request, a `Bearer` that is not the owner credential on
 * the JSON API object PATCH (the recorded route), and a Firebase ID token presented as an OAuth bearer on every JSON
 * API route (reference `handle_request`). */
static bool se_strict_bearer_refused(se_ctx_t *c, bool owner_credential, bool has_auth, femu_slice_t presented) {
  bool bearer = c->strict && !owner_credential && has_auth && femu_storage_auth_prefix(presented.ptr, presented.len) == 7U;
  static const char k_v1[] = "/storage/v1/";
  bool v1 = bearer && femu_svc_prefix(c->req->path_raw.ptr, c->req->path_raw.len, (const uint8_t *)k_v1, sizeof(k_v1) - 1U);
  uint32_t check = femu_storage_bearer_check(c->strict, owner_credential, has_auth, bearer, se_is(c->req->method, "PATCH"),
                                           v1, c->shape.wire == FEMU_ST_WIRE_GCS);
  if (check != 2U) return check == 1U;
  return se_looks_like_id_token(c, femu_slice_from_bytes(presented.ptr + 7U, presented.len - 7U));
}

/* --- Strict Bucket Checks --- */

_Static_assert(SE_SURFACE_FIREBASE == 1 && SE_SURFACE_JSON == 2 && SE_SURFACE_XML == 3, "Storage error surfaces");

/* Records the buckets a route names for `se_bucket_gate`. */
static void se_gate(se_ctx_t *c, int surface, femu_slice_t bucket, femu_slice_t dst, bool writes) {
  c->gate_surface = surface;
  c->gate_bucket = bucket;
  c->gate_dst = dst;
  c->gate_writes = writes;
}

static bool se_first_key_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)key;
  (void)val;
  *(bool *)ctx = true;
  return false;
}

static bool se_bucket_has_objects(se_ctx_t *c, femu_slice_t bucket);

/* Reference `bucket_exists`: a default bucket of the project (under strict, the ones `storage.defaultBucket` names),
 * under strict a bucket `storage.buckets` or `storage.publicBuckets` declares, or a bucket the store holds an object
 * in. Resolved Storage rules targets declare empty buckets in either profile. */
static bool se_bucket_exists(se_ctx_t *c, femu_slice_t bucket) {
  static const char k_appspot[] = ".appspot.com", k_app[] = ".firebasestorage.app";
  const femu_slice_t p = c->project;
  const femu_storage_settings_t *settings = c->svc->storage_settings;
  femu_storage_default_buckets_t which =
      c->strict ? femu_storage_settings_default_buckets(settings) : FEMU_STORAGE_DEFAULT_BUCKETS_BOTH;
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP &&
      femu_storage_joined(bucket.ptr, bucket.len, p.ptr, p.len, (const uint8_t *)k_appspot, sizeof(k_appspot) - 1U)) {
    return true;
  }
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM &&
      femu_storage_joined(bucket.ptr, bucket.len, p.ptr, p.len, (const uint8_t *)k_app, sizeof(k_app) - 1U)) {
    return true;
  }
  if (c->strict && (femu_storage_settings_lists(settings, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, bucket) ||
                    femu_storage_settings_lists(settings, FEMU_STORAGE_LIST_BUCKETS, bucket))) {
    return true;
  }
  if (femu_storage_target_rules(c->svc->storage_targets, bucket) != NULL) return true;
  /* `bucket_known`: a live or noncurrent object, or a configuration (versioning, uniform access). */
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf) || femu_st_bucket_conf_known(&conf)) return true;
  return se_bucket_has_objects(c, bucket);
}

static bool se_bucket_has_objects(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
  femu_slice_t hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
  bool any = false;
  if (lo.len == 0U || hi.len == 0U) return true; /* Out of memory: refuse nothing on that account */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  if (any) return true;
  if (!femu_st_version_range(bucket, c->arena, &lo, &hi)) return true;
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  return any;
}

/* `bucket_refusal`: a name Cloud Storage never accepts, on each surface. */
static bool se_invalid_bucket_answer(se_ctx_t *c, int surface, femu_slice_t bucket) {
  uint32_t kind = femu_storage_bucket_answer((uint32_t)surface, true, c->shape.media);
  if (kind == 1U) {
    return se_prod_err(c, 404U,
                       (const char *)se_fmt(c, "Not Found. Could not access bucket %.*s", (int)bucket.len,
                                            (const char *)bucket.ptr).ptr);
  }
  if (kind == 2U) {
    return se_gcs_err(c, 400U, se_fmt(c, "Invalid bucket name: '%.*s'", (int)bucket.len, (const char *)bucket.ptr),
                      "invalid");
  }
  return se_reply(c, 400U, "application/xml; charset=UTF-8",
                  femu_slice_from_cstr("<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidBucketName</Code>"
                                       "<Message>The specified bucket is not valid.</Message></Error>"));
}

/* `missing_bucket_response`, with the HTML sentence of a JSON API media read. */
static bool se_missing_bucket_answer(se_ctx_t *c, int surface) {
  static const char k_msg[] = "The specified bucket does not exist.";
  uint32_t kind = femu_storage_bucket_answer((uint32_t)surface, false, c->shape.media);
  if (kind == 1U) return se_prod_err(c, 404U, "Not Found.");
  if (kind == 3U) return se_html_text(c, 404U, femu_slice_from_cstr(k_msg));
  if (kind == 2U) {
    return se_gcs_err(c, 404U, femu_slice_from_cstr(k_msg), "notFound");
  }
  return se_reply(c, 404U, "application/xml; charset=UTF-8",
                  femu_slice_from_cstr("<?xml version='1.0' encoding='UTF-8'?><Error><Code>NoSuchBucket</Code>"
                                       "<Message>The specified bucket does not exist.</Message></Error>"));
}

/* Strict: a bucket name Cloud Storage never accepts is refused unless such a bucket exists; under
 * `undeclaredBuckets: "refuse"` a bucket that does not exist is production's 404; under "warn" a write to one is
 * noted once it succeeded (reference `handle_request`). `false` after writing the refusal. */
static bool se_bucket_gate(se_ctx_t *c) {
  size_t count = femu_storage_gate_count(c->strict, (uint32_t)c->gate_surface, c->gate_continuation, c->gate_dst.len);
  if (count == 0U) return true;
  femu_slice_t named[2] = {c->gate_bucket, c->gate_dst};
  bool acceptable[2];
  for (size_t i = 0U; i < count; i++) {
    /* A name the store itself refuses is answered by the handlers as before. */
    acceptable[i] = femu_storage_bucket_violation(named[i]) == NULL;
    bool violation = acceptable[i] && femu_storage_bucket_rule(named[i].ptr, named[i].len) != 0U;
    if (femu_storage_bucket_action(acceptable[i], violation, false, false, false) == 1U && !se_bucket_exists(c, named[i])) {
      c->invalid_bucket_refused = true;
      (void)se_invalid_bucket_answer(c, c->gate_surface, named[i]);
      return false;
    }
  }
  femu_undeclared_buckets_t mode = c->svc->profile.undeclared_buckets;
  for (size_t i = 0U; i < count; i++) {
    uint32_t action = femu_storage_bucket_action(acceptable[i], false, mode == FEMU_UNDECLARED_BUCKETS_REFUSE,
                                                mode == FEMU_UNDECLARED_BUCKETS_WARN, c->gate_writes && i + 1U == count);
    if (action == 0U || se_bucket_exists(c, named[i])) continue;
    if (action == 2U) {
      FEMU_TRIAGE_NOTE(true, &c->svc->strict_divergences, storage_undeclared_bucket, FEMU_NOTE_BUCKET,
                       "note: storage: undeclared bucket refused. Declare it in storage.buckets or create it first.\n");
      (void)se_missing_bucket_answer(c, c->gate_surface);
      return false;
    }
    c->note_bucket = named[i];
  }
  return true;
}

static void se_emit_note(femu_services_t *svc, femu_slice_t line) {
  if (svc->on_storage_note != NULL) {
    svc->on_storage_note(svc->storage_note_ctx, line);
  } else {
    (void)fprintf(stderr, "%.*s\n", (int)line.len, (const char *)line.ptr);
  }
}

/* Emits the note for a bucket nothing declared, once per bucket, and past `NoticeLimit::LIMIT` buckets one line saying
 * further notes are suppressed (reference `daemon.rs` storage_unknown_bucket_note, `notice_limit.rs`). */
static void se_note_undeclared_bucket(se_ctx_t *c, femu_slice_t bucket) {
  femu_services_t *svc = c->svc;
  size_t kept = svc->storage_noted_count < FEMU_STORAGE_MAX_NOTED_BUCKETS ? svc->storage_noted_count
                                                                          : FEMU_STORAGE_MAX_NOTED_BUCKETS;
  bool known = false;
  for (size_t i = 0U; i < kept && !known; i++) {
    known = femu_svc_same((const uint8_t *)svc->storage_noted[i], strlen(svc->storage_noted[i]), bucket.ptr, bucket.len);
  }
  uint32_t step = femu_storage_note_step(bucket.len, FEMU_STORAGE_NOTED_BUCKET_CAP, known, svc->storage_noted_count,
                                         FEMU_STORAGE_MAX_NOTED_BUCKETS);
  if (step == 0U) return;
  if (step == 2U) {
    svc->storage_noted_count++;
    se_emit_note(svc, se_fmt(c, "note: storage: further undeclared-bucket notes are suppressed (%u buckets were reported)",
                             (unsigned)FEMU_STORAGE_MAX_NOTED_BUCKETS));
    return;
  }
  memcpy(svc->storage_noted[svc->storage_noted_count], bucket.ptr, bucket.len);
  svc->storage_noted[svc->storage_noted_count][bucket.len] = '\0';
  svc->storage_noted_count++;
  femu_sbuf_t b;
  femu_slice_t line;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(512U, bucket.len, 1U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "note: storage: an object was written to bucket \"");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len); /* The bucket alphabet needs no escaping in Rust's `{:?}` */
  (void)femu_sbuf_puts(&b,
                       "\", which is not a default bucket of the project, a firebase.json storage target, imported "
                       "data or listed in storage.buckets. Production would answer 404 unless that bucket exists, so "
                       "check the name; list it in storage.buckets to silence this note, or set "
                       "storage.undeclaredBuckets to \"refuse\" to answer 404 for such a bucket as production does. "
                       "Reported once per bucket.");
  if (!femu_sbuf_finish_arena(&b, &line)) return;
  se_emit_note(svc, line);
}

/* App Check, once per request, on the route `se_ac_classify` recorded (reference `storage_bypass`,
 * `app_check_admission`): before the Auth credential, the rules and any mutation. `true` admits. */
static bool se_appcheck_admit(se_ctx_t *c) {
  if (femu_appcheck_service_mode(c->svc->appcheck, FEMU_APPCHECK_SVC_STORAGE) == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_storage_request_t r;
  memset(&r, 0, sizeof(r));
  femu_slice_t presented = femu_slice_from_cstr("");
  r.json_api = c->ac_gcs;
  r.json_api_route = c->ac_json_route;
  /* A repeated `Authorization` reads as empty (reference `StorageRequest::header`): never the owner. */
  size_t auth_count = 0U;
  for (size_t i = 0U; i < c->req->header_count; i++) auth_count += ascii_ieq_cstr(c->req->headers[i].name, "authorization") ? 1U : 0U;
  bool probe;
  bool owner = auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner");
  r.owner = femu_storage_app_evidence(auth_count, owner, c->ac_fb_object, se_is(c->req->method, "GET"), &probe);
  r.operation = femu_slice_from_cstr(c->ac_operation != NULL ? c->ac_operation : "storage.request");
  r.remote_peer = c->svc->current_remote_peer;
  /* The download-token bypass reads the object only when a policy exists: an `off` service does no work. */
  femu_slice_t token = femu_slice_from_cstr("");
  if (probe && femu_svc_get_qparam(c->qp, "token", &token)) {
    se_obj_meta_t m;
    bool found = false;
    r.download_token = se_load(c, false, 0ULL, c->ac_bucket, c->ac_name, &m, &found) && found &&
                       se_csv_contains(m.download_tokens, token, true);
  }
  c->ac_denied = !femu_appcheck_gate_storage_request(c->svc->appcheck, c->req, c->project, &r, c->now, c->arena,
                                                     &c->ac, c->status, c->reason, c->ct, c->body);
  return !c->ac_denied;
}

static bool se_ac_gate(se_ctx_t *c) {
  if (c->ac_done) return true;
  c->ac_done = true;
  if (!se_appcheck_admit(c)) return false;
  femu_fault_t fault = femu_fault_decide(c->svc, se_owner_project(c, NULL), c->ac_operation, NULL, NULL);
  uint32_t reply = femu_storage_fault_reply(fault.http, c->ac_gcs);
  if (reply != 0U) {
    c->svc->fault_drop = fault.drop;
    femu_slice_t message = femu_slice_from_cstr(fault.message);
    if (reply == 2U) (void)se_gcs_err(c, fault.http, message, "backendError");
    else (void)se_fb_err(c, fault.http, message);
    return false;
  }
  return true;
}

/* The resumable session `id` of `bucket`. Under strict a session is one store's, whichever dialect started it (the
 * reference's `UploadId`: a Firebase start continues on the JSON API); the emulator profile keeps them apart. */
static femu_storage_upload_t *se_find_session(se_ctx_t *c, bool gcs, femu_slice_t id, femu_slice_t bucket) {
  femu_storage_upload_t *u = find_upload_slot(c->svc, gcs, id, bucket);
  if (u == NULL && c->strict) u = find_upload_slot(c->svc, !gcs, id, bucket);
  return u;
}

/* Whether this request may act on resumable session `u` (reference `AdmittedApp::may_continue`); otherwise the
 * refusal has been written. */
/* The session `id` whichever bucket it belongs to (the dialects kept apart as in `se_find_session`): the JSON API
 * judges a session's phase before the bucket its URL names. */
static femu_storage_upload_t *se_find_session_anywhere(se_ctx_t *c, bool gcs, femu_slice_t id) {
  for (size_t i = 0U; i < c->svc->upload_capacity; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (femu_storage_slot_open((uint8_t)u->upload_id[0], u->state != FEMU_ST_UPLOAD_FREE, c->strict || u->is_gcs == gcs,
                               u->upload_id_len, id.len) &&
        femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id)) {
      return u;
    }
  }
  return NULL;
}

static bool se_ac_may_continue(se_ctx_t *c, const femu_storage_upload_t *u, bool json_put) {
  if (!femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch)) {
    (void)femu_appcheck_storage_foreign_session(c->ac_gcs, c->arena, c->status, c->reason, c->ct, c->body);
    return false;
  }
  /* JSON PUT replays the original chunk error. Other commands cannot use the session. */
  if (!json_put && u->state == FEMU_ST_UPLOAD_INVALIDATED) {
    (void)se_plain_status(c, 400U);
    return false;
  }
  return true;
}

static bool se_principal(se_ctx_t *c, bool gcs) {
  /* App Check first: before the Auth credential, the rules and any mutation. */
  femu_slice_t presented = femu_slice_from_cstr("");
  bool has_auth = se_hdr(c, "authorization", &presented);
  bool owner_credential = has_auth && se_is(presented, "Bearer owner");
  bool refused = gcs && c->emu && se_strict_bearer_refused(c, owner_credential, has_auth, presented);
  /* XML copy must resolve an ID token as a user before checking source ownership. */
  femu_slice_t source;
  if (refused && c->gate_surface == SE_SURFACE_XML && se_is(c->req->method, "PUT") &&
      se_hdr(c, "x-goog-copy-source", &source)) {
    gcs = false;
    refused = false;
  }
  bool app = !refused && se_ac_gate(c);
  if (gcs && !c->emu && app && !owner_credential) {
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, c->arena, c->status, c->reason, c->ct, c->body);
    return false;
  }
  bool bucket = app && se_bucket_gate(c);
  uint32_t path = femu_storage_principal_path(gcs, refused, app, bucket);
  if (path == 1U) {
    (void)se_invalid_credentials(c);
    return false;
  }
  if (path == 2U) return false;
  if (path == 3U) {
    /* The official emulator serves the JSON API to the Admin SDK without credentials. */
    c->owner = true;
    return true;
  }
  femu_slice_t header = femu_slice_from_cstr("");
  bool has = se_hdr(c, "authorization", &header);
  return se_resolve_principal(c, has, header);
}

/* --- Rules --- */

/* `true`: allowed. Otherwise the refusal has been written. `list_delimiter` is read for LIST only. */
static bool se_authorize(se_ctx_t *c,
                         femu_cel_method_t method,
                         femu_slice_t bucket,
                         femu_slice_t path,
                         const se_obj_meta_t *existing,
                         const se_obj_meta_t *incoming,
                         femu_slice_t list_delimiter) {
  if (c->owner) return true;
  const femu_cel_ruleset_t *rules = femu_services_storage_ruleset(c->svc, bucket);
  if (rules == NULL) {
    /* Production answers a bucket without a release with 400 (`no_release_refusal`), a `demo-` project included. */
    bool demo = !c->strict && femu_svc_prefix(c->project.ptr, c->project.len, (const uint8_t *)"demo-", 5U);
    uint32_t refusal = femu_storage_default_rules(c->strict, demo);
    if (refusal != 0U) {
      c->svc->unruled_denials.storage++;
      femu_rules_note_denial(c->svc, "storage", method, path, bucket, &c->auth, FEMU_DIAG_NO_RULES);
    }
    if (refusal == 400U) {
      FEMU_TRIAGE_NOTE(true, &c->svc->strict_divergences, storage_rules_missing, FEMU_NOTE_RULES,
                       "note: storage: strict refused an end-user request (400). Set storage.rules in firebase.json or fireemu.toml.\n");
      femu_slice_t msg = se_fmt(c,
                                "Your bucket has not been set up properly for Firebase Storage. Please visit "
                                "'https://console.firebase.google.com/project/%.*s/storage/rules' to set up security "
                                "rules.",
                                (int)c->project.len, (const char *)c->project.ptr);
      (void)se_prod_err(c, 400U, (const char *)msg.ptr);
      return false;
    }
    /* The official emulator loads open rules for a `demo-` project and refuses to start otherwise. */
    if (refusal == 0U) return true;
    (void)se_rpc_err(c, 403U, femu_slice_from_cstr("Permission denied. Storage Emulator has no loaded ruleset."),
                     "PERMISSION_DENIED");
    return false;
  }
  femu_slice_t tail = femu_slice_from_cstr("");
  if (method == FEMU_CEL_METHOD_LIST) {
    if (!femu_storage_rules_list_version_ok(femu_cel_get_rules_version(rules))) {
      (void)se_fb_err(c, 400U,
                      femu_slice_from_cstr("Listing objects in a bucket is disallowed for rules_version = \"1\".\n"
                                           "Please update storage security rules to rules_version = \"2\" to use "
                                           "list."));
      return false;
    }
    uint32_t target = femu_storage_list_target(list_delimiter.len, se_is(list_delimiter, "/"));
    tail = femu_slice_from_cstr(target == 1U ? FEMU_CEL_ABSTRACT_SEGMENT :
                               target == 2U ? FEMU_CEL_ABSTRACT_LIST_PREFIX : FEMU_CEL_ABSTRACT_PREFIX);
  }
  femu_slice_t segs[130];
  size_t seg_count = 0U;
  femu_cel_val_t existing_cel, incoming_cel;
  bool allowed = false;
  if (!build_storage_rules_segs(bucket, path, tail, segs, &seg_count)) {
    (void)se_fb_denied(c, method);
    return false;
  }
  /* Only an upload's `request.resource` (a create) shows empty custom metadata as `null`, and only under strict. */
  bool null_empty_metadata = c->strict && method == FEMU_CEL_METHOD_CREATE;
  if ((existing != NULL && !se_cel_resource(existing, false, c->arena, &existing_cel)) ||
      (incoming != NULL && !se_cel_resource(incoming, null_empty_metadata, c->arena, &incoming_cel)) ||
      !femu_services_eval_storage_rules(c->svc, rules, se_owner_project(c, &bucket), method, segs, seg_count, method == FEMU_CEL_METHOD_LIST,
                                        &c->auth, c->now, existing != NULL, existing != NULL ? &existing_cel : NULL,
                                        incoming != NULL || method == FEMU_CEL_METHOD_DELETE, incoming != NULL,
                                        incoming != NULL ? &incoming_cel : NULL, c->arena, &allowed)) {
    (void)se_oom(c);
    return false;
  }
  if (!allowed) (void)se_fb_denied(c, method);
  return allowed;
}

/* --- Metadata Patches --- */

static bool se_stringify_json_scalar(se_ctx_t *c, const femu_json_val_t *v, femu_slice_t *out) {
  uint32_t text = femu_storage_scalar_text(v->kind, v->kind == FEMU_JSON_BOOL && v->u.bool_val);
  switch (text) {
    case 1U:
      *out = v->u.str_val;
      return true;
    case 2U:
    case 3U:
      *out = femu_slice_from_cstr(text == 2U ? "true" : "false");
      return true;
    default:
      /* `serde_json::Value::to_string`: numbers (shortest round-trip floats), booleans, objects and arrays. */
      return femu_json_write(v, c->arena, out) == FEMU_JSON_OK;
  }
}

static const femu_json_val_t *se_patch_text(const femu_json_val_t *obj, const char *key, bool replace,
                                            femu_slice_t *field) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  uint32_t action = femu_storage_patch_text_action(v != NULL, v != NULL ? v->kind : 0U, replace);
  if (action == 1U) *field = femu_slice_from_cstr("");
  if (action == 2U) *field = v->u.str_val;
  return v;
}

static femu_slice_t se_metadata_control_field(se_ctx_t *c, const femu_json_val_t *doc, femu_slice_t fallback,
                                              bool *oom);

typedef enum {
  SE_PATCH_MERGE, SE_PATCH_REPLACE, SE_PATCH_COPY, SE_PATCH_GCS, SE_PATCH_UPLOAD, SE_PATCH_RESTORE
} se_patch_kind_t;

_Static_assert(SE_PATCH_MERGE == 0 && SE_PATCH_REPLACE == 1 && SE_PATCH_COPY == 2 && SE_PATCH_GCS == 3 &&
               SE_PATCH_UPLOAD == 4 && SE_PATCH_RESTORE == 5, "Storage metadata update kinds");

static const char *se_patch_holds(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc) {
  if (!c->fb_dialect) {
    const femu_json_val_t *temporary = femu_json_object_get(doc, femu_slice_from_cstr("temporaryHold"));
    const femu_json_val_t *event = femu_json_object_get(doc, femu_slice_from_cstr("eventBasedHold"));
    bool t = temporary && temporary->kind == FEMU_JSON_BOOL;
    bool e = event && event->kind == FEMU_JSON_BOOL;
    uint32_t th = femu_storage_patch_hold(m->temporary_hold, temporary != NULL, t, t && temporary->u.bool_val);
    uint32_t eh = femu_storage_patch_hold(m->event_hold, event != NULL, e, e && event->u.bool_val);
    if (th == 3U) return "invalid temporaryHold";
    if (eh == 3U) return "invalid eventBasedHold";
    m->temporary_hold = th;
    if (m->event_hold == 2U && eh == 1U) {
      m->event_hold_released = se_now_rfc3339(c);
      if (!m->event_hold_released.ptr) return "cannot record event hold release";
    }
    m->event_hold = eh;
  }
  return NULL;
}

/* Applies metadata to `m`. A PUT clears omitted optional headers, and a copy swaps the custom map when it names one. */
static const char *se_apply_patch(se_ctx_t *c,
                                  se_obj_meta_t *m,
                                  const femu_json_val_t *doc,
                                  se_patch_kind_t kind) {
  if (doc == NULL || doc->kind != FEMU_JSON_OBJECT) return NULL;
  bool gcs_patch, preserve_empty, preserve_header;
  bool replace = femu_storage_patch_flags(kind, &gcs_patch, &preserve_empty, &preserve_header);
  /* The class also appears in response headers. Restore has its own handling of legacy classes. */
  femu_slice_t requested_class = m->storage_class;
  if (!c->fb_dialect && kind != SE_PATCH_RESTORE && st_str_member(doc, "storageClass", &requested_class) &&
      !femu_storage_class_token(requested_class.ptr, requested_class.len)) return "invalid storageClass";
  femu_slice_t custom_time = m->custom_time;
  femu_i128_t instant, previous;
  bool supplied = !c->fb_dialect && st_str_member(doc, "customTime", &custom_time);
  bool compare = femu_storage_check_custom_time(kind) && m->custom_time.len > 0U;
  if (supplied && (femu_parse_rfc3339(custom_time, &instant, NULL) != FEMU_CLOCK_OK ||
                   (compare && (femu_parse_rfc3339(m->custom_time, &previous, NULL) != FEMU_CLOCK_OK ||
                                femu_i128_cmp(instant, previous) < 0)))) return "invalid customTime";
  m->custom_time = custom_time;
  m->storage_class = femu_storage_patch_class(kind, m->storage_class, requested_class);
  const femu_json_val_t *ct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
  if (ct != NULL) {
    m->gcs_unset_content_type = false;
    m->content_type = ct->kind == FEMU_JSON_STRING ? ct->u.str_val : femu_slice_from_cstr("application/octet-stream");
  }
  const femu_json_val_t *disposition = se_patch_text(doc, "contentDisposition", replace, &m->content_disposition);
  m->empty_content_disposition = femu_storage_patch_empty(
      m->empty_content_disposition, disposition != NULL, replace, kind == SE_PATCH_COPY, preserve_header,
      disposition != NULL && disposition->kind == FEMU_JSON_STRING, m->content_disposition.len);
  const femu_json_val_t *encoding = se_patch_text(doc, "contentEncoding", replace, &m->content_encoding);
  m->has_content_encoding = femu_storage_optional_text(
      m->has_content_encoding, encoding != NULL, encoding != NULL && encoding->kind == FEMU_JSON_STRING,
      replace, preserve_empty, m->content_encoding.len);
  const femu_json_val_t *language = se_patch_text(doc, "contentLanguage", replace, &m->content_language);
  m->has_content_language = femu_storage_optional_text(
      m->has_content_language, language != NULL, language != NULL && language->kind == FEMU_JSON_STRING,
      replace, preserve_empty, m->content_language.len);
  const femu_json_val_t *cache = se_patch_text(doc, "cacheControl", replace, &m->cache_control);
  m->gcs_empty_cache_control = femu_storage_patch_empty(
      m->gcs_empty_cache_control, cache != NULL, replace, kind == SE_PATCH_COPY, preserve_header,
      cache != NULL && cache->kind == FEMU_JSON_STRING, m->cache_control.len);
  /* The strings this document sets go through the reference's header_safe (char::is_control: tabs and the C1
   * controls too), custom entries first, each refusal naming its field; values kept from before were checked when
   * they were set. Restoring a saved document is not a request and is not checked again. */
  if (kind != SE_PATCH_RESTORE) {
    bool oom = false;
    femu_slice_t field = se_metadata_control_field(c, doc, femu_slice_from_cstr(""), &oom);
    uint32_t fault = femu_storage_metadata_failure(oom, field.len);
    if (fault == 1U) return "out of memory";
    if (fault == 2U) {
      femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
      return message.len > 0U ? (const char *)message.ptr : "out of memory";
    }
  }
  /* A JSON type stays in the metadata document, including when the document belongs to a resumable upload. */
  if (!femu_storage_content_type_fits(true, m->content_type.len) || !femu_storage_header_safe(m->content_type.ptr, m->content_type.len) ||
      !femu_storage_header_safe(m->content_disposition.ptr, m->content_disposition.len) || !femu_storage_header_safe(m->content_encoding.ptr, m->content_encoding.len) || !femu_storage_header_safe(m->content_language.ptr, m->content_language.len) ||
      !femu_storage_header_safe(m->cache_control.ptr, m->cache_control.len)) {
    return "invalid metadata: a header field holds a control character or is too long";
  }
  const char *custom_key = kind == SE_PATCH_RESTORE ? "customMetadata" : "metadata";
  const femu_json_val_t *custom = femu_json_object_get(doc, femu_slice_from_cstr(custom_key));
  uint32_t action = femu_storage_patch_custom(kind, custom != NULL, custom != NULL ? custom->kind : 0U);
  if (action == 2U) return "invalid custom metadata";
  if (action == 1U) {
    m->custom_count = 0U;
    if (gcs_patch) m->custom_defined = false;
    if (replace || gcs_patch) m->download_tokens = femu_slice_from_cstr("");
  }
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT) {
    /* The reserved key lives outside custom metadata, including when null removes it. */
    bool tokens = femu_json_object_get(custom, femu_slice_from_cstr(SE_TOKENS_KEY)) != NULL;
    m->download_tokens.len = femu_storage_inherited_tokens(kind, tokens, m->download_tokens.len);
    m->custom_defined = true;
    size_t pcount = custom->u.object_val.count;
    size_t initial = m->custom_count;
    if (!se_custom_reserve(c->arena, m, pcount)) return "out of memory";
    if (pcount <= SIZE_MAX - initial && initial + pcount <= 16U) {
      for (size_t i = 0U; i < pcount; i++) {
        const femu_json_member_t *mem = &custom->u.object_val.members[i];
        if (mem->value->kind == FEMU_JSON_NULL) {
          se_custom_remove(m, mem->key);
          continue;
        }
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) return "out of memory";
        se_custom_set(m, mem->key, text);
      }
    } else {
      if (pcount > SIZE_MAX - initial) return "out of memory";
      size_t total = initial + pcount;
      size_t nslots = 1U;
      while (nslots < total || (nslots / 2U) < total) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) return "out of memory";
        nslots *= 2U;
      }
      size_t *slots = (size_t *)femu_arena_alloc(c->arena, nslots * sizeof(size_t));
      uint8_t *alive = (uint8_t *)femu_arena_alloc(c->arena, total);
      if (slots == NULL || alive == NULL) return "out of memory";
      memset(slots, 0, nslots * sizeof(size_t));
      memset(alive, 0, total);
      uint8_t seed[8];
      uint64_t base = 0U;
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      size_t mask = nslots - 1U;
      for (size_t i = 0U; i < initial; i++) {
        femu_slice_t key = m->custom[i].key;
        alive[i] = 1U;
        size_t at = (size_t)(key.len == 0U ? 0U : femu_storage_name_hash(base, key.ptr, key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(m->custom[slots[at] - 1U].key, key)) at = (at + 1U) & mask;
        if (slots[at] == 0U) slots[at] = i + 1U;
      }
      for (size_t i = 0U; i < pcount; i++) {
        const femu_json_member_t *mem = &custom->u.object_val.members[i];
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(m->custom[slots[at] - 1U].key, mem->key)) at = (at + 1U) & mask;
        if (mem->value->kind == FEMU_JSON_NULL) {
          if (slots[at] != 0U) alive[slots[at] - 1U] = 0U;
          continue;
        }
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) return "out of memory";
        if (slots[at] != 0U && alive[slots[at] - 1U]) {
          m->custom[slots[at] - 1U].val = text;
        } else {
          size_t idx = m->custom_count++;
          m->custom[idx].key = mem->key;
          m->custom[idx].val = text;
          alive[idx] = 1U;
          slots[at] = idx + 1U;
        }
      }
      size_t out_n = 0U;
      for (size_t i = 0U; i < m->custom_count; i++) {
        if (alive[i]) m->custom[out_n++] = m->custom[i];
      }
      m->custom_count = out_n;
    }
  }
  if (!se_extract_download_tokens(c->arena, m)) return "out of memory";
  if (!gcs_patch && se_metadata_budget_size(m) > SE_MAX_CUSTOM_METADATA_BYTES) return "custom metadata exceeds 8 KiB";
  return se_patch_holds(c, m, doc);
}

/* Parses an optional metadata document; an empty body is `{}`. */
static bool se_parse_metadata_json(se_ctx_t *c, femu_slice_t body, bool preserve_number_kinds, const femu_json_val_t **out) {
  static const femu_json_val_t k_empty = {.kind = FEMU_JSON_OBJECT};
  *out = &k_empty;
  uint32_t action = femu_storage_document_action(body.len, (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES, preserve_number_kinds);
  if (action == 0U) return true;
  if (action == 1U) return false;
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
  femu_slice_t copy = femu_svc_arena_dup(c->arena, body);
  if (root == NULL || copy.ptr == NULL) return false;
  femu_json_err_t error = action == 3U ? femu_json_parse_preserve_number_kinds(copy, c->arena, root)
                                       : femu_json_parse(copy, c->arena, root);
  if (error != FEMU_JSON_OK) return false;
  *out = root;
  return true;
}

static bool se_parse_body_json(se_ctx_t *c, femu_slice_t body, const femu_json_val_t **out) {
  /* Other routes still treat whitespace-only optional documents as absent. */
  if (femu_svc_blank_end(body.ptr, 0U, body.len) == body.len) body.len = 0U;
  return se_parse_metadata_json(c, body, false, out);
}

static void se_new_meta(se_obj_meta_t *m, femu_slice_t bucket, femu_slice_t name) {
  femu_storage_init_record(m, bucket, name, femu_slice_from_cstr("application/octet-stream"));
}

/* --- Media --- */

/* The header set both dialects send with object metadata that carries header fields. */
static void se_object_headers(se_ctx_t *c, const se_obj_meta_t *m) {
  static const char *const names[] = {"content-disposition", "content-encoding", "cache-control", "content-language"};
  const femu_slice_t values[] = {m->content_disposition, m->content_encoding, m->cache_control, m->content_language};
  _Static_assert(sizeof(names) / sizeof(names[0]) == sizeof(values) / sizeof(values[0]), "Storage object headers");
  for (size_t i = 0U; i < sizeof(values) / sizeof(values[0]); i++) {
    if (values[i].len > 0U) se_hdr_out(c, names[i], values[i]);
  }
}

/* `ParsedRange`: no range to honour (several ranges, a malformed or reversed one), an unsatisfiable one, a nonzero
 * suffix of an empty object, or a window. The emulator profile serves the whole object for all but a window, as the
 * official emulator does; strict answers the unsatisfiable ones as production does (`send_file_bytes`). */
typedef enum { SE_RANGE_NONE, SE_RANGE_OK, SE_RANGE_UNSATISFIABLE, SE_RANGE_EMPTY_SUFFIX } se_range_kind_t;

/* Which dialect's production answer a media read takes under strict (`RangeStyle`); `EMULATOR` keeps the official
 * emulator's answer (the emulator profile, and the XML-style read in both profiles). */
typedef enum { SE_MEDIA_EMULATOR, SE_MEDIA_GCS, SE_MEDIA_FIREBASE, SE_MEDIA_XML } se_media_style_t;
_Static_assert(SE_RANGE_NONE == 0 && SE_RANGE_OK == 1 && SE_RANGE_UNSATISFIABLE == 2 && SE_RANGE_EMPTY_SUFFIX == 3, "Storage media ranges");
_Static_assert(SE_MEDIA_EMULATOR == 0 && SE_MEDIA_GCS == 1 && SE_MEDIA_FIREBASE == 2, "Storage media styles");

static void se_drop_header(se_ctx_t *c, const char *name) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    bool drop = ascii_ieq_cstr(c->hdrs[i].name, name);
    size_t next = femu_storage_header_kept(kept, i, *c->hdr_cnt, drop);
    if (next != kept && kept != i) c->hdrs[kept] = c->hdrs[i];
    kept = next;
  }
  *c->hdr_cnt = kept;
}

static void se_media_hash(se_ctx_t *c, const se_obj_meta_t *m, bool spaced) {
  if (m->component_count || m->mpu_tag.len || !m->md5_b64.len)
    se_hdr_made(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s", (int)m->crc32c_b64.len, (const char *)m->crc32c_b64.ptr));
  else
    se_hdr_made(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s%smd5=%.*s", (int)m->crc32c_b64.len,
                                         (const char *)m->crc32c_b64.ptr, spaced ? ", " : ",",
                                         (int)m->md5_b64.len, (const char *)m->md5_b64.ptr));
}

/* XML copies and reads use the same validator. JSON composites use the resource validator. */
static femu_slice_t se_media_etag(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style) {
  uint32_t tag = femu_storage_media_tag(style, m->mpu_tag.len, m->metageneration);
  if (tag == 2U) return m->mpu_tag;
  if (tag == 3U || (m->component_count && style != SE_MEDIA_GCS)) return se_etag(c->arena, m);
  if (tag == 1U) {
    femu_slice_t md5;
    if (femu_base64_std_decode(m->md5_b64, c->arena, &md5) != FEMU_CRYPTO_OK || md5.len != 16U)
      return (femu_slice_t){0};
    uint8_t hex[33];
    femu_storage_etag_hex(md5.ptr, hex);
    return se_fmt(c, "\"%s\"", (const char *)hex);
  }
  char etag[40];
  (void)femu_storage_production_etag(m->generation, m->metageneration, etag, sizeof(etag));
  return femu_svc_arena_dup(c->arena, femu_slice_from_cstr(etag));
}

/* `production_media_headers`: the stored encoding and length, the metageneration, the dialect's disposition,
 * validator and checksum spelling. */
static void se_production_media_headers(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style) {
  static const char *const k_dropped[] = {"x-goog-metadatageneration", "content-disposition", "cache-control",
                                          "x-goog-hash", "etag"};
  for (size_t i = 0U; i < sizeof(k_dropped) / sizeof(k_dropped[0]); i++) se_drop_header(c, k_dropped[i]);
  if (m->content_encoding.len == 0U) se_drop_header(c, "content-encoding");
  uint32_t source = femu_storage_media_disposition(style, m->empty_content_disposition, m->content_disposition.len);
  if (source == 1U) {
    se_drop_header(c, "accept-ranges");
    se_hdr_out(c, "content-disposition", femu_slice_from_cstr("attachment"));
  } else if (source == 2U) {
    se_hdr_out(c, "content-disposition", m->content_disposition); /* an empty stored value is sent empty */
  }
  se_hdr_out(c, "cache-control",
             m->cache_control.len > 0U ? m->cache_control
                                       : femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
  se_hdr_out(c, "pragma", femu_slice_from_cstr("no-cache"));
  se_hdr_made(c, "etag", se_media_etag(c, m, style));
  femu_i128_t created = femu_i128_zero();
  char date[32];
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  femu_storage_http_date((int64_t)(femu_i128_to_native(created) / (__int128)1000000000), date);
  se_hdr_made(c, "last-modified", femu_svc_arena_dup(c->arena, femu_slice_from_cstr(date)));
  se_hdr_made(c, "x-goog-metageneration", se_fmt(c, "%" PRIu64, m->metageneration));
  se_hdr_out(c, "x-goog-stored-content-encoding",
             m->content_encoding.len > 0U ? m->content_encoding : femu_slice_from_cstr("identity"));
  se_hdr_made(c, "x-goog-stored-content-length", se_fmt(c, "%" PRIu64, m->size));
  se_media_hash(c, m, style == SE_MEDIA_FIREBASE);
  if (style == SE_MEDIA_GCS) se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
}

/* The custom metadata as `x-goog-meta-*`, on the Firebase dialect after the download tokens. These come last: their
 * number is the object's, and the headers a client needs to read the body stand before them. */
static void se_custom_media_headers(se_ctx_t *c, const se_obj_meta_t *m, bool with_tokens) {
  if (with_tokens && m->download_tokens.len > 0U)
    se_hdr_out(c, "x-goog-meta-firebasestoragedownloadtokens", m->download_tokens);
  if (!se_hdr_reserve(c, m->custom_count)) return;
  for (size_t i = 0U; i < m->custom_count; i++) {
    femu_slice_t key = m->custom[i].key, val = m->custom[i].val;
    if (!femu_storage_header_safe(key.ptr, key.len) || !femu_storage_header_safe(val.ptr, val.len)) continue;
    femu_slice_t name = se_fmt(c, "x-goog-meta-%.*s", (int)key.len, (const char *)key.ptr);
    if (name.len == 0U) c->hdr_oom = true;
    else se_hdr_put(c, name, val);
  }
}

/* Production's Firebase-dialect 416 (`firebase_range_not_satisfiable`): an XML error naming the range asked for,
 * with the object's own headers. */
static bool se_firebase_range_not_satisfiable(se_ctx_t *c, const se_obj_meta_t *m, femu_slice_t range_hdr) {
  *c->hdr_cnt = 0U;
  se_hdr_out(c, "accept-ranges", femu_slice_from_cstr("bytes"));
  se_hdr_made(c, "x-goog-generation", se_fmt(c, "%" PRIu64, m->generation));
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  se_production_media_headers(c, m, SE_MEDIA_FIREBASE);
  se_custom_media_headers(c, m, true);
  femu_sbuf_t b;
  femu_slice_t asked = trim_ascii_ws(range_hdr), out;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(200U, asked.len, 5U, SIZE_MAX));
  (void)femu_sbuf_puts(&b,
                       "<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidRange</Code><Message>The requested "
                       "range cannot be satisfied.</Message><Details>");
  for (size_t i = 0U; i < asked.len; i++) {
    uint8_t escaped[5];
    (void)femu_sbuf_put(&b, escaped, femu_storage_xml_byte(asked.ptr[i], escaped));
  }
  (void)femu_sbuf_puts(&b, "</Details></Error>");
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, 416U, "application/xml; charset=UTF-8", out);
}

static bool se_xml_error_text(se_ctx_t *c, uint16_t status, const char *code, const char *message, const char *details);

static bool se_send_media_as(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style, bool exact_disposition) {
  femu_slice_t bytes = {0};
  if (m->blob == NULL && !se_object_bytes(c, m, &bytes)) return se_oom(c);
  const size_t total = m->blob != NULL ? m->blob->len : bytes.len;
  femu_slice_t range_hdr = femu_slice_from_cstr("");
  uint64_t start = 0ULL, end = 0ULL;
  se_range_kind_t range = se_hdr(c, "range", &range_hdr)
                              ? (se_range_kind_t)femu_storage_range(range_hdr.ptr, range_hdr.len, (uint64_t)total, &start, &end)
                              : SE_RANGE_NONE;
  bool xml = style == SE_MEDIA_XML;
  uint32_t delivery = femu_storage_media_range(range, xml ? SE_MEDIA_FIREBASE : style);
  if (delivery == 4U) {
    se_hdr_made(c, "content-range", se_fmt(c, "bytes */%zu", total));
    return se_html_text(c, 416U, femu_slice_from_cstr("Request range not satisfiable"));
  }
  if (delivery == 5U && !xml) {
    return se_firebase_range_not_satisfiable(c, m, range_hdr);
  }
  femu_slice_t disposition = m->content_disposition;
  if (!exact_disposition && !femu_storage_read_disposition(c->arena, m->content_disposition.len > 0U || m->empty_content_disposition,
                                     m->content_disposition, m->name, &disposition)) return se_oom(c);

  se_hdr_out(c, "accept-ranges", femu_slice_from_cstr("bytes"));
  se_hdr_out(c, "content-disposition", disposition);
  se_hdr_out(c, "content-encoding", m->content_encoding);
  if (!m->mpu_tag.len) se_hdr_made(c, "etag", se_etag(c->arena, m));
  se_hdr_out(c, "cache-control", m->cache_control);
  se_hdr_made(c, "x-goog-generation", se_fmt(c, "%" PRIu64, m->generation));
  se_hdr_made(c, "x-goog-metadatageneration", se_fmt(c, "%" PRIu64, m->metageneration));
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  if (!m->mpu_tag.len) se_media_hash(c, m, false);
  femu_slice_t ct_text = se_fmt(c, "%.*s", (int)m->content_type.len, (const char *)m->content_type.ptr);
  if (ct_text.len != m->content_type.len) return se_oom(c);
  const char *ct = (const char *)ct_text.ptr;
  bool formatted = ct != NULL && ct[0] != '\0';
  uint32_t type = femu_storage_media_type(m->content_type.len, formatted,
                                         formatted && femu_storage_header_safe(m->content_type.ptr, m->content_type.len));
  if (type == 1U) ct = "application/octet-stream";
  if (style != SE_MEDIA_EMULATOR) se_production_media_headers(c, m, xml ? SE_MEDIA_FIREBASE : style);
  else if (m->mpu_tag.len) {
    se_hdr_made(c, "etag", se_media_etag(c, m, style));
    se_media_hash(c, m, false);
  }
  if (xml) {
    if (m->content_language.len) se_hdr_out(c, "content-language", m->content_language);
    /* Compare against the actual wire validator, including multipart revisions. */
    femu_slice_t tag = {0};
    for (size_t h = 0U; h < *c->hdr_cnt; h++)
      if (se_is(c->hdrs[h].name, "etag")) tag = c->hdrs[h].value;
    if (!tag.len) return se_oom(c);
    for (unsigned i = 0U; i < 2U; i++) {
      bool none = i != 0U, hit = false;
      uint32_t status = 0U;
      for (size_t h = 0U; h < c->req->header_count && !hit; h++) {
        if (!ascii_ieq_cstr(c->req->headers[h].name, none ? "if-none-match" : "if-match")) continue;
        femu_slice_t validators = c->req->headers[h].value;
        for (size_t at = 0U; at < validators.len;) {
          size_t lo, hi;
          size_t stop = femu_storage_list_item(validators.ptr, at, validators.len, &lo, &hi);
          femu_slice_t item = femu_slice_from_bytes(validators.ptr + lo, hi - lo);
          bool weak = femu_storage_validator_prefix(item.ptr, item.len) == 3U;
          if (weak) item = femu_slice_from_bytes(item.ptr + 2U, item.len - 2U);
          hit = femu_storage_xml_matches(!weak && se_is(item, "*"), femu_slice_eq(item, tag), weak, none);
          if (hit || !femu_storage_delimiter_next(stop, validators.len, &at)) break;
        }
        status = femu_storage_xml_condition(none, hit);
      }
      if (status == 304U) {
        *c->hdr_cnt = 0U;
        se_hdr_out(c, "etag", tag);
        se_hdr_out(c, "cache-control",
                   m->cache_control.len > 0U ? m->cache_control
                                             : femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
        return se_reply(c, 304U, NULL, femu_slice_from_bytes(NULL, 0U));
      }
      if (status == 412U) {
        *c->hdr_cnt = 0U;
        return se_xml_error_text(c, 412U, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold.", NULL);
      }
    }
    if (delivery == 5U) {
      *c->hdr_cnt = 0U;
      se_hdr_made(c, "content-range", se_fmt(c, "bytes */%zu", total));
      return se_xml_error_text(c, 416U, "InvalidRange", "The requested range cannot be satisfied.", NULL);
    }
  }
  bool custom = xml || style == SE_MEDIA_FIREBASE || (style == SE_MEDIA_EMULATOR && m->mpu_tag.len != 0U);
  if (type == 0U) {
    /* The wire formatter omits an empty primary Content-Type. Extra headers preserve it on 200 and 206. */
    se_hdr_out(c, "Content-Type", m->content_type);
    ct = NULL;
  }
  if (delivery == 3U) {
    /* A nonzero suffix of an empty object: an empty 206 with the checksum of no bytes alone. */
    se_hdr_out(c, "content-range", femu_slice_from_cstr("bytes 0-0/0"));
    se_drop_header(c, "x-goog-hash");
    se_hdr_out(c, "x-goog-hash", femu_slice_from_cstr("crc32c=AAAAAA=="));
    return se_reply(c, 206U, ct, femu_slice_from_bytes(NULL, 0U));
  }
  if (delivery == 1U || delivery == 2U) {
    /* The JSON API's partial answers carry no checksum of the whole object; the Firebase dialect keeps it. */
    if (delivery == 2U) se_drop_header(c, "x-goog-hash");
    se_hdr_made(c, "content-range", se_fmt(c, "bytes %" PRIu64 "-%" PRIu64 "/%zu", start, end, total));
    if (custom) se_custom_media_headers(c, m, style == SE_MEDIA_FIREBASE);
    size_t length = (size_t)femu_storage_media_extent(total, start, end);
    if (m->blob != NULL) {
      if (!se_blob_read(m->blob, (size_t)start, length, c->arena, &bytes)) return se_oom(c);
    } else {
      bytes = femu_slice_from_bytes(bytes.ptr + start, length);
    }
    return se_reply(c, 206U, ct, bytes);
  }
  if (custom) se_custom_media_headers(c, m, style == SE_MEDIA_FIREBASE);
  if (m->blob != NULL && !se_blob_read(m->blob, 0U, total, c->arena, &bytes)) return se_oom(c);
  return se_reply(c, 200U, ct, bytes);
}

/* --- Listing --- */

typedef struct {
  femu_slice_t *entries; /* Folded: an object name, or a prefix ending in the delimiter */
  bool *is_prefix;
  size_t count;
} se_listing_t;

static bool se_collect_listing(se_ctx_t *c,
                               femu_slice_t bucket,
                               femu_slice_t prefix,
                               femu_slice_t delimiter,
                               bool hide_empty_segments,
                               se_listing_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
  femu_slice_t hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
  if (lo.len == 0U || hi.len == 0U) return false;
  st_list_scan_t scan;
  memset(&scan, 0, sizeof(scan));
  scan.arena = c->arena;
  scan.key_prefix = lo;
  scan.prefix = prefix;
  /* Firebase checks the folded entry. A hidden item can still contribute a visible prefix. */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 0U, st_list_scan_cb, &scan);
  if (scan.oom) return false;
  if (scan.count == 0U) return true;
  out->entries = (femu_slice_t *)femu_arena_alloc(c->arena, scan.count * sizeof(femu_slice_t));
  out->is_prefix = (bool *)femu_arena_alloc(c->arena, scan.count * sizeof(bool));
  if (out->entries == NULL || out->is_prefix == NULL) return false;
  for (size_t i = 0U; i < scan.count; i++) {
    femu_slice_t entry = se_fold(scan.names[i], prefix, delimiter);
    bool folded = entry.ptr != NULL;
    if (!folded) entry = scan.names[i];
    if (hide_empty_segments) {
      bool slash = entry.len > 0U && entry.ptr[entry.len - 1U] == '/';
      size_t length = femu_storage_entry_length(entry.len, folded, slash);
      if (length == 0U || femu_storage_empty_segment(entry.ptr, length)) continue;
    }
    if (out->count > 0U && femu_slice_eq(out->entries[out->count - 1U], entry)) continue;
    out->entries[out->count] = entry;
    out->is_prefix[out->count] = folded;
    out->count++;
  }
  return true;
}

typedef struct {
  const femu_slice_t *names;
  const femu_slice_t *values;
  size_t count;
} se_list_query_t;

static bool se_list_query(const se_ctx_t *c, se_list_query_t *out) {
  /* Reuse the request parameters unless they may be truncated or a malformed escape may need the form fallback. */
  femu_slice_t raw = c->req->query_raw;
  if (femu_storage_cached_query(raw.ptr, raw.len, c->qp->count, sizeof(c->qp->keys) / sizeof(c->qp->keys[0]))) {
    *out = (se_list_query_t){c->qp->keys, c->qp->vals, c->qp->count};
    return true;
  }
  femu_st_query_t all;
  if (!femu_storage_query_occurrences(raw, c->arena, &all)) return false;
  *out = (se_list_query_t){all.names, all.values, all.count};
  return true;
}

static bool se_list_param(const se_list_query_t *q, const char *name, femu_slice_t *value) {
  size_t at = femu_storage_list_last(q->names, q->count, femu_slice_from_cstr(name));
  if (at == q->count) return false;
  *value = q->values[at];
  return true;
}

static uint64_t se_page_size(const se_list_query_t *q) {
  femu_slice_t raw;
  uint64_t max = 0U;
  bool parsed = se_list_param(q, "maxResults", &raw) && femu_storage_plus_decimal(raw.ptr, 0U, raw.len, UINT64_MAX, &max);
  return femu_storage_page_limit(parsed, max);
}

static void se_put_json_string_list(femu_sbuf_t *b, const se_listing_t *l, size_t from, size_t to, bool prefixes) {
  size_t emitted = 0U;
  for (size_t i = from; i < to; i++) {
    i = femu_storage_list_next(l->is_prefix, i, to, prefixes);
    if (i == to) break;
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_put_json_str(b, l->entries[i]);
    emitted++;
  }
}

/* Rust accepts both Base64 alphabets, ignores any suffix from the first '=' and requires UTF-8. */
static femu_crypto_err_t se_fb_decode_token(se_ctx_t *c, femu_slice_t token, femu_slice_t *after) {
  femu_slice_t raw;
  uint8_t *out = (uint8_t *)femu_arena_alloc(c->arena, token.len);
  if (out == NULL) return FEMU_CRYPTO_ERR_OOM;
  size_t end = femu_storage_loose_end(token.ptr, token.len);
  if (end < token.len && token.ptr[end] != '=') return FEMU_CRYPTO_ERR_INVALID_BASE64;
  raw = femu_slice_from_bytes(out, femu_storage_loose_decode(token.ptr, end, out));
  if (!femu_utf8_validate(raw.ptr, raw.len)) return FEMU_CRYPTO_ERR_INVALID_INPUT;
  *after = raw;
  return FEMU_CRYPTO_OK;
}

static bool se_fb_list(se_ctx_t *c, femu_slice_t bucket) {
  se_list_query_t query;
  if (!se_list_query(c, &query)) return se_oom(c);
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token;
  (void)se_list_param(&query, "prefix", &prefix);
  (void)se_list_param(&query, "delimiter", &delimiter);
  size_t path_len;
  uint32_t shape = femu_storage_prefix_shape(prefix.ptr, prefix.len, &path_len);
  if (shape == 1U) {
    return se_fb_err(c, 400U,
                     femu_slice_from_cstr(
                         "The prefix parameter is required to be empty or ends with a single / character."));
  }
  if (shape == 2U || femu_storage_empty_segment(prefix.ptr, path_len)) return se_prod_err(c, 400U, k_storage_empty_segment);
  femu_slice_t rule_path = femu_slice_from_bytes(prefix.ptr, path_len);
  /* Strict refuses a page size it cannot read and a page token that is no Base64 of a name instead of listing
   * from the first page (reference `fb_list`), and production's `maxResults=0` after the rules. */
  femu_slice_t raw_max;
  uint64_t parsed_max = 0ULL;
  bool has_max = se_list_param(&query, "maxResults", &raw_max);
  bool max_ok = has_max && femu_storage_plus_decimal(raw_max.ptr, 0U, raw_max.len, UINT64_MAX, &parsed_max);
  static const char k_positive[] = "Expect maxResults to be a positive number.";
  uint32_t limit_phase = femu_storage_list_limit_phase(c->strict, has_max, max_ok, parsed_max);
  if (limit_phase == 1U) return se_prod_err(c, 400U, k_positive);
  uint64_t max = femu_storage_page_limit(max_ok, parsed_max);
  bool has_token = se_list_param(&query, "pageToken", &token) && token.len > 0U;
  femu_slice_t after = femu_slice_from_cstr("");
  if (femu_storage_cursor_kind(has_token, false, c->strict, false, max) == 1U) {
    femu_crypto_err_t err = se_fb_decode_token(c, token, &after);
    if (err == FEMU_CRYPTO_ERR_OOM) return se_oom(c);
    if (c->strict && err != FEMU_CRYPTO_OK) return se_prod_err(c, 400U, "Invalid pageToken.");
  }
  if (!se_authorize(c, FEMU_CEL_METHOD_LIST, bucket, rule_path, NULL, NULL, delimiter)) return true;
  if (limit_phase == 2U) return se_prod_err(c, 400U, k_positive);

  se_listing_t l;
  if (!se_collect_listing(c, bucket, prefix, delimiter, true, &l)) return se_oom(c);
  size_t from = 0U;
  if (max == 0U) {
    /* Empty pages use a raw, inclusive object name and expose every folded prefix. */
    from = femu_storage_empty_start(l.entries, l.is_prefix, l.count, has_token ? token : femu_slice_from_cstr(""));
  } else if (after.len > 0U) {
    while (from < l.count && femu_slice_cmp(l.entries[from], after) <= 0) from++;
  }
  size_t prefix_from, prefix_to;
  size_t to = femu_storage_page_window(l.count, from, (size_t)max, &prefix_from, &prefix_to);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"prefixes\":[");
  se_put_json_string_list(&b, &l, prefix_from, prefix_to, true);
  (void)femu_sbuf_puts(&b, "],\"items\":[");
  size_t emitted = 0U;
  for (size_t i = from; i < to; i++) {
    if (l.is_prefix[i]) continue;
    if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"name\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[i]);
    (void)femu_sbuf_puts(&b, ",\"bucket\":");
    (void)femu_sbuf_put_json_str(&b, bucket);
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, ']');
  size_t index;
  uint32_t kind = femu_storage_page_token(l.count, from, to, false, &index);
  if (kind == 1U) {
    /* An empty page names the entry the next page starts at. */
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[index]);
  } else if (kind == 2U) {
    femu_slice_t next;
    if (femu_base64_std_encode(l.entries[index], c->arena, &next) != FEMU_CRYPTO_OK) {
      femu_sbuf_free(&b);
      return se_oom(c);
    }
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, next);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

