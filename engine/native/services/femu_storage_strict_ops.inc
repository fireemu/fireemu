#include "femu_storage_strict_ops_firebase.inc"
#include "femu_storage_strict_ops_objects.inc"
#include "femu_storage_strict_ops_copy.inc"
#include "femu_storage_strict_ops_buckets.inc"
#include "femu_storage_strict_ops_uploads.inc"
#include "femu_storage_strict_ops_xml.inc"

/* --- `PUT /internal/setRules` --- */

static bool se_message(se_ctx_t *c, uint16_t status, const char *message) {
  return se_reply_json(c, status, se_fmt(c, "{\"message\":\"%s\"}", message));
}

static bool se_set_rules(se_ctx_t *c) {
  femu_slice_t body = c->req->body;
  femu_json_val_t root = {0};
  femu_slice_t copy = body.len <= SE_MAX_RULES_SOURCE_BYTES ? femu_svc_arena_dup(c->arena, body) : (femu_slice_t){0};
  bool parsed = body.len > 0U && copy.ptr != NULL && femu_json_parse(copy, c->arena, &root) == FEMU_JSON_OK;
  uint32_t error = femu_storage_rule_body(body.len, SE_MAX_RULES_SOURCE_BYTES, copy.ptr != NULL, parsed);
  if (error == 413U) return se_message(c, 413U, "Request body is too large");
  if (error == 400U) return se_message(c, 400U, "Request body must be valid JSON");
  const femu_json_val_t *rules = root.kind == FEMU_JSON_OBJECT ? femu_json_object_get(&root, femu_slice_from_cstr("rules")) : NULL;
  const femu_json_val_t *files =
      (rules != NULL && rules->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(rules, femu_slice_from_cstr("files")) : NULL;
  bool array = files != NULL && files->kind == FEMU_JSON_ARRAY;
  uint32_t shape = femu_storage_rule_files(array, array ? files->u.array_val.count : 0U);
  if (shape == 1U) return se_message(c, 400U, "Request body must include 'rules.files' array");
  if (shape == 2U) return se_message(c, 400U, "Request body must include exactly one rules file");
  const femu_json_val_t *file = &files->u.array_val.items[0];
  const femu_json_val_t *fname = file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("name")) : NULL;
  const femu_json_val_t *content =
      file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("content")) : NULL;
  bool name = fname != NULL && fname->kind == FEMU_JSON_STRING;
  bool supplied = content != NULL && content->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(name, supplied, supplied ? content->u.str_val.len : 0U);
  if (text == 1U) return se_message(c, 400U, "Each rules file must contain string 'name' and 'content' fields");
  if (text == 2U || femu_services_set_storage_rules(c->svc, content->u.str_val, NULL, NULL) != FEMU_CEL_OK) {
    return se_message(c, 400U, "There was an error updating rules, see logs for more details");
  }
  return se_message(c, 200U, "Rules updated successfully");
}

/* --- Routing --- */

#define SE_MAX_ROUTE_SEGMENTS 12U

typedef struct {
  femu_slice_t raw[SE_MAX_ROUTE_SEGMENTS]; /* Route literals match the original bytes. */
  femu_slice_t seg[SE_MAX_ROUTE_SEGMENTS];
  size_t count; /* Capped at SE_MAX_ROUTE_SEGMENTS + 1 when the path is longer */
  femu_slice_t rest_after_first; /* Decoded remainder of the path after the first segment */
} se_path_t;

static bool se_split_path(se_ctx_t *c, se_path_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t path = c->req->path_raw;
  size_t p = 0U;
  if (path.len > 0U && path.ptr[0] == '/') p = 1U;
  bool first = true;
  while (p < path.len) {
    size_t st = p, end;
    p = femu_svc_split_next(path.ptr, st, path.len, '/', &end);
    femu_slice_t raw = femu_slice_from_bytes(path.ptr + st, end - st);
    if (out->count < SE_MAX_ROUTE_SEGMENTS) {
      out->raw[out->count] = raw;
      if (!femu_svc_percent_decode_ex(raw, false, c->arena, &out->seg[out->count])) return false;
      out->count++;
    } else {
      out->count = SE_MAX_ROUTE_SEGMENTS + 1U;
    }
    if (first) {
      first = false;
      femu_slice_t rest = femu_slice_from_bytes(path.ptr + p, path.len - p);
      if (!femu_svc_percent_decode_ex(rest, false, c->arena, &out->rest_after_first)) return false;
    }
  }
  return true;
}

static bool se_seg_is(const se_path_t *p, size_t i, const char *lit) {
  return i < p->count && i < SE_MAX_ROUTE_SEGMENTS && se_is(p->raw[i], lit);
}

/* The catch-all: paths under the emulator's own prefixes are unimplemented surface, anything else
 * shaped `/{bucket}/{object}` is the XML-style read. */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read);

/* `fallback_route`'s reserved prefixes: a PUT or DELETE whose path, as sent (not percent-decoded) and with its leading
 * slashes trimmed, starts with `internal`, `v0`, `storage/v1` or `upload/storage/v1` (and, for DELETE,
 * `download/storage/v1`) is the 501 catch-all, never the XML API. */
static bool se_raw_reserved(femu_slice_t path_raw, bool del) {
  const uint8_t *s = path_raw.ptr;
  size_t len = path_raw.len;
  size_t i = femu_storage_slashes_end(s, 0U, len);
  femu_slice_t seg[3] = {femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U)};
  size_t n = 0U;
  while (n < 3U) {
    size_t end = femu_storage_segment_end(s, i, len);
    seg[n++] = femu_slice_from_bytes(s + i, end - i);
    if (end == len || s[end] != '/') break;
    i = end + 1U;
  }
  bool storage_v1 = se_is(seg[1], "storage") && se_is(seg[2], "v1");
  bool internal = se_is(seg[0], "internal") || se_is(seg[0], "v0");
  bool storage = se_is(seg[0], "storage") && se_is(seg[1], "v1");
  return femu_storage_reserved_prefix(n, internal, storage, storage_v1, se_is(seg[0], "upload"), se_is(seg[0], "download"), del);
}

static bool se_fallthrough(se_ctx_t *c, const se_path_t *p) {
  femu_slice_t method = c->req->method;
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool reserved = (verb == 5U || verb == 3U) && se_raw_reserved(c->req->path_raw, verb == 3U);
  if (verb == 5U && p->count == 2U && se_seg_is(p, 0U, "b")) reserved = true;
  uint32_t phase = femu_storage_fallback_kind(verb, p->count, c->req->query_raw.len, reserved);
  if (phase == 1U) {
    if (!se_ac_gate(c)) return true;
    return se_not_implemented(c);
  }
  /* Multipart requests must never fall through to an ordinary object operation. */
  if (phase == 2U) {
    se_list_query_t params;
    femu_slice_t ignored;
    if (!se_list_query(c, &params)) return se_oom(c);
    if (se_list_param(&params, "uploadId", &ignored) || se_list_param(&params, "uploads", &ignored) ||
        se_list_param(&params, "partNumber", &ignored)) {
      se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), verb != 1U);
      if (!se_principal(c, true)) return true;
      return se_xml_upload(c, p->seg[0], p->count > 1U ? p->rest_after_first : femu_slice_from_cstr(""));
    }
  }
  /* Only the form route ignores trailing empty segments. */
  size_t segments = p->count;
  if (verb == 4U) {
    while (segments > 0U && segments <= SE_MAX_ROUTE_SEGMENTS && p->seg[segments - 1U].len == 0U) segments--;
  }
  femu_slice_t resumable;
  bool start = !reserved && se_hdr(c, "x-goog-resumable", &resumable) && ascii_ieq_cstr(resumable, "start");
  uint32_t target = femu_storage_xml_target(verb, c->strict, p->count, p->rest_after_first.len, segments, start);
  if (target != 0U) {
    if (target == 3U) se_shape(c, FEMU_ST_WIRE_XML, false, false);
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), target == 2U || target == 4U);
    if (!se_principal(c, true)) return true;
    if (target == 1U) return se_xml_style_get(c, p->seg[0], p->rest_after_first);
    if (target == 2U) return se_xml_upload(c, p->seg[0], p->rest_after_first);
    if (target == 3U) return se_xml_style_delete(c, p->seg[0], p->rest_after_first);
    return se_form_upload(c, p->seg[0]);
  }
  /* The catch-all is an ordinary request for App Check (`Route::NotImplemented`). */
  if (!se_ac_gate(c)) return true;
  return se_not_implemented(c);
}

/* Records the request shape the strict framing covers (`production_shape`): the wire, and whether it is a listing or
 * a read of one object (a media read when it asks `alt=media`). */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read) {
  femu_slice_t alt = femu_slice_from_cstr(""), token, authorization = femu_slice_from_cstr("");
  c->shape.wire = wire;
  c->shape.list = list;
  c->shape.object_read = object_read;
  bool has_alt = object_read && femu_svc_get_qparam(c->qp, "alt", &alt);
  bool has_auth = se_hdr(c, "authorization", &authorization);
  bool firebase = wire == FEMU_ST_WIRE_FIREBASE;
  bool has_token = object_read && firebase && femu_svc_get_qparam(c->qp, "token", &token);
  bool user_header = object_read && firebase && !has_token && has_auth && femu_storage_end_user(authorization.ptr, authorization.len);
  c->shape.media = femu_storage_request_shape(object_read, has_alt, se_is(alt, "media"), firebase,
                                              has_token, user_header, &c->shape.end_user_read);
}

/* Resolve the complete query before a write. On failure the response is already set. */
static bool se_gcs_fields(se_ctx_t *c) {
  if (!c->req->query_raw.len) return true;
  se_list_query_t query;
  if (!se_list_query(c, &query)) {
    (void)se_oom(c);
    return false;
  }
  if (!se_list_param(&query, "fields", &c->fields) || !c->fields.len) return true;
  uint8_t parents[64] = {0};
  size_t stop, open;
  uint32_t token;
  if (femu_storage_fields_valid(c->fields.ptr, c->fields.len, parents, &stop, &open, &token)) return true;
  (void)se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid fields selector"), "invalid");
  return false;
}

static bool se_route_object(se_ctx_t *c, const se_path_t *p, size_t base) {
  /* `base` indexes the `b` segment: b / {bucket} / o / {object} [/ ...] */
  femu_slice_t method = c->req->method, bucket = p->seg[base + 1U], name = p->seg[base + 3U];
  size_t extra = p->count - (base + 4U);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool copying = extra == 5U && se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o") &&
                 (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo"));
  bool moving = extra == 3U && se_seg_is(p, base + 4U, "moveTo") && se_seg_is(p, base + 5U, "o");
  bool acl = (c->strict || verb == 4U) && se_seg_is(p, base + 4U, "acl");
  uint32_t action = femu_storage_object_route(verb, extra, copying, moving, acl);
  bool object_route = action == 1U, copy_route = action == 2U;
  if (action == 3U || action == 4U) {
    se_shape(c, verb == 1U ? FEMU_ST_WIRE_GCS : FEMU_ST_WIRE_NONE, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
    if (!se_principal(c, true) || !se_gcs_fields(c) || !se_gcs_expand(c)) return true;
    return se_gcs_acl(c, bucket, name, action == 3U ? NULL : &p->seg[base + 5U]);
  }
  bool compose = verb == 4U && extra == 1U && se_seg_is(p, base + 4U, "compose");
  if (compose || action == 5U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), true);
    if (!se_principal(c, true) || !se_gcs_fields(c) || (compose && !se_gcs_expand(c))) return true;
    if (compose) return se_gcs_compose(c, bucket, name);
    return se_gcs_move(c, bucket, name, p->seg[base + 6U]);
  }
  if (object_route || copy_route) se_shape(c, FEMU_ST_WIRE_GCS, false, object_route && verb == 1U);
  if (object_route) se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
  if (copy_route) se_gate(c, SE_SURFACE_JSON, bucket, p->seg[base + 6U], true);
  if (!se_principal(c, true)) return true;
  if (object_route && (se_is(method, "GET") || se_is(method, "DELETE")) && !se_no_control_name(c, bucket, name)) return true;
  if ((object_route || copy_route) && (!se_gcs_fields(c) || !se_gcs_expand(c))) return true;
  if (object_route) return se_gcs_object(c, bucket, name);
  if (copy_route) {
    return se_gcs_copy(c, bucket, name, p->seg[base + 6U], p->seg[base + 8U], se_seg_is(p, base + 4U, "rewriteTo"));
  }
  return se_fallthrough(c, p);
}

/* The reference's routes, as App Check reads them (`route`, `fallback_route`, `fallthrough`, the strict remappings of
 * `handle_request`, `is_json_api_route`, the operation labels and the dialect). */
typedef enum {
  SE_AC_NOT_IMPLEMENTED = 0,
  SE_AC_FB_ROOT,
  SE_AC_FB_BUCKET = FEMU_STORAGE_AC_FB_BUCKET,
  SE_AC_FB_OBJECT = FEMU_STORAGE_AC_FB_OBJECT,
  SE_AC_LIST_BUCKETS = FEMU_STORAGE_AC_LIST_BUCKETS,
  SE_AC_LIST = FEMU_STORAGE_AC_LIST,
  SE_AC_BUCKET,
  SE_AC_BUCKET_SHORT,
  SE_AC_OBJECT = FEMU_STORAGE_AC_OBJECT,
  SE_AC_ACL,
  SE_AC_ACL_ENTRY,
  SE_AC_COPY = FEMU_STORAGE_AC_COPY,
  SE_AC_UPLOAD = FEMU_STORAGE_AC_UPLOAD,
  SE_AC_XML = FEMU_STORAGE_AC_XML,
  SE_AC_FORM = FEMU_STORAGE_AC_FORM
} se_ac_route_t;
_Static_assert(SE_AC_FB_ROOT == 1 && SE_AC_FB_BUCKET == 2 && SE_AC_FB_OBJECT == 3 && SE_AC_BUCKET == 6 &&
               SE_AC_BUCKET_SHORT == 7 && SE_AC_XML == 13, "Storage App Check routes");

static se_ac_route_t se_ac_route_of(se_ctx_t *c, const se_path_t *p) {
  uint32_t m = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  size_t n = p->count;
  bool long_b = se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b");
  bool short_b = se_seg_is(p, 0U, "b");
  size_t base = long_b ? 2U : 0U, k = n - base;
  bool object = k >= 3U && se_seg_is(p, base + 2U, "o");
  bool acl = object && se_seg_is(p, base + 4U, "acl");
  uint32_t r = 0U;
  if (se_seg_is(p, 0U, "v0")) {
    r = femu_storage_ac_firebase(m, n, se_seg_is(p, 1U, "b") && se_seg_is(p, 3U, "o"));
  } else if (long_b || short_b) {
    bool copy = object && (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo")) &&
                se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o");
    bool move = se_seg_is(p, base + 4U, "moveTo") && se_seg_is(p, base + 5U, "o");
    if (object && m == 4U && k == 5U && se_seg_is(p, base + 4U, "compose")) r = SE_AC_COPY;
    else r = femu_storage_ac_resource(m, k, long_b, object, acl ? 1U : copy ? 2U : move ? 3U : 0U);
  }
  if (r == 0U && m == 1U && n == 7U && se_seg_is(p, 0U, "download") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_OBJECT;
  }
  if (r == 0U && m >= 3U && n == 6U && se_seg_is(p, 0U, "upload") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_UPLOAD;
  }
  bool reserved_put = (m == 5U && n == 2U && se_seg_is(p, 0U, "b"));
  if (r == 0U && !reserved_put) r = femu_storage_ac_xml(m, n, (m == 3U || m == 5U) && se_raw_reserved(c->req->path_raw, m == 3U));
  r = femu_storage_ac_profile(c->strict, m, r, long_b || short_b, k);
  return (se_ac_route_t)r;
}

/* Records the App Check classification of the request (`se_ac_gate` reads it). */
static void se_ac_classify(se_ctx_t *c, const se_path_t *p) {
  se_ac_route_t r = se_ac_route_of(c, p);
  c->ac_json_route = femu_storage_ac_json((uint32_t)r);
  /* The short bucket spelling is the bucket resource under strict and the official emulator's catch-all otherwise
   * (an object read for GET); the label follows what it became. */
  uint32_t method = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  r = (se_ac_route_t)femu_storage_app_route(r, c->strict, method, &c->ac_gcs, &c->ac_fb_object);
  static const char *const k_operations[] = {"storage.request", "storage.read", "storage.delete", "storage.upload",
                                             "storage.list"};
  c->ac_operation = k_operations[femu_storage_ac_operation((uint32_t)r, method == 1U, method == 4U || method == 5U, method == 3U)];
  if (c->ac_fb_object) {
    c->ac_bucket = p->seg[2];
    c->ac_name = p->seg[4];
  }
}

/* Headers an answer has room for before the array grows: more than any answer without custom metadata carries, so a write
 * that succeeded never fails for its headers. */
#define SE_HEADER_ROOM 48U
_Static_assert(SE_HEADER_ROOM >= 2U * FEMU_ST_FRAME_MAX_HEADERS, "Storage answer headers");

/* A POST to a JSON API bucket or object that names its real method in `X-HTTP-Method-Override`, as the Java client sends
 * `storage.update`: from here on, App Check and authorization included, it is a request with that method. */
static bool se_override_method(se_ctx_t *c, const se_path_t *p) {
  size_t base;
  size_t k = femu_storage_resource_base(p->count, se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b"),
                                        se_seg_is(p, 0U, "b"), &base);
  /* Keep HEAD for V4 verification. The transport emits the GET length without the payload. */
  if (se_is(c->req->method, "HEAD")) {
    if (!femu_storage_head_object(p->count, k, se_seg_is(p, base + 2U, "o"), se_seg_is(p, 0U, "v0"))) return true;
    c->head = true;
    if (!se_replace_request(c, femu_slice_from_cstr("GET"), c->req->body)) return false;
    c->shape.method = c->req->method;
    return true;
  }
  uint32_t verb = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  femu_slice_t named;
  if (!femu_storage_override_route(verb, k, k == 4U && se_seg_is(p, base + 2U, "o")) ||
      !se_hdr(c, "x-http-method-override", &named)) return true;
  static const char *const k_methods[] = {NULL, NULL, "PATCH", "DELETE", NULL, "PUT"};
  const char *method = k_methods[femu_storage_override_code(named.ptr, named.len)];
  if (method == NULL) return true;
  if (!se_replace_request(c, femu_slice_from_cstr(method), c->req->body)) return false;
  c->shape.method = c->req->method;
  return true;
}

/* The leading slashes of `path` to drop (femu_storage_surplus_slashes): 0 unless a JSON API path follows them. */
static size_t se_surplus_slashes(femu_slice_t path) {
  static const char *const k_roots[] = {"storage/v1/", "upload/storage/v1/", "download/storage/v1/", "batch/storage/v1"};
  size_t slashes = femu_storage_slashes_end(path.ptr, 0U, path.len);
  bool api = false;
  for (size_t i = 0U; i < sizeof(k_roots) / sizeof(k_roots[0]) && !api; i++) {
    api = femu_svc_prefix(path.ptr + slashes, path.len - slashes, (const uint8_t *)k_roots[i], strlen(k_roots[i]));
  }
  return femu_storage_surplus_slashes(slashes, api);
}

/* --- JSON API Batch (`POST /batch/storage/v1`) --- */

/* The next header line of `head` from `*at`: false at its end. A line without a colon has an empty name. */
static bool se_batch_header(femu_slice_t head, size_t *at, femu_slice_t *name, femu_slice_t *value) {
  while (*at < head.len) {
    size_t start = *at, end = femu_svc_find(head.ptr, start, head.len, '\n');
    *at = end < head.len ? end + 1U : end;
    femu_slice_t line = femu_text_trim(femu_slice_from_bytes(head.ptr + start, end - start));
    if (line.len == 0U) continue;
    size_t colon = femu_svc_find(line.ptr, 0U, line.len, ':');
    *name = femu_slice_from_bytes(line.ptr, colon < line.len ? colon : 0U);
    *value = colon < line.len ? trim_ascii_ws(femu_slice_from_bytes(line.ptr + colon + 1U, line.len - colon - 1U)) : line;
    return true;
  }
  return false;
}

/* Splits a part, or the request in it, at its first blank line. Without one the text is all headers. */
static void se_batch_split(femu_slice_t text, femu_slice_t *head, femu_slice_t *rest) {
  uint8_t bare = femu_storage_part_bare(text.ptr, 0U, text.len);
  size_t end = bare != 0U ? 0U : femu_storage_blank_line(text.ptr, 0U, text.len);
  size_t skip = bare != 0U ? (bare == 1U ? 2U : 1U) : end == text.len ? 0U : text.ptr[end] == '\r' ? 4U : 2U;
  *head = femu_slice_from_bytes(text.ptr, end);
  *rest = femu_slice_from_bytes(text.ptr + end + skip, text.len - end - skip);
}

/* A header that describes the batch request itself and not its calls. They take the others, `Authorization` and the App
 * Check headers among them. */
static bool se_batch_own_header(femu_slice_t name) {
  return (name.len >= 8U && femu_svc_ieq(name.ptr, 8U, (const uint8_t *)"content-", 8U)) ||
         ascii_ieq_cstr(name, "x-http-method-override");
}

/* A header that says who sent the batch. App Check tells a browser from a server by these (ac_storage_server_side_shape),
 * so a call always has the batch's and never its own. */
static bool se_batch_sender_header(femu_slice_t name) {
  static const char *const k_sender[] = {"host", "origin", "referer", "cookie"};
  if (name.len >= 4U && femu_svc_ieq(name.ptr, 4U, (const uint8_t *)"sec-", 4U)) return true;
  for (size_t i = 0U; i < sizeof(k_sender) / sizeof(k_sender[0]); i++) {
    if (ascii_ieq_cstr(name, k_sender[i])) return true;
  }
  return false;
}

/* The headers of a call: its own, then those of the batch request it does not name itself. False when one is malformed or
 * they are too many. */
static bool se_batch_headers(const se_ctx_t *c, femu_slice_t head, femu_http1_req_t *out) {
  size_t at = 0U;
  femu_slice_t name, value;
  out->header_count = 0U;
  while (se_batch_header(head, &at, &name, &value)) {
    if (!femu_storage_batch_target_text(name.ptr, name.len) || name.len == 0U || !femu_storage_header_safe(value.ptr, value.len) ||
        out->header_count == FEMU_HTTP1_MAX_HEADERS) return false;
    if (!se_batch_sender_header(name)) out->headers[out->header_count++] = (femu_http_header_t){name, value};
  }
  const size_t own = out->header_count;
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_http_header_t h = c->req->headers[i];
    bool skip = se_batch_own_header(h.name);
    for (size_t j = 0U; j < own && !skip; j++) {
      skip = femu_svc_ieq(h.name.ptr, h.name.len, out->headers[j].name.ptr, out->headers[j].name.len);
    }
    if (skip) continue;
    if (out->header_count == FEMU_HTTP1_MAX_HEADERS) return false;
    out->headers[out->header_count++] = h;
  }
  return true;
}

/* Reads the `application/http` text of one part into a request; false when it is not a call a batch may hold. */
static bool se_batch_request(se_ctx_t *c, femu_slice_t text, femu_http1_req_t *out) {
  femu_slice_t head, body;
  se_batch_split(text, &head, &body);
  size_t end = femu_svc_find(head.ptr, 0U, head.len, '\n');
  femu_slice_t line = femu_text_trim(femu_slice_from_bytes(head.ptr, end));
  size_t m = femu_svc_find(line.ptr, 0U, line.len, ' ');
  if (m == line.len) return false;
  size_t t = femu_svc_find(line.ptr, m + 1U, line.len, ' ');
  if (t < line.len && !femu_svc_prefix(line.ptr + t, line.len - t, (const uint8_t *)" HTTP/1.", 8U)) return false;
  femu_slice_t target = femu_slice_from_bytes(line.ptr + m + 1U, t - m - 1U);
  size_t path = femu_storage_batch_path(target.ptr, target.len);
  target = femu_slice_from_bytes(target.ptr + path, target.len - path);
  path = se_surplus_slashes(target);
  target = femu_slice_from_bytes(target.ptr + path, target.len - path);
  size_t q = femu_svc_find(target.ptr, 0U, target.len, '?');
  *out = *c->req;
  out->method = femu_slice_from_bytes(line.ptr, m);
  out->target = target;
  out->path_raw = femu_slice_from_bytes(target.ptr, q);
  out->query_raw = q < target.len ? femu_slice_from_bytes(target.ptr + q + 1U, target.len - q - 1U) : femu_slice_from_cstr("");
  femu_qparams_t query;
  femu_slice_t alt = femu_slice_from_cstr("");
  femu_svc_parse_qparams(out->query_raw, c->arena, &query);
  bool media = femu_svc_get_qparam(&query, "alt", &alt) && se_is(alt, "media");
  static const char k_api[] = "/storage/v1/";
  if (!femu_storage_batch_call(femu_storage_method_code(out->method.ptr, m), femu_storage_batch_target_text(target.ptr, target.len),
                               femu_svc_prefix(out->path_raw.ptr, q, (const uint8_t *)k_api, sizeof(k_api) - 1U), media)) {
    return false;
  }
  size_t next = end < head.len ? end + 1U : end;
  if (!se_batch_headers(c, femu_slice_from_bytes(head.ptr + next, head.len - next), out)) return false;
  femu_slice_t length;
  uint64_t bytes = 0ULL;
  if (femu_http1_get_header(out, "content-length", &length)) {
    if (!femu_svc_parse_u64_strict(length, &bytes) || bytes > (uint64_t)body.len) return false;
    body.len = (size_t)bytes;
  }
  out->body = body;
  return true;
}

/* Answers one call through the listener's own entry point, so its App Check, credentials and bucket checks are those of a
 * request sent alone, and appends the answer. */
static void se_batch_call(se_ctx_t *c, femu_slice_t part, femu_http1_req_t *sub, femu_sbuf_t *b) {
  femu_slice_t head, text, name, value, id = femu_slice_from_cstr(""), body = femu_slice_from_bytes(NULL, 0U);
  se_batch_split(part, &head, &text);
  bool http = false, safe = true;
  for (size_t at = 0U; se_batch_header(head, &at, &name, &value);) {
    if (ascii_ieq_cstr(name, "content-type")) {
      size_t semi = femu_svc_find(value.ptr, 0U, value.len, ';');
      http = ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(value.ptr, semi)), "application/http");
    } else if (ascii_ieq_cstr(name, "content-id")) {
      safe = femu_storage_header_safe(value.ptr, value.len);
      if (safe) id = value;
    }
  }
  uint16_t status = 500U;
  const char *reason = "Internal Server Error", *ct = NULL;
  const femu_http_header_t *headers = NULL;
  size_t count = 0U;
  if (http && safe && se_batch_request(c, text, sub)) {
    (void)femu_storage_serve_http1(c->svc, sub, c->project, c->now, c->arena, &status, &reason, &ct, &headers, &count, &body, c->emu);
  } else {
    (void)se_gcs_err(c, 400U, femu_slice_from_cstr("A batch part must be an application/http request to /storage/v1/ without media."),
                     "badRequest");
    status = *c->status;
    reason = *c->reason;
    ct = *c->ct;
    body = *c->body;
  }
  (void)femu_sbuf_puts(b, "Content-Type: application/http\r\n");
  if (id.len > 0U) {
    bool angled = id.ptr[0] == '<';
    (void)femu_sbuf_puts(b, angled ? "Content-ID: <response-" : "Content-ID: response-");
    (void)femu_sbuf_put(b, id.ptr + (angled ? 1U : 0U), id.len - (angled ? 1U : 0U));
    (void)femu_sbuf_puts(b, "\r\n");
  }
  char line[96];
  int n = snprintf(line, sizeof(line), "\r\nHTTP/1.1 %u %s\r\n", (unsigned)status, reason);
  (void)femu_sbuf_put(b, line, femu_storage_format_length(n, sizeof(line)));
  for (size_t i = 0U; i < count; i++) {
    if (ascii_ieq_cstr(headers[i].name, "content-length")) continue;
    (void)femu_sbuf_put(b, headers[i].name.ptr, headers[i].name.len);
    (void)femu_sbuf_puts(b, ": ");
    (void)femu_sbuf_put(b, headers[i].value.ptr, headers[i].value.len);
    (void)femu_sbuf_puts(b, "\r\n");
  }
  if (ct != NULL) {
    (void)femu_sbuf_puts(b, "Content-Type: ");
    (void)femu_sbuf_puts(b, ct);
    (void)femu_sbuf_puts(b, "\r\n");
  }
  n = snprintf(line, sizeof(line), "Content-Length: %zu\r\n\r\n", body.len);
  (void)femu_sbuf_put(b, line, femu_storage_format_length(n, sizeof(line)));
  (void)femu_sbuf_put(b, body.ptr, body.len);
}

/* Up to 100 JSON API calls in one `multipart/mixed` request, answered in their order. Each stands alone: one that fails
 * leaves the others done, as in production. */
static bool se_batch(se_ctx_t *c) {
  femu_slice_t type = femu_slice_from_cstr(""), boundary;
  if (!se_gcs_expand(c)) return true;
  if (!se_hdr(c, "content-type", &type) || !extract_multipart_boundary(type, &boundary)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("A batch request must be multipart/mixed with a boundary."), "badRequest");
  }
  femu_slice_t body = c->req->body;
  uint32_t status = femu_storage_batch_status(body.len, 1U);
  if (status == 200U) status = femu_storage_batch_status(body.len, se_multipart_part_count(body, boundary));
  if (status == 413U) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("The batch request is larger than 10 MiB."), "uploadTooLarge");
  }
  if (status != 200U) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("A batch request must hold 1 to 100 complete parts."), "badRequest");
  }
  femu_http1_req_t *sub = (femu_http1_req_t *)femu_arena_alloc(c->arena, sizeof(*sub));
  femu_slice_t mark = se_fmt(c, "batch_%" PRIu64, c->svc->next_storage_gen);
  femu_slice_t answer_type = se_fmt(c, "multipart/mixed; boundary=%.*s", (int)mark.len, (const char *)mark.ptr);
  if (sub == NULL || mark.len == 0U || answer_type.len == 0U) return se_oom(c);
  uint8_t delim[80] = {'-', '-'};
  memcpy(delim + 2U, boundary.ptr, boundary.len); /* At most 70 bytes (femu_storage_boundary_value) */
  size_t dlen = 2U + boundary.len, at = 0U;
  femu_sbuf_t b;
  femu_sbuf_init_heap(&b, c->arena, 4096U);
  (void)se_find_delimiter(body, 0U, delim, dlen, &at);
  while (!femu_storage_closing_delimiter(body.ptr, at + dlen, body.len)) {
    size_t start = femu_svc_find(body.ptr, at + dlen, body.len, '\n'), next = 0U;
    if (start == body.len || !se_find_delimiter(body, start + 1U, delim, dlen, &next)) break;
    start++;
    size_t end = femu_storage_part_content_end(body.ptr, start, next, SIZE_MAX);
    if (end == SIZE_MAX) end = start; /* Two delimiters in a row: an empty part */
    (void)femu_sbuf_puts(&b, "--");
    (void)femu_sbuf_put(&b, mark.ptr, mark.len);
    (void)femu_sbuf_puts(&b, "\r\n");
    /* The output buffer owns a heap copy of each response before the part scratch is released. */
    const uint32_t checkpoint = 0x53424154U; /* SBAT */
    bool saved = femu_arena_checkpoint(c->arena, checkpoint);
    se_batch_call(c, femu_slice_from_bytes(body.ptr + start, end - start), sub, &b);
    if (saved) (void)femu_arena_restore(c->arena, checkpoint);
    (void)femu_sbuf_puts(&b, "\r\n");
    at = next;
  }
  (void)femu_sbuf_puts(&b, "--");
  (void)femu_sbuf_put(&b, mark.ptr, mark.len);
  (void)femu_sbuf_puts(&b, "--\r\n");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, 200U, (const char *)answer_type.ptr, out);
}

static bool se_route(se_ctx_t *c) {
  se_path_t p;
  if (!se_split_path(c, &p)) return se_plain_status(c, 400U);
  if (!se_override_method(c, &p)) return true;
  femu_slice_t method = c->req->method;
  if (!se_hdr_reserve(c, SE_HEADER_ROOM)) return se_oom(c);
  se_ac_classify(c, &p);
  if (p.count > SE_MAX_ROUTE_SEGMENTS) return se_fallthrough(c, &p);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool get = verb == 1U, post = verb == 4U, put = verb == 5U;

  /* The rules route is matched on the raw path, as the listener's control-token and body-size checks match it:
   * a percent-encoded or slash-padded spelling must not reach the handler past those checks. */
  if (put && se_is(c->req->path_raw, "/internal/setRules")) return se_set_rules(c);
  /* The calls of a batch pass the gates one by one. */
  if (post && p.count == 3U && se_seg_is(&p, 0U, "batch") && se_seg_is(&p, 1U, "storage") && se_seg_is(&p, 2U, "v1")) {
    return se_batch(c);
  }

  if (se_seg_is(&p, 0U, "v0")) {
    c->fb_dialect = true;
    if (p.count == 1U && get) {
      if (!se_ac_gate(c)) return true;
      return se_reply_json(c, 200U, femu_slice_from_cstr("{\"emulator\":\"storage\"}"));
    }
    if (p.count >= 4U && p.count <= 5U && se_seg_is(&p, 1U, "b") && se_seg_is(&p, 3U, "o")) {
      femu_slice_t bucket = p.seg[2];
      bool has_name = p.count == 5U;
      femu_slice_t name = has_name ? p.seg[4] : femu_slice_from_cstr("");
      uint32_t action = femu_storage_fb_route(verb, has_name, false);
      if (action != 0U) {
        se_shape(c, FEMU_ST_WIRE_FIREBASE, !has_name && get, has_name && get);
        se_gate(c, SE_SURFACE_FIREBASE, bucket, femu_slice_from_cstr(""), post || put);
        /* A resumable continuation belongs to a session whose start checked its bucket. */
        femu_slice_t command = femu_slice_from_cstr(""), id = femu_slice_from_cstr(""), unused;
        bool supplied = (post || put) && se_hdr(c, "x-goog-upload-command", &command);
        bool start = supplied && se_is(command, "start");
        bool create = supplied && !start && femu_svc_get_qparam(c->qp, "create_token", &unused);
        bool remove = supplied && !start && !create && femu_svc_get_qparam(c->qp, "delete_token", &unused);
        c->gate_continuation = femu_storage_continuation(verb, false, supplied, start, create, remove) &&
                               femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, false, id, bucket) != NULL;
        if (!se_principal(c, false)) return true;
        femu_slice_t query_name = femu_slice_from_cstr("");
        if (has_name && !get && femu_storage_empty_segment(name.ptr, name.len)) return se_prod_err(c, 400U, k_storage_empty_segment);
        if (!has_name && !get && femu_svc_get_qparam(c->qp, "name", &query_name) && femu_storage_empty_segment(query_name.ptr, query_name.len)) {
          return se_prod_err(c, 400U, k_storage_empty_segment);
        }
        if (femu_storage_bucket_violation(bucket) != NULL) {
          (void)se_names_ok(c, bucket, NULL);
          return true;
        }
        if (action == 1U) return se_fb_list(c, bucket);
        if (action == 2U) return se_fb_post(c, bucket, false, name);
        /* No stored object has such a name: the refusal names the fault, as an upload's does. */
        if ((action == 3U || action == 4U) && !se_no_control_name(c, bucket, name)) return true;
        if (action == 3U) return se_fb_get(c, bucket, name);
        if (action == 4U) return se_fb_delete(c, bucket, name);
        femu_slice_t override = femu_slice_from_cstr("");
        bool override_patch = put && se_hdr(c, "x-http-method-override", &override) && ascii_ieq_cstr(override, "patch");
        if (femu_storage_fb_route(verb, has_name, override_patch) == 5U) return se_fb_patch(c, bucket, name);
        return se_fb_post(c, bucket, true, name);
      }
    }
    return se_fallthrough(c, &p);
  }

  size_t base;
  bool canonical = se_seg_is(&p, 0U, "storage") && se_seg_is(&p, 1U, "v1") && se_seg_is(&p, 2U, "b");
  size_t n = femu_storage_resource_base(p.count, canonical, se_seg_is(&p, 0U, "b"), &base);
  if (n > 0U) {
    /* Both profiles list, create, read, patch and delete on the canonical spelling. Strict serves the whole resource on both. */
    uint32_t asked = femu_storage_bucket_request(c->strict, base == 2U, verb, n);
    if (asked == 1U) {
      /* Bucket collections retain their compact JSON framing. */
      se_shape(c, FEMU_ST_WIRE_NONE, false, false);
      if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
      return se_gcs_buckets(c);
    }
    if (asked != 0U) {
      se_shape(c, FEMU_ST_WIRE_GCS, false, get);
      if (!se_principal(c, true) || !se_gcs_fields(c) || !se_gcs_expand(c)) return true;
      return se_gcs_bucket(c, asked == 3U ? femu_slice_from_cstr("") : p.seg[base + 1U], asked == 3U);
    }
    if (n == 3U && get && se_seg_is(&p, base + 2U, "o")) {
      se_shape(c, FEMU_ST_WIRE_GCS, true, false);
      se_gate(c, SE_SURFACE_JSON, p.seg[base + 1U], femu_slice_from_cstr(""), false);
      if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
      if (!se_names_ok(c, p.seg[base + 1U], NULL)) return true;
      return se_gcs_list(c, p.seg[base + 1U]);
    }
    if (n >= 4U && se_seg_is(&p, base + 2U, "o")) return se_route_object(c, &p, base);
    return se_fallthrough(c, &p);
  }
  bool collection = se_seg_is(&p, 1U, "storage") && se_seg_is(&p, 2U, "v1") && se_seg_is(&p, 3U, "b") && se_seg_is(&p, 5U, "o");
  uint32_t transfer = femu_storage_transfer_route(verb, p.count, se_seg_is(&p, 0U, "download"), se_seg_is(&p, 0U, "upload"), collection);
  if (transfer == 1U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, true);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), false);
    if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
    if (!se_no_control_name(c, p.seg[4], p.seg[6])) return true;
    return se_gcs_object(c, p.seg[4], p.seg[6]);
  }
  if (transfer == 2U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), post || put);
    femu_slice_t id = femu_slice_from_cstr("");
    c->gate_continuation =
        femu_storage_continuation(verb, true, false, false, false, false) &&
        femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, true, id, p.seg[4]) != NULL;
    if (!se_principal(c, true) || !se_gcs_fields(c)) return true;
    if (!se_names_ok(c, p.seg[4], NULL)) return true;
    return se_gcs_upload(c, p.seg[4]);
  }
  return se_fallthrough(c, &p);
}

/* --- Entry Point of the Storage Port --- */

#define SE_EXPOSED_HEADERS                                                                                   \
  "content-type,x-firebase-storage-version,X-Goog-Upload-Size-Received,x-goog-upload-url,x-goog-upload-command," \
  "x-gupload-uploadid,x-goog-upload-header-content-length,x-goog-upload-header-content-type,"                \
  "x-goog-upload-protocol,x-goog-upload-status,x-goog-upload-chunk-granularity,x-goog-upload-control-url"

/* --- Strict CORS (`storage_server.rs` `respond`, `bucket_cors_for`, `configured_preflight`, `with_bucket_cors`) --- */

/* `query_params(query).get(name)`: the last occurrence, form-decoded. */
static bool se_query_last_is(se_ctx_t *c, const char *name, const char *want) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return false;
  for (size_t i = q.count; i > 0U; i--) {
    if (se_is(q.names[i - 1U], name)) return se_is(q.values[i - 1U], want);
  }
  return false;
}

/* The bucket configuration with no rule: `unlisted_buckets_cors_none` stands for it on a bucket `storage.cors` does
 * not list. */
static const femu_storage_bucket_cors_t k_se_no_cors = {{NULL, 0U}, NULL, 0U};

/* `bucket_cors_for`: the configuration that decides an XML or Firebase media request's CORS under strict. */
static const femu_storage_bucket_cors_t *se_bucket_cors_for(se_ctx_t *c, const femu_storage_cors_route_t *r,
                                                              femu_storage_bucket_cors_t *dynamic) {
  bool media = r->firebase && se_query_last_is(c, "alt", "media");
  if (!femu_storage_bucket_cors_applies(c->strict, r->json_api_endpoint, r->json_api_route, r->has_bucket, r->firebase,
                                        media)) {
    return NULL;
  }
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, r->bucket, &conf)) return &k_se_no_cors;
  if (conf.cors != NULL) {
    char error[256];
    return femu_storage_parse_cors(c->arena, conf.cors, dynamic, error, sizeof(error)) ? dynamic : &k_se_no_cors;
  }
  const femu_storage_bucket_cors_t *cors = femu_storage_settings_cors(c->svc->storage_settings, r->bucket);
  if (cors == NULL && c->svc->profile.storage_cors_unlisted_none) return &k_se_no_cors;
  return cors;
}

/* Removes every answer header `drop` selects. */
static void se_drop_headers(se_ctx_t *c, uint32_t kind) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    bool drop = femu_storage_cors_header(c->hdrs[i].name.ptr, c->hdrs[i].name.len) == kind;
    size_t next = femu_storage_header_kept(kept, i, *c->hdr_cnt, drop);
    if (next != kept && kept != i) c->hdrs[kept] = c->hdrs[i];
    kept = next;
  }
  *c->hdr_cnt = kept;
}

/* `with_bucket_cors`: the answer's CORS headers replaced by `matched` (none when `count` is 0); a `Vary` already
 * naming `Origin` is not repeated. */
static void se_with_bucket_cors(se_ctx_t *c, const femu_storage_cors_headers_t *matched) {
  se_drop_headers(c, 1U);
  for (size_t i = 0U; matched != NULL && i < matched->count; i++) {
    bool repeated_vary = false;
    if (se_is(matched->name[i], "vary")) {
      for (size_t h = 0U; h < *c->hdr_cnt && !repeated_vary; h++) {
        if (!ascii_ieq_cstr(c->hdrs[h].name, "vary")) continue;
        femu_slice_t v = c->hdrs[h].value;
        for (size_t at = 0U; at <= v.len && !repeated_vary;) {
          size_t lo, hi;
          size_t end = femu_storage_list_item(v.ptr, at, v.len, &lo, &hi);
          repeated_vary = se_is(femu_slice_from_bytes(v.ptr + lo, hi - lo), "Origin");
          if (!femu_storage_delimiter_next(end, v.len, &at)) break;
        }
      }
    }
    if (repeated_vary) continue;
    se_hdr_put(c, matched->name[i], matched->value[i]);
  }
}

/* The JSON API's preflight answer (strict), whatever the bucket's configuration. */
static bool se_json_api_preflight(se_ctx_t *c, bool has_origin, femu_slice_t origin) {
  se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
  se_hdr_out(c, "access-control-allow-credentials", femu_slice_from_cstr("true"));
  se_hdr_out(c, "access-control-allow-methods", femu_slice_from_cstr("DELETE,GET,HEAD,PATCH,POST,PUT"));
  se_hdr_out(c, "access-control-max-age", femu_slice_from_cstr("3600"));
  if (has_origin) se_hdr_out(c, "access-control-allow-origin", origin);
  femu_slice_t requested;
  if (se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true)) {
    /* `split(',').map(str::trim).join(",")`. */
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, femu_storage_wire_size(1U, requested.len, 1U, SIZE_MAX));
    for (size_t at = 0U; at <= requested.len;) {
      size_t lo, hi;
      if (at > 0U) (void)femu_sbuf_put_byte(&b, ',');
      size_t end = femu_storage_list_item(requested.ptr, at, requested.len, &lo, &hi);
      (void)femu_sbuf_put(&b, requested.ptr + lo, hi - lo);
      if (!femu_storage_delimiter_next(end, requested.len, &at)) break;
    }
    femu_slice_t joined;
    if (!femu_sbuf_finish_arena(&b, &joined)) return se_oom(c);
    se_hdr_out(c, "access-control-allow-headers", joined);
  }
  return se_reply(c, 200U, "application/octet-stream", femu_slice_from_bytes(NULL, 0U));
}

/* `configured_preflight`: 200 with no body, the matching rule's headers, or only `Vary: Origin` when the bucket has
 * rules and none matches. The Firebase media route keeps reflecting the requested method and headers. */
static bool se_configured_preflight(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                    femu_slice_t origin, bool firebase) {
  se_hdr_out(c, "cache-control", femu_slice_from_cstr("private, max-age=0"));
  femu_slice_t method, requested = femu_slice_from_cstr("");
  bool has_method = se_hdr(c, "access-control-request-method", &method) && femu_storage_header_text(method.ptr, method.len, true);
  bool has_requested = se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true);
  if (has_origin && has_method) {
    femu_storage_cors_headers_t matched;
    if (femu_storage_cors_preflight(cors, origin, method, has_requested, requested, c->arena, &matched)) {
      for (size_t i = 0U; i < matched.count; i++) {
        bool methods = firebase && se_is(matched.name[i], "access-control-allow-methods");
        bool headers = firebase && se_is(matched.name[i], "access-control-allow-headers");
        bool names = headers && has_requested && femu_storage_names_any(requested.ptr, requested.len);
        uint32_t source = femu_storage_preflight_field(firebase, methods, headers, has_requested, names);
        if (source == 3U) continue;
        se_hdr_put(c, matched.name[i], source == 1U ? method : source == 2U ? requested : matched.value[i]);
      }
    } else if (cors->rule_count > 0U && !firebase) {
      se_hdr_out(c, "vary", femu_slice_from_cstr("Origin"));
    }
  }
  return se_reply(c, 200U, "text/html; charset=UTF-8", femu_slice_from_bytes(NULL, 0U));
}

/* Whether the answer's body is a JSON object with an `etag` member. */
static bool se_body_has_etag(se_ctx_t *c) {
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, *c->body);
  if (copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  return femu_json_object_get(&root, femu_slice_from_cstr("etag")) != NULL;
}

static bool se_answer_has(se_ctx_t *c, const char *name) {
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    if (ascii_ieq_cstr(c->hdrs[i].name, name)) return true;
  }
  return false;
}

/* The JSON API's CORS on an actual answer (strict): the origin, credentials, `Vary: Origin, X-Origin` and the headers
 * production exposes for this answer (recorded run-2: canonical spelling, alphabetical order). */
static void se_json_api_cors(se_ctx_t *c, femu_slice_t origin) {
  uint16_t status = *c->status;
  bool get = se_is(c->req->method, "GET");
  bool alt = get && status < 400U && se_query_last_is(c, "alt", "media");
  bool location = se_answer_has(c, "location");
  bool from_header = se_answer_has(c, "etag");
  bool from_body = !from_header && status == 200U && se_body_has_etag(c);
  bool media, etag, pragma;
  femu_slice_t exposed;
  if (femu_storage_exposure(get, status, alt, location, from_header, from_body, &media, &etag, &pragma)) {
    exposed = femu_slice_from_cstr("Cache-Control, Content-Type, Date, Expires, Pragma, Vary");
  } else {
    const struct {
      const char *name;
      bool present;
    } k_list[] = {{"Cache-Control", true},
                  {"Content-Disposition", media},
                  {"Content-Length", true},
                  {"Content-Type", true},
                  {"Date", true},
                  {"ETag", etag},
                  {"Expires", true},
                  {"Last-Modified", media},
                  {"Location", location},
                  {"Pragma", pragma},
                  {"Server", true},
                  {"Transfer-Encoding", true},
                  {"Vary", true},
                  {"X-GUploader-UploadID", true},
                  {"X-Goog-Gcs-Base-Ts", !location},
                  {"X-Goog-Generation", media},
                  {"X-Goog-Hash", media},
                  {"X-Goog-Metageneration", media},
                  {"X-Google-Trace", true}};
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 320U);
    bool first = true;
    for (size_t i = 0U; i < sizeof(k_list) / sizeof(k_list[0]); i++) {
      if (!k_list[i].present) continue;
      if (!first) (void)femu_sbuf_puts(&b, ", ");
      (void)femu_sbuf_puts(&b, k_list[i].name);
      first = false;
    }
    if (!femu_sbuf_finish_arena(&b, &exposed)) exposed = femu_slice_from_cstr("");
  }
  se_drop_headers(c, 2U);
  femu_storage_cors_headers_t h;
  memset(&h, 0, sizeof(h));
  h.name[0] = femu_slice_from_cstr("access-control-allow-origin");
  h.value[0] = origin;
  h.name[1] = femu_slice_from_cstr("access-control-allow-credentials");
  h.value[1] = femu_slice_from_cstr("true");
  h.name[2] = femu_slice_from_cstr("vary");
  h.value[2] = femu_slice_from_cstr("Origin, X-Origin");
  h.name[3] = femu_slice_from_cstr("access-control-expose-headers");
  h.value[3] = exposed;
  h.count = 4U;
  se_with_bucket_cors(c, &h);
}

/* A bucket configuration's CORS on an actual answer: the first rule matching the origin and method, else none. On the
 * XML API a wildcard expose list names the standard headers production adds (recorded C5). */
static void se_apply_bucket_cors(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                 femu_slice_t origin, bool firebase) {
  femu_storage_cors_headers_t matched;
  bool hit = has_origin && femu_storage_cors_actual(cors, origin, c->head ? femu_slice_from_cstr("HEAD") : c->req->method,
                                                     c->arena, &matched);
  uint32_t response = femu_storage_bucket_response(has_origin, hit, firebase);
  if (response == 2U) {
    for (size_t i = 0U; i < matched.count; i++) {
      if (se_is(matched.name[i], "access-control-expose-headers") && se_is(matched.value[i], "*")) {
        matched.value[i] = femu_slice_from_cstr(
            "*, Content-Length, Date, Server, Transfer-Encoding, X-GUploader-UploadID, X-Google-Trace");
      }
    }
  }
  se_with_bucket_cors(c, response == 0U ? NULL : &matched);
}

_Static_assert(ST_PATH_FB_V0 == 2 && ST_PATH_GCS_OBJ == 3 && ST_PATH_GCS_UPLOAD == 4 && ST_PATH_GCS_DOWNLOAD == 5, "path kinds");

/* Shared listeners must use the same bucket configuration and generation history. */
bool femu_storage_request_needs_storage_handler(const femu_services_t *svc, const femu_http1_req_t *req,
                                                femu_arena_t *arena) {
  uint32_t method = femu_storage_method_code(req->method.ptr, req->method.len);
  bool head = se_is(req->method, "HEAD");
  if (!head && method == 0U) return false;
  /* Match the bucket collection as well as individual resources. Let the handler
   * decode the object name once, including for copy and rewrite requests. */
  if (!head && (se_is(req->path_raw, "/storage/v1/b") ||
                femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/storage/v1/b/", 14U) ||
                femu_svc_prefix(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)"/b/", 3U))) {
    return femu_storage_handler_kind(method, ST_PATH_GCS_OBJ, true, false) == 1U;
  }
  femu_slice_t bucket, name;
  st_path_kind_t path = classify_storage_path(req->path_raw, arena, &bucket, &name);
  if (head) return femu_storage_shared_head((uint32_t)path, name.len);
  bool selected = false;
  if (req->query_raw.len && (path == ST_PATH_GCS_UPLOAD || (name.len && path == ST_PATH_GCS_DOWNLOAD))) {
    femu_st_query_t query;
    if (!femu_storage_query_occurrences(req->query_raw, arena, &query)) return true;
    size_t at = femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("fields"));
    bool dl_alt_media = path == ST_PATH_GCS_DOWNLOAD &&
                        femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("alt")) < query.count;
    bool transfer = path == ST_PATH_GCS_DOWNLOAD ? (method == 1U && !dl_alt_media) : !name.len && method >= 3U && method <= 5U;
    if (transfer && at < query.count && query.values[at].len) return true;
    if (path == ST_PATH_GCS_DOWNLOAD) {
      selected = femu_storage_list_last(query.names, query.count, femu_slice_from_cstr("generation")) != query.count;
    }
  }
  uint32_t kind = femu_storage_handler_kind(method, (uint32_t)path, name.len == 0U, selected);
  if (kind == 3U) {
    /* Preserve inline uploads on legacy buckets. A stored bucket configuration
     * can enable versioning, and percent-encoded bucket names must decode consistently. */
    if (svc->profile.storage_spill_object_bytes != 0U || req->body.len > FEMU_STORAGE_SHARED_BODY_BYTES ||
        memchr(bucket.ptr, '%', bucket.len) != NULL) return true;
    femu_slice_t config_key, config;
    return !femu_st_bucket_conf_key(bucket, arena, &config_key) || femu_btree_get(&svc->storage_store, config_key, &config);
  }
  if (kind != 2U) return kind == 1U;
  femu_slice_t key;
  femu_btree_attachment_t *attachment;
  const femu_cow_btree_t *store = &svc->storage_store;
  return build_storage_key(bucket, name, arena, &key) &&
         femu_btree_get_attached(store, key, NULL, &attachment) && attachment != NULL;
}

/* The request with one leading slash when a JSON API path has more: routing, credentials, App Check and CORS then all read
 * the same path. NULL: out of memory. */
static const femu_http1_req_t *se_one_slash(const femu_http1_req_t *req, femu_arena_t *arena) {
  femu_slice_t path = req->path_raw;
  size_t surplus = se_surplus_slashes(path);
  if (surplus == 0U) return req;
  femu_http1_req_t *copy = (femu_http1_req_t *)femu_arena_alloc(arena, sizeof(*copy));
  if (copy == NULL) return NULL;
  *copy = *req;
  copy->path_raw = femu_slice_from_bytes(path.ptr + surplus, path.len - surplus);
  return copy;
}

/* Hands the answer's headers out, or a 500 when one of them had no memory. */
static bool se_finish_headers(se_ctx_t *c, const femu_http_header_t **out_headers) {
  if (c->hdr_oom) (void)se_oom(c);
  *out_headers = c->hdrs;
  return true;
}

bool femu_storage_serve_http1(femu_services_t *svc,
                              const femu_http1_req_t *req,
                              femu_slice_t default_project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              const femu_http_header_t **out_headers,
                              size_t *out_header_count,
                              femu_slice_t *out_body,
                              bool dedicated_storage_port) {
  femu_qparams_t qp;
  femu_svc_parse_qparams(req->query_raw, arena, &qp);
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.req = req;
  c.qp = &qp;
  c.project = default_project_id;
  c.now = now;
  c.arena = arena;
  c.emu = dedicated_storage_port;
  c.status = out_status;
  c.reason = out_reason;
  c.ct = out_content_type;
  c.hdr_cnt = out_header_count;
  c.body = out_body;
  *out_headers = NULL;
  *out_header_count = 0U;
  const femu_http1_req_t *canonical = se_one_slash(req, arena);
  if (canonical == NULL) return se_oom(&c);
  req = canonical;
  c.req = canonical;
  c.host = femu_slice_from_cstr("127.0.0.1");
  femu_slice_t host = {0};
  bool has_host = se_hdr(&c, "host", &host);
  bool safe_host = has_host && host.len > 0U && host.len <= 255U && femu_storage_header_safe(host.ptr, host.len);
  if (femu_storage_accept_host(has_host, host.len, safe_host)) c.host = host;

  femu_slice_t origin = femu_slice_from_cstr("");
  bool has_origin = se_hdr(&c, "origin", &origin);
  /* A browser origin is served only when it is a loopback one, by the reference's rule (`loopback.rs`
   * `origin_is_local`), the one the server's gate applies first. Several `Origin` headers are refused outright: judging
   * one of them would let the other through unjudged. */
  size_t origin_count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (ascii_ieq_cstr(req->headers[i].name, "origin")) origin_count++;
  }
  if (femu_storage_bad_origin(origin_count, has_origin, has_origin && origin_count <= 1U && femu_origin_is_loopback(origin))) {
    return se_plain_text(&c, 403U, "forbidden origin");
  }
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  /* Production Google Front End refuses Storage URLs longer than 16 KiB (> 16,384 bytes) with 400 Bad Request. */
  size_t target_len = req->target.len > 0U ? req->target.len
                                           : (req->path_raw.len + (req->query_raw.len > 0U ? 1U + req->query_raw.len : 0U));
  if (c.strict && target_len > 16384U) {
    return se_plain_text(&c, 400U, "Bad Request");
  }
  /* Under strict, the JSON API's own CORS policy or the bucket's `storage.cors` decides the CORS headers. */
  femu_storage_cors_route_t cors_route;
  memset(&cors_route, 0, sizeof(cors_route));
  femu_slice_t cors_method = se_is(req->method, "HEAD") ? femu_slice_from_cstr("GET") : req->method;
  if (c.strict && !femu_storage_cors_route(cors_method, req->path_raw, arena, &cors_route)) return se_oom(&c);
  femu_storage_bucket_cors_t dynamic = {0};
  const femu_storage_bucket_cors_t *bucket_cors = se_bucket_cors_for(&c, &cors_route, &dynamic);
  bool json_api_cors = c.strict && cors_route.json_api_endpoint;
  if (se_is(req->method, "OPTIONS")) {
    femu_slice_t requested;
    bool rules_route = se_is(req->path_raw, "/internal/setRules");
    uint32_t kind = femu_storage_preflight_kind(json_api_cors, bucket_cors != NULL, rules_route);
    if (kind == 1U || kind == 2U) {
      if (kind == 1U) (void)se_json_api_preflight(&c, has_origin, origin);
      else (void)se_configured_preflight(&c, bucket_cors, has_origin, origin, cors_route.firebase);
      return se_finish_headers(&c, out_headers);
    }
    se_hdr_out(&c, "access-control-allow-methods",
               femu_slice_from_cstr(kind == 3U ? "GET,HEAD,PATCH,POST,DELETE" : "GET,HEAD,PUT,PATCH,POST,DELETE"));
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin, Access-Control-Request-Headers"));
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    if (se_hdr(&c, "access-control-request-headers", &requested) && femu_storage_header_safe(requested.ptr, requested.len)) {
      se_hdr_out(&c, "access-control-allow-headers", requested);
    }
    (void)se_reply(&c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
    return se_finish_headers(&c, out_headers);
  }
  c.shape.method = req->method;
  c.shape.has_origin = has_origin;
  c.shape.origin = origin;
  c.shape.now_unix_seconds = (int64_t)(femu_i128_to_native(now) / (__int128)1000000000);
  storage_expire_uploads(svc, now);
  (void)se_route(&c);
  if (femu_storage_note_success(c.note_bucket.len, c.note_bucket.len == 0U ? 0U : *out_status)) se_note_undeclared_bucket(&c, c.note_bucket);
  bool framed = false;
  uint32_t frame = femu_storage_frame_policy(c.strict, se_is(req->path_raw, "/internal/setRules"), c.ac_denied, c.invalid_bucket_refused);
  if (frame != 0U) {
    /* `production_framing`, then `frame` for a request shape the recordings cover. */
    if (!se_hdr_reserve(&c, FEMU_ST_FRAME_MAX_HEADERS)) return se_finish_headers(&c, out_headers);
    femu_st_answer_t answer = {out_status, out_content_type, c.hdrs, out_header_count, c.hdr_cap, out_body};
    /* App Check and invalid bucket refusals return before production_framing but still pass through frame. */
    if (frame == 2U) femu_storage_production_charset(!c.fb_dialect, &answer, arena);
    framed = femu_storage_production_frame(&c.shape, &answer, arena);
  }
  /* Production ETags need the full object, including generation and metageneration. */
  if (c.project_json && *out_status < 300U && !femu_st_fields_project(*out_body, c.fields, arena, out_body))
    (void)se_oom(&c);
  /* The server's stamps on an answer not framed with production's header set (reference `storage_server::serve`,
   * `cors`). Strict stamps every such answer, `Origin` or not, with `nosniff` too; the emulator profile keeps its
   * stamps on a browser request only. */
  bool nosniff, fallback;
  uint32_t source = femu_storage_response_cors(framed, c.strict, has_origin, bucket_cors != NULL, json_api_cors,
                                              json_api_cors ? *out_status : 0U, c.session_origin.len, &nosniff, &fallback);
  if (nosniff) se_hdr_out(&c, "x-content-type-options", femu_slice_from_cstr("nosniff"));
  if (fallback) {
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin"));
  }
  /* A cancelled session's 499 is answered for the origin that started it, whatever this request names. */
  if (source == 2U) {
    se_json_api_cors(&c, c.session_origin);
  } else if (source == 1U) {
    se_json_api_cors(&c, origin);
  }
  if (bucket_cors != NULL) se_apply_bucket_cors(&c, bucket_cors, has_origin, origin, cors_route.firebase);
  return se_finish_headers(&c, out_headers);
}

/* --- Control Plane: Storage Ruleset --- */

static bool st_rules_route_reply(uint16_t status,
                                 femu_slice_t body,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  *out_status = status;
  *out_reason = k_se_reason_phrases[femu_storage_reason_index(femu_storage_rule_status(status))];
  *out_content_type = "application/json";
  *out_body = body;
  return true;
}

bool femu_storage_handle_rules_route(femu_services_t *svc,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
#define ST_RULES_REPLY(status, lit) \
  st_rules_route_reply((status), femu_slice_from_cstr(lit), out_status, out_reason, out_content_type, out_body)
  bool get = femu_slice_eq(method, femu_slice_from_cstr("GET"));
  bool remove = !get && femu_slice_eq(method, femu_slice_from_cstr("DELETE"));
  bool put = !get && !remove && femu_slice_eq(method, femu_slice_from_cstr("PUT"));
  bool targeted = get && svc->storage_targets != NULL;
  uint32_t action = femu_storage_rule_action(get, remove, put, targeted, get && !targeted && svc->storage_rules != NULL);
  if (action >= 1U && action <= 3U) {
    if (action == 1U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":true,\"source\":null,\"targeted\":true}");
    }
    if (action == 2U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":false,\"source\":null,\"targeted\":false}");
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, femu_storage_wire_size(64U, svc->storage_rules_source_len, 1U, SIZE_MAX));
    (void)femu_sbuf_puts(&b, "{\"loaded\":true,\"source\":");
    (void)femu_sbuf_put_json_str(
        &b, femu_slice_from_bytes((const uint8_t *)svc->storage_rules_source, svc->storage_rules_source_len));
    (void)femu_sbuf_puts(&b, ",\"targeted\":false}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return ST_RULES_REPLY(500U, "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return st_rules_route_reply(200U, out, out_status, out_reason, out_content_type, out_body);
  }
  if (action == 4U) {
    (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
    return ST_RULES_REPLY(200U, "{\"loaded\":false}");
  }
  if (action == 0U) {
    return ST_RULES_REPLY(404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
  }
  femu_json_val_t root;
  const femu_json_val_t *src = NULL;
  if (femu_json_parse(body, arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
    src = femu_json_object_get(&root, femu_slice_from_cstr("source"));
  }
  bool supplied = src != NULL && src->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(true, supplied, supplied ? src->u.str_val.len : 0U);
  if (text == 1U) {
    return ST_RULES_REPLY(400U, "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}");
  }
  /* An empty source is not a ruleset (DELETE unloads). */
  uint32_t line = 0U, col = 0U;
  femu_cel_err_t cerr = text == 2U
                            ? FEMU_CEL_ERR_SYNTAX
                            : femu_services_set_storage_rules(svc, src->u.str_val, &line, &col);
  if (cerr != FEMU_CEL_OK) {
    char msg[160];
    (void)snprintf(msg, sizeof(msg),
                   "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : rules do not parse: line %u, column %u\"}}", (unsigned)line,
                   (unsigned)col);
    return st_rules_route_reply(400U, femu_svc_arena_dup(arena, femu_slice_from_cstr(msg)), out_status, out_reason,
                                out_content_type, out_body);
  }
  return ST_RULES_REPLY(200U, "{\"loaded\":true}");
#undef ST_RULES_REPLY
}

static bool st_default_bucket_project(femu_slice_t bucket, femu_slice_t *out_proj) {
  static const char *const k_suffixes[] = {".appspot.com", ".firebasestorage.app"};
  for (size_t i = 0U; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); i++) {
    size_t n = strlen(k_suffixes[i]);
    if (!femu_fs_proper_suffix(bucket.ptr, bucket.len, (const uint8_t *)k_suffixes[i], n)) continue;
    *out_proj = femu_slice_from_bytes(bucket.ptr, bucket.len - n);
    return true;
  }
  return false;
}

bool femu_storage_managed_bucket_exists(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                        femu_arena_t *arena) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  uint32_t scope = femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project),
                                              def || femu_storage_bucket_violation(bucket) == NULL, true);
  if (scope != 2U) return scope == 1U;
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  return se_bucket_exists(&c, bucket);
}

/* Atomic CoW-forked managed Storage batch put: validates every object against object size limit and
 * cumulative `storage.maxStoredBytes`, archives replaced live generations when bucket versioning is enabled,
 * and adopts the forked B-tree only if every object succeeds so a mid-export failure never corrupts an existing
 * backup. */
static bool se_restore_metadata(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc) {
  /* An existing generation predates any later change to the bucket default. */
  m->event_hold = 0U;
  if (se_apply_patch(c, m, doc, SE_PATCH_RESTORE)) return false;
  const char *keys[] = {"generation", "metageneration", "size"};
  uint64_t *numbers[] = {&m->generation, &m->metageneration, &m->size};
  for (size_t i = 0; i < 3; ++i) {
    const femu_json_val_t *v = femu_json_object_get(doc, femu_slice_from_cstr(keys[i]));
    if (!v) continue;
    int64_t value = v->kind == FEMU_JSON_INT64 ? v->u.int64_val : 0;
    uint64_t n;
    if (!femu_storage_restore_number(v->kind, value, i == 2U, m->size, &n)) return false;
    *numbers[i] = n;
  }
  const femu_json_val_t *count = femu_json_object_get(doc, femu_slice_from_cstr("componentCount"));
  if (count) {
    if (count->kind != FEMU_JSON_INT64 || count->u.int64_val < 1 || count->u.int64_val > INT32_MAX) return false;
    m->component_count = (uint64_t)count->u.int64_val;
    m->md5_b64 = (femu_slice_t){0};
  }
  se_patch_text(doc, "eventHoldReleased", false, &m->event_hold_released);
  se_patch_text(doc, "timeCreated", false, &m->time_created);
  se_patch_text(doc, "updated", false, &m->updated);
  /* A saved class overrides the bucket default. Ignore unsafe legacy values. */
  const femu_json_val_t *class = femu_json_object_get(doc, femu_slice_from_cstr("storageClass"));
  if (class != NULL && class->kind == FEMU_JSON_STRING && femu_storage_class_token(class->u.str_val.ptr, class->u.str_val.len)) {
    m->storage_class = class->u.str_val;
  }
  const femu_json_val_t *tokens = femu_json_object_get(doc, femu_slice_from_cstr("downloadTokens"));
  if (!tokens) return true;
  if (tokens->kind != FEMU_JSON_ARRAY) return false;
  uint8_t *joined = femu_arena_alloc(c->arena, SE_MAX_CUSTOM_METADATA_BYTES);
  if (!joined) return false;
  size_t used = 0;
  for (size_t i = 0; i < tokens->u.array_val.count; ++i) {
    const femu_json_val_t *token = &tokens->u.array_val.items[i];
    if (token->kind != FEMU_JSON_STRING) return false;
    size_t at;
    size_t next = femu_storage_join_token(used, i != 0U, token->u.str_val.len, &at);
    if (next == 0U) return false;
    if (at != used) joined[used] = ',';
    femu_storage_restore_copy(joined, at, token->u.str_val.ptr, token->u.str_val.len);
    used = next;
  }
  m->download_tokens = femu_slice_from_bytes(joined, used);
  return true;
}

static bool se_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena, const femu_json_val_t *metadata) {
  if (femu_storage_bucket_violation(bucket) != NULL) return false;
  if (count == 0U) return true;
  uint64_t obj_limit = femu_storage_object_limit(&svc->profile);
  for (size_t i = 0U; i < count; i++) {
    uint32_t item = femu_storage_managed_item(se_object_name_violation(object_names[i]) == NULL, (uint64_t)bodies[i].len, obj_limit, i != 0U);
    if (item == 0U) return false;
    if (item == 1U) continue;
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(object_names[i], object_names[j])) return false;
    }
  }
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.now = now;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;

  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(&c, bucket, &conf)) return false;

  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_btree_fork_view(&svc->storage_store, &staged);
  uint64_t saved_gen = svc->next_storage_gen;
  uint64_t stored_limit = svc->profile.storage_max_stored_bytes;
  size_t written = 0U;
  for (; written < count; written++) {
    size_t i = written;
    se_obj_meta_t m;
    memset(&m, 0, sizeof(m));
    m.bucket = bucket;
    m.name = object_names[i];
    m.content_type = femu_slice_from_cstr("application/octet-stream");
    if (!se_finish_new(&c, &m, bodies[i]) || (metadata && !se_restore_metadata(&c, &m, metadata))) {
      break;
    }
    femu_slice_t key, stored;
    if (!build_storage_key(m.bucket, m.name, arena, &key) || !se_serialize_stored(&m, arena, &stored)) {
      break;
    }
    bool archive = false;
    se_obj_meta_t archived;
    femu_slice_t version_key = {0}, version_record = {0};
    femu_slice_t ref;
    femu_btree_attachment_t *attachment = NULL;
    if (femu_btree_get_attached(&staged, key, &ref, &attachment)) {
      femu_slice_t copy = femu_svc_arena_dup(arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
      se_obj_meta_t prev;
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, arena, root) != FEMU_JSON_OK ||
          !se_extract_stored_meta(m.bucket, m.name, root, arena, &prev)) {
        break;
      }
      prev.blob = (se_blob_t *)attachment;
      if (femu_storage_hold(prev.temporary_hold, prev.event_hold)) break;
      if (conf.versioning > 0 && prev.generation != m.generation) {
        if (!se_prepare_archive(&c, &prev, &archived, &version_key, &version_record)) {
          break;
        }
        archive = true;
      }
    }
    uint32_t quota = femu_storage_quota_mode(stored_limit, archive, true);
    if (quota != 0U) {
      uint64_t freed = quota == 1U ? femu_storage_quota_key_size(&staged, key) : 0U;
      if (!femu_storage_quota_admits(stored_limit, femu_storage_quota_stored_bytes(&staged), freed, m.size)) {
        break;
      }
    }
    if (m.spill_bytes.len > 0U) {
      m.blob = se_blob_write(m.spill_bytes);
      if (m.blob == NULL) {
        break;
      }
    }
    bool ok = se_put_with_archive(&staged, key, stored, m.blob, version_key, version_record,
                                  archive ? archived.blob : NULL, archive, true, false);
    if (m.blob != NULL) se_blob_release(&m.blob->attachment);
    if (!ok) {
      break;
    }
    svc->next_storage_gen = femu_storage_batch_generation(svc->next_storage_gen, m.generation);
  }

  bool adopt;
  svc->next_storage_gen = femu_storage_batch_finish(written, count, saved_gen, svc->next_storage_gen, &adopt);
  if (adopt) femu_btree_adopt_fork(&svc->storage_store, &staged);
  else femu_btree_destroy(&staged);
  return adopt;
}

bool femu_storage_managed_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  if (femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project), true, false) == 0U) return false;
  return se_put_batch(svc, project, bucket, object_names, bodies, count, now, arena, NULL);
}

bool femu_storage_restore_object(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                 femu_slice_t name, femu_slice_t body, const femu_json_val_t *metadata,
                                 femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t key, previous;
  return build_storage_key(bucket, name, arena, &key) && !femu_btree_get(&svc->storage_store, key, &previous) &&
         se_put_batch(svc, project, bucket, &name, &body, 1, now, arena, metadata);
}

bool femu_storage_managed_get(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket, femu_slice_t object_name,
                              uint64_t max_bytes, femu_arena_t *arena, femu_slice_t *out_bytes, bool *out_found,
                              bool *out_too_large) {
  *out_bytes = femu_slice_from_bytes(NULL, 0U);
  *out_found = false;
  if (out_too_large != NULL) *out_too_large = false;
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(&c, false, 0ULL, bucket, object_name, &m, &found)) return false;
  bool large;
  if (!femu_storage_managed_read(found, found ? m.size : 0ULL, max_bytes, &large)) {
    *out_found = found;
    if (out_too_large != NULL) *out_too_large = large;
    return true;
  }
  if (!se_object_bytes(&c, &m, out_bytes)) return false;
  *out_found = true;
  return true;
}
