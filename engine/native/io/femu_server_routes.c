#include "femu_server_internal.h"

#ifndef C2PULSE
#include "femu_calendar_duration.h"
/* --- Snapshot Clock Side-Table Helpers --- */

static int find_snap_clock_slot(const femu_server_t *srv, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (srv->snap_clock_valid[i] &&
        srv_bytes_eq((const uint8_t *)srv->snap_clock_name[i], srv->snap_clock_name_len[i], name.ptr, name.len)) {
      return (int)i;
    }
  }
  return -1;
}

static int find_store_snap_slot(const femu_cow_btree_t *tree, femu_slice_t name) {
  for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    if (tree->snapshots[i].valid && tree->snapshots[i].name_len == name.len &&
        memcmp(tree->snapshots[i].name, name.ptr, name.len) == 0) {
      return (int)i;
    }
  }
  return -1;
}

void *femu_server_rtdb_ctx(const femu_server_t *srv) {
  for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
    if (srv->product_ops[i] == &femu_rtdb_product_ops && srv->product_ctx[i] != NULL) return srv->product_ctx[i];
  }
  return NULL;
}

void clear_fault_snapshots(femu_server_t *srv) {
  for (size_t i = 0; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
    femu_fault_destroy(srv->fault_snapshots[i]);
    srv->fault_snapshots[i] = NULL;
    femu_ps_scope_snapshot_free(srv->ps_snapshots[i]);
    srv->ps_snapshots[i] = NULL;
    femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[i]);
    srv->rtdb_snapshots[i] = NULL;
  }
}

static void save_snap_clock(femu_server_t *srv, femu_fault_plan_t *faults, femu_rc_store_t *saved[2], femu_slice_t name, femu_vclock_checkpoint_t cp,
                            femu_ps_scope_snapshot_t *ps, femu_rtdb_snapshot_t *database) {
  int idx = find_snap_clock_slot(srv, name);
  if (idx < 0) {
    size_t free_slot = srv_first_free(srv->snap_clock_valid, FEMU_BTREE_MAX_SNAPSHOTS);
    if (free_slot < FEMU_BTREE_MAX_SNAPSHOTS) idx = (int)free_slot;
  }
  if (idx >= 0) {
    femu_fault_destroy(srv->fault_snapshots[idx]);
    srv->fault_snapshots[idx] = faults;
    femu_rc_clear(srv->rc_snapshots[idx]);
    memcpy(srv->rc_snapshots[idx], saved, sizeof(srv->rc_snapshots[idx]));
    femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[idx]);
    srv->rtdb_snapshots[idx] = database;
    femu_ps_scope_snapshot_free(srv->ps_snapshots[idx]);
    srv->ps_snapshots[idx] = ps;
    srv->snap_clock_valid[idx] = true;
    srv->snap_clock_name_len[idx] = (uint8_t)name.len;
    memcpy(srv->snap_clock_name[idx], name.ptr, name.len);
    srv->snap_clocks[idx] = cp;
  }
}

/* --- HTTP/1.1 Response Helpers --- */

/* The reference's `with_cors` (control port) and the first part of `cors_headers` (data port): the loopback origin
 * the gate let through, or `*` when the request has none, credentials allowed, the method list, and `Vary: Origin`
 * when there is an origin. A page on another site never gets here: the gate refused it before any route. */
size_t with_cors_headers(femu_http_header_t out[FEMU_CORS_MAX_HEADERS], femu_slice_t origin) {
  size_t n = 0U;
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  out[n++].value = origin.len > 0U ? origin : femu_slice_from_cstr("*");
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Credentials");
  out[n++].value = femu_slice_from_cstr("true");
  out[n].name = femu_slice_from_cstr("Access-Control-Allow-Methods");
  out[n++].value = femu_slice_from_cstr("GET, POST, PUT, PATCH, DELETE, OPTIONS");
  if (origin.len > 0U) {
    out[n].name = femu_slice_from_cstr("Vary");
    out[n++].value = femu_slice_from_cstr("Origin");
  }
  return n;
}

/* The `with_cors` headers a reply on `c` carries, when the connection is answering a control-port route. */
static size_t conn_cors_headers(const femu_conn_t *c, femu_http_header_t out[FEMU_CORS_MAX_HEADERS]) {
  if (!c->cors_reply) return 0U;
  return with_cors_headers(out, femu_slice_from_bytes(c->cors_origin, c->cors_origin_len));
}

void send_http1_slice(femu_server_t *srv,
                             femu_conn_t *c,
                             uint16_t status,
                             const char *reason,
                             const char *content_type,
                             const femu_http_header_t *extra_headers,
                             size_t extra_count,
                             femu_slice_t body,
                             bool keep_alive) {
  if (srv_error_charset(c->is_control, c->cors_reply, status,
                        content_type != NULL && strcmp(content_type, "application/json") == 0))
    content_type = "application/json; charset=utf-8";
  if (c->h2_active_rest_stream != NULL) {
    queue_h2_rest_response(srv, c, c->h2_active_rest_stream, status, content_type,
                           extra_headers, extra_count, body);
    return;
  }
  femu_http_header_t merged[32];
  femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
  size_t cors_count = conn_cors_headers(c, cors);
  if (srv_headers_merge(extra_count, cors_count, sizeof(merged) / sizeof(merged[0]))) {
    for (size_t i = 0U; i < extra_count; i++) merged[i] = extra_headers[i];
    for (size_t i = 0U; i < cors_count; i++) merged[extra_count + i] = cors[i];
    extra_headers = merged;
    extra_count += cors_count;
  }
  femu_slice_t wire;
  if (femu_http1_format_response_head(&srv->scratch_arena,
                                 status,
                                 reason,
                                 content_type,
                                 extra_count > 0U ? extra_headers : NULL,
                                 extra_count,
                                 body.len,
                                 keep_alive,
                                 &wire)) {
    if (!keep_alive) c->close_after_write = true;
    femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U) : body;
    (void)femu_server_queue_response(srv, c, wire, wire_body);
  } else {
    conn_close(srv, c);
  }
}

void send_http1_json(femu_server_t *srv,
                            femu_conn_t *c,
                            uint16_t status,
                            const char *reason,
                            const char *json_cstr,
                            bool keep_alive) {
  send_http1_slice(
      srv, c, status, reason, "application/json", NULL, 0U, femu_slice_from_cstr(json_cstr), keep_alive);
}

bool femu_server_send_conn_raw(femu_server_t *srv,
                               femu_conn_t *c,
                               const uint8_t *raw_bytes,
                               size_t len,
                               bool close_after) {
  if (srv == NULL || c == NULL || !c->active) return false;
  if (close_after) c->close_after_write = true;
  bool ok = conn_queue_write(srv, c, raw_bytes, len);
  if (ok && c->active) {
    conn_flush_writes(srv, c);
  }
  return ok;
}

static const femu_http_header_t k_no_store[1] = {
      {{(const uint8_t *)"Cache-Control", 13U}, {(const uint8_t *)"no-store", 8U}}};

static void send_conn_json_with_policy(femu_server_t *srv,
                                     femu_conn_t *c,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t origin_opt,
                                     const char *json_cstr,
                                     bool keep_alive, bool no_store) {
  if (srv == NULL || c == NULL || !c->active) return;
  bool valid_origin = srv_echo_origin_ok(origin_opt.ptr, origin_opt.len);
  femu_http_header_t cors_hdrs[FEMU_CORS_MAX_HEADERS + 1U];
  size_t cors_cnt = conn_cors_headers(c, cors_hdrs);
  if (cors_cnt == 0U && valid_origin) {
    cors_hdrs[0].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
    cors_hdrs[0].value = origin_opt;
    cors_hdrs[1].name = femu_slice_from_cstr("Vary");
    cors_hdrs[1].value = femu_slice_from_cstr("Origin");
    cors_cnt = 2U;
  }
  if (no_store) cors_hdrs[cors_cnt++] = k_no_store[0];
  femu_arena_t tmp;
  if (!femu_arena_init(&tmp, strlen(json_cstr) + origin_opt.len + sizeof(c->cors_origin) + 512U)) {
    conn_close(srv, c);
    return;
  }
  femu_slice_t wire;
  femu_slice_t body_slice = femu_slice_from_cstr(json_cstr);
  if (femu_http1_format_response_head(&tmp,
                                      status,
                                      reason,
                                      "application/json",
                                      cors_cnt > 0U ? cors_hdrs : NULL,
                                      cors_cnt,
                                      body_slice.len,
                                      keep_alive,
                                      &wire)) {
    if (!keep_alive) c->close_after_write = true;
    femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U) : body_slice;
    (void)femu_server_queue_response(srv, c, wire, wire_body);
    if (c->active) conn_flush_writes(srv, c);
  } else {
    conn_close(srv, c);
  }
  femu_arena_destroy(&tmp);
}

void femu_server_send_conn_json_cors(femu_server_t *srv,
                                     femu_conn_t *c,
                                     uint16_t status,
                                     const char *reason,
                                     femu_slice_t origin_opt,
                                     const char *json_cstr,
                                     bool keep_alive) {
  send_conn_json_with_policy(srv, c, status, reason, origin_opt, json_cstr, keep_alive, false);
}

void femu_server_send_conn_diagnostic_json(femu_server_t *srv,
                                           femu_conn_t *c,
                                           uint16_t status,
                                           const char *reason,
                                           const char *json_cstr,
                                           bool keep_alive) {
  send_conn_json_with_policy(srv, c, status, reason, femu_slice_from_bytes(NULL, 0U), json_cstr, keep_alive, true);
}

void femu_server_send_conn_json(femu_server_t *srv,
                                femu_conn_t *c,
                                uint16_t status,
                                const char *reason,
                                const char *json_cstr,
                                bool keep_alive) {
  femu_server_send_conn_json_cors(
      srv, c, status, reason, femu_slice_from_bytes(NULL, 0U), json_cstr, keep_alive);
}

bool request_token_matches(const femu_server_t *srv, const femu_http1_req_t *req) {
  femu_slice_t auth;
  if (!femu_http1_get_header(req, "authorization", &auth)) {
    return false;
  }
  if (auth.len != 7U + 64U || memcmp(auth.ptr, "Bearer ", 7U) != 0) {
    return false;
  }
  return femu_ct_slice_eq(femu_slice_from_bytes(auth.ptr + 7U, 64U),
                          femu_slice_from_bytes((const uint8_t *)srv->control_token, 64U));
}

const char k_browser_token_error[] =
    "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"CONTROL_TOKEN_REQUIRED : "
    "browser requests need Authorization: Bearer <control token>\"}}";
static const char k_minimal_browser_token_error[] =
    "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : "
    "browser requests need Authorization: Bearer <control token>\"}}";

/* Reference `fireemu` browser & token admission (`loopback.rs:110-160`, `control.rs:3604-3654`):
 * `BROWSER_METADATA_HEADERS` (`origin`, `sec-fetch-site`, `sec-fetch-dest`, `referer`, `cookie`;
 * deliberately excluding `sec-fetch-mode` for Node `undici` compatibility) classify web-page
 * callers, enforce loopback `Origin`, and require `Authorization: Bearer <controlToken>` on
 * privileged mutations even when `require_control_auth == false`. */
static route_admission_t check_route_admission(femu_server_t *srv,
                                               const femu_http1_req_t *req,
                                               bool require_token_for_process,
                                               bool is_privileged) {
  femu_slice_t browser_header = femu_slice_from_bytes(NULL, 0U);
  bool from_browser = false;
  size_t origin_count = 0U;
  femu_slice_t single_origin = femu_slice_from_bytes(NULL, 0U);

  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t hn = req->headers[i].name;
    femu_slice_t hv = req->headers[i].value;
    if (hv.len == 0U) continue;
    if (hdr_name_ieq(hn, "origin")) {
      from_browser = true;
      origin_count += 1U;
      single_origin = hv;
    } else if (hdr_name_ieq(hn, "sec-fetch-site") || hdr_name_ieq(hn, "sec-fetch-dest") ||
               hdr_name_ieq(hn, "referer") || hdr_name_ieq(hn, "cookie")) {
      from_browser = true;
      browser_header = hn;
    }
  }

  bool loopback = origin_count == 1U && femu_origin_is_loopback(single_origin);
  bool token_ok = request_token_matches(srv, req);
  static const route_admission_t answers[] = {ADMIT_OK, ADMIT_UNAUTHORIZED_401, ADMIT_FORBIDDEN_ORIGIN_403,
                                              ADMIT_BROWSER_TOKEN_REQUIRED_403};
  route_admission_t result = answers[srv_admission(origin_count, loopback, require_token_for_process, token_ok,
                                                    from_browser, is_privileged)];
  if (result == ADMIT_BROWSER_TOKEN_REQUIRED_403 && !srv->browser_token_warned) {
    srv->browser_token_warned = true;
    femu_slice_t source = origin_count ? single_origin : browser_header;
    femu_diagnostic_line("CONTROL_TOKEN_REQUIRED route=%.*s %s=%.*s. Set FIREEMU_CONTROL_TOKEN and send it as "
                         "Authorization: Bearer <token> from a loopback origin.",
                         (int)(req->path_raw.len > 256U ? 256U : req->path_raw.len), (const char *)req->path_raw.ptr,
                         origin_count ? "origin" : "browser-header",
                         (int)(source.len > 128U ? 128U : source.len), (const char *)source.ptr);
  }
  return result;
}

static bool enforce_admission_with_headers(femu_server_t *srv,
                                           femu_conn_t *c,
                                           const femu_http1_req_t *req,
                                           bool require_token_for_process,
                                           bool is_privileged,
                                           const char *browser_token_error,
                                           const femu_http_header_t *headers,
                                           size_t header_count) {
  route_admission_t adm = check_route_admission(srv, req, require_token_for_process, is_privileged);
  if (adm == ADMIT_OK) return true;
  uint16_t status;
  const char *reason;
  const char *body;
  if (adm == ADMIT_FORBIDDEN_ORIGIN_403) {
    status = 403U;
    reason = "Forbidden";
    body = "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"FORBIDDEN_ORIGIN\"}}";
  } else if (adm == ADMIT_BROWSER_TOKEN_REQUIRED_403) {
    status = 403U;
    reason = "Forbidden";
    body = browser_token_error;
  } else {
    status = 401U;
    reason = "Unauthorized";
    body = "{\"error\":{\"code\":401,\"message\":\"UNAUTHENTICATED\",\"status\":\"UNAUTHENTICATED\"}}";
  }
  send_http1_slice(srv, c, status, reason, "application/json", headers, header_count,
                   femu_slice_from_cstr(body), req->keep_alive);
  return false;
}

static bool enforce_admission_or_reply(femu_server_t *srv,
                                       femu_conn_t *c,
                                       const femu_http1_req_t *req,
                                       bool require_token_for_process,
                                       bool is_privileged) {
  return enforce_admission_with_headers(srv, c, req, require_token_for_process, is_privileged, k_browser_token_error,
                                        NULL, 0U);
}

/* The reference serves Identity Toolkit, Secure Token and the Auth emulator routes on the same socket as
 * the control plane (`--http-port`), which is where `FIREBASE_AUTH_EMULATOR_HOST` clients of its
 * conformance suite connect. The data port keeps serving them too. */
bool auth_service_at(const uint8_t *buf, size_t len, size_t at) {
  static const char *const kPrefixes[] = {
      "/identitytoolkit.googleapis.com/", "/securetoken.googleapis.com/",
      "/www.googleapis.com/identitytoolkit/v3/relyingparty/", "/v2/projects/", "/admin/v2/projects/",
  };
  for (size_t i = 0U; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); i++) {
    if (srv_prefix_at(buf, len, at, (const uint8_t *)kPrefixes[i], strlen(kPrefixes[i]))) return true;
  }
  return false;
}

static void rc_stream_emit_chunk(femu_server_t *srv, femu_conn_t *c, uint64_t ver) {
  char frame[96];
  int fn = snprintf(frame, sizeof(frame), "%s{\n  \"latestTemplateVersionNumber\": \"%" PRIu64 "\"\n}\n",
                    c->rc_stream_first ? "[" : ",\r\n", ver);
  if (!srv_formatted_fits((int32_t)fn, sizeof(frame))) return;
  char chunk[128];
  int cn = snprintf(chunk, sizeof(chunk), "%x\r\n%.*s\r\n", (unsigned)fn, fn, frame);
  if (!srv_formatted_fits((int32_t)cn, sizeof(chunk))) return;
  if (femu_server_queue_response(srv, c, femu_slice_from_bytes((const uint8_t *)chunk, (size_t)cn),
                                 femu_slice_from_bytes(NULL, 0U))) {
    c->rc_stream_first = false;
    c->rc_stream_sent = ver;
  } else {
    conn_close(srv, c);
  }
}

static void rc_stream_end(femu_server_t *srv, femu_conn_t *c) {
  if (!c->active || !c->rc_stream_active) return;
  const char *tail = c->rc_stream_first ? "0\r\n\r\n" : "1\r\n]\r\n0\r\n\r\n";
  c->rc_stream_active = false;
  c->close_after_write = true;
  if (!femu_server_queue_response(srv, c, femu_slice_from_cstr(tail), femu_slice_from_bytes(NULL, 0U))) {
    conn_close(srv, c);
  }
}

static void rc_stream_abort_all(femu_server_t *srv) {
  if (srv == NULL || srv->conns == NULL) return;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *sc = &srv->conns[i];
    if (sc->active && sc->rc_stream_active) rc_stream_end(srv, sc);
  }
}

void femu_server_notify_rc_streams(femu_server_t *srv) {
  if (srv == NULL || srv->conns == NULL) return;
  femu_rc_store_t *st = femu_rc_get_store(srv, false);
  if (st == NULL) return;
  for (size_t i = 0U; i < srv->conn_high_water; i++) {
    femu_conn_t *sc = &srv->conns[i];
    if (!sc->active || !sc->rc_stream_active) continue;
    if (srv_rc_stream_stale(sc->rc_stream_gen, srv->remote_generation, st->head, sc->rc_stream_sent)) {
      rc_stream_end(srv, sc);
      continue;
    }
    while (sc->active && sc->rc_stream_active && sc->rc_stream_sent < st->head) {
      rc_stream_emit_chunk(srv, sc, sc->rc_stream_sent + 1U);
    }
  }
}

/* Draws the per-run Storage capability and installs it in App Check (reference `daemon.rs` 2832 `random_secret`,
 * `entropy.rs` `hex_128`: 16 bytes of the operating system's CSPRNG as 32 lower-case hex digits). It comes from
 * nowhere else: no configuration key and no flag names one. `false` when no entropy could be read or the value could
 * not be installed; the server then does not start. */
static bool draw_storage_capability(femu_server_t *srv) {
  static const char kHex[] = "0123456789abcdef";
  uint8_t raw[16];
  if (!femu_crypto_random_bytes(raw, sizeof(raw))) return false;
  for (size_t i = 0U; i < sizeof(raw); i++) {
    srv->storage_capability[2U * i] = kHex[raw[i] >> 4U];
    srv->storage_capability[2U * i + 1U] = kHex[raw[i] & 0x0FU];
  }
  srv->storage_capability[2U * sizeof(raw)] = '\0';
  wipe_bytes(raw, sizeof(raw));
  return femu_appcheck_set_storage_capability(srv->services.appcheck,
                                              femu_slice_from_bytes((const uint8_t *)srv->storage_capability, 32U));
}

/* Whether the configuration sets `appCheck.storageServerRequests` to `capability`. `config_json` is the `appCheck`
 * section or a document carrying it (as `femu_appcheck_configure` takes it), already validated. `false` on a
 * document that says anything else, or that cannot be read here. */
static bool config_asks_for_storage_capability(const char *config_json) {
  femu_arena_t arena;
  size_t len = strlen(config_json);
  if (!femu_arena_init(&arena, len * 16U + 65536U)) return false;
  bool asked = false;
  femu_json_val_t root;
  uint8_t *copy = (uint8_t *)femu_arena_alloc(&arena, len + 1U);
  if (copy != NULL) {
    memcpy(copy, config_json, len);
    if (femu_json_parse(femu_slice_from_bytes(copy, len), &arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *section = femu_json_object_get(&root, femu_slice_from_cstr("appCheck"));
      if (section == NULL || section->kind != FEMU_JSON_OBJECT) section = &root;
      const femu_json_val_t *mode = femu_json_object_get(section, femu_slice_from_cstr("storageServerRequests"));
      static const char k_capability[] = "capability";
      asked = mode != NULL && mode->kind == FEMU_JSON_STRING &&
              srv_bytes_eq(mode->u.str_val.ptr, mode->u.str_val.len, (const uint8_t *)k_capability, sizeof(k_capability) - 1U);
    }
  }
  femu_arena_destroy(&arena);
  return asked;
}

/* `femu_services_t.storage_bucket_project`: the session registry's owner of a bucket (NULL until a session exists:
 * every bucket is then the server's project). */
const char *server_bucket_project(const void *ctx, femu_slice_t bucket) {
  const femu_server_t *srv = (const femu_server_t *)ctx;
  return srv->sessions != NULL ? femu_sessions_project_of_bucket(srv->sessions, bucket) : NULL;
}

bool init_appcheck(femu_server_t *srv, const femu_server_config_t *cfg) {
  srv->services.appcheck = femu_appcheck_create();
  if (srv->services.appcheck == NULL) return false;
  if (!draw_storage_capability(srv)) {
    fprintf(stderr, "femu_server_init: cannot draw the Storage capability\n");
    return false;
  }
  const char *config_json = cfg->appcheck_config_json;
  char err[256] = {0};
  if (config_json != NULL &&
      !femu_appcheck_configure(srv->services.appcheck, femu_slice_from_cstr(config_json), err, sizeof(err))) {
    femu_diagnostic_line("femu_server_init: invalid appCheck configuration: %s", err);
    return false;
  }
  if (cfg->appcheck_targets != NULL) {
    const femu_profile_t *profile = &srv->services.profile;
    bool development = srv_appcheck_development(profile->kind == FEMU_PROFILE_STRICT, profile->production_exact);
    femu_appcheck_select(srv->services.appcheck, *cfg->appcheck_targets, development);
  }
  /* The reference prepares the key before publishing a daemon with explicitly enabled App Check. */
  /* femu_appcheck_key_id prepares the key, so it runs only for explicitly served App Check, as before. */
  bool served = femu_appcheck_is_served(srv->services.appcheck);
  bool implicit = femu_appcheck_is_implicit(srv->services.appcheck);
  bool has_key = !served || implicit || femu_appcheck_key_id(srv->services.appcheck) != NULL;
  if (srv_appcheck_key_missing(served, implicit, has_key)) {
    fprintf(stderr, "femu_server_init: cannot prepare the App Check signing key\n");
    return false;
  }
  /* Reference `main.rs` `child_environment` 3360-3371: the endpoint carries the capability only while Storage App
   * Check is `enforced` and server-side requests are admitted by capability. */
  bool enforced = config_json != NULL &&
                  femu_appcheck_service_mode(srv->services.appcheck, FEMU_APPCHECK_SVC_STORAGE) == FEMU_APPCHECK_MODE_ENFORCED;
  srv->storage_capability_published =
      srv_capability_published(config_json != NULL, enforced, enforced && config_asks_for_storage_capability(config_json));
  return true;
}

/* The App Check routes of the control port (reference `app_check.rs`): the exchange and the JWKS are public, the
 * debug-token management routes check the control token themselves on every method. `false` leaves the request to
 * the ordinary routing (not an App Check route, or App Check is not enabled). */
bool serve_appcheck_route(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  /* Match literal @ and %40 aliases on the raw path, as on the Auth listener. */
  bool cert = femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw));
  bool shared = femu_bearer_session_signs(&srv->services) && femu_slice_eq(req->path_raw, femu_slice_from_cstr("/v1/jwks"));
  bool appcheck = femu_appcheck_is_served(srv->services.appcheck) && femu_appcheck_is_route(req->path_raw);
  if (!cert && !shared && !appcheck) return false;
  uint16_t status = 500U;
  const char *reason = "Internal Server Error";
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  if (cert || shared) {
    const char *type = "application/json";
    if (!femu_bearer_serve_jwks(&srv->services, req, &srv->scratch_arena, &status, &reason, &type, &body)) return false;
    /* The Auth and App Check listeners share a port. Preserve both kids on the common alias. */
    if (shared && appcheck && status == 200U) {
      femu_slice_t other = {0};
      if (!femu_appcheck_handle_http1(srv->services.appcheck, req, false, femu_slice_from_cstr(srv->project_id),
                                      now, &srv->scratch_arena, &status, &reason, &other)) return false;
      if (status != 200U) body = other;
      else if (other.len > sizeof("{\"keys\":[]}") - 1U) {
        size_t prefix = sizeof("{\"keys\":[") - 1U;
        size_t len = body.len - 1U + other.len - prefix;
        uint8_t *both = femu_arena_alloc(&srv->scratch_arena, len);
        if (!both) {
          send_http1_json(srv, c, 500U, "Internal Server Error", "{}", req->keep_alive);
          return true;
        }
        memcpy(both, body.ptr, body.len - 2U);
        both[body.len - 2U] = ',';
        memcpy(both + body.len - 1U, other.ptr + prefix, other.len - prefix);
        body = femu_slice_from_bytes(both, len);
      }
    }
    femu_http_header_t cache = {femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("public, max-age=3600")};
    send_http1_slice(srv, c, status, reason, type, cert && status == 200U ? &cache : k_no_store, 1U, body, req->keep_alive);
    return true;
  }
  if (!femu_appcheck_handle_http1(srv->services.appcheck, req, request_token_matches(srv, req),
                                  femu_slice_from_cstr(srv->project_id), now, &srv->scratch_arena, &status, &reason,
                                  &body)) {
    return false;
  }
  send_http1_slice(srv, c, status, reason, "application/json; charset=utf-8", k_no_store, 1U, body, req->keep_alive);
  return true;
}

/* `GET /v1/sessions/{session}/appCheck/observations` (reference `control.rs` `app_check_observations`): the body
 * carries the stable failure reasons public responses collapse, so every method needs the control token.
 * `false` when the path is not this route. */
static bool serve_appcheck_observations(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  static const char k_prefix[] = "/v1/sessions/";
  static const char k_suffix[] = "/appCheck/observations";
  femu_slice_t p = req->path_raw;
  size_t pn = sizeof(k_prefix) - 1U, sn = sizeof(k_suffix) - 1U;
  if (!srv_affixed(p.ptr, p.len, (const uint8_t *)k_prefix, pn, (const uint8_t *)k_suffix, sn)) return false;
  uint16_t status;
  const char *reason;
  femu_slice_t body;
  bool token_ok = request_token_matches(srv, req);
  femu_slice_t session = femu_slice_from_bytes(p.ptr + pn, p.len - pn - sn);
  const char *project = token_ok && srv->sessions != NULL ? femu_sessions_project(srv->sessions, session) : NULL;
  uint8_t refusal = srv_observations_refusal(token_ok, project != NULL, srv_method_code(req->method.ptr, req->method.len),
                                             femu_appcheck_is_served(srv->services.appcheck));
  if (refusal == 1U) {
    status = 403U;
    reason = "Forbidden";
    body = femu_slice_from_cstr(
        "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : App "
        "Check observations carry privileged failure reasons and need Authorization: Bearer <control token> on every method\"}}");
  } else {
    if (refusal == 2U) {
      femu_server_route_reply_t reply = {0};
      (void)femu_control_session_not_found(srv, &reply, session);
      status = reply.status;
      reason = reply.reason;
      body = reply.body;
    } else if (refusal == 3U) {
      status = 405U;
      reason = "Method Not Allowed";
      body = femu_slice_from_cstr(
          "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED : this route is read-only\"}}");
    } else if (refusal == 4U) {
      status = 404U;
      reason = "Not Found";
      body = femu_slice_from_cstr(
          "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : App Check is not enabled in this runtime (appCheck.enabled)\"}}");
    } else if (!femu_appcheck_observations_json(srv->services.appcheck, session, femu_slice_from_cstr(project),
                                                &srv->scratch_arena, &body)) {
      femu_arena_reset_state(&srv->scratch_arena);
      status = 500U;
      reason = "Internal Server Error";
      body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    } else {
      status = 200U;
      reason = "OK";
    }
  }
  send_http1_slice(srv, c, status, reason, "application/json", k_no_store, 1U, body, req->keep_alive);
  return true;
}

/* --- Extra Routes (`femu_server.h`) ---
 * One line per file; keep each file's line apart from the others. A table ends at its `NULL`. */

static const femu_server_http1_route_fn_t k_control_http1_routes[] = {
    femu_rules_report_control_route, /* femu_rules_report.c */

    femu_control_sessions_route, /* femu_control_sessions.c */

    femu_worlds_control_route, /* femu_world_clone.c */

    femu_diag_bundle_route, /* femu_diag_bundle.c */

    NULL,
};

/* The session's JWKS, on the port Auth answers on (reference `identity_toolkit.rs` `JWKS_PATHS`): public-key
 * discovery, served to anyone, before App Check and without reading a credential (`RouteClass::Jwks`). */
static bool jwks_data_route(femu_server_t *srv,
                            const femu_http1_req_t *req,
                            bool control_token_ok,
                            femu_i128_t now,
                            femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  (void)now;
  if (!femu_bearer_serve_jwks(&srv->services, req, &srv->scratch_arena, &reply->status, &reply->reason,
                              &reply->content_type, &reply->body)) return false;
  if (reply->status == 200U && femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw))) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("public, max-age=3600")};
    reply->header_count = 1U;
  }
  return true;
}

static const femu_server_http1_route_fn_t k_data_http1_routes[] = {
    femu_rules_report_data_route, /* femu_rules_report.c */
    femu_fs_admin_data_route,     /* femu_firestore_admin.c */
    jwks_data_route,              /* femu_bearer.c */

    NULL,
};

static const femu_server_http1_route_fn_t *http1_route_table(femu_server_table_t table) {
  static const femu_server_http1_route_fn_t *const tables[] = {k_control_http1_routes, k_data_http1_routes, NULL};
  return tables[srv_route_table_slot(table == FEMU_SERVER_TABLE_CONTROL_HTTP1, table == FEMU_SERVER_TABLE_DATA_HTTP1)];
}

size_t femu_server_http1_route_count(femu_server_table_t table) {
  const femu_server_http1_route_fn_t *routes = http1_route_table(table);
  size_t n = 0U;
  while (routes != NULL && routes[n] != NULL) n++;
  return n;
}

femu_server_http1_route_fn_t femu_server_http1_route_at(femu_server_table_t table, size_t index) {
  return index < femu_server_http1_route_count(table) ? http1_route_table(table)[index] : NULL;
}

/* Offers `req` to each entry of `table`; `true` with `reply` filled when one served it. */
static bool run_http1_routes(femu_server_t *srv, femu_conn_t *client,
                             femu_server_table_t table,
                             const femu_http1_req_t *req,
                             bool control_token_ok,
                             femu_server_route_reply_t *reply) {
  size_t count = femu_server_http1_route_count(table);
  if (count == 0U) return false;
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  for (size_t i = 0U; i < count; i++) {
    memset(reply, 0, sizeof(*reply));
    reply->client = client;
    reply->status = 500U;
    reply->reason = "Internal Server Error";
    reply->content_type = "application/json";
    if (http1_route_table(table)[i](srv, req, control_token_ok, now, reply)) {
      reply->header_count = srv_clamp(reply->header_count, FEMU_SERVER_ROUTE_MAX_HEADERS);
      return true;
    }
  }
  return false;
}

/* --- Control Plane HTTP/1.1 Dispatcher (`TestWorld` parity) --- */

typedef enum {
  CONTROL_POST_ERROR_DEFAULT,
  CONTROL_POST_ERROR_OBSERVATIONS,
  CONTROL_POST_ERROR_SNAPSHOTS,
} control_post_error_t;

/* Select the browser refusal format from the same raw path spelling the control routes receive. */
static control_post_error_t control_post_error(femu_slice_t method, femu_slice_t path) {
  static const control_post_error_t errors[] = {CONTROL_POST_ERROR_DEFAULT, CONTROL_POST_ERROR_OBSERVATIONS,
                                                CONTROL_POST_ERROR_SNAPSHOTS};
  return errors[srv_control_post_error(srv_method_code(method.ptr, method.len) == SRV_POST, path.ptr, path.len)];
}

static void clock_response(femu_server_t *srv, femu_server_route_reply_t *reply, uint16_t status,
                           const char *reason, const char *json) {
  size_t n = strlen(json);
  char *dst = n <= sizeof(reply->clock_body) ? reply->clock_body : femu_arena_alloc(&srv->scratch_arena, n);
  reply->content_type = "application/json";
  if (dst == NULL) {
    reply->status = 500U;
    reply->reason = "Internal Server Error";
    reply->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return;
  }
  memcpy(dst, json, n);
  reply->body = femu_slice_from_bytes((const uint8_t *)dst, n);
  reply->status = status;
  reply->reason = reason;
}

void femu_server_clock_command(femu_server_t *srv, const femu_http1_req_t *req, femu_slice_t op,
                               femu_server_route_reply_t *reply) {
  femu_i128_t reading = os_monotonic_ns();
  /* Control requests decode JSON before method dispatch. Field lookups on a scalar or array find no keys. */
  femu_json_val_t jbody = {.kind = FEMU_JSON_OBJECT};
  bool json_bad = req->body.len != 0U && femu_json_parse(req->body, &srv->scratch_arena, &jbody) != FEMU_JSON_OK;
  const uint8_t kind = srv_clock_op(op.ptr, op.len);
  uint8_t refusal = srv_clock_refusal(json_bad, srv_method_code(req->method.ptr, req->method.len),
                                      jbody.kind == FEMU_JSON_OBJECT, kind);
  if (refusal == 1U) {
    clock_response(srv, reply, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}");
    return;
  }
  if (refusal == 2U && kind != 0U) {
    reply->headers[0] = (femu_http_header_t){femu_slice_from_cstr("Allow"), femu_slice_from_cstr("POST")};
    reply->header_count = 1U;
    clock_response(srv, reply, 405U, "Method Not Allowed", "{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}");
    return;
  }
  if (refusal == 2U) {
    clock_response(srv, reply, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
    return;
  }
  if (refusal == 3U) {
    clock_response(srv, reply, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : the body must be a JSON object\"}}");
    return;
  }
  if (refusal == 4U) {
    clock_response(srv, reply, 400U, "Bad Request",
                   "{\"error\":{\"code\":400,\"message\":\"virtual application timers are unavailable: start Node.js Functions with functions.clock.date and functions.clock.timers set to virtual\"}}");
    return;
  }
  if (jbody.kind != FEMU_JSON_OBJECT) jbody = (femu_json_val_t){.kind = FEMU_JSON_OBJECT};
  femu_vclock_t trial = srv->clock;
  femu_clock_err_t ce = FEMU_CLOCK_ERR_INVALID_INPUT;
  const bool preview = kind == 4U;
  if (kind <= 4U) {
    char detail[768];
    const char *error = femu_clock_plan(op, &jbody, preview, srv->scheduler.default_time_zone, &trial, reading, detail);
    if (error) {
      char message[832], response[2048];
      snprintf(message, sizeof(message), "INVALID_ARGUMENT : %s", error);
      femu_json_val_t value = {.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(message)};
      femu_slice_t quoted;
      if (femu_json_write(&value, &srv->scratch_arena, &quoted) != FEMU_JSON_OK) {
        clock_response(srv, reply, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
        return;
      }
      snprintf(response, sizeof(response), "{\"error\":{\"code\":400,\"message\":%.*s}}", (int)quoted.len, (const char *)quoted.ptr);
      clock_response(srv, reply, 400U, "Bad Request", response);
      return;
    }
    ce = FEMU_CLOCK_OK;
  } else if (kind == 5U) {
    ce = femu_vclock_freeze(&trial, reading);
  } else {
    const femu_json_val_t *jsync =
        femu_json_object_get(&jbody, femu_slice_from_cstr("syncToRealTime"));
    const femu_json_val_t *jab =
        femu_json_object_get(&jbody, femu_slice_from_cstr("allowBackwards"));
    uint8_t bad_arg = srv_clock_resume_refusal(jsync != NULL, jsync != NULL && jsync->kind == FEMU_JSON_BOOL,
                                               jab != NULL, jab != NULL && jab->kind == FEMU_JSON_BOOL);
    if (bad_arg != 0U) {
      clock_response(srv, reply, 400U, "Bad Request",
                      bad_arg == 1U
                          ? "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : syncToRealTime must be a boolean\"}}"
                          : "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : allowBackwards must be a boolean\"}}");
      return;
    }
    bool sync_wall = (jsync != NULL && jsync->u.bool_val);
    bool allow_bwd = (jab != NULL && jab->u.bool_val);
    femu_i128_t wall = os_realtime_ns();
    ce = femu_vclock_resume_ex(&trial, sync_wall, allow_bwd, wall, reading);
    if (ce == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS) {
      char previous[FEMU_RFC3339_MAX_BYTES], next[FEMU_RFC3339_MAX_BYTES], response[256];
      if (femu_format_control_instant(femu_vclock_sample(&trial, reading), previous) == FEMU_CLOCK_OK &&
          femu_format_control_instant(wall, next) == FEMU_CLOCK_OK) {
        snprintf(response, sizeof(response),
                 "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : clock would move backwards from %s to %s\"}}",
                 previous, next);
        clock_response(srv, reply, 400U, "Bad Request", response);
        return;
      }
    }
  }

  if (ce == FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS) {
    clock_response(srv, reply, 409U, "Conflict",
                    "{\"error\":{\"code\":409,\"status\":\"FAILED_PRECONDITION\",\"message\":\"clock would move backwards\"}}");
    return;
  }
  if (ce != FEMU_CLOCK_OK) {
    clock_response(srv, reply, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}");
    return;
  }
  char rfc[FEMU_RFC3339_MAX_BYTES];
  uint32_t fired;
  const unsigned backwards = trial.backwards_sets;
  const bool running = trial.following;
  if (preview) {
    char proposed[256];
    if (femu_format_control_instant(femu_vclock_sample(&trial, reading), rfc) != FEMU_CLOCK_OK) {
      clock_response(srv, reply, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : clock instant is outside the configured runtime range\"}}");
      return;
    }
    snprintf(proposed, sizeof(proposed), "{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s}",
             srv->clock.backwards_sets, rfc, srv->clock.following ? "true" : "false");
    clock_response(srv, reply, 200U, "OK", proposed);
    return;
  }
  bool settled;
  if (publish_clock_transition(srv, &trial, reading, rfc, &fired, &settled) != FEMU_CLOCK_OK) {
    clock_response(srv, reply, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"OUT_OF_RANGE\",\"message\":\"clock instant outside RFC 3339 years 0000-9999\"}}");
    return;
  }
  if (!settled) {
    clock_response(srv, reply, 503U, "Service Unavailable",
                   "{\"error\":{\"code\":503,\"message\":\"CLOCK_NOT_SETTLED : Python clock synchronization failed\"}}");
    return;
  }
  char body[256];
  snprintf(body, sizeof(body), "{\"backwardsSets\":%u,\"clock\":\"%s\",\"running\":%s}",
           backwards, rfc, running ? "true" : "false");
  if (srv_clock_note_due(srv->functions_clock_note_pending, kind, srv->fn_rt != NULL, srv->functions_date_virtual)) {
    srv->functions_clock_note_pending = false;
    fputs(FEMU_FUNCTIONS_CLOCK_NOTE "\n", stderr);
    fflush(stderr);
  }
  clock_response(srv, reply, 200U, "OK", body);
  return;
}

/* The shared HTTP adapter parses a nonempty body before dispatch. Form submissions are Auth-only. */
static bool reject_rest_json(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool control) {
  femu_slice_t type = {0};
  (void)femu_http1_get_header(req, "content-type", &type);
  if (!srv_rest_json_checked(req->body.len, control, rest_has_prefix(type, "application/x-www-form-urlencoded"))) {
    return false;
  }
  femu_serde_diag_t diagnostic;
  if (femu_serde_json_validate(req->body, &diagnostic)) return false;
  bool v2 = rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/v2/") ||
            rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/admin/v2/") ||
            rest_has_prefix(req->path_raw, "/v2/projects/") ||
            rest_has_prefix(req->path_raw, "/admin/v2/projects/");
  const char *body = v2 ? "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received.\",\"status\":\"INVALID_ARGUMENT\"}}"
                        : "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}";
  send_http1_slice(srv, c, 400U, "Bad Request", "application/json; charset=utf-8", NULL, 0U,
                   femu_slice_from_cstr(body), req->keep_alive);
  return true;
}

void handle_control_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool ka = req->keep_alive;
  femu_slice_t m = req->method;
  femu_slice_t p = req->path_raw;
  bool is_health = (p.len >= 8U && memcmp(p.ptr, "/health/", 8U) == 0);
  bool is_root_get = (femu_slice_eq(m, femu_slice_from_cstr("GET")) && p.len == 1U && p.ptr[0] == (uint8_t)'/');
  if (c->remote_peer && !is_root_get) {
    static const char k_remote_refusal[] =
        "{\"error\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, "
        "not the control API, rule loading, data clearing or App Check debug-token management\"}";
    c->cors_reply = true;
    c->cors_origin_len = 0U;
    send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                     femu_slice_from_cstr(k_remote_refusal), ka);
    return;
  }
  static const char k_session_prefix[] = "/v1/sessions/";
  static const char k_resources_suffix[] = "/resources";
  const size_t prefix_len = sizeof(k_session_prefix) - 1U;
  const size_t suffix_len = sizeof(k_resources_suffix) - 1U;
  bool is_resources = (p.len >= prefix_len + suffix_len && memcmp(p.ptr, k_session_prefix, prefix_len) == 0 &&
                       memcmp(p.ptr + p.len - suffix_len, k_resources_suffix, suffix_len) == 0);
  static const char assertion[] = "/resources:assertQuiescent";
  static const char missing[] = "/firestore/missingIndexes";
  bool session_path = p.len >= prefix_len && memcmp(p.ptr, k_session_prefix, prefix_len) == 0;
  bool diagnostic = (session_path &&
                     (femu_control_diagnostic_ends_with(p, "/rules/diagnostics", sizeof("/rules/diagnostics") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/diagnostics:clear", sizeof("/rules/diagnostics:clear") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/requests", sizeof("/rules/requests") - 1U) ||
                      femu_control_diagnostic_ends_with(p, "/rules/replay", sizeof("/rules/replay") - 1U))) ||
                    femu_control_function_diagnostic(p) || femu_slice_eq(p, femu_slice_from_cstr("/v1/firestore/missingIndexes")) ||
                    (session_path && (femu_control_diagnostic_ends_with(p, assertion, sizeof(assertion) - 1U) ||
                                      femu_control_diagnostic_ends_with(p, missing, sizeof(missing) - 1U)));
  static const femu_http_header_t k_no_store[] = {
      {{(const uint8_t *)"Cache-Control", 13U}, {(const uint8_t *)"no-store", 8U}}};
  if (srv->non_loopback_control_auth && !is_health && !is_root_get && !request_token_matches(srv, req)) {
    static const char k_nl_token_err[] =
        "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : network.allowNonLoopbackHosts is on, so "
        "every control request needs Authorization: Bearer <control token> (FIREEMU_CONTROL_TOKEN in a fireemu exec "
        "command)\"}}";
    send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8",
                     is_resources || diagnostic ? k_no_store : NULL, is_resources || diagnostic ? 1U : 0U,
                     femu_slice_from_cstr(k_nl_token_err), ka);
    return;
  }
  bool is_privileged = (!femu_slice_eq(m, femu_slice_from_cstr("GET")) && !is_health);

  static const char remote_publish[] = "/functions/remoteConfig:publish";
  bool remote = p.len >= sizeof(k_session_prefix) - 1U &&
                memcmp(p.ptr, k_session_prefix, sizeof(k_session_prefix) - 1U) == 0 &&
                femu_control_diagnostic_ends_with(p, remote_publish, sizeof(remote_publish) - 1U);
  if (is_resources) {
    if (!enforce_admission_with_headers(srv, c, req, srv->require_control_auth, true, k_minimal_browser_token_error,
                                        k_no_store, 1U)) return;

    /* Session names are matched as written, as on the other session control routes. */
    const uint8_t *rest = p.ptr + prefix_len;
    const uint8_t *slash = memchr(rest, '/', p.len - prefix_len);
    femu_slice_t session = femu_slice_from_bytes(rest, (size_t)(slash - rest));
    bool get_report = slash == p.ptr + p.len - suffix_len && femu_slice_eq(m, femu_slice_from_cstr("GET"));
    femu_server_route_reply_t report = {0};
    femu_control_resources(srv, &report, session, get_report);
    send_http1_slice(srv, c, report.status, report.reason, report.content_type, k_no_store, 1U, report.body, ka);
    return;
  }

  if (diagnostic) is_privileged = true;
  if (!is_privileged && !is_health) {
    /* Functions history and logs require a control token for browser callers. */
    femu_rest_path_t adm_rp;
    memset(&adm_rp, 0, sizeof(adm_rp));
    if (femu_rest_split_and_decode_path(p, &srv->scratch_arena, &adm_rp) == FEMU_WIRE_OK &&
        adm_rp.segment_count == 5U &&
        femu_slice_eq(adm_rp.segments[0], femu_slice_from_cstr("v1")) &&
        femu_slice_eq(adm_rp.segments[1], femu_slice_from_cstr("sessions")) &&
        femu_slice_eq(adm_rp.segments[2], femu_slice_from_cstr("default"))) {
      is_privileged = femu_slice_eq(adm_rp.segments[3], femu_slice_from_cstr("functions")) &&
                      (femu_slice_eq(adm_rp.segments[4], femu_slice_from_cstr("history")) ||
                       femu_slice_eq(adm_rp.segments[4], femu_slice_from_cstr("logs")));
    }
  }

  const control_post_error_t post_error = control_post_error(m, p);
  const char *browser_error = post_error == CONTROL_POST_ERROR_DEFAULT && !diagnostic
                                  ? k_browser_token_error : k_minimal_browser_token_error;
  const bool no_store = diagnostic || post_error == CONTROL_POST_ERROR_OBSERVATIONS;
  if (!enforce_admission_with_headers(srv, c, req, !is_health && !remote && srv->require_control_auth, is_privileged,
                                      browser_error, no_store ? k_no_store : NULL, (size_t)no_store)) {
    return;
  }

  if (remote && !request_token_matches(srv, req)) {
    send_http1_json(srv, c, 403U, "Forbidden",
                    "{\"error\":{\"code\":403,\"message\":\"CONTROL_TOKEN_REQUIRED : Remote Config injection requires the control capability\"}}", ka);
    return;
  }
  if (!femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      (femu_slice_eq(p, femu_slice_from_cstr("/health/live")) || femu_slice_eq(p, femu_slice_from_cstr("/health/ready")))) {
    femu_http_header_t allow = {femu_slice_from_cstr("Allow"), femu_slice_from_cstr("GET")};
    send_http1_slice(srv, c, 405U, "Method Not Allowed", "application/json", &allow, 1U,
                     femu_slice_from_cstr("{\"error\":{\"code\":405,\"message\":\"METHOD_NOT_ALLOWED\"}}"), ka);
    return;
  }
  femu_slice_t request_type = {0};
  bool json_rules = !femu_slice_eq(p, femu_slice_from_cstr("/v1/rules")) ||
                    (femu_http1_get_header(req, "content-type", &request_type) && rest_has_prefix(request_type, "application/json"));
  if (json_rules && (femu_slice_eq(m, femu_slice_from_cstr("POST")) || femu_slice_eq(m, femu_slice_from_cstr("PUT")) ||
       femu_slice_eq(m, femu_slice_from_cstr("PATCH"))) && reject_rest_json(srv, c, req, true)) return;
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/health/live"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"status\":\"ok\"}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/health/ready"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"status\":\"ready\"}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/"))) {
    send_http1_json(srv, c, 200U, "OK", "{\"emulator\":\"fireemu-fstar\",\"schemaVersion\":1}", ka);
    return;
  }
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/capabilities"))) {
    /* This build's feature flags with the reference's profile report (`control.rs`, `capabilities`). */
    femu_slice_t manifest;
    if (!femu_profile_capabilities_json(&srv->services.profile, srv->assert_bound_firestore_port, &srv->scratch_arena, &manifest)) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    send_http1_slice(srv, c, 200U, "OK", "application/json", NULL, 0U, manifest, ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) && femu_slice_eq(p, femu_slice_from_cstr("/v1/limits"))) {
    static const char limits[] =
#include "femu_control_limits.inc"
    ;
    send_http1_json(srv, c, 200U, "OK", limits, ka);
    return;
  }

  /* The asynchronous verb binds the complete raw name before ordinary session dispatch. */
  static const char await_suffix[] = ":awaitIdle";
  const size_t await_len = sizeof(await_suffix) - 1U;
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && p.len >= prefix_len + await_len &&
      memcmp(p.ptr, k_session_prefix, prefix_len) == 0 && femu_control_diagnostic_ends_with(p, await_suffix, await_len)) {
    femu_fn_await_idle(srv, c, req, femu_slice_from_bytes(p.ptr + prefix_len, p.len - prefix_len - await_len));
    return;
  }

  {
    femu_server_route_reply_t reply;
    if (run_http1_routes(srv, c, FEMU_SERVER_TABLE_CONTROL_HTTP1, req, request_token_matches(srv, req), &reply)) {
      if (diagnostic && reply.header_count < FEMU_SERVER_ROUTE_MAX_HEADERS)
        reply.headers[reply.header_count++] = k_no_store[0];
      send_http1_slice(srv, c, reply.status, reply.reason, reply.content_type,
                       reply.headers, reply.header_count, reply.body, ka);
      if (reply.notify_listeners) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  if (serve_appcheck_observations(srv, c, req)) return;

  femu_i128_t reading = os_monotonic_ns();
  /* `GET /v1/sessions/default` is answered by `femu_control_sessions_route` above. */

  /* `POST /v1/sessions/default/reset` (or `/reset`): wipes store AND named snapshots, leaves `VirtualClock` untouched */
  const bool session_reset = femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/reset"));
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      (session_reset || femu_slice_eq(p, femu_slice_from_cstr("/reset")))) {
    bool wait_for_fn = true;
    if (req->body.len > 0U) {
      femu_json_val_t jres;
      if (femu_json_parse(req->body, &srv->scratch_arena, &jres) == FEMU_JSON_OK &&
          jres.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jw =
            femu_json_object_get(&jres, femu_slice_from_cstr("waitForFunctions"));
        if (jw && jw->kind == FEMU_JSON_BOOL) wait_for_fn = jw->u.bool_val;
      }
    }
    /* Prepare fallible store replacements and App Check epochs before resetting any live state. The server
     * publishes its drafted Firestore tree only after the services commit their prepared state. */
    /* The named sessions keep their documents (`Scope::AllExcept`): staged before anything changes. */
    femu_cow_btree_t fs_next;
    femu_btree_init(&fs_next);
    femu_rc_store_t *initial[2] = {0};
    if (!femu_rc_copy(initial, srv->remote_initial) ||
        !femu_session_scope_carry_named(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_next) ||
        !femu_services_reset_all(&srv->services)) {
      femu_rc_clear(initial);
      femu_btree_destroy(&fs_next);
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    femu_sessions_clear_plan(srv->sessions, femu_slice_from_cstr("default"));
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (srv->store.snapshots[i].valid) {
        femu_slice_t sname = femu_slice_from_bytes(
            (const uint8_t *)srv->store.snapshots[i].name, srv->store.snapshots[i].name_len);
        (void)femu_btree_delete_checkpoint(&srv->store, sname);
      }
      srv->snap_clock_valid[i] = false;
    }
    (void)femu_btree_reset_state(&srv->store);
    femu_btree_adopt_fork(&srv->store, &fs_next);
    clear_fault_snapshots(srv);
    femu_rc_destroy(srv);
    memcpy(srv->remote_config, initial, sizeof initial);
    srv->remote_generation++;
    rc_stream_abort_all(srv);
    femu_ps_port_reset_scope(srv, NULL);
    for (size_t i = 0U; i < FEMU_SERVER_MAX_PRODUCT_PORTS; i++) {
      if (srv->product_ops[i] == &femu_rtdb_product_ops)
        femu_rtdb_server_reset_scope(srv->product_ctx[i], femu_slice_from_bytes(NULL, 0U), false);
    }
    abort_active_h2_bidi_streams(srv, c, NULL, NULL, false);
    femu_timer_queue_init(&srv->timers);
    if (srv->fn_rt != NULL &&
        !femu_fn_runtime_reset_epoch_and_respawn(srv->fn_rt, true, wait_for_fn)) {
      send_http1_json(
          srv,
          c,
          503U,
          "Service Unavailable",
          "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions worker failed to restart\"}}",
          ka);
      return;
    }
    if (session_reset) {
      /* The reference daemon installs two hooks, for Pub/Sub with Functions and for Remote Config.
       * Server initialization restricts the project ID to lowercase letters, digits and hyphens. */
      char response[128U + sizeof(srv->project_id)];
      snprintf(response, sizeof(response), "{\"hooks\":2,\"project\":\"%s\",\"reset\":true,\"scope\":\"default\",\"session\":\"default\"}",
               srv->project_id);
      send_http1_json(srv, c, 200U, "OK", response, ka);
      return;
    }
    femu_i128_t now = femu_vclock_sample(&srv->clock, reading);
    char rfc[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(now, false, rfc, NULL) != FEMU_CLOCK_OK) {
      strcpy(rfc, "out-of-range");
    }
    char body[192];
    snprintf(body, sizeof(body), "{\"reset\":true,\"clock\":\"%s\",\"epoch\":%" PRIu64 "}",
             rfc, srv->store.epoch);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `GET /v1/sessions/default/snapshots` */
  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/snapshots"))) {
    size_t retained = 0U;
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      if (srv->store.snapshots[i].valid) retained++;
    }
    char body[256U + FEMU_BTREE_MAX_SNAPSHOTS * (FEMU_BTREE_MAX_SNAP_NAME_LEN + FEMU_RFC3339_MAX_BYTES + 32U)];
    size_t used = (size_t)snprintf(body, sizeof(body),
        "{\"session\":\"default\",\"retained\":%zu,\"limit\":%u,\"remaining\":%zu,\"snapshots\":[",
        retained, (unsigned)FEMU_BTREE_MAX_SNAPSHOTS, (size_t)FEMU_BTREE_MAX_SNAPSHOTS - retained);
    const char *sep = "";
    for (size_t i = 0U; i < FEMU_BTREE_MAX_SNAPSHOTS; i++) {
      const femu_btree_snapshot_t *snap = &srv->store.snapshots[i];
      if (!snap->valid) continue;
      /* Checkpoint names are bounded JSON-safe ASCII and may fill the entire slot. */
      int slot = find_snap_clock_slot(srv, femu_slice_from_bytes((const uint8_t *)snap->name, snap->name_len));
      char rfc[FEMU_RFC3339_MAX_BYTES];
      if (slot < 0 || femu_format_rfc3339(srv->snap_clocks[slot].instant, false, rfc, NULL) != FEMU_CLOCK_OK)
        rfc[0] = 0;
      used += (size_t)snprintf(body + used, sizeof(body) - used, "%s{\"name\":\"%.*s\",\"clock\":\"%s\"}",
                               sep, (int)snap->name_len, snap->name, rfc);
      sep = ",";
    }
    memcpy(body + used, "]}", 3U);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `POST /v1/sessions/default/snapshots` (`{"name":"..."}`) */
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/snapshots"))) {
    femu_json_val_t jroot;
    if (femu_json_parse(req->body, &srv->scratch_arena, &jroot) != FEMU_JSON_OK ||
        jroot.kind != FEMU_JSON_OBJECT) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required\"}}", ka);
      return;
    }
    const femu_json_val_t *jname = femu_json_object_get(&jroot, femu_slice_from_cstr("name"));
    if (jname == NULL || jname->kind != FEMU_JSON_STRING) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : name ([A-Za-z0-9._-], at most 64 characters) is required\"}}", ka);
      return;
    }
    const femu_json_val_t *jallow_nq =
        femu_json_object_get(&jroot, femu_slice_from_cstr("allowNonQuiescent"));
    bool allow_nq = (jallow_nq != NULL && jallow_nq->kind == FEMU_JSON_BOOL && jallow_nq->u.bool_val);
    if (srv->fn_rt != NULL && !allow_nq && !femu_fn_runtime_is_quiescent(srv->fn_rt, true)) {
      send_http1_json(
          srv,
          c,
          409U,
          "Conflict",
          "{\"error\":{\"code\":409,\"status\":\"FAILED_PRECONDITION\","
          "\"message\":\"Cannot create snapshot while Functions runtime is non-quiescent (awaitIdle first or pass allowNonQuiescent:true)\"}}",
          ka);
      return;
    }
    femu_vclock_checkpoint_t cp = femu_vclock_capture(&srv->clock, reading);
    char rfc[FEMU_RFC3339_MAX_BYTES];
    /* The snapshot label is empty outside RFC 3339. Preserve the full instant in the checkpoint. */
    if (femu_format_rfc3339(cp.instant, false, rfc, NULL) != FEMU_CLOCK_OK) rfc[0] = 0;
    femu_store_err_t se = femu_btree_check_checkpoint(&srv->store, jname->u.str_val);
    if (se == FEMU_STORE_ERR_INVALID_SNAPSHOT_NAME) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"snapshot name must be 1-64 characters from [A-Za-z0-9._-]\"}}", ka);
      return;
    }
    if (se == FEMU_STORE_ERR_SNAPSHOT_LIMIT) {
      send_http1_json(srv, c, 429U, "Too Many Requests",
                      "{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"snapshot limit reached for this session. Please delete an existing snapshot first.\"}}", ka);
      return;
    }
    if (se != FEMU_STORE_OK) {
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    femu_rc_store_t *saved[2] = {0};
    femu_fault_plan_t *faults = NULL;
    femu_ps_service_t *pub = femu_ps_port_service(srv);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    femu_ps_scope_snapshot_t *ps = pub ? femu_ps_registry_capture_scope(pub->reg, femu_session_default_owns, &srv->services, &err) : NULL;
    femu_ps_error_reset(&err);
    void *db = femu_server_rtdb_ctx(srv);
    femu_rtdb_snapshot_t *database = db ? femu_rtdb_server_snapshot_capture(db, NULL) : NULL;
    femu_cow_btree_t fs_view;
    bool staged = femu_session_scope_stage_default(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_view);
    if (!staged || (pub && !ps) || (db && !database) ||
        !femu_fault_clone(femu_fault_lookup(srv->sessions, femu_slice_from_cstr(srv->project_id)), &faults) ||
        !femu_rc_save(saved, srv) ||
        femu_services_checkpoint(&srv->services, jname->u.str_val) != FEMU_STORE_OK) {
      femu_btree_destroy(&fs_view);
      femu_fault_destroy(faults);
      femu_ps_scope_snapshot_free(ps);
      femu_rtdb_snapshot_destroy(database);
      femu_rc_clear(saved);
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    (void)femu_btree_checkpoint_view(&srv->store, jname->u.str_val, &fs_view);
    femu_btree_destroy(&fs_view);
    save_snap_clock(srv, faults, saved, jname->u.str_val, cp, ps, database);
    char body[256];
    snprintf(body, sizeof(body), "{\"name\":\"%.*s\",\"clock\":\"%s\"}",
             (int)jname->u.str_val.len, (const char *)jname->u.str_val.ptr, rfc);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  /* `POST /v1/sessions/default/snapshots/{name}:restore` or `DELETE .../snapshots/{name}` */
  static const char kSnapPrefix[] = "/v1/sessions/default/snapshots/";
  size_t sp_len = sizeof(kSnapPrefix) - 1U;
  if (p.len > sp_len && memcmp(p.ptr, kSnapPrefix, sp_len) == 0) {
    femu_rest_path_t rpath;
    if (femu_rest_split_and_decode_path(p, &srv->scratch_arena, &rpath) != FEMU_WIRE_OK ||
        rpath.segment_count != 5U) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
      return;
    }
    femu_slice_t sname = rpath.segments[4];
    if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
        femu_slice_eq(rpath.custom_method, femu_slice_from_cstr("restore"))) {
      if (!femu_btree_is_valid_snap_name(sname.ptr, sname.len)) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return;
      }
      /* Validate BOTH store slot and clock slot + clock dry-run BEFORE mutating `store` */
      int sidx = find_store_snap_slot(&srv->store, sname);
      int cidx = find_snap_clock_slot(srv, sname);
      if (sidx < 0 || cidx < 0) {
        char message[160];
        /* The validated snapshot alphabet contains no JSON metacharacters. */
        (void)snprintf(message, sizeof(message), "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no snapshot \\\"%.*s\\\"\"}}",
                       (int)sname.len, (const char *)sname.ptr);
        send_http1_json(srv, c, 404U, "Not Found", message, ka);
        return;
      }
      femu_vclock_t next_clock = srv->clock;
      if (femu_vclock_restore_session_time(&next_clock, srv->snap_clocks[cidx], reading) !=
          FEMU_CLOCK_OK) {
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      femu_restore_clock_t restore_clock = {femu_vclock_sample(&srv->clock, reading), srv->snap_clocks[cidx].instant, NULL};
      bool wait_for_fn = true;
      uint32_t restart_assertion = 0U;
      femu_json_val_t jrb;
      if (req->body.len && femu_json_parse(req->body, &srv->scratch_arena, &jrb) == FEMU_JSON_OK &&
          jrb.kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jw = femu_json_object_get(&jrb, femu_slice_from_cstr("waitForFunctions"));
        wait_for_fn = !jw || jw->kind != FEMU_JSON_BOOL || jw->u.bool_val;
        const femu_json_val_t *rotate = femu_json_object_get(&jrb, femu_slice_from_cstr("rotateAssertionToken"));
        restart_assertion = femu_fs_assertion_restart(rotate && rotate->kind == FEMU_JSON_BOOL && rotate->u.bool_val,
                                                      srv->world_parent != NULL, srv->bound_firestore_port != 0U,
                                                      srv->services.profile.production_exact, request_token_matches(srv, req),
                                                      srv->assert_bound_firestore_port != 0U);
      }
      bool rotate_assertion = restart_assertion == 2U;
      char next_token[65];
      if (rotate_assertion && !fill_random_token_hex(next_token)) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      /* The services go first: their restore can fail (their checkpoint is missing, or memory runs out while Auth
       * stages the store that replaces the project's) and then has changed nothing. The server's own store is
       * restored only after it, from a checkpoint and a name already found valid above, which cannot fail; so a
       * restore is whole or did not happen. */
      /* The named sessions keep their documents as they are now (`Scope::AllExcept`), staged first. */
      femu_cow_btree_t fs_next;
      restore_clock.staged = &fs_next;
      bool fs_staged = femu_session_scope_stage_tree(&srv->store, &sname, &fs_next);
      if (fs_staged && !femu_session_scope_carry_named(&srv->services, FEMU_SESSION_TREE_FIRESTORE, &srv->store, &fs_next)) {
        femu_btree_destroy(&fs_next);
        fs_staged = false;
      }
      femu_rc_store_t *rc_next[2] = {0};
      femu_fault_plan_t *faults = NULL;
      femu_ps_service_t *pub = femu_ps_port_service(srv);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      femu_ps_scope_restore_t *ps = pub && srv->ps_snapshots[cidx] ?
          femu_ps_registry_prepare_scope_restore(pub->reg, srv->ps_snapshots[cidx], femu_session_default_owns, &srv->services, &err) : NULL;
      femu_ps_error_reset(&err);
      /* The Realtime Database allocates here, so its commit below cannot fail after the other products changed. */
      void *database = femu_server_rtdb_ctx(srv);
      bool rtdb_ready = femu_rtdb_server_snapshot_reserve(database, srv->rtdb_snapshots[cidx], NULL);
      if ((srv->ps_snapshots[cidx] && !ps) || !rtdb_ready || !fs_staged || !femu_fault_clone(srv->fault_snapshots[cidx], &faults) || !femu_rc_copy(rc_next, srv->rc_snapshots[cidx]) ||
          femu_services_restore(&srv->services, sname, &restore_clock) != FEMU_STORE_OK) {
        femu_fault_destroy(faults);
        femu_ps_scope_restore_free(ps);
        femu_rc_clear(rc_next);
        if (fs_staged) femu_btree_destroy(&fs_next);
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
        return;
      }
      /* Cannot fail: `sidx` found this checkpoint under a valid name, and a restore only swaps the root. */
      if (ps) femu_ps_scope_restore_commit(ps);
      femu_rc_clear(srv->remote_config);
      femu_fault_replace(srv->sessions, femu_slice_from_cstr("default"), faults);
      memcpy(srv->remote_config, rc_next, sizeof(rc_next));
      srv->remote_generation++;
      rc_stream_abort_all(srv);
      (void)femu_btree_restore(&srv->store, sname);
      femu_btree_adopt_fork(&srv->store, &fs_next);
      bool rtdb_restored = srv->rtdb_snapshots[cidx] == NULL ||
                           femu_rtdb_server_snapshot_restore(database, srv->rtdb_snapshots[cidx], NULL);
      /* Flushing a Listen stream can rewind the request arena. Keep the validated name in this frame. */
      femu_restore_name_t restored_name = femu_restore_save_name(sname);
      warn_listener_rewind(srv, restore_clock.current, restore_clock.restored);
      abort_active_h2_bidi_streams(srv, c, NULL, NULL, false);
      srv->clock = next_clock;
      femu_ps_port_clock_changed(srv);
      femu_i128_t now = femu_vclock_sample(&srv->clock, reading);
      (void)femu_timer_queue_run_due(&srv->timers, now, FEMU_TIMER_DEFAULT_BUDGET, on_timer_fired, srv, NULL);
      if (!rtdb_restored) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"Realtime Database restore failed\"}}", ka);
        return;
      }
      if (srv->fn_rt != NULL &&
          !femu_fn_runtime_reset_epoch_and_respawn(srv->fn_rt, false, femu_fs_assertion_wait(wait_for_fn, restart_assertion != 0U))) {
        wipe_bytes(next_token, sizeof(next_token));
        send_http1_json(
            srv,
            c,
            503U,
            "Service Unavailable",
            "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions worker failed to restart\"}}",
            ka);
        return;
      }
      char credential[96] = "";
      if (restart_assertion != 0U) {
        /* The worker hello can pump the data port. Expire only stale assertion reads/sessions after restart. */
        ++srv->assertion_generation;
        abort_active_h2_bidi_streams(srv, c, NULL, NULL, true);
      }
      if (rotate_assertion) {
        memcpy(srv->assertion_token, next_token, sizeof(next_token));
        snprintf(credential, sizeof(credential), ",\"assertionToken\":\"%s\"", srv->assertion_token);
      }
      wipe_bytes(next_token, sizeof(next_token));
      char rfc[FEMU_RFC3339_MAX_BYTES];
      (void)femu_format_rfc3339(now, false, rfc, NULL);
      char body[384];
      snprintf(body, sizeof(body), "{\"clock\":\"%s\",\"name\":\"%.*s\",\"restored\":true,\"session\":\"default\"%s}",
               rfc, restored_name.length, restored_name.bytes, credential);
      wipe_bytes(credential, sizeof(credential));
      send_http1_slice(srv, c, 200U, "OK", "application/json", k_no_store, (size_t)rotate_assertion,
                       femu_slice_from_cstr(body), ka);
      wipe_bytes(body, sizeof(body));
      return;
    }
    if (femu_slice_eq(m, femu_slice_from_cstr("DELETE")) && rpath.custom_method.len == 0U) {
      int cidx = find_snap_clock_slot(srv, sname);
      femu_store_err_t se = femu_btree_delete_checkpoint(&srv->store, sname);
      if (se == FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND) {
        send_http1_json(srv, c, 404U, "Not Found",
                        "{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\"}}", ka);
        return;
      }
      if (se != FEMU_STORE_OK) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
        return;
      }
      if (cidx >= 0) {
        femu_fault_destroy(srv->fault_snapshots[cidx]);
        srv->fault_snapshots[cidx] = NULL;
        femu_rc_clear(srv->rc_snapshots[cidx]);
        femu_ps_scope_snapshot_free(srv->ps_snapshots[cidx]);
        srv->ps_snapshots[cidx] = NULL;
        femu_rtdb_snapshot_destroy(srv->rtdb_snapshots[cidx]);
        srv->rtdb_snapshots[cidx] = NULL;
        srv->snap_clock_valid[cidx] = false;
      }
      (void)femu_services_delete_checkpoint(&srv->services, sname);
      send_http1_json(srv, c, 200U, "OK", "{\"deleted\":true}", ka);
      return;
    }
  }

  /* The project spelling and the default session spelling feed the same Functions publisher. */
  static const char project_prefix[] = "/v1/projects/";
  static const char topic_suffix[] = ":publish";
  static const char topic_path[] = "/topics/";
  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) && p.len >= sizeof(project_prefix) - 1U + sizeof(topic_suffix) - 1U &&
      memcmp(p.ptr, project_prefix, sizeof(project_prefix) - 1U) == 0 &&
      femu_control_diagnostic_ends_with(p, topic_suffix, sizeof(topic_suffix) - 1U)) {
    const uint8_t *project = p.ptr + sizeof(project_prefix) - 1U;
    const uint8_t *end = p.ptr + p.len - (sizeof(topic_suffix) - 1U);
    const uint8_t *slash = memchr(project, '/', (size_t)(end - project));
    if (slash == NULL || (size_t)(end - slash) <= sizeof(topic_path) - 1U ||
        memcmp(slash, topic_path, sizeof(topic_path) - 1U) != 0 ||
        memchr(slash + sizeof(topic_path) - 1U, '/', (size_t)(end - slash) - (sizeof(topic_path) - 1U)) != NULL) {
      send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
      return;
    }
    if (srv->fn_rt == NULL) {
      send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : no functions runtime is configured\"}}", ka);
      return;
    }
    if (!femu_slice_eq(femu_slice_from_bytes(project, (size_t)(slash - project)), femu_slice_from_cstr(srv->project_id))) {
      char message[256];
      snprintf(message, sizeof(message), "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND : this runtime serves project %s\"}}", srv->project_id);
      send_http1_json(srv, c, 404U, "Not Found", message, ka);
      return;
    }
    static const char prefix[] = "/v1/sessions/default/pubsub";
    size_t tail = (size_t)(p.ptr + p.len - slash);
    uint8_t *path = femu_arena_alloc(&srv->scratch_arena, sizeof(prefix) - 1U + tail);
    if (path == NULL) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}", ka);
      return;
    }
    memcpy(path, prefix, sizeof(prefix) - 1U);
    memcpy(path + sizeof(prefix) - 1U, slash, tail);
    femu_http1_req_t alias = *req;
    alias.path_raw = femu_slice_from_bytes(path, sizeof(prefix) - 1U + tail);
    if (femu_fn_runtime_handle_control_http1(srv->fn_rt, c, &alias)) return;
  }

  if (femu_fn_runtime_handle_control_http1(srv->fn_rt, c, req)) {
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/firestore/listen:expire"))) {
    if (req->body.len > 0U) {
      femu_json_val_t parsed;
      if (femu_json_parse(req->body, &srv->scratch_arena, &parsed) != FEMU_JSON_OK) {
        send_http1_json(srv, c, 400U, "Bad Request",
                        "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}", ka);
        return;
      }
    }
    if (srv->firestore_listen_fd < 0 || srv->services.rules_disabled) {
      send_http1_json(
          srv, c, 409U, "Conflict",
          "{\"error\":{\"code\":409,\"message\":\"FAILED_PRECONDITION : no Firestore Security Rules enforcer runs (rules.executionMode is disabled or Firestore is not selected), so no end-user Listen stream is held\"}}",
          ka);
      return;
    }
    size_t expired =
        expire_h2_listen_streams(srv, true, femu_vclock_sample(&srv->clock, os_monotonic_ns()), c);
    char body[64];
    snprintf(body, sizeof(body), "{\"expired\":%zu}", expired);
    send_http1_json(srv, c, 200U, "OK", body, ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("POST")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/sessions/default/clock:runDue"))) {
    send_http1_json(srv, c, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"message\":\"virtual application timers are unavailable: start Node.js Functions with functions.clock.date and functions.clock.timers set to virtual\"}}", ka);
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("PUT")) &&
      femu_slice_eq(p, femu_slice_from_cstr("/v1/rules"))) {
    femu_json_val_t object;
    const femu_json_val_t *source = femu_json_parse(req->body, &srv->scratch_arena, &object) == FEMU_JSON_OK
        ? femu_json_object_get(&object, femu_slice_from_cstr("source")) : NULL;
    if (json_rules && (source == NULL || source->kind != FEMU_JSON_STRING)) {
      send_http1_json(srv, c, 400U, "Bad Request", "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}", ka);
      return;
    }
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_services_handle_put_rules(
        &srv->services, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    /* Reference `control.rs` 1125: a loaded ruleset answers `{"loaded":true}`. */
    if (st_code == 200U) rbody = femu_slice_from_cstr("{\"loaded\":true}");
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    if (st_code == 200U) {
      notify_active_h2_listen_streams(srv, c);
    }
    return;
  }

  if (femu_slice_eq(m, femu_slice_from_cstr("GET")) && femu_slice_eq(p, femu_slice_from_cstr("/v1/rules"))) {
    /* Reference `control.rs` 1110: `{"loaded": r.is_loaded(), "source": r.source}`, the source null while none is
     * loaded. */
    const femu_services_t *svc = &srv->services;
    bool loaded = svc->active_rules != NULL && svc->active_rules_source != NULL;
    femu_slice_t source = femu_slice_from_cstr("null");
    femu_json_val_t text;
    memset(&text, 0, sizeof(text));
    text.kind = FEMU_JSON_STRING;
    if (loaded) {
      text.u.str_val = femu_slice_from_bytes((const uint8_t *)svc->active_rules_source, svc->active_rules_source_len);
    }
    size_t cap = 0U;
    uint8_t *out = NULL;
    if (!loaded || femu_json_write(&text, &srv->scratch_arena, &source) == FEMU_JSON_OK) {
      cap = source.len + 48U;
      out = (uint8_t *)femu_arena_alloc(&srv->scratch_arena, cap);
    }
    if (out == NULL) {
      send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    static const char k_head_loaded[] = "{\"loaded\":true,\"source\":";
    static const char k_head_none[] = "{\"loaded\":false,\"source\":";
    const char *head = loaded ? k_head_loaded : k_head_none;
    size_t head_len = strlen(head);
    memcpy(out, head, head_len);
    memcpy(out + head_len, source.ptr, source.len);
    out[head_len + source.len] = (uint8_t)'}';
    send_http1_slice(srv, c, 200U, "OK", "application/json", NULL, 0U,
                     femu_slice_from_bytes(out, head_len + source.len + 1U), ka);
    return;
  }

  if (femu_slice_eq(p, femu_slice_from_cstr("/v1/storage/rules")) &&
      (femu_slice_eq(m, femu_slice_from_cstr("GET")) || femu_slice_eq(m, femu_slice_from_cstr("PUT")) ||
       femu_slice_eq(m, femu_slice_from_cstr("DELETE")))) {
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_storage_handle_rules_route(
        &srv->services, m, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    return;
  }

  send_http1_json(srv, c, 404U, "Not Found", "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}", ka);
}

/* --- Firestore Port HTTP/1.1 REST Dispatcher --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t keys[64];
  size_t count;
  bool oom;
} clear_batch_ctx_t;

static bool collect_clear_keys_cb(femu_slice_t key, femu_slice_t val, void *user_ctx) {
  (void)val;
  clear_batch_ctx_t *ctx = (clear_batch_ctx_t *)user_ctx;
  if (srv_clear_batch_full(ctx->count)) return false;
  uint8_t *kcopy = (uint8_t *)femu_arena_alloc(ctx->arena, key.len > 0U ? key.len : 1U);
  if (kcopy == NULL) {
    ctx->oom = true;
    return false;
  }
  if (key.len > 0U) memcpy(kcopy, key.ptr, key.len);
  ctx->keys[ctx->count++] = femu_slice_from_bytes(kcopy, key.len);
  return !srv_clear_batch_full(ctx->count);
}

static bool clear_scoped_documents(femu_server_t *srv, femu_conn_t *c, femu_slice_t proj, femu_slice_t db) {
  char pfx[256];
  char pfx_end[256];
  int n = snprintf(pfx, sizeof(pfx), "projects/%.*s/databases/%.*s/documents/",
                   (int)proj.len, (const char *)proj.ptr, (int)db.len, (const char *)db.ptr);
  if (!srv_formatted_fits((int32_t)n, sizeof(pfx))) return false;
  memcpy(pfx_end, pfx, (size_t)n + 1U);
  pfx_end[n - 1] = '0'; /* `'/' + 1 == '0'` (`0x2F -> 0x30`) */

  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)pfx, (size_t)n)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)pfx_end, (size_t)n)};

  /* The parsed identifiers use the scratch arena. Keep views into the stack prefix across the resets. */
  const uint8_t *project_start = lo.key.ptr + sizeof("projects/") - 1U;
  const uint8_t *database_start = project_start + proj.len + sizeof("/databases/") - 1U;
  femu_slice_t project = femu_slice_from_bytes(project_start, proj.len);
  femu_slice_t database = femu_slice_from_bytes(database_start, db.len);

  /* Stage all deletions on an isolated CoW fork so partial OOM leaves live store untouched! */
  femu_cow_btree_t wiped;
  femu_btree_fork_view(&srv->store, &wiped);
  for (;;) {
    femu_arena_reset_state(&srv->scratch_arena);
    clear_batch_ctx_t batch;
    memset(&batch, 0, sizeof(batch));
    batch.arena = &srv->scratch_arena;
    (void)femu_btree_range_scan(&wiped, lo, hi, false, 0U, 64U, collect_clear_keys_cb, &batch);
    if (batch.oom) {
      femu_btree_destroy(&wiped);
      return false;
    }
    if (batch.count == 0U) break;
    for (size_t i = 0U; i < batch.count; i++) {
      if (femu_btree_remove(&wiped, batch.keys[i], NULL) != FEMU_STORE_OK) {
        femu_btree_destroy(&wiped);
        return false;
      }
    }
  }
  femu_btree_adopt_fork(&srv->store, &wiped);
  femu_fs_timeline_reset_database(&srv->services, project, database, true);
  abort_active_h2_bidi_streams(srv, c, &project, &database, false);
  return true;
}

static bool refuse_remote_firestore_change(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  if (!c->remote_peer) return false;
  send_http1_json(srv, c, 403U, "Forbidden",
                  "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not rule loading or data clearing\"}}",
                  req->keep_alive);
  return true;
}

static bool is_privileged_data_route(const femu_http1_req_t *req,
                                     femu_wire_err_t pe,
                                     const femu_rest_path_t *rp) {
  static const char k_rules[] = "securityRules", k_emulator[] = "emulator";
  bool shared = is_shared_gcs_route(req);
  bool parsed = !shared && pe == FEMU_WIRE_OK;
  /* Match ALL `/emulator/...` routes on decoded `rp->segments` (identical to `femu_auth_dispatch_http1`
   * and `clear_scoped_documents`), preventing percent-encoded bypasses such as `/%65mulator/v1/projects/...`! */
  return srv_privileged_route(
      shared, parsed,
      parsed && srv_bytes_eq(rp->custom_method.ptr, rp->custom_method.len, (const uint8_t *)k_rules, sizeof(k_rules) - 1U),
      parsed && rp->segment_count >= 1U &&
          srv_bytes_eq(rp->segments[0].ptr, rp->segments[0].len, (const uint8_t *)k_emulator, sizeof(k_emulator) - 1U),
      /* Every Admin route of Identity Toolkit (`femu_auth_is_admin_route`): the owner credential's. */
      parsed && femu_auth_is_admin_route(rp));
}

/* The request's `Origin` as the reference classifies it (`loopback.rs`, `parse_origin_headers`): forbidden when there is
 * more than one, or one that is not a loopback origin (`null` and an empty value included). Otherwise `*origin` is the
 * one loopback origin, or empty when there is none. */
bool origin_forbidden(const femu_http1_req_t *req, femu_slice_t *origin, bool product, bool storage_port) {
  size_t count = 0U;
  *origin = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!hdr_name_ieq(req->headers[i].name, "origin")) continue;
    count += 1U;
    *origin = req->headers[i].value;
  }
  if (count == 0U && product) {
    femu_slice_t path = req->path_raw;
    bool document = femu_slice_eq(path, femu_slice_from_cstr("/emulator/action")) ||
                    femu_slice_eq(path, femu_slice_from_cstr("/emulator/auth/handler"));
    bool object = false;
    static const char *const prefixes[] = {"/v0/b/", "/b/", "/storage/v1/b/", "/download/storage/v1/b/"};
    size_t prefix = 0U;
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
      if (rest_has_prefix(path, prefixes[i])) {
        prefix = strlen(prefixes[i]);
        break;
      }
    }
    if (prefix) {
      size_t end;
      object = femu_storage_bucket_path(path.ptr, prefix, path.len, &end) == 2U && path.len - end > 3U;
    } else if (storage_port && path.len > 1U && path.ptr[0] == '/') {
      size_t end = femu_svc_find(path.ptr, 1U, path.len, '/');
      object = end > 1U && path.len - end > 1U;
    }
    return femu_product_origin_forbidden(req, document, object);
  }
  return femu_pp_origin_refused(count, count == 1U && femu_origin_is_loopback(*origin));
}

/* The Referer fallback applies only to local emulator wipes, never to control endpoints. */
static bool local_wipe_source(const femu_http1_req_t *req, femu_slice_t *out_origin) {
  femu_slice_t origin, ref = {0};
  if (out_origin) *out_origin = femu_slice_from_bytes(NULL, 0U);
  if (origin_forbidden(req, &origin, false, false)) return false;
  if (origin.len) {
    if (out_origin) *out_origin = origin;
    return true;
  }
  size_t refs = 0;
  bool site = false;
  for (size_t i = 0; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "sec-fetch-site")) {
      site = true;
    }
    if (hdr_name_ieq(req->headers[i].name, "referer")) {
      ref = req->headers[i].value;
      refs++;
    }
  }
  if (site || refs != 1U || !ref.len) return false;
  ref.len = srv_referer_end(ref.ptr, ref.len);
  return femu_origin_is_loopback(ref) && srv_referer_host(ref.ptr, ref.len);
}

/* What the data port exposes to a page (reference `cors_headers`: the WebChannel session headers and `content-type`),
 * with the headers the Storage SDKs read from the `/v0` routes this port also serves. */
const char kDataPortExposedHeaders[] =
    "x-http-session-id, x-http-initial-response, content-type, Location, Range, X-Goog-Upload-URL, "
    "X-Goog-Upload-Status, X-Goog-Upload-Chunk-Granularity, X-Goog-Upload-Size-Received, X-Goog-Upload-Control-URL";

/* A browser preflight, answered before the route (reference `server.rs` OPTIONS and `serve.rs` `preflight`): 204 with
 * the CORS headers, the requested headers echoed as sent (or the three the SDKs send), cached for an hour. The data
 * port's `cors_headers` also names the exposed headers. */
void send_cors_preflight(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool data_port) {
  femu_http_header_t h[FEMU_CORS_MAX_HEADERS + 3U];
  size_t n = with_cors_headers(h, request_origin(req));
  c->cors_reply = false; /* This preflight already supplies the complete CORS header set. */
  if (data_port) {
    h[n].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    h[n++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
  }
  femu_slice_t requested = femu_slice_from_cstr("authorization, content-type, x-firebase-appcheck");
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "access-control-request-headers")) {
      requested = req->headers[i].value;
      break;
    }
  }
  h[n].name = femu_slice_from_cstr("Access-Control-Allow-Headers");
  h[n++].value = requested;
  h[n].name = femu_slice_from_cstr("Access-Control-Max-Age");
  h[n++].value = femu_slice_from_cstr("3600");
  send_http1_slice(srv, c, 204U, "No Content", NULL, h, n, femu_slice_from_bytes(NULL, 0U), req->keep_alive);
}

/* All shared data requests have the same admission policy regardless of the storage backend. */
bool prepare_data_request(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                                 bool privileged, femu_http1_req_t *scratch, const femu_http1_req_t **out) {
  bool admitted = privileged && enforce_admission_or_reply(srv, c, req, false, true);
  uint8_t step = srv_data_request(privileged, admitted, admitted && request_token_matches(srv, req));
  if (step == 1U) return false;
  if (step == 2U) {
    *scratch = *req;
    for (size_t hi = 0U; hi < scratch->header_count; hi++) {
      if (hdr_name_ieq(scratch->headers[hi].name, "authorization")) {
        scratch->headers[hi].value = femu_slice_from_cstr("Bearer owner");
      }
    }
    *out = scratch;
    return true;
  }
  *out = req;
  return true;
}

femu_i128_t femu_rc_now(femu_server_t *srv) {
  return femu_vclock_sample(&srv->clock, os_monotonic_ns());
}

femu_i128_t server_auth_now(void *ctx) {
  femu_server_t *srv = (femu_server_t *)ctx;
  return femu_vclock_sample(&srv->clock, os_monotonic_ns());
}

void handle_firestore_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req, bool assertion) {
  bool ka = req->keep_alive;
  bool listen = false;
  bool channel = c->h2_active_rest_stream == NULL && femu_wc_channel_path(req->path_raw, &listen);
  if (!assertion && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      femu_slice_eq(req->target, femu_slice_from_cstr("/"))) {
    femu_http_header_t rh[FEMU_CORS_MAX_HEADERS + 2U];
    size_t rhn = with_cors_headers(rh, request_origin(req));
    rh[rhn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    rh[rhn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    rh[rhn].name = femu_slice_from_cstr("Cache-Control");
    rh[rhn++].value = femu_slice_from_cstr("no-store");
    send_http1_slice(srv, c, 200U, "OK", "application/json; charset=utf-8", rh, rhn,
                     femu_slice_from_cstr("{\"emulator\":\"firestore\"}"), ka);
    return;
  }

  /* Legacy Identity Toolkit v3 methods share the v1 account handlers. */
  femu_http1_req_t legacy;
  if (rest_has_prefix(req->path_raw, "/www.googleapis.com/identitytoolkit/v3/relyingparty/") &&
      !femu_auth_cert_route(FEMU_CERT_INPUTS(&srv->services, req->path_raw))) {
    static const struct { const char *path; const char *target; } aliases[] = {
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/signupNewUser", "/identitytoolkit.googleapis.com/v1/accounts:signUp"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/getAccountInfo", "/identitytoolkit.googleapis.com/v1/accounts:lookup"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyCustomToken", "/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/resetPassword", "/identitytoolkit.googleapis.com/v1/accounts:resetPassword"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/emailLinkSignin", "/identitytoolkit.googleapis.com/v1/accounts:signInWithEmailLink"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/getOobConfirmationCode", "/identitytoolkit.googleapis.com/v1/accounts:sendOobCode"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/setAccountInfo", "/identitytoolkit.googleapis.com/v1/accounts:update"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/deleteAccount", "/identitytoolkit.googleapis.com/v1/accounts:delete"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/createAuthUri", "/identitytoolkit.googleapis.com/v1/accounts:createAuthUri"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyAssertion", "/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/sendVerificationCode", "/identitytoolkit.googleapis.com/v1/accounts:sendVerificationCode"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPhoneNumber", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPhoneNumber"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/downloadAccount", "/identitytoolkit.googleapis.com/v1/accounts:batchGet"},
        {"/www.googleapis.com/identitytoolkit/v3/relyingparty/uploadAccount", "/identitytoolkit.googleapis.com/v1/accounts:batchCreate"},
    };
    bool matched = false;
    for (size_t i = 0U; i < sizeof(aliases) / sizeof(aliases[0]); ++i) {
      if (femu_slice_eq(req->path_raw, femu_slice_from_cstr(aliases[i].path))) {
        legacy = *req;
        legacy.path_raw = femu_slice_from_cstr(aliases[i].target);
        req = &legacy;
        matched = true;
        break;
      }
    }
    if (!matched) {
      send_http1_json(srv, c, 501U, "Not Implemented",
                      "{\"error\":{\"code\":501,\"message\":\"Unsupported legacy identitytoolkit v3 relyingparty route\",\"status\":\"UNIMPLEMENTED\"}}",
                      ka);
      return;
    }
  }
  femu_rest_path_t rp;
  femu_wire_err_t pe = femu_rest_split_and_decode_path(req->path_raw, &srv->scratch_arena, &rp);
  if (pe == FEMU_WIRE_ERR_OOM) {
    send_http1_json(srv, c, 500U, "Internal Server Error",
                    "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
    return;
  }
  bool options = FEMU_FS_ASSERTION_MATCH(req->method, "OPTIONS");
  femu_slice_t requested = {0};
  bool supplied = options && femu_http1_get_header(req, "access-control-request-method", &requested);
  bool get = femu_fs_assertion_method(options, supplied, FEMU_FS_ASSERTION_MATCH(requested, "GET"),
                                      FEMU_FS_ASSERTION_MATCH(req->method, "GET"));
  bool post = femu_fs_assertion_method(options, supplied, FEMU_FS_ASSERTION_MATCH(requested, "POST"),
                                       FEMU_FS_ASSERTION_MATCH(req->method, "POST"));
  bool read = pe == FEMU_WIRE_OK && FEMU_FS_ASSERTION_REST_METHODS(rp, get, post);
  if (!femu_fs_assertion_route(assertion, read, channel && (listen || req->query_raw.len > 0U) && (get || post))) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(req));
    send_http1_slice(srv, c, 400U, "Bad Request", "application/json", cors, count,
                     femu_slice_from_cstr("{\"error\":{\"code\":400,\"status\":\"FAILED_PRECONDITION\",\"message\":\"" FEMU_FS_ASSERTION_ERROR "\"}}"), ka);
    return;
  }
  bool is_priv_route = is_privileged_data_route(req, pe, &rp);

  /* Match canonical wipe paths only, excluding rules and verification code management. */
  bool wipe = pe == FEMU_WIRE_OK && project_management_route(req->path_raw) && rp.custom_method.len == 0U &&
              (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) ||
               femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"))) &&
              ((rp.segment_count == 5U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("accounts"))) ||
               (rp.segment_count == 7U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
                femu_slice_eq(rp.segments[6], femu_slice_from_cstr("documents"))));
  const char *host = c->is_control ? srv->bind_hosts.auth : srv->bind_hosts.firestore;
  bool local_bind = !*host || strcmp(host, "127.0.0.1") == 0 || strcmp(host, "::1") == 0;
  femu_slice_t origin = femu_slice_from_bytes(NULL, 0U);
  bool local_wipe = srv_local_wipe(wipe, local_bind, c->remote_peer, wipe && local_wipe_source(req, &origin));
  bool auth_path = pe == FEMU_WIRE_OK && project_management_route(req->path_raw) && rp.custom_method.len == 0U &&
                   (rp.segment_count == 5U || (rp.segment_count == 7U &&
                    femu_slice_eq(rp.segments[4], femu_slice_from_cstr("tenants"))));
  bool local_auth = auth_path && c->is_control && !srv->auth_disabled && !c->remote_peer &&
                    !origin_forbidden(req, &origin, false, false) && origin.len != 0U;
  bool auth_read = local_auth &&
      (femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("oobCodes")) ||
       femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("verificationCodes")) ||
       (rp.segment_count == 5U && femu_slice_eq(rp.segments[4], femu_slice_from_cstr("config"))));
  bool auth_preflight = femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS")) &&
      ((local_wipe && rp.segment_count == 5U) || auth_read ||
       (local_auth && femu_slice_eq(rp.segments[rp.segment_count - 1U], femu_slice_from_cstr("accounts"))));
  bool action = !srv->auth_disabled && femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
                femu_slice_eq(req->path_raw, femu_slice_from_cstr("/emulator/action"));
  if (!action && c->is_control && srv->require_control_auth && rest_has_prefix(req->path_raw, "/emulator/") &&
      !auth_preflight && !enforce_admission_or_reply(srv, c, req, true, true)) return;
  is_priv_route = is_priv_route && !local_wipe && !action && !auth_preflight;

  if (femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"))) {
    if (is_priv_route) {
      if (!enforce_admission_or_reply(srv, c, req, false, true)) {
        return;
      }
      send_http1_slice(srv, c, 204U, "No Content", NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), ka);
      return;
    }
    send_cors_preflight(srv, c, req, true);
    return;
  }

  if (channel) {
    uint64_t before = srv->services.mutation_seq;
    if (femu_fs_webchannel_serve(srv, c, req, assertion)) {
      if (before != srv->services.mutation_seq) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  /* Scoped `DELETE /emulator/v1/projects/{project}/databases/{database}/documents` */
  if (pe == FEMU_WIRE_OK && femu_slice_eq(req->method, femu_slice_from_cstr("DELETE")) &&
      rp.custom_method.len == 0U && rp.segment_count == 7U &&
      femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
      femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
      femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
      is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len) &&
      femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
      rp.segments[5].len > 0U && rp.segments[5].len <= 63U &&
      !femu_wire_has_strict_ctl(rp.segments[5].ptr, rp.segments[5].len) &&
      femu_slice_eq(rp.segments[6], femu_slice_from_cstr("documents"))) {
    if (refuse_remote_firestore_change(srv, c, req)) return;
    if (!local_wipe && !enforce_admission_or_reply(srv, c, req, false, true)) {
      return;
    }
    if (!clear_scoped_documents(srv, c, rp.segments[3], rp.segments[5])) {
      send_http1_json(srv, c, 500U, "Internal Server Error",
                      "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", ka);
      return;
    }
    if (!c->active) return; /* Ending a sibling stream closed the connection and freed the request, `origin` included. */
    femu_http_header_t headers[FEMU_CORS_MAX_HEADERS];
    size_t count = local_wipe ? with_cors_headers(headers, origin) : 0U;
    send_http1_slice(srv, c, 200U, "OK", "application/json", headers, count, femu_slice_from_cstr("{}"), ka);
    return;
  }

  /* Privileged `/emulator/v1/projects/{project}[/databases/{db}]:securityRules` route:
   * intercept ALL `:securityRules` requests regardless of segment length so none can ever
   * fall through, enforcing browser privileged-route + control-token admission first! */
  if (pe == FEMU_WIRE_OK && femu_slice_eq(rp.custom_method, femu_slice_from_cstr("securityRules"))) {
    if (refuse_remote_firestore_change(srv, c, req)) return;
    if (!enforce_admission_or_reply(srv, c, req, srv->require_control_auth, true)) {
      return;
    }
    bool valid_sr_path =
        ((rp.segment_count == 4U &&
          femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
          femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
          femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
          is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len)) ||
         (rp.segment_count == 6U &&
          femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator")) &&
          femu_slice_eq(rp.segments[1], femu_slice_from_cstr("v1")) &&
          femu_slice_eq(rp.segments[2], femu_slice_from_cstr("projects")) &&
          is_valid_project_id((const char *)rp.segments[3].ptr, rp.segments[3].len) &&
          femu_slice_eq(rp.segments[4], femu_slice_from_cstr("databases")) &&
          rp.segments[5].len > 0U && rp.segments[5].len <= 63U &&
          !femu_wire_has_strict_ctl(rp.segments[5].ptr, rp.segments[5].len)));
    if (!valid_sr_path || !femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"Invalid securityRules route or method\"}}",
                      ka);
      return;
    }
    /* `{project}` loads the `(default)` database's rules; `{project}/databases/{database}` loads that database's own
     * (reference `rest/mod.rs` 1025-1041), for an id production could create. */
    femu_slice_t sr_database = rp.segment_count == 6U ? rp.segments[5] : femu_slice_from_cstr("(default)");
    if (!femu_fs_database_id_creatable(sr_database)) {
      send_http1_json(srv, c, 400U, "Bad Request",
                      "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"the project of a securityRules "
                      "load must be named, and a database as projects/{project}/databases/{database}\"}}",
                      ka);
      return;
    }
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    (void)femu_services_handle_put_database_rules(
        &srv->services, rp.segments[3], sr_database, req->body, &srv->scratch_arena, &st_code, &st_reason, &st_ct, &rbody);
    if (st_code == 200U) {
      /* The emulator route answers an empty object on success (reference `rest/mod.rs`). */
      rbody = femu_slice_from_cstr("{}");
    }
    send_http1_slice(srv, c, st_code, st_reason, st_ct, NULL, 0U, rbody, ka);
    if (st_code == 200U) {
      notify_active_h2_listen_streams(srv, c);
    }
    return;
  }

  if (c->remote_peer && (femu_control_diagnostic_ends_with(req->path_raw, ":ruleCoverage", sizeof(":ruleCoverage") - 1U) ||
                         femu_control_diagnostic_ends_with(req->path_raw, ":ruleCoverage.html", sizeof(":ruleCoverage.html") - 1U)) &&
      refuse_remote_firestore_change(srv, c, req)) return;
  femu_http1_req_t dispatched_buf;
  const femu_http1_req_t *dispatched_req = NULL;
  /* Translate a verified control token to the Auth owner for local wipes too. */
  bool translate_token = local_wipe && request_token_matches(srv, req);
  if (!prepare_data_request(srv, c, req, is_priv_route || translate_token, &dispatched_buf, &dispatched_req)) return;
  bool auth_json = rest_has_prefix(req->path_raw, "/identitytoolkit.googleapis.com/") ||
                   rest_has_prefix(req->path_raw, "/securetoken.googleapis.com/") ||
                   rest_has_prefix(req->path_raw, "/www.googleapis.com/identitytoolkit/") ||
                   rest_has_prefix(req->path_raw, "/emulator/v1/projects/");
  if (auth_json && !srv->auth_disabled && reject_rest_json(srv, c, req, false)) return;

  {
    femu_server_route_reply_t reply;
    if (!assertion && run_http1_routes(srv, c, FEMU_SERVER_TABLE_DATA_HTTP1, dispatched_req, request_token_matches(srv, req), &reply)) {
      /* Reference `cors_headers` on an answered request, as for the services' routes below. */
      if (!is_priv_route && reply.header_count + FEMU_CORS_MAX_HEADERS + 1U <= FEMU_SERVER_ROUTE_MAX_HEADERS) {
        reply.header_count += with_cors_headers(reply.headers + reply.header_count, request_origin(req));
        reply.headers[reply.header_count].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
        reply.headers[reply.header_count].value = femu_slice_from_cstr(kDataPortExposedHeaders);
        reply.header_count++;
      }
      send_http1_slice(srv, c, reply.status, reply.reason, reply.content_type, reply.headers, reply.header_count,
                       reply.body, ka);
      if (reply.notify_listeners) notify_active_h2_listen_streams(srv, c);
      return;
    }
  }

  /* Dispatch Firestore v1 REST (incl. legacy `PUT`), Auth, & Storage (`%2F`) routes */
  {
    uint16_t st_code = 500U;
    const char *st_reason = "Internal Server Error";
    const char *st_ct = "application/json";
    femu_http_header_t extra[16];
    size_t extra_cnt = 0U;
    femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
    femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
    uint64_t prev_mut = srv->services.mutation_seq;
    bool prev_paused = c->paused_reentrant;
    c->paused_reentrant = true;
    femu_h2_stream_t *h2_st = c->h2_active_rest_stream;
    uint64_t *tw_owner = h2_st != NULL ? &h2_st->tx_wait_owner : &c->tx_wait_owner;
    uint64_t *tw_deadline = h2_st != NULL ? &h2_st->tx_wait_deadline_ms : &c->tx_wait_deadline_ms;
    femu_i128_t *tw_vstart = h2_st != NULL ? &h2_st->tx_wait_virtual_start : &c->tx_wait_virtual_start;
    bool *tw_paused = h2_st != NULL ? &h2_st->paused_tx_lock : &c->paused_tx_lock;
    tx_wait_saved_t tx_saved = tx_wait_prepare(srv, tw_owner, tw_deadline, tw_vstart);
    srv->services.auth_clock_frozen = !srv->clock.following;
    srv->services.auth_clock_realtime = srv->clock.following && !srv->clock_start_pinned && srv->clock.revision == 0U;
    srv->services.auth_now_fn = server_auth_now;
    srv->services.auth_now_ctx = srv;
    char saved_peer_ip[sizeof(srv->services.auth_peer_ip)];
    memcpy(saved_peer_ip, srv->services.auth_peer_ip, sizeof(saved_peer_ip));
    if (!c->peer_ip_cached) {
      struct sockaddr_storage ss;
      socklen_t sslen = sizeof(ss);
      const char *peer_str = "127.0.0.1";
      char ipbuf[INET6_ADDRSTRLEN];
      if (c->fd >= 0 && getpeername(c->fd, (struct sockaddr *)&ss, &sslen) == 0) {
        if (ss.ss_family == AF_INET) {
          if (inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, ipbuf, sizeof(ipbuf)) != NULL) peer_str = ipbuf;
        } else if (ss.ss_family == AF_INET6) {
          if (inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&ss)->sin6_addr, ipbuf, sizeof(ipbuf)) != NULL) peer_str = ipbuf;
        }
      }
      (void)snprintf(c->peer_ip_text, sizeof(c->peer_ip_text), "%.*s", (int)(sizeof(c->peer_ip_text) - 1U), peer_str);
      c->peer_ip_cached = true;
    }
    memcpy(srv->services.auth_peer_ip, c->peer_ip_text, sizeof(srv->services.auth_peer_ip));
    bool saved_remote_peer = srv->services.current_remote_peer;
    srv->services.current_remote_peer = c->remote_peer;
    uint64_t minted = 0U;
    uint64_t *previous_handoff = srv->services.rest_handoff;
    const femu_rest_path_t *prev_rp = srv->services.pre_parsed_rp;
    femu_wire_err_t prev_rp_err = srv->services.pre_parsed_rp_err;
    femu_slice_t prev_rp_raw = srv->services.pre_parsed_rp_raw;
    srv->services.rest_handoff = &minted;
    srv->services.pre_parsed_rp = &rp;
    srv->services.pre_parsed_rp_err = pe;
    srv->services.pre_parsed_rp_raw = req->path_raw;
    bool previous_worker = srv->services.worker_firestore;
    bool previous_assertion = srv->services.assertion_firestore;
    srv->services.worker_firestore = c->worker_firestore;
    srv->services.assertion_firestore = assertion;
    bool handled_http1 = femu_services_dispatch_http1(&srv->services,
                                                      dispatched_req,
                                                      femu_slice_from_cstr(srv->project_id),
                                                      now,
                                                      &srv->scratch_arena,
                                                      &st_code,
                                                      &st_reason,
                                                      &st_ct,
                                                      extra,
                                                      &extra_cnt,
                                                      &rbody);
    srv->services.worker_firestore = previous_worker;
    srv->services.assertion_firestore = previous_assertion;
    srv->services.pre_parsed_rp = prev_rp;
    srv->services.pre_parsed_rp_err = prev_rp_err;
    srv->services.pre_parsed_rp_raw = prev_rp_raw;
    srv->services.rest_handoff = previous_handoff;
    srv->services.current_remote_peer = saved_remote_peer;
    memcpy(srv->services.auth_peer_ip, saved_peer_ip, sizeof(saved_peer_ip));
    c->paused_reentrant = prev_paused;
    if (close_dropped_request(srv, c)) {
      srv->services.fault_retry = tx_saved.retry;
      srv->services.tx_wait_owner = tx_saved.owner;
      srv->services.tx_wait_contended = tx_saved.contended;
      femu_services_cancel_rest_tx(&srv->services, minted);
      return;
    }
    if (tx_wait_settle(srv, tx_saved, tw_owner, tw_deadline, *tw_vstart)) {
      /* Held: the request stays unconsumed in `rbuf` (or `st`) and is dispatched again (`resume_deferred_requests`). */
      femu_services_cancel_rest_tx(&srv->services, minted);
      *tw_paused = true;
      return;
    }
    if (minted) {
      if (!handled_http1 || st_code != 200U) femu_services_cancel_rest_tx(&srv->services, minted);
      else if (h2_st) h2_st->pending_rest_tx = minted;
      else c->pending_rest_tx = minted;
    }
    if (handled_http1) {
      /* Reference `cors_headers` on an answered request. */
      if ((!is_priv_route || (auth_read && femu_slice_eq(req->method, femu_slice_from_cstr("GET")))) &&
          extra_cnt + FEMU_CORS_MAX_HEADERS + 1U <= sizeof(extra) / sizeof(extra[0])) {
        extra_cnt += with_cors_headers(extra + extra_cnt, request_origin(req));
        extra[extra_cnt].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
        extra[extra_cnt].value = femu_slice_from_cstr(kDataPortExposedHeaders);
        extra_cnt++;
      }
      if (auth_json && st_code >= 400U && st_ct != NULL && strcmp(st_ct, "application/json") == 0) {
        /* The HTTP adapter serializes errors as Value maps in lexicographic key order. */
        st_ct = "application/json; charset=utf-8";
        femu_json_val_t error;
        femu_slice_t sorted;
        if (femu_json_parse(rbody, &srv->scratch_arena, &error) == FEMU_JSON_OK &&
            femu_json_write(&error, &srv->scratch_arena, &sorted) == FEMU_JSON_OK) rbody = sorted;
      }
      send_http1_slice(srv, c, st_code, st_reason, st_ct, extra, extra_cnt, rbody, ka);
      if (srv->services.mutation_seq != prev_mut) {
        notify_active_h2_listen_streams(srv, c);
      }
      return;
    }
  }

  if (pe != FEMU_WIRE_OK) {
    send_http1_json(srv, c, 400U, "Bad Request",
                    "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"Invalid document path\"}}",
                    ka);
    return;
  }

  /* An `/emulator/...` path no service claimed is not a route (reference `rest/mod.rs` `emulator_route`). */
  if (rp.segment_count >= 1U && femu_slice_eq(rp.segments[0], femu_slice_from_cstr("emulator"))) {
    send_http1_slice(srv, c, 404U, "Not Found", "text/plain; charset=utf-8", NULL, 0U,
                     femu_slice_from_cstr("Not Found\n"), ka);
    return;
  }

  send_http1_json(srv, c, 400U, "Bad Request",
                  "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\"}}", ka);
}

/* --- Dedicated Cloud Storage Port (`--storage-port`) --- */

void handle_storage_port_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool ka = req->keep_alive;
  static const char k_set_rules[] = "/internal/setRules";
  uint8_t gate = srv_set_rules_gate(
      srv_bytes_eq(req->path_raw.ptr, req->path_raw.len, (const uint8_t *)k_set_rules, sizeof(k_set_rules) - 1U),
      srv_method_code(req->method.ptr, req->method.len), c->remote_peer);
  if (gate != 0U) {
    if (gate == 1U) {
      send_http1_json(srv, c, 403U, "Forbidden",
                      "{\"message\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not rule loading\"}", ka);
      return;
    }
    /* Replacing the ruleset is a privileged route: a browser caller must present the control token. */
    route_admission_t adm = check_route_admission(srv, req, srv->require_control_auth, true);
    if (adm != ADMIT_OK) {
      const char *msg = adm == ADMIT_FORBIDDEN_ORIGIN_403
                            ? "{\"message\":\"FORBIDDEN_ORIGIN\"}"
                            : "{\"message\":\"CONTROL_TOKEN_REQUIRED : browser requests need Authorization: Bearer "
                              "<control token>\"}";
      send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                       femu_slice_from_cstr(msg), ka);
      return;
    }
  }
  uint16_t st_code = 500U;
  const char *st_reason = "Internal Server Error";
  const char *st_ct = "application/json";
  const femu_http_header_t *extra = NULL; /* In the scratch arena, as many as the answer has */
  size_t extra_cnt = 0U;
  femu_slice_t rbody = femu_slice_from_bytes(NULL, 0U);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  bool prev_paused = c->paused_reentrant;
  bool saved_remote_peer = srv->services.current_remote_peer;
  c->paused_reentrant = true;
  srv->services.current_remote_peer = c->remote_peer;
  /* Log only the path, never the query (which can contain a download token). */
  const char *trace = getenv("FIREEMU_TRACE_STORAGE");
  if (trace != NULL && trace[0] != '\0' && strcmp(trace, "0") != 0) {
    femu_slice_t path = req->path_raw;
    size_t skip = femu_storage_log_offset(path.ptr, path.len);
    femu_diagnostic_line("[storage] %.*s %.*s", (int)req->method.len, (const char *)req->method.ptr,
                         (int)(path.len - skip), (const char *)path.ptr + skip);
  }
  (void)femu_storage_serve_http1(&srv->services, req, femu_slice_from_cstr(srv->project_id), now, &srv->scratch_arena,
                                 &st_code, &st_reason, &st_ct, &extra, &extra_cnt, &rbody, c->is_storage_port);
  srv->services.current_remote_peer = saved_remote_peer;
  c->paused_reentrant = prev_paused;
  if (close_dropped_request(srv, c)) return;
  if (!c->is_storage_port) c->storage_response_cap = (size_t)femu_storage_object_limit(&srv->services.profile);
  send_http1_slice(srv, c, st_code, st_reason, st_ct, extra, extra_cnt, rbody, ka);
  if (!c->is_storage_port) c->storage_response_cap = 0U;
}
#endif /* !C2PULSE */
