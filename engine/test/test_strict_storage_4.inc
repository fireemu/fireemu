/* Cloud Storage under the strict profile, fourth part: App Check on the Storage port (the enforcement matrix, the
   privileged bypasses, the server-side JSON API shape, the binding of a resumable session to the app that started
   it, the header contract and the observations), then more of the reference's Storage tests. test/test_main.c
   includes this file after test_strict_storage_3.inc (whose `ss_` and `s2_` helpers it uses); each suite here is
   listed in FEMU_TEST_SUITES_STRICT_STORAGE_4 and in test/suites/60-strict-storage-4.suite.

   Each test names the reference test it ports (`crates/fireemu-adapter-http/tests/app_check_storage.rs`,
   `storage.rs`). The App Check fixture is the reference's (`app_check_support/mod.rs`): the `demo-app` project with
   two apps, `demo-other` with one, the clock at `START`. No test prints a token. */

#define FEMU_TEST_SUITES_STRICT_STORAGE_4(X)            \
  X(test_strict_storage4_ac_denials_change_nothing)     \
  X(test_strict_storage4_ac_download_token_bypass)      \
  X(test_strict_storage4_ac_privileged_json_api)        \
  X(test_strict_storage4_ac_resumable_binding)          \
  X(test_strict_storage4_ac_resumable_expiry)           \
  X(test_strict_storage4_ac_resumable_privileged)       \
  X(test_strict_storage4_ac_capability)                 \
  X(test_strict_storage4_ac_emulator_refusals)          \
  X(test_strict_storage4_ac_server_side)                \
  X(test_strict_storage4_ac_server_side_resumable)      \
  X(test_strict_storage4_ac_client_credential)          \
  X(test_strict_storage4_ac_hosts)                      \
  X(test_strict_storage4_ac_short_bucket)               \
  X(test_strict_storage4_ac_observation_labels)         \
  X(test_strict_storage4_ac_routes)                     \
  X(test_strict_storage4_ac_matrix)                     \
  X(test_strict_storage4_ac_header_contract)            \
  X(test_strict_storage4_ac_observations)               \
  X(test_strict_storage4_ac_off)                        \
  X(test_strict_storage4_ac_transport_evidence)         \
  X(test_strict_storage4_ac_preflight)                  \
  X(test_strict_storage4_ac_hostile_input)              \
  X(test_strict_storage4_ac_capability_setter)         \
  X(test_strict_storage4_ac_admission_conjunction)     \
  X(test_strict_storage4_resumable_checksums)          \
  X(test_strict_storage4_resumable_running_hashes)     \
  X(test_strict_storage4_unframed_stamps)              \
  X(test_strict_storage4_checksum_profiles)            \
  X(test_strict_storage4_ac_legacy_port_binding)       \
  X(test_strict_storage4_ac_operation_labels)

#define A4_BUCKET "demo-app.appspot.com"
#define A4_APP "1:1234567890:web:local-test-app"
#define A4_SECOND_APP "1:1234567890:web:second-test-app"
#define A4_OTHER_APP "1:9876543210:web:other-test-app"
#define A4_UNREGISTERED_APP "1:1234567890:web:not-registered"
#define A4_START 1788004860LL
#define A4_HOST "127.0.0.1:9199"
#define A4_OWNER {"authorization", "Bearer owner"}
/* `Basic base64("fireemu:storage-capability")`: the per-run capability `exec` hands the Admin SDK. */
#define A4_CAPABILITY "storage-capability"
#define A4_CAPABILITY_AUTH "Basic ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHk="

#define A4_HDRS(...) ((const s2_hdr_t[]){__VA_ARGS__}), (sizeof((const s2_hdr_t[]){__VA_ARGS__}) / sizeof(s2_hdr_t))
#define A4_NONE NULL, 0U

typedef struct {
  ss_env_t e;
  femu_appcheck_t *ac;
  int64_t now;
} a4_env_t;

/* A Storage port (strict unless `strict` is false) with App Check `storage` in `mode` and `storageServerRequests` set
 * to `server_requests`; no Security Rules are loaded, as in the reference harness. */
static void a4_open_with(a4_env_t *a, const char *mode, const char *server_requests, bool strict) {
  ss_open(&a->e, false, NULL);
  if (!strict) {
    femu_profile_set(&a->e.svc.profile, FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&a->e.svc.profile, false);
  }
  a->ac = femu_appcheck_create();
  CHECK(a->ac != NULL);
  char doc[1024], err[256];
  int n = snprintf(doc, sizeof(doc),
                   "{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"tokenTtlSeconds\":3600,"
                   "\"storageServerRequests\":\"%s\",\"apps\":["
                   "{\"projectId\":\"demo-app\",\"projectNumber\":\"1234567890\",\"appId\":\"" A4_APP "\"},"
                   "{\"projectId\":\"demo-app\",\"projectNumber\":\"1234567890\",\"appId\":\"" A4_SECOND_APP "\"},"
                   "{\"projectId\":\"demo-other\",\"projectNumber\":\"9876543210\",\"appId\":\"" A4_OTHER_APP "\"}],"
                   "\"services\":{\"storage\":\"%s\"}}",
                   server_requests, mode);
  CHECK(n > 0 && (size_t)n < sizeof(doc));
  if (!femu_appcheck_configure(a->ac, femu_slice_from_cstr(doc), err, sizeof(err))) fprintf(stderr, "a4: %s\n", err);
  CHECK(femu_appcheck_set_storage_capability(a->ac, femu_slice_from_cstr(A4_CAPABILITY)));
  a->e.svc.appcheck = a->ac;
  a->now = A4_START;
}

static void a4_open(a4_env_t *a, const char *mode) { a4_open_with(a, mode, "loopback", true); }

static void a4_close(a4_env_t *a) {
  a->e.svc.appcheck = NULL;
  ss_close(&a->e);
  femu_appcheck_destroy(a->ac);
}

/* Sends `method target` with `Host: host` (none when NULL), the `extra` headers (a NULL value is left out) and one
 * `X-Firebase-AppCheck` field per entry of `tokens`, at the environment's clock. The answer is in `g_s2`. */
static uint16_t a4_send(a4_env_t *a, const char *host, const char *method, const char *target, const s2_hdr_t *extra,
                        size_t extra_count, const char *const *tokens, size_t token_count, const char *body,
                        size_t body_len) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_bytes((const uint8_t *)body, body_len);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target))
                           : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  size_t n = 0U;
  if (host != NULL) req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr(host)};
  for (size_t i = 0U; i < extra_count; i++) {
    if (extra[i].value == NULL) continue;
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(extra[i].name), femu_slice_from_cstr(extra[i].value)};
  }
  for (size_t i = 0U; i < token_count; i++) {
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("X-Firebase-AppCheck"), femu_slice_from_cstr(tokens[i])};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_test_storage_serve(&a->e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(a->now, 0U),
                                 &a->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
  CHECK(reason != NULL);
  return g_s2.status;
}

/* The common case: a loopback `Host`, at most one App Check token, a text body. */
static uint16_t a4_req(a4_env_t *a, const char *method, const char *target, const s2_hdr_t *extra, size_t extra_count,
                       const char *token, const char *body) {
  const char *tokens[1] = {token};
  return a4_send(a, A4_HOST, method, target, extra, extra_count, tokens, token != NULL ? 1U : 0U, body, strlen(body));
}

/* `error.reason` of the last answer (empty when it has none). */
static const char *a4_reason(a4_env_t *a) {
  static char out[64];
  out[0] = '\0';
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(&a->e.arena, g_s2.body);
  if (copy.ptr == NULL || femu_json_parse(copy, &a->e.arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return out;
  }
  const femu_json_val_t *err = femu_json_object_get(&root, femu_slice_from_cstr("error"));
  const femu_json_val_t *reason =
      err != NULL && err->kind == FEMU_JSON_OBJECT ? femu_json_object_get(err, femu_slice_from_cstr("reason")) : NULL;
  if (reason != NULL && reason->kind == FEMU_JSON_STRING) {
    snprintf(out, sizeof(out), "%.*s", (int)reason->u.str_val.len, (const char *)reason->u.str_val.ptr);
  }
  return out;
}

static bool a4_refused(a4_env_t *a, const char *reason) {
  bool ok = g_s2.status == 403U && strcmp(a4_reason(a), reason) == 0;
  if (!ok) fprintf(stderr, "a4: want 403 %s, got %u %.*s\n", reason, g_s2.status, (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  return ok;
}

/* Whether App Check refused the last request for a missing token (the reference's `refused` test). */
static bool a4_app_check_required(a4_env_t *a) {
  return g_s2.status == 403U && strcmp(a4_reason(a), "APP_CHECK_REQUIRED") == 0;
}

/* A NUL-terminated copy of `s` in the environment's arena. */
static const char *a4_cstr(a4_env_t *a, femu_slice_t s) {
  char *out = (char *)femu_arena_alloc(&a->e.arena, s.len + 1U);
  CHECK(out != NULL);
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return out;
}

/* A valid session token for a registered app, issued at `iat` and valid an hour (`fixture::token_at`). */
static const char *a4_token_at(a4_env_t *a, const char *project, const char *app, int64_t iat) {
  femu_slice_t token;
  CHECK(femu_appcheck_mint_test_token(a->ac, femu_slice_from_cstr(project), femu_slice_from_cstr(app), iat, iat + 3600,
                                      &a->e.arena, &token));
  return a4_cstr(a, token);
}

static const char *a4_token(a4_env_t *a) { return a4_token_at(a, "demo-app", A4_APP, A4_START); }

/* A correctly signed, correctly addressed token whose subject names no registered app (`fixture::unknown_app`). */
static const char *a4_unknown_app(a4_env_t *a) {
  char epoch[33], payload[512];
  CHECK(femu_appcheck_project_epoch_text(a->ac, femu_slice_from_cstr("demo-app"), epoch));
  int n = snprintf(payload, sizeof(payload),
                   "{\"aud\":[\"projects/1234567890\",\"projects/demo-app\"],\"exp\":%lld,\"fireemu_epoch\":\"%s\","
                   "\"iat\":%lld,\"iss\":\"https://firebaseappcheck.googleapis.com/1234567890\",\"jti\":\"forged-1\","
                   "\"sub\":\"" A4_UNREGISTERED_APP "\"}",
                   (long long)(A4_START + 3600), epoch, (long long)A4_START);
  CHECK(n > 0 && (size_t)n < sizeof(payload));
  femu_slice_t token;
  CHECK(femu_appcheck_sign_payload(a->ac, femu_slice_from_cstr(payload), &a->e.arena, &token));
  return a4_cstr(a, token);
}

/* A valid token whose signature's last character was changed (`fixture::bad_signature`). */
static const char *a4_bad_signature(a4_env_t *a) {
  const char *valid = a4_token(a);
  size_t n = strlen(valid);
  char *out = (char *)femu_arena_alloc(&a->e.arena, n + 1U);
  CHECK(out != NULL);
  memcpy(out, valid, n + 1U);
  out[n - 1U] = out[n - 1U] == 'A' ? 'B' : 'A';
  return out;
}

/* Uploads `name` (`hello`) as the owner on the Firebase dialect with a valid token and returns its first download
 * token (`Harness::seed_object`). */
static const char *a4_seed(a4_env_t *a, const char *name) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o?name=%s&uploadType=media", name);
  CHECK(a4_req(a, "POST", target, A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), a4_token(a), "hello") == 200U);
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(&a->e.arena, g_s2.body);
  CHECK(copy.ptr != NULL && femu_json_parse(copy, &a->e.arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr("downloadTokens"));
  CHECK(v != NULL && v->kind == FEMU_JSON_STRING);
  size_t len = 0U;
  while (len < v->u.str_val.len && v->u.str_val.ptr[len] != ',') len++;
  return a4_cstr(a, femu_slice_from_bytes(v->u.str_val.ptr, len));
}

/* The session path of a Firebase resumable start (`x-goog-upload-url` without `http://127.0.0.1:9199`). */
static const char *a4_session_path(a4_env_t *a) {
  const char *url = s2_header("x-goog-upload-url");
  CHECK(url != NULL);
  static const char k_prefix[] = "http://" A4_HOST;
  CHECK(strncmp(url, k_prefix, sizeof(k_prefix) - 1U) == 0);
  return a4_cstr(a, femu_slice_from_cstr(url + sizeof(k_prefix) - 1U));
}

/* The upload ID of the last resumable start, from `location` or `x-goog-upload-url` (`session_id_of`). */
static const char *a4_session_id(a4_env_t *a) {
  const char *url = s2_header("location");
  if (url == NULL) url = s2_header("x-goog-upload-url");
  CHECK(url != NULL);
  const char *at = strstr(url, "upload_id=");
  CHECK(at != NULL);
  at += strlen("upload_id=");
  size_t len = 0U;
  while (at[len] != '\0' && at[len] != '&') len++;
  return a4_cstr(a, femu_slice_from_bytes((const uint8_t *)at, len));
}

/* Starts a Firebase resumable upload of six bytes as the owner with `token` (`Harness::start_resumable`). */
static uint16_t a4_start_resumable(a4_env_t *a, const char *name, const char *token) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o?name=%s", name);
  return a4_req(a, "POST", target,
                A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                        {"x-goog-upload-header-content-type", "application/zip"},
                        {"x-goog-upload-header-content-length", "6"},
                        {"content-type", "application/json; charset=utf-8"}),
                token, "{}");
}

/* --- Observations --- */

typedef struct {
  char operation[96];
  char category[16];
  char app_id[288];
  bool admitted;
} a4_obs_t;

/* The `demo-app` project's observations, oldest first; returns how many (at most `cap` are copied). */
static size_t a4_observations(a4_env_t *a, a4_obs_t *out, size_t cap) {
  femu_slice_t json;
  CHECK(femu_appcheck_observations_json(a->ac, femu_slice_from_cstr("default"), femu_slice_from_cstr("demo-app"),
                                        &a->e.arena, &json));
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(&a->e.arena, json);
  CHECK(copy.ptr != NULL && femu_json_parse(copy, &a->e.arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT);
  const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr("observations"));
  CHECK(list != NULL && list->kind == FEMU_JSON_ARRAY);
  size_t count = list->u.array_val.count;
  for (size_t i = 0U; i < count && i < cap; i++) {
    const femu_json_val_t *o = &list->u.array_val.items[i];
    static const char *const k_keys[] = {"operation", "category", "appId"};
    char *dst[] = {out[i].operation, out[i].category, out[i].app_id};
    size_t caps[] = {sizeof(out[i].operation), sizeof(out[i].category), sizeof(out[i].app_id)};
    for (size_t k = 0U; k < 3U; k++) {
      const femu_json_val_t *v = femu_json_object_get(o, femu_slice_from_cstr(k_keys[k]));
      dst[k][0] = '\0';
      if (v != NULL && v->kind == FEMU_JSON_STRING) {
        snprintf(dst[k], caps[k], "%.*s", (int)v->u.str_val.len, (const char *)v->u.str_val.ptr);
      }
    }
    const femu_json_val_t *outcome = femu_json_object_get(o, femu_slice_from_cstr("outcome"));
    const femu_json_val_t *admitted = femu_json_object_get(o, femu_slice_from_cstr("admitted"));
    out[i].admitted = (admitted != NULL && admitted->kind == FEMU_JSON_BOOL && admitted->u.bool_val) ||
                      (outcome != NULL && outcome->kind == FEMU_JSON_STRING &&
                       femu_slice_eq(outcome->u.str_val, femu_slice_from_cstr("admitted")));
  }
  return count;
}

/* The category of the one observation the last request added after `before` of them (checks there is exactly one). */
static const char *a4_new_category(a4_env_t *a, size_t before) {
  static a4_obs_t obs[64];
  size_t count = a4_observations(a, obs, 64U);
  CHECK(count == before + 1U);
  return count == before + 1U && count <= 64U ? obs[before].category : "";
}

/* Ports `an_enforced_upload_without_app_check_creates_no_upload_session` (app_check_storage.rs:227),
 * `an_enforced_simple_upload_without_app_check_creates_no_object` (:275) and
 * `an_enforced_delete_without_app_check_leaves_the_object` (:297): a denial happens before the store is touched. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_denials_change_nothing(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  /* A denied resumable start hands out no session URL and consumes no upload identifier. */
  CHECK(a4_start_resumable(&a, "big.bin", NULL) == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(s2_header("x-goog-upload-url") == NULL);
  CHECK(a4_start_resumable(&a, "big.bin", a4_token(&a)) == 200U);
  CHECK(strncmp(a4_session_id(&a), "up-1-", 5U) == 0);
  /* A simple upload is refused before any generation exists. */
  CHECK(a4_req(&a, "POST", "/v0/b/" A4_BUCKET "/o?name=note.txt&uploadType=media",
               A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), NULL, "hello") == 403U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/note.txt", A4_HDRS(A4_OWNER), a4_token(&a), "") == 404U);
  /* A delete is refused before the object is removed. */
  (void)a4_seed(&a, "keep.txt");
  CHECK(a4_req(&a, "DELETE", "/v0/b/" A4_BUCKET "/o/keep.txt", A4_HDRS(A4_OWNER), NULL, "") == 403U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/keep.txt", A4_HDRS(A4_OWNER), a4_token(&a), "") == 200U);
  a4_close(&a);
}

/* Ports `a_valid_download_token_url_follows_the_explicit_bypass` (app_check_storage.rs:323) and
 * `a_download_token_that_does_not_bind_to_the_object_does_not_bypass` (:353). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_download_token_bypass(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *token = a4_seed(&a, "public.txt");
  char target[512];
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/public.txt?alt=media&token=%s", token);
  CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 200U);
  CHECK(g_s2.body.len == 5U && memcmp(g_s2.body.ptr, "hello", 5U) == 0);

  const char *real = a4_seed(&a, "guarded.txt");
  const char *other = a4_seed(&a, "other.txt");
  char truncated[256];
  snprintf(truncated, sizeof(truncated), "%.*s", (int)strlen(real) - 1, real);
  const char *queries[5][2] = {{"no token", ""}, {"a token of another object", other}, {"a truncated token", truncated},
                               {"an empty token", ""}, {"a token with a NUL escape", "%00"}};
  for (size_t i = 0U; i < 5U; i++) {
    if (i == 0U) snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/guarded.txt?alt=media");
    else snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/guarded.txt?alt=media&token=%s", queries[i][1]);
    CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 403U);
    if (!a4_refused(&a, "APP_CHECK_REQUIRED")) fprintf(stderr, "a4: %s must not bypass App Check\n", queries[i][0]);
  }
  /* The token binds to the object and to a read: the same token neither deletes nor overwrites it. */
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/guarded.txt?token=%s", real);
  CHECK(a4_req(&a, "DELETE", target, A4_NONE, NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/other.txt?alt=media&token=%s", real);
  CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 403U);
  /* A token several times as long as any minted one is no bypass either. */
  char big[1200];
  int at = snprintf(big, sizeof(big), "/v0/b/" A4_BUCKET "/o/guarded.txt?alt=media&token=");
  CHECK(at > 0);
  memset(big + at, 'a', 600U);
  big[at + 600] = '\0';
  CHECK(a4_req(&a, "GET", big, A4_NONE, NULL, "") == 403U);
  a4_close(&a);
}

/* Ports `privileged_json_api_traffic_follows_the_explicit_bypass` (app_check_storage.rs:408),
 * `an_unauthenticated_json_api_path_never_bypasses_app_check` (:431),
 * `both_dialects_enforce_app_check_identically_without_a_privileged_credential` (:486),
 * `a_json_api_path_with_an_end_user_credential_does_not_bypass` (:878) and
 * `the_firebase_dialect_never_bypasses_on_the_owner_credential_alone` (:898). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_privileged_json_api(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "listed.txt");
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS(A4_OWNER), NULL, "") == 200U);
  /* The Firebase dialect is an end-user surface whatever credential it carries. */
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o", A4_HDRS(A4_OWNER), NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  a4_close(&a);

  /* `capability`: the path alone is no credential. */
  a4_open_with(&a, "enforced", "capability", true);
  (void)a4_seed(&a, "guarded-json.txt");
  static const char *const k_paths[] = {
      "/storage/v1/b/" A4_BUCKET "/o", "/storage/v1/b/" A4_BUCKET "/o/guarded-json.txt",
      "/b/" A4_BUCKET "/o/guarded-json.txt", "/download/storage/v1/b/" A4_BUCKET "/o/guarded-json.txt?alt=media",
      ("/storage/v1/b/" A4_BUCKET)};
  for (size_t i = 0U; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
    CHECK(a4_req(&a, "GET", k_paths[i], A4_NONE, NULL, "") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
    CHECK(a4_req(&a, "GET", k_paths[i], A4_HDRS({"authorization", "Bearer garbage"}), NULL, "") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  }
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=json-api.txt&uploadType=media",
               A4_HDRS({"content-type", "text/plain"}), NULL, "hello") == 403U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/json-api.txt", A4_HDRS(A4_OWNER), a4_token(&a), "") == 404U);
  /* Both dialects reach the same decision. */
  (void)a4_seed(&a, "both.txt");
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/both.txt", A4_NONE, NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/both.txt", A4_NONE, NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  /* A JSON API path with an end user's `Firebase` credential is not the privileged dialect. */
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", "Firebase not-a-real-token"}),
               NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  /* The owner credential is exact: a near spelling is no credential. */
  static const char *const k_near[] = {"Bearer owner ", "bearer owner", "Bearer Owner", "Bearer ownerx", "Bearer  owner",
                                       "Bearer owner\t"};
  for (size_t i = 0U; i < sizeof(k_near) / sizeof(k_near[0]); i++) {
    CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", k_near[i]}), NULL, "") == 403U);
  }
  a4_close(&a);
}

/* Ports `a_resumable_continuation_without_app_check_does_not_advance_the_offset` (app_check_storage.rs:509),
 * `a_resumable_continuation_from_another_app_does_not_advance_the_offset` (:591) and
 * `a_resumable_finalization_from_another_app_commits_nothing` (:675). */
static char s4_aligned[262145];

static FEMU_TEST_NOINLINE void test_strict_storage4_ac_resumable_binding(void) {
  memset(s4_aligned, 'a', 262144U);
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *token = a4_token(&a);
  const char *intruder = a4_token_at(&a, "demo-app", A4_SECOND_APP, A4_START);
  CHECK(a4_start_resumable(&a, "resume.bin", token) == 200U);
  const char *session = a4_session_path(&a);
  /* Without a token: refused, nothing advanced, the session survives. */
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               NULL, "abc") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}), token, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-size-received", "0"));
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               token, s4_aligned) == 200U);

  /* Another app of the same project: its own admission succeeds, the binding refuses it. */
  CHECK(a4_start_resumable(&a, "bound.bin", token) == 200U);
  session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               intruder, "abc") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  /* The intruder can neither query it... */
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}), intruder, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}), token, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-size-received", "0") && s2_header_is("x-goog-upload-status", "active"));
  /* ... nor cancel it. */
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "cancel"}), intruder, "") == 403U);
  CHECK(a4_req(&a, "POST", session,
               A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}), token,
               "abcdef") == 200U);

  /* The finalization is bound too. */
  CHECK(a4_start_resumable(&a, "finalize.bin", token) == 200U);
  session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               token, s4_aligned) == 200U);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "finalize"}), intruder, "") == 403U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/finalize.bin", A4_HDRS(A4_OWNER), token, "") == 404U);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "finalize"}), token, "") == 200U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/finalize.bin", A4_HDRS(A4_OWNER), token, "") == 200U);

  /* A token of another project is refused by its own admission, before the binding. */
  CHECK(a4_start_resumable(&a, "project.bin", token) == 200U);
  session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}),
               a4_token_at(&a, "demo-other", A4_OTHER_APP, A4_START), "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  /* A reset rotates the epoch: a token minted afterwards for the same app no longer continues the old session. */
  femu_appcheck_rotate_epochs(a.ac);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}), a4_token(&a), "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  a4_close(&a);
}

/* Ports `token_expiry_during_a_resumable_upload_preserves_the_resumable_state` (app_check_storage.rs:737) and
 * `an_unenforced_resumable_upload_binds_no_app` (:817). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_resumable_expiry(void) {
  memset(s4_aligned, 'a', 262144U);
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *token = a4_token(&a);
  CHECK(a4_start_resumable(&a, "expiry.bin", token) == 200U);
  const char *session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}),
               token, s4_aligned) == 200U);
  a.now += 7200;
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "262144"}),
               token, "def") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  const char *fresh = a4_token_at(&a, "demo-app", A4_APP, A4_START + 7200);
  CHECK(a4_req(&a, "POST", session, A4_HDRS(A4_OWNER, {"x-goog-upload-command", "query"}), fresh, "") == 200U);
  CHECK(s2_header_is("x-goog-upload-size-received", "262144"));
  CHECK(a4_req(&a, "POST", session,
               A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "262144"}), fresh,
               "def") == 200U);
  char size[32];
  femu_slice_t saved = a.e.w.body;
  a.e.w.body = g_s2.body;
  CHECK(strcmp(ss_field(&a.e.w, "size", size, sizeof(size)), "262147") == 0);
  a.e.w.body = saved;
  a4_close(&a);

  a4_open(&a, "unenforced");
  CHECK(a4_start_resumable(&a, "unenforced.bin", a4_token(&a)) == 200U);
  session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session,
               A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}), NULL,
               "abcdef") == 200U);
  /* Nor does a session started with another app's token bind under `unenforced`. */
  CHECK(a4_start_resumable(&a, "unenforced2.bin", a4_token(&a)) == 200U);
  session = a4_session_path(&a);
  CHECK(a4_req(&a, "POST", session,
               A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}),
               a4_token_at(&a, "demo-app", A4_SECOND_APP, A4_START), "abcdef") == 200U);
  a4_close(&a);
}

/* Ports `the_privileged_json_api_continues_a_bound_resumable_upload` (app_check_storage.rs:847) and
 * `a_bound_session_stays_bound_to_clients_and_is_open_to_server_side_requests` (:1563). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_resumable_privileged(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *token = a4_token(&a);
  CHECK(a4_start_resumable(&a, "admin.bin", token) == 200U);
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=%s",
           a4_session_id(&a));
  CHECK(a4_req(&a, "PUT", target, A4_HDRS(A4_OWNER, {"content-range", "bytes 0-5/6"}), NULL, "abcdef") == 200U);

  CHECK(a4_start_resumable(&a, "bound.bin", token) == 200U);
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=%s",
           a4_session_id(&a));
  const char *other = a4_token_at(&a, "demo-app", A4_SECOND_APP, A4_START);
  CHECK(a4_req(&a, "PUT", target, A4_HDRS({"origin", "http://127.0.0.1:5173"}, {"content-range", "bytes 0-5/6"}), other,
               "abcdef") == 403U);
  /* The refusal is a handler's answer, so strict frames it in the JSON API's layout (`production_framing`). */
  CHECK(s2_body_has("this resumable upload belongs to another app"));
  CHECK(a4_req(&a, "PUT", target, A4_HDRS({"content-range", "bytes 0-5/6"}), NULL, "abcdef") == 200U);
  CHECK(a4_req(&a, "GET", "/download/storage/v1/b/" A4_BUCKET "/o/bound.bin?alt=media", A4_NONE, NULL, "") == 200U);
  CHECK(g_s2.body.len == 6U && memcmp(g_s2.body.ptr, "abcdef", 6U) == 0);
  a4_close(&a);
}

/* Ports `the_admin_storage_capability_bypasses_only_the_server_side_gcs_dialect` (app_check_storage.rs:910),
 * `the_admin_storage_capability_admits_the_exact_undici_header_set` (:998),
 * `the_admin_storage_capability_refuses_a_full_browser_header_set` (:1030),
 * `capability_mode_admits_only_the_capability_and_refuses_a_credential_less_continuation` (:1605) and
 * `an_enforced_server_side_json_api_request_without_the_capability_is_still_refused` (:2298). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_capability(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  (void)a4_seed(&a, "admin/listed.txt");
  static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o?prefix=admin/";
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", A4_CAPABILITY_AUTH}), NULL, "") == 200U);
  CHECK(sp_body_has(&(sp_world_t){.body = g_s2.body}, "admin/listed.txt"));
  const s2_hdr_t k_denied[][2] = {
      {{"authorization", NULL}, {"x-none", NULL}},
      {{"authorization", "Basic ZmlyZWVtdTp3cm9uZw=="}, {"x-none", NULL}},
      {{"authorization", A4_CAPABILITY_AUTH}, {"origin", "http://127.0.0.1:5173"}},
      {{"authorization", A4_CAPABILITY_AUTH}, {"sec-fetch-site", "same-origin"}},
      {{"authorization", A4_CAPABILITY_AUTH}, {"sec-fetch-dest", "empty"}},
      {{"authorization", A4_CAPABILITY_AUTH}, {"referer", "http://127.0.0.1:5173/"}},
      {{"authorization", A4_CAPABILITY_AUTH}, {"cookie", "session=1"}},
      /* Near spellings of the capability: another scheme, a case change, a trailing byte, a NUL, a control byte. */
      {{"authorization", "Bearer ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHk="}, {"x-none", NULL}},
      {{"authorization", "basic ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHk="}, {"x-none", NULL}},
      {{"authorization", A4_CAPABILITY_AUTH "x"}, {"x-none", NULL}},
      {{"authorization", "Basic ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHk"}, {"x-none", NULL}},
      {{"authorization", "Basic ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHkA"}, {"x-none", NULL}},
      {{"authorization", "Basic ZmlyZWVtdTpzdG9yYWdlLWNhcGFiaWxpdHkK"}, {"x-none", NULL}}};
  for (size_t i = 0U; i < sizeof(k_denied) / sizeof(k_denied[0]); i++) {
    CHECK(a4_req(&a, "GET", k_list, k_denied[i], 2U, NULL, "") == 403U);
    if (!a4_refused(&a, "APP_CHECK_REQUIRED")) fprintf(stderr, "a4: capability case %zu\n", i);
  }
  /* The capability twice is no credential (two `Authorization` fields). */
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", A4_CAPABILITY_AUTH}, {"authorization", A4_CAPABILITY_AUTH}),
               NULL, "") == 403U);
  /* The Firebase dialect never takes it. */
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o", A4_HDRS({"authorization", A4_CAPABILITY_AUTH}), NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  /* Node's built-in `fetch` (`sec-fetch-mode` only) is a process; a real browser's full set is not. */
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o?prefix=admin/",
               A4_HDRS({"authorization", A4_CAPABILITY_AUTH}, {"accept", "*/*"}, {"accept-language", "*"},
                       {"accept-encoding", "gzip, deflate"}, {"user-agent", "node"}, {"sec-fetch-mode", "cors"}),
               NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o",
               A4_HDRS({"authorization", A4_CAPABILITY_AUTH}, {"origin", "http://127.0.0.1:5173"},
                       {"sec-fetch-site", "same-origin"}, {"sec-fetch-dest", "empty"}, {"sec-fetch-mode", "cors"},
                       {"referer", "http://127.0.0.1:5173/"}),
               NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  /* `capability` mode: no server-side shape is admitted without the capability, even Node's fetch. */
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_NONE, NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"sec-fetch-mode", "cors"}), NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  /* The capability starts a session; its continuation carries no capability and is refused. */
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&name=capability.bin",
               A4_HDRS({"authorization", A4_CAPABILITY_AUTH}, {"content-type", "application/json"}), NULL, "{}") == 200U);
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=%s",
           a4_session_id(&a));
  CHECK(a4_req(&a, "PUT", target, A4_HDRS({"content-range", "bytes 0-5/6"}), NULL, "abcdef") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "PUT", target, A4_HDRS({"authorization", A4_CAPABILITY_AUTH}, {"content-range", "bytes 0-5/6"}), NULL,
               "abcdef") == 200U);
  a4_close(&a);

  /* Without a capability set, no `Basic` value is one. */
  a4_open_with(&a, "enforced", "capability", true);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("")));
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", "Basic ZmlyZWVtdTo="}), NULL, "") ==
        403U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"authorization", A4_CAPABILITY_AUTH}), NULL, "") ==
        403U);
  a4_close(&a);
}

/* Ports `emulator_bucket_creation_keeps_the_exact_loopback_app_check_refusal` (app_check_storage.rs:1087) and
 * `emulator_bucket_delete_keeps_the_exact_loopback_app_check_refusal` (:1100). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_emulator_refusals(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "loopback", false);
  static const char *const k_pairs[][3] = {{"POST", "/storage/v1/b", "/storage/v1/not-implemented"},
                                           {"DELETE", "/storage/v1/b/" A4_BUCKET, "/storage/v1/not-implemented"}};
  for (size_t i = 0U; i < 2U; i++) {
    CHECK(a4_req(&a, k_pairs[i][0], k_pairs[i][1], A4_NONE, NULL, i == 0U ? "{}" : "") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
    char first[512];
    size_t first_n = g_s2.n;
    snprintf(first, sizeof(first), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
    const char *first_ct = g_s2.ct;
    CHECK(a4_req(&a, k_pairs[i][0], k_pairs[i][2], A4_NONE, NULL, i == 0U ? "{}" : "") == 403U);
    CHECK(strlen(first) == g_s2.body.len && memcmp(first, g_s2.body.ptr, g_s2.body.len) == 0);
    CHECK(first_n == g_s2.n && first_ct != NULL && g_s2.ct != NULL && strcmp(first_ct, g_s2.ct) == 0);
  }
  a4_close(&a);
}

/* Ports `a_loopback_json_api_request_without_browser_evidence_is_admitted_under_enforcement` (app_check_storage.rs:1113),
 * `an_admitted_server_side_request_is_observed_as_a_bypass` (:1185),
 * `the_firebase_dialect_still_needs_a_token_under_loopback_server_requests` (:1213),
 * `browser_evidence_keeps_a_json_api_request_ordinary_under_loopback_server_requests` (:1279) and
 * `the_xml_style_read_and_the_form_upload_are_not_server_side` (:1377). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_server_side(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "server/seeded.txt");
  const s2_hdr_t k_shapes[][2] = {{{"x-none", NULL}, {"x-none", NULL}},
                                  {{"authorization", "Bearer ya29.not-checked"}, {"x-none", NULL}},
                                  {{"sec-fetch-mode", "cors"}, {"user-agent", "node"}}};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o?prefix=server/", k_shapes[i], 2U, NULL, "") == 200U);
    CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/server%2Fseeded.txt", k_shapes[i], 2U, NULL, "") == 200U);
    CHECK(a4_req(&a, "GET", "/download/storage/v1/b/" A4_BUCKET "/o/server%2Fseeded.txt?alt=media", k_shapes[i], 2U, NULL,
                 "") == 200U);
    CHECK(g_s2.body.len == 5U && memcmp(g_s2.body.ptr, "hello", 5U) == 0);
  }
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=server/up.txt&uploadType=media",
               A4_HDRS({"content-type", "text/plain"}), NULL, "written") == 200U);
  CHECK(a4_req(&a, "DELETE", "/storage/v1/b/" A4_BUCKET "/o/server%2Fup.txt", A4_NONE, NULL, "") == 204U);

  /* Counted as the server-side bypass. */
  static a4_obs_t obs[64];
  size_t before = a4_observations(&a, obs, 64U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_NONE, NULL, "") == 200U);
  CHECK(strcmp(a4_new_category(&a, before), "bypass") == 0);
  CHECK(a4_observations(&a, obs, 64U) == before + 1U && obs[before].admitted);

  /* The Firebase dialect still needs a token, whatever the credential. */
  (void)a4_seed(&a, "v0/guarded.txt");
  static const char *const k_auth[] = {NULL, "Bearer owner", "Bearer ya29.x", A4_CAPABILITY_AUTH};
  static const char *const k_fb[][2] = {{"GET", "/v0/b/" A4_BUCKET "/o"},
                                         {"GET", "/v0/b/" A4_BUCKET "/o/v0%2Fguarded.txt"},
                                         {"DELETE", "/v0/b/" A4_BUCKET "/o/v0%2Fguarded.txt"},
                                         {"POST", "/v0/b/" A4_BUCKET "/o?name=v0/new.txt&uploadType=media"}};
  for (size_t i = 0U; i < 4U; i++) {
    for (size_t j = 0U; j < 4U; j++) {
      CHECK(a4_req(&a, k_fb[j][0], k_fb[j][1], A4_HDRS({"authorization", k_auth[i]}), NULL, j == 3U ? "x" : "") == 403U);
      CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
    }
  }
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/v0%2Fguarded.txt", A4_NONE, NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/v0%2Fnew.txt", A4_NONE, NULL, "") == 404U);

  /* Browser evidence keeps a JSON API request ordinary. */
  (void)a4_seed(&a, "browser/guarded.txt");
  static const char *const k_evidence[][2] = {{"origin", "http://127.0.0.1:5173"},
                                              {"sec-fetch-site", "same-origin"},
                                              {"sec-fetch-dest", "empty"},
                                              {"referer", "http://127.0.0.1:5173/"},
                                              {"cookie", "session=1"}};
  static const char *const k_json[][2] = {
      {"GET", "/storage/v1/b/" A4_BUCKET "/o"},
      {"GET", "/storage/v1/b/" A4_BUCKET "/o/browser%2Fguarded.txt"},
      {"GET", "/download/storage/v1/b/" A4_BUCKET "/o/browser%2Fguarded.txt?alt=media"},
      {"POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=browser/new.txt&uploadType=media"},
      {"DELETE", "/storage/v1/b/" A4_BUCKET "/o/browser%2Fguarded.txt"}};
  for (size_t i = 0U; i < 5U; i++) {
    for (size_t j = 0U; j < 5U; j++) {
      CHECK(a4_req(&a, k_json[j][0], k_json[j][1], A4_HDRS({k_evidence[i][0], k_evidence[i][1]}), NULL,
                   j == 3U ? "x" : "") == 403U);
      CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
    }
  }
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/browser%2Fguarded.txt", A4_NONE, NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/browser%2Fnew.txt", A4_NONE, NULL, "") == 404U);
  /* An empty browser header is no evidence. */
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"cookie", ""}, {"referer", ""}), NULL, "") == 200U);

  /* The XML-style read and the form upload are what a page navigates to or posts: not server-side. */
  (void)a4_seed(&a, "xml/guarded.txt");
  CHECK(a4_req(&a, "GET", "/" A4_BUCKET "/xml/guarded.txt", A4_NONE, NULL, "") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  CHECK(a4_req(&a, "POST", "/" A4_BUCKET, A4_HDRS({"content-type", "multipart/form-data; boundary=x"}), NULL,
               "--x--\r\n") == 403U);
  CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  a4_close(&a);
}

/* Ports `a_resumable_upload_started_and_continued_server_side_passes_under_enforcement` (app_check_storage.rs:1397),
 * the loopback half of `a_browser_shaped_or_remote_continuation_of_a_resumable_session_is_refused_and_leaves_it_intact`
 * (:1450; the C listener accepts loopback peers only) and
 * `a_foreign_or_unknown_upload_id_is_still_not_found_for_a_server_side_request` (:1509). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_server_side_resumable(void) {
  memset(s4_aligned, 'a', 262144U);
  a4_env_t a;
  a4_open(&a, "enforced");
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&name=admin/resumable.bin",
               A4_HDRS({"content-type", "application/json"}, {"x-upload-content-type", "application/octet-stream"}), NULL,
               "{}") == 200U);
  char path[256];
  snprintf(path, sizeof(path), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=%s",
           a4_session_id(&a));
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes 0-262143/262147"}), NULL, s4_aligned) == 308U);
  CHECK(s2_header_is("range", "bytes=0-262143"));
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes */262147"}), NULL, "") == 308U);
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes 262144-262146/262147"}), NULL, "def") == 200U);
  CHECK(a4_req(&a, "GET", "/download/storage/v1/b/" A4_BUCKET "/o/admin%2Fresumable.bin?alt=media", A4_NONE, NULL, "") ==
        200U);
  CHECK(g_s2.body.len == 262147U && memcmp(g_s2.body.ptr, s4_aligned, 262144U) == 0 && memcmp(g_s2.body.ptr + 262144U, "def", 3U) == 0);

  /* A browser-shaped continuation is refused and leaves the session intact. */
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&name=admin/guarded.bin",
               A4_HDRS({"content-type", "application/json"}), NULL, "{}") == 200U);
  snprintf(path, sizeof(path), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=%s",
           a4_session_id(&a));
  static const char *const k_evidence[][2] = {{"origin", "http://127.0.0.1:5173"},
                                              {"sec-fetch-site", "same-origin"},
                                              {"sec-fetch-dest", "empty"},
                                              {"referer", "http://127.0.0.1:5173/"},
                                              {"cookie", "session=1"}};
  for (size_t i = 0U; i < 5U; i++) {
    CHECK(a4_req(&a, "PUT", path, A4_HDRS({k_evidence[i][0], k_evidence[i][1]}, {"content-range", "bytes 0-2/6"}), NULL,
                 "abc") == 403U);
  }
  /* A DELETE (cancel) from a page is refused too. */
  CHECK(a4_req(&a, "DELETE", path, A4_HDRS({"origin", "http://127.0.0.1:5173"}), NULL, "") == 403U);
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes */6"}), NULL, "") == 308U);
  CHECK(s2_header("range") == NULL);
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes 0-5/6"}), NULL, "abcdef") == 200U);

  /* An unknown or foreign upload ID answers as it does without App Check. */
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&name=admin/own.bin",
               A4_HDRS({"content-type", "application/json"}), NULL, "{}") == 200U);
  const char *session = a4_session_id(&a);
  CHECK(a4_req(&a, "PUT", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=not-a-session",
               A4_HDRS({"content-range", "bytes 0-2/6"}), NULL, "abc") == 404U);
  snprintf(path, sizeof(path), "/upload/storage/v1/b/other-bucket/o?uploadType=resumable&upload_id=%s", session);
  CHECK(a4_req(&a, "PUT", path, A4_HDRS({"content-range", "bytes 0-2/6"}), NULL, "abc") == 404U);
  CHECK(a4_req(&a, "PUT", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&upload_id=not-a-session",
               A4_HDRS({"origin", "http://127.0.0.1:5173"}, {"content-range", "bytes 0-2/6"}), NULL, "abc") == 403U);
  a4_close(&a);
}

/* Ports `a_firebase_client_credential_on_a_json_api_path_is_not_server_side` (app_check_storage.rs:1685). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_client_credential(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "fb/guarded.txt");
  static const char k_path[] = "/storage/v1/b/" A4_BUCKET "/o/fb%2Fguarded.txt";
  static const char *const k_client[] = {"Firebase not-a-real-token", "firebase not-a-real-token", "FIREBASE x",
                                         "  Firebase   x", "Firebase", "\tFirebase x"};
  for (size_t i = 0U; i < sizeof(k_client) / sizeof(k_client[0]); i++) {
    CHECK(a4_req(&a, "GET", k_path, A4_HDRS({"authorization", k_client[i]}), NULL, "") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  }
  static const char *const k_server[] = {"Bearer ya29.x", "Basic Zm9vOmJhcg==", "Firebaseish x", "Bearer Firebase"};
  for (size_t i = 0U; i < sizeof(k_server) / sizeof(k_server[0]); i++) {
    CHECK(a4_req(&a, "GET", k_path, A4_HDRS({"authorization", k_server[i]}), NULL, "") == 200U);
  }
  CHECK(a4_req(&a, "GET", k_path, A4_HDRS({"authorization", "Firebase not-a-real-token"}), a4_token(&a), "") == 200U);
  a4_close(&a);
}

/* Ports `a_request_whose_host_is_not_loopback_is_not_server_side` (app_check_storage.rs:1740). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_hosts(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "rebind/guarded.txt");
  static const char k_path[] = "/storage/v1/b/" A4_BUCKET "/o/rebind%2Fguarded.txt";
  static const char *const k_foreign[] = {"evil.example:9199",
                                          "evil.example",
                                          "localhost.:9199",
                                          "127.0.0.1.nip.io:9199",
                                          "localhost.evil.example:9199",
                                          "host.containers.internal:9199",
                                          "127.0.0.1@evil.example:9199",
                                          "127.0.0.1:99999",
                                          "127.0.0.1:65536",
                                          "127.0.0.1:",
                                          "127.0.0.1:9199:1",
                                          "127.0.0.01:9199",
                                          "127.1:9199",
                                          "::1",
                                          "[::1",
                                          "[::1]x",
                                          "[::ffff:127.0.0.1]:9199",
                                          "",
                                          NULL};
  static const char *const k_routes[][2] = {{"GET", k_path},
                                            {"GET", "/storage/v1/b/" A4_BUCKET "/o"},
                                            {"POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=rebind/new.txt&uploadType=media"},
                                            {"DELETE", k_path}};
  for (size_t i = 0U; i < sizeof(k_foreign) / sizeof(k_foreign[0]); i++) {
    for (size_t j = 0U; j < 4U; j++) {
      CHECK(a4_send(&a, k_foreign[i], k_routes[j][0], k_routes[j][1], A4_NONE, NULL, 0U, j == 2U ? "x" : "",
                    j == 2U ? 1U : 0U) == 403U);
      if (!a4_refused(&a, "APP_CHECK_REQUIRED")) fprintf(stderr, "a4: host %s\n", k_foreign[i] ? k_foreign[i] : "(none)");
    }
  }
  static const char *const k_loopback[] = {"127.0.0.1:9199", "127.0.0.1", "localhost:9199", "LOCALHOST:9199",
                                           "[::1]:9199",     "127.1.2.3:9199", "[::1]", "127.255.255.255:65535",
                                           "localhost:+80",  "[0:0:0:0:0:0:0:1]:9199", "[::0:1]:9199"};
  for (size_t i = 0U; i < sizeof(k_loopback) / sizeof(k_loopback[0]); i++) {
    if (a4_send(&a, k_loopback[i], "GET", k_path, A4_NONE, NULL, 0U, "", 0U) != 200U) {
      fprintf(stderr, "a4: loopback host %s: %u\n", k_loopback[i], g_s2.status);
      CHECK(false);
    }
  }
  /* Two `Host` fields are never loopback. */
  CHECK(a4_send(&a, A4_HOST, "GET", k_path, A4_HDRS({"Host", A4_HOST}), NULL, 0U, "", 0U) == 403U);
  CHECK(a4_req(&a, "GET", k_path, A4_NONE, NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o/rebind%2Fnew.txt", A4_NONE, NULL, "") == 404U);
  a4_close(&a);
}

/* Ports `the_short_bucket_spelling_is_server_side_and_a_browser_still_is_not` (app_check_storage.rs:1812). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_short_bucket(void) {
  for (int profile = 0; profile < 2; profile++) {
    a4_env_t a;
    a4_open_with(&a, "enforced", "loopback", profile == 0);
    static const char *const k_methods[] = {"GET", "PATCH"};
    for (size_t i = 0U; i < 2U; i++) {
      (void)a4_req(&a, k_methods[i], "/b/" A4_BUCKET, A4_NONE, NULL, "{}");
      CHECK(!a4_app_check_required(&a));
      CHECK(a4_req(&a, k_methods[i], "/b/" A4_BUCKET, A4_HDRS({"origin", "http://127.0.0.1:5173"}), NULL, "{}") == 403U);
      CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
    }
    a4_close(&a);
  }
}

/* Ports the loopback cases of `unenforced_observation_labels_follow_the_server_side_shape` (app_check_storage.rs:1855),
 * `unenforced_server_side_json_api_traffic_is_observed_as_bypass` (:2219) and
 * `storage_server_requests_spellings_round_trip` (:1939). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_observation_labels(void) {
  static const char *const k_modes[] = {"loopback", "capability"};
  for (size_t m = 0U; m < 2U; m++) {
    a4_env_t a;
    a4_open_with(&a, "unenforced", k_modes[m], true);
    (void)a4_seed(&a, "labels/o.txt");
    static a4_obs_t obs[64];
    static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o?prefix=labels/";
    struct {
      const char *host, *method, *path, *auth, *ct, *want;
    } k_cases[] = {
        {A4_HOST, "GET", k_list, NULL, NULL, "bypass"},
        {"evil.example:9199", "GET", k_list, NULL, NULL, "missing"},
        {A4_HOST, "GET", k_list, "Firebase t", NULL, "missing"},
        {A4_HOST, "GET", "/" A4_BUCKET "/labels/o.txt", NULL, NULL, "missing"},
        {A4_HOST, "POST", "/" A4_BUCKET, NULL, "multipart/form-data; boundary=x", "missing"},
    };
    for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
      size_t before = a4_observations(&a, obs, 64U);
      (void)a4_send(&a, k_cases[i].host, k_cases[i].method, k_cases[i].path,
                    A4_HDRS({"authorization", k_cases[i].auth}, {"content-type", k_cases[i].ct}), NULL, 0U, "x", 1U);
      CHECK(strncmp(a4_reason(&a), "APP_CHECK", 9U) != 0);
      const char *got = a4_new_category(&a, before);
      if (strcmp(got, k_cases[i].want) != 0) {
        fprintf(stderr, "a4: %s %s %s: %s, want %s\n", k_modes[m], k_cases[i].method, k_cases[i].path, got,
                k_cases[i].want);
        CHECK(false);
      }
    }
    a4_close(&a);
  }

  /* Server-side traffic under `unenforced`: the bypass label, admitted; near misses are `missing`, still admitted. */
  a4_env_t a;
  a4_open(&a, "unenforced");
  (void)a4_seed(&a, "obs/admin.txt");
  static a4_obs_t obs[64];
  size_t before = a4_observations(&a, obs, 64U);
  static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o?prefix=obs/";
  CHECK(a4_req(&a, "GET", k_list, A4_NONE, NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"sec-fetch-mode", "cors"}), NULL, "") == 200U);
  CHECK(a4_req(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=obs/up.txt&uploadType=media",
               A4_HDRS({"content-type", "text/plain"}), NULL, "hello") == 200U);
  CHECK(a4_observations(&a, obs, 64U) == before + 3U);
  for (size_t i = before; i < before + 3U; i++) CHECK(strcmp(obs[i].category, "bypass") == 0 && obs[i].admitted);
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"origin", "http://127.0.0.1:5173"}), NULL, "") != 403U);
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"sec-fetch-site", "same-origin"}), NULL, "") != 403U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o", A4_NONE, NULL, "") != 403U);
  CHECK(a4_observations(&a, obs, 64U) == before + 6U);
  for (size_t i = before + 3U; i < before + 6U; i++) CHECK(strcmp(obs[i].category, "missing") == 0 && obs[i].admitted);
  a4_close(&a);

  /* The two spellings and nothing else. */
  femu_appcheck_t *ac = femu_appcheck_create();
  CHECK(ac != NULL);
  char err[256], doc[256];
  static const char *const k_ok[] = {"loopback", "capability"};
  for (size_t i = 0U; i < 2U; i++) {
    snprintf(doc, sizeof(doc), "{\"enabled\":true,\"storageServerRequests\":\"%s\"}", k_ok[i]);
    CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr(doc), err, sizeof(err)));
  }
  static const char *const k_bad[] = {"\"\"", "\"Loopback\"", "\"LOOPBACK\"", "\"capability \"", "\"all\"", "\"off\"",
                                      "\"true\"", "true", "null", "1", "[\"loopback\"]", "\"loop\\u0000back\""};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    snprintf(doc, sizeof(doc), "{\"enabled\":true,\"storageServerRequests\":%s}", k_bad[i]);
    CHECK(!femu_appcheck_configure(ac, femu_slice_from_cstr(doc), err, sizeof(err)));
    CHECK(strstr(err, "storageServerRequests") != NULL);
  }
  femu_appcheck_destroy(ac);
}

/* The reference's route table (`server_side_properties::routes`): method, path, a Cloud Storage JSON API route. */
static const struct {
  const char *method, *path;
  bool json_api;
} k_a4_routes[] = {
      {"GET", "/storage/v1/b/" A4_BUCKET "/o", true},
      {"GET", "/storage/v1/b/" A4_BUCKET "/o/p%2Fo.txt", true},
      {"GET", "/download/storage/v1/b/" A4_BUCKET "/o/p%2Fo.txt?alt=media", true},
      {"GET", "/storage/v1/b/" A4_BUCKET, true},
      {"GET", "/b/" A4_BUCKET "/o", true},
      {"GET", "/b", true},
      {"GET", "/b/" A4_BUCKET, true},
      {"PATCH", "/b/" A4_BUCKET, true},
      {"GET", "/storage/v1/b", true},
      {"POST", "/storage/v1/b", true},
      {"POST", "/b", true},
      {"DELETE", "/b/" A4_BUCKET, true},
      {"POST", "/storage/v1/b/" A4_BUCKET "/o/p%2Fo.txt/copyTo/b/" A4_BUCKET "/o/copy.txt", true},
      {"POST", "/b/" A4_BUCKET "/o/p%2Fo.txt/acl", true},
      {"DELETE", "/b/" A4_BUCKET "/o/p%2Fo.txt/acl/allUsers", true},
      {"POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=u.txt&uploadType=media", true},
      {"PATCH", "/storage/v1/b/" A4_BUCKET "/o/p%2Fo.txt", true},
      {"POST", "/" A4_BUCKET, false},
      {"GET", "/v0/b/" A4_BUCKET "/o", false},
      {"GET", "/v0/b/" A4_BUCKET "/o/p%2Fo.txt", false},
      {"GET", "/" A4_BUCKET "/p/o.txt", false},
      /* Beyond the reference's table: the Firebase root, the catch-all and the XML DELETE are no JSON API route. */
      {"GET", "/v0", false},
      {"POST", "/storage/v1/not-implemented", false},
      {"DELETE", "/" A4_BUCKET "/p/o.txt", false},
};

/* Ports `every_json_api_route_is_server_side_and_no_other_route_is` (app_check_storage.rs:1967). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_routes(void) {
  static const char *const k_modes[] = {"loopback", "capability"};
  for (size_t m = 0U; m < 2U; m++) {
    a4_env_t a;
    a4_open_with(&a, "enforced", k_modes[m], true);
    for (size_t i = 0U; i < sizeof(k_a4_routes) / sizeof(k_a4_routes[0]); i++) {
      (void)a4_req(&a, k_a4_routes[i].method, k_a4_routes[i].path, A4_NONE, NULL, "");
      bool admitted = !a4_app_check_required(&a);
      if (admitted != (m == 0U && k_a4_routes[i].json_api)) {
        fprintf(stderr, "a4: %s: %s %s -> %u %.*s\n", k_modes[m], k_a4_routes[i].method, k_a4_routes[i].path, g_s2.status,
                (int)g_s2.body.len, (const char *)g_s2.body.ptr);
        CHECK(false);
      }
    }
    a4_close(&a);
  }
}

/* Ports `the_storage_enforcement_matrix_holds_for_every_mode_and_credential_state` (app_check_storage.rs:2088). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_matrix(void) {
  static const char *const k_modes[] = {"off", "unenforced", "enforced"};
  for (size_t m = 0U; m < 3U; m++) {
    a4_env_t a;
    a4_open(&a, k_modes[m]);
    const char *states[7][2] = {{"missing", NULL},
                                {"valid", a4_token(&a)},
                                {"malformed", "not-a-jwt"},
                                {"bad signature", a4_bad_signature(&a)},
                                {"expired", a4_token_at(&a, "demo-app", A4_APP, A4_START - 7200)},
                                {"wrong project", a4_token_at(&a, "demo-other", A4_OTHER_APP, A4_START)},
                                {"unknown app", a4_unknown_app(&a)}};
    for (size_t i = 0U; i < 7U; i++) {
      char target[128];
      snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o?name=m%zu.txt&uploadType=media", i);
      uint16_t got = a4_req(&a, "POST", target, A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), states[i][1], "hello");
      if (m == 2U && i != 1U) {
        CHECK(got == 403U);
        CHECK(a4_refused(&a, i == 0U ? "APP_CHECK_REQUIRED" : "APP_CHECK_INVALID"));
        /* The answer never names why the credential failed, nor echoes it. */
        CHECK(!sp_body_has(&(sp_world_t){.body = g_s2.body}, "EXPIRED") &&
              !sp_body_has(&(sp_world_t){.body = g_s2.body}, "SIGNATURE") &&
              (states[i][1] == NULL || !sp_body_has(&(sp_world_t){.body = g_s2.body}, states[i][1])));
      } else if (got != 200U) {
        fprintf(stderr, "a4: %s must admit %s: %u\n", k_modes[m], states[i][0], got);
        CHECK(false);
      }
    }
    a4_close(&a);
  }
}

/* Ports `the_storage_transport_refuses_duplicate_folded_empty_and_oversized_app_check_fields` (app_check_storage.rs:2139),
 * with a NUL, control bytes and a non-ASCII byte added. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_header_contract(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *valid = a4_token(&a);
  size_t vlen = strlen(valid);
  char *folded = (char *)femu_arena_alloc(&a.e.arena, 2U * vlen + 2U);
  CHECK(folded != NULL);
  snprintf(folded, 2U * vlen + 2U, "%s,%s", valid, valid);
  char *oversized = (char *)femu_arena_alloc(&a.e.arena, 16U * 1024U + 2U);
  CHECK(oversized != NULL);
  memset(oversized, 'a', 16U * 1024U + 1U);
  oversized[16U * 1024U + 1U] = '\0';
  char *with_ctl = (char *)femu_arena_alloc(&a.e.arena, vlen + 2U);
  CHECK(with_ctl != NULL);
  snprintf(with_ctl, vlen + 2U, "%s\x01", valid);
  char *with_high = (char *)femu_arena_alloc(&a.e.arena, vlen + 2U);
  CHECK(with_high != NULL);
  snprintf(with_high, vlen + 2U, "%s\xff", valid);
  const char *const twice[] = {valid, valid};
  const char *const *cases[] = {twice, (const char *const[]){folded}, (const char *const[]){""},
                                (const char *const[]){oversized}, (const char *const[]){with_ctl},
                                (const char *const[]){with_high}, (const char *const[]){" "}};
  const size_t counts[] = {2U, 1U, 1U, 1U, 1U, 1U, 1U};
  for (size_t i = 0U; i < sizeof(counts) / sizeof(counts[0]); i++) {
    CHECK(a4_send(&a, A4_HOST, "POST", "/v0/b/" A4_BUCKET "/o?name=hdr.txt&uploadType=media",
                  A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), cases[i], counts[i], "hello", 5U) == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  }
  /* A NUL inside the value. */
  {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    static const uint8_t k_nul[] = {'a', '.', 'b', 0, '.', 'c'};
    req.method = femu_slice_from_cstr("POST");
    req.path_raw = femu_slice_from_cstr("/v0/b/" A4_BUCKET "/o");
    req.query_raw = femu_slice_from_cstr("name=hdr.txt&uploadType=media");
    req.body = femu_slice_from_cstr("hello");
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr(A4_HOST)};
    req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
    req.headers[2] = (femu_http_header_t){femu_slice_from_cstr("X-Firebase-AppCheck"), femu_slice_from_bytes(k_nul, 6U)};
    req.header_count = 3U;
    const char *reason = NULL;
    memset(&g_s2, 0, sizeof(g_s2));
    CHECK(femu_test_storage_serve(&a.e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(a.now, 0U),
                                   &a.e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
    CHECK(a4_refused(&a, "APP_CHECK_INVALID"));
  }
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/hdr.txt", A4_HDRS(A4_OWNER), valid, "") == 404U);
  a4_close(&a);
}

/* Ports `storage_observations_name_the_operation_and_never_carry_the_token` (app_check_storage.rs:2179). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_observations(void) {
  a4_env_t a;
  a4_open(&a, "unenforced");
  const char *token = a4_token(&a);
  (void)a4_req(&a, "POST", "/v0/b/" A4_BUCKET "/o?name=obs.txt&uploadType=media",
               A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), token, "hello");
  (void)a4_req(&a, "DELETE", "/v0/b/" A4_BUCKET "/o/obs.txt", A4_HDRS(A4_OWNER), "junk", "");
  (void)a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o", A4_HDRS(A4_OWNER), "junk", "");
  (void)a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o/obs.txt", A4_HDRS(A4_OWNER), "junk", "");
  (void)a4_req(&a, "PATCH", "/v0/b/" A4_BUCKET "/o/obs.txt", A4_HDRS(A4_OWNER), "junk", "{}");
  (void)a4_req(&a, "GET", "/v0", A4_HDRS(A4_OWNER), "junk", "");
  static a4_obs_t obs[16];
  CHECK(a4_observations(&a, obs, 16U) == 6U);
  CHECK(strcmp(obs[0].operation, "storage.upload") == 0 && strcmp(obs[0].app_id, A4_APP) == 0);
  CHECK(strcmp(obs[1].operation, "storage.delete") == 0 && strcmp(obs[1].app_id, "unknown") == 0);
  CHECK(strcmp(obs[2].operation, "storage.list") == 0);
  CHECK(strcmp(obs[3].operation, "storage.read") == 0);
  CHECK(strcmp(obs[4].operation, "storage.upload") == 0);
  CHECK(strcmp(obs[5].operation, "storage.request") == 0);
  femu_slice_t json;
  CHECK(femu_appcheck_observations_json(a.ac, femu_slice_from_cstr("default"), femu_slice_from_cstr("demo-app"), &a.e.arena,
                                        &json));
  CHECK(!sp_body_has(&(sp_world_t){.body = json}, token));
  a4_close(&a);
}

/* Ports `an_off_storage_service_classifies_nothing` (app_check_storage.rs:2309). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_off(void) {
  a4_env_t a;
  a4_open(&a, "off");
  const char *const junk[] = {"junk", "junk"};
  CHECK(a4_send(&a, A4_HOST, "POST", "/v0/b/" A4_BUCKET "/o?name=off.txt&uploadType=media",
                A4_HDRS(A4_OWNER, {"content-type", "text/plain"}), junk, 2U, "hello", 5U) == 200U);
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"origin", "http://127.0.0.1:5173"}), NULL, "") == 200U);
  static a4_obs_t obs[4];
  CHECK(a4_observations(&a, obs, 4U) == 0U);
  a4_close(&a);
}

/* Ports the request-level halves of `the_storage_listener_forwards_the_app_check_field_and_refuses_duplicates`
 * (app_check_storage.rs:2352), `the_storage_listener_admits_server_side_json_api_requests_only` (:2399),
 * `a_non_ascii_browser_header_still_keeps_the_request_ordinary` (:2438) and
 * `a_duplicated_browser_or_authorization_header_still_keeps_the_request_ordinary` (:2503). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_transport_evidence(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  (void)a4_seed(&a, "dup/o.txt");
  static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o?prefix=dup/";
  /* A duplicated browser header or `Authorization` is present, never absent. */
  const s2_hdr_t k_dups[][2] = {
      {{"Sec-Fetch-Site", "same-origin"}, {"Sec-Fetch-Site", "same-origin"}},
      {{"Sec-Fetch-Dest", "empty"}, {"Sec-Fetch-Dest", "empty"}},
      {{"Cookie", "a=1"}, {"Cookie", "b=2"}},
      {{"Referer", "http://127.0.0.1:5173/"}, {"Referer", "http://127.0.0.1:5173/"}},
      {{"Authorization", "Firebase a"}, {"Authorization", "Firebase b"}},
      {{"Authorization", "Bearer a"}, {"Authorization", "Firebase b"}},
      {{"Authorization", "Bearer a"}, {"Authorization", "Bearer b"}},
      {{"Cookie", ""}, {"Cookie", ""}},
  };
  for (size_t i = 0U; i < sizeof(k_dups) / sizeof(k_dups[0]); i++) {
    CHECK(a4_req(&a, "GET", k_list, k_dups[i], 2U, NULL, "") == 403U);
    CHECK(a4_refused(&a, "APP_CHECK_REQUIRED"));
  }
  /* Two `Origin` fields are refused outright. */
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"Origin", "http://127.0.0.1:5173"}, {"Origin", "http://127.0.0.1:5173"}), NULL,
               "") == 403U);
  CHECK(sp_body_has(&(sp_world_t){.body = g_s2.body}, "forbidden origin"));
  /* A header that is not evidence may repeat. */
  const s2_hdr_t k_benign[][2] = {
      {{"X-Goog-Hash", "crc32c=AAAAAA=="}, {"X-Goog-Hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg=="}},
      {{"Range", "bytes=0-1"}, {"Range", "bytes=2-3"}},
      {{"Sec-Fetch-Mode", "cors"}, {"Sec-Fetch-Mode", "cors"}},
      {{"Sec-Fetch-Mode", "cors"}, {"x-none", NULL}},
  };
  for (size_t i = 0U; i < sizeof(k_benign) / sizeof(k_benign[0]); i++) {
    CHECK(a4_req(&a, "GET", k_list, k_benign[i], 2U, NULL, "") == 200U);
  }
  /* A non-ASCII browser header is evidence: presence decides, not the decoded value. */
  static const char *const k_names[] = {"Cookie", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Origin"};
  for (size_t i = 0U; i < 5U; i++) {
    CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({k_names[i], "\xff\xfex"}), NULL, "") == 403U);
  }
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_HDRS({"Authorization", "Firebase \xffx"}), NULL, "") ==
        403U);
  /* Without evidence the JSON API is server-side again, and the Firebase dialect never is. */
  CHECK(a4_req(&a, "GET", "/storage/v1/b/" A4_BUCKET "/o", A4_NONE, NULL, "") == 200U);
  CHECK(a4_req(&a, "GET", "/v0/b/" A4_BUCKET "/o", A4_NONE, NULL, "") == 403U);
  a4_close(&a);
}

/* Ports `the_storage_preflight_allows_the_app_check_request_header` (app_check_storage.rs:2580). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_preflight(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  CHECK(a4_req(&a, "OPTIONS", "/v0/b/" A4_BUCKET "/o",
               A4_HDRS({"Origin", "http://localhost:5173"}, {"Access-Control-Request-Method", "POST"},
                       {"Access-Control-Request-Headers", "authorization,x-firebase-appcheck"}),
               NULL, "") == 204U);
  const char *allowed = s2_header("access-control-allow-headers");
  CHECK(allowed != NULL && strstr(allowed, "x-firebase-appcheck") != NULL);
  a4_close(&a);
}

/* Sends `method target` whose headers are byte slices (a NUL or control byte is kept), at the environment's clock. */
static uint16_t a4_send_bytes(a4_env_t *a, const char *method, const char *target, const femu_http_header_t *headers,
                              size_t count, const char *body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_cstr(body);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target))
                           : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  for (size_t i = 0U; i < count; i++) req.headers[i] = headers[i];
  req.header_count = count;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_test_storage_serve(&a->e.svc, &req, femu_slice_from_cstr("demo-app"), femu_i128_from_sec_nanos(a->now, 0U),
                                 &a->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
  return g_s2.status;
}

static femu_http_header_t a4_hdr(const char *name, const void *value, size_t len) {
  return (femu_http_header_t){femu_slice_from_cstr(name), femu_slice_from_bytes((const uint8_t *)value, len)};
}

/* Whether `name` exists in the bucket, read with the owner credential; the last answer is kept. */
static bool a4_exists(a4_env_t *a, const char *name) {
  s2_answer_t saved = g_s2;
  char target[256];
  snprintf(target, sizeof(target), "/storage/v1/b/" A4_BUCKET "/o/%s", name);
  uint16_t status = a4_req(a, "GET", target, A4_HDRS(A4_OWNER), NULL, "");
  g_s2 = saved;
  return status == 200U;
}

/* Security regression: a credential, capability, host or download token altered by a NUL byte, a control byte, a
 * case change or excessive length never admits a request, and a refused write leaves nothing behind. The exact
 * values (a valid token, the capability header, a loopback host, the object's download token) are each admitted, so
 * every refusal below is the alteration's. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_hostile_input(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  const char *token = a4_token(&a);
  size_t token_len = strlen(token);
  static const char k_upload[] = "/v0/b/" A4_BUCKET "/o?name=hostile.txt&uploadType=media";
  femu_http_header_t h[4];

  /* The token (with the owner credential, so the rules admit): exact admits; with a NUL or control byte appended or
   * substituted, doubled, or 64 KiB long, never. */
  h[0] = a4_hdr("Host", A4_HOST, strlen(A4_HOST));
  h[1] = a4_hdr("Content-Type", "text/plain", 10U);
  h[2] = a4_hdr("X-Firebase-AppCheck", token, token_len);
  h[3] = a4_hdr("Authorization", "Bearer owner", 12U);
  CHECK(a4_send_bytes(&a, "POST", "/v0/b/" A4_BUCKET "/o?name=exact.txt&uploadType=media", h, 4U, "x") == 200U);
  char *altered = (char *)femu_arena_alloc(&a.e.arena, 2U * token_len + 2U);
  CHECK(altered != NULL);
  const char k_bytes[] = {'\0', '\x01', '\x1f', '\x7f', '\n'};
  for (size_t i = 0U; i < sizeof(k_bytes); i++) {
    memcpy(altered, token, token_len);
    altered[token_len] = k_bytes[i];
    h[2] = a4_hdr("X-Firebase-AppCheck", altered, token_len + 1U);
    CHECK(a4_send_bytes(&a, "POST", k_upload, h, 4U, "x") == 403U);
    altered[token_len / 2U] = k_bytes[i];
    h[2] = a4_hdr("X-Firebase-AppCheck", altered, token_len);
    CHECK(a4_send_bytes(&a, "POST", k_upload, h, 4U, "x") == 403U);
  }
  memcpy(altered, token, token_len);
  memcpy(altered + token_len, token, token_len);
  h[2] = a4_hdr("X-Firebase-AppCheck", altered, 2U * token_len);
  CHECK(a4_send_bytes(&a, "POST", k_upload, h, 4U, "x") == 403U);
  /* A 64 KiB token of one byte. */
  enum { k_long = 65536 };
  static char huge[k_long];
  memset(huge, 'a', k_long);
  h[2] = a4_hdr("X-Firebase-AppCheck", huge, k_long);
  CHECK(a4_send_bytes(&a, "POST", k_upload, h, 4U, "x") == 403U);
  CHECK(!a4_exists(&a, "hostile.txt"));

  /* The capability: exact admits a JSON API read; altered, it is no credential. */
  static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o";
  static const char k_cap[] = A4_CAPABILITY_AUTH;
  size_t cap_len = sizeof(k_cap) - 1U;
  h[1] = a4_hdr("Authorization", k_cap, cap_len);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 200U);
  char cap[sizeof(k_cap) + 1U];
  memcpy(cap, k_cap, sizeof(k_cap));
  cap[cap_len] = '\0';
  h[1] = a4_hdr("Authorization", cap, cap_len + 1U);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 403U);
  CHECK(a4_app_check_required(&a));
  cap[cap_len - 2U] = '\x01';
  h[1] = a4_hdr("Authorization", cap, cap_len);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 403U);
  memcpy(cap, k_cap, sizeof(k_cap));
  cap[0] = 'b';
  h[1] = a4_hdr("Authorization", cap, cap_len);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 403U);
  h[1] = a4_hdr("Authorization", k_cap, cap_len - 1U);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 403U);
  h[1] = a4_hdr("Authorization", huge, k_long);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 2U, "") == 403U);
  /* Sent twice, the exact capability is no credential either (a duplicate fails closed). */
  h[1] = a4_hdr("Authorization", k_cap, cap_len);
  h[2] = a4_hdr("Authorization", k_cap, cap_len);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 3U, "") == 403U);
  /* A capability-authenticated write is refused once the capability is altered: nothing is created. */
  cap[0] = 'B';
  cap[cap_len - 1U] = '\0';
  h[1] = a4_hdr("Authorization", cap, cap_len);
  h[2] = a4_hdr("Content-Type", "text/plain", 10U);
  CHECK(a4_send_bytes(&a, "POST", "/upload/storage/v1/b/" A4_BUCKET "/o?name=hostile.txt&uploadType=media", h, 3U,
                      "x") == 403U);
  CHECK(!a4_exists(&a, "hostile.txt"));
  a4_close(&a);

  /* The host: under `loopback` an exact loopback host is server-side; one carrying a NUL, a control byte or a
   * userinfo is not, and a long host is not. */
  a4_open(&a, "enforced");
  static const char *const k_hosts[] = {"127.0.0.1:9199", "localhost", "[::1]:9199"};
  for (size_t i = 0U; i < 3U; i++) {
    h[0] = a4_hdr("Host", k_hosts[i], strlen(k_hosts[i]));
    CHECK(a4_send_bytes(&a, "GET", k_list, h, 1U, "") == 200U);
  }
  static const struct {
    const char *bytes;
    size_t len;
  } k_bad_hosts[] = {
      {"127.0.0.1\0.evil.example", 23U}, {"localhost\0", 10U}, {"localhost\x01", 10U}, {"local\x7fhost", 10U},
      {"127.0.0.1:9199\r\n", 16U},       {"me@127.0.0.1", 12U}, {"127.0.0.1 ", 10U},  {"\0", 1U},
  };
  for (size_t i = 0U; i < sizeof(k_bad_hosts) / sizeof(k_bad_hosts[0]); i++) {
    h[0] = a4_hdr("Host", k_bad_hosts[i].bytes, k_bad_hosts[i].len);
    CHECK(a4_send_bytes(&a, "GET", k_list, h, 1U, "") == 403U);
    CHECK(a4_app_check_required(&a));
  }
  memcpy(huge, "localhost:", 10U);
  memset(huge + 10, '9', k_long - 10);
  h[0] = a4_hdr("Host", huge, k_long);
  CHECK(a4_send_bytes(&a, "GET", k_list, h, 1U, "") == 403U);

  /* The download token: exact admits a Firebase read; altered by a NUL, a control byte or a case change, never. */
  const char *download = a4_seed(&a, "tokened.txt");
  char target[512];
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/tokened.txt?alt=media&token=%s", download);
  CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 200U);
  static const char *const k_suffixes[] = {"%00", "%01", "x"};
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/tokened.txt?alt=media&token=%s%s", download, k_suffixes[i]);
    CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 403U);
    CHECK(a4_app_check_required(&a));
  }
  char upper[128];
  snprintf(upper, sizeof(upper), "%s", download);
  for (size_t i = 0U; upper[i] != '\0'; i++) if (upper[i] >= 'a' && upper[i] <= 'z') upper[i] = (char)(upper[i] - 32);
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/tokened.txt?alt=media&token=%s", upper);
  CHECK(a4_req(&a, "GET", target, A4_NONE, NULL, "") == 403U);
  /* A download token admits only a read: a delete with it is refused and the object stays. */
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o/tokened.txt?token=%s", download);
  CHECK(a4_req(&a, "DELETE", target, A4_NONE, NULL, "") == 403U);
  CHECK(a4_exists(&a, "tokened.txt"));
  a4_close(&a);
}

/* Ports `admission_is_the_conjunction_of_route_peer_and_browser_evidence` (app_check_storage.rs:2036), over the whole
 * product instead of samples: every route of the table x each subset of the five browser evidence fields x
 * `Sec-Fetch-Mode` x an end user's `Firebase` credential x four hosts x `loopback`/`capability`, under `enforced`
 * without an App Check token. A request is admitted exactly when it is a JSON API route without browser evidence or
 * client credential, its host is loopback and the setting is `loopback`. The reference's `remote` factor does not
 * apply: the C listener binds loopback only (verification/pict/storage-appcheck-admission.pict is its pairwise
 * model; this test covers every one of its rows). */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_admission_conjunction(void) {
  static const char *const k_evidence[5][2] = {{"origin", "http://127.0.0.1:5173"},
                                                {"sec-fetch-site", "same-origin"},
                                                {"sec-fetch-dest", "empty"},
                                                {"referer", "http://127.0.0.1:5173/"},
                                                {"cookie", "session=1"}};
  static const char *const k_hosts[4] = {"127.0.0.1:9199", "localhost:9199", "evil.example:9199", NULL};
  static const char *const k_modes[2] = {"loopback", "capability"};
  size_t admitted_count = 0U;
  for (size_t m = 0U; m < 2U; m++) {
    for (size_t r = 0U; r < sizeof(k_a4_routes) / sizeof(k_a4_routes[0]); r++) {
      a4_env_t a;
      a4_open_with(&a, "enforced", k_modes[m], true);
      for (unsigned bits = 0U; bits < 128U; bits++) {
        for (size_t h = 0U; h < 4U; h++) {
          s2_hdr_t extra[7];
          size_t n = 0U;
          for (size_t e = 0U; e < 5U; e++) {
            if ((bits & (1U << e)) != 0U) extra[n++] = (s2_hdr_t){k_evidence[e][0], k_evidence[e][1]};
          }
          bool sec_fetch_mode = (bits & 32U) != 0U, client_credential = (bits & 64U) != 0U;
          if (sec_fetch_mode) extra[n++] = (s2_hdr_t){"sec-fetch-mode", "cors"};
          if (client_credential) extra[n++] = (s2_hdr_t){"authorization", "Firebase not-a-real-token"};
          (void)a4_send(&a, k_hosts[h], k_a4_routes[r].method, k_a4_routes[r].path, extra, n, NULL, 0U, "", 0U);
          bool admitted = !a4_app_check_required(&a);
          bool expected = m == 0U && k_a4_routes[r].json_api && (bits & 31U) == 0U && !client_credential && h < 2U;
          if (admitted != expected) {
            fprintf(stderr, "a4: %s %s %s bits=%u host=%s -> %u\n", k_modes[m], k_a4_routes[r].method,
                    k_a4_routes[r].path, bits, k_hosts[h] != NULL ? k_hosts[h] : "(none)", g_s2.status);
            CHECK(false);
          }
          admitted_count += admitted ? 1U : 0U;
        }
      }
      a4_close(&a);
    }
  }
  /* 17 JSON API routes x 2 (`Sec-Fetch-Mode`) x 2 loopback hosts under `loopback`. */
  CHECK(admitted_count == 17U * 2U * 2U);
}

/* --- Resumable checksums (storage.rs) --- */

/* The path part of the last JSON API resumable start's `location`. */
static const char *a4_location_path(a4_env_t *a) {
  const char *url = s2_header("location");
  CHECK(url != NULL);
  static const char k_prefix[] = "http://" A4_HOST;
  CHECK(strncmp(url, k_prefix, sizeof(k_prefix) - 1U) == 0);
  return a4_cstr(a, femu_slice_from_cstr(url + sizeof(k_prefix) - 1U));
}

static uint16_t a4_v0_start(a4_env_t *a, const char *name, const char *metadata) {
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" A4_BUCKET "/o?name=%s", name);
  return a4_req(a, "POST", target,
                A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                        {"content-type", "application/json"}),
                NULL, metadata);
}

static uint16_t a4_json_start(a4_env_t *a, const char *name, const char *metadata) {
  char target[256];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=resumable&name=%s", name);
  return a4_req(a, "POST", target, A4_HDRS(A4_OWNER, {"content-type", "application/json"}), NULL, metadata);
}

/* Ports `resumable_uploads_verify_declared_checksums_only_under_strict` (storage.rs:8779): a checksum declared in a
 * resumable start's metadata is verified when the upload completes, and a malformed one refuses the start, under
 * strict only; the emulator profile keeps the official emulator's acceptance. */
static FEMU_TEST_NOINLINE void test_strict_storage4_resumable_checksums(void) {
  static const char k_wrong[] = "AAAAAAAAAAAAAAAAAAAAAA==";
  for (int strict = 1; strict >= 0; strict--) {
    a4_env_t a;
    a4_open_with(&a, "off", "loopback", strict != 0);
    uint16_t want_refused = strict != 0 ? 400U : 200U;
    /* Firebase dialect: a wrong md5Hash in the start metadata is found at finalize. */
    CHECK(a4_v0_start(&a, "w.bin", "{\"name\":\"w.bin\",\"md5Hash\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}") == 200U);
    const char *session = a4_session_path(&a);
    CHECK(a4_req(&a, "POST", session,
                 A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"},
                         {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}),
                 NULL, "hello") == want_refused);
    CHECK(a4_exists(&a, "w.bin") == (strict == 0));
    CHECK(a4_v0_start(&a, "c.bin", "{\"name\":\"c.bin\",\"crc32c\":\"AAA\"}") == want_refused);
    CHECK(a4_v0_start(&a, "m.bin", "{\"name\":\"m.bin\",\"md5Hash\":\"!not-base64!\"}") == want_refused);
    /* The right declaration is accepted in both profiles. */
    CHECK(a4_v0_start(&a, "r.bin", "{\"name\":\"r.bin\",\"md5Hash\":\"XUFAKrxLKna5cZ2REBfFkg==\",\"crc32c\":\"mnG7TA==\"}") ==
          200U);
    session = a4_session_path(&a);
    CHECK(a4_req(&a, "POST", session,
                 A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"},
                         {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}),
                 NULL, "hello") == 200U);

    /* JSON API: the same declarations in the start metadata, found at the last chunk. */
    char metadata[96];
    snprintf(metadata, sizeof(metadata), "{\"md5Hash\":\"%s\"}", k_wrong);
    CHECK(a4_json_start(&a, "j.bin", metadata) == 200U);
    const char *location = a4_location_path(&a);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER), NULL, "hello") == want_refused);
    CHECK(a4_exists(&a, "j.bin") == (strict == 0));
    CHECK(a4_json_start(&a, "j.bin", "{\"crc32c\":\"AAA\"}") == want_refused);
    /* A wrong crc32c is checked at finalization, not on a probe. */
    CHECK(a4_json_start(&a, "k.bin", "{\"crc32c\":\"AAAAAA==\"}") == 200U);
    location = a4_location_path(&a);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */5"}), NULL, "") == 308U);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes 0-4/5"}), NULL, "hello") ==
          want_refused);
    CHECK(a4_exists(&a, "k.bin") == (strict == 0));
    if (strict != 0) {
      /* The mismatch ends the session: the client has to start a new one. */
      CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */5"}), NULL, "") != 308U);
      CHECK(!a4_exists(&a, "k.bin"));
    }
    /* A checksum declared on the finalizing request joins the start's (`finalize_resumable`); a malformed one is
     * refused and leaves the session open. */
    CHECK(a4_json_start(&a, "f.bin", "{}") == 200U);
    location = a4_location_path(&a);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */5"}), NULL, "") == 308U);
    CHECK(a4_req(&a, "PUT", location,
                 A4_HDRS(A4_OWNER, {"content-range", "bytes 0-4/5"}, {"x-goog-hash", "md5=abc"}), NULL,
                 "hello") == want_refused);
    if (strict != 0) {
      CHECK(s2_body_has("checksum mismatch: Provided value (abc) is not a base64-encoded 128-bit MD5 hash."));
      /* The chunk was appended before the refusal. The status query reports it without publishing the object. */
      CHECK(!a4_exists(&a, "f.bin"));
      CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */5"}), NULL, "") == 308U);
      CHECK(s2_header_is("range", "bytes=0-4"));
      CHECK(!a4_exists(&a, "f.bin"));
      CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes 5-*/*"}), NULL, "") == 200U);
      CHECK(a4_exists(&a, "f.bin"));
      CHECK(a4_json_start(&a, "f.bin", "{}") == 200U);
      location = a4_location_path(&a);
      CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */5"}), NULL, "") == 308U);
      CHECK(a4_req(&a, "DELETE", "/storage/v1/b/" A4_BUCKET "/o/f.bin", A4_HDRS(A4_OWNER), NULL, "") == 204U);
      CHECK(a4_req(&a, "PUT", location,
                   A4_HDRS(A4_OWNER, {"content-range", "bytes 0-4/5"}, {"x-goog-hash", "md5=1B2M2Y8AsgTpgAmY7PhCfg=="}),
                   NULL, "hello") == 400U);
      CHECK(s2_body_has("checksum mismatch: md5 1B2M2Y8AsgTpgAmY7PhCfg== declared, XUFAKrxLKna5cZ2REBfFkg== received"));
      CHECK(!a4_exists(&a, "f.bin"));
      CHECK(a4_json_start(&a, "g.bin", "{}") == 200U);
      location = a4_location_path(&a);
      CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"x-goog-hash", "crc32c=mnG7TA==,md5=XUFAKrxLKna5cZ2REBfFkg=="}),
                   NULL, "hello") == 200U);
      CHECK(a4_exists(&a, "g.bin"));
      /* The Firebase dialect's refusal of a mismatch at finalize carries the same words. */
      CHECK(a4_v0_start(&a, "v.bin", "{\"name\":\"v.bin\",\"crc32c\":\"AAAAAA==\"}") == 200U);
      session = a4_session_path(&a);
      CHECK(a4_req(&a, "POST", session,
                   A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"},
                           {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}),
                   NULL, "hello") == 400U);
      CHECK(s2_body_has("checksum mismatch: crc32c AAAAAA== declared, mnG7TA== received"));
    }
    a4_close(&a);
  }
}

/* Ports `strict_resumable_308_carries_the_running_checksums` (storage.rs:10619): under strict a 308 that names a
 * range carries the checksums of the bytes held; the emulator profile sends none, and neither profile on a 308
 * without a range. */
static FEMU_TEST_NOINLINE void test_strict_storage4_resumable_running_hashes(void) {
  enum { k_chunk = 262144 };
  for (int strict = 1; strict >= 0; strict--) {
    a4_env_t a;
    a4_open_with(&a, "off", "loopback", strict != 0);
    CHECK(a4_json_start(&a, "r.bin", "{}") == 200U);
    const char *session = a4_location_path(&a);
    CHECK(a4_req(&a, "PUT", session, A4_HDRS(A4_OWNER, {"content-range", "bytes */262147"}), NULL, "") == 308U);
    CHECK(s2_header("range") == NULL && s2_header("x-range-md5") == NULL && s2_header("x-goog-running-hash") == NULL);
    char *chunk = (char *)femu_arena_alloc(&a.e.arena, k_chunk + 1U);
    CHECK(chunk != NULL);
    memset(chunk, 90, k_chunk);
    chunk[k_chunk] = '\0';
    CHECK(a4_req(&a, "PUT", session, A4_HDRS(A4_OWNER, {"content-range", "bytes 0-262143/262147"}), NULL, chunk) ==
          308U);
    CHECK(s2_header_is("range", "bytes=0-262143"));
    if (strict != 0) {
      CHECK(s2_header_is("x-range-md5", "fc47c91acf3074fb684c73ef7584605f"));
      CHECK(s2_header_is("x-goog-running-hash", "crc32c=PjCw/w=="));
    } else {
      CHECK(s2_header("x-range-md5") == NULL && s2_header("x-goog-running-hash") == NULL);
    }
    CHECK(a4_req(&a, "PUT", session, A4_HDRS(A4_OWNER, {"content-range", "bytes */262147"}), NULL, "") == 308U);
    CHECK(strict == 0 ? s2_header("x-range-md5") == NULL : s2_header_is("x-range-md5", "fc47c91acf3074fb684c73ef7584605f"));
    a4_close(&a);
  }
}

/* Ports `declared_checksums_are_verified_only_under_strict` (storage.rs:8728), `a_rejected_checksum_stores_nothing`
 * (:5714) and `resumable_offsets_and_308_checksums_differ_between_the_profiles` (:10983). */
static FEMU_TEST_NOINLINE void test_strict_storage4_checksum_profiles(void) {
  static const char k_media[] = "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=media&name=c.bin";
  for (int strict = 1; strict >= 0; strict--) {
    a4_env_t a;
    a4_open_with(&a, "off", "loopback", strict != 0);
    uint16_t status = a4_req(&a, "POST", k_media,
                             A4_HDRS(A4_OWNER, {"content-type", "text/plain"}, {"x-goog-hash", "md5=AAAAAAAAAAAAAAAAAAAAAA=="}),
                             NULL, "hello");
    if (strict != 0) {
      CHECK(status == 400U);
      CHECK(s2_body_has("Provided MD5 hash \\\"AAAAAAAAAAAAAAAAAAAAAA==\\\" doesn't match calculated MD5 hash \\\""));
      CHECK(!a4_exists(&a, "c.bin"));
      CHECK(a4_req(&a, "POST", k_media,
                   A4_HDRS(A4_OWNER, {"content-type", "text/plain"}, {"x-goog-hash", "crc32c=AAAAAA=="}), NULL,
                   "hello") == 400U);
      CHECK(s2_body_has("Provided CRC32C \\\"AAAAAA==\\\" doesn't match calculated CRC32C \\\""));
      CHECK(!a4_exists(&a, "c.bin"));
      CHECK(a4_req(&a, "POST", k_media,
                   A4_HDRS(A4_OWNER, {"content-type", "text/plain"}, {"x-goog-hash", "md5=!not-base64!"}), NULL,
                   "hello") == 400U);
      CHECK(s2_body_has("Provided value (!not-base64!) is not a base64-encoded 128-bit MD5 hash."));
      CHECK(a4_req(&a, "POST", k_media,
                   A4_HDRS(A4_OWNER, {"content-type", "text/plain"}, {"x-goog-hash", "crc32c=AAA"}), NULL,
                   "hello") == 400U);
      CHECK(s2_body_has("Invalid argument."));
    } else {
      CHECK(status == 200U);
      CHECK(a4_req(&a, "POST", k_media,
                   A4_HDRS(A4_OWNER, {"content-type", "text/plain"}, {"x-goog-hash", "crc32c=AAAAAA=="}), NULL,
                   "hello") == 200U);
    }
    /* Firebase dialect: a chunk at offset 1 of an empty session is refused, typed text/plain under strict only. */
    CHECK(a4_v0_start(&a, "o.bin", "{\"name\":\"o.bin\"}") == 200U);
    const char *session = a4_session_path(&a);
    CHECK(a4_req(&a, "POST", session,
                 A4_HDRS(A4_OWNER, {"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload"},
                         {"x-goog-upload-offset", "1"}),
                 NULL, "x") == 400U);
    CHECK((g_s2.ct != NULL && strcmp(g_s2.ct, "text/plain; charset=utf-8") == 0) == (strict != 0));
    /* JSON API: a status query before any chunk names no range and no checksum; after one, strict sends both. */
    CHECK(a4_json_start(&a, "q.bin", "{}") == 200U);
    const char *location = a4_location_path(&a);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes */262145"}), NULL, "") == 308U);
    CHECK(s2_header("x-range-md5") == NULL && s2_header("range") == NULL);
    memset(s4_aligned, 'a', 262144U);
    CHECK(a4_req(&a, "PUT", location, A4_HDRS(A4_OWNER, {"content-range", "bytes 0-262143/262145"}), NULL, s4_aligned) == 308U);
    CHECK((s2_header("x-range-md5") != NULL) == (strict != 0));
    CHECK((s2_header("x-goog-running-hash") != NULL) == (strict != 0));
    a4_close(&a);
  }
}

/* An answer strict does not frame with production's header set carries the server's stamps whether or not the
 * request has an `Origin` (reference `storage_server::serve`, `cors`): `x-content-type-options: nosniff`, the exposed
 * headers and `vary: Origin`; the origin is reflected only when there is one. The emulator profile keeps its
 * answers. */
static FEMU_TEST_NOINLINE void test_strict_storage4_unframed_stamps(void) {
  for (int strict = 1; strict >= 0; strict--) {
    a4_env_t a;
    a4_open_with(&a, "off", "loopback", strict != 0);
    CHECK(a4_req(&a, "POST", "/storage/v1/not-implemented", A4_NONE, NULL, "") == 501U);
    if (strict != 0) {
      CHECK(s2_header_is("vary", "Origin"));
      CHECK(s2_header_is("x-content-type-options", "nosniff"));
      CHECK(s2_header("access-control-expose-headers") != NULL);
    } else {
      CHECK(s2_header("vary") == NULL && s2_header("x-content-type-options") == NULL);
    }
    CHECK(s2_header("access-control-allow-origin") == NULL);
    CHECK(a4_req(&a, "POST", "/storage/v1/not-implemented", A4_HDRS({"origin", "http://localhost:5173"}), NULL, "") ==
          501U);
    CHECK(s2_header_is("vary", "Origin") && s2_header_is("access-control-allow-origin", "http://localhost:5173"));
    CHECK((s2_header("x-content-type-options") != NULL) == (strict != 0));
    a4_close(&a);
  }
}

/* Security regression: the generic data-port dispatcher (`femu_services_dispatch_http1`) shares the resumable session
 * table, so a session an `enforced` admission bound to one app is not continued there by another app either. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_legacy_port_binding(void) {
  a4_env_t a;
  a4_open(&a, "enforced");
  const char *token = a4_token(&a);
  CHECK(a4_start_resumable(&a, "legacy.bin", token) == 200U);
  const char *session = a4_session_path(&a);
  const char *other = a4_token_at(&a, "demo-app", A4_SECOND_APP, A4_START);
  const char *const k_commands[] = {"upload, finalize", "cancel"};
  for (size_t i = 0U; i < 2U; i++) {
    femu_http1_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = femu_slice_from_cstr("POST");
    const char *q = strchr(session, '?');
    CHECK(q != NULL);
    req.path_raw = femu_slice_from_bytes((const uint8_t *)session, (size_t)(q - session));
    req.query_raw = femu_slice_from_cstr(q + 1);
    req.body = femu_slice_from_cstr("abcdef");
    size_t n = 0U;
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr(A4_HOST)};
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("x-goog-upload-protocol"), femu_slice_from_cstr("resumable")};
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("x-goog-upload-command"), femu_slice_from_cstr(k_commands[i])};
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("x-goog-upload-offset"), femu_slice_from_cstr("0")};
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("X-Firebase-AppCheck"), femu_slice_from_cstr(other)};
    req.header_count = n;
    uint16_t status = 0U;
    const char *reason = NULL, *ct = NULL;
    femu_http_header_t xh[16];
    size_t xn = 0U;
    femu_slice_t body;
    CHECK(femu_services_dispatch_http1(&a.e.svc, &req, femu_slice_from_cstr("demo-app"),
                                       femu_i128_from_sec_nanos(a.now, 0U), &a.e.arena, &status, &reason, &ct, xh, &xn,
                                       &body));
    CHECK(status == 403U);
    CHECK(strstr(a4_cstr(&a, body), "APP_CHECK_INVALID") != NULL);
  }
  /* The session is untouched: its owner app still completes it on the Storage port. */
  CHECK(a4_req(&a, "POST", session,
               A4_HDRS(A4_OWNER, {"x-goog-upload-command", "upload, finalize"}, {"x-goog-upload-offset", "0"}), token,
               "abcdef") == 200U);
  a4_close(&a);
}

/* The operation label each route records (reference `handle_request`: `storage.read`, `storage.upload`,
 * `storage.delete`, `storage.list`, `storage.request`), and the routes strict alone serves as JSON API routes
 * (`POST /storage/v1/b`, `DELETE /storage/v1/b/{b}`), which a loopback server-side request reaches without a token;
 * the emulator profile's catch-all does not. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_operation_labels(void) {
  static const struct {
    const char *method, *path, *want;
  } k_cases[] = {
      {"GET", "/" A4_BUCKET "/labels/o.txt", "storage.read"},
      {"GET", "/" A4_BUCKET, "storage.request"},
      {"PUT", "/" A4_BUCKET "/labels/p.txt", "storage.upload"},
      {"DELETE", "/" A4_BUCKET "/labels/p.txt", "storage.request"},
      {"POST", "/" A4_BUCKET, "storage.upload"},
      {"POST", "/upload/storage/v1/b/" A4_BUCKET "/o?uploadType=media&name=u.txt", "storage.upload"},
      {"POST", "/storage/v1/b/" A4_BUCKET "/o/labels%2Fo.txt/copyTo/b/" A4_BUCKET "/o/c.txt", "storage.upload"},
      {"GET", "/storage/v1/b/" A4_BUCKET "/o/labels%2Fo.txt", "storage.read"},
      {"PATCH", "/storage/v1/b/" A4_BUCKET "/o/labels%2Fo.txt", "storage.upload"},
      {"DELETE", "/storage/v1/b/" A4_BUCKET "/o/labels%2Fo.txt", "storage.delete"},
      {"GET", "/storage/v1/b/" A4_BUCKET "/o", "storage.list"},
      {"GET", "/v0/b/" A4_BUCKET "/o", "storage.list"},
      {"POST", "/v0/b/" A4_BUCKET "/o?name=f.txt", "storage.upload"},
      {"GET", "/storage/v1/b/" A4_BUCKET, "storage.request"},
  };
  a4_env_t a;
  a4_open(&a, "unenforced");
  static a4_obs_t obs[64];
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    size_t before = a4_observations(&a, obs, 64U);
    (void)a4_req(&a, k_cases[i].method, k_cases[i].path, A4_HDRS({"origin", "http://localhost:5173"}), NULL, "x");
    size_t count = a4_observations(&a, obs, 64U);
    CHECK(count == before + 1U);
    if (strcmp(obs[count - 1U].operation, k_cases[i].want) != 0) {
      fprintf(stderr, "a4: %s %s: %s, want %s\n", k_cases[i].method, k_cases[i].path, obs[count - 1U].operation,
              k_cases[i].want);
      CHECK(false);
    }
  }
  a4_close(&a);
  for (int strict = 1; strict >= 0; strict--) {
    a4_open_with(&a, "enforced", "loopback", strict != 0);
    (void)a4_req(&a, "POST", "/storage/v1/b?project=demo-app", A4_NONE, NULL, "{\"name\":\"made-bucket\"}");
    CHECK(a4_app_check_required(&a) == (strict == 0));
    (void)a4_req(&a, "DELETE", "/storage/v1/b/made-bucket", A4_NONE, NULL, "");
    CHECK(a4_app_check_required(&a) == (strict == 0));
    a4_close(&a);
  }
}

/* The capability setter: an over-long capability is refused and leaves the previous one in place; clearing it
 * removes the credential. */
static FEMU_TEST_NOINLINE void test_strict_storage4_ac_capability_setter(void) {
  a4_env_t a;
  a4_open_with(&a, "enforced", "capability", true);
  static const char k_list[] = "/storage/v1/b/" A4_BUCKET "/o";
  char long_cap[258];
  memset(long_cap, 'c', 257U);
  long_cap[257] = '\0';
  CHECK(!femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr(long_cap)));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", A4_CAPABILITY_AUTH}), NULL, "") == 200U);
  long_cap[256] = '\0';
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr(long_cap)));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", A4_CAPABILITY_AUTH}), NULL, "") == 403U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("x")));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTp4"}), NULL, "") == 200U);
  /* The owner credential sent twice is no credential (a repeated `Authorization` reads as empty). */
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS(A4_OWNER, A4_OWNER), NULL, "") == 403U);
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS(A4_OWNER), NULL, "") == 200U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("ab")));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTphYg=="}), NULL, "") == 200U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("abc")));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTphYmM="}), NULL, "") == 200U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_cstr("abcd")));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTphYmNk"}), NULL, "") == 200U);
  CHECK(femu_appcheck_set_storage_capability(a.ac, femu_slice_from_bytes(NULL, 0U)));
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTphYmNk"}), NULL, "") == 403U);
  CHECK(a4_req(&a, "GET", k_list, A4_HDRS({"authorization", "Basic ZmlyZWVtdTo="}), NULL, "") == 403U);
  CHECK(!femu_appcheck_set_storage_capability(NULL, femu_slice_from_cstr("x")));
  a4_close(&a);
}
