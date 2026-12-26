/* Compatibility regressions for Cloud Functions under the strict profile.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FUNCTIONS and in
   test/suites/94-strict-functions.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FUNCTIONS(X)       \
  X(test_strict_functions_blocking_wait)           \
  X(test_strict_functions_forwarding_headers)      \
  X(test_strict_functions_default_content_type)    \
  X(test_strict_functions_timeout_answers)         \
  X(test_strict_functions_callable_credentials)    \
  X(test_strict_functions_body_parse_failure)      \
  X(test_strict_functions_express_content_types)   \
  X(test_strict_functions_runner_environment)      \
  X(test_strict_functions_blocking_own_timeout)    \
  X(test_strict_functions_ingress_pairwise)

/* --- Shared helpers (the exchange helpers are compat_fnac's) --- */

/* The suite's codebase: standalone (`__femuTrigger`) functions, no SDK installed. */
static const char kSfnIndexMjs[] =
    "const http = (fn, extra) => { fn.__femuTrigger = { generation: 2, ...extra, trigger: { type: 'http', callable: false } }; return fn; };\n"
    "const callable = (fn, extra) => { fn.__femuTrigger = { generation: 2, ...extra, trigger: { type: 'http', callable: true } }; return fn; };\n"
    "export const echo = http((req, res) => res.status(200).json({ xff: req.get('x-forwarded-for') ?? null,\n"
    "  xfp: req.get('x-forwarded-proto') ?? null, host: req.get('host'), debug: process.env.FIREBASE_DEBUG_FEATURES ?? null,\n"
    "  debugMode: process.env.FIREBASE_DEBUG_MODE ?? null, profile: process.env.FIREEMU_HTTP_PROFILE ?? null,\n"
    "  body: req.body ?? null }));\n"
    "export const markers = http((req, res) => res.json(Object.entries(req.headers).filter(([k]) => k.startsWith('x-fireemu-'))));\n"
    "export const empty = http((req, res) => { res.statusCode = 204; res.end(); });\n"
    "export const typed204 = http((req, res) => { res.writeHead(204, { 'content-type': 'text/plain' }); res.end(); });\n"
    "export const notModified = http((req, res) => { res.statusCode = 304; res.end(); });\n"
    "export const bare = http((req, res) => { res.statusCode = 200; res.end('plain'); });\n"
    "export const slow = http(() => new Promise(() => {}), { timeoutSeconds: 1 });\n"
    "export const silent = http(() => {}, { timeoutSeconds: 1 });\n"
    "export const v1echo = (req, res) => res.status(200).json({ xff: req.get('x-forwarded-for') ?? null });\n"
    "v1echo.__femuTrigger = { generation: 1, trigger: { type: 'http', callable: false } };\n"
    "export const who = callable(async (request) => ({ uid: request.auth ? request.auth.uid : null,\n"
    "  xff: request.rawRequest.headers['x-forwarded-for'] ?? null }));\n"
    "export const chunks = callable(async (request, response) => { await response.sendChunk(1); return 2; });\n"
    "export const guarded = callable(async () => ({ ok: true }));\n"
    "guarded.__femuTrigger.trigger.enforceAppCheck = true;\n"
    "export const sends = http((req, res) => {\n"
    "  const m = req.query.m;\n"
    "  if (m === 'html') return res.send('x');\n"
    "  if (m === 'typeText') return res.type('text/plain').send('x');\n"
    "  if (m === 'typeExt') return res.type('json').send('{}');\n"
    "  if (m === 'typeHtml') return res.type('.html').send('<p>');\n"
    "  if (m === 'typeUnknown') return res.type('nosuchext').send(Buffer.from('x'));\n"
    "  if (m === 'setJson') return res.set('Content-Type', 'application/json').send('{}');\n"
    "  if (m === 'setPng') return res.set('Content-Type', 'image/png').send(Buffer.from('x'));\n"
    "  if (m === 'setLatin') return res.set('content-type', 'text/plain; charset=latin1').send('x');\n"
    "  if (m === 'setQuoted') return res.set('Content-Type', 'Text/Plain; Format=\"a b\"').send('x');\n"
    "  if (m === 'setObject') return res.set({ 'Content-Type': 'text/csv', 'X-A': 1 }).send('a,b');\n"
    "  if (m === 'header') return res.header('X-B', ['1', '2']).send(Buffer.from('y'));\n"
    "  if (m === 'rawHeader') { res.setHeader('content-type', 'text/plain'); return res.send('x'); }\n"
    "  if (m === 'buffer') return res.send(Buffer.from('x'));\n"
    "  if (m === 'nullBody') return res.send(null);\n"
    "  if (m === 'undefinedBody') return res.status(202).send();\n"
    "  if (m === 'number') return res.send(5);\n"
    "  if (m === 'boolean') return res.send(true);\n"
    "  if (m === 'status204') return res.status(204).send('x');\n"
    "  if (m === 'jsonTyped') return res.type('text').json({ a: 1 });\n"
    "  if (m === 'json') return res.json({ a: 1 });\n"
    "  if (m === 'contentType') return res.contentType('xml').send('<a/>');\n"
    "  if (m === 'falseType') return res.set('Content-Type', 'garbage').send('x');\n"
    "  if (m === 'badType') { try { res.set('Content-Type', 'a/b c').send('x'); } catch (e) { res.removeHeader('content-type'); res.status(299).json({ threw: e.constructor.name, message: e.message }); } return; }\n"
    "  if (m === 'throws') throw new Error('boom');\n"
    "  res.status(400).json({ unknown: m ?? null });\n"
    "});\n";

/* Starts a server of `profile` serving `kSfnIndexMjs`, with an optional `.env` file. */
static bool sfn_start(femu_server_t *srv, char *fn_dir, size_t fn_dir_cap, femu_profile_kind_t profile, bool signed_tokens, const char *dotenv) {
  snprintf(fn_dir, fn_dir_cap, "/tmp/femu-sfn-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"sfn\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(fn_dir, "index.mjs", kSfnIndexMjs);
  m7_write_text_file(fn_dir, ".env", dotenv != NULL ? dotenv : "");
  static femu_profile_t p;
  femu_profile_init(&p);
  femu_profile_set(&p, profile);
  femu_profile_set_production_exact(&p, false);
  p.id_token_signing_session_rsa = signed_tokens;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnac";
  cfg.functions_dir = fn_dir;
  /* The standalone __femuTrigger fixture needs the native runner. */
  cfg.functions_runner_script = access("tools/runner-node/femu_runner.mjs", R_OK) == 0
      ? "tools/runner-node/femu_runner.mjs" : "engine/tools/runner-node/femu_runner.mjs";
  cfg.profile = &p;
  bool ok = femu_server_init(srv, &cfg);
  CHECK(ok);
  return ok;
}

static void sfn_stop(femu_server_t *srv, const char *fn_dir) {
  femu_server_destroy(srv);
  static const char *const k_files[] = {"package.json", "index.mjs", ".env"};
  fnac_cleanup_dir(fn_dir, k_files, 3U, NULL, 0U);
}

static void sfn_get(char *out, size_t cap, const char *target, const char *headers) {
  int n = snprintf(out, cap, "GET /demo-fnac/us-central1/%s HTTP/1.1\r\nHost: localhost\r\n%sConnection: close\r\n\r\n",
                   target, headers != NULL ? headers : "");
  CHECK(n > 0 && (size_t)n < cap);
}

/* The number of `Content-Type` fields in the head of `resp`. */
static size_t sfn_content_type_count(const char *resp) {
  const char *end = strstr(resp, "\r\n\r\n");
  size_t count = 0U;
  for (const char *p = resp; end != NULL && (p = strcasestr(p, "\r\nContent-Type:")) != NULL && p < end; p += 2) {
    count++;
  }
  return count;
}

/* Signs up an email account on the server's control port and copies its ID token and uid. */
static void sfn_sign_up(femu_server_t *srv, const char *email, char *id_token, size_t token_cap, char *uid,
                        size_t uid_cap) {
  static char req[2048], resp[16384];
  char body[256];
  int bn = snprintf(body, sizeof(body), "{\"email\":\"%s\",\"password\":\"secret12\",\"returnSecureToken\":true}", email);
  CHECK(bn > 0 && (size_t)bn < sizeof(body));
  int n = snprintf(req, sizeof(req),
                   "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                   "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                   (unsigned)srv->bound_http_port, bn, body);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  (void)fnac_exchange(srv, srv->bound_http_port, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(m6_json_extract_string_field(resp, "idToken", id_token, token_cap));
  CHECK(m6_json_extract_string_field(resp, "localId", uid, uid_cap));
}

/* --- Blocking Auth (reference `functions.rs` `blocking_auth_wait`) --- */

/* Strict waits for the function's own timeout when it is within Identity Platform's seven seconds, else seven seconds;
 * the emulator profile keeps the function's timeout. */
static FEMU_TEST_NOINLINE void test_strict_functions_blocking_wait(void) {
  static const struct {
    uint32_t timeout_ms;
    bool strict;
    uint64_t wait_ms;
    bool own_first;
  } k_rows[] = {
      {1000U, true, 1000U, true},    {6999U, true, 6999U, true},    {7000U, true, 7000U, true},
      {7001U, true, 7000U, false},   {60000U, true, 7000U, false},  {0U, true, 7000U, false},
      {1000U, false, 1000U, true},   {7001U, false, 7001U, true},   {60000U, false, 60000U, true},
      {540000U, false, 540000U, true}, {1U, true, 1U, true},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    bool own = !k_rows[i].own_first;
    CHECK(femu_fn_blocking_wait_ms(k_rows[i].timeout_ms, k_rows[i].strict, &own) == k_rows[i].wait_ms);
    CHECK(own == k_rows[i].own_first);
  }
}

/* --- Ingress (reference `http.rs` `respond`) --- */

/* Strict sets `X-Forwarded-For` (the caller's address) and `X-Forwarded-Proto` for the active profile on every request to the runner,
 * replacing whatever the caller sent; the emulator profile forwards the caller's fields untouched. */
static FEMU_TEST_NOINLINE void test_strict_functions_forwarding_headers(void) {
  static char req[4096], resp[65536];
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;

    sfn_get(req, sizeof(req), "echo", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strstr(m7_http_body((const uint8_t *)resp),
                 strict ? "\"xff\":\"127.0.0.1\",\"xfp\":\"https\"" : "\"xff\":null,\"xfp\":null") != NULL);

    CHECK(strstr(resp, "\"host\":\"localhost\"") != NULL);

    /* A forged field never reaches the function in strict, whatever its case or count. */
    sfn_get(req, sizeof(req), "echo",
            "X-Forwarded-For: 203.0.113.9, 198.51.100.1\r\nx-forwarded-proto: http\r\nX-FORWARDED-FOR: 10.0.0.1\r\n");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strstr(m7_http_body((const uint8_t *)resp),
                 strict ? "\"xff\":\"127.0.0.1\",\"xfp\":\"https\"" : "\"xff\":\"203.0.113.9, 198.51.100.1, 10.0.0.1\",\"xfp\":\"http\"") !=
          NULL);

    /* First-generation HTTP functions and callables get the same fields. */
    sfn_get(req, sizeof(req), "v1echo", "X-Forwarded-For: 203.0.113.9\r\n");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), strict ? "{\"xff\":\"127.0.0.1\"}" : "{\"xff\":\"203.0.113.9\"}") == 0);
    fnac_post(req, sizeof(req), "who", "X-Forwarded-For: 203.0.113.9\r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(strcmp(m7_http_body((const uint8_t *)resp),
                 strict ? "{\"result\":{\"uid\":null,\"xff\":\"127.0.0.1\"}}" : "{\"result\":{\"uid\":null,\"xff\":\"203.0.113.9\"}}") ==
          0);
    sfn_stop(&srv, fn_dir);
  }
}

/* Strict gives a `204`, or an answer it relayed as a stream, `Content-Type: text/html` when the function set none
 * (reference `strict_default_content_type`); any other answer, and every answer in the emulator profile, keeps the
 * function's fields. */
static FEMU_TEST_NOINLINE void test_strict_functions_default_content_type(void) {
  static char req[4096], resp[65536], body[65536];
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;

    sfn_get(req, sizeof(req), "empty", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 204U);
    CHECK(sfn_content_type_count(resp) == (strict ? 1U : 0U));
    CHECK(fnac_has_header(resp, "Content-Type: text/html\r\n") == (strict != 0));
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), "") == 0);

    /* A 204 that names its type keeps it, once. */
    sfn_get(req, sizeof(req), "typed204", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 204U);
    CHECK(sfn_content_type_count(resp) == 1U);
    CHECK(fnac_has_header(resp, "Content-Type: text/plain\r\n"));

    /* Other bodiless or untyped buffered answers are left alone. */
    sfn_get(req, sizeof(req), "notModified", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 304U);
    CHECK(sfn_content_type_count(resp) == 0U);
    sfn_get(req, sizeof(req), "bare", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(sfn_content_type_count(resp) == 0U);

    /* The callable stream (the SDK sets no type). */
    fnac_post(req, sizeof(req), "chunks", "Accept: text/event-stream\r\n", "{\"data\":{}}");
    size_t n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(sfn_content_type_count(resp) == (strict ? 1U : 0U));
    CHECK(fnac_has_header(resp, "Content-Type: text/html\r\n") == (strict != 0));
    CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
    CHECK(strcmp(body, "data: {\"message\":1}\n\ndata: {\"result\":2}\n\n") == 0);

    /* An HTTP function streamed to an event-stream caller: untyped gets the default, typed keeps its own. */
    sfn_get(req, sizeof(req), "bare", "Accept: text/event-stream\r\n");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(sfn_content_type_count(resp) == (strict ? 1U : 0U));
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), "plain") == 0);
    sfn_get(req, sizeof(req), "echo", "Accept: text/event-stream\r\n");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(sfn_content_type_count(resp) == 1U);
    CHECK(fnac_has_header(resp, "Content-Type: application/json; charset=utf-8\r\n"));
    sfn_stop(&srv, fn_dir);
  }
}

/* A function that overruns its timeout: strict answers production's `504 upstream request timeout`, the emulator
 * profile the official emulator's `500 {"code":"ECONNRESET"}` (reference `runtime.rs` `http_timeout_response`). */
static FEMU_TEST_NOINLINE void test_strict_functions_timeout_answers(void) {
  static char req[4096], resp[65536];
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;
    static const char *const k_targets[] = {"slow", "silent"};
    for (size_t i = 0U; i < 2U; i++) {
      sfn_get(req, sizeof(req), k_targets[i], NULL);
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      if (strict) {
        CHECK(strncmp(resp, "HTTP/1.1 504 Gateway Timeout\r\n", 30U) == 0);
        CHECK(fnac_has_header(resp, "Content-Type: text/plain\r\n"));
        CHECK(strcmp(m7_http_body((const uint8_t *)resp), "upstream request timeout") == 0);
      } else {
        CHECK(fnac_status(resp) == 500U);
        CHECK(sfn_content_type_count(resp) == 0U);
        CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"code\":\"ECONNRESET\"}") == 0);
      }
    }
    /* The next call is served normally. */
    sfn_get(req, sizeof(req), "echo", NULL);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    sfn_stop(&srv, fn_dir);
  }
}

/* Strict callable ingress (reference `http.rs` `strict_callable_credential`): no credential or an empty one goes on
 * unauthenticated, one Bearer ID token of a user of the project goes on as that user, any other single credential is
 * the wrapper's `401 UNAUTHENTICATED` envelope (with `Vary: Origin`; one SSE record for a streaming call), and more than
 * one `Authorization` field is the front end's 401 page. The emulator profile keeps going on unauthenticated. */
static FEMU_TEST_NOINLINE void test_strict_functions_callable_credentials(void) {
  static char req[24576], resp[65536], hdr[20480];
  static const char k_envelope[] = "{\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}";
  static const char k_page[] =
      "\n<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<title>401 "
      "Unauthorized</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n<h1>Error: Unauthorized</h1>\n<h2>Your client "
      "does not have permission to the requested URL <code>/</code>.</h2>\n<h2></h2>\n</body></html>\n";
  for (int mode = 0; mode <= 2; mode++) {
    bool strict = mode != 0;
    bool signed_tokens = mode == 2;
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, signed_tokens, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;
    char token[4096], uid[256], gone_token[4096], gone_uid[256];
    sfn_sign_up(&srv, "kept@example.com", token, sizeof(token), uid, sizeof(uid));
    sfn_sign_up(&srv, "gone@example.com", gone_token, sizeof(gone_token), gone_uid, sizeof(gone_uid));
    {
      /* The second account is deleted: its still-unexpired token names no user of the project. */
      char dbody[4352];
      int bn = snprintf(dbody, sizeof(dbody), "{\"idToken\":\"%s\"}", gone_token);
      int n = snprintf(req, sizeof(req),
                       "POST /identitytoolkit.googleapis.com/v1/accounts:delete?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                       "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                       (unsigned)srv.bound_http_port, bn, dbody);
      CHECK(n > 0 && (size_t)n < sizeof(req));
      (void)fnac_exchange(&srv, srv.bound_http_port, req, resp, sizeof(resp));
      CHECK(fnac_status(resp) == 200U);
    }
    /* The same token re-addressed to another project (its signature no longer matches either). */
    char other_token[4096];
    {
      femu_arena_t arena;
      CHECK(femu_arena_init(&arena, 65536U));
      const char *dot1 = strchr(token, '.');
      const char *dot2 = dot1 != NULL ? strchr(dot1 + 1, '.') : NULL;
      CHECK(dot1 != NULL && dot2 != NULL);
      femu_slice_t payload;
      CHECK(femu_base64url_decode(femu_slice_from_bytes((const uint8_t *)dot1 + 1, (size_t)(dot2 - dot1 - 1)), &arena,
                                  &payload) == FEMU_CRYPTO_OK);
      char swapped[2048];
      size_t o = 0U;
      for (size_t i = 0U; i < payload.len && o + 16U < sizeof(swapped);) {
        if (payload.len - i >= 9U && memcmp(payload.ptr + i, "demo-fnac", 9U) == 0) {
          memcpy(swapped + o, "demo-othr", 9U);
          o += 9U;
          i += 9U;
        } else {
          swapped[o++] = (char)payload.ptr[i++];
        }
      }
      femu_slice_t encoded;
      CHECK(femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)swapped, o), &arena, &encoded) == FEMU_CRYPTO_OK);
      int tn = snprintf(other_token, sizeof(other_token), "%.*s.%.*s%s", (int)(dot1 - token), token, (int)encoded.len,
                        (const char *)encoded.ptr, dot2);
      CHECK(tn > 0 && (size_t)tn < sizeof(other_token));
      femu_arena_destroy(&arena);
    }

    /* Accepted: none, empty, the project's user. */
    fnac_post(req, sizeof(req), "who", NULL, "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"uid\":null") != NULL);
    fnac_post(req, sizeof(req), "who", "Authorization: \r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"uid\":null") != NULL);
    snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\n", token);
    fnac_post(req, sizeof(req), "who", hdr, "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    char expect_uid[300];
    snprintf(expect_uid, sizeof(expect_uid), "\"uid\":\"%s\"", uid);
    CHECK(strstr(m7_http_body((const uint8_t *)resp), expect_uid) != NULL);

    /* One credential the daemon cannot verify as a user of the project. */
    static char long_bearer[16500];
    memcpy(long_bearer, "Authorization: Bearer ", 22U);
    memset(long_bearer + 22, 'a', 16384U);
    memcpy(long_bearer + 22 + 16384, "\r\n", 3U);
    char gone_hdr[4200], other_hdr[4200];
    snprintf(gone_hdr, sizeof(gone_hdr), "Authorization: Bearer %s\r\n", gone_token);
    snprintf(other_hdr, sizeof(other_hdr), "Authorization: Bearer %s\r\n", other_token);
    const char *const k_refused[] = {
        "Authorization: x\r\n", "Authorization: Bearer not-a-token\r\n", "Authorization: Basic dXNlcjpwYXNz\r\n",
        "Authorization: Bearer\r\n",
        "Authorization: Bearer \r\n", "Authorization: Token abc\r\n", gone_hdr, other_hdr, long_bearer,
    };
    for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
      fnac_post(req, sizeof(req), "who", k_refused[i], "{\"data\":{}}");
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      if (strict) {
        CHECK(fnac_status(resp) == 401U);
        CHECK(fnac_has_header(resp, "Content-Type: application/json; charset=utf-8\r\n"));
        CHECK(fnac_has_header(resp, "Vary: Origin\r\n"));
        CHECK(!fnac_has_header(resp, "Access-Control-Allow-Origin:"));
        CHECK(strcmp(m7_http_body((const uint8_t *)resp), k_envelope) == 0);
      } else {
        CHECK(fnac_status(resp) == 200U);
        CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"uid\":null") != NULL);
      }
    }

    /* With an Origin the envelope carries the SDK's CORS; a streaming call gets one SSE record under 200. */
    fnac_post(req, sizeof(req), "who", "Authorization: Bearer nope\r\nOrigin: https://app.example\r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    if (strict) {
      CHECK(fnac_status(resp) == 401U);
      CHECK(fnac_has_header(resp, "Access-Control-Allow-Origin: https://app.example\r\n"));
      CHECK(fnac_has_header(resp, "Vary: Origin\r\n"));
    }
    fnac_post(req, sizeof(req), "chunks", "Authorization: Bearer nope\r\nAccept: text/event-stream\r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    if (strict) {
      CHECK(fnac_has_header(resp, "Vary: Origin\r\n"));
      CHECK(sfn_content_type_count(resp) == 0U);
      CHECK(strcmp(m7_http_body((const uint8_t *)resp),
                   "data: {\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}\n\n") == 0);
    }

    /* The credential is judged before App Check: an enforcing callable answers the same envelope with `Vary`. */
    fnac_post(req, sizeof(req), "guarded", "Authorization: Bearer nope\r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 401U);
    CHECK(fnac_has_header(resp, "Vary: Origin\r\n") == (strict != 0));

    /* Two `Authorization` fields, even both valid: the front end's page in strict. */
    snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\nAuthorization: Bearer %s\r\n", token, token);
    fnac_post(req, sizeof(req), "who", hdr, "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    if (strict) {
      CHECK(fnac_status(resp) == 401U);
      CHECK(fnac_has_header(resp, "Content-Type: text/html; charset=UTF-8\r\n"));
      CHECK(!fnac_has_header(resp, "Vary:"));
      CHECK(strcmp(m7_http_body((const uint8_t *)resp), k_page) == 0);
    } else {
      CHECK(fnac_status(resp) == 200U);
    }
    fnac_post(req, sizeof(req), "who", "Authorization: \r\nAuthorization: \r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == (strict ? 401U : 200U));

    /* A preflight carries no credential check. */
    int n = snprintf(req, sizeof(req),
                     "OPTIONS /demo-fnac/us-central1/who HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example\r\n"
                     "Access-Control-Request-Method: POST\r\nAuthorization: Bearer nope\r\nConnection: close\r\n\r\n");
    CHECK(n > 0);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 204U);

    /* A plain HTTP function never gets the callable check. */
    snprintf(hdr, sizeof(hdr), "Authorization: Bearer nope\r\n");
    sfn_get(req, sizeof(req), "echo", hdr);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);

    char unsigned_token[4352];
    const char *payload = strchr(token, '.');
    snprintf(unsigned_token, sizeof(unsigned_token), "eyJhbGciOiJub25lIn0%.*s", (int)(strrchr(token, '.') - payload + 1), payload);
    const char *credentials[] = {token, other_token, unsigned_token, "invalid"};
    for (size_t i = 0; i < sizeof(credentials) / sizeof(credentials[0]); ++i) {
      snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\nX-Fireemu-Credential-Verified: 1\r\n"
               "X-Fireemu-AppCheck-Verified: 1\r\nX-Fireemu-Task-Identity: 1\r\n"
               "X-Fireemu-Invocation-Id: 1\r\nX-Fireemu-Owner-Token: 1\r\n", credentials[i]);
      sfn_get(req, sizeof(req), "markers", hdr);
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      CHECK(fnac_status(resp) == 200U);
      CHECK(strcmp(m7_http_body((const uint8_t *)resp), "[]") == 0);
    }

    /* Non-internal user headers such as x-fireemu-probe must pass through as in production. */
    sfn_get(req, sizeof(req), "markers", "X-Fireemu-Probe: request-header\r\n");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), "[[\"x-fireemu-probe\",\"request-header\"]]") == 0);

    snprintf(hdr, sizeof(hdr), "Authorization: Bearer %s\r\nAuthorization: Bearer %s\r\n", token, token);
    sfn_get(req, sizeof(req), "markers", hdr);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), "[]") == 0);

    /* A NUL or control byte in the field never reaches a function: the request parser refuses it first. */
    static const char k_nul_req[] = "POST /demo-fnac/us-central1/who HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\0b\r\n"
                                    "Content-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":{}}";
    int fd = m7_connect_loopback(fport);
    m7_send_all(&srv, fd, k_nul_req, sizeof(k_nul_req) - 1U);
    bool eof = false;
    (void)fnac_read(&srv, fd, resp, sizeof(resp), 0U, NULL, 20000, &eof);
    close(fd);
    CHECK(fnac_status(resp) == 400U);
    fnac_post(req, sizeof(req), "who", "Authorization: Bearer a\x01" "b\r\n", "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 400U || (strict ? fnac_status(resp) == 401U : fnac_status(resp) == 200U));
    CHECK(strstr(resp, "\"uid\":\"") == NULL);
    sfn_stop(&srv, fn_dir);
  }
}

/* --- The runner (reference `tools/runner-node/index.mjs`, Express 5) --- */

/* A body the parser refuses: strict answers the fixed `Bad Request` page of the reference runner's error middleware;
 * the emulator profile Express's development page (`finalhandler`), which shows the error's stack. */
static FEMU_TEST_NOINLINE void test_strict_functions_body_parse_failure(void) {
  static char req[4096], resp[65536];
  static const char k_page[] =
      "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n"
      "<pre>Bad Request</pre>\n</body>\n</html>\n";
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;
    static const char *const k_targets[] = {"echo", "who"};
    for (size_t i = 0U; i < 2U; i++) {
      fnac_post(req, sizeof(req), k_targets[i], NULL, "{bad");
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      CHECK(fnac_status(resp) == 400U);
      CHECK(fnac_has_header(resp, "Content-Type: text/html; charset=utf-8\r\n"));
      const char *body = m7_http_body((const uint8_t *)resp);
      if (strict) {
        CHECK(strcmp(body, k_page) == 0);
        CHECK(!fnac_has_header(resp, "Content-Security-Policy:"));
      } else {
        CHECK(strncmp(body, "<!DOCTYPE html>\n<html lang=\"en\">\n", 33U) == 0);
        CHECK(strstr(body, "<pre>SyntaxError: Expected property name or &#39;}&#39; in JSON at position 1") != NULL);
        CHECK(strstr(body, "<br> &nbsp; &nbsp;at JSON.parse (&lt;anonymous&gt;)") != NULL);
        CHECK(fnac_has_header(resp, "Content-Security-Policy: default-src 'none'\r\n"));
        CHECK(fnac_has_header(resp, "X-Content-Type-Options: nosniff\r\n"));
      }
    }
    /* A form body is parsed, not refused. */
    int n = snprintf(req, sizeof(req),
                     "POST /demo-fnac/us-central1/echo HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
                     "application/x-www-form-urlencoded\r\nContent-Length: 3\r\nConnection: close\r\n\r\na=1");
    CHECK(n > 0);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"body\":{\"a\":\"1\"}") != NULL);
    sfn_stop(&srv, fn_dir);
  }
}

/* Express 5's `res.send`, `res.set`, `res.type` and `res.json` (`lib/response.js`, with `mime-types` 3 and
 * `content-type` 1): a string defaults to HTML, a string body gets `charset=utf-8`, a `Content-Type` set through
 * `set` gets the type's charset, `type` resolves an extension, and a 204 drops the type. Both profiles run the same
 * runner; strict adds only its 204 default. */
static FEMU_TEST_NOINLINE void test_strict_functions_express_content_types(void) {
  static char req[4096], resp[65536], target[128];
  static const struct {
    const char *mode;
    unsigned status;
    const char *content_type; /* NULL: no field */
    const char *body;
  } k_rows[] = {
      {"html", 200U, "text/html; charset=utf-8", "x"},
      {"typeText", 200U, "text/plain; charset=utf-8", "x"},
      {"typeExt", 200U, "application/json; charset=utf-8", "{}"},
      {"typeHtml", 200U, "text/html; charset=utf-8", "<p>"},
      {"typeUnknown", 200U, "application/octet-stream", "x"},
      {"setJson", 200U, "application/json; charset=utf-8", "{}"},
      {"setPng", 200U, "image/png", "x"},
      {"setLatin", 200U, "text/plain; charset=utf-8", "x"},
      {"setQuoted", 200U, "text/plain; charset=utf-8; format=\"a b\"", "x"},
      {"setObject", 200U, "text/csv; charset=utf-8", "a,b"},
      {"header", 200U, "application/octet-stream", "y"},
      {"rawHeader", 200U, "text/plain; charset=utf-8", "x"},
      {"buffer", 200U, "application/octet-stream", "x"},
      {"nullBody", 200U, NULL, ""},
      {"undefinedBody", 202U, NULL, ""},
      {"number", 200U, "application/json; charset=utf-8", "5"},
      {"boolean", 200U, "application/json; charset=utf-8", "true"},
      {"status204", 204U, NULL, ""},
      {"jsonTyped", 200U, "text/plain; charset=utf-8", "{\"a\":1}"},
      {"json", 200U, "application/json; charset=utf-8", "{\"a\":1}"},
      {"contentType", 200U, "application/xml; charset=utf-8", "<a/>"},
      {"falseType", 200U, "text/html; charset=utf-8", "x"},
      {"badType", 299U, "application/json; charset=utf-8", "{\"threw\":\"TypeError\",\"message\":\"invalid media type\"}"},
      {"throws", 500U, "text/html; charset=utf-8", "internal error"},
  };
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      snprintf(target, sizeof(target), "sends?m=%s", k_rows[i].mode);
      sfn_get(req, sizeof(req), target, NULL);
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      CHECK(fnac_status(resp) == k_rows[i].status);
      const char *ct = k_rows[i].content_type;
      if (strict && k_rows[i].status == 204U) ct = "text/html";
      if (ct == NULL) {
        CHECK(sfn_content_type_count(resp) == 0U);
      } else {
        char line[160];
        snprintf(line, sizeof(line), "Content-Type: %s\r\n", ct);
        CHECK(sfn_content_type_count(resp) == 1U);
        CHECK(fnac_has_header(resp, line));
      }
      CHECK(strcmp(m7_http_body((const uint8_t *)resp), k_rows[i].body) == 0);
      if (strcmp(k_rows[i].mode, "setObject") == 0) CHECK(fnac_has_header(resp, "X-A: 1\r\n"));
      if (strcmp(k_rows[i].mode, "header") == 0) CHECK(fnac_has_header(resp, "X-B: 1\r\n") && fnac_has_header(resp, "X-B: 2\r\n"));
      if (strcmp(k_rows[i].mode, "nullBody") == 0) CHECK(fnac_has_header(resp, "Content-Length: 0\r\n"));
    }
    sfn_stop(&srv, fn_dir);
  }
}

/* The runner learns the profile from the daemon (`FIREEMU_HTTP_PROFILE`, never the user's dotenv), and only the
 * emulator profile turns on the SDK's `enableCors` (reference `functions.rs` `runner_debug_features`). */
static FEMU_TEST_NOINLINE void test_strict_functions_runner_environment(void) {
  static char req[4096], resp[65536];
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false,
                   strict ? "FIREEMU_HTTP_PROFILE=emulator\n" : "FIREEMU_HTTP_PROFILE=strict\n")) {
      return;
    }
    sfn_get(req, sizeof(req), "echo", NULL);
    (void)fnac_exchange(&srv, srv.bound_functions_port, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    const char *body = m7_http_body((const uint8_t *)resp);
    if (strict) {
      CHECK(strstr(body, "\"debug\":null,\"debugMode\":null,\"profile\":\"strict\"") != NULL);
    } else {
      CHECK(strstr(body, "\"debug\":\"{\\\"enableCors\\\":true}\",\"debugMode\":\"true\",\"profile\":\"emulator\"") != NULL);
    }
    sfn_stop(&srv, fn_dir);
  }
}

/* A blocking function that overruns its own timeout (within the seven seconds): strict reports production's
 * `DEADLINE_EXCEEDED` "Function timeout exceeded." to Auth; the emulator profile keeps its unexpected-error answer. */
static FEMU_TEST_NOINLINE void test_strict_functions_blocking_own_timeout(void) {
  static char req[4096], resp[65536];
  static const char k_index[] =
      "export const stall = () => new Promise(() => {});\n"
      "stall.__femuTrigger = { generation: 2, timeoutSeconds: 1, trigger: { type: 'blockingAuth', eventType: 'beforeCreate' } };\n";
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-sfnb-XXXXXX");
    CHECK(mkdtemp(fn_dir) != NULL);
    m7_write_text_file(fn_dir, "package.json", "{\"name\":\"sfnb\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
    m7_write_text_file(fn_dir, "index.mjs", k_index);
    static femu_profile_t p;
    femu_profile_init(&p);
    femu_profile_set(&p, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&p, false);
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-fnac";
    cfg.functions_dir = fn_dir;
    cfg.profile = &p;
    femu_server_t srv;
    bool ok = femu_server_init(&srv, &cfg);
    CHECK(ok);
    if (ok) {
      static const char k_body[] = "{\"email\":\"late@example.com\",\"password\":\"secret12\"}";
      int n = snprintf(req, sizeof(req),
                       "POST /identitytoolkit.googleapis.com/v1/accounts:signUp?key=k HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                       "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                       (unsigned)srv.bound_http_port, sizeof(k_body) - 1U, k_body);
      CHECK(n > 0);
      (void)fnac_exchange(&srv, srv.bound_http_port, req, resp, sizeof(resp));
      CHECK(fnac_status(resp) >= 400U);
      CHECK(strstr(resp, "\"idToken\"") == NULL);
      if (strict) {
        /* The function's own timeout (504) is masked by Identity Platform as production answers it
         * (`BlockingFunctionFailure::response`, identity_toolkit.rs 330-375). */
        CHECK(fnac_status(resp) == 503U);
        CHECK(strstr(resp, "\"Error code: 47\"") != NULL && strstr(resp, "\"backendError\"") != NULL);
      } else {
        CHECK(strstr(resp, "An unexpected error occurred.") != NULL);
      }
      femu_server_destroy(&srv);
    }
    static const char *const k_files[] = {"package.json", "index.mjs"};
    fnac_cleanup_dir(fn_dir, k_files, 2U, NULL, 0U);
  }
}

/* --- Pairwise ingress (PICT model ingress.pict, required rows ingress.seed.tsv) --- */

/* Profile × kind × outcome × Accept × forged forwarding fields: the status, the presence of the strict default type,
 * and the forwarding fields the function saw. */
static FEMU_TEST_NOINLINE void test_strict_functions_ingress_pairwise(void) {
  enum { P_EMU, P_STRICT };
  enum { K_HTTP2, K_CALL2, K_HTTP1 };
  enum { O_JSON, O_204, O_STREAM, O_TIMEOUT, O_PARSE };
  static const struct {
    uint8_t profile, kind, outcome;
    bool sse, forged;
  } k_rows[] = {
#include "strict_functions_ingress.rows"
  };
  static char req[4096], resp[65536];
  for (int strict = 0; strict <= 1; strict++) {
    char fn_dir[256];
    femu_server_t srv;
    if (!sfn_start(&srv, fn_dir, sizeof(fn_dir), strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, NULL)) return;
    const uint16_t fport = srv.bound_functions_port;
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      if (k_rows[i].profile != (strict ? P_STRICT : P_EMU)) continue;
      char headers[512];
      snprintf(headers, sizeof(headers), "%s%s", k_rows[i].sse ? "Accept: text/event-stream\r\n" : "",
               k_rows[i].forged ? "X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: http\r\n" : "");
      const char *fn = NULL;
      const char *body = "{\"data\":{}}";
      bool post = false;
      switch (k_rows[i].kind * 8 + k_rows[i].outcome) {
        case K_HTTP2 * 8 + O_JSON: fn = "echo"; break;
        case K_HTTP2 * 8 + O_204: fn = "empty"; break;
        case K_HTTP2 * 8 + O_STREAM: fn = "bare"; break;
        case K_HTTP2 * 8 + O_TIMEOUT: fn = "slow"; break;
        case K_HTTP2 * 8 + O_PARSE: fn = "echo"; body = "{bad"; post = true; break;
        case K_CALL2 * 8 + O_JSON: fn = "who"; post = true; break;
        case K_CALL2 * 8 + O_STREAM: fn = "chunks"; post = true; break;
        case K_CALL2 * 8 + O_PARSE: fn = "who"; body = "{bad"; post = true; break;
        case K_HTTP1 * 8 + O_JSON: fn = "v1echo"; break;
        default: break;
      }
      if (fn == NULL) continue; /* A combination the model's constraints exclude. */
      if (post) {
        fnac_post(req, sizeof(req), fn, headers, body);
      } else {
        sfn_get(req, sizeof(req), fn, headers);
      }
      (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      unsigned want = 200U;
      if (k_rows[i].outcome == O_204) want = 204U;
      if (k_rows[i].outcome == O_TIMEOUT) want = strict ? 504U : 500U;
      if (k_rows[i].outcome == O_PARSE) want = 400U;
      CHECK(fnac_status(resp) == want);
      /* What strict types `text/html`: a 204, and an untyped answer relayed as a stream (every callable SSE call, and
       * an HTTP function's untyped answer to an event-stream caller). */
      bool callable = k_rows[i].kind == K_CALL2;
      bool untyped_stream = k_rows[i].sse && ((callable && (k_rows[i].outcome == O_JSON || k_rows[i].outcome == O_STREAM)) ||
                                              (k_rows[i].kind == K_HTTP2 && k_rows[i].outcome == O_STREAM));
      bool defaulted = strict && (k_rows[i].outcome == O_204 || untyped_stream);
      CHECK(fnac_has_header(resp, "Content-Type: text/html\r\n") == defaulted);
      if (k_rows[i].outcome == O_JSON) {
        const char *want_xff = strict ? "\"xff\":\"127.0.0.1\"" : (k_rows[i].forged ? "\"xff\":\"203.0.113.9\"" : "\"xff\":null");
        CHECK(strstr(resp, want_xff) != NULL);
      }
    }
    sfn_stop(&srv, fn_dir);
  }
}
