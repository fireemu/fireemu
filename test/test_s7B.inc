/* Cloud Storage, port of reference tests, group B: adapter-http `tests/storage.rs` (set-rules admission, a run with no
   ruleset, signed ID tokens, strict header sets, listings and glob pages, Storage Rules list proofs, signed XML PUT
   tables, path escapes). test/test_main.c includes this file after test_strict_storage_7.inc; it uses the `s2_`, `s3_`
   and `s5_` helpers of the earlier Storage files and the `w1_` helpers of the ID-token environment. Each suite here is
   listed in FEMU_TEST_SUITES_S7B and in test/suites/64b-s7b.suite.

   Every C test names the reference tests it ports (file `crates/fireemu-adapter-http/tests/storage.rs`, with line
   numbers of the `fn`). A reference test this build cannot run says why where it would have been. A case where the C
   build answers differently from the reference is kept as a `test_s7b_gap_*` function that asserts the reference's
   answer; those are not registered (they fail on this build) unless FEMU_S7B_RUN_GAPS is defined. */

#ifdef FEMU_S7B_RUN_GAPS
#define S7B_GAP_SUITES(X) \
  X(test_s7b_gap_chunked_rules_answer_kept) \
  X(test_s7b_gap_no_rules_notice_limit) \
  X(test_s7b_gap_no_rules_notice_once_per_bucket)
#else
#define S7B_GAP_SUITES(X)
#endif

#define FEMU_TEST_SUITES_S7B(X) \
  X(test_s7b_set_rules_admission) \
  X(test_s7b_set_rules_body_limit) \
  X(test_s7b_set_rules_chunked_cut_off) \
  X(test_s7b_set_rules_preflight) \
  X(test_s7b_set_rules_loopback_peer) \
  X(test_s7b_no_ruleset_denies) \
  X(test_s7b_demo_project_open_without_rules) \
  X(test_s7b_no_ruleset_refusals_keep_their_bytes) \
  X(test_s7b_signed_token_refusal_order) \
  X(test_s7b_session_rsa_token_accepted) \
  X(test_s7b_future_dated_token) \
  X(test_s7b_emulator_keeps_official_headers) \
  X(test_s7b_copied_object_owner) \
  X(test_s7b_strict_origin_reflection) \
  X(test_s7b_strict_framed_answer_headers) \
  S7B_GAP_SUITES(X)

#define S7B_BUCKET "demo-app.appspot.com"
#define S7B_ALLOW_ALL SS_ALLOW_ALL
#define S7B_DENY_ALL SS_DENY_ALL

/* The body of `PUT /internal/setRules` naming allow-all rules (reference `set_rules_body`, line 6775). */
static const char kS7bSetRulesBody[] =
    "{\"rules\":{\"files\":[{\"name\":\"storage.rules\",\"content\":\"rules_version = '2'; service firebase.storage { "
    "match /b/{bucket}/o { match /{path=**} { allow read, write: if true; } } }\"}]}}";

/* A request with the given headers verbatim (no credential unless one is named), sent to `project`'s Storage port in-process. */
static uint16_t s7b_send(s2_env_t *s, const char *project, const char *method, const char *target, const s2_hdr_t *hdrs,
                         size_t count, const char *body, size_t body_len) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.body = femu_slice_from_bytes((const uint8_t *)body, body_len);
  const char *q = strchr(target, '?');
  req.path_raw = q != NULL ? femu_slice_from_bytes((const uint8_t *)target, (size_t)(q - target)) : femu_slice_from_cstr(target);
  req.query_raw = femu_slice_from_cstr(q != NULL ? q + 1 : "");
  size_t n = 0U;
  req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr("Host"), femu_slice_from_cstr("127.0.0.1:9199")};
  for (size_t i = 0U; i < count && n < sizeof(req.headers) / sizeof(req.headers[0]); i++) {
    if (hdrs[i].value == NULL) continue;
    req.headers[n++] = (femu_http_header_t){femu_slice_from_cstr(hdrs[i].name), femu_slice_from_cstr(hdrs[i].value)};
  }
  req.header_count = n;
  const char *reason = NULL;
  memset(&g_s2, 0, sizeof(g_s2));
  CHECK(femu_storage_serve_http1(&s->e.svc, &req, femu_slice_from_cstr(project), femu_i128_from_sec_nanos(S2_START, 0U),
                                 &s->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body));
  CHECK(reason != NULL);
  return g_s2.status;
}

#define S7B_H(...) ((const s2_hdr_t[]){__VA_ARGS__}), (sizeof((const s2_hdr_t[]){__VA_ARGS__}) / sizeof(s2_hdr_t))

/* `method target` with no credential. */
static uint16_t s7b_anon(s2_env_t *s, const char *project, const char *method, const char *target) {
  return s7b_send(s, project, method, target, NULL, 0U, "", 0U);
}

/* The reference's `anonymous_multipart_upload_to` (line 517): a Firebase multipart upload of `name`, no credential. */
static uint16_t s7b_anon_multipart_to(s2_env_t *s, const char *project, const char *bucket, const char *name) {
  static const char k_body[] =
      "--fireemu-boundary\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{}\r\n--fireemu-boundary\r\n"
      "Content-Type: text/plain\r\n\r\ncontent\r\n--fireemu-boundary--";
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/%s/o?name=%s&uploadType=multipart", bucket, name);
  return s7b_send(s, project, "POST", target,
                  S7B_H({"content-type", "multipart/related; boundary=fireemu-boundary"},
                        {"x-goog-upload-protocol", "multipart"}),
                  k_body, sizeof(k_body) - 1U);
}

static uint16_t s7b_anon_multipart(s2_env_t *s, const char *name) {
  return s7b_anon_multipart_to(s, "demo-app", S7B_BUCKET, name);
}

/* --- A daemon with the Storage port: the control port's admission of the rules route --- */

typedef struct {
  femu_profile_t profile;
  femu_server_t srv;
} s7b_daemon_t;

/* A strict daemon of project demo-app whose Storage port holds `rules`. */
static void s7b_daemon_open(s7b_daemon_t *d, const char *rules) {
  femu_profile_init(&d->profile);
  femu_profile_set(&d->profile, FEMU_PROFILE_STRICT);
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.project_id = "demo-app";
  cfg.profile = &d->profile;
  cfg.storage_port_enabled = true;
  CHECK(femu_server_init(&d->srv, &cfg));
  d->srv.services.on_storage_note = s6_quiet_note;
  CHECK(femu_services_set_storage_rules(&d->srv.services, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
}

/* The status line's code of a raw answer. */
static unsigned s7b_code(const char *resp) {
  unsigned code = 0U;
  return sscanf(resp, "HTTP/1.1 %u ", &code) == 1 ? code : 0U;
}

static const char *s7b_to_storage(s7b_daemon_t *d, const char *method, const char *path, const char *headers, const char *body,
                                  char *resp, size_t cap) {
  return s3_send(&d->srv, d->srv.bound_storage_port, method, path, headers, body, body != NULL ? strlen(body) : 0U, resp, cap);
}

/* An anonymous Firebase multipart upload through the daemon's Storage port. */
static unsigned s7b_daemon_anon_upload(s7b_daemon_t *d, const char *name) {
  static char resp[8192];
  static const char k_body[] =
      "--fireemu-boundary\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{}\r\n--fireemu-boundary\r\n"
      "Content-Type: text/plain\r\n\r\ncontent\r\n--fireemu-boundary--";
  char path[256];
  snprintf(path, sizeof(path), "/v0/b/" S7B_BUCKET "/o?name=%s&uploadType=multipart", name);
  s3_send(&d->srv, d->srv.bound_storage_port, "POST", path,
          "Content-Type: multipart/related; boundary=fireemu-boundary\r\nX-Goog-Upload-Protocol: multipart\r\n", k_body,
          sizeof(k_body) - 1U, resp, sizeof(resp));
  return s7b_code(resp);
}

/* Ports `set_rules_from_a_browser_needs_the_control_token` (storage.rs:6788), `set_rules_treats_every_browser_metadata_field_as_a_browser_request`
   (:7268) and the loopback half of `set_rules_refuses_a_remote_peer` (:11085). In this build the admission lives in the
   server (native/io/femu_server.c `handle_storage_port_http1`, `check_route_admission`), so the cases run through the
   daemon's real Storage port. A foreign origin is refused by the server's origin gate before any route
   (`forbidden origin`, plain text, as the reference server answers; the reference's in-process `handle` answers the
   JSON `message` instead), so only the loopback-origin cases have the JSON message. */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_admission(void) {
  static char resp[8192];
  char bearer[160];
  static const struct {
    const char *label, *headers;
    bool json_message;
  } k_refused[] = {
      {"loopback origin without a token", "Origin: http://localhost:5173\r\n", true},
      {"loopback origin with the wrong token", "Origin: http://localhost:5173\r\nAuthorization: Bearer not-the-control-token\r\n",
       true},
      {"sec-fetch-site only", "Sec-Fetch-Site: same-site\r\n", true},
      {"sec-fetch-dest only", "Sec-Fetch-Dest: empty\r\n", true},
      {"foreign origin with a token-shaped credential", "Origin: https://evil.example\r\nAuthorization: Bearer storage-test-control-token\r\n",
       false},
      {"referer", "Referer: http://localhost:5173/index.html\r\n", true},
      {"cookie", "Cookie: http://localhost:5173/index.html\r\n", true},
  };
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    s7b_daemon_t d;
    s7b_daemon_open(&d, S7B_DENY_ALL);
    char headers[512];
    snprintf(headers, sizeof(headers), "Content-Type: application/json\r\n%s", k_refused[i].headers);
    s7b_to_storage(&d, "PUT", "/internal/setRules", headers, kS7bSetRulesBody, resp, sizeof(resp));
    if (s7b_code(resp) != 403U) fprintf(stderr, "%s: %.200s\n", k_refused[i].label, resp);
    CHECK(s7b_code(resp) == 403U);
    const char *body = strstr(resp, "\r\n\r\n");
    CHECK(body != NULL && body[4] != '\0');
    if (k_refused[i].json_message) CHECK(strncmp(body + 4, "{\"message\":\"", 12) == 0 && body[16] != '"');
    /* The refused update did not replace the rules. */
    CHECK(s7b_daemon_anon_upload(&d, "refused.txt") == 403U);
    femu_server_destroy(&d.srv);
  }

  /* A page on a loopback origin with the control token is admitted. */
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);
  s3_bearer(&d.srv, bearer);
  char headers[512];
  snprintf(headers, sizeof(headers), "Content-Type: application/json\r\nOrigin: http://localhost:5173\r\n%s", bearer);
  s7b_to_storage(&d, "PUT", "/internal/setRules", headers, kS7bSetRulesBody, resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  CHECK(s7b_daemon_anon_upload(&d, "browser.txt") == 200U);
  femu_server_destroy(&d.srv);

  /* No browser metadata at all: the SDK's process, admitted without a token. */
  s7b_daemon_open(&d, S7B_DENY_ALL);
  s7b_to_storage(&d, "PUT", "/internal/setRules", "Content-Type: application/json\r\n", kS7bSetRulesBody, resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  CHECK(s7b_daemon_anon_upload(&d, "sdk.txt") == 200U);
  femu_server_destroy(&d.srv);

  /* Node 24's `fetch` attaches `sec-fetch-mode: cors` (and no other browser metadata) when a script sets only
     `Content-Type`; it is a process, so it is admitted without a token (`@firebase/rules-unit-testing` 5.0.2). */
  s7b_daemon_open(&d, S7B_DENY_ALL);
  s7b_to_storage(&d, "PUT", "/internal/setRules",
                 "Connection: keep-alive\r\nContent-Type: application/json\r\nAccept: */*\r\nAccept-Language: *\r\n"
                 "Sec-Fetch-Mode: cors\r\nUser-Agent: node\r\nAccept-Encoding: gzip, deflate\r\n",
                 kS7bSetRulesBody, resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  CHECK(s7b_daemon_anon_upload(&d, "undici.txt") == 200U);
  femu_server_destroy(&d.srv);
}

static void s7b_lower(char *text) {
  for (; *text != '\0'; text++) {
    if (*text >= 'A' && *text <= 'Z') *text = (char)(*text + 32);
  }
}

/* Ports `set_rules_refuses_a_body_beyond_the_control_port_limit` (storage.rs:6909): a rules body of 256 KiB + 1 bytes is
   refused 413 before it is parsed and the rules stay; one of exactly 256 KiB is not cut off by the bound. */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_body_limit(void) {
  static char resp[8192];
  static uint8_t req[300000];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);
  for (int over = 1; over >= 0; over--) {
    size_t body_len = 256U * 1024U + (over != 0 ? 1U : 0U);
    int n = snprintf((char *)req, sizeof(req),
                     "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                     body_len);
    CHECK(n > 0 && (size_t)n + body_len < sizeof(req));
    /* The reference's `set_rules_body()` padded with spaces; JSON allows trailing whitespace. */
    memset(req + n, ' ', body_len);
    memcpy(req + n, kS7bSetRulesBody, sizeof(kS7bSetRulesBody) - 1U);
    size_t got = loopback_exchange_eof(&d.srv, d.srv.bound_storage_port, req, (size_t)n + body_len, (uint8_t *)resp, sizeof(resp));
    CHECK(got > 0U);
    if (over != 0) {
      CHECK(s7b_code(resp) == 413U);
      CHECK(s7b_daemon_anon_upload(&d, "oversized.txt") == 403U);
    } else {
      /* At the bound the body is read and judged on its merits: this padded body is valid rules. */
      CHECK(s7b_code(resp) == 200U);
      CHECK(s7b_daemon_anon_upload(&d, "at-the-bound.txt") == 200U);
    }
  }
  femu_server_destroy(&d.srv);
}

/* One write of `len` bytes of `data` to the non-blocking `fd` while the daemon runs, collecting what it answers into
   `resp` (`*got` bytes so far). Returns false once the connection is gone (a write error, EOF or a reset). */
static bool s7b_pump(s7b_daemon_t *d, int fd, const void *data, size_t len, char *resp, size_t cap, size_t *got) {
  size_t off = 0U;
  for (int spin = 0; spin < 20000 && off < len; spin++) {
    (void)femu_server_step(&d->srv, 0);
    ssize_t w = write(fd, (const uint8_t *)data + off, len - off);
    if (w > 0) {
      off += (size_t)w;
    } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      return false;
    }
    (void)femu_server_step(&d->srv, 0);
    ssize_t r = read(fd, resp + *got, cap - 1U - *got);
    if (r > 0) {
      *got += (size_t)r;
    } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
      return false;
    }
    if (*got > 0U && off < len && spin > 50) return true;
  }
  return off == len;
}

/* An undeclared (chunked) `PUT /internal/setRules` of 16 KiB chunks of blanks, up to 2 MiB (eight times the bound) or
   until the connection ends. `*sent_chunks` chunks were written, `*got` bytes of answer arrived in `resp`. */
static void s7b_chunked_rules_put(s7b_daemon_t *d, char *resp, size_t cap, size_t *got, size_t *sent_chunks) {
  static uint8_t chunk[16U * 1024U + 16U];
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  CHECK(femu_set_nonblocking_cloexec(fd));
#ifdef SO_NOSIGPIPE
  int on = 1;
  (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(d->srv.bound_storage_port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
  *got = 0U;
  *sent_chunks = 0U;
  static const char k_head[] =
      "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  bool open = s7b_pump(d, fd, k_head, sizeof(k_head) - 1U, resp, cap, got);
  int hn = snprintf((char *)chunk, 16U, "%x\r\n", 16U * 1024U);
  memset(chunk + hn, ' ', 16U * 1024U);
  memcpy(chunk + hn + 16U * 1024U, "\r\n", 2U);
  size_t chunk_len = (size_t)hn + 16U * 1024U + 2U;
  for (; *sent_chunks < 128U && *got == 0U && open; (*sent_chunks)++) {
    open = s7b_pump(d, fd, chunk, chunk_len, resp, cap, got);
  }
  for (int spin = 0; spin < 200 && *got == 0U && open; spin++) {
    (void)femu_server_step(&d->srv, 1);
    ssize_t r = read(fd, resp + *got, cap - 1U - *got);
    if (r > 0) *got += (size_t)r;
  }
  resp[*got] = '\0';
  close(fd);
  (void)femu_server_step(&d->srv, 0);
}

/* Ports `an_undeclared_set_rules_body_is_cut_off_at_the_control_port_limit` (storage.rs:7341), the streaming half (the
   declared half is `test_s7b_set_rules_body_limit`). The Rust test pins both ends' socket buffers and measures that the
   server stops reading; here the server is driven by the test, so what is checked is that the server stops reading the
   body at the bound (the connection ends long before 2 MiB of the 8 MiB body are sent), that an answer that does arrive
   is the 413, and that the rules are not replaced. That the client always receives the 413 (the reference reads and
   discards the rest of the body so a reset cannot take the answer away) is `test_s7b_gap_chunked_rules_answer_kept`. */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_chunked_cut_off(void) {
  static char resp[8192];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);
  size_t got, sent_chunks;
  s7b_chunked_rules_put(&d, resp, sizeof(resp), &got, &sent_chunks);
  CHECK(sent_chunks < 128U);
  if (got > 0U) CHECK(s7b_code(resp) == 413U);
  CHECK(s7b_daemon_anon_upload(&d, "chunked.txt") == 403U);
  femu_server_destroy(&d.srv);
}

/* GAP of `an_undeclared_set_rules_body_is_cut_off_at_the_control_port_limit` (storage.rs:7341, the 413 answer). Request: a
   chunked `PUT /internal/setRules` whose body keeps coming past the bound. Reference: the 413 reaches the client while it is
   still writing (:7424-7439), because the server keeps reading and discarding what follows the refusal (reference
   `storage_server.rs`; the test's comment at :7341-7348). C: the server answers 413 and closes at once with the client's
   later chunks unread (native/io/femu_server.c, `ERR_PAYLOAD_TOO_LARGE` branch, `send_http1_slice(..., false)`), so the
   close can reset the connection and take the 413 with it: about half of the runs here receive no answer at all. */
static FEMU_TEST_NOINLINE void test_s7b_gap_chunked_rules_answer_kept(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_chunked_rules_answer_kept(void) {
  static char resp[8192];
  for (int run = 0; run < 8; run++) {
    s7b_daemon_t d;
    s7b_daemon_open(&d, S7B_DENY_ALL);
    size_t got, sent_chunks;
    s7b_chunked_rules_put(&d, resp, sizeof(resp), &got, &sent_chunks);
    CHECK(got > 0U && s7b_code(resp) == 413U);
    femu_server_destroy(&d.srv);
  }
}

/* Ports `the_preflight_of_the_privileged_rules_route_never_admits_put` (storage.rs:7302): the preflight of
   `/internal/setRules` never lists PUT (whatever request metadata it carries), while an ordinary route keeps the
   official method list, PUT included. */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_preflight(void) {
  static char resp[8192];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);
  static const char k_pre[] =
      "Origin: http://localhost:5173\r\nAccess-Control-Request-Method: PUT\r\n"
      "Access-Control-Request-Headers: authorization,content-type\r\n";
  s7b_to_storage(&d, "OPTIONS", "/internal/setRules", k_pre, "", resp, sizeof(resp));
  CHECK(s7b_code(resp) == 204U || s7b_code(resp) == 200U);
  s7b_lower(resp);
  CHECK(strstr(resp, "put") == NULL);
  CHECK(strstr(resp, "access-control-allow-methods: get,head,patch,post,delete") != NULL);
  s7b_to_storage(&d, "OPTIONS", "/v0/b/" S7B_BUCKET "/o", k_pre, "", resp, sizeof(resp));
  s7b_lower(resp);
  CHECK(strstr(resp, "access-control-allow-methods: get,head,put,patch,post,delete") != NULL);
  femu_server_destroy(&d.srv);
}

/* Ports `set_rules_refuses_a_remote_peer` (storage.rs:11085), the loopback half: a loopback peer's `PUT /internal/setRules`
   is admitted. The remote half is `not applicable`: a Storage port of this build listens on the loopback address only
   (native/io/femu_event_loop.c:77 `htonl(INADDR_LOOPBACK)`), and `network.allowNonLoopbackHosts` is a noted-and-ignored
   key (native/io/femu_config.c:163), so no remote peer can reach the route. */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_loopback_peer(void) {
  static char resp[8192];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);
  s7b_to_storage(&d, "PUT", "/internal/setRules", "Content-Type: application/json\r\n", kS7bSetRulesBody, resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  CHECK(s7b_daemon_anon_upload(&d, "after.txt") == 200U);
  femu_server_destroy(&d.srv);
}

#define S7B_OWNER {"authorization", "Bearer owner"}

static uint16_t s7b_owner(s2_env_t *s, const char *project, const char *method, const char *target, const char *body) {
  return s7b_send(s, project, method, target, S7B_H(S7B_OWNER, {"content-type", "text/plain"}), body, strlen(body));
}

static const char kS7bNoRelease[] =
    "{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Your bucket has not been set up properly for Firebase Storage. "
    "Please visit 'https://console.firebase.google.com/project/demo-app/storage/rules' to set up security rules.\"\n  }\n}";

/* Ports `a_run_with_no_loaded_ruleset_denies_every_end_user_request` (storage.rs:7037), both profiles. Strict answers
   production's 400 "bucket has not been set up"; the emulator profile keeps its fail-closed 403 for a project that is not
   a `demo-*` one. The owner credential keeps its Rules bypass and every refusal leaves the object in place. */
static FEMU_TEST_NOINLINE void test_s7b_no_ruleset_denies(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    const char *project = strict != 0 ? "demo-app" : "real-app";
    uint16_t refused = strict != 0 ? 400U : 403U;
    CHECK(s7b_owner(&s, project, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=seeded.txt", "seeded") == 200U);

    CHECK(s7b_anon_multipart_to(&s, project, S7B_BUCKET, "anon.txt") == refused);
    if (strict != 0) {
      CHECK(s2_body_is(kS7bNoRelease));
      CHECK(s5_ct_is("application/json; charset=UTF-8"));
    }
    CHECK(s7b_anon(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o/seeded.txt") == refused);
    CHECK(s7b_anon(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o/seeded.txt?alt=media") == refused);
    CHECK(s7b_anon(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o") == refused);
    CHECK(s7b_anon(&s, project, "DELETE", "/v0/b/" S7B_BUCKET "/o/seeded.txt") == refused);

    /* The owner credential is unaffected on the Firebase dialect, and the object survived every refusal. */
    CHECK(s7b_send(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o/seeded.txt", S7B_H(S7B_OWNER), "", 0U) == 200U);
    CHECK(s7b_send(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o", S7B_H(S7B_OWNER), "", 0U) == 200U);
    CHECK(s7b_send(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o/seeded.txt", S7B_H(S7B_OWNER), "", 0U) == 200U);
    s2_close(&s);
  }
}

/* Ports `the_emulator_profile_opens_a_demo_project_without_storage_rules` (storage.rs:7244): a `demo-*` project with no
   rules gets the official emulator's open rules in the emulator profile; strict still answers production's 400. */
static FEMU_TEST_NOINLINE void test_s7b_demo_project_open_without_rules(void) {
  s2_env_t s;
  s5_open(&s, false, NULL);
  CHECK(s7b_anon_multipart(&s, "open.txt") == 200U);
  static const struct {
    const char *method, *path;
  } k_calls[] = {{"GET", "/v0/b/" S7B_BUCKET "/o/open.txt"},
                 {"GET", "/v0/b/" S7B_BUCKET "/o/open.txt?alt=media"},
                 {"GET", "/v0/b/" S7B_BUCKET "/o"},
                 {"DELETE", "/v0/b/" S7B_BUCKET "/o/open.txt"}};
  for (size_t i = 0U; i < 4U; i++) {
    uint16_t st = s7b_anon(&s, "demo-app", k_calls[i].method, k_calls[i].path);
    CHECK(st == 200U || st == 204U);
  }
  s2_close(&s);
  s5_open(&s, true, NULL);
  CHECK(s7b_anon_multipart(&s, "open.txt") == 400U);
  s2_close(&s);
}

/* The notes a Storage port reports, collected. */
static char g_s7b_notes[16384];
static size_t g_s7b_note_count;

static void s7b_collect_note(void *ctx, femu_slice_t line) {
  (void)ctx;
  size_t at = strlen(g_s7b_notes);
  snprintf(g_s7b_notes + at, sizeof(g_s7b_notes) - at, "%.*s\n", (int)line.len, (const char *)line.ptr);
  g_s7b_note_count++;
}

/* The bucket names of 100 refused reads; fills `answers` with the status and a copy of the body of each. */
static void s7b_refusals(s2_env_t *s, const char *project, uint16_t status[100], char *bodies, size_t body_cap) {
  for (int i = 0; i < 100; i++) {
    char path[96];
    snprintf(path, sizeof(path), "/v0/b/b%d.appspot.com/o", i);
    status[i] = s7b_anon(s, project, "GET", path);
    snprintf(bodies + (size_t)i * body_cap, body_cap, "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  }
}

/* Ports the answer half of `refusals_without_rules_report_at_most_the_limit_and_keep_their_bytes` (storage.rs:7164): 100
   distinct buckets are refused without rules, with the same status and bytes whether a note sink is installed or not.
   The reporting half (32 names, then one suppression) is `test_s7b_gap_no_rules_notice_limit`. */
static FEMU_TEST_NOINLINE void test_s7b_no_ruleset_refusals_keep_their_bytes(void) {
  static uint16_t with[100], silent[100];
  static char with_bodies[100 * 512], silent_bodies[100 * 512];
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t a, b;
    s5_open(&a, strict != 0, NULL);
    s5_open(&b, strict != 0, NULL);
    a.e.svc.on_storage_note = s7b_collect_note;
    s7b_refusals(&a, "real-app", with, with_bodies, 512U);
    s7b_refusals(&b, "real-app", silent, silent_bodies, 512U);
    for (int i = 0; i < 100; i++) {
      CHECK(with[i] != 200U);
      CHECK(with[i] == silent[i]);
      CHECK(strcmp(with_bodies + (size_t)i * 512U, silent_bodies + (size_t)i * 512U) == 0);
    }
    s2_close(&a);
    s2_close(&b);
  }
}

/* GAP of `refusals_without_rules_report_at_most_the_limit_and_keep_their_bytes` (storage.rs:7164, the notice half). Request:
   an end-user `GET /v0/b/b<i>.appspot.com/o` for 100 distinct buckets with no ruleset. Reference: at most
   `NoticeLimit::LIMIT` (32, fireemu-adapter-support/src/notice_limit.rs:25) first-occurrence notices, then exactly one
   suppression notice (`registry.set_no_rules_notice`, daemon.rs:477 `storage_no_rules_warning`). C: no note is reported at
   all for a refusal for want of rules; the only decision point, `se_authorize` (native/services/femu_storage.c:4962-4986),
   writes the 400/403 and returns, and `on_storage_note` (femu_storage.c:4837) is reached only for undeclared buckets. */
static FEMU_TEST_NOINLINE void test_s7b_gap_no_rules_notice_limit(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_no_rules_notice_limit(void) {
  static uint16_t status[100];
  static char bodies[100 * 512];
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    s.e.svc.on_storage_note = s7b_collect_note;
    g_s7b_notes[0] = '\0';
    g_s7b_note_count = 0U;
    s7b_refusals(&s, "real-app", status, bodies, 512U);
    CHECK(g_s7b_note_count == 32U + 1U);
    CHECK(strstr(g_s7b_notes, "suppressed") != NULL);
    s2_close(&s);
  }
}

/* GAP of `a_refusal_without_rules_is_reported_once_per_bucket` (storage.rs:7195). Request: three anonymous
   `GET /v0/b/demo-app.appspot.com/o` and one anonymous multipart upload with no ruleset, after an owner read. Reference:
   the notice sink sees `[BUCKET]` exactly once in both profiles (strict; emulator with project `real-app`), the owner read
   reports nothing, and the emulator profile's admitted `demo-*` project reports nothing (:7231-7241). C: no note
   (see `test_s7b_gap_no_rules_notice_limit`). The answers are asserted by `test_s7b_no_ruleset_denies`. */
static FEMU_TEST_NOINLINE void test_s7b_gap_no_rules_notice_once_per_bucket(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_no_rules_notice_once_per_bucket(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, NULL);
    s.e.svc.on_storage_note = s7b_collect_note;
    const char *project = strict != 0 ? "demo-app" : "real-app";
    g_s7b_notes[0] = '\0';
    g_s7b_note_count = 0U;
    CHECK(s7b_send(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o", S7B_H(S7B_OWNER), "", 0U) == 200U);
    CHECK(g_s7b_note_count == 0U);
    for (int i = 0; i < 3; i++) CHECK(s7b_anon(&s, project, "GET", "/v0/b/" S7B_BUCKET "/o") != 200U);
    CHECK(s7b_anon_multipart_to(&s, project, S7B_BUCKET, "anon.txt") / 100U == 4U);
    CHECK(g_s7b_note_count == 1U && strstr(g_s7b_notes, "\"" S7B_BUCKET "\"") != NULL);
    s2_close(&s);
  }
  s2_env_t s;
  s5_open(&s, false, NULL);
  s.e.svc.on_storage_note = s7b_collect_note;
  g_s7b_note_count = 0U;
  CHECK(s7b_anon(&s, "demo-app", "GET", "/v0/b/" S7B_BUCKET "/o") == 200U);
  CHECK(g_s7b_note_count == 0U);
  s2_close(&s);
}

/* --- Signed ID tokens on Storage (the `w1_` environment: project p1, a session that signs, rules letting only u1 read) --- */

/* One read of the seeded object with the whole `Authorization` value `authz`; the answer's headers go to `hdrs` as
   `name: value` lines. */
static uint16_t s7b_w1_read(w1_env_t *x, const char *authz, char *hdrs, size_t cap) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr(W1_OBJECT);
  req.query_raw = femu_slice_from_cstr("");
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(authz)};
  req.header_count = 1U;
  const char *reason = NULL, *ct = NULL;
  femu_http_header_t xh[40];
  size_t xhc = 0U;
  x->st_status = 0U;
  CHECK(femu_storage_serve_http1(&x->e.svc, &req, femu_slice_from_cstr("p1"), x->e.c.now, &x->e.arena, &x->st_status, &reason,
                                 &ct, xh, 40U, &xhc, &x->st_body));
  size_t at = 0U;
  hdrs[0] = '\0';
  if (ct != NULL) at += (size_t)snprintf(hdrs + at, cap - at, "content-type: %s\n", ct);
  for (size_t i = 0U; i < xhc && at < cap; i++) {
    at += (size_t)snprintf(hdrs + at, cap - at, "%.*s: %.*s\n", (int)xh[i].name.len, (const char *)xh[i].name.ptr,
                           (int)xh[i].value.len, (const char *)xh[i].value.ptr);
  }
  return x->st_status;
}

static bool s7b_w1_body_is(const w1_env_t *x, const char *want) {
  bool ok = x->st_body.len == strlen(want) && memcmp(x->st_body.ptr, want, x->st_body.len) == 0;
  if (!ok) fprintf(stderr, "body: %.*s\nwant: %s\n", (int)x->st_body.len, (const char *)x->st_body.ptr, want);
  return ok;
}

/* The token's claims text with its times moved by `shift` seconds, an audience and a tenant (NULL: none). */
static const char *s7b_claims(w1_env_t *x, int64_t shift, const char *audience, const char *tenant) {
  char tenant_member[128] = "";
  if (tenant != NULL) snprintf(tenant_member, sizeof(tenant_member), ",\"tenant\":\"%s\"", tenant);
  char *out = (char *)femu_arena_alloc(&x->e.arena, 768U);
  CHECK(out != NULL);
  int64_t iat = x->now_s - 10 + shift, exp = iat + 3600;
  int n = snprintf(out, 768U,
                   "{\"iss\":\"https://securetoken.google.com/p1\",\"aud\":\"%s\",\"auth_time\":%lld,\"user_id\":\"u1\","
                   "\"sub\":\"u1\",\"iat\":%lld,\"exp\":%lld,\"firebase\":{\"identities\":{},\"sign_in_provider\":"
                   "\"password\"%s}}",
                   audience, (long long)iat, (long long)iat, (long long)exp, tenant_member);
  CHECK(n > 0 && n < 768);
  return out;
}

static const char *s7b_signed(w1_env_t *x, const char *claims) {
  return w1_authz(x, "Firebase", w1_sign(x, w1_header(x, W1_ALG_RS256, W1_KID_SESSION), claims, W1_SIG_SESSION));
}

/* The 401 envelope of Storage's own token refusals: strict lays it out as production does, the emulator profile compact. */
static const char *s7b_401(bool strict, const char *message_json) {
  static char out[512];
  if (strict) {
    snprintf(out, sizeof(out),
             "{\n  \"error\": {\n    \"code\": 401,\n    \"message\": %s,\n    \"status\": \"UNAUTHENTICATED\"\n  }\n}", message_json);
  } else {
    snprintf(out, sizeof(out), "{\"error\":{\"code\":401,\"message\":%s,\"status\":\"UNAUTHENTICATED\"}}", message_json);
  }
  return out;
}

/* Ports `storage_signed_token_refusal_order_and_bodies_are_stable` (storage.rs:7577), both profiles: the order in which
   an expired, foreign-audience, unknown-tenant or revoked token is judged and the exact bytes of each refusal. Rules and
   operation differ from the reference (a read of the seeded object under rules that let only u1 read, not an upload
   under allow-all rules); the token judgment is the same code. The reference's project is `demo-app`, this
   environment's is `p1`. */
static FEMU_TEST_NOINLINE void test_s7b_signed_token_refusal_order(void) {
  static const char *const k_faults[] = {"expired", "foreign-expired", "tenant-expired", "revoked", "revoked-expired"};
  for (int strict = 1; strict >= 0; strict--) {
    for (size_t f = 0U; f < 5U; f++) {
      w1_env_t x;
      w1_open_with(&x, strict != 0, true);
      bool expired = strstr(k_faults[f], "expired") != NULL;
      /* The reference expires the token at `iat - 1`: the whole lifetime ago. */
      const char *claims = s7b_claims(&x, expired ? -7200 : 0, strncmp(k_faults[f], "foreign", 7U) == 0 ? "demo-other" : "p1",
                                      strncmp(k_faults[f], "tenant", 6U) == 0 ? "absent" : NULL);
      if (strncmp(k_faults[f], "revoked", 7U) == 0) {
        CHECK(sac_owner_post(&x.e, S6_IDTK "/accounts:update", "{\"localId\":\"u1\",\"validSince\":\"1800000000\"}") == 200U);
      }
      char hdrs[1024];
      uint16_t st = s7b_w1_read(&x, s7b_signed(&x, claims), hdrs, sizeof(hdrs));
      if (strcmp(k_faults[f], "revoked") == 0) {
        /* A revoked token is still honoured by Storage. */
        CHECK(st == 200U);
      } else if (strcmp(k_faults[f], "foreign-expired") == 0 && strict != 0) {
        CHECK(st == 403U && s7b_w1_body_is(&x, kSsDeniedBody));
      } else {
        const char *message = strcmp(k_faults[f], "foreign-expired") == 0 ? "\"invalid ID token: audience demo-other != p1\""
                              : strcmp(k_faults[f], "tenant-expired") == 0 ? "\"invalid ID token: unknown tenant \\\"absent\\\"\""
                                                                           : "\"invalid ID token: token expired\"";
        if (st != 401U) fprintf(stderr, "strict=%d %s answered %u\n", strict, k_faults[f], st);
        CHECK(st == 401U);
        CHECK(s7b_w1_body_is(&x, s7b_401(strict != 0, message)));
      }
      w1_close(&x);
    }
  }
}

/* Ports `storage_reuses_the_real_session_rsa_signature` (storage.rs:7693), the observable half: a token signed with the
   session's RSA key is accepted in both profiles. The reference counts the signature verifications of one request
   (exactly 1) through a counting `IdTokenSigner`; that is `not applicable` here, the build has no signer object and
   no verification counter (grep `verify_count|verify_calls` over native/ finds nothing). Also covered by
   `test_wiring_1_issued_tokens`. */
static FEMU_TEST_NOINLINE void test_s7b_session_rsa_token_accepted(void) {
  for (int strict = 1; strict >= 0; strict--) {
    w1_env_t x;
    w1_open_with(&x, strict != 0, true);
    char hdrs[1024];
    CHECK(s7b_w1_read(&x, s7b_signed(&x, s7b_claims(&x, 0, "p1", NULL)), hdrs, sizeof(hdrs)) == 200U);
    w1_close(&x);
  }
}

/* Ports `a_future_dated_signed_token_follows_the_profile_on_storage` (storage.rs:7863): a session-RSA token whose `iat`
   and `auth_time` are in the future is refused in strict with 401 (the headers of an expired token's 401, the message
   `invalid ID token: malformed token`) and read as its user in the emulator profile. */
static FEMU_TEST_NOINLINE void test_s7b_future_dated_token(void) {
  for (int strict = 1; strict >= 0; strict--) {
    w1_env_t x;
    w1_open_with(&x, strict != 0, true);
    char future_hdrs[1024], stale_hdrs[1024];
    uint16_t future = s7b_w1_read(&x, s7b_signed(&x, s7b_claims(&x, 600, "p1", NULL)), future_hdrs, sizeof(future_hdrs));
    if (strict != 0) {
      CHECK(future == 401U);
      CHECK(s7b_w1_body_is(&x, s7b_401(true, "\"invalid ID token: malformed token\"")));
      uint16_t stale = s7b_w1_read(&x, s7b_signed(&x, s7b_claims(&x, -7200, "p1", NULL)), stale_hdrs, sizeof(stale_hdrs));
      CHECK(stale == 401U);
      CHECK(strcmp(future_hdrs, stale_hdrs) == 0);
    } else {
      CHECK(future == 200U);
    }
    w1_close(&x);
  }
}

/* Whether the last answer's `name` header equals `want` without regard to case (NULL: absent). */
static bool s7b_header_ieq(const char *name, const char *want) {
  const char *got = s2_header(name);
  if (want == NULL) return got == NULL;
  if (got == NULL) {
    fprintf(stderr, "header %s is absent, want %s\n", name, want);
    return false;
  }
  bool ok = strcasecmp(got, want) == 0;
  if (!ok) fprintf(stderr, "header %s is \"%s\", want \"%s\"\n", name, got, want);
  return ok;
}

/* Whether the last answer's `name` header contains `needle` without regard to case (the reference reads the raw head of
   the answer and tests `contains`). */
static bool s7b_header_has(const char *name, const char *needle) {
  const char *got = s2_header(name);
  char lower[1536], want[512];
  if (got == NULL) return false;
  snprintf(lower, sizeof(lower), "%s", got);
  snprintf(want, sizeof(want), "%s", needle);
  s7b_lower(lower);
  s7b_lower(want);
  bool ok = strstr(lower, want) != NULL;
  if (!ok) fprintf(stderr, "header %s is \"%s\", want it to contain \"%s\"\n", name, got, needle);
  return ok;
}

/* Ports `the_emulator_profile_keeps_the_official_headers` (storage.rs:8575): the emulator profile's JSON API read has
   none of strict's framing (no `cache-control`, `expires` or `etag`) and a compact body. */
static FEMU_TEST_NOINLINE void test_s7b_emulator_keeps_official_headers(void) {
  s2_env_t s;
  s5_open(&s, false, S7B_ALLOW_ALL);
  CHECK(s7b_owner(&s, "demo-app", "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=g.bin", "hello") == 200U);
  CHECK(s7b_send(&s, "demo-app", "GET", "/storage/v1/b/" S7B_BUCKET "/o/g.bin", S7B_H(S7B_OWNER), "", 0U) == 200U);
  CHECK(s2_header("cache-control") == NULL && s2_header("expires") == NULL && s2_header("etag") == NULL);
  CHECK(g_s2.body.len > 2U && memcmp(g_s2.body.ptr, "{\"", 2U) == 0);
  s2_close(&s);
}

/* Ports `a_copied_object_names_an_owner_only_under_strict` (storage.rs:8654), both profiles: `copyTo` and `rewriteTo`
   name an `owner.entity` under strict only (recorded). */
static FEMU_TEST_NOINLINE void test_s7b_copied_object_owner(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, S7B_ALLOW_ALL);
    CHECK(s7b_owner(&s, "demo-app", "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=g.bin", "hello") == 200U);
    CHECK(s7b_send(&s, "demo-app", "POST", "/storage/v1/b/" S7B_BUCKET "/o/g.bin/copyTo/b/" S7B_BUCKET "/o/h.bin", S7B_H(S7B_OWNER),
                   "", 0U) == 200U);
    const femu_json_val_t *entity = s3_at(s3_body(&s), "owner.entity");
    CHECK((entity != NULL && entity->kind == FEMU_JSON_STRING) == (strict != 0));
    CHECK(s7b_send(&s, "demo-app", "POST", "/storage/v1/b/" S7B_BUCKET "/o/g.bin/rewriteTo/b/" S7B_BUCKET "/o/i.bin",
                   S7B_H(S7B_OWNER), "", 0U) == 200U);
    entity = s3_at(s3_body(&s), "resource.owner.entity");
    CHECK((entity != NULL && entity->kind == FEMU_JSON_STRING) == (strict != 0));
    s2_close(&s);
  }
}

#define S7B_ORIGIN "http://localhost:5173"

/* The last answer reflects the origin: the origin allowed and `Vary` present. A Firebase v0 answer carries no
   credentials flag and exposes the Firebase upload headers (the reference's `handle` layer). A JSON API answer is the JSON
   API's own policy (reference `storage_server.rs` 515-540, 820-852, which the C port applies in the same function):
   credentials allowed, and an expose list of its own that does not name the Firebase upload headers. */
static bool s7b_reflected(const char *what) {
  bool json_api = strncmp(what, "JSON API", 8U) == 0;
  bool ok = s7b_header_ieq("access-control-allow-origin", S7B_ORIGIN) && s2_header("vary") != NULL;
  if (json_api) {
    ok = ok && s7b_header_ieq("access-control-allow-credentials", "true") && s2_header("access-control-expose-headers") != NULL;
  } else {
    ok = ok && s2_header("access-control-allow-credentials") == NULL;
    char lower[1024];
    const char *exposed = s2_header("access-control-expose-headers");
    snprintf(lower, sizeof(lower), "%s", exposed != NULL ? exposed : "");
    s7b_lower(lower);
    static const char *const k_names[] = {"x-goog-upload-status", "x-goog-upload-url", "x-goog-upload-size-received",
                                          "x-goog-upload-chunk-granularity"};
    for (size_t i = 0U; ok && i < 4U; i++) ok = strstr(lower, k_names[i]) != NULL;
  }
  if (!ok) fprintf(stderr, "not reflected: %s\n", what);
  return ok;
}

/* Ports `strict_answers_to_a_browser_origin_carry_the_reflection_and_the_exposed_headers` (storage.rs:8894): without
   bucket CORS rules strict reflects a browser origin on every answer of the upload and read routes with the exposed
   headers; without an `Origin` only the v0 JSON answers (finalize, metadata) carry the recorded wildcard. */
static FEMU_TEST_NOINLINE void test_s7b_strict_origin_reflection(void) {
  for (int origin = 1; origin >= 0; origin--) {
    s2_env_t s;
    s5_open(&s, true, S7B_ALLOW_ALL);
    const s2_hdr_t o = {"origin", origin != 0 ? S7B_ORIGIN : NULL};
    const char *session;
/* The answer just made: reflected with an `Origin`, otherwise only the two v0 JSON answers carry the wildcard. */
#define S7B_KEEP(label)                                                                                          \
  do {                                                                                                           \
    if (origin != 0) {                                                                                           \
      CHECK(s7b_reflected(label));                                                                               \
    } else if (strcmp(label, "v0 finalize") == 0 || strcmp(label, "v0 metadata") == 0) {                         \
      CHECK(s2_header_is("access-control-allow-origin", "*"));                                                   \
      CHECK(s2_header_is("access-control-expose-headers", "Content-Range, X-Firebase-Storage-XSRF"));            \
    } else {                                                                                                     \
      CHECK(s2_header("access-control-allow-origin") == NULL);                                                   \
    }                                                                                                            \
  } while (0)
    CHECK(s5_req(&s, "POST", "/v0/b/" S7B_BUCKET "/o?name=cors.bin",
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "start"},
                       {"content-type", "application/json"}, o),
                 "{\"name\":\"cors.bin\",\"contentType\":\"application/octet-stream\"}") == 200U);
    S7B_KEEP("v0 start");
    session = s5_session(&s, "x-goog-upload-url");
    CHECK(s5_req(&s, "POST", session,
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "query"},
                       {"content-type", "application/json"}, o),
                 "") == 200U);
    S7B_KEEP("v0 query");
    CHECK(s5_req(&s, "POST", session,
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}, o),
                 "ab") == 200U);
    S7B_KEEP("v0 upload chunk");
    CHECK(s5_req(&s, "POST", session,
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload, finalize"},
                       {"x-goog-upload-offset", "2"}, o),
                 "") == 200U);
    S7B_KEEP("v0 finalize");
    CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/cors.bin?alt=media", S7B_H(o), "") == 200U);
    S7B_KEEP("v0 media");
    CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/cors.bin", S7B_H(o), "") == 200U);
    S7B_KEEP("v0 metadata");
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=resumable&name=j.bin",
                 S7B_H({"content-type", "application/json"}, o), "{}") == 200U);
    S7B_KEEP("JSON API resumable start");
    const char *location = s5_session(&s, "location");
    CHECK(s5_req(&s, "PUT", location, S7B_H({"content-range", "bytes 0-2/6"}, o), "abc") == 308U);
    S7B_KEEP("JSON API 308");
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o/cors.bin", S7B_H(o), "") == 200U);
    S7B_KEEP("JSON API metadata");
#undef S7B_KEEP
    s2_close(&s);
  }
}

/* One GET as the owner with an optional `Origin`, in a strict port with no rules (the reference's `state(None)`). */
static uint16_t s7b_get_with_origin(s2_env_t *s, const char *path, bool origin) {
  const s2_hdr_t o = {"origin", origin ? S7B_ORIGIN : NULL};
  return s7b_send(s, "demo-app", "GET", path, S7B_H(S7B_OWNER, o), "", 0U);
}

/* Ports `the_strict_server_sends_production_headers_on_framed_answers` (storage.rs:9400). The reference runs the real
   server; here the CORS and `nosniff` decisions are made in `femu_storage_serve_http1` itself (native/services/
   femu_storage.c:8735-8760), so the same requests are answered in-process. */
static FEMU_TEST_NOINLINE void test_s7b_strict_framed_answer_headers(void) {
  s2_env_t s;
  s5_open(&s, true, NULL);
  CHECK(s7b_get_with_origin(&s, "/storage/v1/b/" S7B_BUCKET "/o/absent.bin", true) == 404U);
  CHECK(s7b_header_ieq("access-control-allow-origin", S7B_ORIGIN));
  CHECK(s7b_header_has("vary", "Origin, X-Origin"));
  CHECK(s2_header("x-content-type-options") == NULL);
  CHECK(s7b_header_has("access-control-expose-headers",
                       "Cache-Control, Content-Length, Content-Type, Date, Expires, Pragma, Server, Transfer-Encoding, Vary, "
                       "X-GUploader-UploadID, X-Goog-GCS-Base-Ts, X-Google-Trace"));
  /* Firebase v0 keeps its own CORS defaults independently of JSON API bucket settings. */
  CHECK(s7b_get_with_origin(&s, "/v0/b/" S7B_BUCKET "/o/absent.bin", true) != 0U);
  CHECK(s7b_header_ieq("access-control-allow-origin", S7B_ORIGIN));
  CHECK(s7b_header_has("access-control-expose-headers", "content-type,x-firebase-storage-version"));
  CHECK(s7b_header_has("x-content-type-options", "nosniff"));
  /* Without an `Origin` the recorded set stays: the wildcard and its two exposed headers on the v0 JSON answer, no CORS
     on the JSON API. */
  CHECK(s7b_get_with_origin(&s, "/v0/b/" S7B_BUCKET "/o/absent.bin", false) != 0U);
  CHECK(s7b_header_ieq("access-control-allow-origin", "*"));
  CHECK(s7b_header_has("access-control-expose-headers", "content-range, x-firebase-storage-xsrf"));
  CHECK(s7b_get_with_origin(&s, "/storage/v1/b/" S7B_BUCKET "/o/absent.bin", false) != 0U);
  CHECK(s2_cors_count() == 0U);
  /* The JSON bucket listing has no object-specific expose list, so it uses the shared API defaults. */
  CHECK(s7b_get_with_origin(&s, "/b", true) == 200U);
  CHECK(s7b_header_ieq("access-control-allow-origin", S7B_ORIGIN));
  CHECK(s7b_header_has("access-control-allow-credentials", "true"));
  CHECK(s7b_header_has("vary", "Origin, X-Origin"));
  CHECK(s7b_header_has("access-control-expose-headers",
                       "Cache-Control, Content-Length, Content-Type, Date, Expires, Server, Transfer-Encoding, Vary, "
                       "X-GUploader-UploadID, X-Goog-GCS-Base-Ts, X-Google-Trace"));
  s2_close(&s);
}

/* @@END@@ */
