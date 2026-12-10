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
   `resp` (`*got` bytes so far). Returns false once the connection is gone. */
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
    if (r > 0) *got += (size_t)r;
    if (*got > 0U && off < len && spin > 50) return true;
  }
  return off == len;
}

/* Ports `an_undeclared_set_rules_body_is_cut_off_at_the_control_port_limit` (storage.rs:7341), the declared half and the
   streaming half. The Rust test pins both ends' socket buffers and measures that the server stops reading; here the
   server is single-threaded and driven by the test, so what is checked is that the 413 is on the wire while the
   client is still sending (long before 2 MiB of the 8 MiB body, eight times the bound), that the rules are not
   replaced, and that the connection ends. The reference's "the rest is read and thrown away" is not asserted: this
   server closes the connection after the refusal (native/io/femu_server.c sends it with keep-alive off). */
static FEMU_TEST_NOINLINE void test_s7b_set_rules_chunked_cut_off(void) {
  static char resp[8192];
  static uint8_t chunk[16U * 1024U + 16U];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_DENY_ALL);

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
  addr.sin_port = htons(d.srv.bound_storage_port);
  (void)connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));

  size_t got = 0U;
  static const char k_head[] =
      "PUT /internal/setRules HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
      "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
  bool open = s7b_pump(&d, fd, k_head, sizeof(k_head) - 1U, resp, sizeof(resp), &got);
  int hn = snprintf((char *)chunk, 16U, "%x\r\n", 16U * 1024U);
  memset(chunk + hn, ' ', 16U * 1024U);
  memcpy(chunk + hn + 16U * 1024U, "\r\n", 2U);
  size_t chunk_len = (size_t)hn + 16U * 1024U + 2U;
  size_t sent_chunks = 0U;
  for (; sent_chunks < 128U && got == 0U && open; sent_chunks++) {
    open = s7b_pump(&d, fd, chunk, chunk_len, resp, sizeof(resp), &got);
  }
  for (int spin = 0; spin < 200 && got == 0U; spin++) {
    (void)femu_server_step(&d.srv, 1);
    ssize_t r = read(fd, resp + got, sizeof(resp) - 1U - got);
    if (r > 0) got += (size_t)r;
  }
  resp[got] = '\0';
  /* The refusal arrived while the body was still being written, long before the 2 MiB mark. */
  CHECK(got > 0U && s7b_code(resp) == 413U);
  CHECK(sent_chunks < 128U);
  close(fd);
  (void)femu_server_step(&d.srv, 0);
  CHECK(s7b_daemon_anon_upload(&d, "chunked.txt") == 403U);
  femu_server_destroy(&d.srv);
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

/* @@END@@ */
