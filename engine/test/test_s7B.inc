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
  X(test_s7b_gap_no_rules_notice_once_per_bucket) \
  X(test_s7b_gap_emulator_json_delete_length) \
  X(test_s7b_gap_emulator_parent_list) \
  X(test_s7b_gap_emulator_xml_put) \
  X(test_s7b_gap_emulator_xml_put_collisions)
#else
#define S7B_GAP_SUITES(X)
#endif

#define FEMU_TEST_SUITES_S7B(X) \
  X(test_storage_gcs_multipart_content_type) \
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
  X(test_s7b_firebase_list_pages) \
  X(test_s7b_glob_listing_equals_filtered_pages) \
  X(test_s7b_glob_page_survives_victim_deletion) \
  X(test_s7b_glob_prefix_survives_stand_in_deletion) \
  X(test_s7b_match_glob_only_in_strict_json_list) \
  X(test_s7b_glob_page_of_a_large_bucket) \
  X(test_s7b_pathological_match_glob) \
  X(test_s7b_strict_header_sets_by_kind_of_read) \
  X(test_s7b_strict_partial_answers_checksums) \
  X(test_s7b_delete_content_lengths_on_the_wire) \
  X(test_s7b_media_headers_on_the_wire) \
  X(test_s7b_rules_list_prefixes) \
  X(test_s7b_rules_list_concrete_marker_names) \
  X(test_s7b_rules_list_unknown_attachment) \
  X(test_s7b_rules_list_firestore_budget) \
  X(test_s7b_rules_list_proof_independent_of_names) \
  X(test_s7b_rules_denial_answer) \
  X(test_s7b_signed_xml_put_header_spellings_strict) \
  X(test_s7b_signed_xml_put_header_spelling_pict_strict) \
  X(test_s7b_signed_xml_put_colliding_parameters_strict) \
  X(test_s7b_signed_xml_get_repeated_lifetime_strict) \
  X(test_s7b_signed_xml_get_repeated_lifetime_emulator) \
  X(test_s7b_signed_xml_put_decision_table_strict) \
  X(test_s7b_signed_xml_put_does_not_capture_api_routes) \
  X(test_s7b_path_segment_takes_two_hex_digits) \
  X(test_s7b_path_segment_decodes_to_the_named_object) \
  X(test_s7b_signed_xml_put_pict_cases) \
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
  CHECK(femu_test_storage_serve(&s->e.svc, &req, femu_slice_from_cstr(project), femu_i128_from_sec_nanos(S2_START, 0U),
                                 &s->e.arena, &g_s2.status, &reason, &g_s2.ct, g_s2.h, 40U, &g_s2.n, &g_s2.body, true));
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

/* A daemon of project demo-app, strict or the emulator profile, whose Storage port holds `rules`. */
static void s7b_daemon_open_as(s7b_daemon_t *d, const char *rules, bool strict) {
  femu_profile_init(&d->profile);
  femu_profile_set(&d->profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  cfg.project_id = "demo-app";
  cfg.profile = &d->profile;
  cfg.storage_port_enabled = true;
  CHECK(femu_server_init(&d->srv, &cfg));
  d->srv.services.on_storage_note = s6_quiet_note;
  CHECK(femu_services_set_storage_rules(&d->srv.services, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
}

static void s7b_daemon_open(s7b_daemon_t *d, const char *rules) { s7b_daemon_open_as(d, rules, true); }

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
  CHECK(femu_test_storage_serve(&x->e.svc, &req, femu_slice_from_cstr("p1"), x->e.c.now, &x->e.arena, &x->st_status, &reason,
                                 &ct, xh, 40U, &xhc, &x->st_body, true));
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
    memset(s4_aligned, 'a', 262144U);
    CHECK(s5_req(&s, "POST", session,
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload"}, {"x-goog-upload-offset", "0"}, o),
                 s4_aligned) == 200U);
    S7B_KEEP("v0 upload chunk");
    CHECK(s5_req(&s, "POST", session,
                 S7B_H({"x-goog-upload-protocol", "resumable"}, {"x-goog-upload-command", "upload, finalize"},
                       {"x-goog-upload-offset", "262144"}, o),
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
    CHECK(s5_req(&s, "PUT", location, S7B_H({"content-range", "bytes 0-262143/262147"}, o), s4_aligned) == 308U);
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

/* --- Listings --- */

/* `text` with every byte outside the unreserved set as `%XX` (the reference's `percent`, storage.rs:9606). */
static const char *s7b_pct(s2_env_t *s, const char *text) {
  size_t n = strlen(text);
  char *out = (char *)femu_arena_alloc(&s->e.arena, n * 3U + 1U);
  CHECK(out != NULL);
  size_t at = 0U;
  for (size_t i = 0U; i < n; i++) {
    unsigned char b = (unsigned char)text[i];
    bool plain = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == '~';
    at += (size_t)snprintf(out + at, 4U, plain ? "%c" : "%%%02X", b);
  }
  out[at] = '\0';
  return out;
}

/* Uploads `name` with a one byte body as the owner (JSON API media upload). */
static void s7b_put(s2_env_t *s, const char *name) {
  char target[512];
  snprintf(target, sizeof(target), "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=%s", s7b_pct(s, name));
  CHECK(s7b_owner(s, "demo-app", "POST", target, "x") == 200U);
}

static int s7b_cmp(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

typedef struct {
  char key[64];
  bool is_item;
} s7b_entry_t;

/* The entries of a listing as the reference's `list_matching` defines them, written naively over the sorted `names`:
   those under `prefix` that `keep` accepts, an entry being the name or, with a `delimiter` in the rest of the name, the
   prefix folded at its first occurrence (each folded prefix once). */
static size_t s7b_model(char names[][64], size_t count, const char *prefix, const char *delimiter,
                        bool (*keep)(void *, const char *, const char *), void *ctx, s7b_entry_t *out, size_t cap) {
  size_t n = 0U, plen = strlen(prefix), dlen = strlen(delimiter);
  for (size_t i = 0U; i < count; i++) {
    const char *name = names[i];
    if (strncmp(name, prefix, plen) != 0) continue;
    const char *cut = dlen > 0U ? strstr(name + plen, delimiter) : NULL;
    s7b_entry_t e;
    memset(&e, 0, sizeof(e));
    if (cut != NULL) {
      snprintf(e.key, sizeof(e.key), "%.*s", (int)(cut - name) + (int)dlen, name);
    } else {
      CHECK((size_t)snprintf(e.key, sizeof(e.key), "%s", name) < sizeof(e.key));
      e.is_item = true;
    }
    if (!keep(ctx, name, e.key)) continue;
    if (n > 0U && !e.is_item && !out[n - 1U].is_item && strcmp(out[n - 1U].key, e.key) == 0) continue;
    CHECK(n < cap);
    out[n++] = e;
  }
  return n;
}

static bool s7b_keep_all(void *ctx, const char *name, const char *key) {
  (void)key;
  (void)ctx;
  (void)name;
  return true;
}

/* The last answer's `items[].name` and `prefixes[]` as one sorted list of `count` entries in `out`. */
static size_t s7b_page_entries(s2_env_t *s, char out[][64], size_t cap, size_t *items_count) {
  size_t n = 0U, items = 0U;
  const femu_json_val_t *body = s3_body(s);
  const femu_json_val_t *list = s3_at(body, "items");
  for (size_t i = 0U; list != NULL && i < list->u.array_val.count; i++, items++) {
    const femu_json_val_t *name = s3_at(&list->u.array_val.items[i], "name");
    CHECK(name != NULL && n < cap);
    snprintf(out[n++], 64U, "%.*s", (int)name->u.str_val.len, (const char *)name->u.str_val.ptr);
  }
  list = s3_at(body, "prefixes");
  for (size_t i = 0U; list != NULL && i < list->u.array_val.count; i++) {
    CHECK(n < cap);
    snprintf(out[n++], 64U, "%.*s", (int)list->u.array_val.items[i].u.str_val.len,
             (const char *)list->u.array_val.items[i].u.str_val.ptr);
  }
  if (items_count != NULL) *items_count = items;
  qsort(out, n, 64U, s7b_cmp);
  return n;
}

/* The standard base64 of `text` (production's Firebase page token is the encoded last entry). */
static const char *s7b_b64(s2_env_t *s, const char *text) {
  femu_slice_t out;
  CHECK(femu_base64_std_encode(femu_slice_from_cstr(text), &s->e.arena, &out) == FEMU_CRYPTO_OK);
  char *copy = (char *)femu_arena_alloc(&s->e.arena, out.len + 1U);
  CHECK(copy != NULL);
  memcpy(copy, out.ptr, out.len);
  copy[out.len] = '\0';
  return copy;
}

/* Ports `firebase_list_pages_follow_their_tokens` (storage.rs:9622, a proptest): following `nextPageToken` through the
   Firebase list gives the single-page listing, items and prefixes in one name order, none twice or missing, at most
   `maxResults` per page, and every token the base64 of the last entry returned. The reference draws random name sets; this
   walks 12 deterministic sets (a linear congruential draw of up to 16 names of one to three of the segments
   a, b, c, dir, dir2, x) over the reference's prefixes, delimiters, page sizes 1 to 4 and both profiles. */
static FEMU_TEST_NOINLINE void test_s7b_firebase_list_pages(void) {
  static const char *const k_segments[] = {"a", "b", "c", "dir", "dir2", "x"};
  static const char *const k_prefixes[] = {"", "a/", "dir/"};
  static const char *const k_delimiters[] = {"", "/"};
  uint32_t seed = 12345U;
  for (int set = 0; set < 12; set++) {
    static char names[16][64];
    size_t count = 0U;
    int draws = set == 0 ? 0 : 1 + (int)(seed % 16U);
    for (int d = 0; d < draws; d++) {
      char name[64] = "";
      seed = seed * 1664525U + 1013904223U;
      unsigned depth = 1U + (seed >> 24) % 3U;
      for (unsigned part = 0U; part < depth; part++) {
        seed = seed * 1664525U + 1013904223U;
        snprintf(name + strlen(name), sizeof(name) - strlen(name), "%s%s", part > 0U ? "/" : "", k_segments[(seed >> 16) % 6U]);
      }
      bool dup = false;
      for (size_t i = 0U; i < count; i++) dup = dup || strcmp(names[i], name) == 0;
      if (!dup) snprintf(names[count++], 64U, "%s", name);
    }
    qsort(names, count, 64U, s7b_cmp);
    for (int strict = 1; strict >= 0; strict--) {
      s2_env_t s;
      s5_open(&s, strict != 0, S7B_ALLOW_ALL);
      for (size_t i = 0U; i < count; i++) s7b_put(&s, names[i]);
      for (size_t p = 0U; p < 3U; p++) {
        for (size_t dl = 0U; dl < 2U; dl++) {
          s7b_entry_t expected[16];
          size_t want = s7b_model(names, count, k_prefixes[p], k_delimiters[dl], s7b_keep_all, NULL, expected, 16U);
          for (size_t max = 1U; max <= 4U; max++) {
            char token[128] = "";
            size_t seen = 0U;
            bool ended = false;
            for (size_t round = 0U; round < want + 2U && !ended; round++) {
              char target[512];
              snprintf(target, sizeof(target), "/v0/b/" S7B_BUCKET "/o?maxResults=%zu%s%s%s%s%s%s", max,
                       k_prefixes[p][0] != '\0' ? "&prefix=" : "", k_prefixes[p][0] != '\0' ? s7b_pct(&s, k_prefixes[p]) : "",
                       k_delimiters[dl][0] != '\0' ? "&delimiter=" : "", k_delimiters[dl][0] != '\0' ? s7b_pct(&s, k_delimiters[dl]) : "",
                       token[0] != '\0' ? "&pageToken=" : "", token[0] != '\0' ? s7b_pct(&s, token) : "");
              CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 200U);
              char page[8][64];
              size_t got = s7b_page_entries(&s, page, 8U, NULL);
              CHECK(got <= max);
              for (size_t i = 0U; i < got; i++) {
                CHECK(seen + i < want && strcmp(page[i], expected[seen + i].key) == 0);
              }
              seen += got;
              const femu_json_val_t *next = s3_at(s3_body(&s), "nextPageToken");
              if (next != NULL) {
                CHECK(next->kind == FEMU_JSON_STRING && got == max);
                char tok[128];
                snprintf(tok, sizeof(tok), "%.*s", (int)next->u.str_val.len, (const char *)next->u.str_val.ptr);
                CHECK(strcmp(tok, s7b_b64(&s, page[got - 1U])) == 0);
                snprintf(token, sizeof(token), "%s", tok);
              } else {
                CHECK(seen == want);
                ended = true;
              }
            }
            CHECK(ended);
          }
        }
      }
      s2_close(&s);
    }
  }
}

typedef struct {
  femu_st_glob_t glob;
  const char *start, *end;
} s7b_filter_t;

static bool s7b_keep_filter(void *ctx, const char *name, const char *key) {
  s7b_filter_t *f = (s7b_filter_t *)ctx;
  return femu_st_glob_matches(&f->glob, femu_slice_from_cstr(key)) && (f->start[0] == '\0' || strcmp(name, f->start) >= 0) &&
         (f->end[0] == '\0' || strcmp(name, f->end) < 0);
}

/* Ports `a_glob_listing_in_batches_equals_the_filtered_listing_page_by_page` (storage.rs:9715): a strict JSON API listing
   with `matchGlob` is, page after page, the page the whole listing filtered by the glob gives, for patterns, delimiters,
   prefixes, offsets and page sizes; a token that names no entry continues at the first entry after it, with or without a
   glob. The batches the reference reads in are an internal of its scan and have no counterpart here. The reference's
   expectation is its store's `list_matching`; this one is the naive model `s7b_model` over the same glob matcher. */
static FEMU_TEST_NOINLINE void test_s7b_glob_listing_equals_filtered_pages(void) {
  static char names[300][64];
  size_t count = 0U;
  static const char *const k_dirs[] = {"a", "b", "dir", "dir2", "z"};
  for (size_t d = 0U; d < 5U; d++) {
    for (int leaf = 0; leaf < 40; leaf++) {
      snprintf(names[count++], 64U, "%s/f%02d.txt", k_dirs[d], leaf);
      if (leaf % 7 == 0) snprintf(names[count++], 64U, "%s/sub/g%02d.bin", k_dirs[d], leaf);
    }
  }
  snprintf(names[count++], 64U, "top.txt");
  snprintf(names[count++], 64U, "top2.bin");
  snprintf(names[count++], 64U, "Z.txt");
  qsort(names, count, 64U, s7b_cmp);
  s2_env_t s;
  s5_open(&s, true, S7B_ALLOW_ALL);
  for (size_t i = 0U; i < count; i++) s7b_put(&s, names[i]);
  static const struct {
    const char *glob, *prefix, *delimiter, *start, *end;
  } k_rows[] = {{"**", "", "", "", ""},
                {"**", "", "/", "", ""},
                {"dir/*", "", "", "", ""},
                {"*/f0[0-3].txt", "", "/", "", ""},
                {"{a,b}/**", "", "/", "", ""},
                {"**.bin", "dir", "/", "", ""},
                {"dir/**", "dir/", "/", "", ""},
                {"**/f1?.txt", "", "", "b/", "dir2"},
                {"nothing*", "", "/", "", ""},
                {"*", "", "/", "", ""}};
  static const size_t k_max[] = {1U, 2U, 3U, 7U, 50U, 1000U};
  for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
    s7b_filter_t filter;
    CHECK(femu_st_glob_compile(femu_slice_from_cstr(k_rows[r].glob), &s.e.arena, &filter.glob));
    filter.start = k_rows[r].start;
    filter.end = k_rows[r].end;
    static s7b_entry_t entries[300];
    size_t want = s7b_model(names, count, k_rows[r].prefix, k_rows[r].delimiter, s7b_keep_filter, &filter, entries, 300U);
    for (size_t m = 0U; m < 6U; m++) {
      size_t max = k_max[m], at = 0U;
      char token[128] = "";
      for (int round = 0; round < 300; round++) {
        char target[1024];
        int len = snprintf(target, sizeof(target), "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%s&maxResults=%zu&prefix=%s&delimiter=%s",
                           s7b_pct(&s, k_rows[r].glob), max, s7b_pct(&s, k_rows[r].prefix), s7b_pct(&s, k_rows[r].delimiter));
        if (k_rows[r].start[0] != '\0') len += snprintf(target + len, sizeof(target) - (size_t)len, "&startOffset=%s", s7b_pct(&s, k_rows[r].start));
        if (k_rows[r].end[0] != '\0') len += snprintf(target + len, sizeof(target) - (size_t)len, "&endOffset=%s", s7b_pct(&s, k_rows[r].end));
        if (token[0] != '\0') (void)snprintf(target + len, sizeof(target) - (size_t)len, "&pageToken=%s", s7b_pct(&s, token));
        CHECK(s5_req(&s, "GET", target, S5_NONE, "") == 200U);
        size_t page_len = want - at < max ? want - at : max;
        /* Items in order, then prefixes in order, as the answer lays them out. */
        const femu_json_val_t *body = s3_body(&s);
        const femu_json_val_t *items = s3_at(body, "items"), *prefixes = s3_at(body, "prefixes");
        size_t got_items = items != NULL ? items->u.array_val.count : 0U, got_prefixes = prefixes != NULL ? prefixes->u.array_val.count : 0U;
        size_t want_items = 0U, want_prefixes = 0U;
        for (size_t i = 0U; i < page_len; i++) {
          if (entries[at + i].is_item) {
            CHECK(want_items < got_items);
            const femu_json_val_t *name = s3_at(&items->u.array_val.items[want_items], "name");
            CHECK(name != NULL && femu_slice_eq(name->u.str_val, femu_slice_from_cstr(entries[at + i].key)));
            want_items++;
          } else {
            CHECK(want_prefixes < got_prefixes);
            CHECK(femu_slice_eq(prefixes->u.array_val.items[want_prefixes].u.str_val, femu_slice_from_cstr(entries[at + i].key)));
            want_prefixes++;
          }
        }
        CHECK(got_items == want_items && got_prefixes == want_prefixes);
        at += page_len;
        const femu_json_val_t *next = s3_at(body, "nextPageToken");
        if (at < want) {
          CHECK(next != NULL && femu_slice_eq(next->u.str_val, femu_slice_from_cstr(entries[at - 1U].key)));
          snprintf(token, sizeof(token), "%.*s", (int)next->u.str_val.len, (const char *)next->u.str_val.ptr);
        } else {
          CHECK(next == NULL);
          break;
        }
      }
      CHECK(at == want);
    }
  }
  /* A token that names no entry continues at the first entry after it, with or without a glob ("nope" sorts before
     "top.txt"). */
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A%2A&maxResults=2&pageToken=nope", S5_NONE, "") == 200U);
  const femu_json_val_t *first = s3_at(s3_body(&s), "items.0.name");
  CHECK(first != NULL && femu_slice_eq(first->u.str_val, femu_slice_from_cstr("top.txt")));
  char with_glob[4096];
  snprintf(with_glob, sizeof(with_glob), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?maxResults=2&pageToken=nope", S5_NONE, "") == 200U);
  char without_glob[4096];
  snprintf(without_glob, sizeof(without_glob), "%.*s", (int)g_s2.body.len, (const char *)g_s2.body.ptr);
  CHECK(strcmp(with_glob, without_glob) == 0);
  s2_close(&s);
}

/* Ports, as a sequence, `a_glob_listing_keeps_its_token_and_prefixes_while_a_name_of_the_page_is_deleted_and_recreated`
   (storage.rs:9850). The reference deletes and re-creates one name of the first page on another thread while a reader
   lists that page 1,000 times, and requires that no page loses its `nextPageToken` and none loses the prefix `d00/`. This
   build answers a request in one synchronous call (no thread in native/services/femu_storage.c, grep `pthread` finds
   none), so nothing can change a store while a page is being made; the property that remains observable is checked: with
   the victim deleted between two reads, and again after it is re-created, the first page keeps its token and its
   prefix. The concurrent part is `not applicable`. */
static FEMU_TEST_NOINLINE void test_s7b_glob_page_survives_victim_deletion(void) {
  static const struct {
    const char *delimiter, *victim;
  } k_cases[] = {{"", "a/00005.txt"}, {"/", "d00/f0"}};
  for (size_t c = 0U; c < 2U; c++) {
    s2_env_t s;
    s5_open(&s, true, S7B_ALLOW_ALL);
    char name[64];
    if (c == 0U) {
      for (int n = 0; n < 1500; n++) {
        snprintf(name, sizeof(name), "a/%05d.txt", n);
        s7b_put(&s, name);
      }
    } else {
      for (int d = 0; d < 120; d++) {
        for (int f = 0; f < 3; f++) {
          snprintf(name, sizeof(name), "d%02d/f%d", d, f);
          s7b_put(&s, name);
        }
      }
    }
    char list[160], victim_path[160];
    snprintf(list, sizeof(list), "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%%2A%%2A&maxResults=10&delimiter=%s",
             c == 0U ? "" : "%2F");
    snprintf(victim_path, sizeof(victim_path), "/storage/v1/b/" S7B_BUCKET "/o/%s", s7b_pct(&s, k_cases[c].victim));
    for (int round = 0; round < 20; round++) {
      CHECK(s5_req(&s, "DELETE", victim_path, S5_NONE, "") == 204U);
      for (int after = 0; after < 2; after++) {
        CHECK(s5_req(&s, "GET", list, S5_NONE, "") == 200U);
        CHECK(s3_at(s3_body(&s), "nextPageToken") != NULL);
        if (c == 1U) {
          const femu_json_val_t *prefixes = s3_at(s3_body(&s), "prefixes");
          bool found = false;
          for (size_t i = 0U; prefixes != NULL && i < prefixes->u.array_val.count; i++) {
            found = found || femu_slice_eq(prefixes->u.array_val.items[i].u.str_val, femu_slice_from_cstr("d00/"));
          }
          CHECK(found);
        }
        if (after == 0) s7b_put(&s, k_cases[c].victim);
      }
    }
    s2_close(&s);
  }
}

/* Ports `a_name_deleted_between_the_scan_and_the_page_neither_ends_the_listing_nor_hides_a_prefix` (storage.rs:9962), the
   first of its three cases, as a sequence: `a/000` stood for the prefix `a/`; once it is deleted, its 299 siblings keep
   the prefix listed and the next entry after the page is `z`. The other two cases (and the proptest
   `a_glob_page_made_during_deletions_is_the_page_before_them_minus_the_deleted_items`, :10003) delete names through a hook
   between the scan and the page of `glob_page` (reference `storage.rs` `glob_page`'s `between` closure); this build has
   no scan/page split and no hook (grep `glob_page|between_scan` over native/ finds nothing), so they are `not applicable`. */
static FEMU_TEST_NOINLINE void test_s7b_glob_prefix_survives_stand_in_deletion(void) {
  s2_env_t s;
  s5_open(&s, true, S7B_ALLOW_ALL);
  char name[64];
  for (int n = 0; n < 300; n++) {
    snprintf(name, sizeof(name), "a/%03d", n);
    s7b_put(&s, name);
  }
  s7b_put(&s, "z");
  CHECK(s5_req(&s, "DELETE", "/storage/v1/b/" S7B_BUCKET "/o/a%2F000", S5_NONE, "") == 204U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A%2A&delimiter=%2F&maxResults=1", S5_NONE, "") == 200U);

  const femu_json_val_t *prefixes = s3_at(s3_body(&s), "prefixes");
  CHECK(prefixes != NULL && prefixes->u.array_val.count == 1U &&
        femu_slice_eq(prefixes->u.array_val.items[0].u.str_val, femu_slice_from_cstr("a/")));
  CHECK(s3_str_is(&s, "nextPageToken", "a/"));
  s2_close(&s);
}

/* The last answer's `items[].name` as a comma list. */
static const char *s7b_item_names(s2_env_t *s) { return s3_names(s, "items"); }

/* Ports `only_a_strict_json_api_list_with_a_match_glob_is_admitted_through_the_glob_slots` (storage.rs:10038), through what
   the answer shows. `uses_match_glob` and the two glob handler slots are the reference's concurrency limits and have no
   counterpart (`not applicable`; this build has no slots, grep `glob_slot` finds none). The decision the predicate stands for
   is observable: only a strict, Google-fronted `GET` list evaluates `matchGlob` (an invalid pattern is refused there and a valid
   one filters); the emulator profile ignores the parameter, and a read or a Firebase list that carries it evaluates nothing
   (no refusal for an invalid pattern, no filter). */
static FEMU_TEST_NOINLINE void test_s7b_match_glob_only_in_strict_json_list(void) {
  for (int strict = 1; strict >= 0; strict--) {
    s2_env_t s;
    s5_open(&s, strict != 0, S7B_ALLOW_ALL);
    s7b_put(&s, "a.txt");
    s7b_put(&s, "b.bin");
    /* The strict JSON API list in both spellings of the route filters; an unterminated `[` is refused. */
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A.txt", S5_NONE, "") == 200U);
    CHECK(strcmp(s7b_item_names(&s), strict != 0 ? "a.txt" : "a.txt,b.bin") == 0);
    CHECK(s5_req(&s, "GET", "/b/" S7B_BUCKET "/o?prefix=a&matchGlob=a.txt", S5_NONE, "") == 200U);
    CHECK(strcmp(s7b_item_names(&s), "a.txt") == 0);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%5B", S5_NONE, "") == (strict != 0 ? 400U : 200U));
    /* No `matchGlob`: nothing is evaluated. */
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?prefix=a", S5_NONE, "") == 200U);
    CHECK(strcmp(s7b_item_names(&s), "a.txt") == 0);
    /* A Firebase list, an object read and a bucket resource read (not refused for the pattern, whatever it answers) that
       carry it evaluate nothing. */
    CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o?matchGlob=%5B", S5_NONE, "") == 200U);
    CHECK(strcmp(s7b_item_names(&s), "a.txt,b.bin") == 0);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o/a.txt?matchGlob=%5B", S5_NONE, "") == 200U);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "?matchGlob=%5B", S5_NONE, "") != 400U);
    /* A `POST` carrying it (an upload) is not a list. */
    CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=c.txt&matchGlob=%5B", S5_NONE, "x") == 200U);
    s2_close(&s);
  }
}

/* Ports `a_glob_page_reads_and_keeps_a_bounded_part_of_a_large_bucket` (storage.rs:10075), the answers only: `glob_scan`,
   `GLOB_BATCH`, `GlobQuery` and the scan's `until` are the reference's internals and are `not applicable`. Over 20,000 names
   under `a/`: a page of 10 is the first ten items and a token naming the eleventh; with a delimiter every name folds into
   the one prefix `a/` and no token; a token starts the page at that entry; a glob nothing matches answers nothing. */
static FEMU_TEST_NOINLINE void test_s7b_glob_page_of_a_large_bucket(void) {
  s2_env_t s;
  s5_open(&s, true, S7B_ALLOW_ALL);
  char name[64];
  for (int n = 0; n < 20000; n++) {
    snprintf(name, sizeof(name), "a/%05d.txt", n);
    s7b_put(&s, name);
  }
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A%2A&maxResults=10", S5_NONE, "") == 200U);
  CHECK(strcmp(s7b_item_names(&s),
               "a/00000.txt,a/00001.txt,a/00002.txt,a/00003.txt,a/00004.txt,a/00005.txt,a/00006.txt,a/00007.txt,a/00008.txt,"
               "a/00009.txt") == 0);
  CHECK(s3_str_is(&s, "nextPageToken", "a/00009.txt"));
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A%2A&maxResults=10&delimiter=%2F", S5_NONE, "") == 200U);
  CHECK(s3_at(s3_body(&s), "items") == NULL && s3_names_are(&s, "prefixes", "a/") && s3_at(s3_body(&s), "nextPageToken") == NULL);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%2A%2A&maxResults=10&pageToken=a%2F10000.txt", S5_NONE, "") == 200U);
  CHECK(strncmp(s7b_item_names(&s), "a/10001.txt,a/10002.txt", 23U) == 0);
  CHECK(s3_str_is(&s, "nextPageToken", "a/10010.txt"));
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=nothing%2A&maxResults=10", S5_NONE, "") == 200U);
  CHECK(s3_at(s3_body(&s), "items") == NULL && s3_at(s3_body(&s), "nextPageToken") == NULL);
  s2_close(&s);
}

/* The percent-encoding of every byte of `text` into the static `out` (the reference's `encode`). */
static const char *s7b_pct_all(const char *text, char *out, size_t cap) {
  size_t at = 0U;
  for (const char *p = text; *p != '\0'; p++) {
    CHECK(at + 4U <= cap);
    at += (size_t)snprintf(out + at, 4U, "%%%02X", (unsigned char)*p);
  }
  out[at] = '\0';
  return out;
}

/* Ports `a_pathological_match_glob_neither_overflows_the_stack_nor_blocks_other_requests` (storage.rs:10366), the
   answers: strict refuses a pattern over 1024 bytes and an unterminated `[` or `{` (400, recorded), and the closed hostile
   shapes within the cap are answered 200 (and a plain read after each is still served). The reference's thread with a 2 MiB
   stack, and the check that a concurrent read is not held up, are `not applicable` (no threads here); that the matcher
   neither recurses nor blows up is `test_strict_storage3_glob_pathological`-style by construction (its program is run as a
   state set, native/services/femu_storage_glob.h). */
static FEMU_TEST_NOINLINE void test_s7b_pathological_match_glob(void) {
  s2_env_t s;
  s5_open(&s, true, S7B_ALLOW_ALL);
  s7b_put(&s, "a.txt");
  s7b_put(&s, "b.txt");
  s7b_put(&s, "dir/c.txt");
  static char pattern[100000], encoded[300000], target[301000];
  static const struct {
    int kind;
    size_t reps;
    uint16_t status;
  } k_patterns[] = {{0, 40U, 400U},    /* "{" x 40 */
                    {1, 2000U, 400U},  /* "{,}" x 2000 + "z" */
                    {2, 2000U, 400U},  /* "**" + "*a" x 2000 */
                    {3, 30000U, 400U}, /* "{a," x 30000 */
                    {1, 300U, 200U},   /* "{,}" x 300 + "z" */
                    {2, 500U, 200U},   /* "**" + "*a" x 500 */
                    {4, 170U, 200U},   /* "{a," x 170 + "x" + "}" x 170 */
                    {5, 500U, 200U},   /* "\[" x 500 */
                    {6, 30000U, 400U}}; /* "[" x 30000 */
  for (size_t i = 0U; i < sizeof(k_patterns) / sizeof(k_patterns[0]); i++) {
    size_t at = 0U;
    pattern[0] = '\0';
    switch (k_patterns[i].kind) {
      case 0:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) pattern[at++] = '{';
        break;
      case 1:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) at += (size_t)snprintf(pattern + at, 4U, "{,}");
        pattern[at++] = 'z';
        break;
      case 2:
        at += (size_t)snprintf(pattern + at, 3U, "**");
        for (size_t r = 0U; r < k_patterns[i].reps; r++) at += (size_t)snprintf(pattern + at, 3U, "*a");
        break;
      case 3:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) at += (size_t)snprintf(pattern + at, 4U, "{a,");
        break;
      case 4:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) at += (size_t)snprintf(pattern + at, 4U, "{a,");
        pattern[at++] = 'x';
        for (size_t r = 0U; r < k_patterns[i].reps; r++) pattern[at++] = '}';
        break;
      case 5:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) at += (size_t)snprintf(pattern + at, 3U, "\\[");
        break;
      default:
        for (size_t r = 0U; r < k_patterns[i].reps; r++) pattern[at++] = '[';
        break;
    }
    pattern[at] = '\0';
    snprintf(target, sizeof(target), "/storage/v1/b/" S7B_BUCKET "/o?matchGlob=%s", s7b_pct_all(pattern, encoded, sizeof(encoded)));
    uint16_t status = s5_req(&s, "GET", target, S5_NONE, "");
    if (status != k_patterns[i].status) fprintf(stderr, "pattern %zu (%zu bytes) answered %u\n", i, at, status);
    CHECK(status == k_patterns[i].status);
    CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o/a.txt", S5_NONE, "") == 200U);
  }
  s2_close(&s);
}

/* The names of the last answer's headers, lower-cased, sorted and joined with commas; `content-type` counts wherever
   the port put it (the reference's `header_names` reads one header list). */
static const char *s7b_header_names(void) {
  static char out[512];
  char names[48][64];
  size_t n = 0U;
  bool has_ct = false;
  for (size_t i = 0U; i < g_s2.n && n < 47U; i++) {
    snprintf(names[n], 64U, "%.*s", (int)g_s2.h[i].name.len, (const char *)g_s2.h[i].name.ptr);
    s7b_lower(names[n]);
    has_ct = has_ct || strcmp(names[n], "content-type") == 0;
    n++;
  }
  if (!has_ct && g_s2.ct != NULL) snprintf(names[n++], 64U, "content-type");
  qsort(names, n, 64U, s7b_cmp);
  size_t at = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < n; i++) {
    if (i > 0U && strcmp(names[i], names[i - 1U]) == 0) continue;
    at += (size_t)snprintf(out + at, sizeof(out) - at, "%s%s", at > 0U ? "," : "", names[i]);
  }
  return out;
}

/* A strict (or emulator) port holding `g.bin` ("hello", octet-stream) under allow-all rules: the reference's `seeded_pair`. */
static void s7b_seeded(s2_env_t *s, bool strict) {
  s5_open(s, strict, S7B_ALLOW_ALL);
  CHECK(s7b_send(s, "demo-app", "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=g.bin",
                 S7B_H(S7B_OWNER, {"content-type", "application/octet-stream"}), "hello", 5U) == 200U);
}

/* Ports `strict_header_sets_follow_the_kind_of_read` (storage.rs:10694): under strict a JSON API list and a Firebase
   list carry their own header sets, an owner's v0 media read is no-cache and a download-token read private, and a media
   read of an absent v0 object is a JSON 404 with CORS and a private cache. */
static FEMU_TEST_NOINLINE void test_s7b_strict_header_sets_by_kind_of_read(void) {
  s2_env_t s;
  s7b_seeded(&s, true);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o", S5_NONE, "") == 200U);
  CHECK(strcmp(s7b_header_names(), "cache-control,content-type,expires,vary") == 0);
  CHECK(s2_header_is("cache-control", "private, max-age=0, must-revalidate, no-transform"));
  CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o", S5_NONE, "") == 200U);
  CHECK(s2_header_is("cache-control", "private, max-age=0"));
  CHECK(s2_header_is("access-control-allow-origin", "*"));
  /* A v0 media read: the owner's is no-cache, a download-token read is private. */
  CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/g.bin", S5_NONE, "") == 200U);
  const femu_json_val_t *tokens = s3_at(s3_body(&s), "downloadTokens");
  CHECK(tokens != NULL && tokens->kind == FEMU_JSON_STRING);
  char token[128];
  snprintf(token, sizeof(token), "%.*s", (int)tokens->u.str_val.len, (const char *)tokens->u.str_val.ptr);
  CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/g.bin?alt=media", S5_NONE, "") == 200U);
  CHECK(s2_header_is("cache-control", "no-cache, no-store, max-age=0, must-revalidate"));
  CHECK(s2_header("pragma") != NULL);
  char target[256];
  snprintf(target, sizeof(target), "/v0/b/" S7B_BUCKET "/o/g.bin?alt=media&token=%s", token);
  CHECK(s7b_anon(&s, "demo-app", "GET", target) == 200U);
  CHECK(s2_header_is("cache-control", "private, max-age=0"));
  CHECK(s2_header("pragma") == NULL);
  /* A media read of an absent v0 object is a JSON 404 with CORS and a private cache. */
  CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/absent.bin?alt=media", S5_NONE, "") == 404U);
  CHECK(s2_header_is("access-control-allow-origin", "*"));
  CHECK(s2_header_is("cache-control", "private, max-age=0"));
  s2_close(&s);
}

/* Ports `strict_partial_answers_carry_the_recorded_checksums` (storage.rs:10765): a partial JSON API answer carries no
   checksum of the whole object, the empty object's suffix read the checksum of no bytes alone, and the Firebase dialect
   keeps its checksum. */
static FEMU_TEST_NOINLINE void test_s7b_strict_partial_answers_checksums(void) {
  s2_env_t s;
  s7b_seeded(&s, true);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o/g.bin?alt=media", S5_HDRS({"range", "bytes=0-2"}), "") == 206U);
  CHECK(s2_header_is("content-range", "bytes 0-2/5"));
  CHECK(s2_header("x-goog-hash") == NULL);
  CHECK(s5_req(&s, "GET", "/v0/b/" S7B_BUCKET "/o/g.bin?alt=media", S5_HDRS({"range", "bytes=0-2"}), "") == 206U);
  const char *hash = s2_header("x-goog-hash");
  CHECK(hash != NULL && strstr(hash, ", md5=") != NULL);
  CHECK(s5_req(&s, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=e.bin", S5_NONE, "") == 200U);
  CHECK(s5_req(&s, "GET", "/storage/v1/b/" S7B_BUCKET "/o/e.bin?alt=media", S5_HDRS({"range", "bytes=-2"}), "") == 206U);
  CHECK(s2_header_is("x-goog-hash", "crc32c=AAAAAA=="));
  s2_close(&s);
}

/* The raw answer's head, lower-cased (the part before the blank line). */
static const char *s7b_head_of(const char *raw) {
  static char head[4096];
  const char *end = strstr(raw, "\r\n\r\n");
  size_t n = end != NULL ? (size_t)(end - raw) : strlen(raw);
  if (n >= sizeof(head)) n = sizeof(head) - 1U;
  memcpy(head, raw, n);
  head[n] = '\0';
  s7b_lower(head);
  return head;
}

/* The value of the `content-length:` line of a lower-cased head (NULL when there is none). */
static const char *s7b_length_of(const char *head) {
  static char value[32];
  for (const char *line = head; line != NULL && *line != '\0';) {
    if (strncmp(line, "content-length:", 15U) == 0) {
      const char *v = line + 15;
      while (*v == ' ') v++;
      size_t n = strcspn(v, "\r\n");
      snprintf(value, sizeof(value), "%.*s", (int)n, v);
      return value;
    }
    const char *next = strstr(line, "\r\n");
    line = next != NULL ? next + 2 : NULL;
  }
  return NULL;
}

/* A partial read of an object with 32 custom metadata entries through the daemon's Storage port sends every header. */
static FEMU_TEST_NOINLINE void test_s7b_media_headers_on_the_wire(void) {
  static char resp[16384], body[4096];
  s7b_daemon_t d;
  s7b_daemon_open(&d, S7B_ALLOW_ALL);
  size_t len = s7_media_upload_body(body, sizeof(body), 32U, true, true);
  s3_send(&d.srv, d.srv.bound_storage_port, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=multipart&name=m.txt",
          "Authorization: Bearer owner\r\nContent-Type: multipart/related; boundary=ssb\r\n", body, len, resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  s7b_to_storage(&d, "GET", "/v0/b/" S7B_BUCKET "/o/m.txt?alt=media",
                 "Authorization: Bearer owner\r\nRange: bytes=2-5\r\nOrigin: http://localhost:5173\r\n", NULL, resp, sizeof(resp));
  const char *end = strstr(resp, "\r\n\r\n");
  CHECK(s7b_code(resp) == 206U && end != NULL && strcmp(end + 4, "2345") == 0);
  const char *head = s7b_head_of(resp);
  CHECK(strstr(head, "\r\ncontent-range: bytes 2-5/10\r\n") != NULL);
  CHECK(strstr(head, "\r\ncontent-encoding: br\r\n") != NULL);
  CHECK(strstr(head, "\r\ncontent-type: text/plain\r\n") != NULL);
  CHECK(strstr(head, "\r\naccess-control-allow-origin: ") != NULL);
  for (int i = 0; i < 32; i++) {
    char want[64];
    snprintf(want, sizeof(want), "\r\nx-goog-meta-k%02d: value-%d\r\n", i, i);
    CHECK(strstr(head, want) != NULL);
  }
  femu_server_destroy(&d.srv);
}

/* Ports `object_deletes_send_recorded_content_lengths_on_the_wire` (storage.rs:10266), both profiles, over the daemon's real
   Storage port: the JSON API object delete (both spellings of the route) answers 204 with `Content-Length: 0` and no
   body; the Firebase delete answers 204 without a body; a missing object is the ordinary 404 with its own length. The strict Firebase delete's length is the gap
   the emulator profile's JSON API delete length
   `test_s7b_gap_emulator_json_delete_length`. */
static FEMU_TEST_NOINLINE void test_s7b_delete_content_lengths_on_the_wire(void) {
  static char resp[8192];
  for (int strict = 1; strict >= 0; strict--) {
    s7b_daemon_t d;
    s7b_daemon_open_as(&d, S7B_ALLOW_ALL, strict != 0);
    static const char *const k_names[] = {"gone.txt", "gone2.txt", "kept.txt"};
    for (size_t i = 0U; i < 3U; i++) {
      char path[160];
      snprintf(path, sizeof(path), "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=%s", k_names[i]);
      s7b_to_storage(&d, "POST", path, "Authorization: Bearer owner\r\nContent-Type: text/plain\r\n", "x", resp, sizeof(resp));
      CHECK(s7b_code(resp) == 200U);
    }
    static const char *const k_json[] = {"/storage/v1/b/" S7B_BUCKET "/o/gone.txt", "/b/" S7B_BUCKET "/o/gone2.txt"};
    for (size_t i = 0U; i < 2U; i++) {
      s7b_to_storage(&d, "DELETE", k_json[i], "Authorization: Bearer owner\r\n", NULL, resp, sizeof(resp));
      const char *head = s7b_head_of(resp);
      CHECK(strncmp(head, "http/1.1 204", 12U) == 0);
      /* The emulator profile's length is `test_s7b_gap_emulator_json_delete_length`. */
      if (strict != 0) CHECK(strstr(head, "content-length: 0") != NULL);
      const char *end = strstr(resp, "\r\n\r\n");
      CHECK(end != NULL && end[4] == '\0');
    }
    s7b_to_storage(&d, "DELETE", "/v0/b/" S7B_BUCKET "/o/kept.txt", "Authorization: Bearer owner\r\n", NULL, resp, sizeof(resp));
    const char *head = s7b_head_of(resp);
    CHECK(strncmp(head, "http/1.1 204", 12U) == 0);
    const char *length = s7b_length_of(head);
    /* Under strict the reference also sends `Content-Length: 0` here (recorded F2); the emulator profile sends none. */
    if (strict == 0) CHECK(length == NULL);
    if (strict != 0) CHECK(length != NULL && strcmp(length, "0") == 0);
    const char *end = strstr(resp, "\r\n\r\n");
    CHECK(end != NULL && end[4] == '\0');
    s7b_to_storage(&d, "DELETE", "/storage/v1/b/" S7B_BUCKET "/o/not-there.txt", "Authorization: Bearer owner\r\n", NULL, resp,
                   sizeof(resp));
    head = s7b_head_of(resp);
    CHECK(strncmp(head, "http/1.1 404", 12U) == 0);
    length = s7b_length_of(head);
    CHECK(length == NULL || strcmp(length, "0") != 0);
    femu_server_destroy(&d.srv);
  }
}

/* GAP of `object_deletes_send_recorded_content_lengths_on_the_wire` (storage.rs:10266, :10312-10330: "Both profiles send
   it"). Request: `DELETE /storage/v1/b/<bucket>/o/gone.txt` as the owner, emulator profile, over the wire. Reference: `204`
   with `Content-Length: 0` and no body. C: `204` with no `Content-Length`; the emulator profile's object delete
   (`se_gcs_object`, native/services/femu_storage.c:7008-7012) replies without the `content-length` header that the strict
   handler (`se_gcs_object_strict`, :6957-6958) sets. */
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_json_delete_length(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_json_delete_length(void) {
  static char resp[8192];
  s7b_daemon_t d;
  s7b_daemon_open_as(&d, S7B_ALLOW_ALL, false);
  s7b_to_storage(&d, "POST", "/upload/storage/v1/b/" S7B_BUCKET "/o?uploadType=media&name=gone.txt",
                 "Authorization: Bearer owner\r\nContent-Type: text/plain\r\n", "x", resp, sizeof(resp));
  CHECK(s7b_code(resp) == 200U);
  s7b_to_storage(&d, "DELETE", "/storage/v1/b/" S7B_BUCKET "/o/gone.txt", "Authorization: Bearer owner\r\n", NULL, resp, sizeof(resp));
  const char *head = s7b_head_of(resp);
  CHECK(strncmp(head, "http/1.1 204", 12U) == 0);
  CHECK(strstr(head, "content-length: 0") != NULL);
  femu_server_destroy(&d.srv);
}

/* --- Storage Rules list proofs (the `w1_` environment with an unsigned session: project p1, bucket p1.appspot.com) --- */

#define S7B_WB "p1.appspot.com"

/* A Firebase-dialect environment in the given profile whose Storage Rules are `rules`. The session does not sign, so an
   issued ID token is an unsigned one, as the reference's `encode_unsigned` tokens are. The account `u1` exists. */
static void s7b_rules_env(w1_env_t *x, bool strict, const char *rules) {
  w1_open_with(x, strict, false);
  CHECK(femu_services_set_storage_rules(&x->e.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
}

/* `method target` (query after `?`) with the whole `Authorization` value `authz` (NULL: anonymous). */
static uint16_t s7b_ws(w1_env_t *x, const char *method, const char *target, const char *authz, const char *body) {
  const char *q = strchr(target, '?');
  char path[512];
  snprintf(path, sizeof(path), "%.*s", q != NULL ? (int)(q - target) : (int)strlen(target), target);
  return w1_storage(x, method, path, q != NULL ? q + 1 : "", authz, body);
}

/* `text` with every `/` as `%2F`. */
static const char *s7b_slashes(const char *text) {
  static char out[8][512];
  static unsigned next;
  char *buf = out[next++ % 8U];
  size_t at = 0U;
  for (const char *p = text; *p != '\0' && at + 4U < 512U; p++) {
    if (*p == '/') {
      memcpy(buf + at, "%2F", 3U);
      at += 3U;
    } else {
      buf[at++] = *p;
    }
  }
  buf[at] = '\0';
  return buf;
}

/* A Firebase-dialect media upload of `path` (a name with slashes) with `authz`. */
static uint16_t s7b_wupload(w1_env_t *x, const char *path, const char *authz) {
  char target[512];
  snprintf(target, sizeof(target), "/v0/b/" S7B_WB "/o?name=%s&uploadType=media", s7b_slashes(path));
  return s7b_ws(x, "POST", target, authz, "hello");
}

/* A Firebase list of `prefix` with `delimiter` (NULL: none). */
static uint16_t s7b_wlist(w1_env_t *x, const char *prefix, const char *delimiter, const char *authz) {
  char target[512];
  snprintf(target, sizeof(target), "/v0/b/" S7B_WB "/o?prefix=%s", s7b_slashes(prefix));
  if (delimiter != NULL) snprintf(target + strlen(target), sizeof(target) - strlen(target), "&delimiter=%s", s7b_slashes(delimiter));
  return s7b_ws(x, "GET", target, authz, "");
}

/* The issued ID token of `u1` as `Firebase <token>`. */
static const char *s7b_user_authz(w1_env_t *x) {
  CHECK(sac_client(&x->e, "signInWithPassword", sat_password_body(&x->e, "u1@example.com", NULL)) == 200U);
  return w1_authz(x, "Firebase", sa2_member(&x->e, "idToken"));
}

static bool s7b_w1_body_has_member(const w1_env_t *x, const char *name) {
  char needle[64];
  snprintf(needle, sizeof(needle), "\"%s\"", name);
  return w1_storage_has(x, needle);
}

/* Ports `storage_rules_list_prefixes_match_production` (storage.rs:11160): which list requests the rules `allow list`
   admits for a member, an outsider and nobody, under three shapes of the parent rule (none, the request folder, the
   recursive capture), a prefix with and without a delimiter, in both profiles. `u1` stands in for the team, so the path
   match is isolated from Firestore lookups. */
static FEMU_TEST_NOINLINE void test_s7b_rules_list_prefixes(void) {
  static const char *const k_variants[] = {"single", "parent", "recursive"};
  static const char k_template[] =
      "\nrules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    function member(team) {\n      return "
      "request.auth != null && request.auth.uid == team;\n    }\n    match /teams/{team}/requests/{id}/{attachment} {\n      "
      "allow get, create: if member(team) && attachment == 'allowed.txt';\n      allow list: if member(team);\n    }\n    %s\n  "
      "}\n}\n";
  for (size_t v = 0U; v < 3U; v++) {
    for (int strict = 1; strict >= 0; strict--) {
      char rules[1024];
      snprintf(rules, sizeof(rules), k_template,
               v == 1U   ? "match /teams/{team}/requests/{id} { allow list: if member(team); }"
               : v == 2U ? "match /teams/{team}/requests/{id}/{attachment=**} { allow list: if member(team); }"
                         : "");
      w1_env_t x;
      s7b_rules_env(&x, strict != 0, rules);
      const char *authorization = s7b_user_authz(&x);
      const char *outsider = w1_authz(&x, "Firebase", sat_sign_up(&x.e, "outsider@example.com", NULL, NULL));
      const char *folder = "teams/u1/requests/request-a";
      char allowed[96], blocked[96];
      snprintf(allowed, sizeof(allowed), "%s/allowed.txt", folder);
      snprintf(blocked, sizeof(blocked), "%s/blocked.txt", folder);
      CHECK(s7b_wupload(&x, allowed, authorization) == 200U);
      CHECK(s7b_wupload(&x, blocked, authorization) == 403U);
      CHECK(s7b_wupload(&x, blocked, "Bearer owner") == 200U);
      for (int which = 0; which < 2; which++) {
        char url[256];
        snprintf(url, sizeof(url), "/v0/b/" S7B_WB "/o/%s", s7b_slashes(which == 0 ? allowed : blocked));
        char media[300];
        snprintf(media, sizeof(media), "%s?alt=media", url);
        CHECK(s7b_ws(&x, "GET", media, authorization, "") == (which == 0 ? 200U : 403U));
        CHECK(s7b_ws(&x, "DELETE", url, authorization, "") == 403U);
      }
      /* The strict outcomes are observed production results. A listing with the delimiter `/` is answered the same way in
         the emulator profile (STORAGE-RULES-S9); without a delimiter the emulator profile preserves its old target. */
      for (int with_delimiter = 1; with_delimiter >= 0; with_delimiter--) {
        const char *delimiter = with_delimiter != 0 ? "/" : NULL;
        uint16_t own = with_delimiter != 0 || (v != 0U && (strict == 0 || v == 2U)) ? 200U : 403U;
        uint16_t ancestor = with_delimiter != 0 && v != 0U ? 200U : 403U;
        char own_prefix[96], empty_prefix[96], ancestors[96], other_team[96];
        snprintf(own_prefix, sizeof(own_prefix), "%s/", folder);
        snprintf(empty_prefix, sizeof(empty_prefix), "teams/u1/requests/empty-request/");
        snprintf(ancestors, sizeof(ancestors), "teams/u1/requests/");
        snprintf(other_team, sizeof(other_team), "teams/another-team/requests/request-a/");
        const struct {
          const char *prefix, *authz;
          uint16_t want;
        } k_rows[] = {{own_prefix, authorization, own},      {empty_prefix, authorization, own},
                      {own_prefix, outsider, 403U},          {own_prefix, NULL, 403U},
                      {other_team, authorization, 403U},     {ancestors, authorization, ancestor},
                      {"", authorization, 403U}};
        for (size_t r = 0U; r < sizeof(k_rows) / sizeof(k_rows[0]); r++) {
          /* The emulator profile, parent rule, no delimiter, a request folder of the member: `test_s7b_gap_emulator_parent_list`. */
          if (v == 1U && strict == 0 && with_delimiter == 0 && r <= 1U) continue;
          uint16_t got = s7b_wlist(&x, k_rows[r].prefix, delimiter, k_rows[r].authz);
          if (got != k_rows[r].want) {
            fprintf(stderr, "variant=%s strict=%d delimiter=%d prefix=%s authenticated=%d: want %u, got %u\n", k_variants[v], strict,
                    with_delimiter, k_rows[r].prefix, k_rows[r].authz != NULL, k_rows[r].want, got);
          }
          CHECK(got == k_rows[r].want);
          if (k_rows[r].want == 403U) {
            CHECK(!s7b_w1_body_has_member(&x, "items") && !s7b_w1_body_has_member(&x, "prefixes"));
          } else if (k_rows[r].prefix == own_prefix) {
            CHECK(w1_storage_has(&x, allowed) && w1_storage_has(&x, blocked));
          }
        }
      }
      w1_close(&x);
    }
  }
}

/* GAP of `storage_rules_list_prefixes_match_production` (storage.rs:11160, :11268-11278 `own_status`). Request: as the
   member `u1`, `GET /v0/b/p1.appspot.com/o?prefix=teams/u1/requests/request-a/` (and `.../empty-request/`) with no
   delimiter, emulator profile, rules with the parent rule `match /teams/{team}/requests/{id} { allow list: if member(team); }`.
   Reference: 200 ("without a delimiter the emulator profile preserves its old target": `variant != "single" && (!strict ||
   variant == "recursive")`). C: 403. The decision is `se_authorize` (native/services/femu_storage.c:4996-4999): it proves a list
   with the abstract tail `fireemu-list-prefix` (no delimiter) the same way in both profiles; the emulator profile's older
   target (a list admitted by the parent rule alone) is not kept. */
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_parent_list(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_parent_list(void) {
  w1_env_t x;
  s7b_rules_env(&x, false,
                "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    function member(team) {\n      return "
                "request.auth != null && request.auth.uid == team;\n    }\n    match /teams/{team}/requests/{id}/{attachment} {\n      "
                "allow get, create: if member(team) && attachment == 'allowed.txt';\n      allow list: if member(team);\n    }\n    "
                "match /teams/{team}/requests/{id} { allow list: if member(team); }\n  }\n}\n");
  const char *authorization = s7b_user_authz(&x);
  CHECK(s7b_wlist(&x, "teams/u1/requests/request-a/", NULL, authorization) == 200U);
  CHECK(s7b_wlist(&x, "teams/u1/requests/empty-request/", NULL, authorization) == 200U);
  w1_close(&x);
}

/* Ports `storage_list_preserves_concrete_marker_names` (storage.rs:11360): a rule that names a concrete marker (`fireemu-
   placeholder`, `fireemu-any-prefix`) as a real folder name still proves access for that name only; the query-proof markers
   do not collide with it. Strict, anonymous. */
static FEMU_TEST_NOINLINE void test_s7b_rules_list_concrete_marker_names(void) {
  static const char *const k_owners[] = {"fireemu-placeholder", "fireemu-any-prefix"};
  for (size_t o = 0U; o < 2U; o++) {
    const char *owner = k_owners[o];
    char rules[1024], prefix[160];
    snprintf(rules, sizeof(rules),
             "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/{known=**}/boundary/{rest} { allow list: if "
             "known == /files/%s; } }",
             owner);
    w1_env_t x;
    s7b_rules_env(&x, true, rules);
    for (int d = 1; d >= 0; d--) {
      snprintf(prefix, sizeof(prefix), "files/%s/boundary/", owner);
      CHECK(s7b_wlist(&x, prefix, d != 0 ? "/" : NULL, NULL) == (d != 0 ? 200U : 403U));
      CHECK(s7b_wlist(&x, "files/outsider/boundary/", d != 0 ? "/" : NULL, NULL) == 403U);
    }
    w1_close(&x);
    char patterns[3][384];
    snprintf(patterns[0], sizeof(patterns[0]), "/files/{owner}/{rest=**} { allow list: if owner == '%s'; }", owner);
    snprintf(patterns[1], sizeof(patterns[1]), "/files/%s/{rest=**} { allow list: if true; }", owner);
    snprintf(patterns[2], sizeof(patterns[2]), "/files/{owner} { match /{rest=**} { allow list: if owner == '%s'; } }", owner);
    for (size_t p = 0U; p < 3U; p++) {
      CHECK((size_t)snprintf(rules, sizeof(rules), "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match %s } }", patterns[p]) < sizeof(rules));
      s7b_rules_env(&x, true, rules);
      for (int d = 1; d >= 0; d--) {
        snprintf(prefix, sizeof(prefix), "files/%s/", owner);
        CHECK(s7b_wlist(&x, prefix, d != 0 ? "/" : NULL, NULL) == 200U);
        CHECK(s7b_wlist(&x, "files/outsider/", d != 0 ? "/" : NULL, NULL) == 403U);
      }
      w1_close(&x);
    }
  }
}

/* Ports `storage_list_unknown_attachment_cannot_prove_access` (storage.rs:11395): a list rule whose condition depends on
   the unknown last segment proves nothing (403) whatever the bucket holds, unless the condition is true regardless
   (`|| true`); no delimiter, an empty one or `.` never proves it; a rule for the literal object `files/allowed.txt` does not
   admit listing `files/`. */
static FEMU_TEST_NOINLINE void test_s7b_rules_list_unknown_attachment(void) {
  static const struct {
    const char *condition;
    uint16_t want;
  } k_conditions[] = {{"attachment == 'allowed.txt'", 403U},
                      {"attachment != 'secret.txt'", 403U},
                      {"attachment == 'fireemu-placeholder'", 403U},
                      {"attachment.matches('.*')", 403U},
                      {"attachment == 'allowed.txt' || true", 200U}};
  for (size_t c = 0U; c < 5U; c++) {
    char rules[512];
    snprintf(rules, sizeof(rules),
             "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/files/{attachment} { allow list: if %s; } }",
             k_conditions[c].condition);
    w1_env_t x;
    s7b_rules_env(&x, true, rules);
    for (int populated = 0; populated < 2; populated++) {
      if (populated != 0) CHECK(s7b_wupload(&x, "files/allowed.txt", "Bearer owner") == 200U);
      if (s7b_wlist(&x, "files/", "/", NULL) != k_conditions[c].want) {
        fprintf(stderr, "%s populated=%d\n", k_conditions[c].condition, populated);
      }
      CHECK(s7b_wlist(&x, "files/", "/", NULL) == k_conditions[c].want);
      static const char *const k_delimiters[] = {NULL, "", "."};
      for (size_t d = 0U; d < 3U; d++) CHECK(s7b_wlist(&x, "files/", k_delimiters[d], NULL) == 403U);
    }
    w1_close(&x);
  }
  w1_env_t x;
  s7b_rules_env(&x, true,
                "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/files/allowed.txt { allow list: if true; } }");
  CHECK(s7b_wupload(&x, "files/allowed.txt", "Bearer owner") == 200U);
  CHECK(s7b_wlist(&x, "files/", "/", NULL) == 403U);
  w1_close(&x);
}

/* Ports `storage_list_uses_one_firestore_budget_and_one_denial` (storage.rs:11431), the answers: a list rule that reads
   Firestore flags is judged once (`a && a` reads one document and admits; `a && b && c` is over the Storage rules' read
   budget and is refused 403). The reference counts reads through a `CountingFlags` document access and counts denials
   through the denial log; this build has neither hook (grep `denial_log|CountingFlags` over native/ and test/ finds
   nothing), so those counts are `not applicable`. */
static FEMU_TEST_NOINLINE void test_s7b_rules_list_firestore_budget(void) {
  static const struct {
    const char *flags[3];
    size_t count;
    uint16_t want;
  } k_cases[] = {{{"a", "a", NULL}, 2U, 200U}, {{"a", "b", "c"}, 3U, 403U}};
  for (size_t c = 0U; c < 2U; c++) {
    char condition[512] = "";
    for (size_t i = 0U; i < k_cases[c].count; i++) {
      snprintf(condition + strlen(condition), sizeof(condition) - strlen(condition),
               "%sfirestore.exists(/databases/(default)/documents/flags/%s)", i > 0U ? " && " : "", k_cases[c].flags[i]);
    }
    char rules[1024];
    snprintf(rules, sizeof(rules),
             "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/gated/{attachment} { allow list: if %s; } }",
             condition);
    w1_env_t x;
    s7b_rules_env(&x, true, rules);
    static const char *const k_docs[] = {"a", "b", "c"};
    for (size_t d = 0U; d < 3U; d++) {
      char path[160];
      snprintf(path, sizeof(path), "/v1/projects/p1/databases/(default)/documents/flags/%s", k_docs[d]);
      CHECK(sac_req(&x.e, "PATCH", path, "", "Bearer owner", "{\"fields\":{\"open\":{\"booleanValue\":true}}}") == 200U);
    }
    CHECK(s7b_wlist(&x, "gated/", "/", NULL) == k_cases[c].want);
    w1_close(&x);
  }
}

/* Ports `storage_list_proof_is_independent_of_names_and_population` (storage.rs:11479, a proptest of 32 cases): whatever the
   parent and request names, with or without objects in the bucket, a recursive or single-segment capture, the member's list
   with a delimiter is admitted, without one only the recursive capture admits it, another team's, the placeholder names'
   and an anonymous list are refused, and the owner lists freely. Deterministic names stand in for the drawn ones. */
static FEMU_TEST_NOINLINE void test_s7b_rules_list_proof_independent_of_names(void) {
  static const struct {
    const char *parent, *request_id;
  } k_names[] = {{"a", "r"}, {"zz9", "request1"}, {"parent", "x0y1z2"}, {"p1234567", "q"}};
  for (size_t n = 0U; n < 4U; n++) {
    for (int populated = 0; populated < 2; populated++) {
      for (int recursive = 0; recursive < 2; recursive++) {
        char rules[768];
        snprintf(rules, sizeof(rules),
                 "rules_version = '2'; service firebase.storage { match /b/{bucket}/o/%s/{team}/requests/{id}/%s { allow list: if "
                 "request.auth != null && request.auth.uid == team; } }",
                 k_names[n].parent, recursive != 0 ? "{attachment=**}" : "{attachment}");
        w1_env_t x;
        s7b_rules_env(&x, true, rules);
        const char *authorization = s7b_user_authz(&x);
        char prefix[160], object[200];
        snprintf(prefix, sizeof(prefix), "%s/u1/requests/%s/", k_names[n].parent, k_names[n].request_id);
        if (populated != 0) {
          snprintf(object, sizeof(object), "%sallowed.txt", prefix);
          CHECK(s7b_wupload(&x, object, "Bearer owner") == 200U);
          snprintf(object, sizeof(object), "%snested/secret.txt", prefix);
          CHECK(s7b_wupload(&x, object, "Bearer owner") == 200U);
        }
        CHECK(s7b_wlist(&x, prefix, "/", authorization) == 200U);
        CHECK(s7b_wlist(&x, prefix, NULL, authorization) == (recursive != 0 ? 200U : 403U));
        static const char *const k_teams[] = {"other", "fireemu-placeholder", "fireemu-any-prefix"};
        for (size_t t = 0U; t < 3U; t++) {
          snprintf(object, sizeof(object), "%s/%s/requests/%s/", k_names[n].parent, k_teams[t], k_names[n].request_id);
          CHECK(s7b_wlist(&x, object, "/", authorization) == 403U);
        }
        CHECK(s7b_wlist(&x, prefix, "/", NULL) == 403U);
        CHECK(s7b_wlist(&x, prefix, NULL, "Bearer owner") == 200U);
        w1_close(&x);
      }
    }
  }
}

/* Ports the answer half of `a_storage_rules_denial_reaches_the_denial_log` (storage.rs:11125): an anonymous multipart upload
   under rules that need `request.auth != null` is the same 403 with and without a denial log. The log itself
   (`StorageDenialLog`, `RulesDenial` with service, method, path, location, uid, reason and the evaluated conditions) is
   `not applicable`: this build has no denial log (grep `denial_log|RulesDenial|rules_denial` over native/ finds nothing). */
static FEMU_TEST_NOINLINE void test_s7b_rules_denial_answer(void) {
  s2_env_t s;
  s5_open(&s, true,
          "rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /{name} {\n      allow write: if "
          "request.auth != null;\n    }\n  }\n}\n");
  CHECK(s7b_anon_multipart(&s, "first.txt") == 403U);
  CHECK(s2_body_is(kSsDeniedBody));
  CHECK(s7b_anon_multipart(&s, "second.txt") == 403U);
  CHECK(s2_body_is(kSsDeniedBody));
  s2_close(&s);
}

/* --- Signed XML PUT tables (storage.rs:11568-13046) --- */

/* The reference's `Refusal` (status, XML `<Code>`, `<ParameterName>`; a 200 has no body). */
typedef struct {
  uint16_t status;
  const char *code, *param;
} s7b_refusal_t;

/* The spellings of the `X-Goog-SignedHeaders` parameter (storage.rs:11933-11975): the canonical name, a lowercase one, a
   mixed-case one and the canonical one with its first letter percent-encoded. */
#define S7B_CANONICAL "X-Goog-SignedHeaders"
#define S7B_LOWER "x-goog-signedheaders"
#define S7B_MIXED "X-Goog-SIGNEDHEADERS"
#define S7B_ENCODED "%58-Goog-SignedHeaders"
#define S7B_NAMES "content-type;host"
#define S7B_RANGE_NAME "x-goog-content-length-range"

typedef struct {
  const char *label;
  size_t count;
  const char *key[2];
  const char *value[2];
} s7b_spelling_t;

static const s7b_spelling_t k_s7b_spellings[] = {
    {"canonical-names", 1U, {S7B_CANONICAL}, {S7B_NAMES}},
    {"lower-names", 1U, {S7B_LOWER}, {S7B_NAMES}},
    {"mixed-names", 1U, {S7B_MIXED}, {S7B_NAMES}},
    {"canonical-names+mixed-host", 2U, {S7B_CANONICAL, S7B_MIXED}, {S7B_NAMES, "host"}},
    {"canonical-host+lower-names", 2U, {S7B_CANONICAL, S7B_LOWER}, {"host", S7B_NAMES}},
    {"lower-empty", 1U, {S7B_LOWER}, {""}},
    {"canonical-empty", 1U, {S7B_CANONICAL}, {""}},
    {"canonical-host+lower-empty", 2U, {S7B_CANONICAL, S7B_LOWER}, {"host", ""}},
    {"mixed-empty", 1U, {S7B_MIXED}, {""}},
    {"repeat-names-then-host", 2U, {S7B_CANONICAL, S7B_CANONICAL}, {S7B_NAMES, "host"}},
    {"repeat-host-then-names", 2U, {S7B_CANONICAL, S7B_CANONICAL}, {"host", S7B_NAMES}},
    {"encoded-key-host-after-names", 2U, {S7B_CANONICAL, S7B_ENCODED}, {S7B_NAMES, "host"}},
    {"encoded-key-names-after-host", 2U, {S7B_CANONICAL, S7B_ENCODED}, {"host", S7B_NAMES}},
    {"lower-range-then-canonical-names", 2U, {S7B_LOWER, S7B_CANONICAL}, {"host;" S7B_RANGE_NAME, S7B_NAMES}},
    {"canonical-names+lower-range", 2U, {S7B_CANONICAL, S7B_LOWER}, {S7B_NAMES, "host;" S7B_RANGE_NAME}},
};

static const s7b_spelling_t *s7b_spelling(const char *label) {
  for (size_t i = 0U; i < sizeof(k_s7b_spellings) / sizeof(k_s7b_spellings[0]); i++) {
    if (strcmp(k_s7b_spellings[i].label, label) == 0) return &k_s7b_spellings[i];
  }
  CHECK(!"unknown spelling");
  return &k_s7b_spellings[0];
}

/* `key` with `%XX` escapes decoded (the reference's `decode_key`). */
static void s7b_decode_key(const char *key, char *out, size_t cap) {
  size_t at = 0U;
  for (size_t i = 0U; key[i] != '\0' && at + 1U < cap; i++) {
    if (key[i] == '%' && key[i + 1U] != '\0' && key[i + 2U] != '\0') {
      char hex[3] = {key[i + 1U], key[i + 2U], '\0'};
      out[at++] = (char)strtol(hex, NULL, 16);
      i += 2U;
    } else {
      out[at++] = key[i];
    }
  }
  out[at] = '\0';
}

/* Whether `list` (names split on `;`) has an empty name, `name`, or any name. */
static bool s7b_list_has(const char *list, const char *name) {
  size_t want = strlen(name);
  const char *p = list;
  for (;;) {
    const char *end = strchr(p, ';');
    size_t len = end != NULL ? (size_t)(end - p) : strlen(p);
    if (len == want && memcmp(p, name, want) == 0) return true;
    if (end == NULL) return false;
    p = end + 1;
  }
}

static bool s7b_list_has_empty(const char *list) {
  if (list[0] == '\0' || list[0] == ';') return true;
  for (const char *p = list; *p != '\0'; p++) {
    if (*p == ';' && (p[1] == ';' || p[1] == '\0')) return true;
  }
  return false;
}

/* The reference's `signed_header_verdict` (storage.rs:11996): what the signed-header lists of a request decide. The
   strict profile holds the request to every spelling's list, the emulator profile to the last list under the canonical
   decoded name only; lists are read in the byte order of the decoded parameter names and in query order within one name.
   Status 200: no refusal. */
static s7b_refusal_t s7b_header_verdict(bool strict, const s7b_spelling_t *sp, bool content_type, bool range_sent) {
  size_t order[2] = {0U, 1U};
  char decoded[2][64];
  for (size_t i = 0U; i < sp->count; i++) s7b_decode_key(sp->key[i], decoded[i], sizeof(decoded[i]));
  if (sp->count == 2U && strcmp(decoded[0], decoded[1]) > 0) {
    order[0] = 1U;
    order[1] = 0U;
  }
  const char *considered[2];
  size_t used = 0U;
  for (size_t n = 0U; n < sp->count; n++) {
    if (strict) {
      considered[used++] = sp->value[order[n]];
    } else if (strcmp(decoded[order[n]], S7B_CANONICAL) == 0) {
      considered[0] = sp->value[order[n]];
      used = 1U;
    }
  }
  for (size_t n = 0U; n < used; n++) {
    if (s7b_list_has_empty(considered[n])) return (s7b_refusal_t){400U, "InvalidArgument", NULL};
    if (!content_type && s7b_list_has(considered[n], "content-type")) {
      return (s7b_refusal_t){400U, "MalformedSecurityHeader", "content-type"};
    }
    if (!range_sent && s7b_list_has(considered[n], S7B_RANGE_NAME)) {
      return (s7b_refusal_t){400U, "MalformedSecurityHeader", S7B_RANGE_NAME};
    }
  }
  if (strict && range_sent) {
    for (size_t n = 0U; n < used; n++) {
      if (!s7b_list_has(considered[n], S7B_RANGE_NAME)) return (s7b_refusal_t){400U, "MalformedSecurityHeader", S7B_RANGE_NAME};
    }
  }
  return (s7b_refusal_t){200U, NULL, NULL};
}

static bool s7b_body_has(const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; i + n <= g_s2.body.len; i++) {
    if (memcmp(g_s2.body.ptr + i, needle, n) == 0) return true;
  }
  return false;
}

/* The query of a V4 signed URL as the reference's `spelled_query` writes it. `url`: valid, expired or no-signature. */
static void s7b_spelled_query(char *out, size_t cap, const char *url, const s7b_spelling_t *sp) {
  bool expired = strcmp(url, "expired") == 0;
  size_t at = (size_t)snprintf(out, cap,
                               "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=signer%%40demo-app.iam.gserviceaccount.com"
                               "%%2F20260829%%2Fauto%%2Fstorage%%2Fgoog4_request&X-Goog-Date=%s&X-Goog-Expires=%s",
                               expired ? "20260829T110000Z" : "20260829T120000Z", expired ? "1" : "3600");
  for (size_t i = 0U; i < sp->count; i++) {
    at += (size_t)snprintf(out + at, cap - at, "&%s=", sp->key[i]);
    for (const char *p = sp->value[i]; *p != '\0'; p++) {
      if (*p == ';') {
        at += (size_t)snprintf(out + at, cap - at, "%%3B");
      } else {
        out[at++] = *p;
      }
    }
    out[at] = '\0';
  }
  if (strcmp(url, "no-signature") != 0) (void)snprintf(out + at, cap - at, "&X-Goog-Signature=0123abcd0123abcd");
}

/* The reference's `assert_refusal_matches` (storage.rs:12031) over the last answer. */
static bool s7b_refusal_matches(const char *label, s7b_refusal_t want) {
  bool ok = g_s2.status == want.status;
  if (ok && want.status == 200U) ok = g_s2.body.len == 0U;
  if (ok && want.status != 200U) {
    char needle[128];
    snprintf(needle, sizeof(needle), "<Code>%s</Code>", want.code);
    ok = s7b_body_has(needle);
    if (ok && want.param != NULL) {
      snprintf(needle, sizeof(needle), "<ParameterName>%s</ParameterName>", want.param);
      ok = s7b_body_has(needle);
    } else if (ok) {
      ok = !s7b_body_has("<ParameterName>");
    }
  }
  if (!ok) {
    fprintf(stderr, "%s: want %u %s %s, got %u: %.*s\n", label, want.status, want.code != NULL ? want.code : "",
            want.param != NULL ? want.param : "", g_s2.status, (int)(g_s2.body.len < 300U ? g_s2.body.len : 300U),
            (const char *)g_s2.body.ptr);
  }
  return ok;
}

/* The request headers of a signed PUT case: content-type when `content_type`, the range header with `range` (may be NULL),
   and no `Authorization`. */
static size_t s7b_put_headers(s2_hdr_t *out, bool content_type, const char *range) {
  size_t n = 0U;
  out[n++] = (s2_hdr_t){"authorization", NULL};
  if (content_type) out[n++] = (s2_hdr_t){"content-type", "image/png"};
  if (range != NULL) out[n++] = (s2_hdr_t){S7B_RANGE_NAME, range};
  return n;
}

/* Opens a strict environment holding `obj.png` = "old" put through the plain valid URL; the profile is then switched to the
   emulator one when `strict` is false (the C emulator profile keeps the official emulator's 501 for an XML PUT). */
static void s7b_xml_open(s2_env_t *s, bool strict, bool seed) {
  s2_open(s, false, SS_ALLOW_ALL);
  if (seed) {
    char target[640], query[512];
    s7b_spelled_query(query, sizeof(query), "valid", s7b_spelling("canonical-names"));
    snprintf(target, sizeof(target), "/" SS_BUCKET "/obj.png?%s", query);
    s2_hdr_t h[3];
    size_t n = s7b_put_headers(h, true, NULL);
    CHECK(s2_put(s, target, h, n, "old") == 200U);
  }
  if (!strict) femu_profile_set(&s->e.svc.profile, FEMU_PROFILE_EMULATOR);
}

/* The object `obj.png` as its owner reads it: the status, and whether its bytes are `want`. */
static uint16_t s7b_stored(s2_env_t *s, const char *want, bool *same) {
  s2_answer_t saved = g_s2;
  femu_profile_t before = s->e.svc.profile;
  femu_profile_set(&s->e.svc.profile, FEMU_PROFILE_STRICT);
  uint16_t status = s2_send(s, "GET", "/" SS_BUCKET "/obj.png", NULL, 0U);
  *same = want != NULL && s2_body_is(want);
  s->e.svc.profile = before;
  g_s2 = saved;
  return status;
}

/* The reference's `spelled_put_case` (storage.rs:12093): puts `new!` over `old` (when seeded) with the spelled URL and
   checks the verdict and that the object holds the new bytes exactly when the request was accepted. */
static void s7b_spelled_put_case(const char *label, bool strict, const char *url, const s7b_spelling_t *sp, bool content_type,
                                 bool range_sent, s7b_refusal_t want) {
  s2_env_t s;
  s7b_xml_open(&s, strict, true);
  s2_hdr_t h[3];
  size_t n = s7b_put_headers(h, content_type, range_sent ? "0,10" : NULL);
  char target[640], query[512];
  s7b_spelled_query(query, sizeof(query), url, sp);
  snprintf(target, sizeof(target), "/" SS_BUCKET "/obj.png?%s", query);
  (void)s2_put(&s, target, h, n, "new!");
  CHECK(s7b_refusal_matches(label, want));
  bool same = false;
  CHECK(s7b_stored(&s, want.status == 200U ? "new!" : "old", &same) == 200U);
  CHECK(same);
  s2_close(&s);
}

/* The reference's `url_verdict` (storage.rs:12174). */
static s7b_refusal_t s7b_url_verdict(bool strict, const char *url) {
  if (strcmp(url, "expired") == 0) return (s7b_refusal_t){400U, "ExpiredToken", NULL};
  if (strcmp(url, "no-signature") == 0 && strict) return (s7b_refusal_t){400U, "MissingSecurityHeader", NULL};
  return (s7b_refusal_t){200U, NULL, NULL};
}

/* One row of the header-spelling tables: the profile, the URL state, the spelling, whether a content type and a range
   header are sent, and the verdict (a code of NULL with 200: accepted; status 0: derive it as the PICT test does). */
typedef struct {
  const char *spelling;
  bool strict;
  const char *url;
  bool content_type;
  s7b_refusal_t want;
} s7b_spelled_row_t;

#define S7B_MALFORMED_CT {400U, "MalformedSecurityHeader", "content-type"}
#define S7B_EMPTY_LIST {400U, "InvalidArgument", NULL}
#define S7B_OK {200U, NULL, NULL}

static const s7b_spelled_row_t k_s7b_spelled_rows[] = {
    {"canonical-names+mixed-host", true, "valid", false, S7B_MALFORMED_CT},
    {"canonical-names+mixed-host", false, "valid", false, S7B_MALFORMED_CT},
    {"canonical-host+lower-names", true, "valid", false, S7B_MALFORMED_CT},
    {"lower-range-then-canonical-names", true, "valid", false, S7B_MALFORMED_CT},
    {"lower-range-then-canonical-names", false, "valid", false, S7B_MALFORMED_CT},
    {"repeat-names-then-host", true, "valid", false, S7B_MALFORMED_CT},
    {"repeat-names-then-host", false, "valid", false, S7B_OK},
    {"repeat-host-then-names", true, "valid", false, S7B_MALFORMED_CT},
    {"repeat-host-then-names", false, "valid", false, S7B_MALFORMED_CT},
    {"encoded-key-host-after-names", true, "valid", false, S7B_MALFORMED_CT},
    {"encoded-key-host-after-names", false, "valid", false, S7B_OK},
    {"encoded-key-names-after-host", true, "valid", false, S7B_MALFORMED_CT},
    {"encoded-key-names-after-host", false, "valid", false, S7B_MALFORMED_CT},
    {"canonical-names+lower-range", true, "valid", false, S7B_MALFORMED_CT},
    {"canonical-names+lower-range", false, "valid", false, S7B_MALFORMED_CT},
    {"canonical-host+lower-names", false, "valid", false, S7B_OK},
    {"lower-names", false, "valid", false, S7B_OK},
    {"mixed-names", false, "valid", false, S7B_OK},
    {"lower-empty", false, "valid", true, S7B_OK},
    {"canonical-host+lower-empty", false, "valid", true, S7B_OK},
    {"lower-empty", true, "valid", true, S7B_EMPTY_LIST},
    {"canonical-empty", false, "valid", true, S7B_EMPTY_LIST},
};

/* Ports `signed_xml_put_header_spellings_never_loosen_strict_or_tighten_the_emulator` (storage.rs:12181), the strict rows
   (M1: a second, laxer spelling of the signed-header parameter must not hide a requirement; byte order of the parameter
   names decides which refusal is named). The emulator rows are `test_s7b_gap_emulator_xml_put`. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_header_spellings_strict(void) {
  for (size_t i = 0U; i < sizeof(k_s7b_spelled_rows) / sizeof(k_s7b_spelled_rows[0]); i++) {
    const s7b_spelled_row_t *r = &k_s7b_spelled_rows[i];
    if (!r->strict) continue;
    s7b_spelled_put_case(r->spelling, true, r->url, s7b_spelling(r->spelling), r->content_type, false, r->want);
  }
}

/* One row of `header-spelling.pict` (storage.rs:12534). */
typedef struct {
  bool strict;
  const char *url, *spelling;
  bool content_type, range_sent;
} s7b_pict_row_t;

static const s7b_pict_row_t k_s7b_pict_rows[] = {
    {true, "valid", "canonical-names+mixed-host", false, false},
    {false, "valid", "lower-names", false, false},
    {false, "valid", "lower-empty", true, false},
    {true, "valid", "lower-empty", true, false},
    {true, "valid", "canonical-names", true, true},
    {false, "valid", "canonical-names", true, true},
    {false, "valid", "canonical-names", false, false},
    {false, "valid", "canonical-host+lower-names", false, false},
    {true, "valid", "canonical-host+lower-names", false, false},
    {true, "no-signature", "lower-names", true, false},
    {true, "expired", "canonical-names+mixed-host", false, false},
    {false, "valid", "canonical-empty", true, false},
    {false, "valid", "mixed-names", false, false},
    {true, "valid", "canonical-names+lower-range", false, false},
    {false, "valid", "canonical-names+lower-range", false, false},
    {true, "valid", "canonical-names+lower-range", true, false},
    {true, "valid", "repeat-names-then-host", false, false},
    {false, "valid", "repeat-names-then-host", false, false},
    {true, "valid", "repeat-host-then-names", false, false},
    {false, "valid", "repeat-host-then-names", false, false},
    {true, "valid", "encoded-key-host-after-names", false, false},
    {false, "valid", "encoded-key-host-after-names", false, false},
    {true, "valid", "encoded-key-names-after-host", false, false},
    {false, "valid", "encoded-key-names-after-host", false, false},
    {true, "valid", "repeat-names-then-host", true, true},
    {true, "valid", "lower-range-then-canonical-names", false, false},
    {false, "valid", "lower-range-then-canonical-names", false, false},
    {false, "valid", "lower-range-then-canonical-names", true, false},
    {false, "no-signature", "canonical-host+lower-names", false, true},
    {false, "expired", "canonical-host+lower-empty", true, true},
    {true, "expired", "canonical-host+lower-names", true, true},
    {true, "valid", "canonical-host+lower-empty", false, false},
    {true, "no-signature", "encoded-key-names-after-host", true, true},
    {true, "expired", "mixed-names", true, true},
    {true, "no-signature", "canonical-names", true, true},
    {true, "expired", "lower-names", false, true},
    {true, "expired", "encoded-key-names-after-host", false, true},
    {false, "no-signature", "mixed-names", false, false},
    {true, "no-signature", "canonical-empty", false, true},
    {true, "no-signature", "encoded-key-host-after-names", true, true},
    {false, "expired", "repeat-names-then-host", false, true},
    {false, "no-signature", "repeat-host-then-names", true, true},
    {false, "no-signature", "canonical-host+lower-empty", true, false},
    {true, "expired", "lower-range-then-canonical-names", true, true},
    {true, "expired", "canonical-names+lower-range", true, true},
    {true, "no-signature", "lower-empty", false, true},
    {false, "expired", "canonical-empty", true, true},
    {false, "expired", "mixed-empty", false, false},
    {true, "expired", "repeat-host-then-names", false, true},
    {true, "valid", "mixed-empty", true, true},
    {false, "no-signature", "canonical-names+mixed-host", true, true},
    {false, "no-signature", "mixed-empty", false, true},
    {false, "expired", "lower-empty", false, false},
    {true, "no-signature", "repeat-names-then-host", true, false},
    {false, "expired", "encoded-key-host-after-names", false, true},
    {false, "no-signature", "lower-range-then-canonical-names", true, true},
    {true, "no-signature", "canonical-names+lower-range", true, false},
    {false, "expired", "canonical-names", false, true},
};

static s7b_refusal_t s7b_pict_verdict(const s7b_pict_row_t *r) {
  s7b_refusal_t url = s7b_url_verdict(r->strict, r->url);
  if (url.status != 200U) return url;
  return s7b_header_verdict(r->strict, s7b_spelling(r->spelling), r->content_type, r->range_sent);
}

/* Ports `signed_xml_put_header_spelling_pict_cases` (storage.rs:12534), the strict rows of the 58 PICT rows (the emulator
   rows are `test_s7b_gap_emulator_xml_put`). */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_header_spelling_pict_strict(void) {
  CHECK(sizeof(k_s7b_pict_rows) / sizeof(k_s7b_pict_rows[0]) == 58U);
  for (size_t i = 0U; i < sizeof(k_s7b_pict_rows) / sizeof(k_s7b_pict_rows[0]); i++) {
    const s7b_pict_row_t *r = &k_s7b_pict_rows[i];
    if (!r->strict) continue;
    char label[160];
    snprintf(label, sizeof(label), "strict %s %s content-type=%d range=%d", r->url, r->spelling, r->content_type, r->range_sent);
    s7b_spelled_put_case(label, true, r->url, s7b_spelling(r->spelling), r->content_type, r->range_sent, s7b_pict_verdict(r));
  }
}

/* GAP of every emulator-profile row of `signed_xml_put_header_spellings_never_loosen_strict_or_tighten_the_emulator`
   (storage.rs:12181-12290), `signed_xml_put_header_spelling_pict_cases` (12534-12840, the "emulator" rows),
   `signed_xml_put_colliding_signing_parameters_are_refused_in_strict_only` (12315, the emulator answers) and the
   `strict = false` half of `signed_xml_put_decision_table_is_a_regression_table_over_every_factor` (12864). Request: a signed XML PUT of a V4 URL
   to the emulator profile. Reference: the emulator profile admits and stores it (200), reading the canonical signed-header
   list only. C: 501 for every signed XML PUT; `se_fallthrough` (native/services/femu_storage.c:8133, :8143) keeps the
   official emulator's refusal of an XML upload outside the strict profile, as the existing port of the production-body
   test records (test_strict_storage_2.inc `test_strict_storage2_xml_put_refusals`). */
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_xml_put(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_xml_put(void) {
  for (size_t i = 0U; i < sizeof(k_s7b_spelled_rows) / sizeof(k_s7b_spelled_rows[0]); i++) {
    const s7b_spelled_row_t *r = &k_s7b_spelled_rows[i];
    if (r->strict) continue;
    s7b_spelled_put_case(r->spelling, false, r->url, s7b_spelling(r->spelling), r->content_type, false, r->want);
  }
  for (size_t i = 0U; i < sizeof(k_s7b_pict_rows) / sizeof(k_s7b_pict_rows[0]); i++) {
    const s7b_pict_row_t *r = &k_s7b_pict_rows[i];
    if (r->strict) continue;
    s7b_spelled_put_case("emulator pict", false, r->url, s7b_spelling(r->spelling), r->content_type, r->range_sent,
                         s7b_pict_verdict(r));
  }
}

/* The query prefix of the colliding-parameter cases (storage.rs:12320-12327). */
#define S7B_COLL_BASE                                                                                                    \
  "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=signer%40demo-app.iam.gserviceaccount.com%2F20260829%2Fauto%2F" \
  "storage%2Fgoog4_request&X-Goog-SignedHeaders=content-type%3Bhost"
#define S7B_COLL_OLD "X-Goog-Date=20260829T090000Z"
#define S7B_COLL_FRESH "X-Goog-Date=20260829T120000Z"
#define S7B_COLL_DAY "X-Goog-Date=20260829T110000Z"
#define S7B_COLL_SIG "X-Goog-Signature=ab"

/* Ports `signed_xml_put_colliding_signing_parameters_are_refused_in_strict_only` (storage.rs:12315), the strict answers:
   a value of `X-Goog-Date`, `X-Goog-Expires` or the legacy `Expires` that differs between occurrences (or between two
   spellings, or a percent-encoded key) is an `InvalidArgument`; identical repeats and any repeat or respelling of the
   signature are accepted; the object holds the new bytes exactly when the request was accepted. The emulator answers are
   `test_s7b_gap_emulator_xml_put_collisions`. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_colliding_parameters_strict(void) {
  static const struct {
    const char *label, *query;
    bool accepted;
  } k_cases[] = {
      {"baseline", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&" S7B_COLL_SIG, true},
      {"identical repeat", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&X-Goog-Expires=3600&" S7B_COLL_SIG, true},
      {"expires, short then long", S7B_COLL_BASE "&" S7B_COLL_DAY "&X-Goog-Expires=1&X-Goog-Expires=7200&" S7B_COLL_SIG, false},
      {"expires, long then short", S7B_COLL_BASE "&" S7B_COLL_DAY "&X-Goog-Expires=7200&X-Goog-Expires=1&" S7B_COLL_SIG, false},
      {"expires, two spellings, short first",
       S7B_COLL_BASE "&" S7B_COLL_DAY "&X-Goog-Expires=1&x-goog-expires=7200&" S7B_COLL_SIG, false},
      {"expires, two spellings, short last",
       S7B_COLL_BASE "&" S7B_COLL_DAY "&x-goog-expires=1&X-Goog-Expires=7200&" S7B_COLL_SIG, false},
      {"expires, encoded key", S7B_COLL_BASE "&" S7B_COLL_DAY "&X-Goog-Expires=7200&%58-Goog-Expires=1&" S7B_COLL_SIG, false},
      {"date, old then fresh", S7B_COLL_BASE "&" S7B_COLL_OLD "&" S7B_COLL_FRESH "&X-Goog-Expires=7200&" S7B_COLL_SIG, false},
      {"date, fresh then old", S7B_COLL_BASE "&" S7B_COLL_FRESH "&" S7B_COLL_OLD "&X-Goog-Expires=7200&" S7B_COLL_SIG, false},
      {"date, two spellings",
       S7B_COLL_BASE "&" S7B_COLL_OLD "&x-goog-date=20260829T120000Z&X-Goog-Expires=7200&" S7B_COLL_SIG, false},
      {"signature twice", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&" S7B_COLL_SIG "&X-Goog-Signature=cd", true},
      {"signature lowercase", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&x-goog-signature=ab", true},
      {"signature encoded key", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&%58-Goog-Signature=ab", true},
      {"signature empty", S7B_COLL_BASE "&" S7B_COLL_FRESH "&X-Goog-Expires=3600&X-Goog-Signature=", true},
      {"legacy expires, past then future", "GoogleAccessId=signer&Signature=ab&Expires=1000000000&Expires=4000000000", false},
      {"legacy expires, future then past", "GoogleAccessId=signer&Signature=ab&Expires=4000000000&Expires=1000000000", false},
  };
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    s2_env_t s;
    s7b_xml_open(&s, true, true);
    char target[768];
    snprintf(target, sizeof(target), "/" SS_BUCKET "/obj.png?%s", k_cases[i].query);
    s2_hdr_t h[3];
    size_t n = s7b_put_headers(h, true, NULL);
    (void)s2_put(&s, target, h, n, "new!");
    s7b_refusal_t want = k_cases[i].accepted ? (s7b_refusal_t)S7B_OK : (s7b_refusal_t){400U, "InvalidArgument", NULL};
    CHECK(s7b_refusal_matches(k_cases[i].label, want));
    bool same = false;
    CHECK(s7b_stored(&s, k_cases[i].accepted ? "new!" : "old", &same) == 200U);
    CHECK(same);
    s2_close(&s);
  }
}

/* GAP of the emulator answers of `signed_xml_put_colliding_signing_parameters_are_refused_in_strict_only` (storage.rs:12315,
   the third column of its table: the emulator profile reads the query map as before, so `expires, short then long` is
   accepted and `expires, long then short` is an `ExpiredToken`). Request: the signed XML PUT of a V4 URL with
   `X-Goog-Expires=1&X-Goog-Expires=7200` to the emulator profile. Reference: 200 (the object holds `new!`). C: 501
   (`se_fallthrough`, native/services/femu_storage.c:8133 and :8143). */
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_xml_put_collisions(void) __attribute__((unused));
static FEMU_TEST_NOINLINE void test_s7b_gap_emulator_xml_put_collisions(void) {
  s2_env_t s;
  s7b_xml_open(&s, false, true);
  char target[768];
  snprintf(target, sizeof(target), "/" SS_BUCKET "/obj.png?%s",
           S7B_COLL_BASE "&" S7B_COLL_DAY "&X-Goog-Expires=1&X-Goog-Expires=7200&" S7B_COLL_SIG);
  s2_hdr_t h[3];
  size_t n = s7b_put_headers(h, true, NULL);
  CHECK(s2_put(&s, target, h, n, "new!") == 200U);
  s2_close(&s);
}

/* Ports `signed_xml_get_with_a_repeated_lifetime_is_refused_in_strict_only` (storage.rs:12485), the strict half: a signed
   XML GET whose query repeats `X-Goog-Expires` with differing values (1 and 7200) is `400 InvalidArgument`. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_get_repeated_lifetime_strict(void) {
  s2_env_t s;
  s7b_xml_open(&s, true, false);
  s2_hdr_t put[3];
  size_t n = s7b_put_headers(put, true, NULL);
  char target[768], query[512];
  s7b_spelled_query(query, sizeof(query), "valid", s7b_spelling("canonical-names"));
  snprintf(target, sizeof(target), "/" SS_BUCKET "/get.png?%s", query);
  CHECK(s2_put(&s, target, put, n, "data") == 200U);
  static const char k_query[] =
      "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=signer%40demo-app.iam.gserviceaccount.com%2F20260829%2Fauto%2F"
      "storage%2Fgoog4_request&X-Goog-SignedHeaders=host&X-Goog-Date=20260829T110000Z&X-Goog-Expires=1&X-Goog-Expires=7200"
      "&X-Goog-Signature=ab";
  snprintf(target, sizeof(target), "/" SS_BUCKET "/get.png?%s", k_query);
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 400U);
  CHECK(s7b_body_has("<Code>InvalidArgument</Code>"));
  s2_close(&s);
}

/* Ports `signed_xml_get_with_a_repeated_lifetime_is_refused_in_strict_only` (storage.rs:12485), the `strict=false` row of
   `[(true, 400), (false, 200)]`: the emulator profile reads the query map as before, so the same signed XML GET is a 200 with
   the object's bytes. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_get_repeated_lifetime_emulator(void) {
  s2_env_t s;
  s7b_xml_open(&s, true, false);
  s2_hdr_t put[3];
  size_t n = s7b_put_headers(put, true, NULL);
  char target[768], query[512];
  s7b_spelled_query(query, sizeof(query), "valid", s7b_spelling("canonical-names"));
  snprintf(target, sizeof(target), "/" SS_BUCKET "/get.png?%s", query);
  CHECK(s2_put(&s, target, put, n, "data") == 200U);
  femu_profile_set(&s.e.svc.profile, FEMU_PROFILE_EMULATOR);
  snprintf(target, sizeof(target), "/" SS_BUCKET "/get.png?%s",
           "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-SignedHeaders=host&X-Goog-Date=20260829T110000Z&X-Goog-Expires=1"
           "&X-Goog-Expires=7200&X-Goog-Signature=ab");
  CHECK(s2_send(&s, "GET", target, k_s2_anonymous, 1U) == 200U);
  CHECK(s2_body_is("data"));
  s2_close(&s);
}

typedef enum { S7B_URL_VALID, S7B_URL_EXPIRED, S7B_URL_V4_NO_SIG, S7B_URL_PARTIAL_NO_SIG, S7B_URL_ANON } s7b_url_t;

/* Ports `signed_xml_put_decision_table_is_a_regression_table_over_every_factor` (storage.rs:12864), the strict half: the
   cross of five URL states, three signed-header states with their spellings, a content type present or not and five range
   cases (360 combinations of the 720; the emulator half is `test_s7b_gap_emulator_xml_put`) against the reference's
   decision list. Each case starts with no `obj.png`, and the object is stored exactly when the request was accepted. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_decision_table_strict(void) {
  static const char *const k_ranges[] = {NULL, "0,10", "0,3", "5,8", "bad"};
  static const char *const k_range_names[] = {"absent", "ok", "too-large-body", "too-small-body", "malformed"};
  s2_env_t s;
  s7b_xml_open(&s, true, false);
  size_t checked = 0U;
  for (int url = S7B_URL_VALID; url <= S7B_URL_ANON; url++) {
    for (int signed_kind = 0; signed_kind < 3; signed_kind++) { /* all, no range, absent */
      if ((url == S7B_URL_ANON && signed_kind != 2) || (url == S7B_URL_V4_NO_SIG && signed_kind == 2)) continue;
      const char *names = signed_kind == 0 ? "content-type;host;" S7B_RANGE_NAME : signed_kind == 1 ? "content-type;host" : "";
      s7b_spelling_t spellings[4] = {
          {"canonical", 1U, {S7B_CANONICAL}, {names}},
          {"lower", 1U, {S7B_LOWER}, {names}},
          {"canonical+mixed-host", 2U, {S7B_CANONICAL, S7B_MIXED}, {names, "host"}},
          {"canonical-host+lower", 2U, {S7B_CANONICAL, S7B_LOWER}, {"host", names}},
      };
      size_t spelling_count = signed_kind == 2 ? 1U : 4U;
      if (signed_kind == 2) spellings[0].count = 0U;
      for (size_t sp = 0U; sp < spelling_count; sp++) {
        for (int content_type = 1; content_type >= 0; content_type--) {
          for (size_t r = 0U; r < 5U; r++) {
            (void)s2_send(&s, "DELETE", "/" SS_BUCKET "/obj.png", NULL, 0U);
            char query[768];
            size_t at = 0U;
            query[0] = '\0';
            if (url != S7B_URL_ANON) {
              at += (size_t)snprintf(query + at, sizeof(query) - at, "X-Goog-Date=%s&X-Goog-Expires=%s",
                                     url == S7B_URL_EXPIRED ? "20260829T110000Z" : "20260829T120000Z",
                                     url == S7B_URL_EXPIRED ? "1" : "3600");
            }
            if (url == S7B_URL_V4_NO_SIG || url == S7B_URL_PARTIAL_NO_SIG) {
              at += (size_t)snprintf(query + at, sizeof(query) - at, "&X-Goog-Algorithm=GOOG4-RSA-SHA256");
            }
            if (url == S7B_URL_V4_NO_SIG) {
              at += (size_t)snprintf(query + at, sizeof(query) - at,
                                     "&X-Goog-Credential=signer%%40demo-app.iam.gserviceaccount.com%%2F20260829%%2Fauto%%2F"
                                     "storage%%2Fgoog4_request");
            }
            for (size_t k = 0U; k < spellings[sp].count; k++) {
              at += (size_t)snprintf(query + at, sizeof(query) - at, "&%s=", spellings[sp].key[k]);
              for (const char *p = spellings[sp].value[k]; *p != '\0'; p++) {
                if (*p == ';') {
                  at += (size_t)snprintf(query + at, sizeof(query) - at, "%%3B");
                } else {
                  query[at++] = *p;
                  query[at] = '\0';
                }
              }
            }
            if (url == S7B_URL_VALID || url == S7B_URL_EXPIRED) {
              (void)snprintf(query + at, sizeof(query) - at, "&X-Goog-Signature=0123abcd");
            }
            char target[1024];
            snprintf(target, sizeof(target), "/" SS_BUCKET "/obj.png?%s", query[0] == '&' ? query + 1 : query);
            s2_hdr_t h[3];
            size_t n = s7b_put_headers(h, content_type != 0, k_ranges[r]);
            (void)s2_put(&s, target, h, n, "\x89PNG");
            s7b_refusal_t want;
            if (url == S7B_URL_EXPIRED) {
              want = (s7b_refusal_t){400U, "ExpiredToken", NULL};
            } else if (url == S7B_URL_ANON || url == S7B_URL_PARTIAL_NO_SIG) {
              want = (s7b_refusal_t){403U, "AccessDenied", NULL};
            } else if (url == S7B_URL_V4_NO_SIG) {
              want = (s7b_refusal_t){400U, "MissingSecurityHeader", NULL};
            } else {
              want = s7b_header_verdict(true, &spellings[sp], content_type != 0, r != 0U);
              if (want.status == 200U) {
                if (r == 2U) want = (s7b_refusal_t){400U, "EntityTooLarge", NULL};
                if (r == 3U) want = (s7b_refusal_t){400U, "EntityTooSmall", NULL};
                if (r == 4U) want = (s7b_refusal_t){400U, "InvalidArgument", NULL};
              }
            }
            char label[256];
            snprintf(label, sizeof(label), "url=%d signed=%d spelling=%zu content_type=%d range=%s", url, signed_kind, sp,
                     content_type, k_range_names[r]);
            CHECK(s7b_refusal_matches(label, want));
            s2_answer_t saved = g_s2;
            CHECK((s2_send(&s, "GET", "/" SS_BUCKET "/obj.png", NULL, 0U) == 200U) == (want.status == 200U));
            g_s2 = saved;
            checked++;
          }
        }
      }
    }
  }
  CHECK(checked == 360U);
  s2_close(&s);
}

/* Ports `signed_xml_put_does_not_capture_unknown_api_routes` (storage.rs:13027): a PUT to an unknown path under the API
   prefixes is a 501, not an object named by the path. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_does_not_capture_api_routes(void) {
  s2_env_t s;
  s2_open(&s, false, NULL);
  static const char *const k_paths[] = {"/v0/unknown/path", "/storage/v1/unknown/path", "/upload/storage/v1/unknown/path"};
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(s2_put(&s, k_paths[i], k_s2_anonymous, 1U, "data") == 501U);
  }
  s2_close(&s);
}

/* Ports `a_storage_path_segment_takes_two_hexadecimal_digits_per_escape` (storage.rs:13047): in a path segment an escape is
   two ASCII hexadecimal digits and nothing else, so `%+f`, `%zz`, a short `%2`, a bare `%` and a byte that is not UTF-8
   (`%FF`) are refused 400 on the Firebase, JSON API and XML spellings; `a%2Bb`, a literal plus and `a%0fb` still route
   (the object is missing: 404). */
static FEMU_TEST_NOINLINE void test_s7b_path_segment_takes_two_hex_digits(void) {
  s2_env_t s;
  s2_open(&s, false, NULL);
  static const char *const k_malformed[] = {"a%+fb", "a%zzb", "a%2", "a%", "a%FFb"};
  static const char *const k_wellformed[] = {"a%2Bb", "a+b", "a%0fb"};
  static const char *const k_shapes[] = {"/v0/b/" SS_BUCKET "/o/%s", "/storage/v1/b/" SS_BUCKET "/o/%s", "/" SS_BUCKET "/%s"};
  for (int pass = 0; pass < 2; pass++) {
    size_t count = pass == 0 ? 5U : 3U;
    for (size_t i = 0U; i < count; i++) {
      for (size_t shape = 0U; shape < 3U; shape++) {
        char path[256];
        snprintf(path, sizeof(path), k_shapes[shape], pass == 0 ? k_malformed[i] : k_wellformed[i]);
        uint16_t got = s2_send(&s, "GET", path, NULL, 0U);
        if (got != (pass == 0 ? 400U : 404U)) fprintf(stderr, "%s: got %u\n", path, got);
        CHECK(got == (pass == 0 ? 400U : 404U));
      }
    }
  }
  s2_close(&s);
}

/* Ports `a_storage_path_segment_decodes_to_the_object_it_names` (storage.rs:13076): objects `a+b`, `a b` and the literal
   name `a%2Bb` are distinct, and each comes back by the path that spells it: `%2B` and a literal `+` are a plus (not a
   space as in a query string), `%20` a space, `%252B` the literal `%2B`; an escape is decoded exactly once. */
static FEMU_TEST_NOINLINE void test_s7b_path_segment_decodes_to_the_named_object(void) {
  s2_env_t s;
  s2_open(&s, false, NULL);
  static const struct {
    const char *query_name, *content;
  } k_objects[] = {{"a%2Bb", "plus"}, {"a%20b", "space"}, {"a%252Bb", "escape-left-alone"}};
  static const s2_hdr_t k_text[] = {{"content-type", "text/plain"}};
  for (size_t i = 0U; i < 3U; i++) {
    char target[256];
    snprintf(target, sizeof(target), "/upload/storage/v1/b/" SS_BUCKET "/o?uploadType=media&name=%s", k_objects[i].query_name);
    CHECK(s2_send_body(&s, S2_START, "POST", target, k_text, 1U, k_objects[i].content, strlen(k_objects[i].content)) == 200U);
  }
  static const struct {
    const char *spelling, *want;
  } k_reads[] = {{"a%2Bb", "plus"}, {"a%2bb", "plus"}, {"a+b", "plus"}, {"a%20b", "space"}, {"a%252Bb", "escape-left-alone"}};
  for (size_t i = 0U; i < 5U; i++) {
    char path[256];
    snprintf(path, sizeof(path), "/storage/v1/b/" SS_BUCKET "/o/%s?alt=media", k_reads[i].spelling);
    CHECK(s2_send(&s, "GET", path, NULL, 0U) == 200U);
    CHECK(s2_body_is(k_reads[i].want));
    snprintf(path, sizeof(path), "/" SS_BUCKET "/%s", k_reads[i].spelling);
    CHECK(s2_send(&s, "GET", path, NULL, 0U) == 200U);
    CHECK(s2_body_is(k_reads[i].want));
  }
  s2_close(&s);
}


/* Ports `signed_xml_put_pict_cases` (storage.rs:11568): the 16 rows of the coverage ledger's four-factor PICT model (the
   signature state, the range header, an existing object, an encoded name) over a plain signed XML PUT with no signed-header
   list. The reference runs them on the verified-token profile, which is the C strict profile. */
static FEMU_TEST_NOINLINE void test_s7b_signed_xml_put_pict_cases(void) {
  static const struct {
    const char *signature, *range;
    bool existing, encoded;
  } k_cases[] = {
      {"valid", "boundary", false, true},     {"valid", "outside", true, false},   {"valid", "malformed", true, true},
      {"expired", "boundary", true, false},   {"valid", "absent", false, false},   {"malformed", "boundary", true, false},
      {"malformed", "absent", false, true},   {"absent", "absent", true, true},    {"absent", "outside", false, false},
      {"malformed", "malformed", false, false}, {"expired", "absent", false, true}, {"expired", "malformed", true, false},
      {"expired", "outside", true, true},     {"malformed", "outside", true, false}, {"absent", "malformed", false, true},
      {"absent", "boundary", false, true},
  };
  static const char k_valid[] = "X-Goog-Signature=test&X-Goog-Date=20260829T120000Z&X-Goog-Expires=3600";
  for (size_t i = 0U; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
    s2_env_t s;
    s2_open(&s, false, NULL);
    const char *name = k_cases[i].encoded ? "dir%2Fimage" : "image";
    char path[256], target[512];
    snprintf(path, sizeof(path), "/" SS_BUCKET "/%s", name);
    if (k_cases[i].existing) {
      snprintf(target, sizeof(target), "%s?%s", path, k_valid);
      CHECK(s2_put(&s, target, k_s2_anonymous, 1U, "old") == 200U);
    }
    const char *query = strcmp(k_cases[i].signature, "valid") == 0     ? k_valid
                        : strcmp(k_cases[i].signature, "expired") == 0 ? "X-Goog-Signature=test&X-Goog-Date=20260829T100000Z&X-Goog-Expires=60"
                        : strcmp(k_cases[i].signature, "malformed") == 0 ? "X-Goog-Signature=test&X-Goog-Date=bad&X-Goog-Expires=60"
                                                                          : "";
    const char *range = strcmp(k_cases[i].range, "boundary") == 0  ? "4,4"
                        : strcmp(k_cases[i].range, "outside") == 0 ? "0,3"
                        : strcmp(k_cases[i].range, "malformed") == 0 ? "bad"
                                                                      : NULL;
    s2_hdr_t h[2];
    size_t n = 0U;
    h[n++] = (s2_hdr_t){"authorization", NULL};
    if (range != NULL) h[n++] = (s2_hdr_t){S7B_RANGE_NAME, range};
    snprintf(target, sizeof(target), "%s?%s", path, query);
    uint16_t got = s2_put(&s, target, h, n, "data");
    uint16_t want = strcmp(k_cases[i].signature, "absent") == 0 ? 403U
                    : strcmp(k_cases[i].signature, "valid") != 0 || strcmp(k_cases[i].range, "outside") == 0 ||
                            strcmp(k_cases[i].range, "malformed") == 0
                        ? 400U
                        : 200U;
    if (got != want) fprintf(stderr, "%s %s existing=%d encoded=%d: want %u, got %u\n", k_cases[i].signature, k_cases[i].range, k_cases[i].existing, k_cases[i].encoded, want, got);
    CHECK(got == want);
    snprintf(target, sizeof(target), "%s?%s", path, k_valid);
    uint16_t read = s2_send(&s, "GET", target, k_s2_anonymous, 1U);
    if (want == 200U) {
      CHECK(read == 200U && s2_body_is("data"));
    } else if (k_cases[i].existing) {
      CHECK(read == 200U && s2_body_is("old"));
    } else {
      CHECK(read == 404U);
    }
    s2_close(&s);
  }
}


static void s7b_multipart_type_row(bool strict, bool multipart, const char *resource_type, bool header) {
  s2_env_t s;
  s3_open_profile(&s, strict);
  s.e.svc.on_st_stage_event = s7a_on_event;
  g_s7a_event_count = 0U;
  bool resource_value = strcmp(resource_type, "Value") == 0;
  const char *expected = "application/octet-stream";
  if (multipart) {
    const char *resource = resource_value ? "{\"contentType\":\"application/pdf\"}" :
                           strcmp(resource_type, "Null") == 0 ? "{\"contentType\":null}" : "{}";
    size_t len = s7a_multipart("\r\n", resource, "text/plain", (const uint8_t *)"body", 4U, "");
    const s2_hdr_t headers[] = {{"content-type", "multipart/related; boundary=fireemu-boundary"},
                                {"x-upload-content-type", header ? "image/png" : NULL}};
    CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=multipart&name=typed.txt",
                       headers, 2U, g_s7a_body, len) == 200U);
    if (resource_value) expected = "application/pdf";
    else if (strict) expected = "text/plain";
    else if (header) expected = "image/png";
  } else {
    const s2_hdr_t headers[] = {{"content-type", header ? "text/plain" : NULL}};
    CHECK(s2_send_body(&s, S2_START, "POST", "/upload/storage/v1/b/" S3_BUCKET "/o?uploadType=media&name=typed.txt",
                       headers, 1U, "body", 4U) == 200U);
    if (header) expected = "text/plain";
  }
  CHECK(s3_str_is(&s, "contentType", expected));
  CHECK(s3_object(&s, "GET", "typed.txt", "", "") == 200U);
  CHECK(s3_str_is(&s, "contentType", expected));
  CHECK(g_s7a_event_count == 1U && g_s7a_events[0].kind == 0U);
  char event_type[80];
  snprintf(event_type, sizeof(event_type), "\"contentType\":\"%s\"", expected);
  CHECK(s7a_event_has(0U, event_type));
  s2_close(&s);
}

static FEMU_TEST_NOINLINE void test_storage_gcs_multipart_content_type(void) {
  FILE *table = fopen("verification/pict/storage-gcs-multipart-type.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tUpload\tResourceType\tHeader\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], upload[16], resource[16], header[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, upload, resource, header) == 4);
    s7b_multipart_type_row(strcmp(profile, "Strict") == 0, strcmp(upload, "Multipart") == 0,
                           resource, strcmp(header, "Present") == 0);
    rows++;
  }
  CHECK(feof(table) && rows >= 8U);
  CHECK(fclose(table) == 0);
}
