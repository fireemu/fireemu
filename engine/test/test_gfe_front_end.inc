/* The front end before production's REST services, and the limits every listener shares: the 16384-byte request target
   (strict), chunked bodies, the Auth body limit, the header field limit over HTTP/1.1 and HTTP/2, and the 404 page of a
   method without an RPC (strict). Observed on firestore, identitytoolkit, securetoken, pubsub and
   firebaseremoteconfig.googleapis.com, 2026-12-23. Suites: FEMU_TEST_SUITES_GFE_FRONT_END and
   test/suites/139-gfe-front-end.suite. */

#define FEMU_TEST_SUITES_GFE_FRONT_END(X) \
  X(test_gfe_target_over_unit) \
  X(test_gfe_request_target_pict) \
  X(test_gfe_request_target_h2) \
  X(test_gfe_chunked_bodies) \
  X(test_gfe_chunked_over_limit) \
  X(test_gfe_auth_body_limit) \
  X(test_gfe_header_fields_http1) \
  X(test_gfe_header_fields_h2) \
  X(test_gfe_pubsub_no_rpc) \
  X(test_gfe_pubsub_json_error) \
  X(test_gfe_pubsub_large_body) \
  X(test_gfe_admin_v2_no_rpc)

#define GFE_400 "<title>Error 400 (Bad Request)</title>"
#define GFE_404 "<title>Error 404 (Not Found)"
#define GFE_CLOSE "Host: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n"

static const char *const kGfeFunctionFiles[] = {"package.json", "index.mjs"};

/* A function that answers the body it was given. */
static void gfe_write_function(char dir[64]) {
  snprintf(dir, 64U, "/tmp/femu-gfe-XXXXXX");
  CHECK(mkdtemp(dir) != NULL);
  m7_write_text_file(dir, "package.json", "{\"name\":\"gfe\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(dir, "index.mjs",
                     "export const echo = (req, res) => { res.status(200).send('echo:' + String(req.rawBody)); };\n"
                     "echo.__femuTrigger = { generation: 2, trigger: { type: 'http' } };\n");
}

/* `functions_dir` opens the Functions port too (NULL leaves it closed). */
static void gfe_start(femu_server_t *srv, bool strict, const char *functions_dir) {
  static femu_ps_settings_t settings[2];
  settings[strict].strict = strict;
  settings[strict].seed = FEMU_PS_DEFAULT_SEED;
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg.storage_port_enabled = true;
  cfg.functions_dir = functions_dir;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].ops = &femu_ps_product_ops;
  cfg.product_ports[FEMU_PRODUCT_PUBSUB].settings = &settings[strict];
  femu_profile_t profile;
  memset(&profile, 0, sizeof(profile));
  femu_profile_set(&profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
  cfg.profile = &profile;
  CHECK(femu_server_init(srv, &cfg));
  CHECK((srv->services.profile.kind == FEMU_PROFILE_STRICT) == strict);
}

static uint8_t g_gfe_answer[65536];

/* Sends a request and returns the status of the answer, whose bytes stay in g_gfe_answer; 0 when nothing answered. Reads
 * until the server closes, which it may do with some of the body unread. */
static unsigned gfe_send(femu_server_t *srv, uint16_t port, const char *bytes, size_t len) {
  int fd = m7_connect_loopback(port);
  CHECK(fd >= 0);
  size_t sent = 0U, got = 0U;
  uint64_t until = femu_product_now_ms() + 15000U;
  while (femu_product_now_ms() < until && got + 1U < sizeof(g_gfe_answer)) {
    (void)femu_server_step(srv, sent < len ? 0 : 1);
    if (sent < len) {
      ssize_t w = write(fd, bytes + sent, len - sent < 262144U ? len - sent : 262144U);
      if (w > 0) sent += (size_t)w;
      if (w < 0 && (errno == EPIPE || errno == ECONNRESET)) len = sent; /* no longer read */
    }
    ssize_t r = read(fd, g_gfe_answer + got, sizeof(g_gfe_answer) - 1U - got);
    if (r == 0) break;
    if (r > 0) got += (size_t)r;
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  g_gfe_answer[got] = '\0';
  unsigned status = 0U;
  if (got > 0U) CHECK(sscanf((const char *)g_gfe_answer, "HTTP/1.1 %u ", &status) == 1);
  return status;
}

static bool gfe_has(const char *needle) { return resp_has(g_gfe_answer, needle); }

/* --- The Request Target --- */

static FEMU_TEST_NOINLINE void test_gfe_target_over_unit(void) {
  static const struct { const char *head; size_t limit; bool over; } cases[] = {
      {"", 0U, false}, {"GET", 0U, false}, {"GET ", 0U, false},
      {"GET /ab HTTP/1.1\r\n", 3U, false}, {"GET /ab HTTP/1.1\r\n", 2U, true},
      {"GET /ab\r\n", 3U, false}, {"GET /ab\r\n", 2U, true},
      /* The head has not reached the end of its target. */
      {"GET /ab", 3U, false}, {"GET /ab", 2U, true},
      /* Only the request line counts: a long field after it is not a target. */
      {"GET /\r\nX-Long-Field: aaaaaaaaaaaaaaaa\r\n", 1U, false},
      {"GET  /ab HTTP/1.1\r\n", 0U, false},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    CHECK(femu_http1_target_over((const uint8_t *)cases[i].head, strlen(cases[i].head), cases[i].limit) == cases[i].over);
  }
}

static FEMU_TEST_NOINLINE void test_gfe_request_target_pict(void) {
  static const struct { const char *listener, *path; } paths[] = {
      {"storage", "/v0/b/demo-test.appspot.com/o/"},
      {"data_storage", "/v0/b/demo-test.appspot.com/o/"},
      {"data_firestore", "/v1/projects/demo-test/databases/(default)/documents/c/"},
      {"data_auth", "/identitytoolkit.googleapis.com/v1/accounts:"},
      {"control_auth", "/identitytoolkit.googleapis.com/v1/accounts:"},
      {"control_rc", "/v1/projects/demo-test/remoteConfig?x="},
      {"pubsub", "/v1/projects/demo-test/topics/"},
      {"functions", "/demo-test/us-central1/"},
  };
  static char request[40000];
  char dir[64];
  gfe_write_function(dir);
  femu_server_t srv[2];
  gfe_start(&srv[0], false, dir);
  gfe_start(&srv[1], true, dir);
  FILE *table = fopen("verification/pict/gfe-request-target.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL && strcmp(row, "Profile\tListener\tLength\tMethod\n") == 0);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[12], listener[20], method[8];
    size_t length;
    CHECK(sscanf(row, "%11s %19s %zu %7s", profile, listener, &length, method) == 4);
    bool strict = strcmp(profile, "strict") == 0;
    femu_server_t *s = &srv[strict];
    size_t k = 0U;
    while (strcmp(paths[k].listener, listener) != 0) CHECK(++k < sizeof(paths) / sizeof(paths[0]));
    uint16_t port = strcmp(listener, "storage") == 0        ? s->bound_storage_port
                    : strcmp(listener, "functions") == 0    ? s->bound_functions_port
                    : strcmp(listener, "pubsub") == 0       ? s->bound_product_port[FEMU_PRODUCT_PUBSUB]
                    : strncmp(listener, "control_", 8U) == 0 ? s->bound_http_port
                                                             : s->bound_firestore_port;
    size_t at = (size_t)snprintf(request, sizeof(request), "%s ", method);
    size_t base = strlen(paths[k].path);
    memcpy(request + at, paths[k].path, base);
    memset(request + at + base, 'a', length - base);
    at += length;
    at += (size_t)snprintf(request + at, sizeof(request) - at, " HTTP/1.1\r\n" GFE_CLOSE "Content-Length: 0\r\n\r\n");
    CHECK(at < sizeof(request));
    unsigned status = gfe_send(s, port, request, at);
    bool storage = strstr(listener, "storage") != NULL;
    bool refused = strict && length > 16384U && strcmp(listener, "functions") != 0;
    bool head_over = length + 40U > FEMU_HTTP1_MAX_HEADER_BYTES;
    bool ok;
    if (refused) {
      ok = status == 400U && (storage ? gfe_has("Content-Type: text/plain") && gfe_has("\r\n\r\nBad Request")
                                      : gfe_has("Content-Type: text/html; charset=UTF-8") && gfe_has(GFE_400));
    } else if (head_over) {
      ok = status == (length > FEMU_HTTP1_MAX_HEADER_BYTES ? 414U : 431U);
    } else {
      ok = status != 0U && status != 414U && status != 431U && !gfe_has(GFE_400) && !gfe_has("\r\n\r\nBad Request");
    }
    if (!ok) fprintf(stderr, "row %zu (%s): status %u\n%.300s\n", rows, row, status, (const char *)g_gfe_answer);
    CHECK(ok);
    rows++;
  }
  CHECK(feof(table) && rows >= 32U);
  /* A Host the policy refuses is answered before the target. */
  const uint16_t guarded[] = {srv[1].bound_firestore_port, srv[1].bound_storage_port, srv[1].bound_product_port[FEMU_PRODUCT_PUBSUB]};
  for (size_t i = 0U; i < sizeof(guarded) / sizeof(guarded[0]); i++) {
    int at = snprintf(request, sizeof(request), "GET /%020000d HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", 0);
    CHECK(gfe_send(&srv[1], guarded[i], request, (size_t)at) == 403U);
  }
  CHECK(fclose(table) == 0);
  femu_server_destroy(&srv[0]);
  femu_server_destroy(&srv[1]);
  fnac_cleanup_dir(dir, kGfeFunctionFiles, 2U, NULL, 0U);
}

/* --- HTTP/2 --- */

typedef struct {
  unsigned status; /* 0 when no answer came */
  bool reset;
  size_t len;
  char body[8192];
} gfe_h2_answer_t;

static unsigned gfe_h2_status(const uint8_t *block, size_t len) {
  if (len >= 1U && block[0] == 0x88U) return 200U;
  if (len >= 1U && block[0] == 0x8CU) return 400U;
  if (len >= 1U && block[0] == 0x8DU) return 404U;
  CHECK(len >= 5U && block[0] == 0x08U && block[1] == 3U);
  return (unsigned)((block[2] - '0') * 100 + (block[3] - '0') * 10 + (block[4] - '0'));
}

/* Sends one HTTP/2 GET with `fields` fields besides the pseudo-header fields; HEADERS and CONTINUATION frames of at most
 * 16384 bytes carry them. The last field is the credential, so a list that lost it would be answered otherwise. */
static void gfe_h2_get(femu_server_t *srv, const char *path, size_t fields, gfe_h2_answer_t *out) {
  static uint8_t block[60000], frame[16384U + 9U], rx[262144];
  size_t n = 0U;
  block[n++] = 0x82U; /* :method GET */
  block[n++] = 0x86U; /* :scheme http */
  n += ace_hpack_literal(block + n, ":path", path);
  n += ace_hpack_literal(block + n, ":authority", "localhost");
  for (size_t i = 0U; i + 1U < fields; i++) n += ace_hpack_literal(block + n, "x-f", "v");
  if (fields > 0U) n += ace_hpack_literal(block + n, "authorization", "Bearer owner");
  CHECK(n < sizeof(block));
  int fd = m5_h2_open(srv, srv->bound_firestore_port);
  for (size_t at = 0U; at < n;) {
    size_t take = n - at < 16384U ? n - at : 16384U;
    uint8_t flags = (uint8_t)((at == 0U ? FEMU_H2_FLAG_END_STREAM : 0U) | (at + take == n ? FEMU_H2_FLAG_END_HEADERS : 0U));
    femu_h2_write_frame_header(frame, (uint32_t)take, at == 0U ? FEMU_H2_FRAME_HEADERS : FEMU_H2_FRAME_CONTINUATION, flags, 1U);
    memcpy(frame + 9U, block + at, take);
    m5_h2_write_all(fd, srv, frame, take + 9U);
    at += take;
  }
  memset(out, 0, sizeof(*out));
  size_t got = 0U, pos = 0U;
  bool ended = false;
  uint64_t until = femu_product_now_ms() + 5000U;
  while (!ended && femu_product_now_ms() < until) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, rx + got, sizeof(rx) - got);
    if (r == 0) break;
    if (r > 0) got += (size_t)r;
    while (got - pos >= 9U) {
      femu_h2_frame_hdr_t fh;
      CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(rx + pos, got - pos), &fh) == FEMU_WIRE_OK);
      if (got - pos < 9U + (size_t)fh.length) break;
      const uint8_t *payload = rx + pos + 9U;
      if (fh.stream_id == 1U) {
        if (fh.type == FEMU_H2_FRAME_HEADERS && out->status == 0U) out->status = gfe_h2_status(payload, fh.length);
        if (fh.type == FEMU_H2_FRAME_DATA) {
          CHECK(out->len + fh.length < sizeof(out->body));
          memcpy(out->body + out->len, payload, fh.length);
          out->len += fh.length;
        }
        if (fh.type == FEMU_H2_FRAME_RST_STREAM) out->reset = ended = true;
        if ((fh.type == FEMU_H2_FRAME_HEADERS || fh.type == FEMU_H2_FRAME_DATA) && (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U)
          ended = true;
      }
      pos += 9U + (size_t)fh.length;
    }
  }
  close(fd);
  (void)femu_server_step(srv, 0);
}

static FEMU_TEST_NOINLINE void test_gfe_request_target_h2(void) {
  static const char kBase[] = "/v1/projects/demo-test/databases/(default)/documents/c/";
  static const char kStorage[] = "/v0/b/demo-test.appspot.com/o/";
  static char path[16500];
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    for (int storage = 0; storage < 2; storage++) {
      for (size_t length = 16384U; length <= 16385U; length++) {
        size_t base = storage ? sizeof(kStorage) - 1U : sizeof(kBase) - 1U;
        memcpy(path, storage ? kStorage : kBase, base);
        memset(path + base, 'a', length - base);
        path[length] = '\0';
        gfe_h2_answer_t got;
        gfe_h2_get(&srv, path, 1U, &got);
        bool page = strstr(got.body, GFE_400) != NULL || strcmp(got.body, "Bad Request") == 0;
        CHECK(got.status != 0U && !got.reset);
        CHECK(page == (strict && length > 16384U));
        if (page) CHECK(got.status == 400U && (strcmp(got.body, "Bad Request") == 0) == (storage != 0));
      }
    }
    femu_server_destroy(&srv);
  }
}

/* The field limit counts `:authority`, which becomes the host field. */
static FEMU_TEST_NOINLINE void test_gfe_header_fields_h2(void) {
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    static const size_t kFields[] = {1U, 31U, 32U, 33U, 65U, 101U, FEMU_HTTP1_MAX_HEADERS - 1U, FEMU_HTTP1_MAX_HEADERS};
    for (size_t i = 0U; i < sizeof(kFields) / sizeof(kFields[0]); i++) {
      gfe_h2_answer_t got;
      gfe_h2_get(&srv, "/v1/projects/demo-test/databases/(default)/documents/c/none", kFields[i], &got);
      CHECK(!got.reset);
      if (kFields[i] < FEMU_HTTP1_MAX_HEADERS) {
        CHECK(got.status == 404U && strstr(got.body, "NOT_FOUND") != NULL); /* the owner's answer: the credential arrived */
      } else {
        CHECK(got.status == 431U && strstr(got.body, "too many header fields") != NULL);
      }
    }
    femu_server_destroy(&srv);
  }
}

static FEMU_TEST_NOINLINE void test_gfe_header_fields_http1(void) {
  static char request[16384];
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    static const size_t kFields[] = {64U, 65U, 101U, FEMU_HTTP1_MAX_HEADERS, FEMU_HTTP1_MAX_HEADERS + 1U};
    for (size_t i = 0U; i < sizeof(kFields) / sizeof(kFields[0]); i++) {
      size_t at = (size_t)snprintf(request, sizeof(request),
                                   "GET /v1/projects/demo-test/databases/(default)/documents/c/none HTTP/1.1\r\n"
                                   "Host: localhost\r\nConnection: close\r\n");
      for (size_t f = 3U; f < kFields[i]; f++) at += (size_t)snprintf(request + at, sizeof(request) - at, "X-F: v\r\n");
      at += (size_t)snprintf(request + at, sizeof(request) - at, "Authorization: Bearer owner\r\n\r\n");
      unsigned status = gfe_send(&srv, srv.bound_firestore_port, request, at);
      CHECK(status == (kFields[i] <= FEMU_HTTP1_MAX_HEADERS ? 404U : 431U));
      if (status == 404U) CHECK(gfe_has("NOT_FOUND"));
    }
    femu_server_destroy(&srv);
  }
}

/* --- Chunked Bodies --- */

static unsigned gfe_chunked(femu_server_t *srv, uint16_t port, const char *line, const char *fields, const char *frames) {
  char request[2048];
  int n = snprintf(request, sizeof(request), "%s HTTP/1.1\r\n" GFE_CLOSE "Content-Type: application/json\r\n"
                                             "Transfer-Encoding: chunked\r\n%s\r\n%s", line, fields, frames);
  CHECK(n > 0 && (size_t)n < sizeof(request));
  return gfe_send(srv, port, request, (size_t)n);
}

static FEMU_TEST_NOINLINE void test_gfe_chunked_bodies(void) {
  char dir[64];
  gfe_write_function(dir);
  static const char kPatch[] = "PATCH /v1/projects/demo-test/databases/(default)/documents/c/one";
  static const char kUsers[] = "POST /identitytoolkit.googleapis.com/v1/projects/demo-test/accounts";
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, dir);
    /* Two chunks, an extension and a trailer field. */
    CHECK(gfe_chunked(&srv, srv.bound_firestore_port, kPatch, "",
                      "11;x=y\r\n{\"fields\":{\"a\":{\"\r\n15\r\nstringValue\":\"split\"}\r\n2\r\n}}\r\n0\r\nX-T: v\r\n\r\n") == 200U);
    CHECK(gfe_has("\"split\""));
    CHECK(gfe_chunked(&srv, srv.bound_firestore_port, kUsers, "", "15\r\n{\"localId\":\"chunk-a\"}\r\n0\r\n\r\n") == 200U);
    CHECK(gfe_has("chunk-a"));
    CHECK(gfe_chunked(&srv, srv.bound_http_port, kUsers, "", "15\r\n{\"localId\":\"chunk-b\"}\r\n0\r\n\r\n") == 200U);
    CHECK(gfe_has("chunk-b"));
    CHECK(gfe_chunked(&srv, srv.bound_functions_port, "POST /demo-test/us-central1/echo", "",
                      "5\r\n{\"a\":\r\n5;x=y\r\n\"bc\"}\r\n0\r\nX-T: v\r\n\r\n") == 200U);
    CHECK(gfe_has("echo:{\"a\":\"bc\"}"));
    /* What was refused stays refused: both framings, another coding, a bad chunk size. */
    const uint16_t ports[] = {srv.bound_firestore_port, srv.bound_http_port, srv.bound_functions_port};
    for (size_t i = 0U; i < sizeof(ports) / sizeof(ports[0]); i++) {
      const char *line = i == 2U ? "POST /demo-test/us-central1/echo" : kUsers;
      CHECK(gfe_chunked(&srv, ports[i], line, "Content-Length: 2\r\n", "2\r\n{}\r\n0\r\n\r\n") == 400U);
      CHECK(gfe_chunked(&srv, ports[i], line, "", "zz\r\n{}\r\n0\r\n\r\n") == 400U);
    }
    femu_server_destroy(&srv);
  }
  fnac_cleanup_dir(dir, kGfeFunctionFiles, 2U, NULL, 0U);
}

/* A chunk past the limit is answered on its size line: nothing says how much more would follow. */
static FEMU_TEST_NOINLINE void test_gfe_chunked_over_limit(void) {
  char dir[64];
  gfe_write_function(dir);
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, dir);
    char size[16];
    snprintf(size, sizeof(size), "%x\r\n", (unsigned)FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U);
    CHECK(gfe_chunked(&srv, srv.bound_firestore_port, "PATCH /v1/projects/demo-test/databases/(default)/documents/c/one", "",
                      size) == 400U);
    CHECK(gfe_has("Request payload size exceeds the limit: 11534336 bytes.") && gfe_has("Connection: close"));
    snprintf(size, sizeof(size), "%x\r\n", (unsigned)FEMU_AUTH_MAX_BODY_BYTES + 1U);
    CHECK(gfe_chunked(&srv, srv.bound_firestore_port,
                      "POST /identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:batchCreate", "", size) == 413U);
    snprintf(size, sizeof(size), "%x\r\n", (unsigned)FEMU_FN_MAX_REQUEST_BODY_BYTES + 1U);
    CHECK(gfe_chunked(&srv, srv.bound_functions_port, "POST /demo-test/us-central1/echo", "", size) == 413U);
    /* The WebChannel answers in its own form, and the connection does not close in silence. */
    CHECK(gfe_chunked(&srv, srv.bound_firestore_port,
                      "POST /google.firestore.v1.Firestore/Write/channel?database=projects%2Fdemo-test%2Fdatabases%2F(default)"
                      "&VER=8&RID=1", "", "7fffffff\r\n") != 0U);
    femu_server_destroy(&srv);
  }
  fnac_cleanup_dir(dir, kGfeFunctionFiles, 2U, NULL, 0U);
}

/* --- The Auth Body Limit --- */

/* 1000 users of about 360 bytes, the most the Admin SDK's importUsers sends at once. */
static char *gfe_thousand_users(size_t *len) {
  size_t cap = 1024U * 1024U, at = 0U;
  char *body = (char *)malloc(cap), note[301];
  CHECK(body != NULL);
  memset(note, 'n', sizeof(note) - 1U);
  note[sizeof(note) - 1U] = '\0';
  at += (size_t)snprintf(body, cap, "{\"allowOverwrite\":true,\"users\":[");
  for (int i = 0; i < 1000; i++) {
    at += (size_t)snprintf(body + at, cap - at, "%s{\"localId\":\"import-%04d\",\"email\":\"import-%04d@example.com\",\"displayName\":\"%s\"}",
                           i > 0 ? "," : "", i, i, note);
  }
  at += (size_t)snprintf(body + at, cap - at, "]}");
  CHECK(at > 300U * 1024U && at < cap);
  *len = at;
  return body;
}

static FEMU_TEST_NOINLINE void test_gfe_auth_body_limit(void) {
  static const char kPath[] = "/identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:batchCreate";
  size_t len;
  char *users = gfe_thousand_users(&len);
  char *request = (char *)malloc(len + 512U);
  CHECK(request != NULL);
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    const uint16_t ports[] = {srv.bound_firestore_port, srv.bound_http_port};
    for (size_t p = 0U; p < 2U; p++) {
      int head = snprintf(request, 512U, "POST %s HTTP/1.1\r\n" GFE_CLOSE "Content-Length: %zu\r\n\r\n", kPath, len);
      memcpy(request + head, users, len);
      CHECK(gfe_send(&srv, ports[p], request, (size_t)head + len) == 200U);
      CHECK(!gfe_has("\"index\"")); /* no row was refused */
      CHECK(gfe_chunked(&srv, ports[p], "POST /identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:lookup", "",
                        "1b\r\n{\"localId\":[\"import-0999\"]}\r\n0\r\n\r\n") == 200U);
      CHECK(gfe_has("import-0999@example.com"));
      /* One byte over the limit is refused on the declared length; the control API keeps its own limit. */
      head = snprintf(request, 512U, "POST %s HTTP/1.1\r\n" GFE_CLOSE "Content-Length: %u\r\n\r\n", kPath, FEMU_AUTH_MAX_BODY_BYTES + 1U);
      CHECK(gfe_send(&srv, ports[p], request, (size_t)head) == 413U && gfe_has("{\"error\":{\"code\":413,"));
    }
    int head = snprintf(request, 512U, "POST /v1/sessions HTTP/1.1\r\n" GFE_CLOSE "Content-Length: %u\r\n\r\n",
                        (unsigned)FEMU_CONTROL_MAX_BODY_BYTES + 1U);
    CHECK(gfe_send(&srv, srv.bound_http_port, request, (size_t)head) == 413U);
    femu_server_destroy(&srv);
  }
  free(request);
  free(users);
}

/* --- Pub/Sub --- */

static unsigned gfe_pubsub(femu_server_t *srv, const char *method, const char *path, const char *body) {
  char request[1024];
  int n = snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" "Content-Length: %zu\r\n\r\n%s", method, path,
                   strlen(body), body);
  CHECK(n > 0 && (size_t)n < sizeof(request));
  return gfe_send(srv, srv->bound_product_port[FEMU_PRODUCT_PUBSUB], request, (size_t)n);
}

static FEMU_TEST_NOINLINE void test_gfe_pubsub_no_rpc(void) {
  static const struct { const char *method, *path; unsigned emulator; } cases[] = {
      {"PATCH", "/v1/projects/demo-test/topics", 405U},
      {"DELETE", "/v1/projects/demo-test/topics", 405U},
      {"POST", "/v1/projects/demo-test/topics/topic-a", 405U},
      {"PATCH", "/v1/projects/demo-test/subscriptions", 405U},
      {"POST", "/v1/projects/demo-test/snapshots", 405U},
      {"DELETE", "/v1/projects/demo-test/topics/topic-a:getIamPolicy", 405U},
      {"GET", "/v1/projects/demo-test/nosuch", 404U},
      {"POST", "/v1/projects/demo-test/nosuch", 404U},
      {"PUT", "/v1/projects/demo-test/nosuch", 404U},
      {"DELETE", "/nosuch", 404U},
      {"PUT", "/v1/projects/demo-test/topics/a/b/c", 404U},
  };
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
      unsigned status = gfe_pubsub(&srv, cases[i].method, cases[i].path, "");
      CHECK(status == (strict ? 404U : cases[i].emulator));
      CHECK(gfe_has(GFE_404) == (strict != 0));
      CHECK(gfe_has(strict ? "Content-Type: text/html; charset=UTF-8" : "Content-Type: application/json"));
    }
    /* A resource that does not exist keeps its JSON answer: its method and path name an RPC. */
    CHECK(gfe_pubsub(&srv, "GET", "/v1/projects/demo-test/topics/absent", "") == 404U);
    CHECK(gfe_has("Resource not found") && gfe_has("\"NOT_FOUND\""));
    femu_server_destroy(&srv);
  }
}

static FEMU_TEST_NOINLINE void test_gfe_pubsub_json_error(void) {
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    static const char *const kBad[] = {"{bad", "{\"labels\":", "{} x", "\"open"};
    for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
      CHECK(gfe_pubsub(&srv, "PUT", "/v1/projects/demo-test/topics/json", kBad[i]) == 400U);
      CHECK(gfe_has("Invalid JSON payload received.") == (strict != 0));
      CHECK(gfe_has("request body is not JSON: ") == (strict == 0));
      CHECK(gfe_has("INVALID_ARGUMENT"));
    }
    CHECK(gfe_pubsub(&srv, "GET", "/v1/projects/demo-test/topics/json", "") == 404U);
    femu_server_destroy(&srv);
  }
}

/* The answer to a body over the strict limit is one answer, whether the service or the port gives it. */
static FEMU_TEST_NOINLINE void test_gfe_pubsub_large_body(void) {
  static const size_t kSizes[] = {10485761U, 11534336U, 11534337U, 11534338U, 12582912U};
  size_t cap = kSizes[4] + 512U;
  char *request = (char *)malloc(cap);
  CHECK(request != NULL);
  for (int strict = 0; strict < 2; strict++) {
    femu_server_t srv;
    gfe_start(&srv, strict != 0, NULL);
    char first[1024] = "";
    for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); i++) {
      int head = snprintf(request, 512U, "POST /v1/projects/demo-test/topics/topic-a:publish HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n" "Content-Length: %zu\r\n\r\n",
                          kSizes[i]);
      memset(request + head, ' ', kSizes[i]);
      unsigned status = gfe_send(&srv, srv.bound_product_port[FEMU_PRODUCT_PUBSUB], request, (size_t)head + kSizes[i]);
      if (!strict) {
        CHECK(kSizes[i] <= FEMU_PS_REST_MAX_JSON_BYTES ? status == 400U : status == 400U || status == 413U);
        continue;
      }
      CHECK(status == 400U && gfe_has("Request payload size exceeds the limit: 10485760 bytes."));
      if (i == 0U) snprintf(first, sizeof(first), "%.*s", (int)(sizeof(first) - 1U), (const char *)g_gfe_answer);
      if (strcmp(first, (const char *)g_gfe_answer) != 0) fprintf(stderr, "%zu:\n%s\n--\n%s\n", kSizes[i], first, (const char *)g_gfe_answer);
      CHECK(strcmp(first, (const char *)g_gfe_answer) == 0);
    }
    if (strict) {
      /* A chunk that passes the port's own limit gets the same answer. */
      CHECK(gfe_chunked(&srv, srv.bound_product_port[FEMU_PRODUCT_PUBSUB], "POST /v1/projects/demo-test/topics/topic-a:publish", "",
                        "c00000\r\n") == 400U);
      CHECK(strcmp(first, (const char *)g_gfe_answer) == 0);
    }
    femu_server_destroy(&srv);
  }
  free(request);
}

/* --- Auth Config and Tenants (Remote Config is in test_cov_hosting_rc.inc) --- */

static FEMU_TEST_NOINLINE void test_gfe_admin_v2_no_rpc(void) {
  static const struct { const char *method, *path; } cases[] = {
      {"PUT", "/identitytoolkit.googleapis.com/v2/projects/p1/tenants"},
      {"DELETE", "/identitytoolkit.googleapis.com/v2/projects/p1/tenants"},
      {"PUT", "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/t1"},
      {"POST", "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/t1"},
      {"PUT", "/identitytoolkit.googleapis.com/v2/projects/p1/config"},
      {"DELETE", "/identitytoolkit.googleapis.com/v2/projects/p1/config"},
  };
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sat_open(&e, (sac_profile_t)p);
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
      bool strict = p != SAC_EMULATOR;
      CHECK(sac_owner(&e, cases[i].method, cases[i].path, "", "{}") == (strict ? 404U : 405U));
      CHECK(sac_has(&e, strict ? GFE_404 : "METHOD_NOT_ALLOWED"));
      CHECK(sac_req(&e, cases[i].method, cases[i].path, "", NULL, "{}") == (strict ? 404U : 403U));
    }
    /* A method that names an RPC still asks for the owner first. */
    CHECK(sac_req(&e, "GET", cases[0].path, "", NULL, "") == 403U);
    sac_close(&e);
  }
}
