/* Compatibility regressions for Functions callable streaming and App Check's Admin SDK verification and dynamic debug tokens.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_COMPAT_FNAC and in
   test/suites/67-compat-fnac.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_COMPAT_FNAC(X)          \
  X(test_compat_fnac_callable_stream_records)    \
  X(test_compat_fnac_callable_stream_failures)   \
  X(test_compat_fnac_stream_progress_and_abort)  \
  X(test_compat_fnac_stream_refusals_and_limits) \
  X(test_compat_fnac_accept_event_stream_rule)

/* --- Shared helpers --- */

static uint64_t fnac_mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* Reads from `fd` into `buf` (which already holds `have` bytes), stepping the server, until `needle` appears in what was
 * read (any bytes when `needle` is NULL is not enough: NULL waits for EOF), EOF, or `max_ms` elapse. `*out_eof` says
 * whether the peer closed. Always NUL-terminates. */
static size_t fnac_read(femu_server_t *srv, int fd, char *buf, size_t cap, size_t have, const char *needle, int max_ms,
                        bool *out_eof) {
  uint64_t deadline = fnac_mono_ms() + (uint64_t)max_ms;
  bool eof = false;
  buf[have] = '\0';
  while (fnac_mono_ms() < deadline) {
    (void)femu_server_step(srv, 1);
    for (;;) {
      if (have + 1U >= cap) break;
      ssize_t r = read(fd, buf + have, cap - 1U - have);
      if (r > 0) {
        have += (size_t)r;
        buf[have] = '\0';
        continue;
      }
      if (r == 0) eof = true;
      if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) eof = true;
      break;
    }
    if (eof) break;
    if (needle != NULL && strstr(buf, needle) != NULL) break;
  }
  if (out_eof != NULL) *out_eof = eof;
  return have;
}

/* Sends one request on a fresh connection and reads the whole answer (until the server closes). */
static size_t fnac_exchange(femu_server_t *srv, uint16_t port, const char *request, char *buf, size_t cap) {
  int fd = m7_connect_loopback(port);
  m7_send_all(srv, fd, request, strlen(request));
  bool eof = false;
  size_t n = fnac_read(srv, fd, buf, cap, 0U, NULL, 20000, &eof);
  CHECK(eof);
  close(fd);
  (void)femu_server_step(srv, 0);
  return n;
}

/* A POST to a function of the suite's project with a JSON body and extra header lines. */
static void fnac_post(char *out, size_t cap, const char *function, const char *headers, const char *body) {
  int n = snprintf(out, cap,
                   "POST /demo-fnac/us-central1/%s HTTP/1.1\r\nHost: localhost\r\n%sContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   function, headers != NULL ? headers : "", strlen(body), body);
  CHECK(n > 0 && (size_t)n < cap);
}

static unsigned fnac_status(const char *resp) {
  unsigned status = 0U;
  if (sscanf(resp, "HTTP/1.1 %u", &status) != 1) return 0U;
  return status;
}

/* Whether the head of `resp` (before the blank line) carries the header line `line` (case-insensitive name and value). */
static bool fnac_has_header(const char *resp, const char *line) {
  const char *end = strstr(resp, "\r\n\r\n");
  const char *hit = strcasestr(resp, line);
  return hit != NULL && end != NULL && hit < end;
}

/* Decodes the chunked body that follows the head of `resp` into `out`. Returns 1 when the terminating chunk was read,
 * 0 when the body stops early (the bytes so far are decoded), -1 when the framing is not chunked. */
static int fnac_dechunk(const char *resp, size_t resp_len, char *out, size_t cap) {
  const char *head_end = strstr(resp, "\r\n\r\n");
  size_t o = 0U;
  out[0] = '\0';
  if (head_end == NULL || !fnac_has_header(resp, "Transfer-Encoding: chunked")) return -1;
  size_t pos = (size_t)(head_end + 4 - resp);
  for (;;) {
    const char *crlf = pos < resp_len ? strstr(resp + pos, "\r\n") : NULL;
    if (crlf == NULL) return 0;
    size_t size = (size_t)strtoul(resp + pos, NULL, 16);
    pos = (size_t)(crlf + 2 - resp);
    if (size == 0U) return (resp_len - pos >= 2U && memcmp(resp + pos, "\r\n", 2U) == 0) ? 1 : 0;
    size_t take = size <= resp_len - pos ? size : resp_len - pos;
    if (o + take + 1U > cap) take = cap - 1U - o;
    memcpy(out + o, resp + pos, take);
    o += take;
    out[o] = '\0';
    if (take < size || resp_len - pos - size < 2U) return 0;
    pos += size + 2U;
  }
}

static void fnac_cleanup_dir(const char *dir, const char *const *files, size_t file_count, const char *const *dirs,
                             size_t dir_count) {
  char path[512];
  for (size_t i = 0U; i < file_count; i++) {
    snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
    (void)unlink(path);
  }
  for (size_t i = dir_count; i > 0U; i--) {
    snprintf(path, sizeof(path), "%s/%s", dir, dirs[i - 1U]);
    (void)rmdir(path);
  }
  (void)rmdir(dir);
}

/* The suite's codebase: standalone (`__femuTrigger`) callables and HTTP functions, no SDK installed. */
static const char kFnacIndexMjs[] =
    "const gate = { release: null, aborted: 'none', sse: null };\n"
    "const callable = (fn, extra) => { fn.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true, ...extra } }; return fn; };\n"
    "const http = (fn, extra) => { fn.__femuTrigger = { generation: 2, ...extra, trigger: { type: 'http', callable: false } }; return fn; };\n"
    "export const streamer = callable(async (request, response) => {\n"
    "  const first = await response.sendChunk({ ordinal: 1 });\n"
    "  const second = await response.sendChunk({ ordinal: 2 });\n"
    "  return { complete: true, accepts: request.acceptsStreaming, wrote: [first, second], keys: Object.keys(request),\n"
    "           signal: response.signal instanceof AbortSignal };\n"
    "});\n"
    "export const failing = callable(async (request, response) => {\n"
    "  await response.sendChunk('partial');\n"
    "  if (request.data.kind === 'https') throw new globalThis.FemuHttpsError('failed-precondition', 'nope', { marker: 1 });\n"
    "  throw new Error('boom');\n"
    "});\n"
    "export const shapes = callable(async (request) => ({ n: request.data.n, kept: request.data.kept, u: undefined,\n"
    "  list: [undefined, 1], when: request.data.when }));\n"
    "export const notJson = callable(async () => NaN);\n"
    "export const held = callable(async (request, response) => {\n"
    "  await response.sendChunk({ step: 'first' });\n"
    "  await new Promise((resolve) => {\n"
    "    gate.release = resolve;\n"
    "    response.signal.addEventListener('abort', () => { gate.aborted = 'aborted'; resolve(); });\n"
    "  });\n"
    "  gate.release = null;\n"
    "  if (response.signal.aborted) return { late: true };\n"
    "  await response.sendChunk({ step: 'second' });\n"
    "  return { done: true };\n"
    "});\n"
    "export const hang = callable(async (request, response) => {\n"
    "  await response.sendChunk({ step: 1 });\n"
    "  await new Promise(() => {});\n"
    "});\n"
    "hang.__femuTrigger.timeoutSeconds = 1;\n"
    "export const guarded = callable(async () => ({ ok: true }), { enforceAppCheck: true });\n"
    "export const v1call = async (data, context) => ({ data, keys: Object.keys(context) });\n"
    "v1call.__femuTrigger = { generation: 1, trigger: { type: 'http', callable: true } };\n"
    "export const release = http((req, res) => {\n"
    "  const had = gate.release !== null || gate.sse !== null;\n"
    "  if (gate.release) gate.release();\n"
    "  if (gate.sse) { gate.sse(); gate.sse = null; }\n"
    "  res.status(200).json({ released: had, aborted: gate.aborted });\n"
    "});\n"
    "export const events = http((req, res) => {\n"
    "  if (req.query.encoding) res.setHeader('content-encoding', req.query.encoding);\n"
    "  res.setHeader('content-type', req.query.type || 'text/event-stream');\n"
    "  res.write('data: first\\n\\n');\n"
    "  gate.sse = () => res.end('data: second\\n\\n');\n"
    "});\n"
    "export const big = http((req, res) => {\n"
    "  res.setHeader('content-type', 'text/event-stream');\n"
    "  const chunk = Buffer.alloc(1024 * 1024, 'a');\n"
    "  const total = Number(req.query.mib);\n"
    "  let i = 0;\n"
    "  const pump = () => { while (i < total) { i += 1; if (!res.write(chunk)) { res.once('drain', pump); return; } } res.end(); };\n"
    "  pump();\n"
    "});\n";

static bool fnac_start(femu_server_t *srv, char *fn_dir, size_t fn_dir_cap) {
  snprintf(fn_dir, fn_dir_cap, "/tmp/femu-fnac-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"fnac\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(fn_dir, "index.mjs", kFnacIndexMjs);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnac";
  cfg.functions_dir = fn_dir;
  bool ok = femu_server_init(srv, &cfg);
  CHECK(ok);
  return ok;
}

static void fnac_stop(femu_server_t *srv, const char *fn_dir) {
  femu_server_destroy(srv);
  static const char *const k_files[] = {"package.json", "index.mjs"};
  fnac_cleanup_dir(fn_dir, k_files, 2U, NULL, 0U);
}

/* --- Streaming callables (`firebase-functions` `wrapOnCallHandler`, reference `http.rs` `forward_stream`) --- */

/* A v2 callable called with exactly `Accept: text/event-stream` answers `200` with one SSE record per `sendChunk`
 * (`{"message":chunk}`) and the encoded result last (`{"result":...}`), chunked and without a `Content-Type` (the SDK
 * never sets one; reference `app_check_callable.rs` `strict_ingress_adds_the_recorded_default_type_only_to_missing_
 * response_types` pins none in the emulator profile). Any other `Accept` is the plain JSON call, where `sendChunk`
 * resolves `false`. */
static FEMU_TEST_NOINLINE void test_compat_fnac_callable_stream_records(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[4096], resp[65536], body[65536];

  fnac_post(req, sizeof(req), "streamer", "Accept: text/event-stream\r\nOrigin: https://app.example\r\n",
            "{\"data\":{}}");
  size_t n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(!fnac_has_header(resp, "Content-Type:"));
  CHECK(fnac_has_header(resp, "Access-Control-Allow-Origin: https://app.example\r\n"));
  CHECK(fnac_has_header(resp, "Vary: Origin\r\n"));
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body,
               "data: {\"message\":{\"ordinal\":1}}\n\n"
               "data: {\"message\":{\"ordinal\":2}}\n\n"
               "data: {\"result\":{\"complete\":true,\"accepts\":true,\"wrote\":[true,true],"
               "\"keys\":[\"rawRequest\",\"data\",\"acceptsStreaming\"],\"signal\":true}}\n\n") == 0);

  /* Not exactly the one media type: the JSON call. */
  static const char *const k_plain_accepts[] = {"", "Accept: text/event-stream, */*\r\n", "Accept: Text/Event-Stream\r\n",
                                                "Accept: application/json\r\n"};
  for (size_t i = 0U; i < sizeof(k_plain_accepts) / sizeof(k_plain_accepts[0]); i++) {
    fnac_post(req, sizeof(req), "streamer", k_plain_accepts[i], "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(fnac_has_header(resp, "Content-Type: application/json"));
    CHECK(strcmp(m7_http_body((const uint8_t *)resp),
                 "{\"result\":{\"complete\":true,\"accepts\":false,\"wrote\":[false,false],"
                 "\"keys\":[\"rawRequest\",\"data\",\"acceptsStreaming\"],\"signal\":true}}") == 0);
  }

  /* The SDK's `decode` and `encode`: an Int64Value wrapper arrives as a number, `undefined` leaves as `null`. */
  fnac_post(req, sizeof(req), "shapes", NULL,
            "{\"data\":{\"n\":{\"@type\":\"type.googleapis.com/google.protobuf.Int64Value\",\"value\":\"42\"},"
            "\"kept\":{\"a\":[1,\"x\",null,true]},\"when\":{\"@type\":\"type.googleapis.com/google.protobuf.UInt64Value\","
            "\"value\":\"7\"}}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp),
               "{\"result\":{\"n\":42,\"kept\":{\"a\":[1,\"x\",null,true]},\"u\":null,\"list\":[null,1],\"when\":7}}") == 0);

  /* A first-generation callable keeps the SDK's v1 context and passes no streaming fields. */
  fnac_post(req, sizeof(req), "v1call", NULL, "{\"data\":{\"x\":1}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"result\":{\"data\":{\"x\":1},\"keys\":[\"rawRequest\"]}}") == 0);

  fnac_stop(&srv, fn_dir);
}

/* Failures on the streaming path are SSE records under the `200` the stream already holds, with the SDK's error shape
 * (`HttpsError.toJSON`: `details` first, then `message` and `status`); a request the SDK refuses before the handler is
 * one such record too. A first-generation callable refuses the stream `Accept` with a JSON `400`. */
static FEMU_TEST_NOINLINE void test_compat_fnac_callable_stream_failures(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[4096], resp[65536], body[65536];
  static const char kSse[] = "Accept: text/event-stream\r\n";

  fnac_post(req, sizeof(req), "failing", kSse, "{\"data\":{\"kind\":\"https\"}}");
  size_t n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U && !fnac_has_header(resp, "Content-Type:"));
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body,
               "data: {\"message\":\"partial\"}\n\n"
               "data: {\"error\":{\"details\":{\"marker\":1},\"message\":\"nope\",\"status\":\"FAILED_PRECONDITION\"}}\n\n") ==
        0);

  fnac_post(req, sizeof(req), "failing", kSse, "{\"data\":{\"kind\":\"plain\"}}");
  n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body, "data: {\"message\":\"partial\"}\n\ndata: {\"error\":{\"message\":\"INTERNAL\",\"status\":\"INTERNAL\"}}\n\n") ==
        0);

  /* The same failure without the stream: the JSON envelope with the HTTP status, `details` first as the SDK writes it. */
  fnac_post(req, sizeof(req), "failing", NULL, "{\"data\":{\"kind\":\"https\"}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 400U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp),
               "{\"error\":{\"details\":{\"marker\":1},\"message\":\"nope\",\"status\":\"FAILED_PRECONDITION\"}}") == 0);

  /* A request the SDK's `isValidRequest` refuses is one SSE record on the stream (status `200`), and the JSON `400`
   * without it. */
  static const char *const k_bad_bodies[] = {"{\"nodata\":1}", "{\"data\":1,\"extra\":2}", "[]"};
  for (size_t i = 0U; i < sizeof(k_bad_bodies) / sizeof(k_bad_bodies[0]); i++) {
    fnac_post(req, sizeof(req), "streamer", kSse, k_bad_bodies[i]);
    n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 200U);
    CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
    CHECK(strcmp(body, "data: {\"error\":{\"message\":\"Bad Request\",\"status\":\"INVALID_ARGUMENT\"}}\n\n") == 0);
    fnac_post(req, sizeof(req), "streamer", NULL, k_bad_bodies[i]);
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 400U);
    CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"error\":{\"message\":\"Bad Request\",\"status\":\"INVALID_ARGUMENT\"}}") ==
          0);
  }

  /* A result `encode` cannot represent is the SDK's `INTERNAL`, on either path. */
  fnac_post(req, sizeof(req), "notJson", kSse, "{\"data\":null}");
  n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body, "data: {\"error\":{\"message\":\"INTERNAL\",\"status\":\"INTERNAL\"}}\n\n") == 0);
  fnac_post(req, sizeof(req), "notJson", NULL, "{\"data\":null}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 500U);
  /* An `@type` the SDK's `decode` does not know is an unhandled error too. */
  fnac_post(req, sizeof(req), "streamer", NULL, "{\"data\":{\"@type\":\"type.googleapis.com/google.protobuf.Struct\"}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 500U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"error\":{\"message\":\"INTERNAL\",\"status\":\"INTERNAL\"}}") == 0);

  /* gcfv1 with the stream `Accept`: the SDK's JSON refusal, never a stream. */
  fnac_post(req, sizeof(req), "v1call", kSse, "{\"data\":{}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 400U);
  CHECK(fnac_has_header(resp, "Content-Type: application/json"));
  CHECK(strcmp(m7_http_body((const uint8_t *)resp),
               "{\"error\":{\"message\":\"Unsupported Accept header 'text/event-stream'\",\"status\":\"INVALID_ARGUMENT\"}}") ==
        0);

  fnac_stop(&srv, fn_dir);
}

/* The proxy forwards a stream as it arrives (reference `forward_stream`: a record reaches the caller before the handler
 * returns), and a caller that goes away aborts the handler's `response.signal` (the dropped runner response). */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_progress_and_abort(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[4096], resp[65536], side[8192], body[65536];
  static const char kRelease[] = "GET /demo-fnac/us-central1/release HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

  /* 1. The first record arrives while the handler still waits; it finishes once released. */
  fnac_post(req, sizeof(req), "held", "Accept: text/event-stream\r\n", "{\"data\":{}}");
  int fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, req, strlen(req));
  bool eof = false;
  size_t n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "{\"step\":\"first\"}", 10000, &eof);
  CHECK(!eof && strstr(resp, "data: {\"message\":{\"step\":\"first\"}}") != NULL);
  CHECK(strstr(resp, "second") == NULL);
  (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
  CHECK(strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL);
  n = fnac_read(&srv, fd, resp, sizeof(resp), n, NULL, 10000, &eof);
  CHECK(eof);
  close(fd);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body,
               "data: {\"message\":{\"step\":\"first\"}}\n\ndata: {\"message\":{\"step\":\"second\"}}\n\n"
               "data: {\"result\":{\"done\":true}}\n\n") == 0);

  /* 2. A caller that reads the first record and leaves aborts the handler's signal. */
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, req, strlen(req));
  n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "{\"step\":\"first\"}", 10000, &eof);
  CHECK(!eof && strstr(resp, "\"first\"") != NULL);
  close(fd);
  bool aborted = false;
  for (int attempt = 0; attempt < 100 && !aborted; attempt++) {
    for (int k = 0; k < 20; k++) (void)femu_server_step(&srv, 1);
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    aborted = strstr(m7_http_body((const uint8_t *)side), "\"aborted\":\"aborted\"") != NULL;
  }
  CHECK(aborted);

  /* 3. A second-generation HTTP function that answers `text/event-stream` to a caller accepting it is forwarded as it
   *    arrives too (reference `StreamResponsePolicy::ProgressiveSse`). */
  static const char kEvents[] =
      "GET /demo-fnac/us-central1/events HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n";
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, kEvents, strlen(kEvents));
  n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: first", 10000, &eof);
  CHECK(!eof && strstr(resp, "data: first\n\n") != NULL && strstr(resp, "second") == NULL);
  CHECK(fnac_has_header(resp, "Content-Type: text/event-stream"));
  (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
  n = fnac_read(&srv, fd, resp, sizeof(resp), n, NULL, 10000, &eof);
  CHECK(eof);
  close(fd);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1 && strcmp(body, "data: first\n\ndata: second\n\n") == 0);

  /* Without an `Accept` that names the stream the same answer is buffered: nothing arrives before it is complete. */
  static const char kEventsPlain[] = "GET /demo-fnac/us-central1/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, kEventsPlain, strlen(kEventsPlain));
  bool released = false;
  for (int attempt = 0; attempt < 200 && !released; attempt++) {
    n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "never", 20, &eof);
    CHECK(n == 0U && !eof);
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    released = strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL;
  }
  CHECK(released);
  n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, NULL, 10000, &eof);
  CHECK(eof);
  close(fd);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1 && strcmp(body, "data: first\n\ndata: second\n\n") == 0);

  fnac_stop(&srv, fn_dir);
}

/* What the runtime itself answers on a streaming request: its App Check refusal is the SDK's one SSE record under
 * `200` with the callable CORS headers and no `Content-Type` (reference `streaming_callable_refusal`), while a
 * first-generation callable keeps the JSON `401`; a streamed answer with a non-identity `Content-Encoding` is a `502`;
 * a stream past its limit or its function's timeout is cut off without the terminating chunk. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_refusals_and_limits(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[4096], body[65536];
  static char resp[12U * 1024U * 1024U];

  fnac_post(req, sizeof(req), "guarded", "Accept: text/event-stream\r\nOrigin: http://127.0.0.1:5173\r\n", "{\"data\":{}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(!fnac_has_header(resp, "Content-Type:"));
  CHECK(fnac_has_header(resp, "Access-Control-Allow-Origin: http://127.0.0.1:5173\r\n"));
  CHECK(fnac_has_header(resp, "Vary: Origin\r\n"));
  CHECK(strcmp(m7_http_body((const uint8_t *)resp),
               "data: {\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}\n\n") == 0);
  fnac_post(req, sizeof(req), "guarded", NULL, "{\"data\":{}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 401U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}") ==
        0);

  /* A non-identity encoding on a streamed event stream is refused before anything is forwarded. */
  static const char kGzip[] = "GET /demo-fnac/us-central1/events?encoding=gzip HTTP/1.1\r\nHost: localhost\r\n"
                              "Accept: text/event-stream\r\nConnection: close\r\n\r\n";
  (void)fnac_exchange(&srv, fport, kGzip, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 502U);
  CHECK(fnac_has_header(resp, "Content-Type: text/plain; charset=utf-8"));
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "refusing a streamed response with a non-identity content encoding") == 0);
  /* `identity` is no encoding, and an answer that is not an event stream keeps its encoding (the HTTP rules). */
  static const char kIdentity[] = "GET /demo-fnac/us-central1/events?encoding=identity HTTP/1.1\r\nHost: localhost\r\n"
                                  "Accept: text/event-stream\r\nConnection: close\r\n\r\n";
  int fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, kIdentity, strlen(kIdentity));
  bool eof = false;
  (void)fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: first", 10000, &eof);
  CHECK(!eof && fnac_status(resp) == 200U && fnac_has_header(resp, "Content-Encoding: identity"));
  close(fd);
  static const char kPlainGzip[] = "GET /demo-fnac/us-central1/events?encoding=gzip&type=text/plain HTTP/1.1\r\n"
                                   "Host: localhost\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n";
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, kPlainGzip, strlen(kPlainGzip));
  (void)fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: first", 10000, &eof);
  CHECK(!eof && fnac_status(resp) == 200U && fnac_has_header(resp, "Content-Encoding: gzip"));
  close(fd);

  /* A streamed event stream stops at 10 MiB; the caller sees the body end without its terminating chunk. */
  static const char kBig[] = "GET /demo-fnac/us-central1/big?mib=11 HTTP/1.1\r\nHost: localhost\r\n"
                             "Accept: text/event-stream\r\nConnection: close\r\n\r\n";
  size_t n = fnac_exchange(&srv, fport, kBig, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  static char big_body[12U * 1024U * 1024U];
  CHECK(fnac_dechunk(resp, n, big_body, sizeof(big_body)) == 0);
  CHECK(strlen(big_body) <= 10U * 1024U * 1024U);
  /* Ten MiB exactly is within the limit. */
  static const char kTen[] = "GET /demo-fnac/us-central1/big?mib=10 HTTP/1.1\r\nHost: localhost\r\n"
                             "Accept: text/event-stream\r\nConnection: close\r\n\r\n";
  n = fnac_exchange(&srv, fport, kTen, resp, sizeof(resp));
  CHECK(fnac_dechunk(resp, n, big_body, sizeof(big_body)) == 1 && strlen(big_body) == 10U * 1024U * 1024U);

  /* A stream whose function overruns its timeout after the headers is cut off; the next call is served. */
  fnac_post(req, sizeof(req), "hang", "Accept: text/event-stream\r\n", "{\"data\":{}}");
  n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 0);
  CHECK(strcmp(body, "data: {\"message\":{\"step\":1}}\n\n") == 0);
  fnac_post(req, sizeof(req), "streamer", "Accept: text/event-stream\r\n", "{\"data\":{}}");
  n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);

  fnac_stop(&srv, fn_dir);
}

/* Which callers count as accepting an event stream for a second-generation HTTP function (reference `http.rs`
 * `accepts_event_stream`): any `Accept` field or list member whose media type is `text/event-stream` (any case) and
 * whose `q`, when it parses as a number, is above zero. */
static FEMU_TEST_NOINLINE void test_compat_fnac_accept_event_stream_rule(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[2048], resp[65536], side[8192];
  static const char kRelease[] = "GET /demo-fnac/us-central1/release HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  static const struct {
    const char *accept;
    bool progressive;
  } k_rows[] = {
      {"Accept: text/event-stream\r\n", true},
      {"Accept: TEXT/EVENT-STREAM\r\n", true},
      {"Accept: text/event-stream; charset=utf-8, */*;q=0.1\r\n", true},
      {"Accept: application/json, text/event-stream\r\n", true},
      {"Accept: application/json\r\nAccept: text/event-stream\r\n", true},
      {"Accept: text/event-stream;q=0.5\r\n", true},
      {"Accept: text/event-stream; Q=1\r\n", true},
      {"Accept: text/event-stream;q=abc\r\n", true},
      {"Accept: text/event-stream;q=0x0\r\n", true},
      {"Accept: text/event-stream;q=nan\r\n", true},
      {"Accept: text/event-stream;q=0\r\n", false},
      {"Accept: text/event-stream;q=0.000\r\n", false},
      {"Accept: text/event-stream; q = -1\r\n", false},
      {"Accept: text/event-stream;q=1e-400\r\n", false},
      {"Accept: text/event-stream;q=-inf\r\n", false},
      {"Accept: text/event-streams\r\n", false},
      {"Accept: application/json\r\n", false},
      {"", false},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    int n = snprintf(req, sizeof(req), "GET /demo-fnac/us-central1/events HTTP/1.1\r\nHost: localhost\r\n%sConnection: close\r\n\r\n",
                     k_rows[i].accept);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    int fd = m7_connect_loopback(fport);
    m7_send_all(&srv, fd, req, (size_t)n);
    bool eof = false;
    size_t got = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: first", 400, &eof);
    if (k_rows[i].progressive) {
      CHECK(strstr(resp, "data: first") != NULL);
    } else {
      CHECK(got == 0U);
    }
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    CHECK(strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL);
    (void)fnac_read(&srv, fd, resp, sizeof(resp), got, NULL, 10000, &eof);
    CHECK(eof && strstr(resp, "data: second") != NULL);
    close(fd);
  }
  fnac_stop(&srv, fn_dir);
}
