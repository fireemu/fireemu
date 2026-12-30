/* Compatibility regressions for Functions callable streaming and App Check's Admin SDK verification and dynamic debug tokens.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_COMPAT_FNAC and in
   test/suites/67-compat-fnac.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_COMPAT_FNAC(X)          \
  X(test_compat_fnac_callable_stream_records)    \
  X(test_compat_fnac_callable_stream_failures)   \
  X(test_compat_fnac_stream_progress_and_abort)  \
  X(test_compat_fnac_stream_refusals_and_limits) \
  X(test_compat_fnac_accept_event_stream_rule)   \
  X(test_compat_fnac_stream_policy_pairwise)     \
  X(test_compat_fnac_stream_head_fields)         \
  X(test_compat_fnac_stream_body_framing)        \
  X(test_compat_fnac_stream_size_edges)          \
  X(test_compat_fnac_stream_request_edges)       \
  X(test_compat_fnac_admin_verify_verdicts)      \
  X(test_compat_fnac_admin_verify_frames)        \
  X(test_compat_fnac_admin_verify_through_runner) \
  X(test_compat_fnac_debug_management_metadata) \
  X(test_compat_fnac_debug_management_input) \
  X(test_compat_fnac_dynamic_tokens_capture_restore) \
  X(test_compat_fnac_dynamic_tokens_follow_snapshots)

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
    "  if (request.data.kind === 'ok') throw new globalThis.FemuHttpsError('ok', 'fine', { marker: 2 });\n"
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
    "export const consumer = callable(async () => ({ ok: true }), { consumeAppCheckToken: true });\n"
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
    "  if (req.query.fixed) res.setHeader('content-length', '27');\n"
    "  if (req.query.timed) { res.write('one'); setTimeout(() => res.write('two'), 250); setTimeout(() => res.end('three'), 500); return; }\n"
    "  res.write('data: first\\n\\n');\n"
    "  gate.sse = () => res.end('data: second\\n\\n');\n"
    "});\n"
    "export const events1 = (req, res) => events(req, res);\n"
    "events1.__femuTrigger = { generation: 1, trigger: { type: 'http', callable: false } };\n"
    "export const big = http((req, res) => {\n"
    "  res.setHeader('content-type', 'text/event-stream');\n"
    "  const chunk = Buffer.alloc(1024 * 1024, 'a');\n"
    "  const total = Number(req.query.mib);\n"
    "  let i = 0;\n"
    "  const pump = () => { while (i < total) { i += 1; if (!res.write(chunk)) { res.once('drain', pump); return; } } res.end(); };\n"
    "  pump();\n"
    "});\n"
    /* Writes the exact bytes of a plan to the runner's socket: `parts` of base64 text or `size` bytes of `fill`, each
       after `waitMs`, then holds the connection open `holdMs` and closes it. The proxy sees an upstream answer no
       `res` method can produce (blank and non-text field values, split framing, exact sizes). */
    "export const raw = http(async (req, res) => {\n"
    "  const sock = res.socket;\n"
    "  const closed = new Promise((resolve) => sock.once('close', resolve));\n"
    "  const write = (buf) => sock.destroyed ? Promise.resolve() :\n"
    "    new Promise((resolve) => { if (sock.write(buf)) resolve(); else { sock.once('drain', resolve); closed.then(resolve); } });\n"
    "  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));\n"
    "  for (const part of req.body.parts) {\n"
    "    if (part.waitMs) await wait(part.waitMs);\n"
    "    if (part.b64 !== undefined) await write(Buffer.from(part.b64, 'base64'));\n"
    "    if (part.size) {\n"
    "      const block = Buffer.alloc(1024 * 1024, part.fill || 'a');\n"
    "      for (let left = part.size; left > 0 && !sock.destroyed; left -= block.length) {\n"
    "        await write(left >= block.length ? block : block.subarray(0, left));\n"
    "      }\n"
    "    }\n"
    "  }\n"
    "  if (req.body.holdMs) await Promise.race([wait(req.body.holdMs), closed]);\n"
    "  sock.end();\n"
    "  await closed;\n"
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

  /* `HttpsError('ok')` is an error envelope with the status `200` (the SDK's `errorCodeMap.ok`, `https.js:32-35`), not
     INTERNAL; on the stream it is the same record after the chunk. */
  fnac_post(req, sizeof(req), "failing", NULL, "{\"data\":{\"kind\":\"ok\"}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp),
               "{\"error\":{\"details\":{\"marker\":2},\"message\":\"fine\",\"status\":\"OK\"}}") == 0);
  fnac_post(req, sizeof(req), "failing", kSse, "{\"data\":{\"kind\":\"ok\"}}");
  n = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1);
  CHECK(strcmp(body,
               "data: {\"message\":\"partial\"}\n\n"
               "data: {\"error\":{\"details\":{\"marker\":2},\"message\":\"fine\",\"status\":\"OK\"}}\n\n") == 0);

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

  static const char *const accepts[] = {"Accept: */*\r\n", "Accept: text/html\r\n", ""};
  for (size_t i = 0; i < 3; ++i) {
    char timed[512];
    snprintf(timed, sizeof timed, "GET /demo-fnac/us-central1/events?timed=1&type=text/html HTTP/1.1\r\nHost: localhost\r\n%sConnection: close\r\n\r\n", accepts[i]);
    fd = m7_connect_loopback(fport);
    m7_send_all(&srv, fd, timed, strlen(timed));
    n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "\r\none\r\n", 10000, &eof);
    CHECK(!eof && strstr(resp, "\r\none\r\n") && !strstr(resp, "three"));
    n = fnac_read(&srv, fd, resp, sizeof(resp), n, NULL, 10000, &eof);
    CHECK(eof && fnac_dechunk(resp, n, body, sizeof(body)) == 1 && strcmp(body, "onetwothree") == 0);
    close(fd);
  }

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
  CHECK(fnac_has_header(resp, "Content-Type: application/json; charset=utf-8\r\n"));
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "{\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}") ==
        0);

  /* Regular tokens reach both unary and streaming consumers. */
  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/appCheck:mintToken", NULL, NULL,
                 "{\"appId\":\"1:1:web:fnac\"}", resp, sizeof(resp)) == 200U);
  static char app_token[4096];
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", app_token, sizeof(app_token)));
  static char with_token[4200];
  snprintf(with_token, sizeof(with_token), "X-Firebase-AppCheck: %s\r\n", app_token);
  fnac_post(req, sizeof(req), "consumer", with_token, "{\"data\":{}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"ok\":true") != NULL);
  snprintf(body, sizeof(body), "%sAccept: text/event-stream\r\n", with_token);
  fnac_post(req, sizeof(req), "consumer", body, "{\"data\":{}}");
  (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
  CHECK(fnac_status(resp) == 200U);
  CHECK(strstr(m7_http_body((const uint8_t *)resp), "\"ok\":true") != NULL);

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
      {"Accept:\r\n", false},
      /* The `q` grammar of Rust's `f64::from_str` at its edges: digits are `0` to `9` only, a fraction may be empty, an
         exponent needs digits and takes one sign. */
      {"Accept: text/event-stream;q=-9\r\n", false},
      {"Accept: text/event-stream;q=/\r\n", true},
      {"Accept: text/event-stream;q=0/\r\n", true},
      {"Accept: text/event-stream;q=0:\r\n", true},
      {"Accept: text/event-stream;q=-0.9\r\n", false},
      {"Accept: text/event-stream;q=0./\r\n", true},
      {"Accept: text/event-stream;q=0.:\r\n", true},
      {"Accept: text/event-stream;q=0.\r\n", false},
      {"Accept: text/event-stream;q=0e9\r\n", false},
      {"Accept: text/event-stream;q=0e/\r\n", true},
      {"Accept: text/event-stream;q=0e:\r\n", true},
      {"Accept: text/event-stream;q=-1e+1\r\n", false},
      {"Accept: text/event-stream;q=0e\r\n", true},
      {"Accept: text/event-stream;q=0e+\r\n", true},
      /* A field that is not text is skipped; visible ASCII and tabs are text. */
      {"Accept: text/event-stream;a=\x80\r\n", false},
      {"Accept: text/event-stream;a=~\r\n", true},
      {"Accept: text/event-stream;a=\tb\r\n", true},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    /* `Accept` comes last, so the field scan must reach the last field. */
    int n = snprintf(req, sizeof(req), "GET /demo-fnac/us-central1/events?fixed=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s\r\n",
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

/* Which exchanges stream, over the pairwise table of kind x generation x `Accept` x method (PICT model
 * `stream_policy.pict`, required rows in `stream_policy.seed.tsv`, the first seven rows here). A second-generation
 * callable streams for exactly `Accept: text/event-stream` and never on its preflight; a first-generation callable
 * refuses that header (the SDK's `Unsupported Accept header`); a second-generation HTTP function streams chunked replies
 * on any method regardless of `Accept`; a first-generation one never does. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_policy_pairwise(void) {
  static const struct {
    bool callable;
    unsigned generation;
    const char *accept; /* NULL: none */
    const char *method;
  } k_rows[] = {
      {true, 2U, "text/event-stream", "POST"},
      {false, 2U, "text/event-stream", "POST"},
      {true, 1U, "text/event-stream", "POST"},
      {true, 2U, "text/event-stream", "OPTIONS"},
      {false, 2U, "text/event-stream;q=0", "POST"},
      {true, 2U, NULL, "POST"},
      {false, 1U, "text/event-stream", "POST"},
      {false, 1U, NULL, "OPTIONS"},
      {true, 2U, "Text/Event-Stream", "POST"},
      {false, 2U, "application/json, text/event-stream", "POST"},
      {true, 1U, "application/json, text/event-stream", "OPTIONS"},
      {false, 1U, "Text/Event-Stream", "OPTIONS"},
      {true, 1U, "text/event-stream;q=0", "OPTIONS"},
  };
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[2048], resp[65536], side[8192];
  static const char kRelease[] = "GET /demo-fnac/us-central1/release HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    char accept[128] = "";
    if (k_rows[i].accept != NULL) snprintf(accept, sizeof(accept), "Accept: %s\r\n", k_rows[i].accept);
    const char *target = k_rows[i].callable ? (k_rows[i].generation == 2U ? "streamer" : "v1call")
                                            : (k_rows[i].generation == 2U ? "events" : "events1");
    static const char k_body[] = "{\"data\":{}}";
    bool post = strcmp(k_rows[i].method, "POST") == 0;
    int n = snprintf(req, sizeof(req),
                     "%s /demo-fnac/us-central1/%s HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:5173\r\n%s"
                     "%sContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                     k_rows[i].method, target, accept, post ? "Content-Type: application/json\r\n" : "",
                     post ? strlen(k_body) : 0U, post ? k_body : "");
    CHECK(n > 0 && (size_t)n < sizeof(req));
    bool sse_exact = k_rows[i].accept != NULL && strcmp(k_rows[i].accept, "text/event-stream") == 0;
    if (k_rows[i].callable) {
      size_t rlen = fnac_exchange(&srv, fport, req, resp, sizeof(resp));
      const char *body = m7_http_body((const uint8_t *)resp);
      if (fnac_dechunk(resp, rlen, side, sizeof(side)) == 1) body = side;
      if (!post) {
        CHECK(fnac_status(resp) == 204U); /* The preflight never streams */
      } else if (k_rows[i].generation == 1U && sse_exact) {
        CHECK(fnac_status(resp) == 400U && strstr(body, "Unsupported Accept header 'text/event-stream'") != NULL);
      } else if (k_rows[i].generation == 2U && sse_exact) {
        static const char k_first[] = "data: {\"message\":{\"ordinal\":1}}\n\n";
        CHECK(fnac_status(resp) == 200U && strncmp(body, k_first, sizeof(k_first) - 1U) == 0);
      } else {
        CHECK(fnac_status(resp) == 200U && strncmp(body, "{\"result\":", 10U) == 0);
      }
      continue;
    }
    bool progressive = k_rows[i].generation == 2U;
    int fd = m7_connect_loopback(fport);
    m7_send_all(&srv, fd, req, (size_t)n);
    bool eof = false;
    size_t got = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: first", 400, &eof);
    if (progressive) {
      CHECK(strstr(resp, "data: first") != NULL);
    } else {
      CHECK(got == 0U);
    }
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    CHECK(strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL);
    (void)fnac_read(&srv, fd, resp, sizeof(resp), got, NULL, 10000, &eof);
    CHECK(eof && fnac_status(resp) == 200U && strstr(resp, "data: second") != NULL);
    close(fd);
  }
  fnac_stop(&srv, fn_dir);
}

/* --- The relay over exact upstream bytes (the `raw` fixture) --- */

/* Appends one plan part to `plan` (a JSON array being built): `bytes` as base64 after `wait_ms`. */
static void fnac_plan_bytes(char *plan, size_t cap, const char *bytes, size_t len, int wait_ms) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, len * 2U + 64U));
  femu_slice_t b64 = femu_slice_from_cstr("");
  CHECK(femu_base64_std_encode(femu_slice_from_bytes((const uint8_t *)bytes, len), &arena, &b64) == FEMU_CRYPTO_OK);
  size_t used = strlen(plan);
  int n = snprintf(plan + used, cap - used, "%s{\"waitMs\":%d,\"b64\":\"%.*s\"}", used > 0U ? "," : "", wait_ms,
                   (int)b64.len, (const char *)b64.ptr);
  CHECK(n > 0 && (size_t)n < cap - used);
  femu_arena_destroy(&arena);
}

/* Appends `size` filler bytes to `plan`. */
static void fnac_plan_fill(char *plan, size_t cap, size_t size) {
  size_t used = strlen(plan);
  int n = snprintf(plan + used, cap - used, "%s{\"size\":%zu}", used > 0U ? "," : "", size);
  CHECK(n > 0 && (size_t)n < cap - used);
}

/* Opens a call of the `raw` fixture with `accept` (a full header line or "") that plays `plan` and holds the upstream
 * connection `hold_ms` before closing it. Returns the client's socket. */
static int fnac_raw_open(femu_server_t *srv, const char *accept, const char *plan, int hold_ms) {
  static char body[8192], req[10240];
  int n = snprintf(body, sizeof(body), "{\"parts\":[%s],\"holdMs\":%d}", plan, hold_ms);
  CHECK(n > 0 && (size_t)n < sizeof(body));
  fnac_post(req, sizeof(req), "raw", accept, body);
  int fd = m7_connect_loopback(srv->bound_functions_port);
  m7_send_all(srv, fd, req, strlen(req));
  return fd;
}

/* Reads until EOF or `max_ms`, keeping the first `cap - 1` bytes in `buf` and counting all of them. */
static size_t fnac_drain(femu_server_t *srv, int fd, char *buf, size_t cap, int max_ms, bool *out_eof) {
  static char sink[1U << 20U];
  uint64_t deadline = fnac_mono_ms() + (uint64_t)max_ms;
  size_t total = 0U;
  bool eof = false;
  buf[0] = '\0';
  while (!eof && fnac_mono_ms() < deadline) {
    (void)femu_server_step(srv, 1);
    for (;;) {
      ssize_t r = read(fd, sink, sizeof(sink));
      if (r > 0) {
        if (total + 1U < cap) {
          size_t keep = (size_t)r < cap - 1U - total ? (size_t)r : cap - 1U - total;
          memcpy(buf + total, sink, keep);
          buf[total + keep] = '\0';
        }
        total += (size_t)r;
        continue;
      }
      if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) eof = true;
      break;
    }
  }
  *out_eof = eof;
  return total;
}

/* How the proxy reads the head of a streamed answer (reference `forward_stream_body`: the first `Content-Type`,
 * renderable as text, decides the event stream's checks; every `Content-Encoding` must be `identity`; values are taken
 * without surrounding blanks, as `HeaderValue::to_str` renders them). A gzip-encoded event stream is refused with `502`;
 * anything else is relayed as it came. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_head_fields(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  static char plan[4096], resp[65536];
  static const struct {
    const char *fields;
    unsigned status;
  } k_rows[] = {
      /* An empty first `Content-Type` is the one that counts, and it is no event stream. */
      {"Content-Type:\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\n", 200U},
      /* A value of blanks only is empty. */
      {"Content-Type: \t \r\nContent-Encoding: gzip\r\n", 200U},
      /* Trailing blanks are not part of the value: `identity` is no encoding. */
      {"Content-Type: text/event-stream\r\nContent-Encoding: identity \t\r\n", 200U},
      {"Content-Type:text/event-stream\r\nContent-Encoding:gzip\r\n", 502U},
      {"content-type: text/event-stream \r\ncontent-encoding: gzip\r\n", 502U},
      /* A `Content-Type` that is not text is no event stream; visible ASCII and tabs are text. */
      {"Content-Type: text/event-stream;a=\x80\r\nContent-Encoding: gzip\r\n", 200U},
      {"Content-Type: text/event-stream;a=\x7f\r\nContent-Encoding: gzip\r\n", 200U},
      {"Content-Type: text/event-stream;a=\x1f\r\nContent-Encoding: gzip\r\n", 200U},
      {"Content-Type: text/event-stream;a=~\r\nContent-Encoding: gzip\r\n", 502U},
      {"Content-Type: text/event-stream;a=\tb\r\nContent-Encoding: gzip\r\n", 502U},
      {"Content-Type: text/event-stream;a= \r\nContent-Encoding: gzip\r\n", 502U},
      /* A `Content-Encoding` that is not text counts as an encoding. */
      {"Content-Type: text/event-stream\r\nContent-Encoding: identity\x80\r\n", 502U},
      /* A field whose name only starts like `Content-Type` is another field. */
      {"Content-Typex: text/event-stream\r\nContent-Encoding: gzip\r\n", 200U},
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    char head[512];
    int hn = snprintf(head, sizeof(head), "HTTP/1.1 200 OK\r\n%sConnection: close\r\n\r\ndata: x\n\n", k_rows[i].fields);
    CHECK(hn > 0 && (size_t)hn < sizeof(head));
    plan[0] = '\0';
    fnac_plan_bytes(plan, sizeof(plan), head, (size_t)hn, 0);
    int fd = fnac_raw_open(&srv, "Accept: text/event-stream\r\n", plan, 0);
    bool eof = false;
    (void)fnac_drain(&srv, fd, resp, sizeof(resp), 10000, &eof);
    close(fd);
    CHECK(eof);
    CHECK(fnac_status(resp) == k_rows[i].status);
    if (k_rows[i].status == 200U) CHECK(strcmp(m7_http_body((const uint8_t *)resp), "data: x\n\n") == 0);
  }
  fnac_stop(&srv, fn_dir);
}

/* How a streamed body ends (reference `forward_stream_body`): a `Content-Length` body is complete at its length even
 * while the runner holds the connection, and its last byte arrives even when it comes alone; a close-delimited body
 * forwards every byte as it comes; broken chunked framing ends the call before anything of it is forwarded; a chunk
 * split anywhere, even between its CR and LF, is forwarded whole; a chunk that is still arriving counts toward the
 * limit only with the bytes that arrived. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_body_framing(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  static char plan[8192], resp[65536], body[65536];
  static const char kSse[] = "Accept: text/event-stream\r\n";
  bool eof = false;

  /* 1. `Content-Length: 10`, the tenth byte alone 300 ms later, the runner holding on for 4 s. */
  static const char kLengthHead[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 10\r\n\r\ndata: a\n\n";
  plan[0] = '\0';
  fnac_plan_bytes(plan, sizeof(plan), kLengthHead, sizeof(kLengthHead) - 1U, 0);
  fnac_plan_bytes(plan, sizeof(plan), "X", 1U, 300);
  int fd = fnac_raw_open(&srv, kSse, plan, 4000);
  (void)fnac_drain(&srv, fd, resp, sizeof(resp), 2500, &eof);
  close(fd);
  CHECK(eof);
  CHECK(strcmp(m7_http_body((const uint8_t *)resp), "data: a\n\nX") == 0);

  /* 2. Close-delimited: one byte alone reaches the caller before the runner ends. */
  static const char kCloseHead[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: a\n\n";
  plan[0] = '\0';
  fnac_plan_bytes(plan, sizeof(plan), kCloseHead, sizeof(kCloseHead) - 1U, 0);
  fnac_plan_bytes(plan, sizeof(plan), "Z", 1U, 300);
  fd = fnac_raw_open(&srv, kSse, plan, 1200);
  size_t n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "data: a\n\nZ", 1000, &eof);
  CHECK(!eof && strstr(resp, "data: a\n\nZ") != NULL);
  n = fnac_read(&srv, fd, resp, sizeof(resp), n, NULL, 10000, &eof);
  close(fd);
  CHECK(eof);

  /* 3. Broken chunk framing: nothing of the answer reaches the caller, and the call ends at once. */
  static const char kChunkHead[] =
      "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
  plan[0] = '\0';
  fnac_plan_bytes(plan, sizeof(plan), kChunkHead, sizeof(kChunkHead) - 1U, 0);
  fnac_plan_bytes(plan, sizeof(plan), "zz\r\n", 4U, 100);
  fd = fnac_raw_open(&srv, kSse, plan, 4000);
  (void)fnac_drain(&srv, fd, resp, sizeof(resp), 2500, &eof);
  close(fd);
  CHECK(eof);
  CHECK(strstr(resp, "zz") == NULL);

  /* 4. A chunk split between its CR and its LF, then the last chunk: forwarded whole. */
  plan[0] = '\0';
  fnac_plan_bytes(plan, sizeof(plan), kChunkHead, sizeof(kChunkHead) - 1U, 0);
  fnac_plan_bytes(plan, sizeof(plan), "5\r\nhello\r", 9U, 100);
  fnac_plan_bytes(plan, sizeof(plan), "\n0\r\n\r\n", 6U, 300);
  fd = fnac_raw_open(&srv, kSse, plan, 4000);
  n = fnac_drain(&srv, fd, resp, sizeof(resp), 2500, &eof);
  close(fd);
  CHECK(eof);
  CHECK(fnac_dechunk(resp, n, body, sizeof(body)) == 1 && strcmp(body, "hello") == 0);

  /* 5. A chunk declared one byte over the 10 MiB limit counts only its arrived bytes: 1 KiB of it is forwarded and the
   *    call stays open; exactly 10 MiB of it is still within the limit. */
  static const char kOverChunk[] = "a00001\r\n";
  static const size_t k_partials[] = {1024U, 10U * 1024U * 1024U};
  for (size_t i = 0U; i < 2U; i++) {
    plan[0] = '\0';
    fnac_plan_bytes(plan, sizeof(plan), kChunkHead, sizeof(kChunkHead) - 1U, 0);
    fnac_plan_bytes(plan, sizeof(plan), kOverChunk, sizeof(kOverChunk) - 1U, 0);
    fnac_plan_fill(plan, sizeof(plan), k_partials[i]);
    fd = fnac_raw_open(&srv, kSse, plan, 2000);
    size_t want = (sizeof(kChunkHead) - 1U) + (sizeof(kOverChunk) - 1U) + k_partials[i];
    size_t got = 0U;
    eof = false;
    uint64_t deadline = fnac_mono_ms() + 3000U;
    while (got < want && !eof && fnac_mono_ms() < deadline) got += fnac_drain(&srv, fd, resp, sizeof(resp), 50, &eof);
    CHECK(got >= want && !eof);
    got += fnac_drain(&srv, fd, resp, sizeof(resp), 600, &eof);
    CHECK(!eof);
    /* The runner gives up with the chunk incomplete: the caller's body ends without its terminating chunk. */
    (void)fnac_drain(&srv, fd, resp, sizeof(resp), 10000, &eof);
    CHECK(eof);
    close(fd);
  }
  /* Without Accept, a request-side FIN must still allow a delayed response, including its last chunk. */
  femu_profile_set(&srv.services.profile, FEMU_PROFILE_STRICT);
  static const char length[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
  static const char plain[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
  static const char encoded[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\n"
                                "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
  for (int chunked = 0; chunked <= 1; chunked++) {
    plan[0] = '\0';
    if (chunked) {
      fnac_plan_bytes(plan, sizeof(plan), plain, strlen(plain) - 5U, 150);
      fnac_plan_bytes(plan, sizeof(plan), "0\r\n\r\n", 5U, 150);
    } else {
      fnac_plan_bytes(plan, sizeof(plan), length, strlen(length), 150);
    }
    fd = fnac_raw_open(&srv, NULL, plan, 0);
    CHECK(shutdown(fd, SHUT_WR) == 0);
    n = fnac_drain(&srv, fd, resp, sizeof(resp), 5000, &eof);
    close(fd);
    CHECK(fnac_status(resp) == 200U);
    CHECK(chunked ? (fnac_dechunk(resp, n, body, sizeof(body)) == 1 && strcmp(body, "ok") == 0)
                  : strcmp(m7_http_body((const uint8_t *)resp), "ok") == 0);
  }

  /* Both segmentations must preserve the exact status line, headers and wire body. */
  for (int gzip = 0; gzip <= 1; gzip++) {
    const char *wire = gzip ? encoded : plain;
    for (int split = 0; split <= 1; split++) {
      plan[0] = '\0';
      fnac_plan_bytes(plan, sizeof(plan), wire, strlen(wire) - (split ? 5U : 0U), 0);
      if (split) fnac_plan_bytes(plan, sizeof(plan), "0\r\n\r\n", 5U, 150);
      fd = fnac_raw_open(&srv, NULL, plan, 0);
      n = fnac_drain(&srv, fd, resp, sizeof(resp), 5000, &eof);
      close(fd);
      CHECK(n == strlen(wire) && memcmp(resp, wire, n) == 0);
    }
  }
  fnac_stop(&srv, fn_dir);
}

/* The size edges of a streamed answer: an event stream stops at 10 MiB (reference `MAX_STREAMING_FUNCTION_RESPONSE_
 * BYTES`, here a close-delimited body one byte over); any other streamed answer is held to the proxy's 64 MiB, counted
 * over the whole answer, head included. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_size_edges(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  static char plan[4096], resp[4096];
  static const char kSse[] = "Accept: text/event-stream\r\n";
  bool eof = false;

  static const char kSseHead[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
  static const size_t k_sse_sizes[] = {10U * 1024U * 1024U, 10U * 1024U * 1024U + 1U};
  for (size_t i = 0U; i < 2U; i++) {
    plan[0] = '\0';
    fnac_plan_bytes(plan, sizeof(plan), kSseHead, sizeof(kSseHead) - 1U, 0);
    fnac_plan_fill(plan, sizeof(plan), k_sse_sizes[i]);
    int fd = fnac_raw_open(&srv, kSse, plan, 0);
    size_t got = fnac_drain(&srv, fd, resp, sizeof(resp), 20000, &eof);
    close(fd);
    CHECK(eof);
    size_t full = sizeof(kSseHead) - 1U + k_sse_sizes[i];
    if (i == 0U) {
      CHECK(got == full);
    } else {
      CHECK(got < full);
    }
  }

  static const char kPlainHead[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
  const size_t limit = (size_t)FEMU_FN_MAX_RESPONSE_BYTES;
  for (size_t extra = 0U; extra < 2U; extra++) {
    plan[0] = '\0';
    fnac_plan_bytes(plan, sizeof(plan), kPlainHead, sizeof(kPlainHead) - 1U, 0);
    fnac_plan_fill(plan, sizeof(plan), limit - (sizeof(kPlainHead) - 1U) + extra);
    int fd = fnac_raw_open(&srv, kSse, plan, 0);
    size_t got = fnac_drain(&srv, fd, resp, sizeof(resp), 30000, &eof);
    close(fd);
    CHECK(eof);
    if (extra == 0U) {
      CHECK(got == limit);
    } else {
      CHECK(got < limit + 1U);
    }
  }
  fnac_stop(&srv, fn_dir);
}

/* Request-side edges: `Accept` as the last field of a callable or HTTP call still decides the stream; the callable
 * refusal's CORS origin is echoed only when it is not empty, fits the 256 bytes the proxy keeps, and has no control
 * bytes (the runtime's `with_local_cors` check); a caller that half-closes its side ends a stream (the reference's `ClientGone`) but not a buffered call. */
static FEMU_TEST_NOINLINE void test_compat_fnac_stream_request_edges(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_start(&srv, fn_dir, sizeof(fn_dir))) return;
  const uint16_t fport = srv.bound_functions_port;
  static char req[8192], resp[65536], body[65536], side[8192];
  static const char kRelease[] = "GET /demo-fnac/us-central1/release HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  bool eof = false;

  /* The runner answers SSE for that header either way; what the proxy decides is whether the first record is relayed
     before the handler returns. */
  static const char kLastAccept[] = "POST /demo-fnac/us-central1/held HTTP/1.1\r\nHost: localhost\r\n"
                                    "Content-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n"
                                    "Accept: text/event-stream\r\n\r\n{\"data\":{}}";
  int fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, kLastAccept, strlen(kLastAccept));
  size_t n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "{\"step\":\"first\"}", 10000, &eof);
  CHECK(!eof && strstr(resp, "{\"step\":\"first\"}") != NULL);
  (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
  CHECK(strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL);
  n = fnac_read(&srv, fd, resp, sizeof(resp), n, NULL, 10000, &eof);
  close(fd);
  CHECK(eof && fnac_dechunk(resp, n, body, sizeof(body)) == 1);

  /* Origins of the refusal. */
  static char origin[1100];
  static const struct {
    size_t len;
    char fill;
    const char *tail;
    bool echoed;
  } k_origins[] = {
      /* The origin set is kept up to 256 bytes (`joined_origin`); a longer one is echoed as none. */
      {0U, 'x', "x", true},          {255U, 'o', "x", true},        {256U, 'o', "x", false},
      /* A tab is the one control byte the request parser lets into a field value (inside it; edges are trimmed). */
      {0U, 'x', "a\tb", false},      {0U, 'x', "a~b", true},
  };
  for (size_t i = 0U; i < sizeof(k_origins) / sizeof(k_origins[0]); i++) {
    memset(origin, k_origins[i].fill, k_origins[i].len);
    snprintf(origin + k_origins[i].len, sizeof(origin) - k_origins[i].len, "%s", k_origins[i].tail);
    snprintf(body, sizeof(body), "Origin: %s\r\n", origin);
    fnac_post(req, sizeof(req), "guarded", body, "{\"data\":{}}");
    (void)fnac_exchange(&srv, fport, req, resp, sizeof(resp));
    CHECK(fnac_status(resp) == 401U);
    CHECK(fnac_has_header(resp, "Access-Control-Allow-Origin:") == k_origins[i].echoed);
  }

  /* A half-closed caller of a stream: the handler's signal aborts. */
  fnac_post(req, sizeof(req), "held", "Accept: text/event-stream\r\n", "{\"data\":{}}");
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, req, strlen(req));
  n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, "{\"step\":\"first\"}", 10000, &eof);
  CHECK(!eof && strstr(resp, "\"first\"") != NULL);
  CHECK(shutdown(fd, SHUT_WR) == 0);
  bool aborted = false;
  for (int attempt = 0; attempt < 100 && !aborted; attempt++) {
    for (int k = 0; k < 20; k++) (void)femu_server_step(&srv, 1);
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    aborted = strstr(m7_http_body((const uint8_t *)side), "\"aborted\":\"aborted\"") != NULL;
  }
  CHECK(aborted);
  close(fd);

  /* A half-closed caller of a buffered call still gets its answer. */
  fnac_post(req, sizeof(req), "held", NULL, "{\"data\":{}}");
  fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, req, strlen(req));
  CHECK(shutdown(fd, SHUT_WR) == 0);
  for (int k = 0; k < 200; k++) (void)femu_server_step(&srv, 1);
  bool released = false;
  for (int attempt = 0; attempt < 200 && !released; attempt++) {
    (void)femu_server_step(&srv, 1);
    (void)fnac_exchange(&srv, fport, kRelease, side, sizeof(side));
    released = strstr(m7_http_body((const uint8_t *)side), "\"released\":true") != NULL;
  }
  CHECK(released);
  n = fnac_read(&srv, fd, resp, sizeof(resp), 0U, NULL, 10000, &eof);
  close(fd);
  CHECK(fnac_status(resp) == 200U);
  CHECK(strstr(resp, "{\"result\":{\"done\":true}}") != NULL);
  fnac_stop(&srv, fn_dir);
}

/* --- App Check: the daemon's answer to an Admin SDK verification (reference `admin_app_check.rs` and `admin.rs`) --- */

/* Answers one frame as the runner of `demo-ac` at `now_s`; the reply (NUL-terminated, in the arena) or NULL when the
 * frame is not answered. */
static const char *fnac_admin_reply(femu_appcheck_t *ac, femu_arena_t *arena, const char *frame_json, int64_t now_s) {
  femu_json_val_t frame;
  CHECK(femu_json_parse(femu_slice_from_cstr(frame_json), arena, &frame) == FEMU_JSON_OK);
  femu_slice_t reply;
  if (!femu_appcheck_answer_admin_frame(ac, femu_slice_from_cstr("demo-ac"), &frame,
                                        femu_i128_from_sec_nanos(now_s, 0U), arena, &reply)) {
    return NULL;
  }
  char *text = (char *)femu_arena_alloc(arena, reply.len + 1U);
  CHECK(text != NULL);
  memcpy(text, reply.ptr, reply.len);
  text[reply.len] = '\0';
  return text;
}

/* The verdict on `token` asked about `project`: "ok" or the wire reason. */
static const char *fnac_admin_verdict(femu_appcheck_t *ac, femu_arena_t *arena, const char *project, femu_slice_t token,
                                      int64_t now_s) {
  size_t cap = token.len + strlen(project) + 128U;
  char *frame = (char *)femu_arena_alloc(arena, cap);
  CHECK(frame != NULL);
  int n = snprintf(frame, cap, "{\"type\":\"appCheck:verify\",\"requestId\":\"admin-1\",\"projectId\":\"%s\",\"token\":\"%.*s\"}",
                   project, (int)token.len, (const char *)token.ptr);
  CHECK(n > 0 && (size_t)n < cap);
  const char *reply = fnac_admin_reply(ac, arena, frame, now_s);
  CHECK(reply != NULL);
  if (strcmp(reply, "{\"ok\":true,\"requestId\":\"admin-1\",\"type\":\"appCheck:verdict\"}") == 0) return "ok";
  static const char k_prefix[] = "{\"ok\":false,\"reason\":\"";
  static const char k_suffix[] = "\",\"requestId\":\"admin-1\",\"type\":\"appCheck:verdict\"}";
  size_t len = strlen(reply);
  CHECK(len > sizeof(k_prefix) - 1U + sizeof(k_suffix) - 1U);
  CHECK(memcmp(reply, k_prefix, sizeof(k_prefix) - 1U) == 0);
  CHECK(strcmp(reply + len - (sizeof(k_suffix) - 1U), k_suffix) == 0);
  char *reason = (char *)femu_arena_alloc(arena, len);
  CHECK(reason != NULL);
  size_t rlen = len - (sizeof(k_prefix) - 1U) - (sizeof(k_suffix) - 1U);
  memcpy(reason, reply + sizeof(k_prefix) - 1U, rlen);
  reason[rlen] = '\0';
  return reason;
}

static size_t fnac_count(femu_slice_t text, const char *needle) {
  size_t n = strlen(needle), count = 0U;
  for (size_t i = 0U; i + n <= text.len; i++) {
    if (memcmp(text.ptr + i, needle, n) == 0) count++;
  }
  return count;
}

static size_t fnac_verify_observations(femu_appcheck_t *ac, femu_arena_t *arena, const char *project) {
  femu_slice_t obs;
  CHECK(femu_appcheck_observations_json(ac, femu_slice_from_cstr("default"), femu_slice_from_cstr(project), arena, &obs));
  return fnac_count(obs, "\"operation\":\"verifyToken\"");
}

static FEMU_TEST_NOINLINE void test_compat_fnac_admin_verify_verdicts(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  char err[256];
  femu_appcheck_t *ac = femu_appcheck_create();
  CHECK(ac != NULL);

  /* Without App Check served there is no verifier: unavailable, never an acceptance. */
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", femu_slice_from_cstr("a.b.c"), AC_NOW_S), "unavailable") == 0);
  CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), err, sizeof(err)));

  femu_slice_t token = ac_exchange(ac, &arena, "demo-ac", AC_APP);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", token, AC_NOW_S), "ok") == 0);
  CHECK(fnac_verify_observations(ac, &arena, "demo-ac") == 1U);
  femu_slice_t obs;
  CHECK(femu_appcheck_observations_json(ac, femu_slice_from_cstr("default"), femu_slice_from_cstr("demo-ac"), &arena, &obs));
  CHECK(ac_body_has(obs, "{\"service\":\"functions\",\"transport\":\"http\",\"operation\":\"verifyToken\",\"mode\":\"unenforced\","
                         "\"category\":\"valid\",\"reason\":null,\"appId\":\"" AC_APP "\""));
  CHECK(ac_body_has(obs, "{\"service\":\"functions\",\"appId\":\"" AC_APP "\",\"function\":\"verifyToken\",\"category\":\"valid\","
                         "\"outcome\":\"admitted\",\"count\":1}"));
  /* The observation carries no token. */
  CHECK(!ac_body_has(obs, "eyJ"));

  /* A token asked about another project: a key this daemon does not hold, and nothing of that project is read or
   * recorded. */
  femu_slice_t other = ac_exchange(ac, &arena, "demo-other", "1:222:web:other");
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-other", other, AC_NOW_S), "no-matching-kid") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-other", token, AC_NOW_S), "no-matching-kid") == 0);
  CHECK(fnac_verify_observations(ac, &arena, "demo-other") == 0U);
  /* Another project's token asked about this one fails its claims. */
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", other, AC_NOW_S), "claims") == 0);

  /* Each failure maps to the reason the runner turns into the SDK's error. */
  femu_slice_t seg[3];
  ac_split(token, seg);
  femu_slice_t tampered = ac_join(&arena, seg[0], seg[1], ac_b64(&arena, "not a signature"));
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", tampered, AC_NOW_S), "invalid-signature") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", token, AC_NOW_S + 3600), "token-expired") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", token, AC_NOW_S + 3599), "ok") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", femu_slice_from_cstr("a.b"), AC_NOW_S), "malformed") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", femu_slice_from_cstr(""), AC_NOW_S), "malformed") == 0);
  femu_slice_t hs = ac_join(&arena, ac_b64(&arena, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}"), seg[1], seg[2]);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", hs, AC_NOW_S), "malformed") == 0);
  femu_slice_t kid = ac_join(&arena, ac_b64(&arena, "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"elsewhere\"}"), seg[1], seg[2]);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", kid, AC_NOW_S), "no-matching-kid") == 0);

  char epoch[33];
  CHECK(femu_appcheck_project_epoch_text(ac, femu_slice_from_cstr("demo-ac"), epoch));
  static const char k_aud[] = "[\"projects/1234567890\",\"projects/demo-ac\"]";
  static const char k_iss[] = "https://firebaseappcheck.googleapis.com/1234567890";
  /* `D3`: a token issued after the clock verifies for the Admin SDK, while the callable boundary refuses it. */
  femu_slice_t future = ac_forge(ac, &arena, k_iss, k_aud, AC_APP, epoch, AC_NOW_S + 60, AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", future, AC_NOW_S), "ok") == 0);
  CHECK(ac_verify(ac, &arena, future, "demo-ac", AC_NOW_S) == FEMU_APPCHECK_FAIL_NOT_YET_VALID);
  /* `D2`: an unregistered or disabled app is refused. */
  femu_slice_t unknown = ac_forge(ac, &arena, k_iss, k_aud, "1:1234567890:web:nobody", epoch, AC_NOW_S, AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", unknown, AC_NOW_S), "unknown-app") == 0);
  femu_slice_t disabled = ac_forge(ac, &arena, k_iss, k_aud, "1:1234567890:web:off", epoch, AC_NOW_S, AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", disabled, AC_NOW_S), "unknown-app") == 0);
  femu_slice_t issuer = ac_forge(ac, &arena, "https://elsewhere.example/1234567890", k_aud, AC_APP, epoch, AC_NOW_S,
                                 AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", issuer, AC_NOW_S), "claims") == 0);
  femu_slice_t audience = ac_forge(ac, &arena, k_iss, "[\"projects/1234567890\"]", AC_APP, epoch, AC_NOW_S, AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", audience, AC_NOW_S), "claims") == 0);
  femu_slice_t stale = ac_forge(ac, &arena, k_iss, k_aud, AC_APP, "00000000000000000000000000000000", AC_NOW_S, AC_NOW_S + 3600);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", stale, AC_NOW_S), "no-matching-kid") == 0);

  /* A reset replaces the epoch: the token verified before it no longer does. */
  femu_appcheck_rotate_epochs(ac);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", token, AC_NOW_S), "no-matching-kid") == 0);
  CHECK(strcmp(fnac_admin_verdict(ac, &arena, "demo-ac", ac_exchange(ac, &arena, "demo-ac", AC_APP), AC_NOW_S), "ok") == 0);

  /* Every reason a failure can have. */
  CHECK(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_NONE) == NULL);
  CHECK(strcmp(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_UNSUPPORTED_ALGORITHM), "malformed") == 0);
  CHECK(strcmp(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_UNKNOWN_KEY_ID), "no-matching-kid") == 0);
  CHECK(strcmp(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_WRONG_PROJECT), "claims") == 0);
  CHECK(strcmp(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_APP_DISABLED), "unknown-app") == 0);
  CHECK(strcmp(femu_appcheck_admin_rejection(FEMU_APPCHECK_FAIL_NOT_YET_VALID), "not-yet-valid") == 0);

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_compat_fnac_admin_verify_frames(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  char err[256];
  femu_appcheck_t *ac = femu_appcheck_create();
  CHECK(ac != NULL);
  CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), err, sizeof(err)));
  const char *reply;

  /* A frame without a usable request ID is not answered: the runner's own deadline fails that call. */
  static const char *const k_unanswered[] = {
      "{}",
      "[]",
      "\"appCheck:verify\"",
      "{\"requestId\":\"\",\"projectId\":\"demo-ac\",\"token\":\"t\"}",
      "{\"requestId\":5,\"projectId\":\"demo-ac\",\"token\":\"t\"}",
      "{\"requestId\":null,\"projectId\":\"demo-ac\",\"token\":\"t\"}",
  };
  for (size_t i = 0U; i < sizeof(k_unanswered) / sizeof(k_unanswered[0]); i++) {
    CHECK(fnac_admin_reply(ac, &arena, k_unanswered[i], AC_NOW_S) == NULL);
  }
  /* The request ID is at most 128 bytes. */
  static char frame[20000];
  char id[160];
  memset(id, 'i', sizeof(id));
  id[129] = '\0';
  snprintf(frame, sizeof(frame), "{\"requestId\":\"%s\",\"projectId\":\"demo-ac\",\"token\":\"t\"}", id);
  CHECK(fnac_admin_reply(ac, &arena, frame, AC_NOW_S) == NULL);
  id[128] = '\0';
  snprintf(frame, sizeof(frame), "{\"requestId\":\"%s\",\"projectId\":\"demo-ac\",\"token\":\"t\"}", id);
  reply = fnac_admin_reply(ac, &arena, frame, AC_NOW_S);
  CHECK(reply != NULL && strstr(reply, id) != NULL && strstr(reply, "\"reason\":\"malformed\"") != NULL);

  /* A usable request ID with an unusable rest is answered malformed, without asking the verifier (nothing observed). */
  static const char *const k_malformed[] = {
      "{\"requestId\":\"r2\",\"projectId\":\"demo-ac\"}",
      "{\"requestId\":\"r3\",\"projectId\":7,\"token\":\"t\"}",
      "{\"requestId\":\"r5\",\"projectId\":\"\",\"token\":\"t\"}",
      "{\"requestId\":\"r7\",\"token\":\"t\"}",
      "{\"requestId\":\"r8\",\"projectId\":\"demo-ac\",\"token\":null}",
  };
  size_t before = fnac_verify_observations(ac, &arena, "demo-ac");
  for (size_t i = 0U; i < sizeof(k_malformed) / sizeof(k_malformed[0]); i++) {
    reply = fnac_admin_reply(ac, &arena, k_malformed[i], AC_NOW_S);
    CHECK(reply != NULL && strstr(reply, "{\"ok\":false,\"reason\":\"malformed\",\"requestId\":\"r") == reply);
  }
  /* The project ID is at most 256 bytes (and the runner's project is the only one ever read). */
  char project[300];
  memset(project, 'p', sizeof(project));
  project[257] = '\0';
  snprintf(frame, sizeof(frame), "{\"requestId\":\"r6\",\"projectId\":\"%s\",\"token\":\"t\"}", project);
  CHECK(strcmp(fnac_admin_reply(ac, &arena, frame, AC_NOW_S),
               "{\"ok\":false,\"reason\":\"malformed\",\"requestId\":\"r6\",\"type\":\"appCheck:verdict\"}") == 0);
  project[256] = '\0';
  snprintf(frame, sizeof(frame), "{\"requestId\":\"r6\",\"projectId\":\"%s\",\"token\":\"t\"}", project);
  CHECK(strcmp(fnac_admin_reply(ac, &arena, frame, AC_NOW_S),
               "{\"ok\":false,\"reason\":\"no-matching-kid\",\"requestId\":\"r6\",\"type\":\"appCheck:verdict\"}") == 0);
  CHECK(fnac_verify_observations(ac, &arena, "demo-ac") == before);
  /* The token is at most 16 KiB: one byte more is refused before the verifier, exactly 16 KiB reaches it. */
  int head = snprintf(frame, sizeof(frame), "{\"requestId\":\"r4\",\"projectId\":\"demo-ac\",\"token\":\"");
  CHECK(head > 0);
  memset(frame + head, 'x', FEMU_APPCHECK_MAX_TOKEN_BYTES + 1U);
  snprintf(frame + head + FEMU_APPCHECK_MAX_TOKEN_BYTES + 1U, 8U, "\"}");
  CHECK(strstr(fnac_admin_reply(ac, &arena, frame, AC_NOW_S), "\"reason\":\"malformed\"") != NULL);
  CHECK(fnac_verify_observations(ac, &arena, "demo-ac") == before);
  snprintf(frame + head + FEMU_APPCHECK_MAX_TOKEN_BYTES, 8U, "\"}");
  CHECK(strstr(fnac_admin_reply(ac, &arena, frame, AC_NOW_S), "\"reason\":\"malformed\"") != NULL);
  CHECK(fnac_verify_observations(ac, &arena, "demo-ac") == before + 1U);

  /* A NUL or a control character in the token is a malformed token; in the request ID it is echoed as JSON escapes,
   * never raw. */
  reply = fnac_admin_reply(ac, &arena,
                           "{\"requestId\":\"r\\u0000\\n\\\"x\",\"projectId\":\"demo-ac\",\"token\":\"a\\u0000.b.c\"}", AC_NOW_S);
  CHECK(strcmp(reply, "{\"ok\":false,\"reason\":\"malformed\",\"requestId\":\"r\\u0000\\n\\\"x\",\"type\":\"appCheck:verdict\"}") == 0);

  /* A verdict carries no token. */
  femu_slice_t token = ac_exchange(ac, &arena, "demo-ac", AC_APP);
  snprintf(frame, sizeof(frame), "{\"type\":\"appCheck:verify\",\"requestId\":\"r9\",\"projectId\":\"demo-ac\",\"token\":\"%.*s\"}",
           (int)token.len, (const char *)token.ptr);
  CHECK(strcmp(fnac_admin_reply(ac, &arena, frame, AC_NOW_S),
               "{\"ok\":true,\"requestId\":\"r9\",\"type\":\"appCheck:verdict\"}") == 0);

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

/* --- App Check: an HTTP function's `getAppCheck().verifyToken()` through the runner --- */

#define FNAC_APP "1:4242:web:fnac"

static const char kFnacAdminConfig[] =
    "{\"schemaVersion\":1,\"profile\":\"emulator\",\"appCheck\":{\"enabled\":true,\"tokenSigning\":\"instance-rsa\","
    "\"tokenTtlSeconds\":3600,\"apps\":[{\"projectId\":\"demo-fnac\",\"projectNumber\":\"4242\",\"appId\":\"" FNAC_APP "\","
    "\"enabled\":true,\"debugTokenSha256\":[\"" AC_DIGEST "\"]}]}}";

/* A stand-in `firebase-admin` 14 with the SDK's App Check module layout and `verifyToken` chain (`safeDecode`,
 * `verifyContent`, then `verifySignature`, whose stock version would fetch Google's keys), its error mapper, and the
 * consuming client. */
static const char *const kFnacAdminDirs[] = {
    "node_modules", "node_modules/firebase-admin", "node_modules/firebase-admin/lib",
    "node_modules/firebase-admin/lib/utils", "node_modules/firebase-admin/lib/app-check",
    "node_modules/firebase-functions", "node_modules/firebase-functions/lib", "node_modules/firebase-functions/lib/common",
    "node_modules/firebase-functions/lib/common/providers", "node_modules/firebase-functions/lib/v2",
};
static const char *const kFnacAdminFiles[][2] = {
    {"package.json", "{\"name\":\"fnac-admin\",\"type\":\"module\",\"main\":\"index.mjs\"}\n"},
    /* With App Check served the callable App Check options must be readable, so the SDK's module layout is present. */
    {"node_modules/firebase-functions/package.json",
     "{\"name\":\"firebase-functions\",\"version\":\"7.3.2\",\"main\":\"lib/index.js\"}\n"},
    {"node_modules/firebase-functions/lib/index.js", "module.exports = {};\n"},
    {"node_modules/firebase-functions/lib/common/providers/https.js",
     "exports.onCallHandler = function (opts, handler, version) {\n"
     "  return async function callableWrapper(req, res) { res.status(500).end(); };\n"
     "};\n"},
    {"node_modules/firebase-functions/lib/v2/trace.js",
     "exports.wrapTraceContext = function (handler) { return function traced(...a) { return handler(...a); }; };\n"},
    {"node_modules/firebase-functions/lib/common/onInit.js",
     "exports.withInit = function (func) { return function initialized(...a) { return func(...a); }; };\n"},
    {".env", "FIREEMU_APP_CHECK_ADMIN=0\nFIREEMU_AUTH_BLOCKING_JWKS=from-dotenv\nFNAC_KEPT=kept\n"},
    {"node_modules/firebase-admin/package.json",
     "{\"name\":\"firebase-admin\",\"version\":\"14.5.0\",\"main\":\"lib/index.js\"}\n"},
    {"node_modules/firebase-admin/lib/index.js", "module.exports = {};\n"},
    {"node_modules/firebase-admin/lib/utils/index.js",
     "exports.findProjectId = (app) => Promise.resolve(app.options.projectId);\n"},
    {"node_modules/firebase-admin/lib/utils/jwt.js",
     "exports.JwtErrorCode = { NO_MATCHING_KID: 'no-matching-kid-error', INVALID_SIGNATURE: 'invalid-token',\n"
     "  TOKEN_EXPIRED: 'token-expired', INVALID_ARGUMENT: 'invalid-argument', KEY_FETCH_ERROR: 'no-matching-kid-error' };\n"
     "class JwtError extends Error { constructor(code, message) { super(message); this.code = code; } }\n"
     "exports.JwtError = JwtError;\n"},
    {"node_modules/firebase-admin/lib/app-check/app-check-api-client-internal.js",
     "class FirebaseAppCheckError extends Error {\n"
     "  constructor(info) { super(info.message); this.code = `app-check/${info.code}`; }\n"
     "}\n"
     "class AppCheckApiClient { constructor() { this.app = { options: { projectId: 'demo-fnac' } }; } verifyReplayProtection() { return Promise.reject(new Error('stock: would call Google')); } }\n"
     "exports.FirebaseAppCheckError = FirebaseAppCheckError;\n"
     "exports.AppCheckApiClient = AppCheckApiClient;\n"},
    {"node_modules/firebase-admin/lib/app-check/token-verifier.js",
     "const jwt = require('../utils/jwt.js');\n"
     "const { FirebaseAppCheckError } = require('./app-check-api-client-internal.js');\n"
     "class AppCheckTokenVerifier {\n"
     "  constructor(app) { this.app = app; }\n"
     "  verifyToken(token) {\n"
     "    return Promise.resolve().then(() => { const decoded = this.safeDecode(token); this.verifyContent(decoded);\n"
     "      return this.verifySignature(token).then(() => decoded.payload); });\n"
     "  }\n"
     "  safeDecode(token) {\n"
     "    try { const [h, p] = token.split('.'); return { header: JSON.parse(Buffer.from(h, 'base64url')),\n"
     "      payload: JSON.parse(Buffer.from(p, 'base64url')) }; }\n"
     "    catch { throw new FirebaseAppCheckError({ code: 'invalid-argument', message: 'Decoding App Check token failed.' }); }\n"
     "  }\n"
     "  verifyContent(decoded) {\n"
     "    if (decoded.header.alg !== 'RS256') throw new FirebaseAppCheckError({ code: 'invalid-argument', message: 'alg' });\n"
     "  }\n"
     "  verifySignature() { return Promise.reject(new Error('stock: would fetch Google keys')); }\n"
     "  mapJwtErrorToAppCheckError(error) {\n"
     "    if (error.code === jwt.JwtErrorCode.TOKEN_EXPIRED) return new FirebaseAppCheckError({ code: 'app-check-token-expired', message: 'expired' });\n"
     "    if (error.code === jwt.JwtErrorCode.INVALID_SIGNATURE) return new FirebaseAppCheckError({ code: 'invalid-argument', message: 'invalid signature' });\n"
     "    if (error.code === jwt.JwtErrorCode.NO_MATCHING_KID) return new FirebaseAppCheckError({ code: 'invalid-argument', message: 'kid' });\n"
     "    return new FirebaseAppCheckError({ code: 'invalid-argument', message: error.message });\n"
     "  }\n"
     "}\n"
     "exports.AppCheckTokenVerifier = AppCheckTokenVerifier;\n"},
    {"index.mjs",
     "import { createRequire } from 'node:module';\n"
     "const require = createRequire(import.meta.url);\n"
     "const { AppCheckTokenVerifier } = require('firebase-admin/lib/app-check/token-verifier.js');\n"
     "const { AppCheckApiClient } = require('firebase-admin/lib/app-check/app-check-api-client-internal.js');\n"
     "const http = (fn) => { fn.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } }; return fn; };\n"
     "const outcome = (promise, res) => promise.then((v) => res.status(200).json({ ok: true, sub: v ? v.sub : null }),\n"
     "  (e) => res.status(200).json({ ok: false, code: e.code ?? null, message: String(e.message) }));\n"
     "export const verify = http((req, res) => outcome(new AppCheckTokenVerifier({ options: { projectId: req.query.project ||\n"
     "  'demo-fnac' } }).verifyToken(req.get('x-firebase-appcheck') || ''), res));\n"
     "function callable(consumeAppCheckToken) {\n"
     "  const fn = async req => ({ appId: req.app.appId, alreadyConsumed: req.app.alreadyConsumed });\n"
     "  fn.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: true, enforceAppCheck: true, consumeAppCheckToken } };\n"
     "  return fn;\n"
     "}\n"
     "export const observe = callable(false), consume = callable(true);\n"
     "export const replay = http((req, res) => outcome(new AppCheckApiClient().verifyReplayProtection(req.get('x-firebase-appcheck') || 't').then(sub => ({ sub })), res));\n"
     "export const env = http((req, res) => res.status(200).json({ admin: process.env.FIREEMU_APP_CHECK_ADMIN ?? null,\n"
     "  url: process.env.FIREEMU_APP_CHECK_JWKS_URL ?? null, jwks: process.env.FIREEMU_AUTH_BLOCKING_JWKS ?? null, kept: process.env.FNAC_KEPT ?? null }));\n"},
};

static bool fnac_admin_start(femu_server_t *srv, char *fn_dir, size_t cap, bool app_check) {
  snprintf(fn_dir, cap, "/tmp/femu-fnac-admin-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  char path[512];
  for (size_t i = 0U; i < sizeof(kFnacAdminDirs) / sizeof(kFnacAdminDirs[0]); i++) {
    snprintf(path, sizeof(path), "%s/%s", fn_dir, kFnacAdminDirs[i]);
    CHECK(mkdir(path, 0700) == 0);
  }
  for (size_t i = 0U; i < sizeof(kFnacAdminFiles) / sizeof(kFnacAdminFiles[0]); i++) {
    m7_write_text_file(fn_dir, kFnacAdminFiles[i][0], kFnacAdminFiles[i][1]);
  }
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnac";
  cfg.functions_dir = fn_dir;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(AC_NOW_S, 0U);
  cfg.appcheck_config_json = app_check ? kFnacAdminConfig : NULL;
  bool ok = femu_server_init(srv, &cfg);
  CHECK(ok);
  return ok;
}

static void fnac_admin_stop(femu_server_t *srv, const char *fn_dir) {
  femu_server_destroy(srv);
  const char *files[sizeof(kFnacAdminFiles) / sizeof(kFnacAdminFiles[0])];
  for (size_t i = 0U; i < sizeof(kFnacAdminFiles) / sizeof(kFnacAdminFiles[0]); i++) files[i] = kFnacAdminFiles[i][0];
  fnac_cleanup_dir(fn_dir, files, sizeof(files) / sizeof(files[0]), kFnacAdminDirs,
                   sizeof(kFnacAdminDirs) / sizeof(kFnacAdminDirs[0]));
}

/* `GET /demo-fnac/us-central1/<target>` with `X-Firebase-AppCheck: <token>` (none when NULL); the response body. */
static const char *fnac_admin_get(femu_server_t *srv, const char *target, const char *token, char *resp, size_t cap) {
  static char headers[8192];
  if (token != NULL) {
    snprintf(headers, sizeof(headers), "X-Firebase-AppCheck: %s\r\n", token);
  } else {
    headers[0] = '\0';
  }
  char path[256];
  snprintf(path, sizeof(path), "/demo-fnac/us-central1/%s", target);
  CHECK(ace_call(srv, srv->bound_functions_port, "GET", path, headers, NULL, NULL, resp, cap) == 200U);
  return m7_http_body((const uint8_t *)resp);
}

/* With App Check served, the runner's instrumentation passes its startup self-test against the daemon and every
 * `verifyToken` signature step is the daemon's verdict, against the project's current epoch; the consuming check runs
 * locally without reaching Google. Without App Check nothing is patched (the stock SDK, which rejects every token of
 * this daemon). The daemon's own environment routes never come from the user's dotenv files. */
static FEMU_TEST_NOINLINE void test_compat_fnac_admin_verify_through_runner(void) {
  char fn_dir[256];
  femu_server_t srv;
  if (!fnac_admin_start(&srv, fn_dir, sizeof(fn_dir), true)) return;
  static char resp[65536];
  static char token[4096];
  char control[160];
  snprintf(control, sizeof(control), "Authorization: Bearer %s\r\n", srv.control_token);

  char expected_env[192];
  snprintf(expected_env, sizeof(expected_env),
           "{\"admin\":\"1\",\"url\":\"http://127.0.0.1:%u/v1/jwks\",\"jwks\":null,\"kept\":\"kept\"}", (unsigned)srv.bound_http_port);
  CHECK(strcmp(fnac_admin_get(&srv, "env", NULL, resp, sizeof(resp)), expected_env) == 0);

  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken", NULL,
                 NULL, "{\"debugToken\":\"" AC_SECRET "\",\"limitedUse\":false}", resp, sizeof(resp)) == 200U);
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", token, sizeof(token)));
  CHECK(strcmp(fnac_admin_get(&srv, "verify", token, resp, sizeof(resp)), "{\"ok\":true,\"sub\":\"" FNAC_APP "\"}") == 0);
  /* Another project, a forged signature: the daemon's reasons through the SDK's own mapper. */
  CHECK(strcmp(fnac_admin_get(&srv, "verify?project=demo-other", token, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":\"app-check/invalid-argument\",\"message\":\"kid\"}") == 0);
  static char forged[4200];
  snprintf(forged, sizeof(forged), "%s", token);
  char *sig = strrchr(forged, '.');
  CHECK(sig != NULL && sig[1] != '\0');
  sig[1] = sig[1] == 'A' ? 'B' : 'A';
  CHECK(strcmp(fnac_admin_get(&srv, "verify", forged, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":\"app-check/invalid-argument\",\"message\":\"invalid signature\"}") == 0);
  /* What the SDK decodes itself never reaches the daemon. */
  CHECK(strcmp(fnac_admin_get(&srv, "verify", "not-a-token", resp, sizeof(resp)),
               "{\"ok\":false,\"code\":\"app-check/invalid-argument\",\"message\":\"Decoding App Check token failed.\"}") == 0);
  CHECK(strcmp(fnac_admin_get(&srv, "replay", token, resp, sizeof(resp)), "{\"ok\":true,\"sub\":false}") == 0);

  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1beta/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken",
                 NULL, NULL, "{\"debugToken\":\"" AC_SECRET "\",\"limitedUse\":true}", resp, sizeof(resp)) == 200U);
  char limited[4096];
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", limited, sizeof(limited)));
  CHECK(strcmp(fnac_admin_get(&srv, "replay", forged, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":\"app-check/invalid-argument\",\"message\":\"invalid signature\"}") == 0);
  char headers[4608];
  snprintf(headers, sizeof(headers), "X-Firebase-AppCheck: %s\r\nAuthorization: Bearer invalid\r\n", limited);
  static const char consume[] = "/demo-fnac/us-central1/consume";
  static const char data[] = "{\"data\":{}}";
  srv.services.profile.kind = FEMU_PROFILE_STRICT;
  CHECK(ace_call(&srv, srv.bound_functions_port, "POST", consume, headers, NULL, data, resp, sizeof(resp)) == 401U);
  srv.services.profile.kind = FEMU_PROFILE_EMULATOR;
  snprintf(headers, sizeof(headers), "X-Firebase-AppCheck: %s\r\n", limited);
  CHECK(ace_call(&srv, srv.bound_functions_port, "POST", "/demo-fnac/us-central1/observe", headers, NULL, data, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, FNAC_APP) != NULL);
  uint32_t limit = srv.functions_max_running;
  srv.functions_max_running = 0U;
  CHECK(ace_call(&srv, srv.bound_functions_port, "POST", consume, headers, NULL, data, resp, sizeof(resp)) == 502U);
  srv.functions_max_running = limit;
  CHECK(ace_call(&srv, srv.bound_functions_port, "POST", consume, headers, NULL, data, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"alreadyConsumed\":false") != NULL);
  CHECK(ace_call(&srv, srv.bound_functions_port, "POST", consume, headers, NULL, data, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"alreadyConsumed\":true") != NULL);
  CHECK(strcmp(fnac_admin_get(&srv, "replay", limited, resp, sizeof(resp)), "{\"ok\":true,\"sub\":true}") == 0);
  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1beta/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken",
                 NULL, NULL, "{\"debugToken\":\"" AC_SECRET "\",\"limitedUse\":true}", resp, sizeof(resp)) == 200U);
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", limited, sizeof(limited)));
  CHECK(strcmp(fnac_admin_get(&srv, "replay", limited, resp, sizeof(resp)), "{\"ok\":true,\"sub\":false}") == 0);
  CHECK(strcmp(fnac_admin_get(&srv, "replay", limited, resp, sizeof(resp)), "{\"ok\":true,\"sub\":true}") == 0);

  /* Each verification is observed, without the token. */
  CHECK(ace_call(&srv, srv.bound_http_port, "GET", "/v1/sessions/default/appCheck/observations", control, NULL, NULL, resp,
                 sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"operation\":\"verifyToken\"") != NULL && strstr(resp, token) == NULL);

  /* A reset replaces the epoch: the same token no longer verifies, a fresh one does. */
  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1/sessions/default/reset", control, NULL, "{}", resp, sizeof(resp)) ==
        200U);
  CHECK(strcmp(fnac_admin_get(&srv, "verify", token, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":\"app-check/invalid-argument\",\"message\":\"kid\"}") == 0);
  CHECK(ace_call(&srv, srv.bound_http_port, "POST", "/v1/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken", NULL,
                 NULL, "{\"debugToken\":\"" AC_SECRET "\",\"limitedUse\":false}", resp, sizeof(resp)) == 200U);
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", token, sizeof(token)));
  CHECK(strcmp(fnac_admin_get(&srv, "verify", token, resp, sizeof(resp)), "{\"ok\":true,\"sub\":\"" FNAC_APP "\"}") == 0);
  fnac_admin_stop(&srv, fn_dir);

  /* Without App Check: not asked for, nothing patched. */
  if (!fnac_admin_start(&srv, fn_dir, sizeof(fn_dir), false)) return;
  CHECK(strcmp(fnac_admin_get(&srv, "env", NULL, resp, sizeof(resp)), "{\"admin\":null,\"url\":null,\"jwks\":null,\"kept\":\"kept\"}") == 0);
  CHECK(strcmp(fnac_admin_get(&srv, "verify", token, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":null,\"message\":\"stock: would fetch Google keys\"}") == 0);
  CHECK(strcmp(fnac_admin_get(&srv, "replay", NULL, resp, sizeof(resp)),
               "{\"ok\":false,\"code\":null,\"message\":\"stock: would call Google\"}") == 0);
  fnac_admin_stop(&srv, fn_dir);
}

/* --- App Check: dynamic debug tokens are session state (reference `snapshots.rs` `AppCheck`, registry
 * `capture_dynamic_debug_tokens` / `restore_dynamic_debug_tokens`) --- */

/* The token IDs an app's list shows, in order, joined with `,`. */
static void fnac_token_ids(femu_appcheck_t *ac, femu_arena_t *arena, const char *app, char *out, size_t cap) {
  char path[256];
  snprintf(path, sizeof(path), "/emulator/v1/projects/demo-ac/apps/%s/debugTokens", app);
  femu_slice_t body;
  CHECK(ac_http(ac, arena, true, "GET", path, NULL, &body) == 200U);
  femu_json_val_t doc;
  CHECK(femu_json_parse(body, arena, &doc) == FEMU_JSON_OK);
  const femu_json_val_t *list = femu_json_object_get(&doc, femu_slice_from_cstr("debugTokens"));
  CHECK(list != NULL && list->kind == FEMU_JSON_ARRAY);
  size_t used = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i < list->u.array_val.count; i++) {
    const femu_json_val_t *id = femu_json_object_get(&list->u.array_val.items[i], femu_slice_from_cstr("tokenId"));
    CHECK(id != NULL && id->kind == FEMU_JSON_STRING);
    int n = snprintf(out + used, cap - used, "%s%.*s", i > 0U ? "," : "", (int)id->u.str_val.len, (const char *)id->u.str_val.ptr);
    CHECK(n > 0 && (size_t)n < cap - used);
    used += (size_t)n;
  }
}

/* Registers a generated debug token for `app`; its secret goes to `secret` (37 bytes). */
static void fnac_generate(femu_appcheck_t *ac, femu_arena_t *arena, const char *app, char secret[37]) {
  char path[256];
  snprintf(path, sizeof(path), "/emulator/v1/projects/demo-ac/apps/%s/debugTokens", app);
  femu_slice_t body;
  CHECK(ac_http(ac, arena, true, "POST", path, "{\"generate\":true}", &body) == 200U);
  femu_slice_t s = ac_json_str(arena, body, "debugToken");
  CHECK(s.len == 36U);
  memcpy(secret, s.ptr, 36U);
  secret[36] = '\0';
}

static uint16_t fnac_exchange_with(femu_appcheck_t *ac, femu_arena_t *arena, const char *app, const char *secret) {
  char path[256], body_text[128];
  snprintf(path, sizeof(path), "/v1/projects/demo-ac/apps/%s:exchangeDebugToken", app);
  snprintf(body_text, sizeof(body_text), "{\"debugToken\":\"%s\",\"limitedUse\":false}", secret);
  femu_slice_t body;
  return ac_http(ac, arena, false, "POST", path, body_text, &body);
}

static void fnac_check_debug_metadata(femu_arena_t *arena, femu_slice_t body, unsigned seq, const char *name) {
  char id[32];
  snprintf(id, sizeof(id), "dbg-%u", seq);
  femu_slice_t found = ac_json_str(arena, body, "tokenId");
  CHECK(found.len == strlen(id) && memcmp(found.ptr, id, found.len) == 0);
  found = ac_json_str(arena, body, "displayName");
  CHECK(found.len == strlen(name) && memcmp(found.ptr, name, found.len) == 0);
}

static FEMU_TEST_NOINLINE void test_compat_fnac_debug_management_metadata(void) {
  static const char first[] = "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens";
  static const char second[] = "/emulator/v1/projects/demo-other/apps/1:222:web:other/debugTokens";
  static const char supplied[] = "{\"debugToken\":\"" AC_SECRET "\"}";
  FILE *table = fopen("verification/pict/appcheck-debug-management.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  CHECK(strcmp(row, "Target\tFirstCapacity\tDisplay\n") == 0);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  while (fgets(row, sizeof(row), table) != NULL) {
    char target[16], capacity[16], display[16];
    CHECK(sscanf(row, "%15s %15s %15s", target, capacity, display) == 3);
    bool first_app = strcmp(target, "First") == 0;
    CHECK(first_app || strcmp(target, "Second") == 0);
    bool full = strcmp(capacity, "Full") == 0;
    CHECK(full || strcmp(capacity, "Room") == 0);
    femu_appcheck_t *ac = femu_appcheck_create();
    char error[256];
    CHECK(ac != NULL && femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), error, sizeof(error)));
    unsigned filled = full ? FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP - 1U : 1U;
    femu_slice_t body;
    for (unsigned i = 0U; i < filled; i++) {
      femu_arena_reset_state(&arena);
      CHECK(ac_http(ac, &arena, true, "POST", first, supplied, &body) == 200U);
      fnac_check_debug_metadata(&arena, body, i + 1U, "debug token");
    }
    const char *request = supplied;
    const char *name = "debug token";
    bool invalid = strcmp(display, "Invalid") == 0;
    if (strcmp(display, "Null") == 0) {
      request = "{\"debugToken\":\"" AC_SECRET "\",\"displayName\":null}";
    } else if (strcmp(display, "Explicit") == 0) {
      request = "{\"debugToken\":\"" AC_SECRET "\",\"displayName\":\"test app\"}";
      name = "test app";
    } else if (invalid) {
      request = "{\"debugToken\":\"" AC_SECRET "\",\"displayName\":\"\"}";
    } else {
      CHECK(strcmp(display, "Omitted") == 0);
    }
    const char *path = first_app ? first : second;
    bool accepted = !invalid && !(first_app && full);
    femu_arena_reset_state(&arena);
    uint16_t expected_status = accepted ? 200U : invalid ? 400U : 429U;
    CHECK(ac_http(ac, &arena, true, "POST", path, request, &body) == expected_status);
    if (accepted) fnac_check_debug_metadata(&arena, body, filled + 1U, name);
    femu_arena_reset_state(&arena);
    CHECK(ac_http(ac, &arena, true, "GET", path, NULL, &body) == 200U);
    CHECK(!ac_body_has(body, "\"debugToken\":"));
    femu_json_val_t doc;
    CHECK(femu_json_parse(body, &arena, &doc) == FEMU_JSON_OK);
    const femu_json_val_t *items = femu_json_object_get(&doc, femu_slice_from_cstr("debugTokens"));
    size_t count = (first_app ? filled : 0U) + (accepted ? 1U : 0U);
    CHECK(items != NULL && items->kind == FEMU_JSON_ARRAY && items->u.array_val.count == count);
    if (count > 0U) {
      const femu_json_val_t *last = &items->u.array_val.items[count - 1U];
      unsigned expected_id = accepted ? filled + 1U : filled;
      char id[32];
      snprintf(id, sizeof(id), "dbg-%u", expected_id);
      const femu_json_val_t *field = femu_json_object_get(last, femu_slice_from_cstr("tokenId"));
      CHECK(field != NULL && field->kind == FEMU_JSON_STRING);
      CHECK(field->u.str_val.len == strlen(id) && memcmp(field->u.str_val.ptr, id, field->u.str_val.len) == 0);
      field = femu_json_object_get(last, femu_slice_from_cstr("displayName"));
      CHECK(field != NULL && field->kind == FEMU_JSON_STRING);
      const char *expected_name = accepted ? name : "debug token";
      CHECK(field->u.str_val.len == strlen(expected_name) &&
            memcmp(field->u.str_val.ptr, expected_name, field->u.str_val.len) == 0);
    }
    femu_arena_reset_state(&arena);
    CHECK(ac_http(ac, &arena, true, "POST", second, supplied, &body) == 200U);
    fnac_check_debug_metadata(&arena, body, filled + (invalid ? 1U : 2U), "debug token");
    femu_appcheck_destroy(ac);
  }
  CHECK(!ferror(table));
  fclose(table);
  femu_arena_destroy(&arena);
}

static const char *fnac_metadata_json_value(const char *kind, const char *string) {
  if (strcmp(kind, "Null") == 0) return "null";
  if (strcmp(kind, "Number") == 0) return "5";
  if (strcmp(kind, "Array") == 0) return "[]";
  if (strcmp(kind, "Boolean") == 0) return "true";
  if (strcmp(kind, "Object") == 0) return "{}";
  if (strcmp(kind, "String") == 0) return string;
  if (strcmp(kind, "Empty") == 0) return "\"\"";
  if (strcmp(kind, "Invalid") == 0) return "\"invalid\"";
  CHECK(strcmp(kind, "Omitted") == 0);
  return NULL;
}

static FEMU_TEST_NOINLINE void test_compat_fnac_debug_management_input(void) {
  static const char known[] = "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens";
  static const char unknown[] = "/emulator/v1/projects/demo-ac/apps/nobody/debugTokens";
  FILE *table = fopen("verification/pict/appcheck-debug-management-input.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  CHECK(strcmp(row, "App\tDisplay\tToken\tGenerate\n") == 0);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  while (fgets(row, sizeof(row), table) != NULL) {
    char app[16], display[16], token[16], generate[16];
    CHECK(sscanf(row, "%15s %15s %15s %15s", app, display, token, generate) == 4);
    bool known_app = strcmp(app, "Known") == 0;
    CHECK(known_app || strcmp(app, "Unknown") == 0);
    bool generates = strcmp(generate, "True") == 0;
    bool invalid_flag = strcmp(generate, "Invalid") == 0;
    CHECK(generates || invalid_flag || strcmp(generate, "False") == 0);
    const char *values[] = {fnac_metadata_json_value(display, "\"local metadata\""),
                            fnac_metadata_json_value(token, "\"" AC_SECRET "\""),
                            generates ? "true" : invalid_flag ? "null" : "false"};
    static const char *const keys[] = {"displayName", "debugToken", "generate"};
    char request[160] = "{";
    size_t used = 1U;
    for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) {
      if (values[i] == NULL) continue;
      int n = snprintf(request + used, sizeof(request) - used, "%s\"%s\":%s", used == 1U ? "" : ",",
                       keys[i], values[i]);
      CHECK(n > 0 && (size_t)n < sizeof(request) - used - 1U);
      used += (size_t)n;
    }
    request[used++] = '}';
    request[used] = '\0';
    bool string_token = strcmp(token, "String") == 0;
    bool invalid = strcmp(display, "Empty") == 0 || invalid_flag || strcmp(token, "Invalid") == 0 ||
                   generates == string_token;
    uint16_t expected = invalid ? 400U : known_app ? 200U : 404U;
    femu_arena_reset_state(&arena);
    femu_appcheck_t *ac = femu_appcheck_create();
    char error[256];
    CHECK(ac != NULL && femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), error, sizeof(error)));
    femu_slice_t body;
    CHECK(ac_http(ac, &arena, true, "POST", known_app ? known : unknown, request, &body) == expected);
    if (expected == 200U) {
      const char *name = strcmp(display, "String") == 0 ? "local metadata" : "debug token";
      fnac_check_debug_metadata(&arena, body, 1U, name);
    }
    CHECK(ac_http(ac, &arena, true, "POST", unknown, "{", &body) == 400U);
    CHECK(ac_http(ac, &arena, true, "POST", known, "{\"debugToken\":\"" AC_SECRET "\"}", &body) == 200U);
    fnac_check_debug_metadata(&arena, body, expected == 200U ? 2U : 1U, "debug token");
    femu_appcheck_destroy(ac);
  }
  CHECK(!ferror(table));
  fclose(table);
  femu_arena_reset_state(&arena);
  femu_appcheck_t *ac = femu_appcheck_create();
  char error[256];
  CHECK(ac != NULL && femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), error, sizeof(error)));
  const char *const paths[] = {known, unknown};
  const struct {
    const char *request;
    const char *message;
  } invalid_requests[] = {
      {"{\"zeta\":true,\"generate\":null,\"displayName\":\"\",\"alpha\":false}",
       "unknown request field alpha"},
      {"{\"generate\":null,\"displayName\":\"\",\"debugToken\":\"invalid\"}",
       "the display name must be non-empty and at most 128 UTF-8 bytes"},
      {"{\"generate\":null,\"debugToken\":\"invalid\"}", "generate must be a boolean"},
  };
  femu_slice_t body;
  for (size_t i = 0U; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    for (size_t j = 0U; j < sizeof(invalid_requests) / sizeof(invalid_requests[0]); ++j) {
      CHECK(ac_http(ac, &arena, true, "POST", paths[i], invalid_requests[j].request, &body) == 400U);
      CHECK(ac_body_has(body, invalid_requests[j].message));
    }
  }
  char padded[16384U + 2U];
  static const char generation[] = "{\"generate\":true}";
  memset(padded, ' ', sizeof(padded));
  memcpy(padded, generation, sizeof(generation) - 1U);
  padded[16384U] = '\0';
  CHECK(ac_http(ac, &arena, true, "POST", unknown, padded, &body) == 404U);
  padded[16384U] = ' ';
  padded[16385U] = '\0';
  for (size_t i = 0U; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    CHECK(ac_http(ac, &arena, true, "POST", paths[i], padded, &body) == 400U);
    CHECK(ac_body_has(body, "the request body is limited to 16 KiB"));
  }
  padded[16384U] = '\0';
  CHECK(ac_http(ac, &arena, true, "POST", known, padded, &body) == 200U);
  fnac_check_debug_metadata(&arena, body, 1U, "debug token");
  static const char item[] = "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens/dbg-1";
  CHECK(ac_http(ac, &arena, true, "POST", item, generation, &body) == 405U);
  CHECK(ac_http(ac, &arena, true, "POST", known, generation, &body) == 200U);
  fnac_check_debug_metadata(&arena, body, 2U, "debug token");
  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_compat_fnac_dynamic_tokens_capture_restore(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16U));
  char err[256], ids[256];
  char a[37], b[37], c[37];
  femu_appcheck_t *ac = femu_appcheck_create();
  CHECK(ac != NULL);
  /* Without App Check there is nothing to capture; a slot past the services' snapshots is refused. */
  CHECK(femu_appcheck_capture_dynamic_tokens(NULL, 0U) && femu_appcheck_restore_dynamic_tokens(NULL, 0U));
  femu_appcheck_drop_dynamic_tokens_capture(NULL, 0U);
  CHECK(femu_appcheck_configure(ac, femu_slice_from_cstr(k_ac_config), err, sizeof(err)));
  CHECK(!femu_appcheck_capture_dynamic_tokens(ac, FEMU_APPCHECK_MAX_CAPTURES));
  CHECK(!femu_appcheck_restore_dynamic_tokens(ac, FEMU_APPCHECK_MAX_CAPTURES));
  femu_appcheck_drop_dynamic_tokens_capture(ac, FEMU_APPCHECK_MAX_CAPTURES);
  /* A slot never captured restores nothing. */
  CHECK(!femu_appcheck_restore_dynamic_tokens(ac, 3U));

  fnac_generate(ac, &arena, AC_APP, a);
  CHECK(femu_appcheck_capture_dynamic_tokens(ac, 3U));
  fnac_generate(ac, &arena, AC_APP, b);
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-2") == 0);
  CHECK(ac_http(ac, &arena, true, "DELETE", "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens/dbg-1", NULL,
                &(femu_slice_t){0}) == 200U);
  CHECK(fnac_exchange_with(ac, &arena, AC_APP, a) == 403U && fnac_exchange_with(ac, &arena, AC_APP, b) == 200U);

  /* Replace, never merge: the token made after the capture is gone, the one deleted after it is back, and the next
   * registration does not reuse an ID. The static registration was never captured and stays. */
  CHECK(femu_appcheck_restore_dynamic_tokens(ac, 3U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1") == 0);
  CHECK(fnac_exchange_with(ac, &arena, AC_APP, a) == 200U && fnac_exchange_with(ac, &arena, AC_APP, b) == 403U);
  CHECK(fnac_exchange_with(ac, &arena, AC_APP, AC_SECRET) == 200U);
  fnac_generate(ac, &arena, AC_APP, c);
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-3") == 0);
  /* The capture stays usable for another restore; a second capture into the slot replaces the first. */
  CHECK(femu_appcheck_restore_dynamic_tokens(ac, 3U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1") == 0);
  fnac_generate(ac, &arena, AC_APP, c);
  CHECK(femu_appcheck_capture_dynamic_tokens(ac, 3U));
  CHECK(ac_http(ac, &arena, true, "DELETE", "/emulator/v1/projects/demo-ac/apps/" AC_APP "/debugTokens/dbg-1", NULL,
                &(femu_slice_t){0}) == 200U);
  CHECK(femu_appcheck_restore_dynamic_tokens(ac, 3U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-4") == 0);
  /* Another slot is its own capture. */
  CHECK(femu_appcheck_capture_dynamic_tokens(ac, 0U));
  fnac_generate(ac, &arena, AC_APP, c);
  CHECK(femu_appcheck_restore_dynamic_tokens(ac, 0U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-4") == 0);

  /* The last slot is a slot like the others. */
  CHECK(femu_appcheck_capture_dynamic_tokens(ac, FEMU_APPCHECK_MAX_CAPTURES - 1U));
  fnac_generate(ac, &arena, AC_APP, c);
  CHECK(femu_appcheck_restore_dynamic_tokens(ac, FEMU_APPCHECK_MAX_CAPTURES - 1U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-4") == 0);
  femu_appcheck_drop_dynamic_tokens_capture(ac, FEMU_APPCHECK_MAX_CAPTURES - 1U);
  CHECK(!femu_appcheck_restore_dynamic_tokens(ac, FEMU_APPCHECK_MAX_CAPTURES - 1U));

  /* A dropped capture restores nothing and changes nothing. */
  femu_appcheck_drop_dynamic_tokens_capture(ac, 3U);
  CHECK(!femu_appcheck_restore_dynamic_tokens(ac, 3U));
  fnac_token_ids(ac, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "dbg-1,dbg-4") == 0);

  /* An app the capture does not name gets none: capture with an empty registry, then configure apps and restore. */
  femu_appcheck_t *later = femu_appcheck_create();
  CHECK(later != NULL);
  CHECK(femu_appcheck_capture_dynamic_tokens(later, 1U));
  CHECK(femu_appcheck_configure(later, femu_slice_from_cstr(k_ac_config), err, sizeof(err)));
  fnac_generate(later, &arena, AC_APP, c);
  CHECK(femu_appcheck_restore_dynamic_tokens(later, 1U));
  fnac_token_ids(later, &arena, AC_APP, ids, sizeof(ids));
  CHECK(strcmp(ids, "") == 0);
  femu_appcheck_destroy(later); /* Frees the captures it still holds */

  femu_appcheck_destroy(ac);
  femu_arena_destroy(&arena);
}

/* Through the session routes: a snapshot captures the dynamic tokens and its restore puts them back (with a fresh
 * epoch and no observations of the replaced state); a reset keeps them and drops every snapshot. */
static FEMU_TEST_NOINLINE void test_compat_fnac_dynamic_tokens_follow_snapshots(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fnac";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(AC_NOW_S, 0U);
  cfg.appcheck_config_json = kFnacAdminConfig;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t cport = srv.bound_http_port;
  static char resp[65536];
  char control[160];
  snprintf(control, sizeof(control), "Authorization: Bearer %s\r\n", srv.control_token);
  static const char k_tokens[] = "/emulator/v1/projects/demo-fnac/apps/" FNAC_APP "/debugTokens";
  static const char k_exchange[] = "/v1/projects/demo-fnac/apps/" FNAC_APP ":exchangeDebugToken";
  char a[40], b[40], body[128];

  CHECK(ace_call(&srv, cport, "POST", k_tokens, control, NULL, "{\"generate\":true}", resp, sizeof(resp)) == 200U);
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "debugToken", a, sizeof(a)));
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots", control, NULL, "{\"name\":\"fnac-s1\"}", resp,
                 sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "POST", k_tokens, control, NULL, "{\"generate\":true}", resp, sizeof(resp)) == 200U);
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "debugToken", b, sizeof(b)));
  CHECK(ace_call(&srv, cport, "DELETE", "/emulator/v1/projects/demo-fnac/apps/" FNAC_APP "/debugTokens/dbg-1", control, NULL,
                 NULL, resp, sizeof(resp)) == 200U);
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":false}", b);
  CHECK(ace_call(&srv, cport, "POST", k_exchange, NULL, NULL, body, resp, sizeof(resp)) == 200U);
  static char issued[4096];
  CHECK(m6_json_extract_string_field(strstr(resp, "\r\n\r\n"), "token", issued, sizeof(issued)));
  CHECK(ace_call(&srv, cport, "GET", "/v1/sessions/default/appCheck/observations", control, NULL, NULL, resp, sizeof(resp)) ==
        200U);
  CHECK(strstr(resp, "\"operation\":\"exchangeDebugToken\"") != NULL);

  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots/fnac-s1:restore", control, NULL, "{}", resp,
                 sizeof(resp)) == 200U);
  /* The replaced state's observations are gone. */
  CHECK(ace_call(&srv, cport, "GET", "/v1/sessions/default/appCheck/observations", control, NULL, NULL, resp, sizeof(resp)) ==
        200U);
  CHECK(strstr(resp, "\"observations\":[]") != NULL);
  CHECK(ace_call(&srv, cport, "GET", k_tokens, control, NULL, NULL, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"tokenId\":\"dbg-1\"") != NULL && strstr(resp, "\"tokenId\":\"dbg-2\"") == NULL);
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":false}", a);
  CHECK(ace_call(&srv, cport, "POST", k_exchange, NULL, NULL, body, resp, sizeof(resp)) == 200U);
  snprintf(body, sizeof(body), "{\"debugToken\":\"%s\",\"limitedUse\":false}", b);
  CHECK(ace_call(&srv, cport, "POST", k_exchange, NULL, NULL, body, resp, sizeof(resp)) == 403U);
  /* The token issued before the restore no longer verifies. */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 1U << 14U));
    femu_slice_t app_id, claims;
    CHECK(femu_appcheck_verify_token(srv.services.appcheck, femu_slice_from_cstr(issued), femu_slice_from_cstr("demo-fnac"),
                                     femu_i128_from_sec_nanos(AC_NOW_S, 0U), &arena, &app_id,
                                     &claims) == FEMU_APPCHECK_FAIL_WRONG_EPOCH);
    femu_arena_destroy(&arena);
  }

  femu_appcheck_drop_dynamic_tokens_capture(srv.services.appcheck, 0U);
  srv.services.next_uid_seq++;
  uint64_t uid = srv.services.next_uid_seq;
  CHECK(femu_services_restore(&srv.services, femu_slice_from_cstr("fnac-s1"), NULL) == FEMU_STORE_ERR_OOM);
  CHECK(srv.services.next_uid_seq == uid);

  /* A reset keeps the dynamic tokens and drops the snapshot. */
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/reset", control, NULL, "{}", resp, sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "GET", k_tokens, control, NULL, NULL, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"tokenId\":\"dbg-1\"") != NULL);
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots/fnac-s1:restore", control, NULL, "{}", resp,
                 sizeof(resp)) == 404U);

  /* A deleted snapshot's capture goes with it; a new snapshot of the same name captures afresh. */
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots", control, NULL, "{\"name\":\"fnac-s2\"}", resp,
                 sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "DELETE", "/v1/sessions/default/snapshots/fnac-s2", control, NULL, NULL, resp, sizeof(resp)) ==
        200U);
  CHECK(ace_call(&srv, cport, "POST", k_tokens, control, NULL, "{\"generate\":true}", resp, sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots", control, NULL, "{\"name\":\"fnac-s2\"}", resp,
                 sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "DELETE", "/emulator/v1/projects/demo-fnac/apps/" FNAC_APP "/debugTokens/dbg-3", control, NULL,
                 NULL, resp, sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "POST", "/v1/sessions/default/snapshots/fnac-s2:restore", control, NULL, "{}", resp,
                 sizeof(resp)) == 200U);
  CHECK(ace_call(&srv, cport, "GET", k_tokens, control, NULL, NULL, resp, sizeof(resp)) == 200U);
  CHECK(strstr(resp, "\"tokenId\":\"dbg-1\"") != NULL && strstr(resp, "\"tokenId\":\"dbg-3\"") != NULL);
  femu_server_destroy(&srv);
}
