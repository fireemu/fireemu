/* Mutation-testing regressions for femu_server.c (listeners, HTTP/1 and h2c connections, origin gate) and
   femu_functions_runtime.c (Functions port and worker runtime).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_SERVER and in
   test/suites/25-mut-server.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_SERVER(X) \
  X(test_mut_server_boundaries) \
  X(test_mut_server_conn_table) \
  X(test_mut_server_h2_header_limits) \
  X(test_mut_server_h2_origin_windows) \
  X(test_mut_server_control_cors_origin_len) \
  X(test_mut_server_fn_hello_port) \
  X(test_mut_server_fn_trigger_keys) \
  X(test_mut_server_fn_callable_app_check_refusal)

static FEMU_TEST_NOINLINE void test_mut_server_boundaries(void) {
}

/* --- Shared helpers --- */

/* True when `fd` is no longer an open descriptor of this process. */
static bool ms_fd_closed(int fd) {
  return fd >= 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static size_t ms_active_conns(const femu_server_t *srv) {
  size_t n = 0U;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) {
    if (srv->conns[i].active) n++;
  }
  return n;
}

/* Waits (without a server to pump) until the peer of `fd` has closed it: a read returns 0 or a reset. */
static bool ms_wait_peer_closed(int fd) {
  uint8_t sink[256];
  for (int spin = 0; spin < 400; spin++) {
    ssize_t r = read(fd, sink, sizeof(sink));
    if (r == 0 || (r < 0 && errno == ECONNRESET)) return true;
    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
    struct timespec ts = {0, 2000000L};
    nanosleep(&ts, NULL);
  }
  return false;
}

/* Pumps the server until the peer of `fd` closes it (EOF or reset). */
static bool ms_pump_until_closed(femu_server_t *srv, int fd) {
  uint8_t sink[4096];
  for (int spin = 0; spin < 400; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, sink, sizeof(sink));
    if (r == 0 || (r < 0 && errno == ECONNRESET)) return true;
  }
  return false;
}

/* --- The connection table (`accept_all`, `femu_server_destroy`) --- */

/* The table holds exactly FEMU_SERVER_MAX_CONNS connections: every one of them is served (the last slot included), a
 * connection beyond them is closed at once without disturbing the others, and destroying the server closes every
 * connection (the last slot included) and every listener. */
static FEMU_TEST_NOINLINE void test_mut_server_conn_table(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg.storage_port_enabled = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const int listeners[3] = {srv.control_listen_fd, srv.firestore_listen_fd, srv.storage_listen_fd};
  for (size_t i = 0U; i < 3U; i++) CHECK(listeners[i] >= 0);

  int fds[FEMU_SERVER_MAX_CONNS + 1U];
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) {
    fds[i] = m7_connect_loopback(srv.bound_firestore_port);
    for (int spin = 0; spin < 200 && ms_active_conns(&srv) < i + 1U; spin++) (void)femu_server_step(&srv, 1);
    CHECK(ms_active_conns(&srv) == i + 1U);
  }
  CHECK(srv.conns[FEMU_SERVER_MAX_CONNS - 1U].active);

  /* One more: no slot is free, so it is closed at once and the table is unchanged. */
  fds[FEMU_SERVER_MAX_CONNS] = m7_connect_loopback(srv.bound_firestore_port);
  CHECK(ms_pump_until_closed(&srv, fds[FEMU_SERVER_MAX_CONNS]));
  CHECK(ms_active_conns(&srv) == FEMU_SERVER_MAX_CONNS);
  CHECK(srv.fn_rt == NULL);

  /* Every held connection is served, in reverse order so the last slot answers first. */
  static const char kReq[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
  static uint8_t resp[4096];
  for (size_t k = 0U; k < FEMU_SERVER_MAX_CONNS; k++) {
    size_t i = FEMU_SERVER_MAX_CONNS - 1U - k;
    m7_send_all(&srv, fds[i], kReq, sizeof(kReq) - 1U);
    size_t got = m7_keepalive_read_one_http_resp(&srv, fds[i], resp, sizeof(resp));
    CHECK(got > 0U && strstr((const char *)resp, "200 OK") != NULL &&
          strstr((const char *)resp, "\"emulator\":\"firestore\"") != NULL);
  }
  CHECK(ms_active_conns(&srv) == FEMU_SERVER_MAX_CONNS);

  femu_server_destroy(&srv);
  for (size_t i = 0U; i < 3U; i++) CHECK(ms_fd_closed(listeners[i]));
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) {
    CHECK(ms_wait_peer_closed(fds[i]));
    close(fds[i]);
  }
  close(fds[FEMU_SERVER_MAX_CONNS]);
}

/* --- h2c helpers --- */

typedef struct {
  uint8_t hdr[1024];
  size_t hdr_len;
  uint8_t data[256];
  size_t data_len;
  size_t data_frames;
  bool ended;
  bool rst;
  uint32_t rst_code;
} ms_h2_stream_t;

/* An HPACK integer with an `n`-bit prefix whose other bits are `first`. */
static size_t ms_hp_int(uint8_t *out, uint8_t first, unsigned n, size_t v) {
  size_t max = ((size_t)1U << n) - 1U;
  if (v < max) {
    out[0] = (uint8_t)(first | v);
    return 1U;
  }
  size_t b = 0U;
  out[b++] = (uint8_t)(first | max);
  v -= max;
  while (v >= 128U) {
    out[b++] = (uint8_t)(0x80U | (v & 0x7FU));
    v >>= 7U;
  }
  out[b++] = (uint8_t)v;
  return b;
}

/* A literal field without indexing whose name is static-table entry `name_idx`, value raw (not Huffman). */
static size_t ms_hp_lit(uint8_t *out, size_t name_idx, const uint8_t *val, size_t len) {
  size_t b = ms_hp_int(out, 0x00U, 4U, name_idx);
  b += ms_hp_int(out + b, 0x00U, 7U, len);
  memcpy(out + b, val, len);
  return b + len;
}

/* One h2c connection to the data port: the preface, a SETTINGS frame with `settings` (pairs of id/value), then
 * `frames`; reads until the server has been idle for a while. Returns the bytes received in `in`. */
static size_t ms_h2_session(femu_server_t *srv, const uint32_t *settings, size_t settings_n, const uint8_t *frames,
                            size_t frames_len, uint8_t *in, size_t in_cap) {
  static uint8_t out[131072];
  size_t op = 0U;
  memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  op += 24U;
  femu_h2_write_frame_header(out + op, (uint32_t)(6U * settings_n), FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  op += 9U;
  for (size_t i = 0U; i < settings_n; i++) {
    uint32_t id = settings[2U * i], v = settings[2U * i + 1U];
    out[op++] = (uint8_t)(id >> 8U);
    out[op++] = (uint8_t)id;
    out[op++] = (uint8_t)(v >> 24U);
    out[op++] = (uint8_t)(v >> 16U);
    out[op++] = (uint8_t)(v >> 8U);
    out[op++] = (uint8_t)v;
  }
  CHECK(op + frames_len <= sizeof(out));
  memcpy(out + op, frames, frames_len);
  op += frames_len;
  int fd = m7_connect_loopback(srv->bound_firestore_port);
  size_t sent = 0U, got = 0U;
  int idle = 0;
  for (int spin = 0; spin < 20000 && idle < 60; spin++) {
    (void)femu_server_step(srv, 1);
    bool progressed = false;
    if (sent < op) {
      ssize_t w = write(fd, out + sent, op - sent);
      if (w > 0) {
        sent += (size_t)w;
        progressed = true;
      }
    }
    for (;;) {
      CHECK(got < in_cap);
      ssize_t r = read(fd, in + got, in_cap - got);
      if (r <= 0) break;
      got += (size_t)r;
      progressed = true;
    }
    idle = progressed ? 0 : idle + 1;
  }
  CHECK(sent == op);
  close(fd);
  (void)femu_server_step(srv, 0);
  return got;
}

/* Splits the server's frames by odd stream id: stream `sid` goes to `st[sid / 2]` when that is below `n`. */
static void ms_h2_streams(const uint8_t *in, size_t got, ms_h2_stream_t *st, size_t n) {
  memset(st, 0, n * sizeof(ms_h2_stream_t));
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) == FEMU_WIRE_OK);
    if (pos + 9U + fh.length > got) break;
    const uint8_t *p = in + pos + 9U;
    if ((fh.stream_id & 1U) == 1U && fh.stream_id / 2U < n) {
      ms_h2_stream_t *s = &st[fh.stream_id / 2U];
      if (fh.type == FEMU_H2_FRAME_HEADERS || fh.type == FEMU_H2_FRAME_CONTINUATION) {
        size_t take = fh.length < sizeof(s->hdr) - s->hdr_len ? fh.length : sizeof(s->hdr) - s->hdr_len;
        memcpy(s->hdr + s->hdr_len, p, take);
        s->hdr_len += take;
      }
      if (fh.type == FEMU_H2_FRAME_DATA) {
        size_t take = fh.length < sizeof(s->data) - s->data_len ? fh.length : sizeof(s->data) - s->data_len;
        memcpy(s->data + s->data_len, p, take);
        s->data_len += take;
        s->data_frames++;
      }
      if ((fh.type == FEMU_H2_FRAME_HEADERS || fh.type == FEMU_H2_FRAME_DATA) &&
          (fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
        s->ended = true;
      }
      if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.length == 4U) {
        s->rst = true;
        s->rst_code = ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
      }
    }
    pos += 9U + fh.length;
  }
}

static bool ms_has(const uint8_t *hay, size_t len, const char *needle) {
  return memmem(hay, len, needle, strlen(needle)) != NULL;
}

/* --- `complete_h2_stream_headers`: the copied header fields' bounds --- */

/* A request field that fills its stream buffer but for the terminator is taken; one byte more is refused with
 * INVALID_ARGUMENT "Header too long". Each pair is (fits, one over) for `:method` (16), `:path` (256),
 * `content-type` (128) and `authorization` (1024). */
static FEMU_TEST_NOINLINE void test_mut_server_h2_header_limits(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char kCommit[] = "/google.firestore.v1.Firestore/Commit";
  static uint8_t frames[16384], in[65536];
  static uint8_t val[1100];
  size_t fp = 0U;
  for (size_t c = 0U; c < 8U; c++) {
    size_t field = c / 2U;
    size_t len = (field == 0U ? 15U : field == 1U ? 255U : field == 2U ? 127U : 1023U) + (c % 2U);
    uint8_t hb[2048];
    size_t b = 0U;
    /* :method */
    if (field == 0U) {
      memset(val, 'P', len);
      b += ms_hp_lit(hb + b, 2U, val, len);
    } else {
      hb[b++] = 0x83U;
    }
    hb[b++] = 0x86U;
    /* :path */
    if (field == 1U) {
      memset(val, 'p', len);
      memcpy(val, kCommit, sizeof(kCommit) - 1U);
      b += ms_hp_lit(hb + b, 4U, val, len);
    } else {
      b += ms_hp_lit(hb + b, 4U, (const uint8_t *)kCommit, sizeof(kCommit) - 1U);
    }
    /* content-type */
    if (field == 2U) {
      memset(val, 'x', len);
      memcpy(val, "application/grpc+", 17U);
      b += ms_hp_lit(hb + b, 31U, val, len);
    } else {
      b += ms_hp_lit(hb + b, 31U, (const uint8_t *)"application/grpc", 16U);
    }
    if (field == 3U) {
      memset(val, 'a', len);
      memcpy(val, "Bearer ", 7U);
      b += ms_hp_lit(hb + b, 23U, val, len);
    }
    uint32_t sid = (uint32_t)(2U * c + 1U);
    femu_h2_write_frame_header(frames + fp, (uint32_t)b, FEMU_H2_FRAME_HEADERS,
                               FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, sid);
    memcpy(frames + fp + 9U, hb, b);
    fp += 9U + b;
  }
  size_t got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_stream_t st[8];
  ms_h2_streams(in, got, st, 8U);
  for (size_t c = 0U; c < 8U; c++) {
    CHECK(st[c].ended && !st[c].rst);
    bool too_long = ms_has(st[c].hdr, st[c].hdr_len, "Header too long");
    if (c % 2U == 1U) {
      CHECK(too_long && ms_has(st[c].hdr, st[c].hdr_len, "grpc-status") );
    } else {
      CHECK(!too_long);
    }
  }
  femu_server_destroy(&srv);
}

/* --- `refuse_h2_forbidden_origin`: the 403 body and the peer's flow-control windows --- */

/* The refusal's body `forbidden origin` (16 bytes) is sent only when both the stream's and the connection's send
 * windows hold all of it: a window of exactly 16 sends it, 15 sends the 403 alone. The stream window is set by the
 * client's SETTINGS_INITIAL_WINDOW_SIZE; the connection window is spent by 4095 earlier refusals (65535 - 4095*16 =
 * 15) and, in the other run, given back one byte by a WINDOW_UPDATE. */
static size_t ms_origin_refusals(uint8_t *frames, uint32_t first_sid, size_t count, bool first_inserts) {
  static const char kEvil[] = "https://evil.example";
  size_t fp = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint8_t hb[64];
    size_t b = 0U;
    hb[b++] = 0x83U; /* :method POST */
    hb[b++] = 0x86U; /* :scheme http */
    hb[b++] = 0x84U; /* :path / */
    if (i == 0U && first_inserts) {
      hb[b++] = 0x40U; /* Literal with incremental indexing, new name: becomes dynamic entry 62 */
      hb[b++] = 6U;
      memcpy(hb + b, "origin", 6U);
      b += 6U;
      hb[b++] = (uint8_t)(sizeof(kEvil) - 1U);
      memcpy(hb + b, kEvil, sizeof(kEvil) - 1U);
      b += sizeof(kEvil) - 1U;
    } else {
      hb[b++] = 0xBEU; /* Indexed field 62 */
    }
    femu_h2_write_frame_header(frames + fp, (uint32_t)b, FEMU_H2_FRAME_HEADERS,
                               FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, first_sid + 2U * (uint32_t)i);
    memcpy(frames + fp + 9U, hb, b);
    fp += 9U + b;
  }
  return fp;
}

/* The last stream of `in`: its HEADERS (`:status 403`) and DATA, found by scanning for stream `sid`. */
static void ms_h2_one_stream(const uint8_t *in, size_t got, uint32_t sid, ms_h2_stream_t *s) {
  memset(s, 0, sizeof(*s));
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) == FEMU_WIRE_OK);
    if (pos + 9U + fh.length > got) break;
    if (fh.stream_id == sid) {
      const uint8_t *p = in + pos + 9U;
      if (fh.type == FEMU_H2_FRAME_HEADERS && fh.length <= sizeof(s->hdr)) {
        memcpy(s->hdr, p, fh.length);
        s->hdr_len = fh.length;
      }
      if (fh.type == FEMU_H2_FRAME_DATA && fh.length <= sizeof(s->data)) {
        memcpy(s->data, p, fh.length);
        s->data_len = fh.length;
        s->data_frames++;
      }
      if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) s->ended = true;
      if (fh.type == FEMU_H2_FRAME_RST_STREAM) s->rst = true;
    }
    pos += 9U + fh.length;
  }
}

static FEMU_TEST_NOINLINE void test_mut_server_h2_origin_windows(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t frames[131072], in[524288];
  ms_h2_stream_t s;

  /* The stream window. */
  for (uint32_t w = 15U; w <= 17U; w++) {
    const uint32_t settings[2] = {0x4U, w};
    size_t fp = ms_origin_refusals(frames, 1U, 1U, true);
    size_t got = ms_h2_session(&srv, settings, 1U, frames, fp, in, sizeof(in));
    ms_h2_one_stream(in, got, 1U, &s);
    CHECK(s.ended && !s.rst && s.hdr_len >= 5U && memcmp(s.hdr, "\x08\x03" "403", 5U) == 0);
    if (w < 16U) {
      CHECK(s.data_frames == 0U);
    } else {
      CHECK(s.data_frames == 1U && s.data_len == 16U && memcmp(s.data, "forbidden origin", 16U) == 0);
    }
  }

  /* The connection window: 4095 refusals leave 15 bytes of it. */
  for (uint32_t extra = 0U; extra <= 2U; extra++) {
    size_t fp = ms_origin_refusals(frames, 1U, 4095U, true);
    if (extra > 0U) {
      femu_h2_write_frame_header(frames + fp, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 0U);
      frames[fp + 9U] = 0U;
      frames[fp + 10U] = 0U;
      frames[fp + 11U] = 0U;
      frames[fp + 12U] = (uint8_t)extra;
      fp += 13U;
    }
    const uint32_t last = 1U + 2U * 4095U;
    fp += ms_origin_refusals(frames + fp, last, 1U, false);
    size_t got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
    ms_h2_one_stream(in, got, last - 2U, &s);
    CHECK(s.ended && s.data_frames == 1U && s.data_len == 16U);
    ms_h2_one_stream(in, got, last, &s);
    CHECK(s.ended && !s.rst && s.hdr_len >= 5U && memcmp(s.hdr, "\x08\x03" "403", 5U) == 0);
    if (extra == 0U) {
      CHECK(s.data_frames == 0U);
    } else {
      CHECK(s.data_frames == 1U && s.data_len == 16U && memcmp(s.data, "forbidden origin", 16U) == 0);
    }
  }
  femu_server_destroy(&srv);
}

/* --- `drain_http1_buffer`: the control port's CORS origin buffer --- */

/* A loopback `Origin` that exactly fills the connection's 256-byte CORS buffer is echoed by a control-port route; one
 * byte longer (still loopback, so the gate lets it through) gets no CORS headers at all. The origins are
 * `http://localhost:` with a port of leading zeros, which the reference's `u16::from_str` reads as 3000. */
static void ms_long_origin(char *out, size_t len) {
  memcpy(out, "http://localhost:", 17U);
  size_t o = 17U;
  while (o < len - 4U) out[o++] = '0';
  memcpy(out + o, "3000", 4U);
  out[len] = '\0';
}

static FEMU_TEST_NOINLINE void test_mut_server_control_cors_origin_len(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t resp[16384];
  for (size_t len = 255U; len <= 257U; len++) {
    char origin[300];
    ms_long_origin(origin, len);
    CHECK(strlen(origin) == len && femu_origin_is_loopback(femu_slice_from_cstr(origin)));
    char hdr[400];
    snprintf(hdr, sizeof(hdr), "Origin: %s\r\n", origin);
    const char *r = ao_send(&srv, srv.bound_http_port, "GET", "/v1/capabilities", hdr, "", resp, sizeof(resp));
    CHECK(strncmp(r, "HTTP/1.1 200 OK\r\n", 17U) == 0);
    char v[512];
    if (len <= 256U) {
      cc_check_cors(r, origin);
    } else {
      CHECK(!og_header(r, "access-control-allow-origin", v, sizeof(v)));
      CHECK(!og_header(r, "vary", v, sizeof(v)));
    }
  }
  /* Without an Origin the control route answers `*` and no `Vary`. */
  cc_check_cors(ao_send(&srv, srv.bound_http_port, "GET", "/v1/capabilities", "", "", resp, sizeof(resp)), NULL);
  femu_server_destroy(&srv);
}

/* --- Functions runtime with a stand-in runner (`rt_handle_worker_frame`, `rt_refuse_callable_app_check`) --- */

/* A runner that sends the hello in `fake.json` (in its working directory, the functions directory) and then either
 * exits at once (`"exit":true`) or waits for its stdin to close. */
static const char kMsFakeRunner[] =
    "import { readFileSync } from 'node:fs';\n"
    "const cfg = JSON.parse(readFileSync('fake.json', 'utf8'));\n"
    "const j = JSON.stringify(cfg.hello);\n"
    "process.stdout.write(Buffer.byteLength(j) + '\\n' + j, () => { if (cfg.exit) process.exit(0); });\n"
    "process.stdin.on('end', () => process.exit(0));\n"
    "process.stdin.resume();\n";

typedef struct {
  char dir[256];
  char runner[320];
} ms_fake_fn_t;

static void ms_fake_fn_setup_with(ms_fake_fn_t *f, const char *runner_src, const char *hello_json, bool exit_after) {
  snprintf(f->dir, sizeof(f->dir), "/tmp/femu-ms-fake-XXXXXX");
  CHECK(mkdtemp(f->dir) != NULL);
  m7_write_text_file(f->dir, "fake_runner.mjs", runner_src);
  static char cfg_json[8192];
  snprintf(cfg_json, sizeof(cfg_json), "{\"exit\":%s,\"hello\":%s}", exit_after ? "true" : "false", hello_json);
  m7_write_text_file(f->dir, "fake.json", cfg_json);
  snprintf(f->runner, sizeof(f->runner), "%s/fake_runner.mjs", f->dir);
}

static void ms_fake_fn_setup(ms_fake_fn_t *f, const char *hello_json, bool exit_after) {
  ms_fake_fn_setup_with(f, kMsFakeRunner, hello_json, exit_after);
}

static void ms_fake_fn_cleanup(ms_fake_fn_t *f) {
  char p[384];
  snprintf(p, sizeof(p), "%s/fake_runner.mjs", f->dir);
  (void)unlink(p);
  snprintf(p, sizeof(p), "%s/fake.json", f->dir);
  (void)unlink(p);
  (void)rmdir(f->dir);
}

/* Starts a server whose Functions runtime runs the stand-in runner; returns whether `femu_server_init` succeeded (on
 * success the caller destroys `srv`). */
static bool ms_fake_fn_init(femu_server_t *srv, ms_fake_fn_t *f, const char *project, const char *appcheck_config) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = project;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(AC_NOW_S, 0U);
  cfg.functions_dir = f->dir;
  cfg.functions_runner_script = f->runner;
  cfg.appcheck_config_json = appcheck_config;
  return femu_server_init(srv, &cfg);
}

#define MS_FN_HTTP(name, region) \
  "{\"name\":\"" name "\",\"region\":\"" region "\",\"generation\":2,\"trigger\":{\"type\":\"http\",\"callable\":false}}"

/* The worker's `httpPort` is a port: 0 through 65535 are taken (0: no HTTP functions), -1 and 65536 are not, and a
 * hello that is not taken leaves the runtime without a worker, so startup fails once the runner exits. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_hello_port(void) {
  static const struct {
    const char *port;
    bool taken;
  } kCases[] = {{"-1", false}, {"0", true}, {"65535", true}, {"65536", false}};
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    char hello[1024];
    snprintf(hello, sizeof(hello),
             "{\"type\":\"hello\",\"runner\":\"node\",\"httpPort\":%s,\"manifest\":{\"functions\":["
             MS_FN_HTTP("a", "us-central1") "]},\"appCheck\":{\"instrumentation\":\"ok\"}}",
             kCases[i].port);
    ms_fake_fn_t f;
    ms_fake_fn_setup(&f, hello, !kCases[i].taken);
    femu_server_t srv;
    bool ok = ms_fake_fn_init(&srv, &f, "demo-fk", NULL);
    CHECK(ok == kCases[i].taken);
    if (ok) {
      CHECK(srv.fn_rt != NULL && srv.functions_listen_fd >= 0);
      int fn_listener = srv.functions_listen_fd;
      femu_server_destroy(&srv);
      CHECK(ms_fd_closed(fn_listener));
    }
    ms_fake_fn_cleanup(&f);
  }
}

/* The 404 of a function route that names no function lists every trigger key, grouped by region in order of first
 * appearance (reference `runtime.rs` `trigger_keys`): a region that first appears with the last function is listed
 * too. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_trigger_keys(void) {
  static const char kHello[] =
      "{\"type\":\"hello\",\"runner\":\"node\",\"httpPort\":9,\"manifest\":{\"functions\":["
      MS_FN_HTTP("a", "us-central1") ","
      "{\"name\":\"b\",\"region\":\"europe-west1\",\"generation\":2,\"trigger\":{\"type\":\"pubsub\",\"topic\":\"t\"}},"
      MS_FN_HTTP("c", "us-central1") ","
      MS_FN_HTTP("d", "asia-east1")
      "]},\"appCheck\":{\"instrumentation\":\"ok\"}}";
  ms_fake_fn_t f;
  ms_fake_fn_setup(&f, kHello, false);
  femu_server_t srv;
  CHECK(ms_fake_fn_init(&srv, &f, "demo-fk", NULL));
  static uint8_t resp[8192];
  const char *r = ao_send(&srv, srv.bound_functions_port, "GET", "/demo-fk/us-central1/missing", "", "", resp,
                          sizeof(resp));
  CHECK(strncmp(r, "HTTP/1.1 404 Not Found\r\n", 24U) == 0);
  CHECK(strcmp(m7_http_body(resp),
               "Function us-central1-missing does not exist, valid functions are: us-central1-a, us-central1-c, "
               "europe-west1-b-0, asia-east1-d") == 0);
  femu_server_destroy(&srv);
  ms_fake_fn_cleanup(&f);
}

/* With App Check served, a codebase whose callable's App Check options could not be read is refused at startup
 * (reference `check_callable_app_check`), whatever its place in the manifest (here the last); the same codebase with
 * the options read starts. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_callable_app_check_refusal(void) {
  for (int determined = 0; determined <= 1; determined++) {
    char hello[2048];
    snprintf(hello, sizeof(hello),
             "{\"type\":\"hello\",\"runner\":\"node\",\"httpPort\":9,\"manifest\":{\"functions\":["
             MS_FN_HTTP("a", "us-central1") ","
             "{\"name\":\"u\",\"region\":\"us-central1\",\"generation\":2,\"trigger\":{\"type\":\"http\","
             "\"callable\":true,\"enforceAppCheck\":%s}}"
             "]},\"appCheck\":{\"instrumentation\":\"ok\"}}",
             determined ? "true" : "\"undetermined\"");
    ms_fake_fn_t f;
    ms_fake_fn_setup(&f, hello, false);
    femu_server_t srv;
    bool ok = ms_fake_fn_init(&srv, &f, "demo-ac", k_ac_config);
    CHECK(ok == (determined == 1));
    if (ok) femu_server_destroy(&srv);
    ms_fake_fn_cleanup(&f);
  }
}
