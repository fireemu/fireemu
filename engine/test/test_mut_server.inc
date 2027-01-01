/* Mutation-testing regressions for femu_server.c (listeners, HTTP/1 and h2c connections, origin gate) and
   femu_functions_runtime.c (Functions port and worker runtime).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_SERVER and in
   test/suites/25-mut-server.suite, so the main table and the shared files need no edit to add one. */

#include "femu_h2_rest.h"

#define FEMU_TEST_SUITES_MUT_SERVER(X) \
  X(test_mut_server_boundaries) \
  X(test_mut_server_conn_table) \
  X(test_mut_server_h2_header_limits) \
  X(test_mut_server_h2_origin_windows) \
  X(test_mut_server_control_cors_origin_len) \
  X(test_mut_server_fn_hello_port) \
  X(test_mut_server_fn_trigger_keys) \
  X(test_mut_server_fn_callable_app_check_refusal) \
  X(test_mut_server_control_token_override) \
  X(test_mut_server_owner_stdin) \
  X(test_mut_server_emulator_path_404) \
  X(test_mut_server_pipelined_one_byte) \
  X(test_mut_server_split_h2_preface) \
  X(test_mut_server_held_writes) \
  X(test_mut_server_fn_origin_join) \
  X(test_mut_server_fn_timeout_log) \
  X(test_mut_server_last_header_fields) \
  X(test_mut_server_listen_backlog) \
  X(test_mut_server_control_port_pick) \
  X(test_mut_server_reentrant_control) \
  X(test_mut_server_fn_startup_admission) \
  X(test_mut_server_fn_callable_verified_headers) \
  X(test_mut_server_h2_held_all_slots) \
  X(test_mut_server_h2_stream_window_update) \
  X(test_mut_server_h2_bidi_content_length) \
  X(test_mut_server_answer_in_same_turn) \
  X(test_mut_server_fn_app_check_refusal_names) \
  X(test_mut_server_grpc_appcheck_repeated) \
  X(test_mut_server_h2_frame_rules) \
  X(test_mut_server_h2_rest)

static FEMU_TEST_NOINLINE void test_mut_server_boundaries(void) {
}

/* --- Shared helpers --- */

/* True when `fd` is no longer an open descriptor of this process. */
static bool ms_fd_closed(int fd) {
  return fd >= 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static size_t ms_active_conns(const femu_server_t *srv) {
  size_t n = 0U;
  for (size_t i = 0U; i < srv->max_conns; i++) {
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
  if (frames_len > 0U) memcpy(out + op, frames, frames_len);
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
 * `content-type` (128) and `authorization` (8192, gRPC's default metadata size: an RS256 session token with its
 * `fireemu_session_epoch` claim is longer than 1 KiB, and production takes it). */
static FEMU_TEST_NOINLINE void test_mut_server_h2_header_limits(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char kCommit[] = "/google.firestore.v1.Firestore/Commit";
  static uint8_t frames[32768], in[65536];
  static uint8_t val[8300];
  size_t fp = 0U;
  for (size_t c = 0U; c < 8U; c++) {
    size_t field = c / 2U;
    size_t len = (field == 0U ? 15U : field == 1U ? 255U : field == 2U ? 127U : 8191U) + (c % 2U);
    static uint8_t hb[8400];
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

/* バックグラウンド関数を除外し、最後のリージョンまで表示する。 */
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
               "asia-east1-d") == 0);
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

/* --- `femu_server_init`: the control token override --- */

/* A control token given in the configuration is exactly 64 hexadecimal digits (either case); anything else (a digit
 * short or over, any other character, at the first or the last place) refuses to start. An empty override, like none,
 * draws a random token. */
static FEMU_TEST_NOINLINE void test_mut_server_control_token_override(void) {
  static const char kValid[] = "0123456789abcdefABCDEF0123456789abcdefABCDEF0123456789abcdef09AF";
  CHECK(strlen(kValid) == 64U);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;

  cfg.control_token_override = kValid;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(strcmp(srv.control_token, kValid) == 0);
  /* The overriding token is the one the control port takes. */
  static uint8_t resp[8192];
  char auth[128];
  snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", kValid);
  CHECK(strstr(ao_send(&srv, srv.bound_http_port, "GET", "/v1/capabilities", auth, "", resp, sizeof(resp)), "200 OK") !=
        NULL);
  femu_server_destroy(&srv);

  char tok[80];
  /* Too short, too long. */
  memcpy(tok, kValid, 63U);
  tok[63] = '\0';
  cfg.control_token_override = tok;
  CHECK(!femu_server_init(&srv, &cfg));
  memcpy(tok, kValid, 64U);
  tok[64] = '0';
  tok[65] = '\0';
  CHECK(!femu_server_init(&srv, &cfg));
  /* One character just outside each accepted range, at the first and at the last place. */
  static const char kBad[] = {'/', ':', '`', 'g', '@', 'G', ' ', 'z'};
  for (size_t b = 0U; b < sizeof(kBad); b++) {
    for (size_t at = 0U; at < 64U; at += 63U) {
      memcpy(tok, kValid, 65U);
      tok[at] = kBad[b];
      CHECK(!femu_server_init(&srv, &cfg));
    }
  }
  /* Each accepted range's ends, at the last place. */
  static const char kGood[] = {'0', '9', 'a', 'f', 'A', 'F'};
  for (size_t g = 0U; g < sizeof(kGood); g++) {
    memcpy(tok, kValid, 65U);
    tok[63] = kGood[g];
    tok[0] = kGood[g];
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(strcmp(srv.control_token, tok) == 0);
    femu_server_destroy(&srv);
  }
  /* Empty or absent: a random token of 64 lower-case hexadecimal digits. */
  for (int absent = 0; absent <= 1; absent++) {
    cfg.control_token_override = absent ? NULL : "";
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(strlen(srv.control_token) == 64U && strspn(srv.control_token, "0123456789abcdef") == 64U);
    CHECK(strcmp(srv.control_token, kValid) != 0);
    femu_server_destroy(&srv);
  }
}

/* --- `femu_server_step`: the owner's stdin --- */

/* With `owner_stdin`, bytes on stdin are read and ignored, and its end stops the server. Stdin is a pipe for the
 * test's duration. */
static FEMU_TEST_NOINLINE void test_mut_server_owner_stdin(void) {
  int saved = dup(STDIN_FILENO);
  CHECK(saved >= 0);
  int p[2];
  CHECK(pipe(p) == 0);
  CHECK(dup2(p[0], STDIN_FILENO) == STDIN_FILENO);
  close(p[0]);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg.owner_stdin = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.owner_stdin_fd == STDIN_FILENO);
  for (int i = 0; i < 5; i++) CHECK(femu_server_step(&srv, 1));
  CHECK(write(p[1], "keepalive", 9U) == 9);
  for (int i = 0; i < 20; i++) CHECK(femu_server_step(&srv, 1));
  CHECK(!srv.stop_requested);
  close(p[1]);
  bool stopped = false;
  for (int i = 0; i < 200 && !stopped; i++) stopped = !femu_server_step(&srv, 1);
  CHECK(stopped && srv.stop_requested && !srv.fatal_error);
  femu_server_destroy(&srv);
  CHECK(dup2(saved, STDIN_FILENO) == STDIN_FILENO);
  close(saved);
}

/* --- `handle_firestore_http1` and `drain_http1_buffer`: routing leftovers and pipelined bytes --- */

/* `/emulator` alone (one segment) is an emulator path no service claims: the plain 404 of the reference's
 * `emulator_route`, not the 400 of an unknown data route. */
static FEMU_TEST_NOINLINE void test_mut_server_emulator_path_404(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t resp[8192];
  const char *r = ao_send(&srv, srv.bound_firestore_port, "GET", "/emulator", "", "", resp, sizeof(resp));
  CHECK(strncmp(r, "HTTP/1.1 404 Not Found\r\n", 24U) == 0 && strcmp(m7_http_body(resp), "Not Found\n") == 0);
  r = ao_send(&srv, srv.bound_firestore_port, "GET", "/emulatorx", "", "", resp, sizeof(resp));
  CHECK(strncmp(r, "HTTP/1.1 400 Bad Request\r\n", 26U) == 0);
  femu_server_destroy(&srv);
}

/* A request answered on a kept-alive connection (refused for its Origin, or served) leaves exactly the bytes after it
 * in the buffer, one byte included: the next request, whose first byte came with the previous one, is read whole. */
static FEMU_TEST_NOINLINE void test_mut_server_pipelined_one_byte(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char *const kFirst[2] = {
      "POST /v1/x HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 0\r\n\r\nG",
      "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\nG"};
  static const char *const kFirstStatus[2] = {"HTTP/1.1 403 Forbidden\r\n", "HTTP/1.1 400 Bad Request\r\n"};
  static const char kRest[] = "ET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  static uint8_t resp[8192];
  for (size_t k = 0U; k < 2U; k++) {
    int fd = m7_connect_loopback(srv.bound_firestore_port);
    m7_send_all(&srv, fd, kFirst[k], strlen(kFirst[k]));
    size_t got = m7_keepalive_read_one_http_resp(&srv, fd, resp, sizeof(resp));
    CHECK(got > 0U && strncmp((const char *)resp, kFirstStatus[k], strlen(kFirstStatus[k])) == 0);
    m7_send_all(&srv, fd, kRest, sizeof(kRest) - 1U);
    got = fsw_poll(&srv, fd, resp, sizeof(resp), 2000);
    CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 200 OK\r\n", 17U) == 0 &&
          strstr((const char *)resp, "\"emulator\":\"firestore\"") != NULL);
    close(fd);
  }
  femu_server_destroy(&srv);
}

/* The first 20 bytes of the HTTP/2 preface (`PRI * HTTP/2.0\r\n\r\nSM`) are not yet a protocol: nothing is answered
 * (in particular not as an HTTP/1 request), and the rest of the preface makes the connection h2c. */
static FEMU_TEST_NOINLINE void test_mut_server_split_h2_preface(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  int fd = m7_connect_loopback(srv.bound_firestore_port);
  m7_send_all(&srv, fd, kPreface, 20U);
  static uint8_t in[4096];
  size_t got = 0U;
  for (int spin = 0; spin < 50; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, in + got, sizeof(in) - got);
    CHECK(r != 0);
    if (r > 0) got += (size_t)r;
  }
  CHECK(got == 0U);
  uint8_t rest[4 + 9];
  memcpy(rest, kPreface + 20, 4U);
  femu_h2_write_frame_header(rest + 4, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  m7_send_all(&srv, fd, (const char *)rest, sizeof(rest));
  for (int spin = 0; spin < 100 && got < 9U; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, in + got, sizeof(in) - got);
    if (r > 0) got += (size_t)r;
  }
  femu_h2_frame_hdr_t fh;
  CHECK(got >= 9U && femu_h2_parse_frame_header(femu_slice_from_bytes(in, got), &fh) == FEMU_WIRE_OK &&
        fh.type == FEMU_H2_FRAME_SETTINGS && fh.stream_id == 0U);
  close(fd);
  femu_server_destroy(&srv);
}

/* --- Held writes (`tx_wait_prepare`, `on_conn_readable`) --- */

/* Two writes held at once are two waits: the client of one going away drops its wait only. A held request's client
 * may send its next request meanwhile: it is kept, and answered after the held one. */
static FEMU_TEST_NOINLINE void test_mut_server_held_writes(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  static uint8_t resp[8192];
  char tok[128], body[512];
  fsw_http(&srv, fport, "POST", FSW_DOCS ":commit",
           "{\"writes\":[{\"update\":{\"name\":\"" FSW_NAME "/tx/counter\",\"fields\":{\"v\":{\"integerValue\":\"0\"}}}}]}",
           resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  fsw_begin_and_read(&srv, fport, tok, sizeof(tok));

  /* `a` and `b` are writes of two other transactions (begun, nothing read) to the document the holder read. */
  char tok_a[128], tok_b[128], set_a[512], set_b[512];
  for (int w = 0; w < 2; w++) {
    char *t = w == 0 ? tok_a : tok_b;
    fsw_http(&srv, fport, "POST", FSW_DOCS ":beginTransaction", "{}", resp, sizeof(resp));
    const char *bb = strstr((const char *)resp, "\r\n\r\n");
    CHECK(bb != NULL && fsc_json_str(femu_slice_from_cstr(bb + 4), "transaction", t, sizeof(tok_a)));
    snprintf(w == 0 ? set_a : set_b, sizeof(set_a),
             "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSW_NAME "/tx/counter\","
             "\"fields\":{\"v\":{\"integerValue\":\"%d\"}}}}]}", t, 5 + w);
  }
  int a = fsw_send(&srv, fport, "POST", FSW_DOCS ":commit", set_a);
  char req[1024];
  int n = snprintf(req, sizeof(req),
                   "POST " FSW_DOCS ":commit HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n%s",
                   strlen(set_b), set_b);
  int b = m7_connect_loopback(fport);
  m7_send_all(&srv, b, req, (size_t)n);
  CHECK(fsw_poll(&srv, b, resp, sizeof(resp), 150) == 0U);
  CHECK(fsw_held_count(&srv) == 2U);
  CHECK(femu_services_tx_wait_count(&srv.services) == 2U);
  /* Each held request has a wait episode of its own. */
  uint64_t owners[2] = {0U, 0U};
  size_t held_n = 0U;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) {
    if (srv.conns[i].active && srv.conns[i].paused_tx_lock && held_n < 2U) owners[held_n++] = srv.conns[i].tx_wait_owner;
  }
  CHECK(held_n == 2U && owners[0] != 0U && owners[1] != 0U && owners[0] != owners[1]);

  /* `a` goes away: its wait is dropped, `b`'s stays. */
  close(a);
  for (int spin = 0; spin < 50 && fsw_held_count(&srv) > 1U; spin++) (void)femu_server_step(&srv, 1);
  CHECK(fsw_held_count(&srv) == 1U);
  CHECK(femu_services_tx_wait_count(&srv.services) == 1U);

  /* `b` sends its next request while held. */
  static const char kNext[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
  m7_send_all(&srv, b, kNext, sizeof(kNext) - 1U);
  CHECK(fsw_poll(&srv, b, resp, sizeof(resp), 150) == 0U);
  CHECK(fsw_held_count(&srv) == 1U);

  snprintf(body, sizeof(body),
           "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSW_NAME "/tx/counter\","
           "\"fields\":{\"v\":{\"integerValue\":\"3\"}}}}]}", tok);
  /* The reactor turn that takes the holder's commit answers `b` (both requests, kept alive) and sends the answers
   * at once: they are read without turning the reactor again. */
  int holder = fsw_send(&srv, fport, "POST", FSW_DOCS ":commit", body);
  for (int spin = 0; spin < 200 && fsw_held_count(&srv) > 0U; spin++) (void)femu_server_step(&srv, 1);
  CHECK(fsw_held_count(&srv) == 0U);
  size_t got = 0U;
  for (int spin = 0; spin < 50; spin++) {
    ssize_t r = read(b, resp + got, sizeof(resp) - 1U - got);
    if (r > 0) got += (size_t)r;
    struct timespec ts = {0, 1000000L};
    nanosleep(&ts, NULL);
  }
  resp[got] = '\0';
  CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 200 OK\r\n", 17U) == 0 &&
        strstr((const char *)resp, "commitTime") != NULL);
  const char *second = strstr((const char *)resp + 1, "HTTP/1.1 ");
  CHECK(second != NULL && strncmp(second, "HTTP/1.1 200 OK\r\n", 17U) == 0 &&
        strstr(second, "\"emulator\":\"firestore\"") != NULL);
  close(b);
  CHECK(fsw_poll(&srv, holder, resp, sizeof(resp), 2000) > 0U && strstr((const char *)resp, "200 OK") != NULL);
  close(holder);
  CHECK(fsw_held_count(&srv) == 0U && femu_services_tx_wait_count(&srv.services) == 0U);
  femu_server_destroy(&srv);
}

/* --- `femu_fn_runtime_handle_functions_port_http1`: the echoed `Origin` set --- */

/* The `Origin` fields of a Functions-port request are joined with `, ` (reference functions `http.rs`
 * `function_origin`) into a 256-byte buffer, and a set that does not fit is echoed as no origin. A callable that
 * enforces App Check answers a call without a token 401 with that set as `Access-Control-Allow-Origin`. The fields
 * come last in the request. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_origin_join(void) {
  static const char kHello[] =
      "{\"type\":\"hello\",\"runner\":\"node\",\"httpPort\":9,\"manifest\":{\"functions\":["
      "{\"name\":\"u\",\"region\":\"us-central1\",\"generation\":2,\"trigger\":{\"type\":\"http\","
      "\"callable\":true,\"enforceAppCheck\":true}}"
      "]},\"appCheck\":{\"instrumentation\":\"ok\"}}";
  ms_fake_fn_t f;
  ms_fake_fn_setup(&f, kHello, false);
  femu_server_t srv;
  CHECK(ms_fake_fn_init(&srv, &f, "demo-fk", NULL));
  static char o1[300], o2[300], want[700], req[2048];
  static uint8_t resp[8192];
  /* {first length, second length (0: one field), echoed} */
  static const struct {
    size_t l1, l2;
    bool fits;
  } kCases[] = {{256U, 0U, true}, {257U, 0U, false}, {1U, 16U, true}, {100U, 154U, true}, {100U, 155U, false},
                {254U, 0U, true}};
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    if (kCases[i].l1 == 1U) {
      strcpy(o1, "a");
    } else {
      ms_long_origin(o1, kCases[i].l1);
    }
    char fields[700];
    if (kCases[i].l2 == 0U) {
      snprintf(fields, sizeof(fields), "Origin: %s\r\n", o1);
      snprintf(want, sizeof(want), "%s", o1);
    } else {
      if (kCases[i].l2 == 16U) {
        strcpy(o2, "http://x.example");
      } else {
        ms_long_origin(o2, kCases[i].l2);
      }
      snprintf(fields, sizeof(fields), "Origin: %s\r\nOrigin: %s\r\n", o1, o2);
      snprintf(want, sizeof(want), "%s, %s", o1, o2);
    }
    CHECK(strlen(want) == kCases[i].l1 + (kCases[i].l2 > 0U ? 2U + kCases[i].l2 : 0U));
    int n = snprintf(req, sizeof(req),
                     "POST /demo-fk/us-central1/u HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                     "Content-Length: 11\r\nConnection: close\r\n%s\r\n{\"data\":{}}",
                     fields);
    size_t got = loopback_exchange_eof(&srv, srv.bound_functions_port, (const uint8_t *)req, (size_t)n, resp,
                                       sizeof(resp));
    CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 401 Unauthorized\r\n", 27U) == 0);
    char v[800];
    bool has = og_header((const char *)resp, "access-control-allow-origin", v, sizeof(v));
    if (kCases[i].fits) {
      CHECK(has && strcmp(v, want) == 0);
    } else {
      CHECK(!has);
    }
  }
  femu_server_destroy(&srv);
  ms_fake_fn_cleanup(&f);
}

/* --- `rt_timeout_http_proxy`: the warning a timed-out function leaves --- */

/* A function that overruns `timeoutSeconds` leaves one WARN log naming it, with the official emulator's sentence
 * and nothing after it. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_timeout_log(void) {
  char fn_dir[256];
  snprintf(fn_dir, sizeof(fn_dir), "/tmp/femu-ms-timeout-XXXXXX");
  CHECK(mkdtemp(fn_dir) != NULL);
  m7_write_text_file(fn_dir, "package.json", "{\"name\":\"timeout\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(fn_dir, "index.mjs",
                     "export const slow = async (_req, _res) => { await new Promise(() => {}); };\n"
                     "slow.__femuTrigger = { generation: 2, timeoutSeconds: 1, trigger: { type: 'http', callable: false } };\n");
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-to";
  cfg.functions_dir = fn_dir;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static char req[1024];
  static uint8_t resp[16384];
  int n = snprintf(req, sizeof(req),
                   "GET /demo-to/us-central1/slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  size_t got = loopback_exchange_eof(&srv, srv.bound_functions_port, (const uint8_t *)req, (size_t)n, resp,
                                     sizeof(resp));
  CHECK(got > 0U && strstr((const char *)resp, "500 Internal Server Error") != NULL);
  n = snprintf(req, sizeof(req),
               "GET /v1/sessions/default/functions/logs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  got = loopback_exchange_eof(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(got > 0U && strstr((const char *)resp, "200 OK") != NULL);
  CHECK(strstr((const char *)resp, "\"lines\":") != NULL && strstr((const char *)resp, "\"logs\":") != NULL);
  CHECK(strstr((const char *)resp, "timed out after") == NULL);
  static const char kWarn[] =
      "Your function \"slow\" timed out after ~1s. To configure this timeout, see\n      "
      "https://firebase.google.com/docs/functions/manage-functions#set_timeout_and_memory_allocation.";
  const femu_fn_outbox_t *box = femu_fn_test_outbox(srv.fn_rt);
  unsigned warnings = 0U;
  for (uint32_t i = 0U; i < box->log_count; i++) {
    uint32_t slot = femu_fn_ring_slot_index(box->log_head, i, FEMU_FN_MAX_LOG_RECORDS);
    const femu_fn_log_entry_t *entry = &box->logs[slot];
    if (strcmp(entry->severity, "WARN") != 0) continue;
    CHECK(strcmp(entry->function_name, "slow") == 0 && entry->invocation_id[0] == '\0');
    CHECK(entry->message != NULL && entry->message_len == sizeof(kWarn) - 1U);
    CHECK(memcmp(entry->message, kWarn, sizeof(kWarn) - 1U) == 0);
    warnings++;
  }
  CHECK(warnings == 1U);
  femu_server_destroy(&srv);
  char p[384];
  snprintf(p, sizeof(p), "%s/package.json", fn_dir);
  (void)unlink(p);
  snprintf(p, sizeof(p), "%s/index.mjs", fn_dir);
  (void)unlink(p);
  (void)rmdir(fn_dir);
}

/* --- Header scans that must see the last header (`send_cors_preflight`, `handle_firestore_http1`) --- */

/* The requested headers of a preflight are echoed even when that field is the request's last; and on a privileged data
 * route the control token is the owner credential even when `Authorization` is the last field. */
static FEMU_TEST_NOINLINE void test_mut_server_last_header_fields(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  static uint8_t resp[16384];
  static char req[2048];
  char v[512];

  int n = snprintf(req, sizeof(req),
                   "OPTIONS /v1/projects/demo-test/databases/(default)/documents/c HTTP/1.1\r\nHost: localhost\r\n"
                   "Origin: http://localhost:3000\r\nConnection: close\r\nAccess-Control-Request-Headers: x-last\r\n\r\n");
  size_t got = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
  CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 204 No Content\r\n", 25U) == 0);
  CHECK(og_header((const char *)resp, "access-control-allow-headers", v, sizeof(v)) && strcmp(v, "x-last") == 0);

  CHECK(strstr(ao_send(&srv, fport, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "",
                       "{\"email\":\"last@example.com\",\"password\":\"secret11\"}", resp,
                       sizeof(resp)),
               "200 OK") != NULL);
  for (int with_token = 0; with_token <= 1; with_token++) {
    n = snprintf(req, sizeof(req),
                 "GET /v1/projects/demo-test/accounts:batchGet HTTP/1.1\r\nHost: localhost\r\n"
                 "Origin: http://localhost:3000\r\nConnection: close\r\nAuthorization: Bearer %s\r\n\r\n",
                 with_token ? srv.control_token : "not-the-token");
    got = loopback_exchange(&srv, fport, (const uint8_t *)req, (size_t)n, resp, sizeof(resp));
    if (with_token) {
      CHECK(got > 0U && strstr((const char *)resp, "200 OK") != NULL &&
            strstr((const char *)resp, "\"email\":\"last@example.com\"") != NULL);
    } else {
      CHECK(got > 0U && strstr((const char *)resp, "200 OK") == NULL &&
            strstr((const char *)resp, "last@example.com") == NULL);
    }
  }
  femu_server_destroy(&srv);
}

#include "test_listen_backlog.inc"

#include "femu_listener_policy.h"

/* A scripted kernel offers a sequence of configured ports and then a free port or an error. */
static size_t ms_picked, ms_rejected, ms_released;
static uint16_t ms_forbidden, ms_requested;
static bool ms_failure, ms_finished;

static int ms_offer_control(uint16_t requested, uint16_t *bound) {
  CHECK(!ms_finished && requested == ms_requested && ms_released == 0U);
  ms_picked++;
  if (ms_picked > ms_rejected) {
    ms_finished = true;
    if (ms_failure) return -1;
    *bound = requested ? requested : 45678U;
  } else {
    *bound = ms_forbidden;
  }
  return (int)(ms_picked - 1U);
}

static void ms_release_control(int *fd) {
  CHECK(ms_finished || ms_picked == FEMU_CONTROL_PICK_LIMIT);
  CHECK(*fd >= 0 && (size_t)*fd < ms_rejected);
  CHECK((size_t)*fd == ms_rejected - ms_released - 1U);
  ms_released++;
  *fd = -1;
}

static FEMU_TEST_NOINLINE void test_mut_server_control_port_pick(void) {
  for (unsigned i = 0; i <= 255U; i++) {
    CHECK(femu_peer_loopback(true, false, false, (uint8_t)i) == (i == 127U));
    CHECK(femu_peer_loopback(false, true, false, (uint8_t)i) == (i == 127U));
    CHECK(!femu_peer_loopback(false, false, false, (uint8_t)i));
  }
  CHECK(femu_peer_loopback(false, false, true, 0U));
  FILE *table = fopen("verification/pict/control-port-pick.tsv", "r");
  char row[128], auth[16], slot[16], offer[16], port[16];
  CHECK(table && fgets(row, sizeof(row), table));
  size_t rows = 0U;
  const char *names[] = {"auth", "firestore", "storage", "functions", "database", "pubsub", "tasks", "ui"};
  while (fgets(row, sizeof(row), table)) {
    CHECK(sscanf(row, "%15s %15s %15s %15s", auth, slot, offer, port) == 4);
    bool disabled = strcmp(auth, "off") == 0;
    uint16_t ports[] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    size_t index = 0U;
    while (index < 8U && strcmp(names[index], slot) != 0) index++;
    CHECK(index < 8U);
    ms_forbidden = strcmp(port, "low") == 0 ? 1U : strcmp(port, "high") == 0 ? 65535U : 54321U;
    ports[index] = ms_forbidden;
    CHECK(femu_control_port_match(ports, 8U, ms_forbidden) == index);
    CHECK(femu_control_port_match(ports, 8U, 45678U) == 8U);
    ms_picked = ms_released = 0U;
    ms_finished = false;
    ms_failure = strcmp(offer, "fail") == 0 || strcmp(offer, "after") == 0;
    ms_rejected = strcmp(offer, "free") == 0 || strcmp(offer, "fail") == 0 ? 0U :
                  strcmp(offer, "twice") == 0 ? 2U : strcmp(offer, "last") == 0 ? 255U :
                  strcmp(offer, "exhaust") == 0 ? 256U : 1U;
    uint16_t requested = strcmp(auth, "auto") == 0 ? 0U : ms_forbidden;
    ms_requested = disabled ? 0U : requested;
    uint16_t bound = 0U;
    int fd = femu_choose_control_listener(disabled, requested, ports, 8U, &bound, ms_offer_control, ms_release_control);
    if (disabled) {
      CHECK(ms_released == ms_rejected && ms_picked == (ms_rejected == 256U ? 256U : ms_rejected + 1U));
      if (ms_failure || ms_rejected == 256U) CHECK(fd == -1 && bound == 0U);
      else CHECK(fd == (int)(ms_picked - 1U) && bound == 45678U);
    } else {
      CHECK(ms_picked == 1U && ms_released == 0U);
      if (ms_failure && ms_rejected == 0U) CHECK(fd == -1 && bound == 0U);
      else CHECK(fd == 0 && bound == (ms_rejected > 0U || requested ? ms_forbidden : 45678U));
    }
    rows++;
  }
  CHECK(fclose(table) == 0 && rows == 56U);
}

/* A blocking function can call Auth on the HTTP port. Control operations must wait for the outer turn. */
static FEMU_TEST_NOINLINE void test_mut_server_reentrant_control(void) {
  FILE *table = fopen("verification/pict/reentrant-control.tsv", "r");
  char row[128], route[20], phase[20], connection[20], finish[20];
  CHECK(table != NULL && fgets(row, sizeof(row), table) != NULL);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    CHECK(sscanf(row, "%19s %19s %19s %19s", route, phase, connection, finish) == 4);
    bool auth = strcmp(route, "auth") == 0, startup = strcmp(phase, "startup") == 0;
    bool off = strcmp(route, "off") == 0, data = strcmp(route, "data") == 0;
    bool token = strcmp(route, "token") == 0;
    bool emulator = strcmp(route, "emulator") == 0;
    bool accepted = strcmp(connection, "accepted") == 0;
    femu_server_config_t cfg = {0};
    cfg.project_id = "demo-test";
    cfg.auth_disabled = off;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(data ? srv.bound_firestore_port : srv.bound_http_port);
    CHECK(fd >= 0 && connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(femu_set_nonblocking_cloexec(fd));
    if (accepted) {
      for (int i = 0; i < 100 && ms_active_conns(&srv) == 0U; i++) CHECK(femu_server_step(&srv, 1));
      CHECK(ms_active_conns(&srv) == 1U);
    }
    srv.admission_closed_for_startup = startup;
    const char *path = data ? "/"
                     : (auth || off) ? "/identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:batchGet"
                     : token ? "/securetoken.googleapis.com/v1/token"
                     : emulator ? "/emulator/v1/projects/demo-test/databases/(default)/documents"
                     : "/v1/sessions/default";
    char request[384];
    int n = snprintf(request, sizeof(request), "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\nConnection: close\r\n\r\n", path);
    CHECK(n > 0 && (size_t)n < sizeof(request));
    CHECK(write(fd, request, (size_t)n) == n);
    if (strcmp(finish, "half") == 0) CHECK(shutdown(fd, SHUT_WR) == 0);
    char response[2048];
    ssize_t got = -1;
    for (int i = 0; i < 30 && got < 0; i++) {
      femu_server_pump_reentrant_once(&srv, 1);
      got = recv(fd, response, sizeof(response) - 1U, MSG_PEEK);
      CHECK(got >= 0 || errno == EAGAIN || errno == EWOULDBLOCK);
    }
    bool delivered = (auth || token || data) && !startup;
    CHECK(delivered ? got > 0 : got < 0);
    if (!delivered) {
      bool admitted = accepted || (!startup && !off);
      CHECK(ms_active_conns(&srv) == (admitted ? 1U : 0U));
      if (admitted) {
        CHECK(srv.conns[0].deferred_control && srv.conns[0].rlen == (size_t)n);
        CHECK(!srv.conns[0].in_event_loop);
      }
    }
    srv.admission_closed_for_startup = false;
    for (int i = 0; i < 100 && got < 0; i++) {
      CHECK(femu_server_step(&srv, 1));
      got = recv(fd, response, sizeof(response) - 1U, MSG_PEEK);
    }
    CHECK(got > 0);
    response[got] = '\0';
    CHECK(strncmp(response, "HTTP/1.1 ", 9U) == 0);
    if (auth) CHECK(strstr(response, "200 OK") != NULL);
    close(fd);
    femu_server_destroy(&srv);
    rows++;
  }
  CHECK(fclose(table) == 0 && rows == 44U);
}

/* --- `femu_server_pump_reentrant_once`: admission while the worker starts --- */

/* A runner that, before its hello, sends `GET /` to the data, Functions and (when `ports.json` names it) Storage
 * ports, and names one function per port after whether an answer came within 400 ms: `fsyes`, `fsno`, `stna` (no
 * port to try), ... */
static const char kMsProbeRunner[] =
    "import { readFileSync, existsSync } from 'node:fs';\n"
    "import net from 'node:net';\n"
    "const probe = (port) => new Promise((resolve) => {\n"
    "  if (!port) { resolve('na'); return; }\n"
    "  const s = net.connect(port, '127.0.0.1');\n"
    "  let got = '';\n"
    "  let done = false;\n"
    "  const fin = (v) => { if (!done) { done = true; s.destroy(); resolve(v); } };\n"
    "  s.on('connect', () => s.write('GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n'));\n"
    "  s.on('data', (d) => { got += d; if (got.includes('\\r\\n\\r\\n')) fin('yes'); });\n"
    "  s.on('error', () => fin('err'));\n"
    "  setTimeout(() => fin('no'), 400);\n"
    "});\n"
    "const port = (v) => Number(String(v || '').split(':').pop()) || 0;\n"
    "const st = existsSync('ports.json') ? JSON.parse(readFileSync('ports.json', 'utf8')).storage : 0;\n"
    "const [a, b, c] = await Promise.all([probe(port(process.env.FIRESTORE_EMULATOR_HOST)),\n"
    "  probe(port(process.env.FIREEMU_FUNCTIONS_HOST)), probe(st)]);\n"
    "const fn = (n) => ({ name: n, region: 'us-central1', generation: 2, trigger: { type: 'http', callable: false } });\n"
    "const j = JSON.stringify({ type: 'hello', runner: 'node', httpPort: 9,\n"
    "  manifest: { functions: [fn('fs' + a), fn('fn' + b), fn('st' + c)] }, appCheck: { instrumentation: 'ok' } });\n"
    "process.stdout.write(Buffer.byteLength(j) + '\\n' + j);\n"
    "process.stdin.on('end', () => process.exit(0));\n"
    "process.stdin.resume();\n";

static void ms_fn_keys(femu_server_t *srv, const char *project, const char *want) {
  static uint8_t resp[8192];
  char path[128];
  snprintf(path, sizeof(path), "/%s/us-central1/missing", project);
  const char *r = ao_send(srv, srv->bound_functions_port, "GET", path, "", "", resp, sizeof(resp));
  CHECK(strncmp(r, "HTTP/1.1 404 Not Found\r\n", 24U) == 0);
  const char *keys = strstr(m7_http_body(resp), "valid functions are: ");
  CHECK(keys != NULL && strcmp(keys + 21, want) == 0);
}

/* While the first worker starts, the data, Functions and Storage ports admit nobody (their clients wait in the backlog);
 * while a worker restarts after `/reset`, every data port (Storage included) is served. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_startup_admission(void) {
  ms_fake_fn_t f;
  ms_fake_fn_setup_with(&f, kMsProbeRunner, "{}", false);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-fk";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(AC_NOW_S, 0U);
  cfg.functions_dir = f.dir;
  cfg.functions_runner_script = f.runner;
  cfg.storage_port_enabled = true;
  femu_server_t srv;
  /* The Storage port is fixed beforehand (the worker is not told it): a free port is taken from the OS and given back,
   * and another is tried if it was taken in between. */
  bool started = false;
  for (int attempt = 0; attempt < 5 && !started; attempt++) {
    int probe = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(probe >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof(sa);
    CHECK(bind(probe, (struct sockaddr *)&sa, sizeof(sa)) == 0 && getsockname(probe, (struct sockaddr *)&sa, &sl) == 0);
    close(probe);
    cfg.storage_port = ntohs(sa.sin_port);
    char ports[64];
    snprintf(ports, sizeof(ports), "{\"storage\":%u}", (unsigned)cfg.storage_port);
    m7_write_text_file(f.dir, "ports.json", ports);
    started = femu_server_init(&srv, &cfg);
  }
  CHECK(started && srv.bound_storage_port == cfg.storage_port);
  /* The probes were left in the listeners' backlogs: no connection was taken during startup. */
  CHECK(ms_active_conns(&srv) == 0U);
  ms_fn_keys(&srv, "demo-fk", "us-central1-fsno, us-central1-fnno, us-central1-stno");

  static uint8_t resp[8192];
  static const char kReset[] = "POST /reset HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
  size_t got = loopback_exchange_eof(&srv, srv.bound_http_port, (const uint8_t *)kReset, sizeof(kReset) - 1U, resp,
                                     sizeof(resp));
  CHECK(got > 0U && strstr((const char *)resp, "200 OK") != NULL);
  ms_fn_keys(&srv, "demo-fk", "us-central1-fsyes, us-central1-fnyes, us-central1-styes");
  femu_server_destroy(&srv);
  char p[384];
  snprintf(p, sizeof(p), "%s/ports.json", f.dir);
  (void)unlink(p);
  ms_fake_fn_cleanup(&f);
}

/* --- `femu_fn_runtime_handle_functions_port_http1`: what a callable's worker is told --- */

/* A runner whose HTTP server answers every call with the request headers it received. */
static const char kMsEchoRunner[] =
    "import http from 'node:http';\n"
    "const server = http.createServer((req, res) => {\n"
    "  req.resume();\n"
    "  req.on('end', () => {\n"
    "    res.setHeader('Content-Type', 'application/json');\n"
    "    res.end(JSON.stringify({ result: req.headers }));\n"
    "  });\n"
    "});\n"
    "server.listen(0, '127.0.0.1', () => {\n"
    "  const fn = { name: 'c', region: 'us-central1', generation: 2, trigger: { type: 'http', callable: true } };\n"
    "  const j = JSON.stringify({ type: 'hello', runner: 'node', httpPort: server.address().port,\n"
    "    manifest: { functions: [fn] }, appCheck: { instrumentation: 'ok' } });\n"
    "  process.stdout.write(Buffer.byteLength(j) + '\\n' + j);\n"
    "});\n"
    "process.stdin.on('end', () => process.exit(0));\n"
    "process.stdin.resume();\n";

/* A callable called with an ID token of an account of the project and an App Check token (the last field of the
 * request) reaches the worker with both verified: the `Authorization` value and the verified identity, the App Check
 * value and the verified app. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_callable_verified_headers(void) {
  static const char kConfig[] =
      "{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"tokenTtlSeconds\":3600,"
      "\"apps\":[{\"projectId\":\"" ACE_PROJECT "\",\"projectNumber\":\"1234567890\",\"appId\":\"" AC_APP "\","
      "\"enabled\":true,\"debugTokenSha256\":[\"" AC_DIGEST "\"]}],"
      "\"services\":{\"auth\":\"unenforced\",\"firestore\":\"unenforced\",\"storage\":\"unenforced\"}}}";
  ms_fake_fn_t f;
  ms_fake_fn_setup_with(&f, kMsEchoRunner, "{}", false);
  femu_server_t srv;
  CHECK(ms_fake_fn_init(&srv, &f, ACE_PROJECT, kConfig));
  static char app_token[4096], id_token[4096], req[12288];
  static uint8_t resp[32768];
  ace_exchange(&srv, app_token, sizeof(app_token));
  const char *r = ao_send(&srv, srv.bound_firestore_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp",
                          "Content-Type: application/json\r\n",
                          "{\"email\":\"callable@example.com\",\"password\":\"secret11\",\"returnSecureToken\":true}",
                          resp, sizeof(resp));
  CHECK(strstr(r, "200 OK") != NULL);
  const char *body = strstr(r, "\r\n\r\n");
  CHECK(body != NULL && m6_json_extract_string_field(body + 4, "idToken", id_token, sizeof(id_token)));

  int n = snprintf(req, sizeof(req),
                   "POST /" ACE_PROJECT "/us-central1/c HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                   "Content-Length: 11\r\nConnection: close\r\nAuthorization: Bearer %s\r\nX-Firebase-AppCheck: %s\r\n\r\n"
                   "{\"data\":{}}",
                   id_token, app_token);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  size_t got = loopback_exchange_eof(&srv, srv.bound_functions_port, (const uint8_t *)req, (size_t)n, resp,
                                     sizeof(resp));
  CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 200 OK\r\n", 17U) == 0);
  static char want[4200];
  snprintf(want, sizeof(want), "\"authorization\":\"Bearer %s\"", id_token);
  CHECK(strstr((const char *)resp, want) != NULL);
  CHECK(strstr((const char *)resp, "\"x-fireemu-verified-auth\":\"") != NULL);
  snprintf(want, sizeof(want), "\"x-firebase-appcheck\":\"%s\"", app_token);
  CHECK(strstr((const char *)resp, want) != NULL);
  CHECK(strstr((const char *)resp, "\"x-fireemu-verified-appcheck\":\"") != NULL);
  femu_server_destroy(&srv);
  ms_fake_fn_cleanup(&f);
}

/* --- `retry_tx_lock_waiters`: every stream slot of an h2c connection --- */

/* A unary gRPC Commit of `tx/counter` (no fields) on stream `sid`, ending the stream. */
static size_t ms_grpc_commit_frames(uint8_t *out, uint32_t sid) {
  static const char kDb[] = "projects/demo-txw/databases/(default)";
  static const char kName[] = FSW_NAME "/tx/counter";
  uint8_t pb[256];
  size_t p = 0U;
  pb[p++] = 0x0AU;
  pb[p++] = (uint8_t)(sizeof(kDb) - 1U);
  memcpy(pb + p, kDb, sizeof(kDb) - 1U);
  p += sizeof(kDb) - 1U;
  pb[p++] = 0x12U; /* writes */
  pb[p++] = (uint8_t)(2U + 2U + sizeof(kName) - 1U);
  pb[p++] = 0x0AU; /* update */
  pb[p++] = (uint8_t)(2U + sizeof(kName) - 1U);
  pb[p++] = 0x0AU; /* name */
  pb[p++] = (uint8_t)(sizeof(kName) - 1U);
  memcpy(pb + p, kName, sizeof(kName) - 1U);
  p += sizeof(kName) - 1U;
  uint8_t hb[128];
  size_t b = oh_common_fields(hb);
  size_t fp = oh_headers_frame(out, sid, hb, b);
  femu_h2_write_frame_header(out + fp, (uint32_t)(5U + p), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
  femu_grpc_write_frame_header(out + fp + 9U, 0U, (uint32_t)p);
  memcpy(out + fp + 14U, pb, p);
  return fp + 14U + p;
}

/* Eight unary Commits held at once on one connection (every stream slot, the last included) all go through once the
 * holder commits, and their answers are sent without waiting for another event. */
static FEMU_TEST_NOINLINE void test_mut_server_h2_held_all_slots(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const uint16_t fport = srv.bound_firestore_port;
  static uint8_t resp[8192], out[8192], in[65536];
  char tok[128], body[512];
  fsw_http(&srv, fport, "POST", FSW_DOCS ":commit",
           "{\"writes\":[{\"update\":{\"name\":\"" FSW_NAME "/tx/counter\",\"fields\":{\"v\":{\"integerValue\":\"0\"}}}}]}",
           resp, sizeof(resp));
  CHECK(strstr((const char *)resp, "200 OK") != NULL);
  fsw_begin_and_read(&srv, fport, tok, sizeof(tok));

  size_t op = 0U;
  memcpy(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
  op += 24U;
  femu_h2_write_frame_header(out + op, 0U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  op += 9U;
  for (uint32_t s = 0U; s < FEMU_H2_MAX_CONCURRENT_STREAMS; s++) op += ms_grpc_commit_frames(out + op, 2U * s + 1U);
  int fd = m7_connect_loopback(fport);
  m7_send_all(&srv, fd, (const char *)out, op);
  size_t got = 0U;
  for (int spin = 0; spin < 100 && fsw_held_count(&srv) < FEMU_H2_MAX_CONCURRENT_STREAMS; spin++) {
    (void)femu_server_step(&srv, 1);
    ssize_t r = read(fd, in + got, sizeof(in) - got);
    if (r > 0) got += (size_t)r;
  }
  CHECK(fsw_held_count(&srv) == FEMU_H2_MAX_CONCURRENT_STREAMS);
  size_t last = FEMU_SERVER_MAX_CONNS;
  for (size_t i = 0U; i < FEMU_SERVER_MAX_CONNS; i++) {
    if (srv.conns[i].active && srv.conns[i].proto == FEMU_CONN_PROTO_H2C) last = i;
  }
  CHECK(last < FEMU_SERVER_MAX_CONNS && srv.conns[last].h2_streams[FEMU_H2_MAX_CONCURRENT_STREAMS - 1U].paused_tx_lock);

  snprintf(body, sizeof(body),
           "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSW_NAME "/tx/counter\","
           "\"fields\":{\"v\":{\"integerValue\":\"3\"}}}}]}", tok);
  /* The reactor turn that takes the holder's commit retries them all; the answers are on the wire after it, read
   * without turning the reactor again. */
  int holder = fsw_send(&srv, fport, "POST", FSW_DOCS ":commit", body);
  for (int spin = 0; spin < 200 && fsw_held_count(&srv) > 0U; spin++) (void)femu_server_step(&srv, 1);
  CHECK(fsw_held_count(&srv) == 0U);
  for (int spin = 0; spin < 50; spin++) {
    ssize_t r = read(fd, in + got, sizeof(in) - got);
    if (r > 0) got += (size_t)r;
    struct timespec ts = {0, 1000000L};
    nanosleep(&ts, NULL);
  }
  ms_h2_stream_t st[FEMU_H2_MAX_CONCURRENT_STREAMS];
  ms_h2_streams(in, got, st, FEMU_H2_MAX_CONCURRENT_STREAMS);
  for (size_t s = 0U; s < FEMU_H2_MAX_CONCURRENT_STREAMS; s++) {
    CHECK(st[s].ended && !st[s].rst && st[s].data_frames == 1U);
  }
  CHECK(fsw_poll(&srv, holder, resp, sizeof(resp), 2000) > 0U && strstr((const char *)resp, "200 OK") != NULL);
  close(holder);
  close(fd);
  femu_server_destroy(&srv);
}

/* --- `replenish_h2_recv_windows`: the stream's receive window --- */

/* The WINDOW_UPDATE frames on stream `sid` in `rx`, from byte `from`: their count, the number with a zero increment, and
 * the sum of the increments. */
static void ms_window_updates(const fws_rx_t *rx, size_t from, uint32_t sid, size_t *count, size_t *zero,
                              uint64_t *sum) {
  *count = 0U;
  *zero = 0U;
  *sum = 0U;
  size_t pos = 0U;
  while (rx->len - pos >= 9U) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(rx->raw + pos, rx->len - pos), &fh) == FEMU_WIRE_OK);
    if (rx->len - pos < 9U + (size_t)fh.length) break;
    const uint8_t *pl = rx->raw + pos + 9U;
    if (pos >= from && fh.type == FEMU_H2_FRAME_WINDOW_UPDATE && fh.stream_id == sid && fh.length == 4U) {
      uint32_t inc = ((uint32_t)(pl[0] & 0x7FU) << 24U) | ((uint32_t)pl[1] << 16U) | ((uint32_t)pl[2] << 8U) | pl[3];
      (*count)++;
      if (inc == 0U) (*zero)++;
      *sum += inc;
    }
    pos += 9U + (size_t)fh.length;
  }
}

/* Batch small DATA and return both credits while a large gRPC message is incomplete. */
static FEMU_TEST_NOINLINE void test_mut_server_h2_stream_window_update(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static fws_rx_t rx;
  uint8_t tok[16];
  int fd = fws_open(&srv, srv.bound_firestore_port, &rx, tok);
  size_t count = 0U, zero = 0U;
  uint64_t sum = 0U;

  size_t from = rx.len;
  uint8_t ping[17];
  femu_h2_write_frame_header(ping, 8U, FEMU_H2_FRAME_PING, 0U, 0U);
  memset(ping + 9, 0x5A, 8U);
  m7_send_all(&srv, fd, (const char *)ping, sizeof(ping));
  fws_pump(&srv, fd, &rx, 1U, 0U, 150);
  ms_window_updates(&rx, from, 1U, &count, &zero, &sum);
  CHECK(count == 0U && zero == 0U);

  from = rx.len;
  uint8_t one[10];
  femu_h2_write_frame_header(one, 1U, FEMU_H2_FRAME_DATA, 0U, 1U);
  one[9] = 0x00U; /* The first byte of the next message's prefix */
  m7_send_all(&srv, fd, (const char *)one, sizeof(one));
  fws_pump(&srv, fd, &rx, 1U, 0U, 150);
  ms_window_updates(&rx, from, 1U, &count, &zero, &sum);
  CHECK(count == 0U && zero == 0U && sum == 0U);
  static uint8_t chunk[9 + 16384];
  femu_h2_write_frame_header(chunk, 16384U, FEMU_H2_FRAME_DATA, 0U, 1U);
  for (unsigned i = 0; i < 65; ++i) {
    chunk[10] = i == 0 ? 32 : 0; /* Declare a 2 MiB message. */
    m7_send_all(&srv, fd, (const char *)chunk, sizeof(chunk));
    (void)femu_server_step(&srv, 1);
  }
  fws_pump(&srv, fd, &rx, 1U, 0U, 150);
  for (uint32_t sid = 0; sid <= 1; ++sid) {
    ms_window_updates(&rx, from, sid, &count, &zero, &sum);
    CHECK(count > 0 && zero == 0 && sum >= 65U * 16384U + 1U);
  }
  close(fd);
  femu_server_destroy(&srv);
}

/* --- `process_bidi_stream_data`: a bidi stream's input checks --- */

/* A Write stream whose DATA ends short of its declared `content-length` is reset with PROTOCOL_ERROR (RFC 9113
 * 8.1.1) before any of its messages is handled. */
static FEMU_TEST_NOINLINE void test_mut_server_h2_bidi_content_length(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static const char kWrite[] = "/google.firestore.v1.Firestore/Write";
  static const char kDb[] = "projects/demo-txw/databases/(default)";
  static uint8_t frames[1024], in[16384];
  for (int mismatch = 0; mismatch <= 1; mismatch++) {
    uint8_t hb[256];
    size_t b = 0U;
    hb[b++] = 0x83U;
    hb[b++] = 0x86U;
    b += ms_hp_lit(hb + b, 4U, (const uint8_t *)kWrite, sizeof(kWrite) - 1U);
    b += ms_hp_lit(hb + b, 31U, (const uint8_t *)"application/grpc", 16U);
    char cl[8];
    size_t msg_len = 5U + 2U + sizeof(kDb) - 1U;
    snprintf(cl, sizeof(cl), "%zu", mismatch ? msg_len + 1U : msg_len);
    b += ms_hp_lit(hb + b, 28U, (const uint8_t *)cl, strlen(cl));
    size_t fp = oh_headers_frame(frames, 1U, hb, b);
    femu_h2_write_frame_header(frames + fp, (uint32_t)msg_len, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
    femu_grpc_write_frame_header(frames + fp + 9U, 0U, (uint32_t)(2U + sizeof(kDb) - 1U));
    frames[fp + 14U] = 0x0AU;
    frames[fp + 15U] = (uint8_t)(sizeof(kDb) - 1U);
    memcpy(frames + fp + 16U, kDb, sizeof(kDb) - 1U);
    fp += 9U + msg_len;
    size_t got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
    ms_h2_stream_t st[1];
    ms_h2_streams(in, got, st, 1U);
    if (mismatch) {
      CHECK(st[0].rst && st[0].rst_code == FEMU_H2_PROTOCOL_ERROR && st[0].data_frames == 0U);
    } else {
      /* The handshake is answered (its stream token), then the half-closed stream ends. */
      CHECK(!st[0].rst && st[0].data_frames >= 1U && st[0].ended);
    }
  }
  femu_server_destroy(&srv);
}

/* --- `on_conn_readable`: what one reactor turn does --- */

/* The turn that reads a whole kept-alive request sends its answer: it is readable without another turn. */
static FEMU_TEST_NOINLINE void test_mut_server_answer_in_same_turn(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-test";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t resp[8192];
  static const char kReq[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
  for (int port = 0; port < 2; port++) {
    int fd = m7_connect_loopback(port == 0 ? srv.bound_firestore_port : srv.bound_http_port);
    for (int spin = 0; spin < 200 && ms_active_conns(&srv) == 0U; spin++) (void)femu_server_step(&srv, 1);
    CHECK(ms_active_conns(&srv) == 1U);
    CHECK(write(fd, kReq, sizeof(kReq) - 1U) == (ssize_t)(sizeof(kReq) - 1U));
    /* One turn: it sees the request (waiting for it if need be) and answers it. */
    (void)femu_server_step(&srv, 200);
    size_t got = 0U;
    for (int spin = 0; spin < 50; spin++) {
      ssize_t r = read(fd, resp + got, sizeof(resp) - 1U - got);
      if (r > 0) got += (size_t)r;
      struct timespec ts = {0, 1000000L};
      nanosleep(&ts, NULL);
    }
    resp[got] = '\0';
    CHECK(got > 0U && strncmp((const char *)resp, "HTTP/1.1 ", 9U) == 0);
    close(fd);
    for (int spin = 0; spin < 200 && ms_active_conns(&srv) > 0U; spin++) (void)femu_server_step(&srv, 1);
    CHECK(ms_active_conns(&srv) == 0U);
  }
  femu_server_destroy(&srv);
}

/* --- `rt_refuse_callable_app_check`: the names in the startup error --- */

/* Runs `femu_server_init` with a fake worker whose hello lists `fns` (JSON objects) under App Check and stores what it
 * wrote on stderr in `err`; returns whether the server started. */
static bool ms_init_capturing_stderr(const char *fns, char *err, size_t err_cap) {
  char hello[4096];
  snprintf(hello, sizeof(hello),
           "{\"type\":\"hello\",\"runner\":\"node\",\"httpPort\":9,\"manifest\":{\"functions\":[%s]},"
           "\"appCheck\":{\"instrumentation\":\"ok\"}}",
           fns);
  ms_fake_fn_t f;
  ms_fake_fn_setup(&f, hello, false);
  char path[384];
  snprintf(path, sizeof(path), "%s/stderr.txt", f.dir);
  int cap = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  CHECK(cap >= 0);
  fflush(stderr);
  int saved = dup(STDERR_FILENO);
  CHECK(saved >= 0 && dup2(cap, STDERR_FILENO) == STDERR_FILENO);
  femu_server_t srv;
  bool ok = ms_fake_fn_init(&srv, &f, "demo-ac", k_ac_config);
  fflush(stderr);
  CHECK(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
  close(saved);
  if (ok) femu_server_destroy(&srv);
  ssize_t n = pread(cap, err, err_cap - 1U, 0);
  err[n > 0 ? (size_t)n : 0U] = '\0';
  close(cap);
  (void)unlink(path);
  ms_fake_fn_cleanup(&f);
  return ok;
}

#define MS_FN_UNDETERMINED(name)                                                                                    \
  "{\"name\":\"" name "\",\"region\":\"us-central1\",\"generation\":2,\"trigger\":{\"type\":\"http\","             \
  "\"callable\":true,\"enforceAppCheck\":\"undetermined\"}}"

/* The refusal names every callable whose App Check options are undetermined, in manifest order; names that do not fit
 * the message are cut at 95 characters, and a name exactly as long as the room left is cut too. */
static FEMU_TEST_NOINLINE void test_mut_server_fn_app_check_refusal_names(void) {
  static char err[4096];
  static const char kPrefix[] = "consumeAppCheckToken could not be determined for callable(s) ";
  static const char kSuffix[] = "; App Check for callables fails closed rather than assuming false";
  char want[512];

  CHECK(!ms_init_capturing_stderr(MS_FN_UNDETERMINED("first") "," MS_FN_HTTP("plain", "us-central1") ","
                                  MS_FN_UNDETERMINED("second"), err, sizeof(err)));
  snprintf(want, sizeof(want), "%sfirst, second%s", kPrefix, kSuffix);
  CHECK(strstr(err, want) != NULL);

  /* Three 40-character names: the third does not fit (95 = 40 + 2 + 40 + 2 + 11). */
#define MS_N40(c) c "123456789012345678901234567890123456789"
  CHECK(!ms_init_capturing_stderr(MS_FN_UNDETERMINED(MS_N40("a")) "," MS_FN_UNDETERMINED(MS_N40("b")) ","
                                  MS_FN_UNDETERMINED(MS_N40("c")), err, sizeof(err)));
  snprintf(want, sizeof(want), "%s%s, %s, %.11s%s", kPrefix, MS_N40("a"), MS_N40("b"), MS_N40("c"), kSuffix);
  CHECK(strstr(err, want) != NULL);

  /* The second name is exactly as long as the room left (96 - 40 - 2 = 54 with its separator, no room for the
   * terminator): it is cut by one character, and nothing after it is listed. */
#define MS_N54(c) c "12345678901234567890123456789012345678901234567890123"
  CHECK(!ms_init_capturing_stderr(MS_FN_UNDETERMINED(MS_N40("a")) "," MS_FN_UNDETERMINED(MS_N54("d")) ","
                                  MS_FN_UNDETERMINED("e"), err, sizeof(err)));
  snprintf(want, sizeof(want), "%s%s, %.53s%s", kPrefix, MS_N40("a"), MS_N54("d"), kSuffix);
  CHECK(strstr(err, want) != NULL);
#undef MS_N40
#undef MS_N54
}

/* The project extractor follows protobuf merge semantics for a singular scalar and a nested Document. */
static void check_grpc_appcheck_resource(void) {
  uint8_t message[256], nested[96];
  size_t n = m5_pb_cstr(message, 1U, "projects/first");
  n += m5_pb_cstr(message + n, 1U, "projects/second/databases/(default)");
  CHECK(femu_slice_eq(femu_firestore_grpc_appcheck_project("GetDocument", femu_slice_from_bytes(message, n)),
                      femu_slice_from_cstr("second")));
  size_t inner = m5_pb_cstr(nested, 1U, "projects/first");
  n = m5_pb_bytes(message, 1U, nested, inner);
  n += m5_pb_bytes(message + n, 1U, nested, 0U);
  CHECK(femu_slice_eq(femu_firestore_grpc_appcheck_project("UpdateDocument", femu_slice_from_bytes(message, n)),
                      femu_slice_from_cstr("first")));
  inner = m5_pb_cstr(nested, 1U, "projects/second");
  n += m5_pb_bytes(message + n, 1U, nested, inner);
  CHECK(femu_slice_eq(femu_firestore_grpc_appcheck_project("UpdateDocument", femu_slice_from_bytes(message, n)),
                      femu_slice_from_cstr("second")));
  /* Document.fields follows Document.name in a normal update. The map entry cannot replace the resource name. */
  uint8_t entry[32];
  static const uint8_t kTrue[] = {0x08U, 0x01U};
  size_t entry_len = m5_pb_cstr(entry, 1U, "active");
  entry_len += m5_pb_bytes(entry + entry_len, 2U, kTrue, sizeof(kTrue));
  inner = m5_pb_cstr(nested, 1U, "projects/second/databases/(default)/documents/items/one");
  inner += m5_pb_bytes(nested + inner, 2U, entry, entry_len);
  n = m5_pb_bytes(message, 1U, nested, inner);
  CHECK(femu_slice_eq(femu_firestore_grpc_appcheck_project("UpdateDocument", femu_slice_from_bytes(message, n)),
                      femu_slice_from_cstr("second")));
  n = m5_pb_cstr(message, 1U, "relative");
  CHECK(femu_firestore_grpc_appcheck_project("GetDocument", femu_slice_from_bytes(message, n)).len == 0U);
}

/* Bidi streams already sent their initial headers. Append the reason to their existing terminal block. */
static void check_grpc_appcheck_trailer_encoding(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U));
  femu_slice_t plain, with_code;
  femu_slice_t message = femu_slice_from_cstr("App Check token is invalid.");
  femu_http_header_t code = {femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr("APP_CHECK_INVALID")};
  CHECK(femu_grpc_encode_response_trailers(&arena, 3U, 7U, message, &plain));
  CHECK(femu_grpc_encode_response_trailers_with_metadata(&arena, 3U, 7U, message, &code, 1U, &with_code));
  CHECK(plain.len > 9U && with_code.len >= plain.len && plain.ptr[9] != 0x88U);
  CHECK(memcmp(plain.ptr + 3U, with_code.ptr + 3U, plain.len - 3U) == 0);
  uint8_t literal[64];
  size_t bytes = ace_hpack_literal(literal, "fireemu-code", "APP_CHECK_INVALID");
  CHECK(with_code.len == plain.len + bytes && memcmp(with_code.ptr + plain.len, literal, bytes) == 0);
  CHECK(!femu_grpc_encode_response_trailers_with_metadata(&arena, 3U, 7U, message, NULL, 1U, &with_code));
  CHECK(!femu_grpc_encode_response_trailers_with_metadata(&arena, 3U, 7U, message, &code, 3U, &with_code));
  femu_arena_destroy(&arena);
}

/* --- `admit_grpc_appcheck`: repeated App Check metadata --- */

/* Firestore gRPC under enforced App Check: one valid `x-firebase-appcheck` value is admitted, and the same valid value
 * sent two, four or five times is refused with PERMISSION_DENIED (more values than the gate keeps are still several),
 * as is the valid value after an invalid one. */
static FEMU_TEST_NOINLINE void test_mut_server_grpc_appcheck_repeated(void) {
  check_grpc_appcheck_trailer_encoding();
  check_grpc_appcheck_resource();
  static const char kConfig[] =
      "{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"tokenTtlSeconds\":3600,"
      "\"apps\":[{\"projectId\":\"" ACE_PROJECT "\",\"projectNumber\":\"1234567890\",\"appId\":\"" AC_APP "\","
      "\"enabled\":true,\"debugTokenSha256\":[\"" AC_DIGEST "\"]}],"
      "\"services\":{\"auth\":\"unenforced\",\"firestore\":\"enforced\",\"storage\":\"unenforced\"}}}";
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = ACE_PROJECT;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(AC_NOW_S, 0U);
  cfg.appcheck_config_json = kConfig;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static char token[4096];
  ace_exchange(&srv, token, sizeof(token));
  const char *five[5] = {token, token, token, token, token};
  const char *after_bad[2] = {"not-a-token", token};
  CHECK(ace_grpc_get(&srv, NULL, five, 1U) == 5); /* admitted: the document does not exist */
  CHECK(ace_grpc_get(&srv, NULL, five, 2U) == 7);
  CHECK(ace_grpc_get(&srv, NULL, five, 4U) == 7);
  CHECK(ace_grpc_get(&srv, NULL, five, 5U) == 7);
  CHECK(ace_grpc_get(&srv, NULL, after_bad, 2U) == 7);
  femu_server_destroy(&srv);
}

/* --- h2c frame rules RFC 9113 sets for PRIORITY and GOAWAY (h2spec 5.3.1, 6.3, 6.8) --- */

/* The GOAWAY error code the server sent, or -1 without a GOAWAY. */
static long ms_h2_goaway_code(const uint8_t *in, size_t got) {
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    if (femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) != FEMU_WIRE_OK) break;
    if (pos + 9U + fh.length > got) break;
    const uint8_t *p = in + pos + 9U;
    if (fh.type == FEMU_H2_FRAME_GOAWAY && fh.length >= 8U) {
      return (long)(((uint32_t)p[4] << 24U) | ((uint32_t)p[5] << 16U) | ((uint32_t)p[6] << 8U) | (uint32_t)p[7]);
    }
    pos += 9U + fh.length;
  }
  return -1;
}

/* The code of the first RST_STREAM the server sent on `sid`, or -1 without one. */
static long ms_h2_first_rst(const uint8_t *in, size_t got, uint32_t sid) {
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    if (femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) != FEMU_WIRE_OK) break;
    if (pos + 9U + fh.length > got) break;
    const uint8_t *p = in + pos + 9U;
    if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.stream_id == sid && fh.length == 4U) {
      return (long)(((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | (uint32_t)p[3]);
    }
    pos += 9U + fh.length;
  }
  return -1;
}

/* An empty Commit on `sid`: HEADERS (adding `x-tag: 1` to the HPACK table when `index_tag`) and one DATA frame. */
static size_t ms_h2_commit(uint8_t *out, uint32_t sid, bool index_tag, bool tag_from_table, const uint8_t *prio) {
  static const char kDb[] = "projects/demo-txw/databases/(default)";
  uint8_t hb[192];
  size_t b = 0U;
  if (prio != NULL) {
    memcpy(hb, prio, 5U);
    b = 5U;
  }
  b += oh_common_fields(hb + b);
  if (index_tag) {
    memcpy(hb + b, "\x40\x05x-tag\x01" "1", 9U);
    b += 9U;
  }
  if (tag_from_table) hb[b++] = 0xBEU; /* dynamic table index 62 */
  femu_h2_write_frame_header(out, (uint32_t)b, FEMU_H2_FRAME_HEADERS,
                             (uint8_t)(FEMU_H2_FLAG_END_HEADERS | (prio != NULL ? FEMU_H2_FLAG_PRIORITY : 0U)), sid);
  memcpy(out + 9U, hb, b);
  size_t fp = 9U + b;
  size_t m = 2U + sizeof(kDb) - 1U;
  femu_h2_write_frame_header(out + fp, (uint32_t)(5U + m), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
  femu_grpc_write_frame_header(out + fp + 9U, 0U, (uint32_t)m);
  out[fp + 14U] = 0x0AU;
  out[fp + 15U] = (uint8_t)(sizeof(kDb) - 1U);
  memcpy(out + fp + 16U, kDb, sizeof(kDb) - 1U);
  return fp + 14U + m;
}

static size_t ms_h2_priority(uint8_t *out, uint32_t sid, uint32_t length, uint32_t dep) {
  femu_h2_write_frame_header(out, length, FEMU_H2_FRAME_PRIORITY, 0U, sid);
  memset(out + 9U, 0, length);
  if (length >= 4U) {
    out[9] = (uint8_t)(dep >> 24U);
    out[10] = (uint8_t)(dep >> 16U);
    out[11] = (uint8_t)(dep >> 8U);
    out[12] = (uint8_t)dep;
  }
  if (length >= 5U) out[13] = 15U;
  return 9U + length;
}

static FEMU_TEST_NOINLINE void test_mut_server_h2_frame_rules(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-txw";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t frames[2048], in[32768];
  ms_h2_stream_t st[3];

  /* PRIORITY on stream 0 is a connection error (RFC 9113 6.3). */
  size_t fp = ms_h2_priority(frames, 0U, 5U, 1U);
  size_t got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  CHECK(ms_h2_goaway_code(in, got) == FEMU_H2_PROTOCOL_ERROR);

  /* PRIORITY whose length is not 5 resets only its stream with FRAME_SIZE_ERROR; the connection carries on. */
  for (uint32_t length = 4U; length <= 6U; length += 2U) {
    fp = ms_h2_priority(frames, 1U, length, 0U);
    fp += ms_h2_commit(frames + fp, 3U, false, false, NULL);
    got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
    ms_h2_streams(in, got, st, 3U);
    CHECK(ms_h2_first_rst(in, got, 1U) == FEMU_H2_FRAME_SIZE_ERROR);
    CHECK(st[1].ended && !st[1].rst && ms_h2_goaway_code(in, got) == -1);
  }

  /* A stream may not depend on itself (RFC 9113 5.3.1): a stream error, whether PRIORITY or HEADERS says so. A
   * well-formed PRIORITY, for an idle stream too, changes nothing. */
  fp = ms_h2_priority(frames, 1U, 5U, 1U);
  fp += ms_h2_priority(frames + fp, 5U, 5U, 3U);
  fp += ms_h2_commit(frames + fp, 3U, false, false, NULL);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_streams(in, got, st, 3U);
  CHECK(ms_h2_first_rst(in, got, 1U) == FEMU_H2_PROTOCOL_ERROR);
  CHECK(st[1].ended && !st[1].rst && !st[2].rst && ms_h2_goaway_code(in, got) == -1);

  /* HEADERS depending on its own stream is reset, but its header block still updates the HPACK table: the next
   * stream's reference to the field it added decodes. */
  static const uint8_t kSelf[5] = {0x00U, 0x00U, 0x00U, 0x01U, 15U};
  fp = ms_h2_commit(frames, 1U, true, false, kSelf);
  fp += ms_h2_commit(frames + fp, 3U, false, true, NULL);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_streams(in, got, st, 3U);
  CHECK(ms_h2_first_rst(in, got, 1U) == FEMU_H2_PROTOCOL_ERROR && st[0].hdr_len == 0U);
  CHECK(st[1].ended && !st[1].rst && ms_h2_goaway_code(in, got) == -1);

  /* A dependency on another stream is accepted. */
  static const uint8_t kOther[5] = {0x80U, 0x00U, 0x00U, 0x03U, 15U};
  fp = ms_h2_commit(frames, 1U, false, false, kOther);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_streams(in, got, st, 1U);
  CHECK(st[0].ended && !st[0].rst);

  /* A stream id the client skipped cannot be opened later (RFC 9113 5.1.1), but HEADERS on a stream that has closed
   * only resets that stream (5.1 allows either). */
  fp = ms_h2_commit(frames, 5U, false, false, NULL);
  fp += ms_h2_commit(frames + fp, 3U, false, false, NULL);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_streams(in, got, st, 3U);
  CHECK(st[2].ended && ms_h2_goaway_code(in, got) == FEMU_H2_PROTOCOL_ERROR && st[1].hdr_len == 0U);
  fp = ms_h2_commit(frames, 1U, false, false, NULL);
  fp += ms_h2_commit(frames + fp, 1U, false, false, NULL);
  fp += ms_h2_commit(frames + fp, 3U, false, false, NULL);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_streams(in, got, st, 3U);
  CHECK(ms_h2_first_rst(in, got, 1U) == FEMU_H2_STREAM_CLOSED && st[1].ended && ms_h2_goaway_code(in, got) == -1);

  /* The connection remembers the latest FEMU_H2_CLIENT_SID_GAPS skipped ranges: with one more, the oldest is
   * forgotten and a late HEADERS there is treated as a closed stream. Ranges of several ids count whole. */
  for (int extra = 0; extra <= 1; extra++) {
    fp = 0U;
    uint32_t sid = 1U;
    for (uint32_t g = 0U; g < FEMU_H2_CLIENT_SID_GAPS + (uint32_t)extra; g++) {
      sid += 2U * (2U + (g % 2U));
      fp += ms_h2_commit(frames + fp, sid, false, false, NULL);
    }
    fp += ms_h2_commit(frames + fp, 3U, false, false, NULL);
    CHECK(fp <= sizeof(frames));
    got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
    CHECK(ms_h2_goaway_code(in, got) == (extra ? -1L : (long)FEMU_H2_PROTOCOL_ERROR));
    CHECK(ms_h2_first_rst(in, got, 3U) == (extra ? (long)FEMU_H2_STREAM_CLOSED : -1L));
  }

  /* GOAWAY belongs to the connection: one on a stream is a connection error (RFC 9113 6.8). */
  femu_h2_write_frame_header(frames, 8U, FEMU_H2_FRAME_GOAWAY, 0U, 1U);
  memset(frames + 9U, 0, 8U);
  got = ms_h2_session(&srv, NULL, 0U, frames, 17U, in, sizeof(in));
  CHECK(ms_h2_goaway_code(in, got) == FEMU_H2_PROTOCOL_ERROR);
  /* ... and one too short for its last stream id and code is malformed; a well-formed one is no error. */
  femu_h2_write_frame_header(frames, 7U, FEMU_H2_FRAME_GOAWAY, 0U, 0U);
  got = ms_h2_session(&srv, NULL, 0U, frames, 16U, in, sizeof(in));
  CHECK(ms_h2_goaway_code(in, got) == FEMU_H2_FRAME_SIZE_ERROR);
  femu_h2_write_frame_header(frames, 8U, FEMU_H2_FRAME_GOAWAY, 0U, 0U);
  fp = 17U + ms_h2_commit(frames + 17U, 1U, false, false, NULL);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  CHECK(ms_h2_goaway_code(in, got) == -1);
  femu_server_destroy(&srv);
}

/* Encode one literal header without indexing (new name) into `out`. */
static size_t ms_hp_new(uint8_t *out, const char *name, const char *val) {
  size_t nlen = strlen(name);
  size_t vlen = strlen(val);
  size_t p = 0U;
  out[p++] = 0x00U;
  if (nlen < 127U) {
    out[p++] = (uint8_t)nlen;
  } else {
    out[p++] = 127U;
    size_t rem = nlen - 127U;
    while (rem >= 128U) { out[p++] = (uint8_t)(0x80U | (rem & 0x7FU)); rem >>= 7U; }
    out[p++] = (uint8_t)rem;
  }
  memcpy(out + p, name, nlen);
  p += nlen;
  if (vlen < 127U) {
    out[p++] = (uint8_t)vlen;
  } else {
    out[p++] = 127U;
    size_t rem = vlen - 127U;
    while (rem >= 128U) { out[p++] = (uint8_t)(0x80U | (rem & 0x7FU)); rem >>= 7U; }
    out[p++] = (uint8_t)rem;
  }
  memcpy(out + p, val, vlen);
  p += vlen;
  return p;
}

static size_t ms_h2_rest_req(uint8_t *out, uint32_t sid, const char *method, const char *path,
                             const char *auth, const char *ct, const char *origin,
                             const char *cl_override, const uint8_t *body, size_t body_len) {
  static uint8_t hb[4096];
  size_t b = 0U;
  b += ms_hp_lit(hb + b, 2U, (const uint8_t *)method, strlen(method));
  hb[b++] = 0x86U; /* :scheme http */
  b += ms_hp_lit(hb + b, 4U, (const uint8_t *)path, strlen(path));
  b += ms_hp_lit(hb + b, 1U, (const uint8_t *)"localhost", 9U);
  if (ct != NULL) b += ms_hp_lit(hb + b, 31U, (const uint8_t *)ct, strlen(ct));
  if (auth != NULL) b += ms_hp_lit(hb + b, 23U, (const uint8_t *)auth, strlen(auth));
  if (origin != NULL) b += ms_hp_new(hb + b, "origin", origin);
  if (cl_override != NULL) b += ms_hp_lit(hb + b, 28U, (const uint8_t *)cl_override, strlen(cl_override));
  uint8_t hflags = FEMU_H2_FLAG_END_HEADERS | ((body_len == 0U && cl_override == NULL) ? FEMU_H2_FLAG_END_STREAM : 0U);
  size_t p = 0U;
  femu_h2_write_frame_header(out + p, (uint32_t)b, FEMU_H2_FRAME_HEADERS, hflags, sid);
  memcpy(out + p + 9U, hb, b);
  p += 9U + b;
  if ((hflags & FEMU_H2_FLAG_END_STREAM) == 0U) {
    femu_h2_write_frame_header(out + p, (uint32_t)body_len, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
    if (body_len > 0U) memcpy(out + p + 9U, body, body_len);
    p += 9U + body_len;
  }
  return p;
}

typedef struct {
  uint8_t hdr[2048];
  size_t hdr_len;
  size_t hdr_frames;
  uint8_t data[8192];
  size_t data_len;
  size_t data_frames;
  bool ended;
  bool rst;
  uint32_t rst_code;
} ms_h2_rest_stream_t;

static void ms_h2_collect_rest_stream(const uint8_t *in, size_t got, uint32_t sid, ms_h2_rest_stream_t *s) {
  memset(s, 0, sizeof(*s));
  size_t pos = 0U;
  while (pos + 9U <= got) {
    femu_h2_frame_hdr_t fh;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(in + pos, got - pos), &fh) == FEMU_WIRE_OK);
    if (pos + 9U + fh.length > got) break;
    if (fh.stream_id == sid) {
      const uint8_t *p = in + pos + 9U;
      if (fh.type == FEMU_H2_FRAME_HEADERS) {
        s->hdr_frames++;
        if (s->hdr_len + fh.length <= sizeof(s->hdr)) {
          memcpy(s->hdr + s->hdr_len, p, fh.length);
          s->hdr_len += fh.length;
        }
      } else if (fh.type == FEMU_H2_FRAME_DATA) {
        s->data_frames++;
        if (s->data_len + fh.length <= sizeof(s->data)) {
          memcpy(s->data + s->data_len, p, fh.length);
          s->data_len += fh.length;
        }
      } else if (fh.type == FEMU_H2_FRAME_RST_STREAM && fh.length == 4U) {
        s->rst = true;
        s->rst_code = (((uint32_t)p[0]) << 24U) | (((uint32_t)p[1]) << 16U) | (((uint32_t)p[2]) << 8U) | p[3];
      }
      if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) s->ended = true;
    }
    pos += 9U + fh.length;
  }
}

static FEMU_TEST_NOINLINE void test_mut_server_h2_rest(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-h2rest";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  static uint8_t frames[65536], in[131072];
  static ms_h2_rest_stream_t rs;

  /* 1. GET / readiness over h2c returns 200 + DATA {"emulator":"firestore"} (no gRPC trailers, no connection headers). */
  size_t fp = ms_h2_rest_req(frames, 1U, "GET", "/", NULL, NULL, "http://localhost:3000", NULL, NULL, 0U);
  size_t got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_collect_rest_stream(in, got, 1U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && rs.data_frames == 1U);
  CHECK(rs.data_len == 24U && memcmp(rs.data, "{\"emulator\":\"firestore\"}", 24U) == 0);
  CHECK(ms_has(rs.hdr, rs.hdr_len, "http://localhost:3000"));
  CHECK(!ms_has(rs.hdr, rs.hdr_len, "connection") && !ms_has(rs.hdr, rs.hdr_len, "keep-alive") &&
        !ms_has(rs.hdr, rs.hdr_len, "transfer-encoding") && !ms_has(rs.hdr, rs.hdr_len, "grpc-status"));

  /* 2. PATCH document, GET document, GET missing (404), OPTIONS (204), HEAD doc (404), mixed with gRPC on same conn. */
  static const char kDoc[] = "/v1/projects/demo-h2rest/databases/(default)/documents/items/doc1";
  static const char kBody[] = "{\"fields\":{\"msg\":{\"stringValue\":\"hello-h2c\"}}}";
  fp = 0U;
  fp += ms_h2_rest_req(frames + fp, 1U, "PATCH", kDoc, "Bearer owner", "application/json", NULL, NULL,
                       (const uint8_t *)kBody, sizeof(kBody) - 1U);
  fp += ms_h2_commit(frames + fp, 3U, false, false, NULL); /* gRPC stream interleaved on same h2c connection */
  fp += ms_h2_rest_req(frames + fp, 5U, "GET", kDoc, "Bearer owner", NULL, NULL, NULL, NULL, 0U);
  fp += ms_h2_rest_req(frames + fp, 7U, "GET", "/v1/projects/demo-h2rest/databases/(default)/documents/items/absent",
                       "Bearer owner", NULL, NULL, NULL, NULL, 0U);
  fp += ms_h2_rest_req(frames + fp, 9U, "OPTIONS", kDoc, NULL, NULL, "http://localhost:5173", NULL, NULL, 0U);
  fp += ms_h2_rest_req(frames + fp, 11U, "HEAD", kDoc, "Bearer owner", NULL, NULL, NULL, NULL, 0U);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));

  ms_h2_collect_rest_stream(in, got, 1U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && rs.data_frames >= 1U);
  CHECK(ms_has(rs.data, rs.data_len, "\"hello-h2c\""));

  ms_h2_collect_rest_stream(in, got, 3U, &rs);
  CHECK(rs.ended && !rs.rst && ms_has(rs.hdr, rs.hdr_len, "grpc-status"));

  ms_h2_collect_rest_stream(in, got, 5U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && ms_has(rs.data, rs.data_len, "\"hello-h2c\""));

  ms_h2_collect_rest_stream(in, got, 7U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && ms_has(rs.data, rs.data_len, "\"NOT_FOUND\""));

  ms_h2_collect_rest_stream(in, got, 9U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && rs.data_frames == 0U && rs.hdr[0] == 0x89U);

  ms_h2_collect_rest_stream(in, got, 11U, &rs);
  /* RFC 9113 §8.1: HEAD response carries content-length: 10 in HEADERS with END_STREAM and zero DATA frames. */
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && rs.data_frames == 0U && rs.data_len == 0U &&
        ms_has(rs.hdr, rs.hdr_len, "10"));

  /* 3. Content-length mismatch on h2c REST resets only that stream with PROTOCOL_ERROR. */
  fp = ms_h2_rest_req(frames, 1U, "POST", "/v1/projects/demo-h2rest/databases/(default)/documents:commit",
                      "Bearer owner", "application/json", NULL, "99", (const uint8_t *)"{}", 2U);
  fp += ms_h2_rest_req(frames + fp, 3U, "GET", "/", NULL, NULL, NULL, NULL, NULL, 0U);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_collect_rest_stream(in, got, 1U, &rs);
  CHECK(rs.rst && rs.rst_code == FEMU_H2_PROTOCOL_ERROR);
  ms_h2_collect_rest_stream(in, got, 3U, &rs);
  CHECK(rs.ended && !rs.rst && rs.data_len == 24U);

  /* 4. Flow control: small peer initial stream window (32 bytes) splits response across WINDOW_UPDATEs. */
  {
    const uint32_t settings[2] = {0x4U, 32U};
    int fd = m7_connect_loopback(srv.bound_firestore_port);
    uint8_t init_buf[64];
    size_t ip = 0U;
    memcpy(init_buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
    ip += 24U;
    femu_h2_write_frame_header(init_buf + ip, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
    ip += 9U;
    init_buf[ip++] = 0x00U; init_buf[ip++] = 0x04U;
    init_buf[ip++] = 0U; init_buf[ip++] = 0U; init_buf[ip++] = 0U; init_buf[ip++] = (uint8_t)settings[1];
    m7_send_all(&srv, fd, (const char *)init_buf, ip);
    fp = ms_h2_rest_req(frames, 1U, "GET", kDoc, "Bearer owner", NULL, NULL, NULL, NULL, 0U);
    m7_send_all(&srv, fd, (const char *)frames, fp);
    size_t total_got = 0U;
    for (int step = 0; step < 30; step++) {
      (void)femu_server_step(&srv, 2);
      ssize_t r = read(fd, in + total_got, sizeof(in) - total_got);
      if (r > 0) total_got += (size_t)r;
    }
    ms_h2_collect_rest_stream(in, total_got, 1U, &rs);
    /* Must have sent HEADERS + first 32 bytes of DATA, and paused before END_STREAM. */
    CHECK(rs.hdr_frames == 1U && rs.data_len == 32U && !rs.ended && !rs.rst);
    /* Send stream WINDOW_UPDATE to let the remainder finish. */
    uint8_t wu[13];
    femu_h2_write_frame_header(wu, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 1U);
    wu[9] = 0U; wu[10] = 0U; wu[11] = 0x10U; wu[12] = 0x00U;
    m7_send_all(&srv, fd, (const char *)wu, sizeof(wu));
    for (int step = 0; step < 30 && !rs.ended; step++) {
      (void)femu_server_step(&srv, 2);
      ssize_t r = read(fd, in + total_got, sizeof(in) - total_got);
      if (r > 0) {
        total_got += (size_t)r;
        ms_h2_collect_rest_stream(in, total_got, 1U, &rs);
      }
    }
    CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && rs.data_frames >= 2U &&
          ms_has(rs.data, rs.data_len, "\"hello-h2c\""));
    close(fd);
    for (int step = 0; step < 10; step++) (void)femu_server_step(&srv, 1);
  }

  /* 5. Long REST path (> 256 bytes with query mask) succeeds on h2c without hitting gRPC's 256-byte path cap. */
  char long_path[400];
  int lp = snprintf(long_path, sizeof(long_path), "%s?mask.fieldPaths=msg", kDoc);
  while (lp > 0 && lp < 290) lp += snprintf(long_path + lp, sizeof(long_path) - (size_t)lp, "&mask.fieldPaths=msg");
  fp = ms_h2_rest_req(frames, 1U, "GET", long_path, "Bearer owner", NULL, NULL, NULL, NULL, 0U);
  got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
  ms_h2_collect_rest_stream(in, got, 1U, &rs);
  CHECK(rs.ended && !rs.rst && rs.hdr_frames == 1U && ms_has(rs.data, rs.data_len, "\"hello-h2c\""));

  /* 6. Client RST_STREAM while a REST response is paused on flow control tears down cleanly and spares siblings. */
  {
    int fd = m7_connect_loopback(srv.bound_firestore_port);
    uint8_t init_buf[64];
    size_t ip = 0U;
    memcpy(init_buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24U);
    ip += 24U;
    femu_h2_write_frame_header(init_buf + ip, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
    ip += 9U;
    init_buf[ip++] = 0x00U; init_buf[ip++] = 0x04U;
    init_buf[ip++] = 0U; init_buf[ip++] = 0U; init_buf[ip++] = 0U; init_buf[ip++] = 32U;
    m7_send_all(&srv, fd, (const char *)init_buf, ip);
    fp = ms_h2_rest_req(frames, 1U, "GET", kDoc, "Bearer owner", NULL, NULL, NULL, NULL, 0U);
    m7_send_all(&srv, fd, (const char *)frames, fp);
    size_t total_got = 0U;
    for (int step = 0; step < 25; step++) {
      (void)femu_server_step(&srv, 2);
      ssize_t r = read(fd, in + total_got, sizeof(in) - total_got);
      if (r > 0) total_got += (size_t)r;
    }
    ms_h2_collect_rest_stream(in, total_got, 1U, &rs);
    CHECK(rs.hdr_frames == 1U && rs.data_len == 32U && !rs.ended);
    /* Reset stream 1 and open stream 3 (GET /, 24B fits inside 32B window). */
    uint8_t rst_and_s3[512];
    size_t rp = 0U;
    femu_h2_write_frame_header(rst_and_s3 + rp, 4U, FEMU_H2_FRAME_RST_STREAM, 0U, 1U);
    rst_and_s3[rp + 9U] = 0U; rst_and_s3[rp + 10U] = 0U; rst_and_s3[rp + 11U] = 0U; rst_and_s3[rp + 12U] = 8U; /* CANCEL */
    rp += 13U;
    rp += ms_h2_rest_req(rst_and_s3 + rp, 3U, "GET", "/", NULL, NULL, NULL, NULL, NULL, 0U);
    m7_send_all(&srv, fd, (const char *)rst_and_s3, rp);
    for (int step = 0; step < 30; step++) {
      (void)femu_server_step(&srv, 2);
      ssize_t r = read(fd, in + total_got, sizeof(in) - total_got);
      if (r > 0) total_got += (size_t)r;
      ms_h2_collect_rest_stream(in, total_got, 3U, &rs);
      if (rs.ended) break;
    }
    CHECK(rs.ended && !rs.rst && rs.data_len == 24U);
    close(fd);
    for (int step = 0; step < 10; step++) (void)femu_server_step(&srv, 1);
    CHECK(srv.inflight_h2_data_bytes == 0U);
  }

  /* 7. Request trailers on h2c REST (HEADERS -> DATA -> trailing HEADERS with END_STREAM). */
  {
    static uint8_t hb[512];
    size_t b = 0U;
    b += ms_hp_lit(hb + b, 2U, (const uint8_t *)"PATCH", 5U);
    hb[b++] = 0x86U;
    b += ms_hp_lit(hb + b, 4U, (const uint8_t *)kDoc, sizeof(kDoc) - 1U);
    b += ms_hp_lit(hb + b, 1U, (const uint8_t *)"localhost", 9U);
    b += ms_hp_lit(hb + b, 31U, (const uint8_t *)"application/json", 16U);
    b += ms_hp_lit(hb + b, 23U, (const uint8_t *)"Bearer owner", 12U);
    static const char kTrBody[] = "{\"fields\":{\"msg\":{\"stringValue\":\"via-trailers\"}}}";
    fp = 0U;
    femu_h2_write_frame_header(frames + fp, (uint32_t)b, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
    memcpy(frames + fp + 9U, hb, b);
    fp += 9U + b;
    femu_h2_write_frame_header(frames + fp, (uint32_t)(sizeof(kTrBody) - 1U), FEMU_H2_FRAME_DATA, 0U, 1U);
    memcpy(frames + fp + 9U, kTrBody, sizeof(kTrBody) - 1U);
    fp += 9U + sizeof(kTrBody) - 1U;
    size_t tb = ms_hp_new(hb, "x-req-trailer", "done");
    femu_h2_write_frame_header(frames + fp, (uint32_t)tb, FEMU_H2_FRAME_HEADERS,
                               FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, 1U);
    memcpy(frames + fp + 9U, hb, tb);
    fp += 9U + tb;
    got = ms_h2_session(&srv, NULL, 0U, frames, fp, in, sizeof(in));
    ms_h2_collect_rest_stream(in, got, 1U, &rs);
    CHECK(rs.ended && !rs.rst && ms_has(rs.data, rs.data_len, "\"via-trailers\""));
  }

  /* 8. Direct unit checks for `femu_h2_encode_rest_headers_frames`: forbidden headers stripped, lowercase, CONTINUATION. */
  {
    femu_http_header_t hdrs[8] = {
        {femu_slice_from_cstr("Connection"), femu_slice_from_cstr("keep-alive")},
        {femu_slice_from_cstr("Keep-Alive"), femu_slice_from_cstr("timeout=5")},
        {femu_slice_from_cstr("Proxy-Connection"), femu_slice_from_cstr("keep-alive")},
        {femu_slice_from_cstr("Transfer-Encoding"), femu_slice_from_cstr("chunked")},
        {femu_slice_from_cstr("Upgrade"), femu_slice_from_cstr("h2c")},
        {femu_slice_from_cstr("TE"), femu_slice_from_cstr("trailers")},
        {femu_slice_from_cstr(":bogus"), femu_slice_from_cstr("x")},
        {femu_slice_from_cstr("X-Custom-Mix"), femu_slice_from_cstr("Val1")},
    };
    uint8_t *enc = NULL;
    size_t enc_len = 0U;
    CHECK(!femu_h2_encode_rest_headers_frames(0U, 200U, NULL, NULL, 0U, 0U, 16384U, &enc, &enc_len));
    CHECK(!femu_h2_encode_rest_headers_frames(2U, 200U, NULL, NULL, 0U, 0U, 16384U, &enc, &enc_len));
    CHECK(!femu_h2_encode_rest_headers_frames(1U, 204U, NULL, NULL, 0U, 1U, 16384U, &enc, &enc_len));
    CHECK(femu_h2_encode_rest_headers_frames(1U, 200U, "application/json", hdrs, 8U, 5U, 16384U, &enc, &enc_len));
    CHECK(enc != NULL && enc_len > 9U);
    CHECK(ms_has(enc, enc_len, "x-custom-mix") && ms_has(enc, enc_len, "Val1"));
    CHECK(!ms_has(enc, enc_len, "connection") && !ms_has(enc, enc_len, "Connection") &&
          !ms_has(enc, enc_len, "keep-alive") && !ms_has(enc, enc_len, "transfer-encoding") &&
          !ms_has(enc, enc_len, "upgrade") && !ms_has(enc, enc_len, ":bogus"));
    free(enc);

    /* Large response header block (> 16384 bytes) splits cleanly into HEADERS + CONTINUATION. */
    static uint8_t big_val[9000];
    memset(big_val, 'a', sizeof(big_val));
    femu_http_header_t big_hdrs[2] = {
        {femu_slice_from_cstr("X-Big-1"), femu_slice_from_bytes(big_val, sizeof(big_val))},
        {femu_slice_from_cstr("X-Big-2"), femu_slice_from_bytes(big_val, sizeof(big_val))},
    };
    enc = NULL;
    enc_len = 0U;
    CHECK(femu_h2_encode_rest_headers_frames(1U, 204U, NULL, big_hdrs, 2U, 0U, 16384U, &enc, &enc_len));
    femu_h2_frame_hdr_t fh1, fh2;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(enc, enc_len), &fh1) == FEMU_WIRE_OK);
    CHECK(fh1.type == FEMU_H2_FRAME_HEADERS && fh1.length == 16384U &&
          (fh1.flags & FEMU_H2_FLAG_END_STREAM) != 0U && (fh1.flags & FEMU_H2_FLAG_END_HEADERS) == 0U);
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(enc + 9U + fh1.length, enc_len - 9U - fh1.length), &fh2) == FEMU_WIRE_OK);
    CHECK(fh2.type == FEMU_H2_FRAME_CONTINUATION && (fh2.flags & FEMU_H2_FLAG_END_HEADERS) != 0U &&
          (fh2.flags & FEMU_H2_FLAG_END_STREAM) == 0U);
    free(enc);
  }

  femu_server_destroy(&srv);
}
