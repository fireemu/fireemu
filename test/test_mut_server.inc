/* Mutation-testing regressions for femu_server.c (listeners, HTTP/1 and h2c connections, origin gate) and
   femu_functions_runtime.c (Functions port and worker runtime).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_SERVER and in
   test/suites/25-mut-server.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_SERVER(X) \
  X(test_mut_server_boundaries)        \
  X(test_mut_server_conn_table)        \
  X(test_mut_server_h2_header_limits)  \
  X(test_mut_server_h2_origin_windows)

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
