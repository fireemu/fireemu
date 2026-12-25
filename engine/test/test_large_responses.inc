/* Answers over the 16 MiB a connection may queue: they are sent whole, over every transport, and a client that does not
   read piles up no more than one of them. test/test_main.c includes this file; each suite is listed in
   FEMU_TEST_SUITES_LARGE_RESPONSES and in test/suites/49x-large-responses.suite. */

#define FEMU_TEST_SUITES_LARGE_RESPONSES(X) \
  X(test_large_responses_http1) \
  X(test_large_responses_http2) \
  X(test_large_responses_budget) \
  X(test_large_responses_pipeline) \
  X(test_large_responses_database) \
  X(test_large_responses_event_stream) \
  X(test_large_responses_websocket) \
  X(test_large_responses_websocket_bound)

enum { LR_DOCUMENTS = 20, LR_TEXT = 1000000, LR_TOTAL = LR_DOCUMENTS * LR_TEXT, LR_ROOM = 3 * (LR_TOTAL + 100000) };

/* What a connection received, and whether the server ended it. */
typedef struct {
  uint8_t *bytes;
  size_t len;
  bool ended;
} lr_input_t;

static void lr_read(femu_server_t *srv, int fd, lr_input_t *in) {
  (void)femu_server_step(srv, 0);
  for (;;) {
    ssize_t n = read(fd, in->bytes + in->len, LR_ROOM - in->len);
    if (n == 0) in->ended = true;
    if (n <= 0) return;
    in->len += (size_t)n;
  }
}

/* The next whole HTTP/1 answer from `*at`: its status and the number of `z`, the only letter of the stored texts. */
static bool lr_answer(const lr_input_t *in, size_t *at, unsigned *status, size_t *letters) {
  const char *text = (const char *)in->bytes + *at;
  const char *end = in->len > *at ? memmem(text, in->len - *at, "\r\n\r\n", 4U) : NULL;
  if (!end) return false;
  char head[2048];
  size_t head_len = (size_t)(end + 4 - text);
  CHECK(head_len < sizeof(head));
  memcpy(head, text, head_len);
  head[head_len] = 0;
  const char *size = strcasestr(head, "content-length: ");
  CHECK(sscanf(head, "HTTP/1.1 %u", status) == 1 && size);
  size_t body = strtoul(size + 16, NULL, 10);
  if (in->len - *at - head_len < body) return false;
  *letters = 0;
  for (size_t i = 0; i < body; ++i) *letters += end[4 + i] == 'z';
  *at += head_len + body;
  return true;
}

static femu_conn_t *lr_conn(femu_server_t *srv) {
  femu_conn_t *found = NULL;
  for (size_t i = 0; i < srv->max_conns; ++i)
    if (srv->conns[i].active) {
      CHECK(!found);
      found = &srv->conns[i];
    }
  return found;
}

typedef struct {
  bool large[3];
  unsigned count;
  char reader[16], input[16], tail[16];
} lr_row_t;

static void lr_read_some(femu_server_t *srv, int fd, lr_input_t *in, size_t most) {
  (void)femu_server_step(srv, 0);
  ssize_t n = read(fd, in->bytes + in->len, most);
  if (n == 0) in->ended = true;
  if (n > 0) in->len += (size_t)n;
}

/* Without a read, at most one large answer is held and the requests behind it wait. */
static void lr_hold(femu_server_t *srv, const lr_row_t *row) {
  femu_conn_t *c = NULL;
  for (int turn = 0; turn < 5000 && !(c && c->large_output); ++turn) {
    (void)femu_server_step(srv, 1);
    c = lr_conn(srv);
  }
  CHECK(c && c->large_output);
  for (int turn = 0; turn < 50; ++turn) (void)femu_server_step(srv, 0);
  unsigned first = 0;
  while (!row->large[first]) ++first;
  CHECK(c->active && c->large_output && c->wlen > LR_TOTAL && c->wlen < LR_TOTAL + 100000 && (c->rlen > 0U) == (first + 1U < row->count || !strcmp(row->tail, "partial")));
}

/* The requests of one row, all sent at once. */
static void lr_pipelined(femu_server_t *srv, uint16_t port, const char *large, const char *small, unsigned small_status,
                         const lr_row_t *row, lr_input_t *in) {
  char request[2048];
  size_t n = 0;
  bool half_closed = !strcmp(row->input, "half_closed"), close_header = !strcmp(row->input, "close_header");
  for (unsigned i = 0; i < row->count; ++i)
    n += (size_t)snprintf(request + n, sizeof(request) - n, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\n%s\r\n",
                          row->large[i] ? large : small, close_header && i + 1U == row->count ? "Connection: close\r\n" : "");
  bool partial = !strcmp(row->tail, "partial");
  if (partial) n += (size_t)snprintf(request + n, sizeof(request) - n, "GET %s HTTP/1.1\r\nHost: loc", small);
  int fd = m7_connect_loopback(port);
  m7_send_all(srv, fd, request, n);
  if (half_closed) CHECK(shutdown(fd, SHUT_WR) == 0);
  bool any = row->large[0] || row->large[1] || row->large[2];
  if (!strcmp(row->reader, "late") && any) lr_hold(srv, row);
  in->len = 0;
  in->ended = false;
  size_t at = 0, letters;
  unsigned status, answers = 0;
  bool pieces = !strcmp(row->reader, "in_pieces");
  for (int turn = 0; turn < 200000 && answers < row->count; ++turn) {
    if (pieces) lr_read_some(srv, fd, in, 50000U);
    else lr_read(srv, fd, in);
    while (answers < row->count && lr_answer(in, &at, &status, &letters)) {
      CHECK(status == (row->large[answers] ? 200U : small_status) && letters == (row->large[answers] ? LR_TOTAL : 0U));
      ++answers;
    }
  }
  CHECK(answers == row->count && at == in->len);
  if (half_closed || close_header) {
    for (int turn = 0; turn < 5000 && !in->ended; ++turn) lr_read(srv, fd, in);
    CHECK(in->ended && in->len == at);
  } else {
    /* The buffer of a large answer is given back, and the connection still serves. */
    for (int turn = 0; turn < 20; ++turn) (void)femu_server_step(srv, 0);
    const femu_conn_t *c = lr_conn(srv);
    CHECK(c && !c->large_output && c->wcap < LR_TOTAL);
    n = partial ? (size_t)snprintf(request, sizeof(request), "alhost\r\nAuthorization: Bearer owner\r\n\r\n")
                : (size_t)snprintf(request, sizeof(request), "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\n\r\n", small);
    m7_send_all(srv, fd, request, n);
    for (int turn = 0; turn < 5000 && !lr_answer(in, &at, &status, &letters); ++turn) lr_read(srv, fd, in);
    CHECK(at == in->len && status == small_status);
  }
  close(fd);
  for (int turn = 0; turn < 5000 && lr_conn(srv); ++turn) (void)femu_server_step(srv, 1);
  CHECK(!lr_conn(srv));
}

/* Runs the rows of verification/pict/large-output-hold.tsv that name `port_name`. */
static void lr_rows(femu_server_t *srv, uint16_t port, const char *port_name, const char *large, const char *small, unsigned small_status) {
  FILE *table = fopen("verification/pict/large-output-hold.tsv", "r");
  char line[256], name[16], answer[3][8];
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  unsigned ran = 0;
  CHECK(table && in.bytes && fgets(line, sizeof(line), table));
  while (fgets(line, sizeof(line), table)) {
    lr_row_t row = {{false}, 0, "", "", ""};
    CHECK(sscanf(line, "%15s %7s %7s %7s %15s %15s %15s", name, answer[0], answer[1], answer[2], row.reader, row.input, row.tail) == 7);
    if (strcmp(name, port_name)) continue;
    for (unsigned i = 0; i < 3 && strcmp(answer[i], "none"); ++i, ++row.count) row.large[i] = !strcmp(answer[i], "large");
    lr_pipelined(srv, port, large, small, small_status, &row, &in);
    ++ran;
  }
  CHECK(ran >= 6U);
  fclose(table);
  free(in.bytes);
}

static void lr_firestore(femu_server_t *srv, femu_profile_t *profile) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  femu_profile_init(profile);
  cfg.project_id = "p1";
  cfg.profile = profile;
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  CHECK(femu_server_init(srv, &cfg));
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U << 20));
  char *body = malloc(LR_TEXT + 64U), path[128];
  CHECK(body);
  size_t n = (size_t)snprintf(body, 64U, "{\"fields\":{\"t\":{\"stringValue\":\"");
  memset(body + n, 'z', LR_TEXT);
  memcpy(body + n + LR_TEXT, "\"}}}", 5U);
  for (unsigned i = 0; i < LR_DOCUMENTS; ++i) {
    femu_slice_t out;
    snprintf(path, sizeof(path), FSC_DOCS "/big/d%u", i);
    CHECK(fsc_req(&srv->services, &arena, cfg.clock_start, "PATCH", path, "", "owner", body, &out) == 200U);
    femu_arena_reset_state(&arena);
  }
  free(body);
  femu_arena_destroy(&arena);
}

/* Connects a client whose sockets hold little. Linux grows them to 10 MB, which would hide what the server still holds. */
static int lr_connect_narrow(femu_server_t *srv, uint16_t port) {
  const int room = 262144;
  int fd = m7_connect_loopback(port);
  for (int turn = 0; turn < 5000 && !lr_conn(srv); ++turn) (void)femu_server_step(srv, 1);
  const femu_conn_t *c = lr_conn(srv);
  CHECK(c && !setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room)) && !setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &room, sizeof(room)));
  return fd;
}

/* Two answers of 10 MB that fit one by one: the second goes over the limit behind the first, and the third waits. */
static void lr_piled_up(femu_server_t *srv) {
  static const char *const kPaths[] = {FSC_DOCS "/big?pageSize=10", FSC_DOCS "/big?pageSize=10", FSC_DOCS "/big/none"};
  enum { HALF = 10 * LR_TEXT };
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  CHECK(in.bytes);
  char request[1024];
  size_t n = 0, at = 0, letters;
  for (int i = 0; i < 3; ++i)
    n += (size_t)snprintf(request + n, sizeof(request) - n, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\n\r\n", kPaths[i]);
  int fd = lr_connect_narrow(srv, srv->bound_firestore_port);
  m7_send_all(srv, fd, request, n);
  for (int turn = 0; turn < 500; ++turn) (void)femu_server_step(srv, 1);
  const femu_conn_t *c = lr_conn(srv);
  CHECK(c && c->large_output && c->rlen > 0U && c->wlen - c->wpos > femu_server_conn_write_limit(c));
  for (int i = 0; i < 3; ++i) {
    unsigned status = 0;
    for (int turn = 0; turn < 200000 && !lr_answer(&in, &at, &status, &letters); ++turn) lr_read(srv, fd, &in);
    CHECK(status == (i < 2 ? 200U : 404U) && (i < 2 ? letters >= HALF && letters - HALF <= 100U : letters == 0U));
  }
  CHECK(at == in.len && !in.ended);
  close(fd);
  for (int turn = 0; turn < 5000 && lr_conn(srv); ++turn) (void)femu_server_step(srv, 1);
  free(in.bytes);
}

static FEMU_TEST_NOINLINE void test_large_responses_http1(void) {
  femu_server_t srv;
  femu_profile_t profile;
  lr_firestore(&srv, &profile);
  lr_rows(&srv, srv.bound_firestore_port, "firestore", FSC_DOCS "/big?pageSize=100", FSC_DOCS "/big/none", 404U);
  lr_piled_up(&srv);
  femu_server_destroy(&srv);
}

static size_t lr_window(uint8_t *out, uint32_t stream, uint32_t more) {
  femu_h2_write_frame_header(out, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, stream);
  for (int i = 0; i < 4; ++i) out[9 + i] = (uint8_t)(more >> (24 - 8 * i));
  return 13U;
}

/* The letters and bytes of DATA per stream (1, 3, 5), and which streams ended. */
static void lr_frames(const lr_input_t *in, size_t letters[3], size_t bytes[3], bool ended[3]) {
  size_t at = 0;
  memset(letters, 0, 3 * sizeof(*letters));
  memset(bytes, 0, 3 * sizeof(*bytes));
  memset(ended, 0, 3 * sizeof(*ended));
  while (in->len - at >= 9U) {
    femu_h2_frame_hdr_t f;
    CHECK(femu_h2_parse_frame_header(femu_slice_from_bytes(in->bytes + at, in->len - at), &f) == FEMU_WIRE_OK);
    if (in->len - at - 9U < f.length) return;
    CHECK(f.type != FEMU_H2_FRAME_RST_STREAM && f.type != FEMU_H2_FRAME_GOAWAY);
    if (f.stream_id) {
      size_t s = (f.stream_id - 1U) / 2U;
      CHECK(s < 3U);
      if (f.type == FEMU_H2_FRAME_DATA) {
        bytes[s] += f.length;
        for (size_t i = 0; i < f.length; ++i) letters[s] += in->bytes[at + 9U + i] == 'z';
      }
      if (f.flags & FEMU_H2_FLAG_END_STREAM) ended[s] = true;
    }
    at += 9U + f.length;
  }
}

/* While a client reads nothing, an answer of up to 16 MiB counts in the shared budget and a larger one does not. */
static FEMU_TEST_NOINLINE void test_large_responses_budget(void) {
  femu_server_t srv;
  femu_profile_t profile;
  lr_firestore(&srv, &profile);
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  CHECK(in.bytes);
  uint8_t out[1024];
  size_t counted = 0;
  int fd = m7_connect_loopback(srv.bound_firestore_port);
  static const char *const kPaths[] = {FSC_DOCS "/big?pageSize=1", FSC_DOCS "/big?pageSize=100", FSC_DOCS "/big?pageSize=2"};
  static const unsigned kDocuments[] = {1, LR_DOCUMENTS, 2};
  for (uint32_t i = 0; i < 3; ++i) {
    size_t n = i ? 0U : si_h2_preface(out);
    n += si_h2_call(out + n, 1U + 2U * i, kPaths[i], false, "application/json", "Bearer owner", true);
    m7_send_all(&srv, fd, (const char *)out, n);
    for (int turn = 0; turn < 200; ++turn) (void)femu_server_step(&srv, 1);
    size_t grown = srv.inflight_h2_data_bytes - counted, letters = kDocuments[i] * (size_t)LR_TEXT;
    CHECK(i == 1 ? grown == 0U : grown > letters && grown < letters + 10000U);
    counted += grown;
  }
  /* The windows open: all three arrive whole, and the budget is given back. */
  femu_h2_write_frame_header(out, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  memcpy(out + 9U, "\x00\x04\x7f\xff\xff\xff", 6U);
  m7_send_all(&srv, fd, (const char *)out, 15U + lr_window(out + 15U, 0U, 0x7fff0000U - 65535U));
  size_t letters[3], bytes[3];
  bool ended[3] = {false};
  for (int turn = 0; turn < 200000 && !(ended[0] && ended[1] && ended[2]); ++turn) {
    lr_read(&srv, fd, &in);
    CHECK(!in.ended);
    if (turn % 200 == 199) lr_frames(&in, letters, bytes, ended);
  }
  lr_frames(&in, letters, bytes, ended);
  /* A page that is not the last one also has a token, which may contain the letter. */
  for (int i = 0; i < 3; ++i) {
    size_t texts = kDocuments[i] * (size_t)LR_TEXT;
    CHECK(ended[i] && letters[i] >= texts && letters[i] - texts <= (i == 1 ? 0U : 100U));
  }
  for (int turn = 0; turn < 100; ++turn) (void)femu_server_step(&srv, 0);
  CHECK(srv.inflight_h2_data_bytes == 0U);
  close(fd);
  free(in.bytes);
  femu_server_destroy(&srv);
}

/* ExecutePipeline over gRPC encodes a batch only when the client has room for it, so one batch is held at a time. */
static FEMU_TEST_NOINLINE void test_large_responses_pipeline(void) {
  femu_server_t srv;
  femu_profile_t profile;
  lr_firestore(&srv, &profile);
  srv.services.profile.firestore_enterprise = true;
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  CHECK(in.bytes);
  static const char kRequest[] = "\x0a\x1fprojects/p1/databases/(default)\x12\x18\x0a\x16\x0a\x14\x0a\x0a" "collection\x12\x06\x2a\x04/big";
  uint8_t out[1024], message[128];
  size_t length = sizeof(kRequest) - 1U, n = si_h2_preface(out);
  femu_grpc_write_frame_header(message, 0U, (uint32_t)length);
  memcpy(message + 5U, kRequest, length);
  n += si_h2_call(out + n, 1U, "/google.firestore.v1.Firestore/ExecutePipeline", true, "application/grpc", "Bearer owner", false);
  femu_h2_write_frame_header(out + n, (uint32_t)(length + 5U), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
  memcpy(out + n + 9U, message, length + 5U);
  n += 14U + length;
  int fd = m7_connect_loopback(srv.bound_firestore_port);
  m7_send_all(&srv, fd, (const char *)out, n);
  size_t letters[3], bytes[3];
  bool ended[3] = {false};
  for (int turn = 0; turn < 300; ++turn) lr_read(&srv, fd, &in);
  lr_frames(&in, letters, bytes, ended);
  CHECK(!ended[0] && bytes[0] == 65535U && srv.inflight_h2_data_bytes > LR_TEXT && srv.inflight_h2_data_bytes < LR_TOTAL / 2);
  femu_h2_write_frame_header(out, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  memcpy(out + 9U, "\x00\x04\x7f\xff\xff\xff", 6U);
  m7_send_all(&srv, fd, (const char *)out, 15U + lr_window(out + 15U, 0U, 0x7fff0000U - 65535U));
  for (int turn = 0; turn < 200000 && !ended[0]; ++turn) {
    lr_read(&srv, fd, &in);
    CHECK(!in.ended && srv.inflight_h2_data_bytes < LR_TOTAL / 2);
    if (turn % 200 == 199) lr_frames(&in, letters, bytes, ended);
  }
  CHECK(ended[0] && letters[0] == LR_TOTAL);
  for (int turn = 0; turn < 100; ++turn) (void)femu_server_step(&srv, 0);
  CHECK(srv.inflight_h2_data_bytes == 0U);
  close(fd);
  free(in.bytes);
  femu_server_destroy(&srv);
}

/* A REST read, a unary gRPC read and a streaming gRPC query over one connection, each over the limit. */
static FEMU_TEST_NOINLINE void test_large_responses_http2(void) {
  femu_server_t srv;
  femu_profile_t profile;
  lr_firestore(&srv, &profile);
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  CHECK(in.bytes);
  static const char parent[] = "projects/p1/databases/(default)/documents";
  uint8_t out[2048], message[256];
  size_t n = si_h2_preface(out), m = 5U;
  /* Windows for everything at once, so the server holds the answers and not the client. */
  femu_h2_write_frame_header(out + 24U, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  memcpy(out + n, "\x00\x04\x7f\xff\xff\xff", 6U);
  n += 6U;
  n += lr_window(out + n, 0U, 0x7fff0000U - 65535U);
  n += si_h2_call(out + n, 1U, FSC_DOCS "/big?pageSize=100", false, "application/json", "Bearer owner", true);
  n += si_h2_call(out + n, 3U, "/google.firestore.v1.Firestore/ListDocuments", true, "application/grpc", "Bearer owner", false);
  message[m++] = 0x0aU;
  message[m++] = (uint8_t)(sizeof(parent) - 1U);
  memcpy(message + m, parent, sizeof(parent) - 1U);
  m += sizeof(parent) - 1U;
  size_t shared = m;
  memcpy(message + m, "\x12\x03" "big\x18\x64", 7U);
  m += 7U;
  femu_grpc_write_frame_header(message, 0U, (uint32_t)(m - 5U));
  femu_h2_write_frame_header(out + n, (uint32_t)m, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 3U);
  memcpy(out + n + 9U, message, m);
  n += 9U + m;
  n += si_h2_call(out + n, 5U, "/google.firestore.v1.Firestore/RunQuery", true, "application/grpc", "Bearer owner", false);
  memcpy(message + shared, "\x12\x07\x12\x05\x12\x03" "big", 9U);
  m = shared + 9U;
  femu_grpc_write_frame_header(message, 0U, (uint32_t)(m - 5U));
  femu_h2_write_frame_header(out + n, (uint32_t)m, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 5U);
  memcpy(out + n + 9U, message, m);
  n += 9U + m;
  CHECK(n <= sizeof(out));
  int fd = m7_connect_loopback(srv.bound_firestore_port);
  m7_send_all(&srv, fd, (const char *)out, n);
  size_t letters[3], bytes[3], seen = 0;
  bool ended[3] = {false};
  for (int turn = 0; turn < 200000 && !(ended[0] && ended[1] && ended[2]); ++turn) {
    lr_read(&srv, fd, &in);
    CHECK(!in.ended);
    if (in.len - seen > 5000000U || turn % 1000 == 999 || in.len > 3U * LR_TOTAL) {
      lr_frames(&in, letters, bytes, ended);
      seen = in.len;
    }
  }
  lr_frames(&in, letters, bytes, ended);
  for (int s = 0; s < 3; ++s) CHECK(ended[s] && letters[s] == LR_TOTAL && bytes[s] > LR_TOTAL);
  /* Every byte of the shared budget is returned. */
  for (int turn = 0; turn < 100; ++turn) (void)femu_server_step(&srv, 0);
  CHECK(srv.inflight_h2_data_bytes == 0U);
  close(fd);
  free(in.bytes);
  femu_server_destroy(&srv);
}

/* LR_DOCUMENTS texts under /big, and no connection left. */
static void lr_database(femu_server_t *srv, uint16_t port) {
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  char *body = malloc(LR_TEXT + 2U), head[256];
  CHECK(in.bytes && body);
  memset(body, 'z', LR_TEXT + 2U);
  body[0] = body[LR_TEXT + 1U] = '"';
  for (unsigned i = 0; i < LR_DOCUMENTS; ++i) {
    int n = snprintf(head, sizeof(head), "PUT /big/d%u.json?ns=demo-test&print=silent HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: %u\r\n\r\n",
                     i, (unsigned)LR_TEXT + 2U);
    int fd = m7_connect_loopback(port);
    m7_send_all(srv, fd, head, (size_t)n);
    m7_send_all(srv, fd, body, LR_TEXT + 2U);
    in.len = 0;
    in.ended = false;
    for (int turn = 0; turn < 200000 && !in.ended; ++turn) lr_read(srv, fd, &in);
    CHECK(in.ended && in.len > 12U && !memcmp(in.bytes, "HTTP/1.1 204", 12U));
    close(fd);
  }
  for (int turn = 0; turn < 5000 && lr_conn(srv); ++turn) (void)femu_server_step(srv, 1);
  CHECK(!lr_conn(srv));
  free(body);
  free(in.bytes);
}

static FEMU_TEST_NOINLINE void test_large_responses_database(void) {
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  lr_database(&srv, port);
  lr_rows(&srv, port, "database", "/big.json?ns=demo-test", "/none.json?ns=demo-test", 200U);
  femu_server_destroy(&srv);
}

static size_t lr_letters(const lr_input_t *in) {
  size_t letters = 0;
  for (size_t i = 0; i < in->len; ++i) letters += in->bytes[i] == 'z';
  return letters;
}

/* An event over the limit reaches an open event stream whole, and the events after it follow, also when the client has
   read none of the large one yet. */
static FEMU_TEST_NOINLINE void test_large_responses_event_stream(void) {
  enum { LR_PARTS = 18, LR_EVENT = (LR_TEXT + 16) * LR_PARTS + 2 };
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  lr_input_t in = {malloc(LR_ROOM), 0, false}, answer = {malloc(LR_ROOM), 0, false}, late_in = {malloc(LR_ROOM), 0, false};
  char *body = malloc(LR_EVENT), head[256];
  CHECK(in.bytes && answer.bytes && late_in.bytes && body);
  size_t n = 0;
  for (unsigned i = 0; i < LR_PARTS; ++i) {
    n += (size_t)snprintf(body + n, LR_EVENT - n, "%c\"p%02u\":\"", i ? ',' : '{', i);
    memset(body + n, 'z', LR_TEXT);
    n += LR_TEXT;
    body[n++] = '"';
  }
  body[n++] = '}';
  static const char watch[] = "GET /copy.json?ns=demo-test HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n";
  int stream = m7_connect_loopback(port);
  m7_send_all(&srv, stream, watch, sizeof(watch) - 1U);
  for (int turn = 0; turn < 5000 && !memmem(in.bytes, in.len, "\"data\":null", 11U); ++turn) lr_read(&srv, stream, &in);
  CHECK(memmem(in.bytes, in.len, "\"data\":null", 11U));
  int late = m7_connect_loopback(port);
  m7_send_all(&srv, late, watch, sizeof(watch) - 1U);
  for (int turn = 0; turn < 5000 && !memmem(late_in.bytes, late_in.len, "\"data\":null", 11U); ++turn) lr_read(&srv, late, &late_in);
  CHECK(memmem(late_in.bytes, late_in.len, "\"data\":null", 11U));
  int writer = m7_connect_loopback(port);
  m7_send_all(&srv, writer, head, (size_t)snprintf(head, sizeof(head),
      "PUT /copy.json?ns=demo-test&print=silent HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n", n));
  for (size_t sent = 0; sent < n; sent += LR_TEXT) m7_send_all(&srv, writer, body + sent, n - sent < LR_TEXT ? n - sent : LR_TEXT);
  for (int turn = 0; turn < 200000 && !answer.len; ++turn) lr_read(&srv, writer, &answer);
  CHECK(answer.len > 12U && !memcmp(answer.bytes, "HTTP/1.1 204", 12U));
  static const char small[] = "PUT /copy/s.json?ns=demo-test&print=silent HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n7";
  for (int turn = 0; turn < 5000 && lr_letters(&in) < (size_t)LR_PARTS * LR_TEXT && !in.ended; ++turn)
    for (int step = 0; step < 200; ++step) lr_read(&srv, stream, &in);
  CHECK(!in.ended && lr_letters(&in) == (size_t)LR_PARTS * LR_TEXT);
  m7_send_all(&srv, writer, small, sizeof(small) - 1U);
  size_t from = in.len;
  for (int turn = 0; turn < 5000 && !memmem(in.bytes + from, in.len - from, "\"path\":\"/s\",\"data\":7}", 21U); ++turn) lr_read(&srv, stream, &in);
  CHECK(memmem(in.bytes + from, in.len - from, "\"path\":\"/s\",\"data\":7}", 21U));
  for (int turn = 0; turn < 200000 && !late_in.ended && !memmem(late_in.bytes + (late_in.len > 100U ? late_in.len - 100U : 0U), late_in.len > 100U ? 100U : late_in.len, "\"path\":\"/s\",\"data\":7}", 21U); ++turn) lr_read(&srv, late, &late_in);
  CHECK(!late_in.ended && lr_letters(&late_in) == (size_t)LR_PARTS * LR_TEXT);
  CHECK(memmem(late_in.bytes + late_in.len - 100U, 100U, "\"path\":\"/s\",\"data\":7}", 21U));
  close(late);
  close(writer);
  close(stream);
  free(body);
  free(answer.bytes);
  free(late_in.bytes);
  free(in.bytes);
  femu_server_destroy(&srv);
}

/* The letters in the whole text frames of a WebSocket from `*at` on. */
static size_t lr_ws_letters(const lr_input_t *in, size_t *at) {
  size_t letters = 0;
  for (;;) {
    const uint8_t *f = in->bytes + *at;
    size_t left = in->len - *at, head = 2U, len;
    if (left < 2U) return letters;
    len = f[1];
    CHECK(f[0] == (0x80U | FEMU_WS_OP_TEXT) && len <= 126U);
    if (len == 126U) {
      if (left < 4U) return letters;
      head = 4U;
      len = (size_t)f[2] << 8 | f[3];
    }
    if (left - head < len) return letters;
    for (size_t i = 0; i < len; ++i) letters += f[head + i] == 'z';
    *at += head + len;
  }
}

/* A value over the limit is many frames. All arrive at a client that reads late, the server still reads what that
   client sends meanwhile, and the buffer is given back. */
static FEMU_TEST_NOINLINE void test_large_responses_websocket(void) {
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  lr_database(&srv, port);
  lr_input_t in = {malloc(LR_ROOM), 0, false};
  CHECK(in.bytes);
  static const char upgrade[] = "GET /.ws?v=5&ns=demo-test HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  static const char listen[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"q\",\"b\":{\"p\":\"/big\",\"h\":\"\"}}}";
  static const char put[] = "{\"t\":\"d\",\"d\":{\"r\":2,\"a\":\"p\",\"b\":{\"p\":\"/big/s\",\"d\":7}}}";
  static const uint8_t mask[] = {1, 2, 3, 4};
  uint8_t frame[256];
  int fd = lr_connect_narrow(&srv, port);
  m7_send_all(&srv, fd, upgrade, sizeof(upgrade) - 1U);
  uint8_t *end = NULL;
  for (int turn = 0; turn < 5000 && !end; ++turn) {
    lr_read(&srv, fd, &in);
    end = memmem(in.bytes, in.len, "\r\n\r\n", 4U);
  }
  CHECK(end && !memcmp(in.bytes, "HTTP/1.1 101", 12U));
  size_t at = (size_t)(end + 4 - in.bytes);
  m7_send_all(&srv, fd, (const char *)frame, si_client_frame(frame, true, FEMU_WS_OP_TEXT, (const uint8_t *)listen, sizeof(listen) - 1U, mask));
  const femu_conn_t *c = NULL;
  for (int turn = 0; turn < 5000 && !(c && c->wlen - c->wpos > femu_server_conn_write_limit(c)); ++turn) {
    (void)femu_server_step(&srv, 1);
    c = lr_conn(&srv);
  }
  CHECK(c && c->wlen - c->wpos > femu_server_conn_write_limit(c));
  /* Half of a message, then the rest: neither waits for the client to read. */
  size_t n = si_client_frame(frame, true, FEMU_WS_OP_TEXT, (const uint8_t *)put, sizeof(put) - 1U, mask), held = c->wlen;
  m7_send_all(&srv, fd, (const char *)frame, n / 2U);
  for (int turn = 0; turn < 50; ++turn) (void)femu_server_step(&srv, 0);
  m7_send_all(&srv, fd, (const char *)frame + n / 2U, n - n / 2U);
  for (int turn = 0; turn < 5000 && c->active && c->wlen <= held; ++turn) (void)femu_server_step(&srv, 1);
  CHECK(c->active && c->wlen > held);
  for (int turn = 0; turn < 200000 && !in.ended && (c->wlen || in.len < LR_TOTAL); ++turn) lr_read(&srv, fd, &in);
  CHECK(in.len >= LR_TOTAL);
  for (int turn = 0; turn < 5000 && !memmem(in.bytes + in.len - 200U, 200U, "\"r\":2", 5U); ++turn) lr_read(&srv, fd, &in);
  CHECK(!in.ended && lr_ws_letters(&in, &at) == LR_TOTAL && at == in.len);
  CHECK(memmem(in.bytes + in.len - 400U, 400U, "\"d\":7", 5U) && memmem(in.bytes + in.len - 200U, 200U, "\"r\":2", 5U));
  CHECK(c->active && c->wcap <= femu_server_conn_write_limit(c));
  close(fd);
  free(in.bytes);
  femu_server_destroy(&srv);
}

/* Frames fill a connection to exactly the bound of its port. The next frame, one byte or more, is still queued whole,
   and reading goes on; the one after it is refused. */
static FEMU_TEST_NOINLINE void test_large_responses_websocket_bound(void) {
  enum { LR_FRAME = 1U << 20, LR_HEADER = 10 };
  for (size_t last = 1U; last <= 10U; last += 9U) {
    femu_server_t srv;
    femu_profile_t profile;
    rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
    femu_product_ops_t ops = *srv.product_ops[FEMU_PRODUCT_DATABASE];
    ops.max_pending_bytes = 0U; /* the default: 64 MiB */
    srv.product_ops[FEMU_PRODUCT_DATABASE] = &ops;
    static const char upgrade[] = "GET /.ws?v=5&ns=demo-test HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                  "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    int fd = m7_connect_loopback(srv.bound_product_port[FEMU_PRODUCT_DATABASE]);
    m7_send_all(&srv, fd, upgrade, sizeof(upgrade) - 1U);
    char head[1024];
    ssize_t got = -1;
    for (int turn = 0; turn < 5000 && got <= 0; ++turn) {
      (void)femu_server_step(&srv, 1);
      got = read(fd, head, sizeof(head));
    }
    CHECK(got > 12 && !memcmp(head, "HTTP/1.1 101", 12U));
    femu_conn_t *c = lr_conn(&srv);
    femu_conn_ref_t conn = {.index = (size_t)(c - srv.conns), .gen = c->gen};
    uint8_t *body = malloc(LR_FRAME);
    CHECK(body);
    memset(body, 'z', LR_FRAME);
    const size_t bound = FEMU_PRODUCT_DEFAULT_MAX_PENDING_BYTES;
    /* Fixed buffers: the system would widen them under load and take bytes while the test counts. */
    int buffer = 65536;
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer)) && !setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)));
    while (bound - (c->wlen - c->wpos) > 2U * LR_FRAME)
      CHECK(femu_product_ws_send(&srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_bytes(body, LR_FRAME - LR_HEADER)));
    for (size_t quiet = 0U, held = 0U; quiet < 50U; ++quiet) {
      (void)femu_server_step(&srv, 1);
      if (c->wlen - c->wpos != held) quiet = 0U;
      held = c->wlen - c->wpos;
    }
    /* The socket is full, so what is queued from here on stays. */
    while (c->wlen - c->wpos < bound) {
      size_t left = bound - (c->wlen - c->wpos), part = left > 70000U ? 65536U : left > 200U ? left - 100U - 4U : left - 2U;
      CHECK(femu_product_ws_send(&srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_bytes(body, part)));
    }
    CHECK(c->wlen - c->wpos == bound);
    CHECK(femu_product_ws_send(&srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_bytes(body, last)));
    CHECK(c->active && !c->large_output && c->wlen - c->wpos == bound + 2U + last);
    CHECK(!femu_product_ws_send(&srv, conn, FEMU_WS_OP_TEXT, femu_slice_from_bytes(body, 1U)) && !c->active);
    free(body);
    close(fd);
    femu_server_destroy(&srv);
  }
}
