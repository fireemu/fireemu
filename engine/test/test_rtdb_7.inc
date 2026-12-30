/* The initial RTDB server-sent event, as in the reference's Database::subscribe. */
#define FEMU_TEST_SUITES_RTDB_7(X) \
  X(test_rtdb_ws_oom) \
  X(test_rtdb_ws_pending) \
  X(test_rtdb_ws_reload) \
  X(test_rtdb_ws_bound) \
  X(test_rtdb_ws_priority) \
  X(test_rtdb_ws_listen_hashes) \
  X(test_rtdb_ws_edges) \
  X(test_rtdb_lp_port) \
  X(test_rtdb_ws_port) \
  X(test_rtdb_ws_reset_cascade) \
  X(test_rtdb_ws_session_cascade) \
  X(test_rtdb_session_inherits_rules) \
  X(test_rtdb_7_delete_scope) \
  X(test_rtdb_ws_protocol) \
  X(test_rtdb_7_initial_stream) \
  X(test_rtdb_7_initial_stream_memory) \
  X(test_rtdb_7_initial_stream_flow) \
  X(test_rtdb_7_initial_stream_admission) \
  X(test_rtdb_7_stream_keepalive) \
  X(test_rtdb_7_stream_keepalive_limit) \
  X(test_rtdb_7_stream_notify) \
  X(test_rtdb_7_stream_notify_cases) \
  X(test_rtdb_7_stream_notify_fifo) \
  X(test_rtdb_7_stream_timer_resume) \
  X(test_rtdb_7_stream_post) \
  X(test_rtdb_7_stream_patch) \
  X(test_rtdb_7_stream_filtered_owner) \
  X(test_rtdb_7_stream_anonymous_rules) \
  X(test_rtdb_7_stream_filtered_anonymous)

static void rt7_initial_stream_case(const char *profile, const char *view, const char *access, const char *method) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char open[] = "{\"rules\":{\".read\":true,\".write\":true}}";
  static const char locked[] = "{\"rules\":{\".read\":false,\".write\":false}}";
  static const char children[] = "{\"n\":4,\"a\":2,\"z\":1,\"b\":3,\"y\":5}";
  static const char node[] = "{\".value\":\"leaf\",\".priority\":\"p\"}";
  bool strict = strcmp(profile, "strict") == 0;
  bool public_read = strcmp(access, "public") == 0;
  bool denied = strcmp(access, "denied") == 0;
  femu_server_t srv;
  femu_profile_t p;
  rt5_daemon(&srv, &p, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, false);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  uint8_t buf[2048];
  const char *rules = public_read ? open : locked;
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", "/.settings/rules.json?ns=demo-test", owner, rules, strlen(rules),
                             (char *)buf, sizeof(buf))) == 200U);
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", "/children.json?ns=demo-test", owner, children,
                             sizeof(children) - 1U, (char *)buf, sizeof(buf))) == 200U);
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", "/leaf.json?ns=demo-test", owner, node, sizeof(node) - 1U,
                             (char *)buf, sizeof(buf))) == 200U);

  const char *target = "/children.json?ns=demo-test";
  const char *value = "{\"a\":2,\"b\":3,\"n\":4,\"y\":5,\"z\":1}";
  if (strcmp(view, "export") == 0) {
    target = "/leaf.json?ns=demo-test&format=export";
    value = "{\".value\":\"leaf\",\".priority\":\"p\"}";
  } else if (strcmp(view, "range") == 0) {
    target = "/children.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22b%22&endAt=%22y%22";
    value = "{\"b\":3,\"n\":4,\"y\":5}";
  } else if (strcmp(view, "empty_range") == 0) {
    target = "/children.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22zz%22";
    value = "{}";
  } else if (strcmp(view, "missing") == 0) {
    target = "/missing.json?ns=demo-test";
    value = "null";
  } else if (strcmp(view, "priority") == 0) {
    target = "/leaf/.priority.json?ns=demo-test";
    value = "null";
  } else {
    CHECK(strcmp(view, "children") == 0);
  }
  bool override = strcmp(method, "override") == 0;
  char req[512], event[512];
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n%s%s\r\n",
                   override ? "POST" : "GET", target, override ? "X-HTTP-Method-Override: GET\r\n" : "",
                   strcmp(access, "owner") == 0 ? owner : "");
  int event_len = snprintf(event, sizeof(event), "event: put\ndata: {\"path\":\"/\",\"data\":%s}\n\n", value);
  CHECK(n > 0 && (size_t)n < sizeof(req) && event_len > 0 && (size_t)event_len < sizeof(event));

  bool closed = false;
  int fd = m7_connect_loopback(port);
  size_t len = si_ask(&srv, fd, req, buf, sizeof(buf), denied ? "\r\n\r\nPermission denied" : event, &closed);
  CHECK(rt5_status_of((const char *)buf) == (denied ? 401U : 200U));
  if (denied) {
    CHECK(strstr((const char *)buf, "\r\n\r\nPermission denied") != NULL);
    CHECK(strstr((const char *)buf, "text/event-stream") == NULL);
  } else {
    CHECK(!closed);
    CHECK(strstr((const char *)buf, "Content-Type: text/event-stream; charset=utf-8\r\n") != NULL);
    CHECK(strstr((const char *)buf, "Cache-Control: no-cache\r\n") != NULL);
    CHECK(strstr((const char *)buf, "Access-Control-Allow-Origin: *\r\n") != NULL);
    CHECK(strstr((const char *)buf, "Transfer-Encoding: chunked\r\n") != NULL);
    CHECK(strstr((const char *)buf, "Content-Length:") == NULL);
    CHECK(si_count(buf, len, "\r\nConnection: ") <= 1U);
    if (strict) CHECK(strstr((const char *)buf, "\r\nConnection: close\r\n") != NULL);
    else CHECK(strstr((const char *)buf, "\r\nConnection: ") == NULL);
    const char *head_end = strstr((const char *)buf, "\r\n\r\n");
    CHECK(head_end != NULL);
    char chunk[600];
    int chunk_len = snprintf(chunk, sizeof(chunk), "%X\r\n%s\r\n", (unsigned)event_len, event);
    CHECK(chunk_len > 0 && (size_t)chunk_len < sizeof(chunk));
    CHECK(strcmp(head_end + 4U, chunk) == 0);
    CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
  }
  close(fd);
  for (unsigned i = 0; i < 20U && femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) > 0U; i++) {
    (void)femu_server_step(&srv, 1);
  }
  CHECK(femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) == 0U);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_initial_stream(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-initial.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char profile[16], view[16], access[16], method[16];
    CHECK(sscanf(line, "%15s %15s %15s %15s", profile, view, access, method) == 4);
    rt7_initial_stream_case(profile, view, access, method);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases >= 18U);
}

static bool rt7_record_stream_preparation(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *path,
                                          femu_rtdb_format_t format, const femu_rtdb_query_t *query, bool anonymous, femu_rtdb_access_t access,
                                 femu_slice_t claims, femu_rtdb_token_result_t verification) {
  (void)ns;
  (void)path;
  (void)format;
  CHECK(verification == FEMU_RTDB_TOKEN_VALID && query != NULL && anonymous && access == FEMU_RTDB_ACCESS_ANONYMOUS && claims.len == 0U);
  size_t *prepared = (size_t *)ctx;
  (*prepared)++;
  return *prepared == 1U;
}

/* The REST limit is inclusive and a failed preparation is an ordinary error, never an open stream. */
static FEMU_TEST_NOINLINE void test_rtdb_7_initial_stream_memory(void) {
  static const char initial[] = "event: put\ndata: {\"path\":\"/\",\"data\":null}\n\n";
  static const femu_rtdb_header_t accept = {
      {(const uint8_t *)"Accept", sizeof("Accept") - 1U},
      {(const uint8_t *)"text/event-stream", sizeof("text/event-stream") - 1U}};
  femu_rtdb_request_t req = {.method = femu_slice_from_cstr("GET"),
                           .target = femu_slice_from_cstr("/absent.json?orderBy=%22%24key%22&limitToFirst=2"),
                           .headers = &accept,
                           .header_count = 1U};
  for (size_t delta = 0U; delta <= 1U; delta++) {
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    options.response_max_bytes = sizeof(initial) - 1U - delta;
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 42U);
    CHECK(db != NULL);
    femu_rtdb_response_t resp = {0};
    size_t prepared = 0U;
    femu_rtdb_rest_observer_t observer = {.ctx = &prepared, .prepare_stream = rt7_record_stream_preparation};
    femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
    CHECK(prepared == (delta == 0U ? 1U : 0U));
    if (delta == 0U) {
      CHECK(resp.status == 200U && resp.stream && resp.body.len == sizeof(initial) - 1U);
      CHECK(memcmp(resp.body.bytes, initial, resp.body.len) == 0);
    } else {
      CHECK(resp.status == 500U && !resp.stream);
    }
    femu_rtdb_response_free(&resp);
    if (delta == 0U) {
      femu_rtdb_rest_handle(db, &req, 0, false, &resp);
      CHECK(resp.status == 200U && resp.stream);
      femu_rtdb_response_free(&resp);
      const femu_rtdb_rest_observer_t without_prepare = {0};
      femu_rtdb_rest_handle_observed(db, &req, 0, false, &without_prepare, &resp);
      CHECK(resp.status == 200U && resp.stream);
      femu_rtdb_response_free(&resp);
      femu_rtdb_request_t priority = req;
      priority.target = femu_slice_from_cstr("/absent/.priority.json?orderBy=%22%24key%22&limitToFirst=2");
      femu_rtdb_rest_handle_observed(db, &priority, 0, false, &observer, &resp);
      CHECK(resp.status == 200U && resp.stream && prepared == 1U);
      femu_rtdb_response_free(&resp);
      femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
      CHECK(prepared == 2U && resp.status == 500U && !resp.stream);
      femu_rtdb_response_free(&resp);
    }
    /* The first failure is before any response can be prepared. */
    femu_rtdb_rest_debug_fail_at(1U);
    femu_rtdb_rest_handle(db, &req, 0, false, &resp);
    CHECK(resp.status == 500U && !resp.stream);
    femu_rtdb_rest_debug_fail_at(0U);
    femu_rtdb_response_free(&resp);
    femu_rtdb_db_destroy(db);
  }
}

static void rt7_seed_snapshot(femu_server_t *srv, size_t leaf_len) {
  static const char *const targets[] = {"/large/a.json?ns=demo-test", "/large/b.json?ns=demo-test"};
  static const femu_rtdb_header_t auth = {
      {(const uint8_t *)"Authorization", sizeof("Authorization") - 1U},
      {(const uint8_t *)"Bearer owner", sizeof("Bearer owner") - 1U}};
  femu_rtdb_db_t *db = femu_rtdb_server_db(srv->product_ctx[FEMU_PRODUCT_DATABASE]);
  uint8_t *body = (uint8_t *)malloc(leaf_len + 2U);
  CHECK(db != NULL && body != NULL);
  body[0] = '"';
  body[leaf_len + 1U] = '"';
  for (size_t i = 0U; i < 2U; i++) {
    memset(body + 1U, (int)('x' + i), leaf_len);
    femu_rtdb_request_t req = {.method = femu_slice_from_cstr("PUT"),
                              .target = femu_slice_from_cstr(targets[i]),
                              .headers = &auth,
                              .header_count = 1U,
                              .body = femu_slice_from_bytes(body, leaf_len + 2U)};
    femu_rtdb_response_t resp = {0};
    femu_rtdb_rest_handle(db, &req, 0, false, &resp);
    CHECK(resp.status == 200U);
    femu_rtdb_response_free(&resp);
  }
  free(body);
}

static void rt7_drain_snapshot(femu_server_t *srv, int fd, uint8_t *buf, size_t got, size_t cap) {
  for (size_t idle = 0U; got < cap;) {
    (void)femu_server_step(srv, 1);
    ssize_t n = read(fd, buf + got, cap - got);
    if (n > 0) {
      got += (size_t)n;
      idle = 0U;
    } else {
      CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
      CHECK(++idle < 3000U);
    }
  }
}

static void rt7_close_reader(femu_server_t *srv, int fd) {
  close(fd);
  for (unsigned i = 0U; i < 100U && femu_product_port_conn_count(srv, FEMU_PRODUCT_DATABASE) != 0U; i++) {
    (void)femu_server_step(srv, 1);
  }
  CHECK(femu_product_port_conn_count(srv, FEMU_PRODUCT_DATABASE) == 0U);
}

static int rt7_open_snapshot_as(femu_server_t *srv, bool chunked, const char *node, const char *auth) {
  uint16_t port = srv->bound_product_port[FEMU_PRODUCT_DATABASE];
  char req[256];
  int n = snprintf(req, sizeof(req), "GET /%s.json?ns=demo-test HTTP/1.%d\r\nHost: localhost\r\n"
                                     "%sAccept: text/event-stream\r\n\r\n",
                   node, chunked ? 1 : 0, auth);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  int fd = m7_connect_loopback(port);
  m7_send_all(srv, fd, req, (size_t)n);
  return fd;
}

static int rt7_open_snapshot(femu_server_t *srv, bool chunked, const char *node) {
  return rt7_open_snapshot_as(srv, chunked, node, "Authorization: Bearer owner\r\n");
}

/* A successful client write does not mean the reactor has admitted the stream. Wait for the retained frame
 * before advancing the test clock or adding events behind it, without reading any socket bytes. */
static size_t rt7_wait_for_retained_snapshot(femu_server_t *srv) {
  const size_t port = FEMU_PRODUCT_DATABASE;
  for (unsigned turn = 0U; turn < 3000U && srv->product_retained_initial_bytes[port] == 0U; turn++) {
    CHECK(femu_server_step(srv, 1));
  }
  size_t retained = srv->product_retained_initial_bytes[port];
  CHECK(retained > 0U);
  return retained;
}

static femu_conn_ref_t rt7_snapshot_conn(femu_server_t *srv) {
  for (size_t i = 0U; i < srv->max_conns; i++) {
    femu_conn_t *c = &srv->conns[i];
    if (c->active && c->product_port == FEMU_PRODUCT_DATABASE + 1U) {
      return (femu_conn_ref_t){(uint32_t)i, c->gen};
    }
  }
  CHECK(false);
  return (femu_conn_ref_t){0};
}

static void rt7_flow_case(femu_server_t *srv, const char *protocol, bool large, bool drop, size_t leaf_len) {
  static const char prefix[] = "event: put\ndata: {\"path\":\"/\",\"data\":";
  static const char start[] = "{\"a\":\"";
  static const char middle[] = "\",\"b\":\"";
  static const char end[] = "\"}}\n\n";
  static const char empty[] = "null}\n\n";
  bool chunked = strcmp(protocol, "http11") == 0;
  CHECK(chunked || strcmp(protocol, "http10") == 0);
  size_t len = sizeof(prefix) - 1U + (large ? 2U * leaf_len + sizeof(start) + sizeof(middle) + sizeof(end) - 3U
                                             : sizeof(empty) - 1U);
  int fd = rt7_open_snapshot(srv, chunked, large ? "large" : "missing");
  /* Let the reactor make progress before the client starts reading. */
  for (unsigned i = 0U; i < 48U; i++) (void)femu_server_step(srv, 0);
  uint8_t head[2048];
  bool closed;
  size_t received = si_read_until(srv, fd, head, sizeof(head), 0U, "\r\n\r\n", &closed);
  const char *status_line = chunked ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.0 200 OK\r\n";
  CHECK(strncmp((const char *)head, status_line, strlen(status_line)) == 0);
  CHECK(!closed && femu_product_port_conn_count(srv, FEMU_PRODUCT_DATABASE) == 1U);
  CHECK((strstr((const char *)head, "Transfer-Encoding: chunked\r\n") != NULL) == chunked);
  char *head_end = strstr((char *)head, "\r\n\r\n");
  CHECK(head_end != NULL);
  femu_conn_ref_t conn = rt7_snapshot_conn(srv);
  size_t retained_capacity = large ? 32U * 1024U * 1024U : 0U;
  CHECK(srv->product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == retained_capacity);
  femu_slice_t later = femu_slice_from_cstr("later");
  if (large) {
    CHECK(femu_product_conn_pending_bytes(srv, conn) <= 64U * 1024U + 2U);
    CHECK(!femu_product_stream_chunk(srv, conn, later));
    CHECK(!femu_product_stream_end(srv, conn));
  }
  if (drop) {
    rt7_close_reader(srv, fd);
    CHECK(srv->product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == 0U);
    rt7_flow_case(srv, protocol, false, false, leaf_len);
    return;
  }
  uint8_t *start_wire = (uint8_t *)head_end + 4U;
  size_t buffered = received - (size_t)(start_wire - head);
  char chunk_prefix[24];
  int encoded_len = snprintf(chunk_prefix, sizeof(chunk_prefix), "%zX\r\n", len);
  CHECK(encoded_len > 0 && (size_t)encoded_len < sizeof(chunk_prefix));
  if (large && chunked) CHECK(strcmp(chunk_prefix, "110003A\r\n") == 0);
  size_t chunk_prefix_len = chunked ? (size_t)encoded_len : 0U;
  size_t wire_len = chunk_prefix_len + len + (chunked ? 2U : 0U);
  CHECK(buffered <= wire_len);
  uint8_t *wire = (uint8_t *)malloc(wire_len);
  CHECK(wire != NULL);
  memcpy(wire, start_wire, buffered);
  rt7_drain_snapshot(srv, fd, wire, buffered, wire_len);
  CHECK(memcmp(wire, chunk_prefix, chunk_prefix_len) == 0);
  const uint8_t *data = wire + chunk_prefix_len;
  CHECK(memcmp(data, prefix, sizeof(prefix) - 1U) == 0);
  data += sizeof(prefix) - 1U;
  if (large) {
    CHECK(memcmp(data, start, sizeof(start) - 1U) == 0);
    data += sizeof(start) - 1U;
    for (size_t i = 0U; i < leaf_len; i++) CHECK(data[i] == 'x');
    data += leaf_len;
    CHECK(memcmp(data, middle, sizeof(middle) - 1U) == 0);
    data += sizeof(middle) - 1U;
    for (size_t i = 0U; i < leaf_len; i++) CHECK(data[i] == 'y');
    data += leaf_len;
    CHECK(memcmp(data, end, sizeof(end) - 1U) == 0);
  } else {
    CHECK(memcmp(data, empty, sizeof(empty) - 1U) == 0);
  }
  if (chunked) CHECK(memcmp(wire + wire_len - 2U, "\r\n", 2U) == 0);
  CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  CHECK(srv->product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == 0U);
  if (large) {
    const char *expected_next = chunked ? "5\r\nlater\r\n" : "later";
    CHECK(femu_product_stream_chunk(srv, conn, later));
    CHECK(si_read_until(srv, fd, head, sizeof(head), 0U, expected_next, &closed) == strlen(expected_next));
    CHECK(!closed && strcmp((const char *)head, expected_next) == 0);
  }
  free(wire);
  rt7_close_reader(srv, fd);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_initial_stream_flow(void) {
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  size_t leaf_len = 17U * 1024U * 1024U / 2U + 2U;
  rt7_seed_snapshot(&srv, leaf_len);
  FILE *rows = fopen("verification/pict/rtdb-sse-flow.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char protocol[16], size[16], reader[16];
    CHECK(sscanf(line, "%15s %15s %15s", protocol, size, reader) == 3);
    rt7_flow_case(&srv, protocol, strcmp(size, "large") == 0, strcmp(reader, "drop") == 0, leaf_len);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases >= 4U);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_initial_stream_admission(void) {
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_seed_snapshot(&srv, 17U * 1024U * 1024U / 2U);
  femu_product_ops_t ops = *srv.product_ops[FEMU_PRODUCT_DATABASE];
  ops.max_retained_initial_bytes = 32U * 1024U * 1024U;
  srv.product_ops[FEMU_PRODUCT_DATABASE] = &ops;

  uint8_t head[2048];
  bool closed;
  int first = rt7_open_snapshot(&srv, true, "large");
  (void)si_read_until(&srv, first, head, sizeof(head), 0U, "\r\n\r\n", &closed);
  CHECK(!closed && rt5_status_of((const char *)head) == 200U);
  CHECK(srv.product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == ops.max_retained_initial_bytes);
  int second = rt7_open_snapshot(&srv, true, "large");
  (void)si_read_until(&srv, second, head, sizeof(head), 0U, "out of memory", &closed);
  CHECK(rt5_status_of((const char *)head) == 500U);
  CHECK(strstr((const char *)head, "Content-Type: application/json; charset=utf-8\r\n") != NULL);
  CHECK(strstr((const char *)head, "out of memory") != NULL);
  CHECK(strstr((const char *)head, "text/event-stream") == NULL);
  close(second);
  CHECK(shutdown(first, SHUT_WR) == 0);
  for (unsigned i = 0U; i < 100U && femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) != 0U; i++) {
    (void)femu_server_step(&srv, 1);
    uint8_t sink[16384];
    ssize_t drained = read(first, sink, sizeof(sink));
    (void)drained;
  }
  CHECK(femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) == 0U);
  CHECK(srv.product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == 0U);
  close(first);

  int retry = rt7_open_snapshot(&srv, true, "large");
  (void)si_read_until(&srv, retry, head, sizeof(head), 0U, "\r\n\r\n", &closed);
  CHECK(!closed && rt5_status_of((const char *)head) == 200U);
  CHECK(srv.product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == ops.max_retained_initial_bytes);
  rt7_close_reader(&srv, retry);
  CHECK(srv.product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] == 0U);
  femu_server_destroy(&srv);
}

static const char rt7_keepalive_event[] = "event: keep-alive\ndata: null\n\n";
static const char rt7_keepalive_chunk[] = "1E\r\nevent: keep-alive\ndata: null\n\n\r\n";
static const uint64_t rt7_keepalive_period = 30000ULL;
static const size_t rt7_large_leaf_len = 17U * 1024U * 1024U / 2U + 2U;

static void rt7_keepalive_read_initial(femu_server_t *srv, int fd, bool chunked, bool large) {
  static const char small[] = "event: put\ndata: {\"path\":\"/\",\"data\":null}\n\n";
  static const char large_prefix[] = "event: put\ndata: {\"path\":\"/\",\"data\":{\"a\":\"";
  static const char large_middle[] = "\",\"b\":\"";
  static const char large_suffix[] = "\"}}\n\n";
  uint8_t head[2048];
  bool closed;
  size_t received = si_read_until(srv, fd, head, sizeof(head), 0U, "\r\n\r\n", &closed);
  const char *status_line = chunked ? "HTTP/1.1 200 OK\r\n" : "HTTP/1.0 200 OK\r\n";
  CHECK(!closed && strncmp((const char *)head, status_line, strlen(status_line)) == 0);
  const char *delimiter = strstr((const char *)head, "\r\n\r\n");
  CHECK(delimiter != NULL);
  const uint8_t *after_head = (const uint8_t *)delimiter + 4U;
  CHECK(after_head <= head + received);
  size_t pos = (size_t)(after_head - head);
  size_t len = large ? 2U * rt7_large_leaf_len + sizeof(large_prefix) + sizeof(large_middle) + sizeof(large_suffix) - 3U
                     : sizeof(small) - 1U;
  char chunk_head[24];
  int chunk_len = snprintf(chunk_head, sizeof(chunk_head), "%zX\r\n", len);
  CHECK(chunk_len > 0 && (size_t)chunk_len < sizeof(chunk_head));
  size_t prefix_len = chunked ? (size_t)chunk_len : 0U;
  size_t wire_len = prefix_len + len + (chunked ? 2U : 0U);
  uint8_t *wire = (uint8_t *)malloc(wire_len);
  CHECK(wire != NULL && received - pos <= wire_len);
  memcpy(wire, after_head, received - pos);
  rt7_drain_snapshot(srv, fd, wire, received - pos, wire_len);
  CHECK(memcmp(wire, chunk_head, prefix_len) == 0);
  const uint8_t *body = wire + prefix_len;
  if (large) {
    CHECK(memcmp(body, large_prefix, sizeof(large_prefix) - 1U) == 0);
    body += sizeof(large_prefix) - 1U;
    for (size_t i = 0U; i < rt7_large_leaf_len; i++) CHECK(body[i] == 'x');
    body += rt7_large_leaf_len;
    CHECK(memcmp(body, large_middle, sizeof(large_middle) - 1U) == 0);
    body += sizeof(large_middle) - 1U;
    for (size_t i = 0U; i < rt7_large_leaf_len; i++) CHECK(body[i] == 'y');
    body += rt7_large_leaf_len;
    CHECK(memcmp(body, large_suffix, sizeof(large_suffix) - 1U) == 0);
  } else {
    CHECK(memcmp(body, small, len) == 0);
  }
  if (chunked) CHECK(memcmp(wire + wire_len - 2U, "\r\n", 2U) == 0);
  free(wire);
}

static void rt7_keepalive_receive(femu_server_t *srv, int fd, bool chunked, size_t count) {
  const char *expected = chunked ? rt7_keepalive_chunk : rt7_keepalive_event;
  size_t len = strlen(expected);
  for (size_t i = 0U; i < count; i++) {
    uint8_t event[sizeof(rt7_keepalive_chunk)];
    rt7_drain_snapshot(srv, fd, event, 0U, len);
    CHECK(memcmp(event, expected, len) == 0);
  }
}

static void rt7_keepalive_case(femu_server_t *srv, bool chunked, bool large, bool reconnect) {
  const char *node = large ? "large" : "missing";
  int fd = rt7_open_snapshot(srv, chunked, node);
  if (large) {
    (void)rt7_wait_for_retained_snapshot(srv);
  } else {
    for (unsigned i = 0U; i < 6U; i++) (void)femu_server_step(srv, 0);
  }
  if (reconnect) {
    femu_conn_ref_t old_conn = rt7_snapshot_conn(srv);
    rt7_close_reader(srv, fd);
    g_si_now += 1000ULL;
    fd = rt7_open_snapshot(srv, chunked, node);
    if (large) {
      (void)rt7_wait_for_retained_snapshot(srv);
    } else {
      for (unsigned i = 0U; i < 6U; i++) (void)femu_server_step(srv, 0);
    }
    femu_conn_ref_t conn = rt7_snapshot_conn(srv);
    CHECK(conn.index == old_conn.index && conn.gen != old_conn.gen);
  }
  bool closed = false;
  if (!large) {
    rt7_keepalive_read_initial(srv, fd, chunked, false);
    CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  }
  g_si_now += rt7_keepalive_period - 1ULL;
  if (large) {
    (void)femu_server_step(srv, 0);
    CHECK(srv->product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] > 0U);
  } else {
    CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  }
  g_si_now++;
  (void)femu_server_step(srv, 0);
  if (large) {
    g_si_now += rt7_keepalive_period;
    (void)femu_server_step(srv, 0);
    CHECK(srv->product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] > 0U);
    rt7_keepalive_read_initial(srv, fd, chunked, true);
  }
  rt7_keepalive_receive(srv, fd, chunked, large ? 2U : 1U);
  CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  g_si_now += 2ULL * rt7_keepalive_period + 12ULL;
  rt7_keepalive_receive(srv, fd, chunked, 2U);
  CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  g_si_now += rt7_keepalive_period - 12ULL;
  rt7_keepalive_receive(srv, fd, chunked, 1U);
  CHECK(si_quiet(srv, fd, 1, &closed) == 0U && !closed);
  rt7_close_reader(srv, fd);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_keepalive(void) {
  femu_server_t srv;
  femu_profile_t profile;
  g_si_now = 1000ULL;
  femu_product_port_set_clock(si_clock);
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_seed_snapshot(&srv, rt7_large_leaf_len);
  FILE *rows = fopen("verification/pict/rtdb-sse-keepalive.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char protocol[16], initial[16], session[16];
    CHECK(sscanf(line, "%15s %15s %15s", protocol, initial, session) == 3);
    rt7_keepalive_case(&srv, strcmp(protocol, "http11") == 0, strcmp(initial, "large") == 0,
                      strcmp(session, "reconnect") == 0);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases >= 4U);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_keepalive_limit(void) {
  femu_server_t srv;
  femu_profile_t profile;
  g_si_now = 1000ULL;
  femu_product_port_set_clock(si_clock);
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_seed_snapshot(&srv, rt7_large_leaf_len);
  for (unsigned overload = 0U; overload <= 1U; overload++) {
    int fd = rt7_open_snapshot(&srv, true, "large");
    (void)rt7_wait_for_retained_snapshot(&srv);
    g_si_now += 1024ULL * rt7_keepalive_period;
    (void)femu_server_step(&srv, 0);
    if (overload != 0U) {
      g_si_now += rt7_keepalive_period;
      (void)femu_server_step(&srv, 0);
    }
    CHECK(srv.product_retained_initial_bytes[FEMU_PRODUCT_DATABASE] > 0U);
    rt7_keepalive_read_initial(&srv, fd, true, true);
    rt7_keepalive_receive(&srv, fd, true, 1024U);
    bool closed;
    if (overload == 0U) {
      CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
      g_si_now += rt7_keepalive_period;
      rt7_keepalive_receive(&srv, fd, true, 1U);
      CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
    } else {
      uint8_t end[32];
      size_t bytes = si_read_until(&srv, fd, end, sizeof(end), 0U, NULL, &closed);
      CHECK(closed && bytes == 5U && memcmp(end, "0\r\n\r\n", 5U) == 0);
    }
    rt7_close_reader(&srv, fd);
  }
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static void rt7_expect_event(femu_server_t *srv, int fd, const char *kind, const char *path, const char *value) {
  char event[1024], wire[1056];
  uint8_t received[1056];
  int event_len = snprintf(event, sizeof(event), "event: %s\ndata: {\"path\":\"%s\",\"data\":%s}\n\n", kind, path, value);
  CHECK(event_len > 0 && (size_t)event_len < sizeof(event));
  int wire_len = snprintf(wire, sizeof(wire), "%X\r\n%s\r\n", (unsigned)event_len, event);
  CHECK(wire_len > 0 && (size_t)wire_len < sizeof(wire));
  rt7_drain_snapshot(srv, fd, received, 0U, (size_t)wire_len);
  CHECK(memcmp(received, wire, (size_t)wire_len) == 0);
}

static void rt7_expect_update(femu_server_t *srv, int fd, const char *path, const char *value) {
  rt7_expect_event(srv, fd, "put", path, value);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_notify(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  const char *target = "/notify/key.json?ns=demo-test";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  uint8_t buf[512];
  int fd = m7_connect_loopback(port);
  bool closed = false;
  const char *req = "GET /notify.json?ns=demo-test HTTP/1.1\r\nHost: localhost\r\n"
                    "Accept: text/event-stream\r\nAuthorization: Bearer owner\r\n\r\n";
  (void)si_ask(&srv, fd, req, buf, sizeof(buf), "data: {\"path\":\"/\",\"data\":null}\n\n\r\n", &closed);
  CHECK(rt5_status_of((const char *)buf) == 200U && !closed);
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", target, owner, "123", 3U, (char *)buf, sizeof(buf))) == 200U);
  rt7_expect_update(&srv, fd, "/key", "123");
  CHECK(rt5_status_of(s3_send(&srv, port, "DELETE", target, owner, NULL, 0U, (char *)buf, sizeof(buf))) == 200U);
  rt7_expect_update(&srv, fd, "/key", "null");
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_notify_write(femu_server_t *srv, const char *method, const char *target, const char *headers,
                             const char *body, uint16_t status) {
  char received[512];
  uint16_t port = srv->bound_product_port[FEMU_PRODUCT_DATABASE];
  CHECK(rt5_status_of(s3_send(srv, port, method, target, headers, body, body == NULL ? 0U : strlen(body),
                             received, sizeof(received))) == status);
}

static int rt7_open_listener(femu_server_t *srv, const char *target, const char *headers, const char *initial) {
  char req[8192], end[256];
  uint8_t buf[768];
  int n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n%s\r\n",
                   target, headers);
  int len = snprintf(end, sizeof(end), "event: put\ndata: {\"path\":\"/\",\"data\":%s}\n\n\r\n", initial);
  CHECK(n > 0 && (size_t)n < sizeof(req) && len > 0 && (size_t)len < sizeof(end));
  bool closed = false;
  int fd = m7_connect_loopback(srv->bound_product_port[FEMU_PRODUCT_DATABASE]);
  (void)si_ask(srv, fd, req, buf, sizeof(buf), end, &closed);
  CHECK(!closed && rt5_status_of((const char *)buf) == 200U && strstr((const char *)buf, end) != NULL);
  return fd;
}

static void rt7_notify_case(const char *listener, const char *location, const char *effect) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char rules[] = "{\"rules\":{\".read\":true,\".write\":true}}";
  static const char initial[] = "{\"kid\":1,\"other\":3}";
  bool child = strcmp(location, "child") == 0;
  bool same = strcmp(location, "same") == 0;
  bool ancestor = strcmp(location, "ancestor") == 0;
  bool foreign = strcmp(location, "foreign") == 0;
  CHECK(child || same || ancestor || foreign || strcmp(location, "disjoint") == 0);
  bool equal = strcmp(effect, "equal") == 0;
  bool remove = strcmp(effect, "delete") == 0;
  CHECK(equal || remove || strcmp(effect, "put") == 0);
  bool owner_listener = strcmp(listener, "owner") == 0;
  bool public_listener = strcmp(listener, "public") == 0;
  bool ranged = strcmp(listener, "ranged") == 0;
  CHECK(owner_listener || public_listener || ranged);
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner, rules, 200U);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-other", owner, rules, 200U);
  rt7_notify_write(&srv, "PUT", "/branch/stream.json?ns=demo-test", owner, initial, 200U);
  rt7_notify_write(&srv, "PUT", "/branch/stream.json?ns=demo-other", owner, initial, 200U);
  rt7_notify_write(&srv, "PUT", "/branch/streamline.json?ns=demo-test", owner, "1", 200U);

  const char *target = ranged ? "/branch/stream.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22kid%22"
                              : "/branch/stream.json?ns=demo-test";
  int fd = rt7_open_listener(&srv, target, public_listener ? "" : owner, initial);
  const char *write_target = child ? "/branch/stream/kid.json?ns=demo-test"
                            : same ? "/branch/stream.json?ns=demo-test"
                            : ancestor ? "/branch.json?ns=demo-test"
                            : foreign ? "/branch/stream/kid.json?ns=demo-other"
                            : "/branch/streamline.json?ns=demo-test";
  const char *value = child || foreign || (!same && !ancestor) ? (equal ? "1" : "2")
                      : same ? (equal ? initial : "{\"next\":7}")
                      : equal ? "{\"stream\":{\"kid\":1,\"other\":3}}"
                              : "{\"stream\":{\"next\":8}}";
  /* The listener's owner access is independent of the writer's permission from the loaded rules. */
  rt7_notify_write(&srv, remove ? "DELETE" : "PUT", write_target, "", remove ? NULL : value, 200U);
  if ((owner_listener || public_listener || ranged) && !equal && (child || same || ancestor)) {
    const char *event_value = child ? (remove ? "null" : "2")
                            : remove ? "null"
                            : ancestor ? "{\"next\":8}" : "{\"next\":7}";
    if (ranged && child && remove) {
      rt7_expect_update(&srv, fd, "/", "{\"other\":3}");
    } else {
      rt7_expect_update(&srv, fd, child ? "/kid" : "/", event_value);
    }
  }
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_notify_cases(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-notify.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char listener[16], location[16], effect[16];
    CHECK(sscanf(line, "%15s %15s %15s", listener, location, effect) == 3);
    rt7_notify_case(listener, location, effect);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases >= 18U);

  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char condition[] = "Authorization: Bearer owner\r\nIf-Match: never-matches\r\n";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, true, false);
  int fd = rt7_open_listener(&srv, "/notify.json?ns=demo-test&orderBy=%22%24key%22", owner, "null");
  const char *target = "/notify/a%22b.json?ns=demo-test";
  rt7_notify_write(&srv, "PUT", target, "", "1", 401U);
  rt7_notify_write(&srv, "PUT", target, condition, "1", 412U);
  const char *patch_body = "{\"a\\\"b\":1}";
  rt7_notify_write(&srv, "PATCH", "/notify.json?ns=demo-test", owner, patch_body, 200U);
  rt7_expect_event(&srv, fd, "patch", "/", patch_body);
  rt7_notify_write(&srv, "PUT", target, owner, "1", 200U);
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
  rt7_notify_write(&srv, "PUT", target, owner, "1.0", 200U);
  CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
  rt7_notify_write(&srv, "PUT", target, owner, "2", 200U);
  rt7_expect_update(&srv, fd, "/a\\\"b", "2");
  rt7_notify_write(&srv, "DELETE", target, owner, NULL, 200U);
  rt7_expect_update(&srv, fd, "/a\\\"b", "null");
  rt7_notify_write(&srv, "DELETE", target, owner, NULL, 200U);
  rt7_expect_update(&srv, fd, "/a\\\"b", "null");
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_notify_fifo(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  const char *first = "/large/first.json?ns=demo-test";
  const char *second = "/large/second.json?ns=demo-test";
  const size_t port = FEMU_PRODUCT_DATABASE;
  femu_server_t srv;
  femu_profile_t profile;
  g_si_now = 1000ULL;
  femu_product_port_set_clock(si_clock);
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  femu_product_ops_t ops = *srv.product_ops[port];
  srv.product_ops[port] = &ops;
  rt7_seed_snapshot(&srv, rt7_large_leaf_len);
  for (unsigned mode = 0U; mode < 4U; mode++) {
    int fd = rt7_open_snapshot(&srv, true, "large");
    size_t initial = rt7_wait_for_retained_snapshot(&srv);
    femu_conn_ref_t conn = rt7_snapshot_conn(&srv);
    void **user = femu_product_conn_user(&srv, conn);
    CHECK(user != NULL && *user != NULL);
    ops.stream_keepalive_capacity = mode == 1U || mode == 3U ? 2U : 1024U;
    ops.max_retained_initial_bytes = mode == 2U ? initial + 128U : FEMU_RTDB_REST_MAX_RESPONSE_BYTES;
    g_si_now += rt7_keepalive_period;
    (void)femu_server_step(&srv, 0);
    rt7_notify_write(&srv, "PUT", first, owner, "11", 200U);
    CHECK(srv.product_retained_initial_bytes[port] == initial + 128U);
    CHECK(*user != NULL);
    if (mode == 3U) {
      g_si_now += rt7_keepalive_period;
      (void)femu_server_step(&srv, 0);
      CHECK(femu_product_conn_user(&srv, conn) == user && *user == NULL);
    }
    rt7_notify_write(&srv, "PUT", second, owner, "22", 200U);
    CHECK(srv.product_retained_initial_bytes[port] == initial + (mode == 0U ? 256U : 128U));
    CHECK(femu_product_conn_user(&srv, conn) == user && (*user != NULL) == (mode == 0U));
    g_si_now += rt7_keepalive_period;
    (void)femu_server_step(&srv, 0);

    rt7_keepalive_read_initial(&srv, fd, true, true);
    rt7_keepalive_receive(&srv, fd, true, 1U);
    rt7_expect_update(&srv, fd, "/first", "11");
    bool closed = false;
    if (mode == 0U) {
      rt7_expect_update(&srv, fd, "/second", "22");
      rt7_keepalive_receive(&srv, fd, true, 1U);
      CHECK(si_quiet(&srv, fd, 1, &closed) == 0U && !closed);
    } else {
      uint8_t end[32];
      CHECK(si_read_until(&srv, fd, end, sizeof(end), 0U, NULL, &closed) == 5U);
      CHECK(closed && memcmp(end, "0\r\n\r\n", 5U) == 0);
    }
    rt7_close_reader(&srv, fd);
    CHECK(srv.product_retained_initial_bytes[port] == 0U);
    ops.max_retained_initial_bytes = FEMU_RTDB_REST_MAX_RESPONSE_BYTES;
    rt7_notify_write(&srv, "DELETE", first, owner, NULL, 200U);
    rt7_notify_write(&srv, "DELETE", second, owner, NULL, 200U);
  }
  int reused = rt7_open_listener(&srv, "/another.json?ns=demo-test", owner, "null");
  rt7_notify_write(&srv, "PUT", first, owner, "11", 200U);
  bool closed = false;
  CHECK(si_quiet(&srv, reused, 1, &closed) == 0U && !closed);
  rt7_close_reader(&srv, reused);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_timer_resume(void) {
  static const char next[] = "GET /after.json?ns=demo-test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  femu_server_t srv;
  femu_profile_t profile;
  g_si_now = 1000ULL;
  femu_product_port_set_clock(si_clock);
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  const size_t port = FEMU_PRODUCT_DATABASE;
  femu_product_ops_t ops = *srv.product_ops[port];
  srv.product_ops[port] = &ops;
  ops.stream_keepalive_capacity = 1U;
  int fd = rt7_open_listener(&srv, "/before.json?ns=demo-test", "", "null");
  m7_send_all(&srv, fd, next, sizeof(next) - 1U);
  (void)femu_server_step(&srv, 0);
  g_si_now += 2U * rt7_keepalive_period;
  rt7_keepalive_receive(&srv, fd, true, 1U);
  uint8_t terminal[5];
  rt7_drain_snapshot(&srv, fd, terminal, 0U, sizeof(terminal));
  CHECK(memcmp(terminal, "0\r\n\r\n", sizeof(terminal)) == 0);
  uint8_t reply[512];
  bool closed = false;
  size_t len = si_read_until(&srv, fd, reply, sizeof(reply), 0U, NULL, &closed);
  CHECK(closed && len > 0U && rt5_status_of((const char *)reply) == 200U);
  CHECK(strstr((const char *)reply, "\r\n\r\nnull") != NULL);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static void rt7_post(femu_server_t *srv, const char *target, const char *headers, const char *value,
                     uint16_t status, char id[FEMU_RTDB_PUSH_ID_LEN + 1U]) {
  char received[1024];
  uint16_t port = srv->bound_product_port[FEMU_PRODUCT_DATABASE];
  CHECK(rt5_status_of(s3_send(srv, port, "POST", target, headers, value, strlen(value), received, sizeof(received))) == status);
  if (status != 200U) return;
  const char *name = strstr(received, "\"name\"");
  CHECK(name != NULL);
  const char *start = strchr(name + sizeof("\"name\"") - 1U, '"');
  CHECK(start != NULL);
  start++;
  CHECK(strlen(start) > FEMU_RTDB_PUSH_ID_LEN && start[FEMU_RTDB_PUSH_ID_LEN] == '"');
  memcpy(id, start, FEMU_RTDB_PUSH_ID_LEN);
  id[FEMU_RTDB_PUSH_ID_LEN] = '\0';
}

static void rt7_post_case(const char *relation, const char *value, const char *writer) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char open[] = "{\"rules\":{\".read\":true,\".write\":true}}";
  static const char locked[] = "{\"rules\":{\".read\":true,\".write\":false}}";
  bool direct = strcmp(relation, "direct") == 0;
  bool nested = strcmp(relation, "nested") == 0;
  bool foreign = strcmp(relation, "foreign") == 0;
  CHECK(direct || nested || foreign || strcmp(relation, "disjoint") == 0);
  bool null = strcmp(value, "null") == 0;
  bool timestamp = strcmp(value, "timestamp") == 0;
  CHECK(null || timestamp || strcmp(value, "scalar") == 0);
  bool denied = strcmp(writer, "denied") == 0;
  bool owner_write = strcmp(writer, "owner") == 0;
  CHECK(denied || owner_write || strcmp(writer, "public") == 0);

  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner, denied ? locked : open, 200U);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-other", owner, denied ? locked : open, 200U);
  int fd = rt7_open_listener(&srv, "/feed.json?ns=demo-test", owner, "null");
  const char *target = direct ? "/feed.json?ns=demo-test"
                       : nested ? "/feed/deep.json?ns=demo-test"
                       : foreign ? "/feed.json?ns=demo-other" : "/feeds.json?ns=demo-test";
  const char *body = null ? "null" : timestamp ? "{\"time\":{\".sv\":\"timestamp\"}}" : "17";
  char id[FEMU_RTDB_PUSH_ID_LEN + 1U];
  rt7_post(&srv, target, owner_write ? owner : "", body, denied ? 401U : 200U, id);
  if (!denied && (direct || nested)) {
    char path[FEMU_RTDB_PUSH_ID_LEN + 8U];
    int n = snprintf(path, sizeof(path), "%s%s", direct ? "/" : "/deep/", id);
    CHECK(n > 0 && (size_t)n < sizeof(path));
    rt7_expect_update(&srv, fd, path, null ? "null" : timestamp ? "{\"time\":1700003000123}" : "17");
  }
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_post_boundaries(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  femu_rtdb_push_id_gen_t gen;
  femu_rtdb_push_id_init(&gen, 42ULL ^ 0x52544442ULL);
  char predicted[FEMU_RTDB_PUSH_ID_LEN + 1U] = {0};
  femu_rtdb_push_id_next(&gen, 1700003000123ULL, predicted);
  char existing[128], expected[128];
  CHECK(snprintf(existing, sizeof(existing), "/feed/%s.json?ns=demo-test", predicted) > 0);
  CHECK(snprintf(expected, sizeof(expected), "{\"%s\":17}", predicted) > 0);
  rt7_notify_write(&srv, "PUT", existing, owner, "17", 200U);
  int fd = rt7_open_listener(&srv, "/feed.json?ns=demo-test", owner, expected);
  char id[FEMU_RTDB_PUSH_ID_LEN + 1U];
  rt7_post(&srv, "/feed.json?ns=demo-test", owner, "17", 200U, id);
  CHECK(strcmp(id, predicted) == 0);
  CHECK(snprintf(expected, sizeof(expected), "/%s", id) > 0);
  rt7_expect_update(&srv, fd, expected, "17");

  bool closed = false;
  rt7_post(&srv, "/feed.json?ns=demo-test", owner, "{", 400U, id);
  femu_rtdb_push_id_next(&gen, 1700003000123ULL, predicted);
  femu_rtdb_tree_debug_fail_at(1U);
  rt7_post(&srv, "/feed.json?ns=demo-test", owner, "19", 500U, id);
  femu_rtdb_tree_debug_fail_at(0U);
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  femu_rtdb_push_id_next(&gen, 1700003000123ULL, predicted);
  rt7_post(&srv, "/feed.json?ns=demo-test", owner, "19", 200U, id);
  CHECK(strcmp(id, predicted) == 0);
  CHECK(snprintf(expected, sizeof(expected), "/%s", id) > 0);
  rt7_expect_update(&srv, fd, expected, "19");

  /* The commit sends even if building the requested ETag runs out of memory. */
  static const char etag[] = "Authorization: Bearer owner\r\nX-Firebase-ETag: true\r\n";
  femu_rtdb_push_id_next(&gen, 1700003000123ULL, predicted);
  CHECK(snprintf(existing, sizeof(existing), "/feed/%s/k.json?ns=demo-test", predicted) > 0);
  int child = rt7_open_listener(&srv, existing, owner, "null");
  femu_rtdb_hash_debug_fail_at(1U);
  rt7_post(&srv, "/feed.json?ns=demo-test", etag, "{\"k\":21}", 500U, id);
  femu_rtdb_hash_debug_fail_at(0U);
  CHECK(snprintf(expected, sizeof(expected), "/%s", predicted) > 0);
  rt7_expect_update(&srv, fd, expected, "{\"k\":21}");
  rt7_expect_update(&srv, child, "/", "21");
  close(child);
  rt7_close_reader(&srv, fd);

  fd = rt7_open_listener(&srv, "/.json?ns=demo-edge", owner, "null");
  for (size_t extra = 0U; extra < 3U; extra++) {
    char parent[FEMU_RTDB_MAX_PATH_BYTES + 1U], target[FEMU_RTDB_MAX_PATH_BYTES + 24U];
    size_t len = FEMU_RTDB_MAX_PATH_BYTES - FEMU_RTDB_PUSH_ID_LEN - 1U + extra;
    memset(parent, 'x', len);
    parent[len] = '\0';
    int n = snprintf(target, sizeof(target), "/%s.json?ns=demo-edge", parent);
    CHECK(n > 0 && (size_t)n < sizeof(target));
    rt7_post(&srv, target, owner, extra == 0U ? "17" : "null", extra < 2U ? 200U : 400U, id);
    if (extra < 2U) {
      char relative[FEMU_RTDB_MAX_PATH_BYTES + 4U];
      n = snprintf(relative, sizeof(relative), "/%s/%s", parent, id);
      CHECK(n > 0 && (size_t)n < sizeof(relative));
      rt7_expect_update(&srv, fd, relative, extra == 0U ? "17" : "null");
    }
    if (extra == 1U) rt7_post(&srv, target, owner, "17", 400U, id);
    CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  }
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_post(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-notify-post.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t cases = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char relation[16], value[16], writer[16];
    CHECK(sscanf(line, "%15s %15s %15s", relation, value, writer) == 3);
    rt7_post_case(relation, value, writer);
    cases++;
  }
  CHECK(fclose(rows) == 0 && cases >= 12U);
  rt7_post_boundaries();
}

static void rt7_patch_case(const char *relation, const char *effect, const char *gate) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char open[] = "{\"rules\":{\".read\":true,\".write\":true}}";
  static const char locked[] = "{\"rules\":{\".read\":true,\".write\":false}}";
  static const char initial[] = "{\"a\":1,\"b\":2,\"deep\":{\"a\":1,\"b\":2}}";
  bool bypass = strcmp(gate, "bypass") == 0;
  bool silent = strcmp(gate, "silent") == 0;
  bool denied = strcmp(gate, "denied") == 0;
  CHECK(bypass || silent || denied || strcmp(gate, "rules") == 0);
  bool same = strcmp(relation, "same") == 0;
  bool nested = strcmp(relation, "nested") == 0;
  bool above = strcmp(relation, "above") == 0;
  bool whole = strcmp(relation, "whole") == 0;
  bool foreign = strcmp(relation, "foreign") == 0;
  CHECK(same || nested || above || whole || foreign || strcmp(relation, "disjoint") == 0);
  bool changed = strcmp(effect, "writes") == 0;
  bool null = strcmp(effect, "absent_nulls") == 0;
  CHECK(changed || null || strcmp(effect, "equal") == 0);

  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  if (!bypass) {
    rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner, denied ? locked : open, 200U);
    rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-other", owner, denied ? locked : open, 200U);
  }
  rt7_notify_write(&srv, "PUT", "/s.json?ns=demo-test", owner, initial, 200U);
  int fd = rt7_open_listener(&srv, "/s.json?ns=demo-test", owner, initial);
  const char *location = same || foreign ? "/s" : nested ? "/s/deep" : above || whole ? "/" : "/ss";
  char target[160], body[256];
  int n = snprintf(target, sizeof(target), "%s.json?ns=demo-%s%s", location, foreign ? "other" : "test",
                   silent ? "&print=silent" : "");
  CHECK(n > 0 && (size_t)n < sizeof(target));
  const char *prefix = above ? "s/" : "";
  if (whole) {
    n = snprintf(body, sizeof(body), "{\"s\":%s}", null ? "null" : changed ? "{\"a\":3,\"b\":4}" : initial);
  } else if (null) {
    n = snprintf(body, sizeof(body), "{\"%sy\":null,\"%sx\":null}", prefix, prefix);
  } else {
    n = snprintf(body, sizeof(body), "{\"%sb\":%s,\"%sa\":%s}", prefix, changed ? "4" : "2", prefix, changed ? "3" : "1");
  }
  CHECK(n > 0 && (size_t)n < sizeof(body));
  rt7_notify_write(&srv, "PATCH", target, bypass ? owner : "", body, denied ? 401U : silent ? 204U : 200U);
  if (!denied && (same || nested || above || whole) && (changed || null)) {
    const char *out = null ? whole ? "null" : "{\"x\":null,\"y\":null}" : "{\"a\":3,\"b\":4}";
    rt7_expect_event(&srv, fd, whole ? "put" : "patch", nested ? "/deep" : "/", out);
  }
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_patch_edges(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char target[] = "/s.json?ns=demo-test";
  static const char initial[] = "{\"a\":1,\"b\":2,\"c\":{\"x\":1},\"rank\":0,\"z\":8}";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", target, owner, initial, 200U);
  int fd = rt7_open_listener(&srv, target, owner, initial);
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"10\":10,\"2\":2,\"a/b\":{\"10\":10,\"2\":2},\"c\":{\"x\":1.0},\"b\":3,\"rank/.priority\":5,\"z\":null}", 200U);
  rt7_expect_event(&srv, fd, "patch", "/", "{\"2\":2,\"10\":10,\"a/b\":{\"2\":2,\"10\":10},\"b\":3,\"rank/.priority\":5,\"z\":null}");
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"a/x\":1,\"a\":2}", 400U);
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"bad/.priority/x\":5}", 400U);
  femu_rtdb_tree_debug_fail_at(3U);
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"a\":99,\"b\":99}", 500U);
  femu_rtdb_tree_debug_fail_at(0U);
  rt7_notify_write(&srv, "PATCH", target, owner, "{}", 200U);
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"a/b\":{\"10\":10.0,\"2\":2.0},\"b\":3,\"rank/.priority\":5.0}", 200U);
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  int number = rt7_open_listener(&srv, "/s/c/x.json?ns=demo-test", owner, "1");
  rt7_notify_write(&srv, "PATCH", "/.json?ns=demo-test", owner, "{\"s\":{\"a\":1.0,\"b\":4,\"c\":{\"x\":1.0}}}", 200U);
  rt7_notify_write(&srv, "PUT", "/s/b.json?ns=demo-test", owner, "5", 200U);
  rt7_expect_update(&srv, fd, "/", "{\"a\":1.0,\"b\":4,\"c\":{\"x\":1.0}}");
  rt7_expect_update(&srv, fd, "/b", "5");
  rt7_expect_update(&srv, number, "/", "1.0");
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  CHECK(si_quiet(&srv, number, 2, &closed) == 0U && !closed);
  close(number);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_patch_observed(void *ctx, femu_slice_t ns, const femu_rtdb_path_t *base, const femu_rtdb_path_t *paths,
                               size_t count, const femu_rtdb_tree_t *before, const femu_rtdb_tree_t *after) {
  size_t *observed = (size_t *)ctx;
  CHECK(femu_slice_eq(ns, femu_slice_from_cstr(*observed == 0U ? "open" : "gated")));
  CHECK(femu_rtdb_path_is_root(base) && count == 1U && femu_rtdb_path_depth(&paths[0]) == 1U);
  femu_rtdb_node_info_t info;
  CHECK(!femu_rtdb_tree_get(before, &paths[0], &info));
  CHECK(femu_rtdb_tree_get(after, &paths[0], &info));
  (*observed)++;
}

static void rt7_patch_response_limit(void) {
  static const char rules[] = "{\"rules\":{\".write\":true}}";
  static const char data[] = "{\"x\":\"a long string whose PATCH echo is too large for this server\"}";
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  options.response_max_bytes = 32U;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 42U);
  CHECK(db != NULL);
  char *error = NULL;
  size_t error_len = 0U;
  CHECK(femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("gated"), femu_slice_from_cstr(rules), &error, &error_len));
  free(error);
  size_t observed = 0U;
  const femu_rtdb_rest_observer_t observer = {.ctx = &observed, .committed_patch = rt7_patch_observed};
  femu_rtdb_request_t request = {.method = femu_slice_from_cstr("PATCH"), .body = femu_slice_from_cstr(data)};
  femu_rtdb_response_t response = {0};
  request.target = femu_slice_from_cstr("/.json?ns=open");
  femu_rtdb_rest_handle_observed(db, &request, 0, false, &observer, &response);
  CHECK(response.status == 500U && observed == 1U);
  request.target = femu_slice_from_cstr("/.json?ns=gated");
  femu_rtdb_rest_handle_observed(db, &request, 0, false, &observer, &response);
  CHECK(response.status == 500U && observed == 1U);
  request.target = femu_slice_from_cstr("/.json?ns=gated&print=silent");
  femu_rtdb_rest_handle_observed(db, &request, 0, false, &observer, &response);
  CHECK(response.status == 204U && observed == 2U);
  femu_rtdb_response_free(&response);
  femu_rtdb_db_destroy(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_patch(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-notify-patch.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char relation[16], effect[16], gate[16];
    CHECK(sscanf(line, "%15s %15s %15s", relation, effect, gate) == 3);
    rt7_patch_case(relation, effect, gate);
    count++;
  }
  CHECK(fclose(rows) == 0 && count >= 24U);
  rt7_patch_edges();
  rt7_patch_response_limit();
}


static void rt7_filtered_rank(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char target[] = "/window.json?ns=demo-test";
  static const char stream[] = "/window.json?ns=demo-test&orderBy=%22rank%22&limitToFirst=2";
  const char *initial = "{\"a\":{\"rank\":1},\"b\":{\"rank\":2},\"c\":{\"rank\":3}}";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner,
                   "{\"rules\":{\"window\":{\".indexOn\":\"rank\"}}}", 200U);
  rt7_notify_write(&srv, "PUT", target, owner, initial, 200U);
  int fd = rt7_open_listener(&srv, stream, owner, "{\"a\":{\"rank\":1},\"b\":{\"rank\":2}}");
  rt7_notify_write(&srv, "PUT", "/window/a/label.json?ns=demo-test", owner, "\"visible\"", 200U);
  rt7_expect_update(&srv, fd, "/a/label", "\"visible\"");
  rt7_notify_write(&srv, "PUT", target, owner,
                   "{\"a\":{\"label\":\"visible\",\"rank\":1.0},\"b\":{\"rank\":2},\"c\":{\"rank\":4}}", 200U);
  rt7_expect_update(&srv, fd, "/", "{\"a\":{\"label\":\"visible\",\"rank\":1.0},\"b\":{\"rank\":2}}");
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_filtered_window_case(const char *method, const char *effect, bool array) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char initial[] = "{\"a\":{\"rank\":1,\"x\":1},\"b\":{\"rank\":2,\"x\":1},\"c\":{\"rank\":3,\"x\":1}}";
  static const char numbers[] = "[{\"rank\":1,\"x\":1},{\"rank\":2,\"x\":1},{\"rank\":3,\"x\":1}]";
  bool quiet = strcmp(effect, "hidden") == 0, shift = strcmp(effect, "shift") == 0;
  bool patch = strcmp(method, "PATCH") == 0, post = strcmp(method, "POST") == 0;
  bool remove = strcmp(method, "DELETE") == 0;
  CHECK(quiet || shift || strcmp(effect, "stable") == 0);
  CHECK(patch || post || remove || strcmp(method, "PUT") == 0);
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner,
                   "{\"rules\":{\"window\":{\".indexOn\":\"rank\"}}}", 200U);
  rt7_notify_write(&srv, "PUT", "/window.json?ns=demo-test", owner, array ? numbers : initial, 200U);
  int fd = rt7_open_listener(&srv, "/window.json?ns=demo-test&orderBy=%22rank%22&limitToFirst=2", owner,
                             array ? "[{\"rank\":1,\"x\":1},{\"rank\":2,\"x\":1}]"
                                   : "{\"a\":{\"rank\":1,\"x\":1},\"b\":{\"rank\":2,\"x\":1}}");
  char first = array ? '0' : 'a', outside = array ? '2' : 'c';
  char key = quiet || (shift && !remove) ? outside : first;
  char patch_body[48], target[96], expected[256], relative[40], id[FEMU_RTDB_PUSH_ID_LEN + 1U];
  const char *child = shift ? (remove ? "" : "/rank") : "/x";
  const char *event_path = "/";
  const char *value = expected;
  int n;
  if (patch || (post && shift)) {
    n = snprintf(target, sizeof(target), "/window.json?ns=demo-test");
  } else {
    n = snprintf(target, sizeof(target), "/window/%c%s.json?ns=demo-test", key, post ? "/children" : child);
  }
  CHECK(n > 0 && (size_t)n < sizeof(target));
  if (patch) {
    n = snprintf(patch_body, sizeof(patch_body), "{\"%c%s\":%d}", key, child, shift ? 0 : 9);
    CHECK(n > 0 && (size_t)n < sizeof(patch_body));
    rt7_notify_write(&srv, "PATCH", target, owner, patch_body, 200U);
  } else if (post) {
    rt7_post(&srv, target, owner, shift ? "{\"rank\":0}" : "9", 200U, id);
  } else {
    rt7_notify_write(&srv, method, target, owner, remove ? NULL : shift ? "0" : "9", 200U);
  }
  if (!quiet) {
    if (shift && remove) {
      value = array ? "[null,{\"rank\":2,\"x\":1},{\"rank\":3,\"x\":1}]"
                    : "{\"b\":{\"rank\":2,\"x\":1},\"c\":{\"rank\":3,\"x\":1}}";
    } else if (shift && post) {
      CHECK(!array);
      n = snprintf(expected, sizeof(expected), "{\"%s\":{\"rank\":0},\"a\":{\"rank\":1,\"x\":1}}", id);
      CHECK(n > 0 && (size_t)n < sizeof(expected));
    } else if (shift) {
      value = array ? "[{\"rank\":1,\"x\":1},null,{\"rank\":0,\"x\":1}]"
                    : "{\"a\":{\"rank\":1,\"x\":1},\"c\":{\"rank\":0,\"x\":1}}";
    } else if (!array && !patch) {
      n = post ? snprintf(relative, sizeof(relative), "/a/children/%s", id)
               : snprintf(relative, sizeof(relative), "/a/x");
      CHECK(n > 0 && (size_t)n < sizeof(relative));
      event_path = relative;
      value = remove ? "null" : "9";
    } else if (post) {
      n = snprintf(expected, sizeof(expected),
                   "[{\"children\":{\"%s\":9},\"rank\":1,\"x\":1},{\"rank\":2,\"x\":1}]", id);
      CHECK(n > 0 && (size_t)n < sizeof(expected));
    } else if (array) {
      value = remove ? "[{\"rank\":1},{\"rank\":2,\"x\":1}]"
                     : "[{\"rank\":1,\"x\":9},{\"rank\":2,\"x\":1}]";
    } else {
      value = "{\"a\":{\"rank\":1,\"x\":9},\"b\":{\"rank\":2,\"x\":1}}";
    }
    rt7_expect_update(&srv, fd, event_path, value);
  }
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_filtered_lifetime(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char stream[] =
      "/window.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22b%22&endAt=%22d%22&format=export";
  static const char target[] = "/window.json?ns=demo-test";
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
  rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner,
                   "{\"rules\":{\".read\":true,\".write\":false}}", 200U);
  rt7_notify_write(&srv, "PUT", target, owner, "{\"a\":1,\"c\":{\".priority\":1,\"v\":1}}", 200U);
  int public_fd = rt7_open_listener(&srv, stream, "", "{\"c\":{\".priority\":1.0,\"v\":1}}");
  int fd = rt7_open_listener(&srv, stream, owner, "{\"c\":{\".priority\":1.0,\"v\":1}}");
  rt7_notify_write(&srv, "PUT", "/window/b.json?ns=demo-other", owner, "2", 200U);
  rt7_notify_write(&srv, "PUT", "/window/e.json?ns=demo-test", owner, "2", 200U);
  rt7_notify_write(&srv, "PUT", "/window/b.json?ns=demo-test", "", "2", 401U);
  rt7_notify_write(&srv, "PATCH", "/.json?ns=demo-test", owner, "{\"elsewhere\":2}", 200U);
  rt7_notify_write(&srv, "PATCH", target, owner, "{}", 200U);
  bool closed = false;
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_notify_write(&srv, "PUT", "/window/c/.priority.json?ns=demo-test", owner, "2", 200U);
  rt7_expect_update(&srv, fd, "/c/.priority", "2");
  rt7_expect_update(&srv, public_fd, "/c/.priority", "2");
  rt7_notify_write(&srv, "PUT", "/window/c/v.json?ns=demo-test", owner, "1.0", 200U);
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  rt7_notify_write(&srv, "PATCH", target, owner, "{\"c/v\":3}", 200U);
  rt7_expect_update(&srv, fd, "/", "{\"c\":{\".priority\":2,\"v\":3}}");
  rt7_expect_update(&srv, public_fd, "/", "{\"c\":{\".priority\":2,\"v\":3}}");
  rt7_notify_write(&srv, "PUT", "/.json?ns=demo-test", owner, "{\"window\":{\"a\":4,\"b\":2,\"d\":3,\"e\":5}}", 200U);
  rt7_expect_update(&srv, fd, "/", "{\"b\":2,\"d\":3}");
  rt7_expect_update(&srv, public_fd, "/", "{\"b\":2,\"d\":3}");
  CHECK(si_quiet(&srv, public_fd, 2, &closed) == 0U && !closed);
  close(fd);
  int plain = rt7_open_listener(&srv, target, owner, "{\"a\":4,\"b\":2,\"d\":3,\"e\":5}");
  fd = rt7_open_listener(&srv, stream, owner, "{\"b\":2,\"d\":3}");
  femu_rtdb_query_debug_fail_at(1U);
  rt7_notify_write(&srv, "PUT", "/window/b.json?ns=demo-test", owner, "6", 200U);
  femu_rtdb_query_debug_fail_at(0U);
  rt7_expect_update(&srv, plain, "/b", "6");
  uint8_t terminal[5];
  rt7_drain_snapshot(&srv, fd, terminal, 0U, sizeof(terminal));
  CHECK(memcmp(terminal, "0\r\n\r\n", sizeof(terminal)) == 0);
  CHECK(si_quiet(&srv, fd, 20, &closed) == 0U && closed);
  close(fd);
  fd = rt7_open_listener(&srv, stream, owner, "{\"b\":6,\"d\":3}");
  rt7_notify_write(&srv, "PUT", "/window/d.json?ns=demo-test", owner, "7", 200U);
  rt7_expect_update(&srv, fd, "/d", "7");
  close(public_fd);
  close(plain);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_filtered_owner(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-filtered-owner.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char method[16], effect[16], keys[16];
    CHECK(sscanf(line, "%15s %15s %15s", method, effect, keys) == 3);
    CHECK(strcmp(keys, "array") == 0 || strcmp(keys, "object") == 0);
    rt7_filtered_window_case(method, effect, strcmp(keys, "array") == 0);
    count++;
  }
  CHECK(fclose(rows) == 0 && count == 12U);
  rt7_filtered_rank();
  rt7_filtered_lifetime();
}



static const char rt7_rules_cancel[] = "27\r\nevent: cancel\ndata: Permission denied\n\n\r\n";

static void rt7_expect_rules_end(femu_server_t *srv, int fd, bool cancel, bool close) {
  static const char terminal[] = "0\r\n\r\n";
  if (cancel) {
    uint8_t got[sizeof(rt7_rules_cancel) - 1U];
    rt7_drain_snapshot(srv, fd, got, 0U, sizeof(got));
    CHECK(memcmp(got, rt7_rules_cancel, sizeof(got)) == 0);
  }
  uint8_t end[sizeof(terminal) - 1U];
  rt7_drain_snapshot(srv, fd, end, 0U, sizeof(end));
  CHECK(memcmp(end, terminal, sizeof(end)) == 0);
  bool closed = false;
  if (close) {
    CHECK(si_quiet(srv, fd, 20, &closed) == 0U && closed);
  } else {
    static const char next[] =
        "GET /after.json?ns=demo-other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    uint8_t response[512];
    m7_send_all(srv, fd, next, sizeof(next) - 1U);
    size_t len = si_read_until(srv, fd, response, sizeof(response), 0U, NULL, &closed);
    CHECK(closed && len > 0U && rt5_status_of((const char *)response) == 200U);
    CHECK(strstr((const char *)response, "\r\n\r\nnull") != NULL);
  }
}

static void rt7_anonymous_rules_case(const char *profile_kind, const char *trigger, const char *listener) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char settings[] = "/.settings/rules.json?ns=demo-test";
  static const char location[] = "/watched.json?ns=demo-test";
  static const char rules[] =
      "{\"rules\":{\"watched\":{\".read\":\"root.child('gate').val() === true && "
      "data.child('gate').val() === true && now < 1700003001123\",\".write\":true},"
      "\"gate\":{\".write\":\"newData.val() === false\"}}}";
  static const char closed_rules[] = "{\"rules\":{\".read\":false}}";
  bool strict = strcmp(profile_kind, "strict") == 0;
  bool anonymous = strcmp(listener, "anonymous") == 0, opaque = strcmp(listener, "opaque") == 0;
  bool as_owner = strcmp(listener, "owner") == 0, override = strcmp(listener, "override") == 0;
  bool filtered = strcmp(listener, "filtered") == 0;
  CHECK(strict || strcmp(profile_kind, "emulator") == 0);
  CHECK(anonymous || opaque || as_owner || override || filtered);
  CHECK(!opaque || !strict);
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, false);
  rt7_notify_write(&srv, "PUT", settings, owner, rules, 200U);
  rt7_notify_write(&srv, "PUT", "/.json?ns=demo-test", owner, "{\"gate\":true,\"watched\":{\"gate\":true,\"v\":1}}", 200U);
  const char *target = override ? "/watched.json?ns=demo-test&auth_variable_override=null"
                       : filtered ? "/watched.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22g%22"
                       : opaque ? "/watched.json?ns=demo-test&auth=opaque-credential" : location;
  int fd = rt7_open_listener(&srv, target, as_owner || override ? owner : "", "{\"gate\":true,\"v\":1}");
  bool cancelled = true;
  if (strcmp(trigger, "write") == 0) {
    rt7_notify_write(&srv, "PUT", "/watched/v.json?ns=demo-test", "", "2", 200U);
    rt7_expect_update(&srv, fd, "/v", "2");
    cancelled = false;
  } else if (strcmp(trigger, "overlap") == 0) {
    rt7_notify_write(&srv, "PATCH", location, "", "{\"gate\":false,\"v\":2}", 200U);
    if (as_owner) rt7_expect_event(&srv, fd, "patch", "/", "{\"gate\":false,\"v\":2}");
  } else if (strcmp(trigger, "disjoint") == 0) {
    rt7_notify_write(&srv, "PUT", "/gate.json?ns=demo-test", "", "false", 200U);
  } else if (strcmp(trigger, "foreign") == 0) {
    rt7_notify_write(&srv, "PUT", "/gate.json?ns=demo-other", owner, "false", 200U);
    cancelled = false;
  } else if (strcmp(trigger, "denied") == 0) {
    rt7_notify_write(&srv, "PUT", "/gate.json?ns=demo-test", "", "null", 401U);
    cancelled = false;
  } else if (strcmp(trigger, "settings") == 0) {
    rt7_notify_write(&srv, "PUT", settings, owner, closed_rules, 200U);
  } else if (strcmp(trigger, "badsettings") == 0) {
    rt7_notify_write(&srv, "PUT", settings, "", closed_rules, 403U);
    rt7_notify_write(&srv, "PUT", settings, owner, "{", 400U);
    cancelled = false;
  } else {
    bool owner_empty = strcmp(trigger, "ownerempty") == 0;
    bool empty = owner_empty || strcmp(trigger, "empty") == 0;
    CHECK(empty || strcmp(trigger, "same") == 0);
    CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(2LL, 0U), femu_i128_zero()) == FEMU_CLOCK_OK);
    bool closed = false;
    CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
    /* The live read grant has expired. Even rechecking unchanged rules would cancel the listener. */
    rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test&dryRun=true", owner, closed_rules, 200U);
    CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
    if (empty) rt7_notify_write(&srv, "PATCH", location, owner_empty ? owner : "", "{}", 200U);
    else rt7_notify_write(&srv, "PUT", settings, owner, rules, 200U);
  }
  if (cancelled && !as_owner) {
    /* The next bytes are a cancel, never the data that made this stream lose access. */
    rt7_expect_rules_end(&srv, fd, true, strict);
    rt7_notify_write(&srv, "GET", location, "", NULL, 401U);
    rt7_notify_write(&srv, "GET", location, owner, NULL, 200U);
  } else {
    bool closed = false;
    CHECK(si_quiet(&srv, fd, 2, &closed) == 0U && !closed);
  }
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static void rt7_anonymous_cancel_queue(void) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char settings[] = "/.settings/rules.json?ns=demo-test";
  static const char update[] = "/large/first.json?ns=demo-test";
  const size_t port = FEMU_PRODUCT_DATABASE;
  femu_server_t srv;
  femu_profile_t profile;
  g_si_now = 1000ULL;
  femu_product_port_set_clock(si_clock);
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  femu_product_ops_t ops = *srv.product_ops[port];
  srv.product_ops[port] = &ops;
  rt7_seed_snapshot(&srv, rt7_large_leaf_len);
  for (unsigned mode = 0U; mode < 3U; mode++) {
    bool cancel_fits = mode == 1U, ordinary_overflow = mode == 2U;
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\".read\":true,\".write\":true}}", 200U);
    ops.stream_keepalive_capacity = cancel_fits ? 2U : 1U;
    int fd = rt7_open_snapshot_as(&srv, true, "large", "");
    size_t initial = rt7_wait_for_retained_snapshot(&srv);
    femu_conn_ref_t conn = rt7_snapshot_conn(&srv);
    void **user = femu_product_conn_user(&srv, conn);
    CHECK(user != NULL && *user != NULL);
    rt7_notify_write(&srv, "PUT", update, "", "11", 200U);
    CHECK(srv.product_retained_initial_bytes[port] == initial + 128U);
    if (ordinary_overflow) {
      rt7_notify_write(&srv, "PUT", update, "", "13", 200U);
      CHECK(*user == NULL);
    }
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\".read\":false}}", 200U);
    CHECK(*user == NULL);
    rt7_notify_write(&srv, "PUT", update, owner, "12", 200U);
    g_si_now += rt7_keepalive_period;
    (void)femu_server_step(&srv, 0);
    rt7_keepalive_read_initial(&srv, fd, true, true);
    rt7_expect_update(&srv, fd, "/first", "11");
    rt7_expect_rules_end(&srv, fd, cancel_fits, false);
    rt7_close_reader(&srv, fd);
    CHECK(srv.product_retained_initial_bytes[port] == 0U);
    rt7_notify_write(&srv, "DELETE", update, owner, NULL, 200U);
  }
  femu_server_destroy(&srv);
  femu_product_port_set_clock(NULL);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_anonymous_rules(void) {
  for (unsigned mode = 0; mode < 2; ++mode) {
    femu_server_t srv;
    femu_profile_t profile;
    rt5_daemon(&srv, &profile, FEMU_PROFILE_STRICT, false, false);
    femu_vclock_init_frozen(&srv.clock, femu_i128_from_sec_nanos(1700002000LL, 0U), true);
    const char *owner = RT5_OWNER "\r\n";
    const char *settings = "/.settings/rules.json?ns=demo-test";
    char target[1024];
    /* Keep the SDK header and use the accountless payload with auth_time and exp. */
    snprintf(target, sizeof(target), "/w.json?ns=demo-test&auth=%.*s%s",
             (int)strcspn(RT5_MOCK, "."), RT5_MOCK, strchr(mode ? RT5_GHOST : RT5_MOCK, '.'));
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\".read\":\"auth != null\"}}", 200U);
    int fd = rt7_open_listener(&srv, target, "", "null");
    rt7_notify_write(&srv, "PUT", "/w.json?ns=demo-test", owner, "1", 200U);
    rt7_expect_update(&srv, fd, "/", "1");
    rt7_notify_write(&srv, "PUT", "/w.json?ns=demo-test", owner, "2", 200U);
    rt7_expect_update(&srv, fd, "/", "2");
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\".read\":false}}", 200U);
    rt7_expect_rules_end(&srv, fd, true, true);
    rt7_close_reader(&srv, fd);
    femu_server_destroy(&srv);
  }
  for (unsigned mode = 0; mode < 6; ++mode) {
    femu_server_t srv;
    femu_profile_t profile;
    bool strict = mode < 3;
    rt5_daemon(&srv, &profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, false);
    femu_vclock_init_frozen(&srv.clock, femu_i128_from_sec_nanos(1700000000LL, 0U), true);
    const char *owner = "Authorization: Bearer owner\r\n";
    const char *path = "/w.json?ns=demo-test";
    char target[8192], response[16384], body[512], uid[256], token[4096];
    if (strict) {
      s3_send(&srv, srv.bound_firestore_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k",
              "Content-Type: application/json\r\n", "{\"returnSecureToken\":true}", 26U, response, sizeof(response));
      char *id = strstr(response, "\"localId\":\""), *jwt = strstr(response, "\"idToken\":\"");
      CHECK(id && jwt && sscanf(id + 11, "%255[^\"]", uid) == 1 && sscanf(jwt + 11, "%4095[^\"]", token) == 1);
      snprintf(target, sizeof(target), "%s&auth=%s", path, token);
    } else {
      snprintf(target, sizeof(target), "%s%s", path, mode == 3 ? "&auth_variable_override=%7B%22uid%22%3A%22u1%22%7D" :
               mode == 4 ? "&auth_variable_override=null" : "");
    }
    rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner,
                     mode == 3 ? "{\"rules\":{\".read\":\"auth.uid == 'u1'\"}}" :
                     mode == 4 ? "{\"rules\":{\".read\":\"auth == null\"}}" : "{\"rules\":{\".read\":true}}", 200U);
    int fd = rt7_open_listener(&srv, target, strict ? "" : mode == 5 ? "Authorization: Bearer admin\r\n" : owner, "null");
    if (strict) {
      snprintf(body, sizeof(body), "{\"localId\":\"%s\"%s}", uid, mode == 0 ? ",\"disableUser\":true" :
               mode == 1 ? "" : ",\"validSince\":\"1700000001\"");
      CHECK(rt5_status_of(s3_send(&srv, srv.bound_firestore_port, "POST", mode == 1 ?
          "/identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:delete" :
          "/identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:update",
          RT5_OWNER "\r\nContent-Type: application/json\r\n", body, strlen(body), response, sizeof(response))) == 200U);
    }
    rt7_notify_write(&srv, "PUT", path, owner, "{\"v\":1}", 200U);
    if (!strict) {
      rt7_expect_update(&srv, fd, "/", "{\"v\":1}");
      rt7_notify_write(&srv, "PATCH", path, owner, "{\"v\":2}", 200U);
      rt7_expect_event(&srv, fd, "patch", "/", "{\"v\":2}");
      if (mode != 5) rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-test", owner, "{\"rules\":{\".read\":false}}", 200U);
    }
    if (mode != 5) rt7_expect_rules_end(&srv, fd, true, strict);
    rt7_close_reader(&srv, fd);
    femu_server_destroy(&srv);
  }

  for (int strict = 0; strict <= 1; strict++) {
    femu_server_t srv;
    femu_profile_t profile;
    rt5_daemon(&srv, &profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, false);
    femu_vclock_init_frozen(&srv.clock, femu_i128_from_sec_nanos(1700000000LL, 0U), true);
    char token[4096], target[8192];
    rt5_sign_up(&srv, token, sizeof(token));
    snprintf(target, sizeof(target), "/private.json?ns=demo-test&auth=%s", token);
    const char *owner = "Authorization: Bearer owner\r\n";
    const char *settings = "/.settings/rules.json?ns=demo-test";
    rt7_notify_write(&srv, "PUT", settings, owner,
                     "{\"rules\":{\"private\":{\".read\":\"auth != null && auth.uid != null && auth.uid == auth.token.sub\"}}}", 200U);
    int fd = rt7_open_listener(&srv, target, "", "null");
    rt7_notify_write(&srv, "PUT", "/.settings/rules.json?ns=demo-foreign", owner, "{\"rules\":{\".read\":false}}", 200U);
    rt7_notify_write(&srv, "PUT", "/private.json?ns=demo-test", owner, "{\"v\":1}", 200U);
    rt7_expect_update(&srv, fd, "/", "{\"v\":1}");
    rt7_notify_write(&srv, "PATCH", "/private.json?ns=demo-test", owner, "{\"v\":2}", 200U);
    rt7_expect_event(&srv, fd, "patch", "/", "{\"v\":2}");
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\".read\":\"auth == null\"}}", 200U);
    rt7_expect_rules_end(&srv, fd, true, strict);
    rt7_close_reader(&srv, fd);
    rt7_notify_write(&srv, "PUT", settings, owner, "{\"rules\":{\"private\":{\".read\":\"auth != null\"}}}", 200U);
    fd = rt7_open_listener(&srv, target, "", "{\"v\":2}");
    CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(3599LL, 999000000U), femu_i128_zero()) == FEMU_CLOCK_OK);
    rt7_notify_write(&srv, "PUT", "/private.json?ns=demo-test", owner, "{\"v\":3}", 200U);
    rt7_expect_update(&srv, fd, "/", "{\"v\":3}");
    CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(0LL, 1000000U), femu_i128_zero()) == FEMU_CLOCK_OK);
    rt7_notify_write(&srv, "PATCH", "/private.json?ns=demo-test", owner, "{\"v\":4}", 200U);
    rt7_expect_rules_end(&srv, fd, true, strict);
    rt7_close_reader(&srv, fd);
    femu_server_destroy(&srv);
  }
  FILE *rows = fopen("verification/pict/rtdb-sse-anonymous-rules.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char profile[16], trigger[16], listener[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, trigger, listener) == 3);
    rt7_anonymous_rules_case(profile, trigger, listener);
    count++;
  }
  CHECK(fclose(rows) == 0 && count >= 40U);
  rt7_anonymous_cancel_queue();
}

static void rt7_filtered_anonymous_case(bool strict, bool query, const char *trigger) {
  static const char owner[] = "Authorization: Bearer owner\r\n";
  static const char settings[] = "/.settings/rules.json?ns=demo-test";
  static const char target[] = "/rows.json?ns=demo-test";
  static const char child[] = "/rows/b.json?ns=demo-test";
  static const char stream[] = "/rows.json?ns=demo-test&orderBy=%22%24key%22&startAt=%22b%22&limitToFirst=2";
  static const char public_rules[] = "{\"rules\":{\"rows\":{\".read\":true,\".write\":true}}}";
  static const char query_rules[] =
      "{\"rules\":{\"gate\":{\".write\":true},\"rows\":{\".read\":\"root.child('gate').val() === true && "
      "query.orderByKey && query.startAt === 'b' && query.limitToFirst == 2\",\".write\":true}}}";
  const char *rules = query ? query_rules : public_rules;
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, false);
  rt7_notify_write(&srv, "PUT", settings, owner, rules, 200U);
  rt7_notify_write(&srv, "PUT", "/.json?ns=demo-test", owner,
                   "{\"gate\":true,\"rows\":{\"a\":0,\"b\":1,\"c\":2,\"d\":3}}", 200U);
  int fd = rt7_open_listener(&srv, stream, "", "{\"b\":1,\"c\":2}");
  bool closed = false;
  if (strcmp(trigger, "put") == 0) {
    rt7_notify_write(&srv, "PUT", child, "", "4", 200U);
    rt7_expect_update(&srv, fd, "/b", "4");
  } else if (strcmp(trigger, "delete") == 0) {
    rt7_notify_write(&srv, "DELETE", child, "", NULL, 200U);
    rt7_expect_update(&srv, fd, "/", "{\"c\":2,\"d\":3}");
  } else if (strcmp(trigger, "patch") == 0) {
    rt7_notify_write(&srv, "PATCH", target, "", "{\"b\":4,\"c\":5}", 200U);
    rt7_expect_update(&srv, fd, "/", "{\"b\":4,\"c\":5}");
  } else if (strcmp(trigger, "rules") == 0) {
    rt7_notify_write(&srv, "PUT", settings, owner, rules, 200U);
    rt7_notify_write(&srv, "PUT", child, "", "4", 200U);
    rt7_expect_update(&srv, fd, "/b", "4");
    rt7_notify_write(&srv, "PUT", settings, owner,
                     "{\"rules\":{\"rows\":{\".read\":\"query.limitToFirst == 3\"}}}", 200U);
    rt7_expect_rules_end(&srv, fd, true, strict);
  } else if (strcmp(trigger, "revoke") == 0) {
    /* A single committed PATCH changes the permission and would change the visible window. */
    rt7_notify_write(&srv, "PATCH", "/.json?ns=demo-test", owner, "{\"gate\":false,\"rows/b\":4}", 200U);
    rt7_notify_write(&srv, "PUT", child, owner, "5", 200U);
    rt7_expect_rules_end(&srv, fd, true, strict);
  } else if (strcmp(trigger, "failSet") == 0 || strcmp(trigger, "failPatch") == 0) {
    femu_rtdb_query_debug_fail_at(1U);
    if (strcmp(trigger, "failSet") == 0) {
      rt7_notify_write(&srv, "PUT", child, "", "4", 200U);
    } else {
      rt7_notify_write(&srv, "PATCH", target, "", "{\"b\":4}", 200U);
    }
    femu_rtdb_query_debug_fail_at(0U);
    rt7_notify_write(&srv, "PUT", child, "", "5", 200U);
    rt7_expect_rules_end(&srv, fd, false, strict);
  } else {
    if (strcmp(trigger, "outside") == 0) {
      rt7_notify_write(&srv, "PUT", "/rows/a.json?ns=demo-test", "", "4", 200U);
    } else if (strcmp(trigger, "foreign") == 0) {
      rt7_notify_write(&srv, "PUT", "/rows/b.json?ns=demo-other", owner, "4", 200U);
    } else {
      CHECK(strcmp(trigger, "denied") == 0);
      rt7_notify_write(&srv, "PUT", "/private.json?ns=demo-test", "", "4", 401U);
    }
    rt7_notify_write(&srv, "PUT", child, "", "5", 200U);
    rt7_expect_update(&srv, fd, "/b", "5");
  }
  CHECK(si_quiet(&srv, fd, 2, &closed) == 0U);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_rtdb_7_stream_filtered_anonymous(void) {
  FILE *rows = fopen("verification/pict/rtdb-sse-filtered-anonymous.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char profile[16], permission[16], trigger[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, permission, trigger) == 3);
    bool strict = strcmp(profile, "strict") == 0;
    bool query = strcmp(permission, "query") == 0;
    CHECK(strict || strcmp(profile, "emulator") == 0);
    CHECK(query || strcmp(permission, "public") == 0);
    rt7_filtered_anonymous_case(strict, query, trigger);
    count++;
  }
  CHECK(fclose(rows) == 0 && count > 0U);
}

#include "femu_rtdb_lp.h"
#include "femu_rtdb_ws.h"

typedef struct {
  size_t count, length[4];
  char text[2048];
} rt_ws_log_t;

static bool rt_ws_capture(void *ctx, femu_slice_t frame) {
  rt_ws_log_t *log = ctx;
  CHECK(log->count < 4U);
  log->length[log->count++] = frame.len;
  size_t n = strlen(log->text);
  if (frame.len < sizeof(log->text) - n) {
    memcpy(log->text + n, frame.ptr, frame.len);
    log->text[n + frame.len] = '\0';
  }
  return true;
}

static void rt_ws_send(femu_rtdb_ws_t *ws, const char *text) {
  CHECK(femu_rtdb_ws_receive(ws, femu_slice_from_cstr(text), 1000, NULL) == 0);
}

static void rt_ws_expect(femu_rtdb_ws_t *ws, rt_ws_log_t *log, const char *action, const char *body, const char *want) {
  char msg[1024];
  snprintf(msg, sizeof(msg), "{\"t\":\"d\",\"d\":{\"a\":\"%s\",\"b\":%s}}", action, body);
  *log = (rt_ws_log_t){0};
  rt_ws_send(ws, msg);
  if (!strstr(log->text, want)) fprintf(stderr, "%s: expected %s, got %s\n", action, want, log->text);
  CHECK(strstr(log->text, want) != NULL);
}

static void rt_ws_pict(femu_rtdb_ws_t *ws, rt_ws_log_t *log) {
  FILE *rows = fopen("verification/pict/rtdb_ws.tsv", "r");
  char line[128], framing[24], action[16], value[16];
  CHECK(rows && fgets(line, sizeof(line), rows));
  size_t cases = 0;
  char *text = malloc(60000);
  CHECK(text);
  while (fgets(line, sizeof(line), rows)) {
    CHECK(sscanf(line, "%23s %15s %15s", framing, action, value) == 3);
    size_t n = (size_t)snprintf(text, 128, "{\"t\":\"d\",\"d\":{\"a\":\"%s\",\"b\":{\"p\":\"data\",\"d\":{\"x\":\"", action);
    bool unicode = strcmp(value, "unicode") == 0, small = strcmp(value, "small") == 0;
    size_t chars = unicode ? 17000U : small ? 2U : 40000U;
    for (size_t i = 0; i < chars; ++i) {
      memcpy(text + n, unicode ? "\xe7\x81\xab" : "a", unicode ? 3 : 1);
      n += unicode ? 3 : 1;
    }
    strcpy(text + n, "\"}}}}");
    n += 5U;
    *log = (rt_ws_log_t){0};
    if (strcmp(framing, "split") == 0) {
      rt_ws_send(ws, "2");
      CHECK(femu_rtdb_ws_receive(ws, femu_slice_from_bytes((uint8_t *)text, 9), 0, NULL) == 0);
      CHECK(!log->count);
      rt_ws_send(ws, text + 9);
    } else if (strcmp(framing, "continuation") == 0) {
      femu_ws_assembler_t assembler;
      femu_ws_message_t message;
      femu_ws_assembler_init(&assembler, FEMU_RTDB_WS_LIMIT);
      CHECK(femu_ws_assembler_push(&assembler, false, FEMU_WS_OP_TEXT, femu_slice_from_bytes((uint8_t *)text, 9),
                                   &message) == FEMU_WS_OK && message.kind == FEMU_WS_MSG_NONE);
      CHECK(femu_ws_assembler_push(&assembler, true, FEMU_WS_OP_CONTINUATION,
                                   femu_slice_from_bytes((uint8_t *)text + 9, n - 9), &message) == FEMU_WS_OK);
      CHECK(message.kind == FEMU_WS_MSG_TEXT && femu_rtdb_ws_receive(ws, message.payload, 0, NULL) == 0);
      femu_ws_assembler_destroy(&assembler);
    } else {
      CHECK(strcmp(framing, "single") == 0);
      rt_ws_send(ws, text);
    }
    if (strcmp(action, "echo") != 0) {
      CHECK(log->count == 1 && strstr(log->text, "\"s\":\"ok\""));
      *log = (rt_ws_log_t){0};
      rt_ws_send(ws, "{\"t\":\"d\",\"d\":{\"a\":\"g\",\"b\":{\"p\":\"data\"}}}");
    }
    if (small) CHECK(log->count == 1 && strstr(log->text, "aa"));
    else {
      CHECK(log->count == (unicode ? 3U : 4U) && log->text[0] == (unicode ? '2' : '3'));
      CHECK(unicode ? log->length[1] > 48000U : log->length[1] == 16384U);
    }
    cases++;
  }
  CHECK(cases >= 9);
  free(text);
  fclose(rows);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_protocol(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  rt_ws_log_t log = {0}, peer = {0};
  femu_slice_t ns = femu_slice_from_cstr("demo-test"), host = femu_slice_from_cstr("localhost");
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, ns, host, 42, rt_ws_capture, &log);
  CHECK(ws && strstr(log.text, "\"ts\":42,\"v\":\"5\",\"h\":\"localhost\",\"s\":\""));
  CHECK(femu_rtdb_ws_fits(1U, FEMU_RTDB_WS_LIMIT - 1U) && !femu_rtdb_ws_fits(1U, FEMU_RTDB_WS_LIMIT));
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t scores;
  CHECK(femu_rtdb_path_parse((const uint8_t *)"scores", 6, &limits, &scores) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_db_declare_index(db, ns, &scores, femu_slice_from_cstr("ts")));
  FILE *windows = fopen("verification/pict/rtdb_child_window.tsv", "r");
  char row[128], kind[16], effect[16], extra[16], body[256];
  CHECK(windows && fgets(row, sizeof(row), windows));
  while (fgets(row, sizeof(row), windows)) {
    CHECK(sscanf(row, "%15s%15s%15s", kind, effect, extra) == 3);
    bool first = !strcmp(kind, "first"), last = !strcmp(kind, "last"), enter = !strcmp(effect, "enter");
    const char *bounds = first ? "\"l\":2,\"vf\":\"l\"" : last ? "\"l\":2,\"vf\":\"r\"" :
                         !strcmp(kind, "start") ? "\"sp\":2" : "\"sp\":3,\"ep\":3";
    rt_ws_expect(ws, &log, "p", "{\"p\":\"scores\",\"d\":{\"a\":{\"ts\":1},\"b\":{\"ts\":2},\"c\":{\"ts\":3},\"d\":{\"ts\":1.5,\"x\":7}}}", "\"s\":\"ok\"");
    snprintf(body, sizeof(body), "{\"p\":\"scores\",\"t\":7,\"q\":{\"i\":\"ts\",%s}}", bounds);
    rt_ws_expect(ws, &log, "q", body, "\"t\":7");
    const char *child = enter ? (first ? "c" : "d") : (first ? "a" : "c");
    snprintf(body, sizeof(body), "{\"p\":\"scores/%s\",\"d\":{\"ts\":%d%s}}", child,
             first ? (enter ? 0 : 9) : (enter ? 3 : 0), !strcmp(extra, "yes") ? ",\"z\":5" : "");
    rt_ws_expect(ws, &log, "m", body, !enter && (last || first) ? "\"p\":\"scores\",\"d\":{" : "\"a\":\"d\"");
    CHECK(log.count == 2U && strstr(log.text, "\"t\":7"));
    if (enter && !first) CHECK(strstr(log.text, "\"x\":7"));
    if (!enter && (last || first)) CHECK(strstr(log.text, first ? "\"b\":{" : "\"d\":{"));
    rt_ws_expect(ws, &log, "n", "{\"p\":\"scores\",\"t\":7}", "\"s\":\"ok\"");
  }
  fclose(windows);
  rt_ws_send(ws, "0");
  rt_ws_send(ws, "000000");
  rt_ws_send(ws, "2");
  rt_ws_send(ws, "{\"t\":\"c\",");
  CHECK(log.count == 1U);
  rt_ws_send(ws, "\"d\":{\"t\":\"p\"}}");
  CHECK(log.count == 2U && strstr(log.text, "\"t\":\"o\",\"d\":null"));
  /* Invalid bounds and unknown fields use the control error. A bad limit gets an ordinary reply and does not consume an error id. */
  rt_ws_expect(ws, &log, "g", "{\"p\":\"a\",\"q\":{\"sp\":0,\"sin\":1}}", "ClientId[1]:ErrorId[1]: Error on incoming message");
  rt_ws_expect(ws, &log, "g", "{\"p\":\"a\",\"q\":{\"unknown\":1}}", "ClientId[1]:ErrorId[2]: Error on incoming message");
  rt_ws_expect(ws, &log, "g", "{\"p\":\"a\",\"q\":{\"l\":0,\"vf\":\"l\"}}", "Invalid query limit");
  CHECK(strstr(log.text, "\"s\":\"invalid_parameters\"") != NULL);
  rt_ws_expect(ws, &log, "g", "{\"p\":\"a\",\"q\":{\"l\":1,\"vf\":\"x\"}}", "ClientId[1]:ErrorId[3]: Error on incoming message");
  rt_ws_pict(ws, &log);
  rt_ws_expect(ws, &log, "s", "{\"c\":{}}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "auth", "{\"cred\":\"" RT5_JWT "\"}", "\"uid\":\"u1\"");
  rt_ws_expect(ws, &log, "unauth", "{}", "unauthenticated");
  rt_ws_expect(ws, &log, "q", "{\"p\":\"a\"}", "\"d\":{}");
  CHECK(log.count == 1U);
  rt_ws_expect(ws, &log, "p", "{\"p\":\"a/x\",\"d\":1,\"h\":\"\"}", "\"p\":\"a/x\",\"d\":1");
  CHECK(log.count == 2U && strstr(log.text, "\"s\":\"ok\",\"d\":1"));
  rt_ws_expect(ws, &log, "p", "{\"p\":\"a/x\",\"d\":2,\"h\":\"\"}", "datastale");
  rt_ws_expect(ws, &log, "m", "{\"p\":\"a\",\"d\":{\"x\":2,\"y\":3}}", "\"a\":\"m\"");
  CHECK(log.count == 2U);
  rt_ws_expect(ws, &log, "n", "{\"p\":\"a\"}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "q", "{\"p\":\"a\",\"t\":2,\"q\":{\"i\":\".key\",\"l\":1,\"vf\":\"l\"}}",
               "\"p\":\"a\",\"d\":{\"x\":2},\"t\":2");
  CHECK(log.count == 2U);
  log = (rt_ws_log_t){0};
  CHECK(rt5_do(db, "PUT", "/a/x.json?ns=demo-test", NULL, "4") == 200U);
  CHECK(log.count == 1U && strstr(log.text, "\"p\":\"a/x\",\"d\":4,\"t\":2"));
  femu_rtdb_ws_t *other = femu_rtdb_ws_open(db, ns, host, 43, rt_ws_capture, &peer);
  CHECK(other != NULL);
  rt_ws_expect(other, &peer, "gauth", "{\"cred\":\"owner\"}", "\"expires\":3601");
  rt_ws_expect(other, &peer, "om", "{\"p\":\"a\",\"d\":{\"x\":5,\"y\":6}}", "\"s\":\"ok\"");
  rt_ws_expect(other, &peer, "oc", "{\"p\":\"a/y\"}", "\"s\":\"ok\"");
  rt_ws_expect(other, &peer, "o", "{\"p\":\"a/z\",\"d\":{\".sv\":\"timestamp\"}}", "\"s\":\"ok\"");
  femu_rtdb_ws_disconnect(other, 99, NULL);
  rt_ws_expect(ws, &log, "g", "{\"p\":\"a\"}", "{\"x\":5,\"y\":3,\"z\":99}");
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=demo-test", RT5_OWNER, "{\"rules\":{\".read\":false}}") == 200U);
  CHECK(strstr(log.text, "\"a\":\"c\"") && strstr(log.text, "\"sin\":true,\"ein\":true"));
  rt_ws_expect(ws, &log, "q", "{\"p\":\"a\"}", "permission_denied");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"a\",\"d\":0}", "permission_denied");
  char large[17001];
  memset(large, 'a', 17000);
  large[17000] = 0;
  log = (rt_ws_log_t){0};
  rt_ws_send(ws, "3");
  rt_ws_send(ws, "{\"t\":\"d\",\"d\":{\"a\":\"echo\",\"b\":{\"d\":\"");
  rt_ws_send(ws, large);
  rt_ws_send(ws, "\"}}}");
  CHECK(log.count == 3U && log.text[0] == '2' && log.length[1] == 16384U);
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  rt5_end(db);
}

/* Exercise the real product port without requiring a listening TCP port. */
static void rt_ws_port_case(bool stall, bool reset) {
  femu_server_t srv = {0};
  femu_conn_t conn = {0};
  int fds[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
  CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(fds[1], F_SETFL, O_NONBLOCK) == 0);
  CHECK(femu_event_loop_init(&srv.loop));
  femu_vclock_init_following(&srv.clock, femu_i128_zero(), femu_i128_zero());
  femu_profile_init(&srv.services.profile);
  femu_profile_set(&srv.services.profile, FEMU_PROFILE_EMULATOR);
  if (!stall) {
    strcpy(srv.project_id, "demo-test");
    srv.services.project_id = femu_slice_from_cstr(srv.project_id);
    srv.services.profile.token_acceptance = FEMU_TOKEN_ACCEPTANCE_VERIFIED;
    srv.services.profile.auth_allow_cross_project_id_tokens = false;
  }
  size_t port = FEMU_PRODUCT_DATABASE;
  srv.product_ops[port] = &femu_rtdb_product_ops;
  srv.product_ctx[port] = femu_rtdb_product_ops.create(&srv);
  srv.conns = &conn;
  srv.max_conns = 1;
  conn.active = true;
  conn.fd = fds[0];
  conn.gen = 1;
  conn.product_port = (uint8_t)(port + 1U);
  CHECK(srv.product_ctx[port] && femu_product_port_on_accept(&srv, &conn, port));
  static const char request[] = "GET /.ws?v=5&ns=demo-test HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  static const uint8_t mask[] = {1, 2, 3, 4};
  static const uint8_t listen[] = "{\"t\":\"d\",\"d\":{\"a\":\"q\",\"b\":{\"p\":\"rows\"}}}";
  uint8_t buf[2048];
  memcpy(buf, request, sizeof(request) - 1U);
  size_t n = sizeof(request) - 1U;
  n += si_client_frame(buf + n, true, FEMU_WS_OP_TEXT, listen, sizeof(listen) - 1U, mask);
  CHECK(write(fds[1], buf, n) == (ssize_t)n);
  femu_product_port_on_readable(&srv, &conn);
  ssize_t got = read(fds[1], buf, sizeof(buf));
  CHECK(got > 0 && si_count(buf, (size_t)got, "HTTP/1.1 101") == 1);
  CHECK(si_count(buf, (size_t)got, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 1);
  CHECK(si_count(buf, (size_t)got, "\"v\":\"5\",\"h\":\"localhost\"") == 1);
  CHECK(si_count(buf, (size_t)got, "\"s\":\"ok\"") == 1);
  static const uint8_t put[] = "{\"t\":\"d\",\"d\":{\"a\":\"p\",\"b\":{\"p\":\"rows/x\",\"d\":1}}}";
  n = si_client_frame(buf, false, FEMU_WS_OP_TEXT, put, 9, mask);
  n += si_client_frame(buf + n, true, FEMU_WS_OP_PING, (const uint8_t *)"hi", 2, mask);
  n += si_client_frame(buf + n, true, FEMU_WS_OP_CONTINUATION, put + 9, sizeof(put) - 10U, mask);
  CHECK(write(fds[1], buf, n) == (ssize_t)n);
  femu_product_port_on_readable(&srv, &conn);
  got = read(fds[1], buf, sizeof(buf));
  CHECK(got > 4 && !memcmp(buf, "\x8a\x02hi", 4));
  CHECK(si_count(buf, (size_t)got, "\"p\":\"rows/x\",\"d\":1") == 1);
  CHECK(si_count(buf, (size_t)got, "\"s\":\"ok\"") == 1);
  if (!stall) {
    /* Unsigned SDK mock with aud=demo-other and sub=u. */
    static const uint8_t mismatch[] = "{\"t\":\"d\",\"d\":{\"a\":\"auth\",\"b\":{\"cred\":\"eyJhbGciOiJub25lIiwidHlwZSI6IkpXVCJ9.eyJhdWQiOiJkZW1vLW90aGVyIiwic3ViIjoidSJ9.\"}}}";
    FILE *notes = tmpfile();
    int saved = dup(STDERR_FILENO);
    CHECK(notes && saved >= 0 && dup2(fileno(notes), STDERR_FILENO) >= 0);
    int rejected = 0, explained = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
      n = si_client_frame(buf, true, FEMU_WS_OP_TEXT, mismatch, sizeof(mismatch) - 1U, mask);
      CHECK(write(fds[1], buf, n) == (ssize_t)n);
      femu_product_port_on_readable(&srv, &conn);
      got = read(fds[1], buf, sizeof(buf));
      rejected += got > 0 && si_count(buf, (size_t)got, "invalid_token") == 1;
      explained += got > 0 && si_count(buf, (size_t)got, "Auth token project") == 1;
    }
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    rewind(notes);
    n = fread(buf, 1, sizeof(buf), notes);
    fclose(notes);
    CHECK(rejected == 2 && explained == 2);
    CHECK(si_count(buf, n, "note:") == 1 && si_count(buf, n, "--project demo-other") == 1);
    CHECK(si_count(buf, n, "demo-test") == 1 && si_count(buf, n, "--profile emulator") == 1);
  }
  if (stall) {
    while (write(fds[0], buf, sizeof(buf)) > 0) {}
    CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
  }
  static const uint8_t bad_tag[] = "{\"t\":\"d\",\"d\":{\"a\":\"q\",\"b\":{\"p\":\"rows\",\"t\":null}}}";
  n = reset ? si_client_frame(buf, true, FEMU_WS_OP_TEXT, bad_tag, sizeof(bad_tag) - 1U, mask)
            : si_client_frame(buf, true, FEMU_WS_OP_CLOSE, (const uint8_t *)"\x03\xe8", 2, mask);
  CHECK(write(fds[1], buf, n) == (ssize_t)n);
  femu_product_port_on_readable(&srv, &conn);
  if (reset) {
    CHECK(conn.active && conn.close_after_write);
    while (read(fds[1], buf, sizeof(buf)) > 0) {}
    femu_server_flush_conn(&srv, &conn);
    got = read(fds[1], buf, sizeof(buf) - 1U);
    CHECK(!conn.active && got > 0);
    buf[got] = 0;
    const char *error = strstr((const char *)buf, "internal_error");
    CHECK(error && strstr(error, "\"t\":\"r\",\"d\":\"localhost\""));
  } else if (stall) {
    CHECK(conn.active && conn.close_after_write);
    g_si_now += FEMU_PRODUCT_DEFAULT_WS_IDLE_MS - 1U;
    femu_product_port_tick(&srv);
    CHECK(conn.active);
    g_si_now++;
    femu_product_port_tick(&srv);
    CHECK(!conn.active);
  } else CHECK(!conn.active && read(fds[1], buf, sizeof(buf)) == 4 && !memcmp(buf, "\x88\x02\x03\xe8", 4));
  close(fds[1]);
  femu_rtdb_product_ops.destroy(srv.product_ctx[port]);
  femu_event_loop_destroy(&srv.loop);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_edges(void) {
  femu_rtdb_db_t *db = rt5_db(true, true);
  femu_slice_t ns = femu_slice_from_cstr("demo-test"), host = femu_slice_from_cstr("localhost");
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, ns, host, 42, rt_ws_capture, &log);
  CHECK(ws);
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"unknown\"}", "permission_denied");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\"}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"/private\",\"d\":1}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\",\"noauth\":true}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"/private\",\"d\":2}", "permission_denied");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\",\"noauth\":\"true\"}", "Error on incoming message");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\",\"noauth\":true,\"authvar\":{}}", "Error on incoming message");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\",\"noauth\":false,\"authvar\":null}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"/private\",\"d\":3}", "permission_denied");
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\",\"noauth\":false}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"/private\",\"d\":4}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "m", "{\"p\":\"w\",\"d\":{\"x/.priority\":1}}", "could not set priority on non-existent node");
  rt_ws_expect(ws, &log, "m", "{\"p\":\"w\",\"d\":{\"a/b\":2,\"a\":1}}", "Path 'a' is ancestor of 'a/b'");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"w\",\"d\":{\"b\":2,\"d\":4}}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "q", "{\"p\":\"w\",\"t\":-1,\"q\":{\"i\":\".key\",\"l\":2,\"vf\":\"l\"}}", "\"t\":-1");
  rt_ws_expect(ws, &log, "m", "{\"p\":\"w\",\"d\":{\"a\":1,\"c\":3}}", "\"d\":{\"c\":3,\"a\":1}");
  rt_ws_expect(ws, &log, "o", "{\"p\":\"w\",\"d\":0}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "unauth", "{}", "\"a\":\"c\"");
  CHECK(log.count == 2);
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  CHECK(rt5_do(db, "GET", "/w.json?ns=demo-test", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"a\":1,\"b\":2,\"c\":3,\"d\":4}"));
  ws = femu_rtdb_ws_open(db, ns, host, 101, rt_ws_capture, &log);
  CHECK(ws);
  rt_ws_expect(ws, &log, "gauth", "{\"cred\":\"owner\"}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "o", "{\"p\":\"w\",\"d\":{\"x\":null,\"y\":1}}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "oc", "{\"p\":\"w/x\"}", "\"s\":\"ok\"");
  log = (rt_ws_log_t){0};
  CHECK(femu_rtdb_ws_receive(ws, femu_slice_from_cstr("{\"t\":\"d\",\"d\":{\"a\":\"q\",\"b\":{\"p\":\"w\",\"t\":null}}}"),
                             102, NULL) == -1);
  CHECK(log.count == 2 && strstr(log.text, "internal_error") && strstr(log.text, "\"t\":\"r\",\"d\":\"localhost\""));
  femu_rtdb_ws_disconnect(ws, 103, NULL);
  CHECK(rt5_do(db, "GET", "/w.json?ns=demo-test", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"y\":1}"));
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_port(void) {
  femu_product_port_set_clock(si_clock);
  g_si_now = 1000U;
  rt_ws_port_case(false, false);
  rt_ws_port_case(true, false);
  rt_ws_port_case(true, true);
  femu_product_port_set_clock(NULL);
}

/* Opens a WebSocket on the live port and sends `msg`; the server has handled both when it returns. */
static int rt_ws_dial(femu_server_t *srv, const char *msg, femu_conn_ref_t *ref) {
  static const char request[] = "GET /.ws?v=5&ns=demo-test-default-rtdb HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  static const uint8_t mask[] = {1, 2, 3, 4};
  uint8_t wire[512], buf[4096];
  int fd = m7_connect_loopback(srv->bound_product_port[FEMU_PRODUCT_DATABASE]);
  m7_send_all(srv, fd, request, sizeof(request) - 1U);
  size_t n = si_client_frame(wire, true, FEMU_WS_OP_TEXT, (const uint8_t *)msg, strlen(msg), mask);
  m7_send_all(srv, fd, (const char *)wire, n);
  size_t got = si_read_until(srv, fd, buf, sizeof(buf), 0U, "\"s\":\"ok\"", NULL);
  CHECK(memmem(buf, got, "\"s\":\"ok\"", 8U) != NULL);
  struct sockaddr_in local, peer;
  socklen_t len = sizeof(local);
  CHECK(getsockname(fd, (struct sockaddr *)&local, &len) == 0);
  for (uint32_t i = 0U; i < srv->max_conns; i++) {
    len = sizeof(peer);
    if (srv->conns[i].active && getpeername(srv->conns[i].fd, (struct sockaddr *)&peer, &len) == 0 &&
        peer.sin_port == local.sin_port) {
      *ref = (femu_conn_ref_t){i, srv->conns[i].gen};
      return fd;
    }
  }
  CHECK(false);
  return -1;
}

/* A reset or a restore closes every socket of the namespace. The first one's `onDisconnect` write goes to the second,
 * whose client has vanished: that send closes and frees the second socket while the close loop still has it next. The
 * write itself does not survive the reset or the restore. */
static FEMU_TEST_NOINLINE void test_rtdb_ws_reset_cascade(void) {
  static const char k_listen[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"q\",\"b\":{\"p\":\"/w\",\"h\":\"\"}}}";
  static const char k_disconnect[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"o\",\"b\":{\"p\":\"/w\",\"d\":\"left\"}}}";
  const femu_slice_t project = femu_slice_from_cstr("demo-test");
  enum { RESET, RESTORE_PROJECT, RESTORE_ALL, MODES };
  for (int mode = RESET; mode < MODES; mode++) {
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-test";
    cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled = true;
    cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = &femu_rtdb_product_ops;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    void *ctx = srv.product_ctx[FEMU_PRODUCT_DATABASE];
    femu_rtdb_db_t *db = femu_rtdb_server_db(ctx);
    CHECK(rt5_do(db, "PUT", "/w.json?ns=demo-test-default-rtdb", RT5_OWNER, "\"kept\"") == 200U);
    femu_rtdb_snapshot_t *snap = femu_rtdb_server_snapshot_capture(ctx, mode == RESTORE_PROJECT ? &project : NULL);
    CHECK(snap != NULL);
    /* Newest first: the socket with the `onDisconnect` is visited before the subscriber. */
    femu_conn_ref_t listener, writer;
    int listener_fd = rt_ws_dial(&srv, k_listen, &listener);
    int writer_fd = rt_ws_dial(&srv, k_disconnect, &writer);
    si_peer_reset(&srv, listener.index, listener_fd);
    if (mode == RESET) {
      femu_rtdb_server_reset_scope(ctx, project, false);
    } else {
      CHECK(femu_rtdb_server_snapshot_restore(ctx, snap, mode == RESTORE_PROJECT ? &project : NULL));
    }
    CHECK(femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) == 0U);
    close(writer_fd);
    /* The port still serves: nothing of the closed sockets is left to run after the reset, and a later socket's
     * `onDisconnect` does run. */
    int again = rt_ws_dial(&srv, k_disconnect, &writer);
    CHECK(rt5_do(db, "GET", "/w.json?ns=demo-test-default-rtdb", RT5_OWNER, NULL) == 200U &&
          rt5_body_is(mode == RESET ? "null" : "\"kept\""));
    rt7_close_reader(&srv, again);
    CHECK(rt5_do(db, "GET", "/w.json?ns=demo-test-default-rtdb", RT5_OWNER, NULL) == 200U && rt5_body_is("\"left\""));
    femu_rtdb_snapshot_destroy(snap);
    femu_server_destroy(&srv);
  }
}

/* Creating a session closes the sockets already on its namespace, with the same cascade. The answer still repeats the
 * project, the name and the buckets as they were sent. */
static FEMU_TEST_NOINLINE void test_rtdb_ws_session_cascade(void) {
  static const char k_listen[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"q\",\"b\":{\"p\":\"/w\",\"h\":\"\"}}}";
  static const char k_disconnect[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"o\",\"b\":{\"p\":\"/w\",\"d\":\"left\"}}}";
  static const char k_body[] = "{\"project\":\"demo-test\",\"name\":\"w\\u006frld\",\"buckets\":[\"zz-b\\u0075cket\",\"aa-bucket\",\"zz-bucket\"]}";
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-main";
  cfg.product_ports[FEMU_PRODUCT_DATABASE].enabled = true;
  cfg.product_ports[FEMU_PRODUCT_DATABASE].ops = &femu_rtdb_product_ops;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  femu_conn_ref_t listener, writer;
  int listener_fd = rt_ws_dial(&srv, k_listen, &listener);
  int writer_fd = rt_ws_dial(&srv, k_disconnect, &writer);
  si_peer_reset(&srv, listener.index, listener_fd);
  char req[1024], response[4096];
  int n = snprintf(req, sizeof(req), "POST /v1/sessions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   srv.control_token, sizeof(k_body) - 1U, k_body);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  size_t got = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n, (uint8_t *)response, sizeof(response) - 1U);
  CHECK(got < sizeof(response));
  response[got] = '\0';
  if (strstr(response, "{\"buckets\":[\"zz-bucket\",\"aa-bucket\",\"zz-bucket\"],\"created\":true,\"name\":\"world\",\"project\":\"demo-test\"}") == NULL) {
    fprintf(stderr, "%s\n", response);
    CHECK(false);
  }
  CHECK(femu_product_port_conn_count(&srv, FEMU_PRODUCT_DATABASE) == 0U);
  close(writer_fd);
  femu_server_destroy(&srv);
}

static unsigned rt7_sessions(femu_server_t *srv, const char *method, const char *body, char *resp, size_t cap) {
  char headers[256];
  snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\nContent-Type: application/json\r\n", srv->control_token);
  return rt5_status_of(s3_send(srv, srv->bound_http_port, method, "/v1/sessions", headers, body, body ? strlen(body) : 0U, resp, cap));
}

/* A named session's default instance takes the rules the daemon's own started with. When they cannot be loaded the
 * session is not created, so nothing is served without them; the next try creates it. */
static FEMU_TEST_NOINLINE void test_rtdb_session_inherits_rules(void) {
  static const char k_body[] = "{\"project\":\"demo-w1\",\"name\":\"w1\"}";
  static const char k_put[] = "/a.json?ns=demo-w1-default-rtdb";
  static char resp[16384];
  femu_server_t srv;
  femu_profile_t p;
  rt5_daemon(&srv, &p, FEMU_PROFILE_STRICT, false, false);
  srv.services.profile.auth_allow_cross_project_id_tokens = true;
  CHECK(rt7_sessions(&srv, "POST", "{\"project\":\"demo-src\",\"name\":\"src\",\"apiKeys\":[\"key-src\"]}",
                     resp, sizeof(resp)) == 200U);
  s3_send(&srv, srv.bound_firestore_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=key-src",
          "Content-Type: application/json\r\n", "{\"returnSecureToken\":true}", 26U, resp, sizeof(resp));
  char uid[256], token[4096], target[8192], body[512], headers[256];
  char *id = strstr(resp, "\"localId\":\""), *jwt = strstr(resp, "\"idToken\":\"");
  CHECK(id && jwt && sscanf(id + 11, "%255[^\"]", uid) == 1 && sscanf(jwt + 11, "%4095[^\"]", token) == 1);
  snprintf(body, sizeof(body), "{\"users\":[{\"localId\":\"%s\"}]}", uid);
  CHECK(rt5_status_of(s3_send(&srv, srv.bound_firestore_port, "POST",
      "/identitytoolkit.googleapis.com/v1/projects/demo-test/accounts:batchCreate",
      RT5_OWNER "\r\nContent-Type: application/json\r\n", body, strlen(body), resp, sizeof(resp))) == 200U);
  snprintf(target, sizeof(target), "/cross.json?ns=demo-test&auth=%s", token);
  int fd = rt7_open_listener(&srv, target, "", "null");
  rt7_notify_write(&srv, "PUT", "/cross.json?ns=demo-test", RT5_OWNER "\r\n", "1", 200U);
  rt7_expect_update(&srv, fd, "/", "1");
  snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\n", srv.control_token);
  CHECK(rt5_status_of(s3_ctl(&srv, "DELETE", "/v1/sessions/src", headers, NULL, resp, sizeof(resp))) == 200U);
  rt7_notify_write(&srv, "PUT", "/cross.json?ns=demo-test", RT5_OWNER "\r\n", "2", 200U);
  rt7_expect_rules_end(&srv, fd, true, true);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);
  rt5_daemon(&srv, &p, FEMU_PROFILE_STRICT, false, false);
  void *ctx = srv.product_ctx[FEMU_PRODUCT_DATABASE];
  femu_rtdb_db_t *db = femu_rtdb_server_db(ctx);
  uint16_t port = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  const femu_slice_t deny = femu_slice_from_cstr("{\"rules\":{\".read\":false,\".write\":false}}");
  char *detail = NULL;
  size_t len = 0U;
  /* Rules of another instance are nobody's to inherit, and rules that do not compile are refused. */
  CHECK(femu_rtdb_server_load_startup_rules(ctx, femu_slice_from_cstr("demo-other"), deny, &detail, &len));
  CHECK(femu_rtdb_server_inherit_rules(ctx, femu_slice_from_cstr("demo-w0")));
  CHECK(rt5_do(db, "PUT", "/a.json?ns=demo-w0-default-rtdb", NULL, "1") == 200U);
  CHECK(!femu_rtdb_server_load_startup_rules(ctx, femu_slice_from_cstr("demo-test-default-rtdb"),
                                             femu_slice_from_cstr("{\"rules\":{\".read\":1+}}"), &detail, &len));
  CHECK(detail != NULL);
  free(detail);
  CHECK(!femu_rtdb_server_load_startup_rules(NULL, femu_slice_from_cstr("demo-test-default-rtdb"), deny, &detail, &len));
  CHECK(femu_rtdb_server_inherit_rules(NULL, femu_slice_from_cstr("demo-w0")));
  CHECK(femu_rtdb_server_load_startup_rules(ctx, femu_slice_from_cstr("demo-test-default-rtdb"), deny, &detail, &len));

  femu_rtdb_rest_debug_fail_at(1U);
  CHECK(rt7_sessions(&srv, "POST", k_body, resp, sizeof(resp)) == 500U);
  femu_rtdb_rest_debug_fail_at(0U);
  CHECK(rt7_sessions(&srv, "GET", NULL, resp, sizeof(resp)) == 200U && strstr(resp, "demo-w1") == NULL);
  CHECK(!femu_session_is_named(&srv.services, femu_slice_from_cstr("demo-w1")));

  CHECK(rt7_sessions(&srv, "POST", k_body, resp, sizeof(resp)) == 200U);
  CHECK(rt7_sessions(&srv, "GET", NULL, resp, sizeof(resp)) == 200U && strstr(resp, "demo-w1") != NULL);
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", k_put, NULL, "1", 1U, resp, sizeof(resp))) == 401U);
  CHECK(rt5_status_of(s3_send(&srv, port, "PUT", k_put, RT5_OWNER "\r\n", "1", 1U, resp, sizeof(resp))) == 200U);
  femu_slice_t world = femu_slice_from_cstr("demo-w1");
  const char *settings = "/.settings/rules.json?ns=demo-w1-default-rtdb";
  femu_rtdb_snapshot_t *base = femu_rtdb_server_snapshot_capture(ctx, &world);
  CHECK(base && rt5_do(db, "PUT", settings, RT5_OWNER, "{\"rules\":{\".write\":true}}") == 200U);
  femu_rtdb_snapshot_t *open = femu_rtdb_server_snapshot_capture(ctx, &world);
  CHECK(open && rt5_do(db, "PUT", k_put, NULL, "1") == 200U);
  CHECK(femu_rtdb_server_snapshot_restore(ctx, base, &world));
  CHECK(rt5_do(db, "PUT", k_put, NULL, "1") == 401U);
  for (unsigned i = 0; i < 2; ++i) {
    CHECK(femu_rtdb_server_snapshot_restore(ctx, open, &world));
    CHECK(rt5_do(db, "PUT", k_put, NULL, "1") == 200U);
    femu_rtdb_server_reset_scope(ctx, world, false);
    CHECK(rt5_do(db, "PUT", k_put, NULL, "1") == 401U);
  }
  femu_rtdb_server_reset_scope(ctx, world, true);
  CHECK(rt5_do(db, "PUT", k_put, NULL, "1") == 200U);
  CHECK(femu_rtdb_server_inherit_rules(ctx, world));
  CHECK(femu_rtdb_server_load_startup_rules(ctx, femu_slice_from_cstr("demo-w1-default-rtdb"), deny, &detail, &len));
  femu_rtdb_server_reset_scope(ctx, world, true);
  CHECK(rt5_do(db, "PUT", k_put, NULL, "1") == 401U);
  femu_rtdb_snapshot_destroy(base);
  femu_rtdb_snapshot_destroy(open);
  femu_server_destroy(&srv);
}

/* A project may be named like another project's default namespace. Deleting it takes its own default namespace, not the
 * other project's, with its data and its rules. */
static FEMU_TEST_NOINLINE void test_rtdb_7_delete_scope(void) {
  static const char k_rules[] = "{\"rules\":{\".read\":\"auth == null\",\".write\":false}}";
  femu_server_t srv;
  femu_profile_t p;
  rt5_daemon(&srv, &p, FEMU_PROFILE_EMULATOR, false, false);
  void *ctx = srv.product_ctx[FEMU_PRODUCT_DATABASE];
  femu_rtdb_db_t *db = femu_rtdb_server_db(ctx);
#define RT7_ONE "?ns=demo-one-default-rtdb"
#define RT7_LONG "?ns=demo-one-default-rtdb-default-rtdb"
#define RT7_BARE "?ns=demo-one"
  static const char *const k_ns[] = {RT7_ONE, RT7_LONG, RT7_BARE};
  char target[128];
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(target, sizeof(target), "/.settings/rules.json%s", k_ns[i]);
    CHECK(rt5_do(db, "PUT", target, RT5_OWNER, k_rules) == 200U);
    snprintf(target, sizeof(target), "/w.json%s", k_ns[i]);
    CHECK(rt5_do(db, "PUT", target, RT5_OWNER, "1") == 200U);
  }
  femu_rtdb_server_reset_scope(ctx, femu_slice_from_cstr("demo-one-default-rtdb"), true);
  CHECK(rt5_do(db, "GET", "/w.json" RT7_LONG, RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt5_do(db, "PUT", "/w.json" RT7_LONG, NULL, "2") == 200U);
  CHECK(rt5_do(db, "GET", "/w.json" RT7_ONE, RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "PUT", "/w.json" RT7_ONE, NULL, "2") == 401U);
  CHECK(rt5_do(db, "GET", "/w.json" RT7_BARE, RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
  femu_rtdb_server_reset_scope(ctx, femu_slice_from_cstr("demo-one"), true);
  static const char *const k_deleted[] = {RT7_ONE, RT7_BARE};
  for (size_t i = 0U; i < 2U; i++) {
    snprintf(target, sizeof(target), "/w.json%s", k_deleted[i]);
    CHECK(rt5_do(db, "GET", target, RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
    CHECK(rt5_do(db, "PUT", target, NULL, "2") == 200U);
  }
#undef RT7_ONE
#undef RT7_LONG
#undef RT7_BARE
  femu_server_destroy(&srv);
}

static femu_rtdb_ws_t *rt_ws_open_test(femu_rtdb_db_t *db, rt_ws_log_t *log) {
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-test"), femu_slice_from_cstr("localhost"), 42, rt_ws_capture, log);
  CHECK(ws);
  return ws;
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_pending(void) {
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  options.arena_max_bytes = 65536U;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
  CHECK(db);
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
  char value[803], body[900];
  memset(value, 'x', sizeof(value));
  value[0] = value[801] = '"';
  value[802] = 0;
  for (unsigned i = 0; i < 96; i++) {
    snprintf(body, sizeof(body), i % 2 ? "{\"p\":\"a\",\"d\":{\"k%u\":%s}}" : "{\"p\":\"a/k%u\",\"d\":%s}", i, value);
    rt_ws_expect(ws, &log, i % 2 ? "om" : "o", body, "\"s\":\"ok\"");
  }
  rt_ws_expect(ws, &log, "oc", "{\"p\":\"a/k1\"}", "\"s\":\"ok\"");
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  for (unsigned i = 0; i < 96; i++) {
    snprintf(body, sizeof(body), "/a/k%u.json?ns=demo-test", i);
    CHECK(rt5_do(db, "GET", body, RT5_OWNER, NULL) == 200U && rt5_body_is(i == 1 ? "null" : value));
  }
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_reload(void) {
  femu_server_t srv;
  femu_profile_t profile;
  rt5_daemon(&srv, &profile, FEMU_PROFILE_EMULATOR, false, false);
  void *ctx = srv.product_ctx[FEMU_PRODUCT_DATABASE];
  femu_vclock_init_frozen(&srv.clock, femu_i128_zero(), true);
  int fd = rt7_open_listener(&srv, "/w.json?ns=demo-test-default-rtdb", "", "null");
  const char *listen_msg = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"q\",\"b\":{\"p\":\"/w\",\"h\":\"\"}}}";
  femu_conn_ref_t live, dead;
  int peer = rt_ws_dial(&srv, listen_msg, &live);
  int lost = rt_ws_dial(&srv, listen_msg, &dead);
  si_peer_reset(&srv, dead.index, lost);
  char *reason = NULL;
  size_t size = 0;
  CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(1LL, 0U), femu_i128_zero()) == FEMU_CLOCK_OK);
  CHECK(femu_rtdb_server_load_startup_rules(ctx, femu_slice_from_cstr("demo-test-default-rtdb"),
      femu_slice_from_cstr("{\"rules\":{\".read\":\"now < 1000\"}}"), &reason, &size));
  CHECK(!srv.conns[dead.index].active);
  uint8_t reply[4096];
  size_t got = si_read_until(&srv, peer, reply, sizeof(reply), 0U, "\"a\":\"c\"", NULL);
  CHECK(memmem(reply, got, "\"a\":\"c\"", 7U));
  rt7_expect_rules_end(&srv, fd, true, false);
  close(peer);
  rt7_close_reader(&srv, fd);
  femu_server_destroy(&srv);

  femu_rtdb_db_t *db = rt5_db(false, false);
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
  rt_ws_expect(ws, &log, "q", "{\"p\":\"a\"}", "\"s\":\"ok\"");
  log = (rt_ws_log_t){0};
  char *detail = NULL;
  size_t len = 0;
  femu_slice_t rules = femu_slice_from_cstr("{\"rules\":{\".read\":false}}");
  CHECK(femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("demo-other"), rules, &detail, &len));
  CHECK(!log.count);
  CHECK(femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("demo-test"), rules, &detail, &len));
  CHECK(log.count == 1 && strstr(log.text, "\"a\":\"c\""));
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_bound(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
  size_t n = FEMU_HTTP1_MAX_HEADER_BYTES + 1U;
  char *msg = malloc(n + 128U);
  CHECK(msg);
  strcpy(msg, "{\"t\":\"d\",\"d\":{\"a\":\"q\",\"b\":{\"p\":\"a\",\"q\":{\"i\":\".value\",\"sp\":\"");
  char *start = msg + strlen(msg);
  memset(start, 'x', n);
  strcpy(start + n, "\"}}}}");
  rt_ws_send(ws, msg);
  free(msg);
  CHECK(strstr(log.text, "\"s\":\"ok\""));
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_priority(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
  rt_ws_expect(ws, &log, "p", "{\"p\":\"a\",\"d\":{\".value\":1,\".priority\":4}}", "\"s\":\"ok\"");
  rt_ws_expect(ws, &log, "q", "{\"p\":\"a/.priority\"}", "\"d\":4.0}");
  rt_ws_expect(ws, &log, "p", "{\"p\":\"a/.priority\",\"d\":5}", "\"d\":5}");
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  rt5_end(db);
}

size_t femu_rtdb_ws_debug_hashes(void);
void femu_rtdb_ws_debug_reference(bool on);

/* The hash of a place: whole, of its first child, or of no child. */
static void rt_ws_place_hash(femu_rtdb_db_t *db, const char *place, size_t query, char hash[FEMU_RTDB_HASH_CAP]) {
  const femu_rtdb_tree_t *tree = femu_rtdb_db_tree(db, femu_slice_from_cstr("demo-test"));
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  CHECK(femu_rtdb_path_parse((const uint8_t *)place, strlen(place), &limits, &path) == FEMU_RTDB_OK);
  CHECK(tree != NULL);
  hash[0] = '\0';
  if (query == 0U) {
    CHECK(femu_rtdb_etag_at(tree, &path, hash) == FEMU_RTDB_OK);
    if (strcmp(hash, "null_etag") == 0) hash[0] = '\0';
  } else if (query == 1U && (strcmp(place, "v/tree") == 0 || strcmp(place, "v/list") == 0)) {
    femu_slice_t first = femu_slice_from_cstr(strcmp(place, "v/tree") == 0 ? "a" : "0");
    CHECK(femu_rtdb_children_hash(tree, &path, &first, 1U, hash) == FEMU_RTDB_OK);
  }
}

/* Every hash a listen can bring against every kind of place, with and without a query: the frames are those of a
 * listen that always hashes the place, and only a listen with a hash to compare does. */
static FEMU_TEST_NOINLINE void test_rtdb_ws_listen_hashes(void) {
  static const char *const places[] = {"nothing", "v/leaf", "v/ranked", "v/tree", "v/list", "v/ranked/.priority",
                                       "v/leaf/.priority", "v/zero", "v/empty"};
  static const char *const queries[] = {"", ",\"t\":7,\"q\":{\"i\":\".key\",\"l\":1,\"vf\":\"l\"}",
                                        ",\"t\":7,\"q\":{\"i\":\".key\",\"sp\":\"zz\"}"};
  enum { HASHES = 7 };
  femu_rtdb_db_t *db = rt5_db(false, false);
  rt_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
  rt_ws_expect(ws, &log, "p",
               "{\"p\":\"v\",\"d\":{\"leaf\":1,\"zero\":0,\"empty\":\"\",\"list\":[1,2],"
               "\"ranked\":{\".value\":\"x\",\".priority\":4},\"tree\":{\".priority\":2,\"a\":{\"b\":true},\"c\":3}}}",
               "\"s\":\"ok\"");
  size_t sent = 0U, kept = 0U;
  for (size_t p = 0U; p < sizeof(places) / sizeof(places[0]); p++) {
    for (size_t q = 0U; q < sizeof(queries) / sizeof(queries[0]); q++) {
      for (int h = 0; h < HASHES; h++) {
        char hash[128] = "", body[512];
        if (h == 1) snprintf(hash, sizeof(hash), ",\"h\":\"\"");
        if (h == 2 || h == 3) {
          /* The hash of the place, and one that differs in its last character. */
          char value[FEMU_RTDB_HASH_CAP];
          rt_ws_place_hash(db, places[p], q, value);
          if (value[0] == '\0') continue;
          if (h == 3) value[strlen(value) - 2U] ^= 1;
          snprintf(hash, sizeof(hash), ",\"h\":\"%s\"", value);
        }
        if (h == 4) snprintf(hash, sizeof(hash), ",\"h\":\"x\"");
        if (h == 5) snprintf(hash, sizeof(hash), ",\"h\":null");
        if (h == 6) snprintf(hash, sizeof(hash), ",\"h\":0");
        snprintf(body, sizeof(body), "{\"p\":\"%s\"%s%s}", places[p], queries[q], hash);
        rt_ws_log_t got[2];
        for (int plain = 0; plain < 2; plain++) {
          femu_rtdb_ws_debug_reference(plain != 0);
          size_t before = femu_rtdb_ws_debug_hashes();
          rt_ws_expect(ws, &log, "q", body, "\"s\":\"ok\"");
          got[plain] = log;
          CHECK(femu_rtdb_ws_debug_hashes() - before == (plain || (h >= 2 && h <= 4) ? 1U : 0U));
          rt_ws_expect(ws, &log, "n", body, "\"s\":\"ok\"");
        }
        femu_rtdb_ws_debug_reference(false);
        if (got[0].count != got[1].count || strcmp(got[0].text, got[1].text) != 0)
          fprintf(stderr, "listen %s: %s, not %s\n", body, got[0].text, got[1].text);
        CHECK(got[0].count == got[1].count && strcmp(got[0].text, got[1].text) == 0);
        if (got[0].count > 1U) sent++;
        else kept++;
        /* The first query of the table is none: there the outcome is known. */
        bool holds = p != 0U && p != 6U;
        if (q == 0U) CHECK((got[0].count == 2U) == (h == 0 || h == 1 ? holds : h != 2));
      }
    }
  }
  CHECK(sent > 0U && kept > 0U);
  femu_rtdb_ws_disconnect(ws, 100, NULL);
  rt5_end(db);
}

static femu_rtdb_token_result_t rt_ws_resource_failure(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now,
                                                       femu_arena_t *arena, femu_slice_t *claims) {
  (void)token;
  (void)ns;
  (void)now;
  (void)arena;
  (void)claims;
  *(bool *)ctx = true;
  return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
}

static FEMU_TEST_NOINLINE void test_rtdb_ws_oom(void) {
  for (unsigned i = 0; i < 2; i++) {
    bool verified = false;
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    options.credentials_strict = true;
    options.id_tokens = rt_ws_resource_failure;
    options.id_tokens_ctx = &verified;
    if (!i) options.arena_max_bytes = 1U;
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
    CHECK(db);
    rt_ws_log_t log = {0};
    femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
    log = (rt_ws_log_t){0};
    femu_slice_t frame = femu_slice_from_cstr("{\"t\":\"d\",\"d\":{\"a\":\"auth\",\"b\":{\"cred\":\"token\"}}}");
    CHECK(femu_rtdb_ws_receive(ws, frame, 99, NULL) == -1);
    CHECK(verified == (i != 0U) && log.count == 0U);
    femu_rtdb_ws_disconnect(ws, 100, NULL);
    rt5_end(db);
  }
}

static void rt_lp_get(femu_server_t *srv, size_t index, int peer, const char *query) {
  char wire[1024];
  int n = snprintf(wire, sizeof(wire), "GET /.lp?%s HTTP/1.1\r\nHost: localhost\r\n\r\n", query);
  CHECK(n > 0 && (size_t)n < sizeof(wire) && write(peer, wire, (size_t)n) == n);
  femu_product_port_on_readable(srv, &srv->conns[index]);
}

static const char *rt_lp_read(int peer, const char *expected) {
  static char wire[2048];
  ssize_t n = read(peer, wire, sizeof(wire) - 1U);
  CHECK(n > 0);
  wire[n] = 0;
  const char *found = strstr(wire, expected);
  CHECK(found != NULL);
  return found + strlen(expected);
}

extern bool femu_test_fail_reply_alloc, femu_test_fail_lp_append, femu_test_fail_ws_handshake;

static int rt_lp_connect(femu_server_t *srv, size_t index) {
  int pair[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  CHECK(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(pair[1], F_SETFL, O_NONBLOCK) == 0);
  femu_conn_t *c = &srv->conns[index];
  CHECK(!c->active);
  *c = (femu_conn_t){.active = true, .fd = pair[0], .gen = c->gen + 1, .product_port = FEMU_PRODUCT_DATABASE + 1U};
  CHECK(femu_product_port_on_accept(srv, c, FEMU_PRODUCT_DATABASE));
  return pair[1];
}

static FEMU_TEST_NOINLINE void test_rtdb_lp_port(void) {
  const uint32_t max = ((FEMU_RTDB_WS_LIMIT + 2U) / 3U) * 4U;
  CHECK(femu_rtdb_lp_fits(max, 0, 65535U) && femu_rtdb_lp_fits(1, max - 1, 0));
  CHECK(!femu_rtdb_lp_fits(0, 0, 65536U) && !femu_rtdb_lp_fits(max + 1, 0, 0));
  CHECK(!femu_rtdb_lp_fits(max, 1, 0) && !femu_rtdb_lp_fits(UINT32_MAX, 1, 0));
  femu_server_t srv = {0};
  femu_conn_t conns[2] = {0};
  int peers[2];
  CHECK(femu_event_loop_init(&srv.loop));
  femu_vclock_init_frozen(&srv.clock, femu_i128_zero(), true);
  femu_profile_init(&srv.services.profile);
  femu_profile_set(&srv.services.profile, FEMU_PROFILE_EMULATOR);
  size_t port = FEMU_PRODUCT_DATABASE;
  srv.product_ops[port] = &femu_rtdb_product_ops;
  srv.product_ctx[port] = femu_rtdb_product_ops.create(&srv);
  srv.conns = conns;
  srv.max_conns = 2;
  femu_product_port_set_clock(si_clock);
  g_si_now = 1000U;
  CHECK(srv.product_ctx[port]);
  for (size_t i = 0; i < 2; i++) peers[i] = rt_lp_connect(&srv, i);
  rt_lp_get(&srv, 0, peers[0], "start=t&cb=007&v=5&ns=demo-test");
  const char *body = rt_lp_read(peers[0], "pLPCommand7");
  const char *start = strstr(body, "pLPCommand('start','1','");
  char pw[11], query[256];
  CHECK(start && sscanf(start, "pLPCommand('start','1','%10[0-9A-Za-z]", pw) == 1);
  CHECK(strlen(pw) == 10 && strstr(start, "pRTLPCB(0,[{\"t\":\"c\",\"d\":{\"t\":\"h\""));
  /* An out-of-order onDisconnect write. The second poll releases the first before acknowledging the write. */
  snprintf(query, sizeof(query), "id=1&pw=%s&seg0=1&ts0=2&d0=Im8iLCJiIjp7InAiOiJ4IiwiZCI6N319fQ..", pw);
  rt_lp_get(&srv, 0, peers[0], query);
  snprintf(query, sizeof(query), "id=1&pw=%s&seg0=0&ts0=2&d0=eyJ0IjoiZCIsImQiOnsiciI6MSwiYSI6", pw);
  rt_lp_get(&srv, 1, peers[1], query);
  rt_lp_read(peers[0], "pRTLPCB(1,[]);\n");
  rt_lp_read(peers[1], "pRTLPCB(2,[{\"t\":\"d\",\"d\":{\"r\":1,\"b\":{\"s\":\"ok\",\"d\":\"\"}}}]);\n");
  rt_lp_get(&srv, 0, peers[0], query);
  g_si_now += 89999U;
  femu_product_port_tick(&srv);
  char byte;
  CHECK(read(peers[0], &byte, 1) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
  g_si_now++;
  femu_product_port_tick(&srv);
  rt_lp_read(peers[0], "<!-- -->");
  rt_lp_get(&srv, 0, peers[0], query);
  rt_lp_read(peers[0], "pLPCommand('close');\n");
  static const char get[] = "GET /x.json?ns=demo-test HTTP/1.1\r\nHost: localhost\r\n\r\n";
  CHECK(write(peers[0], get, sizeof(get) - 1) == (ssize_t)sizeof(get) - 1);
  femu_product_port_on_readable(&srv, &conns[0]);
  rt_lp_read(peers[0], "\r\n\r\n7");
  rt_lp_get(&srv, 0, peers[0], "start&v=5");
  start = rt_lp_read(peers[0], "pLPCommand('start','2','");
  CHECK(sscanf(start, "%10[0-9A-Za-z]", pw) == 1);
  snprintf(query, sizeof(query), "id=2&pw=%s&seg0=0&ts0=1&d0=_w..", pw);
  rt_lp_get(&srv, 0, peers[0], query);
  rt_lp_read(peers[0], "400 Bad Request");
  rt_lp_get(&srv, 0, peers[0], query);
  rt_lp_read(peers[0], "pLPCommand('close');\n");
  rt_lp_get(&srv, 0, peers[0], "start&v=5");
  start = rt_lp_read(peers[0], "pLPCommand('start','3','");
  CHECK(sscanf(start, "%10[0-9A-Za-z]", pw) == 1);
  snprintf(query, sizeof(query), "id=3&pw=%s", pw);
  rt_lp_get(&srv, 0, peers[0], query);
  if (!conns[1].active) {
    close(peers[1]);
    peers[1] = rt_lp_connect(&srv, 1);
  }
  rt_lp_get(&srv, 1, peers[1], "start&v=5&ns=demo-test");
  start = rt_lp_read(peers[1], "pLPCommand('start','4','");
  CHECK(sscanf(start, "%10[0-9A-Za-z]", pw) == 1);
  snprintf(query, sizeof(query), "id=4&pw=%s&seg0=0&ts0=1&d0=eyJ0IjoiZCIsImQiOnsiciI6MSwiYSI6InEiLCJiIjp7InAiOiJ4IiwiaCI6IiJ9fX0.", pw);
  rt_lp_get(&srv, 1, peers[1], query);
  rt_lp_read(peers[1], "pRTLPCB(1,[");
  snprintf(query, sizeof(query), "id=4&pw=%s", pw);
  rt_lp_get(&srv, 0, peers[0], query);
  g_si_now += 90000U;
  femu_product_port_tick(&srv);
  rt_lp_read(peers[0], "<!-- -->");
  CHECK(conns[0].active);
  close(peers[1]);
  peers[1] = rt_lp_connect(&srv, 1);
  char put[] = "PUT /x.json?ns=demo-test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\n8";
  for (unsigned i = 0; i < 2; i++) {
    if (i) {
      rt_lp_get(&srv, 0, peers[0], query);
      femu_test_fail_reply_alloc = true;
      put[sizeof(put) - 2] = '9';
    }
    CHECK(write(peers[1], put, sizeof(put) - 1) == (ssize_t)sizeof(put) - 1);
    femu_product_port_on_readable(&srv, &conns[1]);
    rt_lp_read(peers[1], "200 OK");
    if (!i) {
      CHECK(strstr(rt_lp_read(peers[0], "pRTLPCB(2,["), "\"d\":8"));
    } else {
      CHECK(!conns[0].active && !femu_test_fail_reply_alloc);
      rt_lp_get(&srv, 1, peers[1], query);
      CHECK(strstr(rt_lp_read(peers[1], "pRTLPCB(3,["), "\"d\":9"));
    }
  }
  /* Observe the idle session without refreshing its activity time. */
  char pending[384];
  snprintf(pending, sizeof(pending), "%s&seg0=1&ts0=1&d0=eyJ0IjoiZCIsImQiOnsiciI6MiwiYSI6Im8iLCJiIjp7InAiOiJ4IiwiZCI6N319fQ..", query);
  rt_lp_get(&srv, 1, peers[1], pending);
  rt_lp_read(peers[1], "pRTLPCB(4,[");
  rt_lp_get(&srv, 1, peers[1], query);
  char *detail = NULL;
  size_t detail_len = 0;
  femu_slice_t ns = femu_slice_from_cstr("demo-test");
  CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(1LL, 0U), femu_i128_zero()) == FEMU_CLOCK_OK);
  CHECK(femu_rtdb_server_load_startup_rules(srv.product_ctx[port], ns,
      femu_slice_from_cstr("{\"rules\":{\".read\":\"now < 1000\",\".write\":true}}"), &detail, &detail_len));
  rt_lp_read(peers[1], "\"a\":\"c\"");
  CHECK(femu_rtdb_server_load_startup_rules(srv.product_ctx[port], ns,
      femu_slice_from_cstr("{\"rules\":{\".read\":true,\".write\":true}}"), &detail, &detail_len));
  rt_lp_get(&srv, 1, peers[1], query);
  femu_server_close_conn(&srv, &conns[1]);
  close(peers[1]);
  peers[1] = rt_lp_connect(&srv, 1);
  g_si_now += 99999U;
  for (unsigned i = 0; i < 2; i++) {
    g_si_now += i;
    femu_rtdb_product_ops.on_tick(&srv, srv.product_ctx[port], si_clock());
    CHECK(write(peers[1], get, sizeof(get) - 1) == (ssize_t)sizeof(get) - 1);
    femu_product_port_on_readable(&srv, &conns[1]);
    rt_lp_read(peers[1], i ? "\r\n\r\n7" : "\r\n\r\n9");
  }
  rt_lp_get(&srv, 1, peers[1], query);
  rt_lp_read(peers[1], "pLPCommand('close');");
  rt_lp_get(&srv, 1, peers[1], "start&v=5");
  start = rt_lp_read(peers[1], "pLPCommand('start','5','");
  CHECK(sscanf(start, "%10[0-9A-Za-z]", pw) == 1);
  /* Fill both branches, ignore duplicate data and close the gap with segment zero. */
  snprintf(query, sizeof(query), "id=5&pw=%s&seg0=1&ts0=4&d0=YyIsImQi&seg1=3&ts1=4&d1=InAifX0.&seg2=2&ts2=4&d2=OnsidCI6&seg3=1&ts3=4&d3=ignored", pw);
  rt_lp_get(&srv, 1, peers[1], query);
  close(peers[0]);
  peers[0] = rt_lp_connect(&srv, 0);
  femu_test_fail_lp_append = true;
  snprintf(query, sizeof(query), "id=5&pw=%s&seg0=0&ts0=4&d0=eyJ0Ijoi&seg1=4&ts1=1&d1=eyJ0IjoiYyIsImQiOnsidCI6InAifX0.", pw);
  rt_lp_get(&srv, 0, peers[0], query);
  rt_lp_read(peers[1], "pRTLPCB(1,[]);");
  rt_lp_read(peers[0], "pRTLPCB(2,[{\"t\":\"c\",\"d\":{\"t\":\"o\",\"d\":null}}]);");
  femu_test_fail_ws_handshake = true;
  rt_lp_get(&srv, 1, peers[1], "start&v=5");
  CHECK(!strstr(rt_lp_read(peers[1], "500 Internal Server Error"), "pRTLPCB("));
  for (size_t i = 0; i < 2; i++) {
    if (conns[i].active) femu_server_close_conn(&srv, &conns[i]);
    close(peers[i]);
  }
  femu_rtdb_product_ops.destroy(srv.product_ctx[port]);
  femu_event_loop_destroy(&srv.loop);
  femu_product_port_set_clock(NULL);
}
