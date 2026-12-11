/* The initial RTDB server-sent event, as in the reference's Database::subscribe. */
#define FEMU_TEST_SUITES_RTDB_7(X) \
  X(test_rtdb_7_initial_stream) \
  X(test_rtdb_7_initial_stream_memory)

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
    int chunk_len = snprintf(chunk, sizeof(chunk), "%x\r\n%s\r\n", (unsigned)event_len, event);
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

/* The REST limit is inclusive and a failed preparation is an ordinary error, never an open stream. */
static FEMU_TEST_NOINLINE void test_rtdb_7_initial_stream_memory(void) {
  static const char initial[] = "event: put\ndata: {\"path\":\"/\",\"data\":null}\n\n";
  static const femu_rtdb_header_t accept = {
      {(const uint8_t *)"Accept", sizeof("Accept") - 1U},
      {(const uint8_t *)"text/event-stream", sizeof("text/event-stream") - 1U}};
  femu_rtdb_request_t req = {.method = femu_slice_from_cstr("GET"),
                           .target = femu_slice_from_cstr("/absent.json"),
                           .headers = &accept,
                           .header_count = 1U};
  for (size_t delta = 0U; delta <= 1U; delta++) {
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    options.response_max_bytes = sizeof(initial) - 1U - delta;
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 42U);
    CHECK(db != NULL);
    femu_rtdb_response_t resp = {0};
    femu_rtdb_rest_handle(db, &req, 0, false, &resp);
    if (delta == 0U) {
      CHECK(resp.status == 200U && resp.stream && resp.body.len == sizeof(initial) - 1U);
      CHECK(memcmp(resp.body.bytes, initial, resp.body.len) == 0);
    } else {
      CHECK(resp.status == 500U && !resp.stream);
    }
    femu_rtdb_response_free(&resp);
    /* The first failure is before any response can be prepared. */
    femu_rtdb_rest_debug_fail_at(1U);
    femu_rtdb_rest_handle(db, &req, 0, false, &resp);
    CHECK(resp.status == 500U && !resp.stream);
    femu_rtdb_rest_debug_fail_at(0U);
    femu_rtdb_response_free(&resp);
    femu_rtdb_db_destroy(db);
  }
}
