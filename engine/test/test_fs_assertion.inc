#include "femu_config.h"
#include "femu_fs_assertion_gate.h"

static FEMU_TEST_NOINLINE void test_fs_assertion_port(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_slice_t rb;
  const char *msg;
  uint8_t req[768], sq[512];
  size_t sn = sf3_pb_query(sq, "g", 1U, "n");
  size_t n = sf3_pb_run_query(req, sq, sn, -1);
  c.svc.assertion_firestore = true;
  CHECK(sf3_grpc(&c, "RunQuery", req, n, &msg, NULL) == 0U);
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  CHECK(sf3_post(&c, "runAggregationQuery", "{\"structuredAggregationQuery\":{\"structuredQuery\":" SF3_TWO_ORDERS
                ",\"aggregations\":[{\"count\":{}}]}}", &rb) == 200U);
  CHECK(sf3_post(&c, "listCollectionIds", "{}", &rb) == 200U);
  CHECK(sf3_post(&c, "batchGet", "{\"documents\":[\"" FSC_NAME "/c/x\"]}", &rb) == 200U);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", "", "owner", NULL, &rb) == 200U);
  CHECK(sf_grpc_get(&c, "Bearer owner", FSC_NAME "/c/x", &msg) == 5U);
  CHECK(sf_grpc_get(&c, NULL, FSC_NAME "/c/x", &msg) == 7U);
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/x", "", sf_user(&c, "alice"), NULL, &rb) == 403U);
  const sf3_row_t bad = {SF3_COLLECTION, SF3_NAME_DESC, SF3_SUM, SF3_X_NONE, SF3_REFUSE, true};
  CHECK(sf3_row_post(&c, &bad, false, &rb) == 400U && fsc_has(rb, " after __name__"));
  const char *invalid[] = {
    "{\"from\":[{\"collectionId\":\"c\"},{\"collectionId\":\"d\"}]}",
    "{\"from\":[{\"collectionId\":\"c\"}],\"startAt\":{\"values\":[{\"integerValue\":\"1\"}]}}",
    "{\"from\":[{\"collectionId\":\"c\"}],\"findNearest\":{}}"
  };
  for (size_t i = 0; i < 3; ++i)
    CHECK(sf3_run_query(&c, invalid[i], &rb) == 400U && fsc_has(rb, "INVALID_ARGUMENT"));
  c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 200U);
  CHECK(c.svc.missing_reports == NULL && c.svc.rejected_missing_indexes == 0U);
  c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REFUSE;
  c.svc.worker_firestore = true;
  CHECK(sf3_grpc(&c, "RunQuery", req, n, &msg, NULL) == 9U && sf3_starts(msg, "The query requires an index."));
  CHECK(c.svc.missing_reports != NULL && c.svc.rejected_missing_indexes == 1U);
  c.svc.worker_firestore = false;
  c.svc.assertion_firestore = false;
  CHECK(sf3_run_query(&c, SF3_TWO_ORDERS, &rb) == 400U && fsc_has(rb, SF3_LINK));
  CHECK(c.svc.rejected_missing_indexes == 2U);
  c.svc.assertion_firestore = true;
  sf_allow_all(&c);
  char err[256];
  c.svc.appcheck = femu_appcheck_create();
  CHECK(c.svc.appcheck && mac_configure(c.svc.appcheck, k_mac_enforced, err, sizeof(err)));
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", "/v1/projects/demo-ac/databases/(default)/documents/c/x",
                "", NULL, NULL, &rb) == 403U && fsc_has(rb, "App Check"));
  femu_appcheck_destroy(c.svc.appcheck);
  c.svc.appcheck = NULL;
  sf_close(&c);
}

static FEMU_TEST_NOINLINE void test_fs_assertion_allowlist(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  c.svc.assertion_firestore = true;
  const char *msg;
  const char *denied[] = {"Commit","CreateDocument","UpdateDocument","DeleteDocument","BeginTransaction","Rollback",
                          "PartitionQuery","ExecutePipeline","BatchWrite","Listen","Write","Unknown"};
  for (size_t i = 0; i < sizeof(denied)/sizeof(*denied); ++i)
    CHECK(sf3_grpc(&c, denied[i], (const uint8_t *)"", 0, &msg, NULL) == 9U && strstr(msg, "read-only"));
  const struct { const char *rpc; uint8_t field; } selectors[] = {
    {"GetDocument",3}, {"ListDocuments",8}, {"BatchGetDocuments",4}, {"BatchGetDocuments",5},
    {"RunQuery",5}, {"RunQuery",6}, {"RunQuery",10}, {"RunAggregationQuery",4},
    {"RunAggregationQuery",5}, {"RunAggregationQuery",8}
  };
  for (size_t i = 0; i < sizeof(selectors)/sizeof(*selectors); ++i) {
    uint8_t req[16];
    size_t n = fsc_pb_str(req, 0, selectors[i].field, "");
    n = fsc_pb_str(req, n, 7, "");
    CHECK(sf3_grpc(&c, selectors[i].rpc, req, n, &msg, NULL) == 9U && strstr(msg, "non-transactional"));
  }
  femu_slice_t rb;
  const char *methods[] = {"runQuery","runAggregationQuery","batchGet"};
  const char *fields[] = {"{\"transaction\":\"\"}","{\"newTransaction\":{}}","{\"new_transaction\":{}}",
                          "{\"explainOptions\":{}}","{\"explain_options\":{}}"};
  for (size_t i = 0; i < 3; ++i) for (size_t j = 0; j < 5; ++j)
    CHECK(sf3_post(&c, methods[i], fields[j], &rb) == 400U && fsc_has(rb, "non-transactional"));
  const char *params[] = {"transaction=", "newTransaction=x", "trans%61ction=x", "new_transaction=x"};
  for (size_t i = 0; i < 4; ++i) for (int list = 0; list < 2; ++list)
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", list ? FSC_DOCS "/c" : FSC_DOCS "/c/x",
                  params[i], "owner", NULL, &rb) == 400U && fsc_has(rb, "non-transactional"));
  CHECK(sf3_post(&c, "commit", "{}", &rb) == 400U && fsc_has(rb, "read-only"));
  CHECK(c.svc.missing_reports == NULL && c.svc.rejected_missing_indexes == 0U);
  sf_close(&c);
}

static FEMU_TEST_NOINLINE void test_fs_assertion_pict(void) {
  FILE *table = fopen("verification/pict/fs_assertion_port.tsv", "r");
  char line[256], error[512];
  CHECK(table && fgets(line, sizeof(line), table));
  femu_config_t cfg;
  CHECK(!femu_config_parse(femu_slice_from_cstr("schemaVersion=1\nfirestore.assertionPort=1"), true, "", &cfg, NULL, NULL, error, sizeof(error)));
  size_t rows = 0;
  while (fgets(line, sizeof(line), table)) {
    char profile[16], exact[8], setting[8], port[16], rpc[32], auth[8], config[192];
    CHECK(sscanf(line, "%15s%7s%7s%15s%31s%7s", profile, exact, setting, port, rpc, auth) == 6);
    snprintf(config, sizeof(config), "schemaVersion=1\nprofile='%s'\nproductionExact=%s\n%s", profile, exact,
             !strcmp(setting,"default") ? "" : !strcmp(setting,"true") ? "firestore.assertionPort=true" : "firestore.assertionPort=false");
    CHECK(femu_config_parse(femu_slice_from_cstr(config), true, "", &cfg, NULL, NULL, error, sizeof(error)));
    CHECK(cfg.profile.firestore_assertion_port == !strcmp(setting,"true"));
    sf_ctx_t c;
    sf_open(&c, cfg.profile.kind);
    femu_config_destroy(&cfg);
    c.svc.assertion_firestore = !strcmp(port,"assertion");
    c.svc.worker_firestore = !strcmp(port,"worker");
    bool strict = !strcmp(profile,"strict"), owner = !strcmp(auth,"owner");
    const char *token = owner ? "owner" : sf_user(&c,"alice");
    femu_slice_t rb;
    bool get = !strcmp(rpc,"GetDocument"), aggregate = !strcmp(rpc,"RunAggregationQuery");
    bool query = aggregate || !strcmp(rpc,"RunQuery");
    bool tx = !strcmp(rpc,"RunQuery+newTransaction"), explain = !strcmp(rpc,"RunQuery+explain");
    const char *path = get ? FSC_DOCS "/c/x" : aggregate ? FSC_DOCS ":runAggregationQuery" :
                       query || tx || explain ? FSC_DOCS ":runQuery" : !strcmp(rpc,"Commit") ? FSC_DOCS ":commit" : "/google.firestore.v1.Firestore/Listen/channel";
    const char *body = get ? NULL : aggregate ? "{\"structuredAggregationQuery\":{\"structuredQuery\":" SF3_TWO_ORDERS ",\"aggregations\":[{\"count\":{}}]}}" :
                       tx ? "{\"structuredQuery\":" SF3_TWO_ORDERS ",\"newTransaction\":{}}" :
                       explain ? "{\"structuredQuery\":" SF3_TWO_ORDERS ",\"explainOptions\":{}}" :
                       query ? "{\"structuredQuery\":" SF3_TWO_ORDERS "}" : "{}";
    if (!strcmp(rpc, "Listen") && !c.svc.assertion_firestore) {
      bool listen, write;
      CHECK(femu_services_grpc_classify_bidi(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"), &listen, &write));
      CHECK(listen && !write);
      sf_close(&c);
      ++rows;
      continue;
    }
    uint16_t status = fsc_req(&c.svc, &c.arena, c.now, get ? "GET" : "POST", path, "", token, body, &rb);
    if (c.svc.assertion_firestore && !get && !query) CHECK(status == 400U && fsc_has(rb,"read-only"));
    else if (get) CHECK(status == (strict && !owner ? 403U : 404U));
    else if (query && owner) CHECK(status == (strict && !c.svc.assertion_firestore ? 400U : 200U));
    else CHECK(!fsc_has(rb,"assertion port"));
    if (c.svc.assertion_firestore) CHECK(!c.svc.missing_reports && !c.svc.rejected_missing_indexes);
    sf_close(&c);
    ++rows;
  }
  CHECK(rows >= 11 && !ferror(table));
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_fs_assertion_decisions(void) {
  for (unsigned b = 0; b < 64; b++) {
    bool a = b & 1, w = b & 2, x = b & 4, strict = b & 8, refuse = b & 16, aggregate = b & 32;
    CHECK(femu_fs_assertion_index(a,w,x,strict,refuse) == (!a || w ? 0U : x ? 3U : strict && refuse ? 2U : 1U));
    CHECK(femu_fs_assertion_read(a,w,x,strict) == ((b & 15) == 1));
    unsigned first = 0;
    for (unsigned i = 0; i < 6 && !first; i++) if (b & (1U << i)) first = i + 1;
    CHECK(femu_fs_assertion_rpc(a,w,x,strict,refuse,aggregate) == first);
  }
  for (unsigned b = 0; b < 256; ++b) for (unsigned n = 4; n < 10; ++n) {
    bool valid = (b & 1) && n >= 6;
    bool get = (b & 10) == 10 && n >= 7;
    bool post = (b & 4) && ((b & 224) || (n == 6 && (b & 16)));
    CHECK(femu_fs_assertion_rest(n,b&1,b&2,b&4,b&8,b&16,b&32,b&64,b&128) == (valid && (get || post)));
  }
  static const unsigned blocked[] = {0, 8, 48, 256, 0, 1120, 304};
  for (unsigned rpc = 1; rpc <= 6; ++rpc) for (unsigned f = 1; f <= 15; ++f)
    CHECK(femu_fs_assertion_field(rpc, f) == !(blocked[rpc] & (1U << f)));
}

static FEMU_TEST_NOINLINE void test_fs_assertion_live(void) {
  static femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  femu_profile_t profile;
  femu_profile_init(&profile);
  femu_profile_set(&profile, FEMU_PROFILE_STRICT);
  cfg.profile = &profile;
  CHECK(femu_server_init(&srv, &cfg));
  CHECK(srv.assert_firestore_listen_fd == -1 && !srv.assert_bound_firestore_port);
  femu_server_destroy(&srv);
  char dir[] = "/tmp/femu-assert-fn-XXXXXX";
  CHECK(mkdtemp(dir));
  m7_write_text_file(dir, "package.json", "{\"name\":\"assertion\",\"type\":\"module\",\"main\":\"index.mjs\"}\n");
  m7_write_text_file(dir, "index.mjs",
      "export const look = (req,res) => { res.status(200).json({pid:String(process.pid),env:process.env}); };\n"
      "look.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");
  cfg.functions_dir = dir;
  cfg.ready_file = "unused";
  cfg.defer_ready = true;
  profile.firestore_assertion_port = true;
  CHECK(femu_server_init(&srv, &cfg));
  uint16_t port = srv.assert_bound_firestore_port;
  CHECK(port && srv.worker_bound_firestore_port && port != srv.bound_firestore_port && port != srv.worker_bound_firestore_port);
  struct sockaddr_in addr;
  socklen_t len = sizeof(addr);
  CHECK(getsockname(srv.assert_firestore_listen_fd, (struct sockaddr *)&addr, &len) == 0);
  CHECK(addr.sin_family == AF_INET && ntohl(addr.sin_addr.s_addr) == INADDR_LOOPBACK && ntohs(addr.sin_port) == port);
  char worker[80], assertion[64];
  snprintf(worker, sizeof(worker), "\"FIRESTORE_EMULATOR_HOST\":\"127.0.0.1:%u\"", (unsigned)srv.worker_bound_firestore_port);
  snprintf(assertion, sizeof(assertion), "127.0.0.1:%u", (unsigned)port);
  CHECK(srv.ready_pending && memmem(srv.ready_pending, srv.ready_pending_len, assertion, strlen(assertion)));
  wc_ctl(&srv, &srv, "GET", "/v1/capabilities", NULL, 200, assertion);
  /* Nested dispatch while a Functions request is in flight must also accept each listener with its own tag. */
  uint16_t ports[] = {port, srv.worker_bound_firestore_port, srv.bound_firestore_port};
  for (size_t i = 0; i < 3; ++i) {
    (void)wc_settle(&srv);
    int fd = ds_connect(false, ports[i]);
    CHECK(fd >= 0);
    for (unsigned spin = 0; spin < 50 && !ds_active(&srv); ++spin) femu_server_pump_reentrant_once(&srv, 2);
    CHECK(ds_active(&srv) == 1U);
    for (size_t j = 0; j < srv.max_conns; ++j) if (srv.conns[j].active) {
      CHECK(srv.conns[j].assertion_firestore == (i == 0));
      CHECK(srv.conns[j].worker_firestore == (i == 1));
    }
    close(fd);
  }
  const char *env = wi_look(&srv, &srv);
  CHECK(strstr(env, worker) && !strstr(env, assertion));
  const char *query = "{\"structuredQuery\":" SF3_TWO_ORDERS "}";
  wc_send(&srv, port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 200, "readTime");
  CHECK(!srv.services.assertion_firestore && !srv.services.missing_reports);
  wc_send(&srv, srv.worker_bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 400, "requires an index");
  wc_send(&srv, srv.bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 400, "requires an index");
  CHECK(srv.services.rejected_missing_indexes == 2 && !srv.services.worker_firestore);
  wc_send(&srv, port, "PATCH", WC_DOCS "/items/a", WC_OWNER, "{}", 400, "read-only");
  wc_send(&srv, port, "DELETE", "/emulator" WC_DOCS, WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "GET", "/storage/v1/b", WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "GET", "/emulator/auth/handler", WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "POST", "/google.firestore.v1.Firestore/Listen/channel", WC_OWNER, "{}", 400, "read-only");
  /* Two ends of the control request plus exactly the descriptors needed without an assertion listener. */
  size_t open = wc_settle(&srv).fds;
  struct rlimit saved, files;
  CHECK(getrlimit(RLIMIT_NOFILE, &saved) == 0);
  files = saved;
  femu_server_config_t child = femu_server_world_config(&srv, false);
  uint32_t listeners = 2U + (child.storage_port_enabled && !child.storage_disabled);
  for (size_t i = 0; i < FEMU_SERVER_MAX_PRODUCT_PORTS; ++i) listeners += child.product_ports[i].enabled;
  files.rlim_cur = open + 2U + femu_world_descriptors(listeners, 16U, false);
  CHECK(setrlimit(RLIMIT_NOFILE, &files) == 0);
  wc_ctl(&srv, &srv, "POST", "/v1/worlds", "{\"functions\":\"none\"}", 429U, "open file limit");
  CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0);
  wc_world_t clone = wc_create(&srv, "{\"functions\":\"none\"}");
  CHECK(clone.srv->assert_bound_firestore_port && clone.srv->assert_bound_firestore_port != port);
  CHECK(strstr(g_wc_resp, "firestoreAssertHost") && !strstr(g_wc_resp, assertion));
  wc_send(&srv, clone.srv->assert_bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 200, "readTime");
  wc_delete(&srv, &clone);
  wi_stop(&srv, dir);
}
