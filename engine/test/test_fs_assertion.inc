#include "femu_config.h"
#include "femu_server_decide.h"
#include "femu_fs_webchannel.h"
#include "femu_fs_assertion_gate.h"
#include "../tools/femu_cli_exec_plan_rules.h"
#include "../tools/femu_cli_exec_run_rules.h"

static FEMU_TEST_NOINLINE void test_fs_assertion_port(void) {
  CHECK(strstr(FEMU_FS_ASSERTION_ERROR, "db.doc(ref.path)") != NULL);
  for (unsigned i = 0; i < 4; ++i) {
    CHECK(femu_exec_assertion_env_allowed(i & 1U, i & 2U) == (i == 0));
    CHECK(femu_exec_assertion_env_install(i & 1U, i & 2U) == (i == 3));
  }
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
  c.svc.profile.production_exact = true;
  for (unsigned worker = 0; worker < 2; ++worker) {
    c.svc.worker_firestore = c.svc.assertion_firestore = worker != 0;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", "orderBy=a%20asc,b%20desc", "owner", NULL, &rb) == 400U);
    CHECK(c.svc.missing_reports && c.svc.rejected_missing_indexes == 3U + worker);
  }
  c.svc.profile.production_exact = false;
  c.svc.worker_firestore = false;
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
  const uint8_t truncated[] = {0x0a, 0x04, 'x'};
  CHECK(sf3_grpc(&c, "RunQuery", truncated, sizeof(truncated), &msg, NULL) == 13U &&
        !strcmp(msg, "failed to decode Protobuf message: RunQueryRequest.parent: buffer underflow"));
  CHECK(c.svc.strict_divergences.assertion_port_write == 0U);
  CHECK(sf3_grpc(&c, "Commit", truncated, sizeof(truncated), &msg, NULL) == 9U && strstr(msg, "read-only"));
  CHECK(c.svc.strict_divergences.assertion_port_write == 1U);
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
  c.svc.assertion_firestore = false;
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/x", "", "owner",
                "{\"fields\":{\"f32\":{\"integerValue\":\"123\"},\"other\":{\"booleanValue\":true}}}", &rb) == 200U);
  c.svc.assertion_firestore = true;
  char masks[1024] = "";
  for (unsigned i = 0; i < 33; ++i) {
    snprintf(masks + strlen(masks), sizeof(masks) - strlen(masks), "%smask.fieldPaths=f%u", i ? "&" : "", i);
    if (i < 31U) continue;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "/c/x") && !fsc_has(rb, "other") && fsc_has(rb, "f32") == (i == 32U));
  }
  c.svc.assertion_firestore = false;
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 200U);
  CHECK(fsc_has(rb, "f32") && !fsc_has(rb, "other"));
  c.svc.assertion_firestore = true;
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/%2F", "", "owner", NULL, &rb) == 400U && fsc_has(rb, "read-only"));
  const char *tail[] = {"trans%61ction=", "newTransaction=", "new_transaction=", "explainOptions=", "explain_options="};
  size_t end = strlen(masks);
  for (size_t i = 0; i < sizeof(tail)/sizeof(*tail); ++i) {
    snprintf(masks + end, sizeof(masks) - end, "&%s", tail[i]);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", masks, "owner", "{}", &rb) == 400U && fsc_has(rb, "non-transactional"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 400U && fsc_has(rb, "non-transactional"));
  }
  snprintf(masks + end, sizeof(masks) - end, "&transaction=x");
  CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/x", masks, "owner", NULL, &rb) == 400U && fsc_has(rb, "non-transactional"));
  /* Enough room for the error response, but not the two arrays of 256 slices. */
  femu_arena_t small;
  CHECK(femu_arena_init_bounded(&small, 4096U, 4096U));
  for (size_t i = 0; i < 256U; ++i) memcpy(masks + i * 3U, "x=&", 3U);
  masks[767] = 0;
  CHECK(fsc_req(&c.svc, &small, c.now, "POST", FSC_DOCS ":runQuery", masks, "owner", "{", &rb) == 400U);
  CHECK(!small.allocation_failed);
  femu_arena_destroy(&small);
  CHECK(femu_arena_init_bounded(&small, 4096U, 4096U));
  CHECK(fsc_req(&c.svc, &small, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 500U);
  CHECK(small.allocation_failed);
  femu_arena_destroy(&small);
  c.svc.assertion_firestore = false;
  CHECK(femu_arena_init_bounded(&small, 4096U, 4096U));
  CHECK(fsc_req(&c.svc, &small, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 500U && small.allocation_failed);
  femu_arena_destroy(&small);
  CHECK(femu_arena_init_bounded(&small, 4096U, 4096U));
  CHECK(fsc_req(&c.svc, &small, c.now, "GET", FSC_DOCS "/c/missing", masks, "owner", NULL, &rb) == 500U && small.allocation_failed);
  femu_arena_destroy(&small);
  c.svc.assertion_firestore = true;
  /* A JSON allocation error must still produce the standard error body. */
  char large[8192];
  memset(large, 'x', sizeof(large));
  large[0] = large[sizeof(large) - 2U] = '"';
  large[sizeof(large) - 1U] = 0;
  rb = (femu_slice_t){0};
  CHECK(femu_arena_init_bounded(&small, 4096U, 4096U));
  CHECK(fsc_req(&c.svc, &small, c.now, "POST", FSC_DOCS ":runQuery", "", "owner", large, &rb) == 500U && fsc_has(rb, "INTERNAL"));
  femu_arena_destroy(&small);
  /* At exactly 32 entries the fixed view fits, but a second copy would exhaust the arena. */
  strcpy(masks + 31U * 3U, "transaction=");
  CHECK(femu_arena_init_bounded(&small, 1984U, 1984U));
  CHECK(fsc_req(&c.svc, &small, c.now, "GET", FSC_DOCS "/c", masks, "owner", NULL, &rb) == 400U && fsc_has(rb, "non-transactional"));
  CHECK(!small.allocation_failed);
  femu_arena_destroy(&small);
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
    char credential[16], sid[16];
    CHECK(sscanf(line, "%15s%7s%7s%15s%31s%7s%15s%15s", profile, exact, setting, port, rpc, auth, credential, sid) == 8);
    snprintf(config, sizeof(config), "schemaVersion=1\nprofile='%s'\nproductionExact=%s\n%s", profile, exact,
             !strcmp(setting,"default") ? "" : !strcmp(setting,"true") ? "firestore.assertionPort=true" : "firestore.assertionPort=false");
    CHECK(femu_config_parse(femu_slice_from_cstr(config), true, "", &cfg, NULL, NULL, error, sizeof(error)));
    CHECK(cfg.profile.firestore_assertion_port == !strcmp(setting,"true"));
    sf_ctx_t c;
    sf_open(&c, cfg.profile.kind);
    c.svc.profile.production_exact = cfg.profile.production_exact;
    femu_config_destroy(&cfg);
    bool dedicated = !strcmp(port,"assertion"), worker = !strcmp(port,"worker");
    bool supplied = strcmp(credential,"absent") != 0, valid = !strcmp(credential,"valid");
    bool deny = supplied && (!valid || worker || !strcmp(exact,"true"));
    const char *secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const char *value = valid || !strcmp(credential,"duplicate") ? secret : !strcmp(credential,"empty") ? "" :
                        !strcmp(credential,"stale") ? "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" : "invalid";
    femu_http_header_t field = {femu_slice_from_cstr("x-fireemu-assertion-token"),femu_slice_from_cstr(value)};
    femu_http_header_t headers[] = {field,field};
    size_t count = !supplied ? 0U : !strcmp(credential,"duplicate") ? 2U : 1U;
    uint32_t mode = femu_fs_assertion_request(headers, count, NULL, &c.arena, secret, dedicated, worker, !strcmp(exact,"true"));
    CHECK(mode == (deny ? 2U : dedicated || valid ? 1U : 0U));
    ++rows;
    if (deny) { sf_close(&c); continue; }
    c.svc.assertion_firestore = mode == 1U;
    c.svc.worker_firestore = worker;
    bool strict = !strcmp(profile,"strict"), owner = !strcmp(auth,"owner");
    const char *token = owner ? "owner" : sf_user(&c,"alice");
    femu_slice_t rb;
    if (!strcmp(rpc, "ListDocuments+nameDesc")) {
      bool refuse = strict && mode == 0U;
      uint16_t status = fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", "orderBy=__name__%20desc", token, NULL, &rb);
      if (owner) {
        CHECK(status == (refuse ? 400U : 200U));
        CHECK((c.svc.missing_reports != NULL) == refuse && c.svc.rejected_missing_indexes == (unsigned)refuse);
        uint8_t pb[256];
        size_t n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
        n = fsc_pb_str(pb, n, 2U, "c");
        size_t len = fsc_pb_str(pb, n, 6U, "__name__ desc");
        const char *msg;
        CHECK(sf3_grpc(&c, "ListDocuments", pb, len, &msg, NULL) == (refuse ? 9U : 0U));
        CHECK((c.svc.missing_reports != NULL) == refuse && c.svc.rejected_missing_indexes == 2U * refuse);
        if (dedicated && c.svc.profile.production_exact) {
          len = fsc_pb_str(pb, n, 6U, "a asc,b desc");
          CHECK(sf3_grpc(&c, "ListDocuments", pb, len, &msg, NULL) == 0U);
          CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c", "orderBy=a%20asc,b%20desc", token, NULL, &rb) == 200U);
          CHECK(!c.svc.missing_reports && !c.svc.rejected_missing_indexes);
        }
      } else if (strict && mode == 1U) CHECK(status == 403U);
      sf_close(&c);
      continue;
    }
    bool get = !strcmp(rpc,"GetDocument"), aggregate = !strcmp(rpc,"RunAggregationQuery");
    bool query = aggregate || !strcmp(rpc,"RunQuery");
    bool tx = !strcmp(rpc,"RunQuery+newTransaction"), explain = !strcmp(rpc,"RunQuery+explain");
    const char *path = get ? FSC_DOCS "/c/x" : aggregate ? FSC_DOCS ":runAggregationQuery" :
                       query || tx || explain ? FSC_DOCS ":runQuery" : !strcmp(rpc,"Commit") ? FSC_DOCS ":commit" : "/google.firestore.v1.Firestore/Listen/channel";
    const char *body = get ? NULL : aggregate ? "{\"structuredAggregationQuery\":{\"structuredQuery\":" SF3_TWO_ORDERS ",\"aggregations\":[{\"count\":{}}]}}" :
                       tx ? "{\"structuredQuery\":" SF3_TWO_ORDERS ",\"newTransaction\":{}}" :
                       explain ? "{\"structuredQuery\":" SF3_TWO_ORDERS ",\"explainOptions\":{}}" :
                       query ? "{\"structuredQuery\":" SF3_TWO_ORDERS "}" : "{}";
    if (!strcmp(rpc, "WebListen") || !strcmp(rpc, "WebWrite")) {
      bool listen = !strcmp(rpc, "WebListen");
      CHECK(femu_fs_assertion_route(mode == 1U, false, listen) == (listen || (!valid && !dedicated)));
      if (strcmp(sid, "none"))
        CHECK(femu_fs_assertion_sid(!strcmp(sid, "assertion"), mode == 1U, listen) ==
              (!strcmp(sid, "assertion") == (valid || dedicated)));
      sf_close(&c);
      continue;
    }
    if (!strcmp(rpc, "Listen")) {
      bool listen, write;
      CHECK(femu_services_grpc_classify_bidi(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen"), &listen, &write));
      CHECK(listen && !write && femu_fs_assertion_route(mode == 1U, false, listen));
      sf_close(&c);
      continue;
    }
    uint16_t status = fsc_req(&c.svc, &c.arena, c.now, get ? "GET" : "POST", path, "", token, body, &rb);
    if (c.svc.assertion_firestore && !get && !query) CHECK(status == 400U && fsc_has(rb,"read-only"));
    else if (get) CHECK(status == (strict && !owner ? 403U : 404U));
    else if (query && owner) CHECK(status == (strict && !c.svc.assertion_firestore ? 400U : 200U));
    else CHECK(!fsc_has(rb,"assertion port"));
    if (c.svc.assertion_firestore) CHECK(!c.svc.missing_reports && !c.svc.rejected_missing_indexes);
    sf_close(&c);
  }
  CHECK(rows >= 28 && !ferror(table));
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_fs_assertion_decisions(void) {
  for (size_t n = 0; n <= 65U; n++) {
    uint8_t bytes[66];
    memset(bytes, 0xa5, sizeof(bytes));
    wipe_bytes(bytes, n);
    for (size_t j = 0; j < sizeof(bytes); j++) CHECK(bytes[j] == (j < n ? 0U : 0xa5U));
  }
  const uint8_t fields[] = "count=0&headers=token";
  const uint8_t encoded[] = "%68eaders=token";
  CHECK(femu_fs_assertion_form(fields, sizeof(fields)-1U, true) == 8U);
  CHECK(femu_fs_assertion_form(fields+8U, 7U, true) == 0U);
  CHECK(femu_fs_assertion_form(fields+8U, 7U, false) == 7U);
  CHECK(femu_fs_assertion_form(encoded, sizeof(encoded)-1U, true) == 0U);
  CHECK(femu_fs_assertion_form(encoded, sizeof(encoded)-1U, false) == sizeof(encoded)-1U);
  for (unsigned b = 0; b < 64; b++) {
    bool a = b & 1, w = b & 2, x = b & 4, strict = b & 8, refuse = b & 16, aggregate = b & 32;
    CHECK(femu_fs_assertion_index(a,w,x,strict,refuse) == (!a || w ? 0U : x ? 3U : strict && refuse ? 2U : 1U));
    CHECK(femu_fs_assertion_handshake(a,w,x) == ((b & 7U) == 2U));
    CHECK(femu_fs_assertion_read(a,w,x,strict) == ((b & 15) == 1));
    for (size_t n = 0; n <= 3; ++n) {
      unsigned mode = n == 0 ? (unsigned)(a && !w) : n == 1 && strict && !x && !w ? 1U : 2U;
      CHECK(femu_fs_assertion_mode(a,w,x,n,strict) == mode);
    }
    CHECK(femu_fs_assertion_shared_storage(a,w,x,strict) == ((b & 15) == 0));
    CHECK(femu_fs_assertion_wait(a,w) == ((b & 3) != 0));
    CHECK(femu_fs_assertion_method(a,w,x,strict) == (a ? !w || x : strict));
    CHECK(femu_fs_assertion_restart(a,w,x,strict,refuse,aggregate) == ((b & 31) == 23 ? 2U : b == 63 ? 1U : 0U));
    CHECK(femu_fs_assertion_cancel(a,w,x,strict,refuse) == ((b & 31) == 15 || (b & 31) == 23));
    CHECK(femu_fs_assertion_route(a,w,x) == ((b & 7) != 1));
    CHECK(femu_fs_assertion_sid(a,w,x) == (a == w));
    CHECK(femu_fs_assertion_listen(a,w) == ((b & 3) == 1));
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
      "import {connect} from 'node:http2'; import {existsSync,readFileSync} from 'node:fs';\n"
      "const flag = new URL('./wait', import.meta.url);\n"
      "if (existsSync(flag)) {\n"
      "  const [port,token] = readFileSync(flag,'utf8').split(' ');\n"
      "  const client = connect('http://127.0.0.1:'+port);\n"
      "  for (const extra of [{},{'x-fireemu-assertion-token':token}]) {\n"
      "    const stream = client.request({':method':'POST',':path':'/google.firestore.v1.Firestore/Listen',\n"
      "      'content-type':'application/grpc',authorization:'Bearer owner',...extra});\n"
      "    await new Promise((resolve,reject)=>stream.once('response',resolve).once('error',reject));\n"
      "  }\n"
      "}\n"
      "export const look = (req,res) => { res.status(200).json({pid:String(process.pid),env:process.env}); };\n"
      "look.__femuTrigger = { generation: 2, trigger: { type: 'http', callable: false } };\n");
  cfg.storage_port_enabled = true;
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
  CHECK(strstr(env, worker) && !strstr(env, assertion) && !strstr(env, srv.assertion_token));
  CHECK(strlen(srv.assertion_token) == 64 && strcmp(srv.control_token, srv.assertion_token));
  char auth[160], duplicate[256], wrong[160];
  snprintf(auth, sizeof(auth), WC_OWNER "X-Fireemu-Assertion-Token: %s\r\n", srv.assertion_token);
  snprintf(duplicate, sizeof(duplicate), WC_OWNER "X-Fireemu-Assertion-Token: %s\r\nx-fireemu-assertion-token: %s\r\n",
           srv.assertion_token, srv.assertion_token);
  snprintf(wrong, sizeof(wrong), WC_OWNER "x-fireemu-assertion-token: %s\r\n", srv.control_token);
  const char *query = "{\"structuredQuery\":" SF3_TWO_ORDERS "}";
  wc_send(&srv, srv.bound_firestore_port, "POST", WC_DOCS ":runQuery",
          WC_OWNER "x-fireemu-assertion-token:\r\n", query, 401, "UNAUTHENTICATED");
  uint16_t main_port = srv.bound_firestore_port;
  char stamp[64], timed[1024], masks[800] = "";
  wc_text(wc_send(&srv, main_port, "PATCH", WC_DOCS "/c/x", WC_OWNER,
                  "{\"fields\":{\"v\":{\"stringValue\":\"historical\"}}}", 200, "updateTime"), "updateTime", stamp, sizeof(stamp));
  wc_ctl(&srv, &srv, "POST", "/v1/sessions/default/clock:advance", "{\"seconds\":1}", 200, NULL);
  wc_send(&srv, main_port, "PATCH", WC_DOCS "/c/x", WC_OWNER, "{\"fields\":{\"v\":{\"stringValue\":\"current\"}}}", 200, "current");
  for (unsigned i = 0; i < 32; ++i) {
    size_t used = strlen(masks);
    snprintf(masks + used, sizeof(masks) - used, "mask.fieldPaths=f%u&", i);
  }
  for (unsigned route = 0; route < 3; ++route) {
    const char *headers = route == 2 ? auth : WC_OWNER;
    uint16_t endpoint = route == 1 ? port : main_port;
    for (unsigned list = 0; list < 2; ++list) {
      const char *path = list ? WC_DOCS "/c" : WC_DOCS "/c/x";
      for (unsigned alias = 0; alias < 2; ++alias) {
        snprintf(timed, sizeof(timed), "%s?%s=%s", path, alias ? "read_time" : "readTime", stamp);
        wc_send(&srv, endpoint, "GET", timed, headers, NULL, 200, "/c/x");
        if (!list) {
          const char *key = alias ? "read_time" : "readTime";
          snprintf(timed, sizeof(timed), "%s?%s%s=%s&mask.fieldPaths=v", path, masks, key, stamp);
          wc_send(&srv, endpoint, "GET", timed, headers, NULL, 200, "historical");
          snprintf(timed, sizeof(timed), "%s?%s%s=invalid", path, masks, key);
          wc_send(&srv, endpoint, "GET", timed, headers, NULL, 400, "INVALID_ARGUMENT");
        }
        snprintf(timed, sizeof(timed), "%s?%s=invalid", path, alias ? "read_time" : "readTime");
        wc_send(&srv, endpoint, "GET", timed, headers, NULL, 400, "INVALID_ARGUMENT");
      }
      if (route != 0) {
        snprintf(timed, sizeof(timed), "%s?transaction=x", path);
        wc_send(&srv, endpoint, "GET", timed, headers, NULL, 400, "non-transactional");
      }
    }
  }
  const char *origin = "Origin: http://localhost:3000\r\n";
  const char *allow = "Access-Control-Allow-Origin: http://localhost:3000\r\n";
  const char *reads[] = {WC_DOCS ":runQuery", WC_DOCS ":runAggregationQuery", WC_DOCS ":batchGet",
                         WC_DOCS "/c/x:listCollectionIds", "/google.firestore.v1.Firestore/Listen/channel"};
  for (size_t i = 0; i < sizeof(reads)/sizeof(*reads); ++i) {
    wc_send(&srv, port, "OPTIONS", reads[i], "Origin: http://localhost:3000\r\nAccess-Control-Request-Method: POST\r\n", NULL, 204, NULL);
    CHECK(strcasestr(g_wc_resp, allow));
  }
  wc_send(&srv, port, "POST", WC_DOCS "/c", WC_OWNER, "{}", 400, "read-only");
  wc_send(&srv, port, "GET", WC_DOCS ":runQuery", WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", "/google.firestore.v1.Firestore/Listen/channel", "Access-Control-Request-Method: GET\r\n", NULL, 204, NULL);
  wc_send(&srv, port, "OPTIONS", WC_DOCS "/c/%2F", origin, NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", WC_DOCS "/c", origin, NULL, 204, NULL);
  wc_send(&srv, port, "OPTIONS", WC_DOCS "/c/x", "Access-Control-Request-Method: GET\r\n", NULL, 204, NULL);
  wc_send(&srv, port, "OPTIONS", WC_DOCS "/c", "Access-Control-Request-Method: POST\r\n", NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", WC_DOCS ":runQuery", "Access-Control-Request-Method: GET\r\n", NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", WC_DOCS ":runQuery", origin, NULL, 204, NULL);
  wc_send(&srv, port, "OPTIONS", WC_DOCS ":commit", origin, NULL, 400, "read-only");
  CHECK(strcasestr(g_wc_resp, allow));
  wc_send(&srv, port, "OPTIONS", "/emulator" WC_DOCS, origin, NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", "/google.firestore.v1.Firestore/Write/channel", origin, NULL, 400, "read-only");
  wc_send(&srv, port, "OPTIONS", "/google.firestore.v1.Firestore/Listen/channel", "Access-Control-Request-Method: DELETE\r\n", NULL, 400, "read-only");
  wc_send(&srv, port, "POST", WC_DOCS ":commit", origin, "{}", 400, "read-only");
  CHECK(strcasestr(g_wc_resp, allow));
  wc_send(&srv, main_port, "GET", WC_DOCS "/c", "Origin: http://localhost:3000\r\nx-fireemu-assertion-token: wrong\r\n", NULL, 401, "UNAUTHENTICATED");
  CHECK(strcasestr(g_wc_resp, allow));
  wc_send(&srv, main_port, "GET", WC_DOCS "/c?orderBy=a%20asc,b%20desc", auth, NULL, 200, NULL);
  wc_send(&srv, port, "GET", WC_DOCS "/c?orderBy=a%20asc,b%20desc", WC_OWNER, NULL, 200, NULL);
  CHECK(!srv.services.missing_reports && !srv.services.rejected_missing_indexes);
  wc_send(&srv, main_port, "GET", WC_DOCS "/c?orderBy=__name__%20desc", auth, NULL, 200, NULL);
  wc_send(&srv, port, "GET", WC_DOCS "/c?orderBy=__name__%20desc", WC_OWNER, NULL, 200, NULL);
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", auth, query, 200, "readTime");
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", duplicate, query, 401, "UNAUTHENTICATED");
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", wrong, query, 401, "UNAUTHENTICATED");
  wc_send(&srv, srv.worker_bound_firestore_port, "POST", WC_DOCS ":runQuery", auth, query, 401, "UNAUTHENTICATED");
  srv.services.profile.production_exact = true;
  wc_send(&srv, port, "GET", WC_DOCS "/c?orderBy=a%20asc,b%20desc", WC_OWNER, NULL, 200, NULL);
  CHECK(!srv.services.missing_reports && !srv.services.rejected_missing_indexes);
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", auth, query, 401, "UNAUTHENTICATED");
  srv.services.profile.production_exact = false;
  wc_send(&srv, main_port, "POST", WC_DOCS ":commit", auth, "{}", 400, "read-only");
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", auth, "{\"newTransaction\":{}}", 400, "read-only");
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", auth, "{\"explainOptions\":{}}", 400, "read-only");
  wc_send(&srv, main_port, "POST", "/google.firestore.v1.Firestore/Write/channel", auth, "count=0", 400, "read-only");
  wc_send(&srv, port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 200, "readTime");
  CHECK(!srv.services.assertion_firestore && !srv.services.missing_reports);
  wc_send(&srv, srv.worker_bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 400, "requires an index");
  wc_send(&srv, srv.bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 400, "requires an index");
  CHECK(srv.services.rejected_missing_indexes == 2 && !srv.services.worker_firestore);
  wc_send(&srv, port, "PATCH", WC_DOCS "/items/a", WC_OWNER, "{}", 400, "read-only");
  wc_send(&srv, port, "DELETE", "/emulator" WC_DOCS, WC_OWNER, NULL, 400, "read-only");
  uint64_t budget = srv.services.profile.storage_buffered_body_budget_bytes;
  srv.services.profile.storage_buffered_body_budget_bytes = 1U;
  wc_send(&srv, srv.bound_storage_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 503, "budget exhausted");
  wc_send(&srv, srv.bound_storage_port, "POST", "/upload/storage/v1/b/bucket/o", WC_OWNER, "{}", 503, "budget exhausted");
  wc_send(&srv, main_port, "POST", WC_DOCS ":runQuery", auth, query, 200, "readTime");
  wc_send(&srv, main_port, "POST", "/upload/storage/v1/b/bucket/o", WC_OWNER, "{}", 503, "budget exhausted");
  wc_send(&srv, port, "POST", "/upload/storage/v1/b/bucket/o", WC_OWNER, "{}", 400, "read-only");
  srv.services.profile.storage_buffered_body_budget_bytes = budget;
  wc_send(&srv, port, "GET", "/storage/v1/b", WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "GET", "/emulator/auth/handler", WC_OWNER, NULL, 400, "read-only");
  wc_send(&srv, port, "POST", "/google.firestore.v1.Firestore/Write/channel", WC_OWNER, "{}", 400, "read-only");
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
  const char *created = wc_send(&srv, srv.bound_http_port, "POST", "/v1/worlds", "", "{\"functions\":\"none\"}", 201, "controlToken");
  CHECK(!strstr(created, "assertionToken"));
  wc_world_t anonymous = {0};
  wc_text(created, "id", anonymous.id, sizeof(anonymous.id));
  anonymous.ref.generation = strtoull(anonymous.id + 1, NULL, 10);
  wc_delete(&srv, &anonymous);
  srv.services.profile.production_exact = true;
  wc_world_t exact = wc_create(&srv, "{\"functions\":\"none\"}");
  CHECK(!strstr(g_wc_resp, "assertionToken"));
  wc_delete(&srv, &exact);
  srv.services.profile.production_exact = false;
  wc_world_t clone = wc_create(&srv, "{\"functions\":\"isolate\"}");
  char issued[65];
  wc_text(g_wc_resp, "assertionToken", issued, sizeof(issued));
  CHECK(!strcmp(issued, clone.srv->assertion_token));
  CHECK(clone.srv->assert_bound_firestore_port && clone.srv->assert_bound_firestore_port != port);
  CHECK(strstr(g_wc_resp, "firestoreAssertHost") && !strstr(g_wc_resp, assertion));
  wc_send(&srv, clone.srv->assert_bound_firestore_port, "POST", WC_DOCS ":runQuery", WC_OWNER, query, 200, "readTime");
  CHECK(strcmp(clone.srv->assertion_token, srv.assertion_token));
  wc_send(&srv, clone.srv->bound_firestore_port, "POST", WC_DOCS ":runQuery", auth, query, 401, "UNAUTHENTICATED");
  char old_token[65], rotated[65];
  wc_ctl(&srv, clone.srv, "POST", "/v1/sessions/default/snapshots", "{\"name\":\"start\"}", 200, "start");
  memcpy(old_token, clone.srv->assertion_token, sizeof(old_token));
  snprintf(auth, sizeof(auth), WC_OWNER "x-fireemu-assertion-token: %s\r\n", old_token);
  const char *restore = "/v1/sessions/default/snapshots/start:restore";
  wc_ctl(&srv, clone.srv, "POST", restore, "{\"rotateAssertionToken\":false}", 200, "restored");
  CHECK(!strcmp(old_token, clone.srv->assertion_token) && !strstr(g_wc_resp, "assertionToken"));
  wc_send(&srv, clone.srv->bound_firestore_port, "POST", WC_DOCS ":runQuery", auth, query, 200, "readTime");
  /* A non-listening descriptor makes the old worker connection drain fail deterministically. */
  int listener = clone.srv->worker_firestore_listen_fd;
  CHECK(listener >= 0);
  clone.srv->worker_firestore_listen_fd = fileno(stderr);
  wc_ctl(&srv, clone.srv, "POST", restore, "{\"rotateAssertionToken\":true,\"waitForFunctions\":false}", 503, "failed to restart");
  clone.srv->worker_firestore_listen_fd = listener;
  CHECK(!strstr(g_wc_resp, "assertionToken") && !strcmp(old_token, clone.srv->assertion_token));
  CHECK(clone.srv->assertion_generation == 0U);
  wc_send(&srv, clone.srv->bound_firestore_port, "POST", WC_DOCS ":runQuery", auth, query, 200, "readTime");
  /* Both Listen streams receive initial headers before the new worker sends hello. */
  char startup[96];
  snprintf(startup, sizeof(startup), "%u %s", (unsigned)clone.srv->bound_firestore_port, old_token);
  m7_write_text_file(dir, "wait", startup);
  wc_text(wc_ctl(&srv, clone.srv, "POST", restore, "{\"rotateAssertionToken\":true}", 200, "restored"),
          "assertionToken", rotated, sizeof(rotated));
  CHECK(strcasestr(g_wc_resp, "Cache-Control: no-store\r\n"));
  CHECK(strcmp(rotated, old_token) && !strcmp(rotated, clone.srv->assertion_token));
  CHECK(clone.srv->assertion_generation == 1U && srv.assertion_generation == 0U);
  unsigned listening = 0U;
  for (size_t i = 0; i < clone.srv->max_conns; ++i) {
    femu_conn_t *conn = &clone.srv->conns[i];
    for (size_t j = 0; conn->active && j < conn->h2_stream_slots; ++j) {
      femu_h2_stream_t *st = &conn->h2_streams[j];
      if (!st->active || !st->bidi_is_listen) continue;
      CHECK(!st->assertion_firestore && !st->bidi_abort_due && !st->bidi_close_after_data);
      ++listening;
    }
  }
  CHECK(listening == 1U);
  wc_send(&srv, clone.srv->bound_firestore_port, "POST", WC_DOCS ":runQuery", auth, query, 401, "UNAUTHENTICATED");
  CHECK(!clone.srv->services.missing_reports && !clone.srv->services.rejected_missing_indexes);
  wc_delete(&srv, &clone);
  wi_stop(&srv, dir);
}

#define ASSERT_CHANNEL "/google.firestore.v1.Firestore/Listen/channel"
#define ASSERT_DB "projects/demo-test/databases/(default)"
#define ASSERT_OPEN ASSERT_CHANNEL "?database=" ASSERT_DB "&VER=8&RID=1"

static FEMU_TEST_NOINLINE void test_fs_assertion_channel(void) {
  static femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  femu_profile_t profile;
  femu_profile_init(&profile);
  femu_profile_set(&profile, FEMU_PROFILE_STRICT);
  profile.firestore_assertion_port = true;
  cfg.profile = &profile;
  CHECK(femu_server_init(&srv, &cfg));
  const char form[] = "count=1&ofs=0&req0___data__={\"database\":\"" ASSERT_DB "\",\"addTarget\":{"
                      "\"query\":{\"parent\":\"" ASSERT_DB "/documents\",\"structuredQuery\":" SF3_TWO_ORDERS "},\"targetId\":2}}";
  char header[160], query[384], body[1024], path[256], sid[40];
  snprintf(header, sizeof(header), WC_OWNER "x-fireemu-assertion-token: %s\r\n", srv.assertion_token);
  snprintf(query, sizeof(query), ASSERT_OPEN "&$httpHeaders=x-fireemu-assertion-token%%3A%s%%0D%%0A", srv.assertion_token);
  snprintf(body, sizeof(body), "headers=X-Fireemu-Assertion-Token%%3A+%s&%s", srv.assertion_token, form);
  uint16_t main_port = srv.bound_firestore_port, port = srv.assert_bound_firestore_port;
  wc_send(&srv, main_port, "POST", query, WC_OWNER, body, 401, "UNAUTHENTICATED");
  wc_send(&srv, main_port, "POST", query, header, form, 401, "UNAUTHENTICATED");
  wc_send(&srv, main_port, "POST", ASSERT_OPEN "&$httpHeaders=x-fireemu-assertion-token%3A", WC_OWNER, form, 401, "UNAUTHENTICATED");
  wc_send(&srv, main_port, "POST", ASSERT_OPEN, WC_OWNER, "headers=x-fireemu-assertion-token%3Abad&headers=&count=0", 401, "UNAUTHENTICATED");
  char first_sid[40];
  for (unsigned i = 0; i < 5; ++i) {
    uint16_t current = i == 0 ? port : main_port;
    bool normal = i == 4;
    const char *headers = i == 0 || normal ? WC_OWNER : header;
    wc_send(&srv, current, "POST", i == 1 ? query : ASSERT_OPEN, i == 3 ? header : WC_OWNER, i == 2 ? body : form, 200, NULL);
    const char *session = strcasestr(g_wc_resp, "X-HTTP-Session-Id: ");
    CHECK(session && sscanf(session, "X-HTTP-Session-Id: %39s", sid) == 1);
    if (!i) strcpy(first_sid, sid);
    if (normal) {
      snprintf(path, sizeof(path), ASSERT_CHANNEL "?SID=%s&RID=2&AID=0", sid);
      fswc_live_post(&srv, path, FEMU_WC_MAX_FORM_BYTES_STRICT + 1U, g_wc_resp, sizeof(g_wc_resp));
      CHECK(fswc_live_status(g_wc_resp) == 400U);
    }
    snprintf(path, sizeof(path), ASSERT_CHANNEL "?SID=%s&TYPE=terminate", sid);
    wc_send(&srv, normal ? port : main_port, "POST", path, WC_OWNER, "count=0", 400, NULL);
    snprintf(path, sizeof(path), ASSERT_CHANNEL "?SID=%s&RID=rpc&AID=0&CI=1&TYPE=xmlhttp", sid);
    wc_send(&srv, normal ? port : main_port, "GET", path, WC_OWNER, NULL, 400, NULL);
    wc_send(&srv, current, "GET", path, headers, NULL, 200, normal ? "requires an index" : "CURRENT");
    if (!normal) CHECK(!srv.services.missing_reports && !srv.services.rejected_missing_indexes);
  }
  CHECK(srv.services.missing_reports && srv.services.rejected_missing_indexes == 1U);
  wc_send(&srv, main_port, "PATCH", WC_DOCS "/items/a", WC_OWNER,
          "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"integerValue\":\"2\"}}}", 200, "items/a");
  CHECK(srv.services.rejected_missing_indexes == 1U);
  snprintf(path, sizeof(path), ASSERT_CHANNEL "?SID=%s&RID=rpc&AID=0&CI=1&TYPE=xmlhttp", first_sid);
  wc_send(&srv, port, "GET", path, WC_OWNER, NULL, 200, "documentChange");
  femu_server_destroy(&srv);
}

/* Interleave HEADERS before DATA so the ordinary request is in flight while
 * the assertion query runs. All replies share a single h2c connection. */
static FEMU_TEST_NOINLINE void test_fs_assertion_h2(void) {
  static femu_server_t srv;
  femu_server_config_t cfg;
  s3_config(&cfg, false, false);
  femu_profile_t profile;
  femu_profile_init(&profile);
  femu_profile_set(&profile, FEMU_PROFILE_STRICT);
  profile.firestore_assertion_port = true;
  cfg.profile = &profile;
  CHECK(femu_server_init(&srv, &cfg));
  uint8_t wire[16384], pb[768], sq[512], target[1024], listen[1280], concat[16384];
  static fws_rx_t rx;
  for (unsigned i = 0; i < 3; ++i) {
    int list_fd = ds_connect(false, i == 1U ? srv.bound_firestore_port : srv.assert_bound_firestore_port);
    CHECK(list_fd >= 0);
    srv.services.profile.production_exact = i == 2U;
    size_t start = si_h2_preface(wire);
    size_t len = si_h2_call(wire + start, 1U, "/google.firestore.v1.Firestore/ListDocuments", true, "application/grpc", "Bearer owner", false);
    if (i == 1U) len += ms_hp_new(wire + start + len, "x-fireemu-assertion-token", srv.assertion_token);
    femu_h2_write_frame_header(wire + start, (uint32_t)(len - 9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 1U);
    m7_send_all(&srv, list_fd, (const char *)wire, start + len);
    size_t bytes = fsc_pb_str(pb, 0U, 1U, ASSERT_DB "/documents");
    bytes = fsc_pb_str(pb, bytes, 2U, "items");
    bytes = fsc_pb_str(pb, bytes, 6U, i == 2U ? "a asc,b desc" : "__name__ desc");
    m5_h2_send_grpc_msg(list_fd, &srv, 1U, pb, bytes, true);
    memset(&rx, 0, sizeof(rx));
    fws_pump(&srv, list_fd, &rx, 1U, 0U, 1000);
    bool ended;
    int status;
    size_t offsets[8][2];
    CHECK(fws_msgs(&rx, 1U, concat, sizeof(concat), offsets, 8, &ended, &status) == 1U && ended && status == 0);
    CHECK(!srv.services.missing_reports && !srv.services.rejected_missing_indexes);
    close(list_fd);
  }
  srv.services.profile.production_exact = false;
  int fd = ds_connect(false, srv.bound_firestore_port);
  CHECK(fd >= 0);
  size_t pn = fsc_pb_str(pb, 0U, 1U, ASSERT_DB "/documents");
  pn = fsc_pb_bytes(pb, pn, 2U, sq, sf3_pb_query(sq,"g",1U,"n"));
  size_t tn = fsc_pb_bytes(target, 0U, 2U, pb, pn);
  tn += m5_pb_varint_field(target + tn, 5U, 2U);
  size_t ln = fsc_pb_str(listen, 0U, 1U, ASSERT_DB);
  ln = fsc_pb_bytes(listen, ln, 2U, target, tn);
  size_t n = si_h2_preface(wire);
  memset(&rx, 0, sizeof(rx));
  const char *rpc[] = {"RunQuery","RunQuery","Commit","Write","RunQuery","RunQuery","Listen","RunQuery","RunQuery"};
  const int expected[] = {0,9,9,9,16,16,-1,9,9};
  for (size_t i = 0; i < 9; ++i) {
    char path[96];
    snprintf(path, sizeof(path), "/google.firestore.v1.Firestore/%s", rpc[i]);
    uint32_t sid = 1U + (uint32_t)i * 2U;
    size_t start = n;
    n += si_h2_call(wire+n, sid, path, true, "application/grpc", "Bearer owner", false);
    if (i != 1) n += ms_hp_new(wire+n, "x-fireemu-assertion-token", i == 4 ? "" : srv.assertion_token);
    if (i == 5) n += ms_hp_new(wire+n, "x-fireemu-assertion-token", srv.assertion_token);
    femu_h2_write_frame_header(wire+start, (uint32_t)(n-start-9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, sid);
  }
  m7_send_all(&srv, fd, (const char *)wire, n);
  for (size_t i = 0; i < 9; ++i) {
    uint32_t sid = 1U + (uint32_t)i * 2U;
    if (i == 3) {
      uint64_t before = srv.services.strict_divergences.assertion_port_write;
      size_t size = fsc_pb_str(wire, 0U, 1U, ASSERT_DB);
      m5_h2_send_grpc_msg(fd, &srv, sid, wire, size, false);
      fws_pump(&srv, fd, &rx, sid, 1U, 1000);
      bool done;
      int code;
      size_t parts[1][2];
      CHECK(fws_msgs(&rx, sid, concat, sizeof(concat), parts, 1, &done, &code) == 1U && !done);
      CHECK(srv.services.strict_divergences.assertion_port_write == before);
      const uint8_t write[] = {26, 0};
      m5_h2_send_grpc_msg(fd, &srv, sid, write, sizeof(write), false);
      fws_pump(&srv, fd, &rx, sid, 0U, 1000);
      CHECK(srv.services.strict_divergences.assertion_port_write == before + 1U);
    }
    if (i < 2 || i >= 6) {
      size_t len = i == 6 ? ln : i >= 7 ? fsc_pb_str(pb, pn, i == 7 ? 6U : 10U, "") : pn;
      m5_h2_send_grpc_msg(fd, &srv, sid, i == 6 ? listen : pb, len, i != 6);
    }
    fws_pump(&srv, fd, &rx, sid, i == 6 ? 2U : 0U, 1000);
    bool ended;
    int status;
    size_t offsets[8][2];
    size_t count = fws_msgs(&rx, sid, concat, sizeof(concat), offsets, 8, &ended, &status);
    CHECK(status == expected[i] && ended == (i != 6));
    if (i == 6) CHECK(count >= 2);
    CHECK(srv.services.rejected_missing_indexes == (i == 0 ? 0U : 1U));
  }
  const char json[] = "{\"structuredQuery\":" SF3_TWO_ORDERS "}";
  n = si_h2_call(wire, 19U, WC_DOCS ":runQuery", true, "application/json", "Bearer owner", false);
  n += ms_hp_new(wire+n, "x-fireemu-assertion-token", srv.assertion_token);
  femu_h2_write_frame_header(wire, (uint32_t)(n-9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, 19U);
  n += si_h2_call(wire+n, 21U, WC_DOCS ":runQuery", true, "application/json", "Bearer owner", false);
  for (uint32_t sid = 19U; sid <= 21U; sid += 2U) {
    femu_h2_write_frame_header(wire+n, sizeof(json)-1U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
    n += 9U;
    memcpy(wire+n, json, sizeof(json)-1U);
    n += sizeof(json)-1U;
  }
  m7_send_all(&srv, fd, (const char *)wire, n);
  fws_pump(&srv, fd, &rx, 21U, 0U, 1000);
  CHECK(memmem(rx.raw, rx.len, "readTime", 8U) && memmem(rx.raw, rx.len, "requires an index", 17U));
  CHECK(srv.services.rejected_missing_indexes == 2U && !srv.services.assertion_firestore);

  /* The assertion success marker follows the socket drain, so a queued payload can still be cancelled. */
  ms_h2_rest_stream_t response;
  fws_pump(&srv, fd, &rx, 19U, 0U, 1000);
  ms_h2_collect_rest_stream(rx.raw, rx.len, 19U, &response);
  CHECK(response.ended && !response.rst && response.data_frames == 2U && ms_has(response.data, response.data_len, "readTime"));

  /* The duplicate on stream 27 acts as a barrier for the two valid HEADERS.
   * Simulate the generation change before those streams submit DATA. */
  n = 0U;
  for (uint32_t sid = 23U; sid <= 27U; sid += 2U) {
    size_t start = n;
    bool grpc = sid == 23U;
    n += si_h2_call(wire+n, sid, grpc ? "/google.firestore.v1.Firestore/RunQuery" : WC_DOCS ":runQuery",
                    true, grpc ? "application/grpc" : "application/json", "Bearer owner", false);
    n += ms_hp_new(wire+n, "x-fireemu-assertion-token", srv.assertion_token);
    if (sid == 27U) n += ms_hp_new(wire+n, "x-fireemu-assertion-token", srv.assertion_token);
    femu_h2_write_frame_header(wire+start, (uint32_t)(n-start-9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, sid);
  }
  m7_send_all(&srv, fd, (const char *)wire, n);
  fws_pump(&srv, fd, &rx, 27U, 0U, 1000);
  CHECK(memmem(rx.raw, rx.len, "UNAUTHENTICATED", 15U));
  ++srv.assertion_generation;
  m5_h2_send_grpc_msg(fd, &srv, 23U, pb, pn, true);
  fws_pump(&srv, fd, &rx, 23U, 0U, 1000);
  bool ended;
  int status;
  size_t offsets[8][2];
  CHECK(!fws_msgs(&rx, 23U, concat, sizeof(concat), offsets, 8, &ended, &status) && ended && status == 16);
  size_t before = rx.len;
  femu_h2_write_frame_header(wire, sizeof(json)-1U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 25U);
  memcpy(wire+9U, json, sizeof(json)-1U);
  m7_send_all(&srv, fd, (const char *)wire, 9U+sizeof(json)-1U);
  fws_pump(&srv, fd, &rx, 25U, 0U, 1000);
  CHECK(memmem(rx.raw+before, rx.len-before, "UNAUTHENTICATED", 15U));
  CHECK(srv.services.rejected_missing_indexes == 2U);
  close(fd);

  /* Half-close the input before the server drains the assertion payload. */
  fd = ds_connect(false, srv.assert_bound_firestore_port);
  CHECK(fd >= 0);
  n = si_h2_preface(wire);
  n += si_h2_call(wire+n, 1U, WC_DOCS ":runQuery", true, "application/json", "Bearer owner", false);
  femu_h2_write_frame_header(wire+n, sizeof(json)-1U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
  memcpy(wire+n+9U, json, sizeof(json)-1U);
  n += 9U+sizeof(json)-1U;
  /* Fill one reactor read with an ignored extension frame so the next read sees EOF before writes. */
  femu_h2_write_frame_header(wire+n, (uint32_t)(sizeof(wire)-n-9U), 0xffU, 0U, 0U);
  memset(wire+n+9U, 0, sizeof(wire)-n-9U);
  m7_send_all(&srv, fd, (const char *)wire, sizeof(wire));
  CHECK(shutdown(fd, SHUT_WR) == 0);
  memset(&rx, 0, sizeof(rx));
  fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
  ms_h2_collect_rest_stream(rx.raw, rx.len, 1U, &response);
  CHECK(response.ended && !response.rst && ms_has(response.data, response.data_len, "readTime"));
  close(fd);

  /* A rejected HEAD has no DATA. A POST can still send its body while the 401 waits for credit. */
  const uint32_t window[] = {4U, 0U};
  n = 0U;
  for (uint32_t sid = 1U; sid <= 3U; sid += 2U) {
    size_t start = n;
    n += ms_h2_rest_req(wire+n, sid, sid == 1U ? "HEAD" : "POST", WC_DOCS ":runQuery", "Bearer owner",
                        "application/json", "http://localhost:3000", NULL, NULL, 0U);
    n += ms_hp_new(wire+n, "x-fireemu-assertion-token", "wrong");
    femu_h2_write_frame_header(wire+start, (uint32_t)(n-start-9U), FEMU_H2_FRAME_HEADERS,
                               FEMU_H2_FLAG_END_HEADERS | (sid == 1U ? FEMU_H2_FLAG_END_STREAM : 0U), sid);
  }
  femu_h2_write_frame_header(wire+n, 2U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 3U);
  memcpy(wire+n+9U, "{}", 2U);
  n += 11U;
  femu_h2_write_frame_header(wire+n, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, 3U);
  memcpy(wire+n+9U, "\x00\x00\xff\xff", 4U);
  rx.len = ms_h2_session(&srv, window, 1U, wire, n+13U, rx.raw, sizeof(rx.raw));
  for (uint32_t sid = 1U; sid <= 3U; sid += 2U) {
    ms_h2_collect_rest_stream(rx.raw, rx.len, sid, &response);
    CHECK(response.ended && !response.rst && ms_has(response.hdr, response.hdr_len, "401"));
    CHECK(ms_has(response.hdr, response.hdr_len, "application/json") && ms_has(response.hdr, response.hdr_len, "http://localhost:3000"));
    CHECK(sid == 1U ? !response.data_frames : ms_has(response.data, response.data_len, "UNAUTHENTICATED"));
  }

  /* Hold one assertion and one ordinary response behind a zero stream window.
   * The dedicated port has no token in productionExact, so leave its DATA pending. */
  for (unsigned exact = 0U; exact < 2U; ++exact) {
    srv.services.profile.production_exact = exact != 0U;
    wc_world_t clone = wc_create(&srv, "{}");
    wc_ctl(&srv, clone.srv, "POST", "/v1/sessions/default/snapshots", "{\"name\":\"start\"}", 200, "start");
    fd = ds_connect(false, exact ? clone.srv->assert_bound_firestore_port : clone.srv->bound_firestore_port);
    CHECK(fd >= 0);
    memset(&rx, 0, sizeof(rx));
    n = si_h2_preface(wire);
    if (!exact) {
      femu_h2_write_frame_header(wire + n, 6U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
      memcpy(wire + n + 9U, "\x00\x04\x00\x00\x00\x00", 6U);
      n += 15U;
    }
    for (uint32_t sid = 1U; sid <= (exact ? 1U : 3U); sid += 2U) {
      size_t start = n;
      n += si_h2_call(wire+n, sid, WC_DOCS ":runQuery", true, "application/json", "Bearer owner", false);
      if (!exact && sid == 1U) n += ms_hp_new(wire+n, "x-fireemu-assertion-token", clone.srv->assertion_token);
      femu_h2_write_frame_header(wire+start, (uint32_t)(n-start-9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, sid);
      if (!exact) {
        const char *simple = "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}";
        femu_h2_write_frame_header(wire+n, (uint32_t)strlen(simple), FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
        n += 9U;
        memcpy(wire+n, simple, strlen(simple));
        n += strlen(simple);
      }
    }
    m7_send_all(&srv, fd, (const char *)wire, n);
    size_t ready = 0U;
    for (unsigned spin = 0; spin < 200U && ready < (exact ? 1U : 2U); ++spin) {
      (void)femu_server_step(&srv, 1);
      ready = 0U;
      for (size_t i = 0; i < clone.srv->max_conns; ++i) {
        femu_conn_t *conn = &clone.srv->conns[i];
        for (size_t j = 0; conn->active && j < conn->h2_stream_slots; ++j) {
          femu_h2_stream_t *st = &conn->h2_streams[j];
          if (!st->active || !st->headers_done) continue;
          CHECK(st->assertion_firestore == (st->sid == 1U));
          if (exact || (st->resp_waiting_window && !st->peer_window && st->resp_wire_len)) ++ready;
        }
      }
    }
    CHECK(ready == (exact ? 1U : 2U));
    wc_ctl(&srv, clone.srv, "POST", "/v1/sessions/default/snapshots/start:restore", "{\"rotateAssertionToken\":true}", 200, "restored");
    if (exact) {
      CHECK(!strstr(g_wc_resp, "assertionToken"));
      femu_h2_write_frame_header(wire, sizeof(json)-1U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, 1U);
      memcpy(wire+9U, json, sizeof(json)-1U);
      m7_send_all(&srv, fd, (const char *)wire, 9U+sizeof(json)-1U);
      fws_pump(&srv, fd, &rx, 1U, 0U, 1000);
      CHECK(memmem(rx.raw, rx.len, "UNAUTHENTICATED", 15U));
    } else {
      n = 0U;
      for (uint32_t sid = 1U; sid <= 3U; sid += 2U) {
        femu_h2_write_frame_header(wire+n, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, sid);
        memcpy(wire+n+9U, "\x00\x00\xff\xff", 4U);
        n += 13U;
      }
      m7_send_all(&srv, fd, (const char *)wire, n);
      fws_pump(&srv, fd, &rx, 3U, 0U, 1000);
      ms_h2_collect_rest_stream(rx.raw, rx.len, 1U, &response);
      CHECK(response.rst && response.rst_code == FEMU_H2_CANCEL && !response.ended && !response.data_frames);
      ms_h2_collect_rest_stream(rx.raw, rx.len, 3U, &response);
      CHECK(!response.rst && response.ended && ms_has(response.data, response.data_len, "readTime"));
    }
    CHECK(clone.srv->assertion_generation == 1U);
    close(fd);
    wc_delete(&srv, &clone);
  }
  femu_server_destroy(&srv);
}
