/* Compatibility regressions for the Firestore data plane under the strict profile (limits, production wording, ruleset and database existence).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE and in
   test/suites/44-strict-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FIRESTORE(X) \
  X(test_strict_firestore_refuse_without_ruleset) \
  X(test_strict_firestore_end_user_transactions) \
  X(test_strict_firestore_implicit_database) \
  X(test_strict_firestore_contention_wait) \
  X(test_strict_firestore_lone_surrogates) \
  X(test_strict_firestore_non_document_access) \
  X(test_strict_firestore_read_only_commit_refused)

/* One services instance under `kind` (productionExact off) with an empty store, for one test. */
typedef struct {
  femu_cow_btree_t tree;
  femu_services_t svc;
  femu_arena_t arena;
  femu_i128_t now;
} sf_ctx_t;

static void sf_open(sf_ctx_t *c, femu_profile_kind_t kind) {
  femu_btree_init(&c->tree);
  CHECK(femu_services_init(&c->svc, &c->tree));
  femu_profile_set(&c->svc.profile, kind);
  femu_profile_set_production_exact(&c->svc.profile, false);
  CHECK(femu_arena_init(&c->arena, 262144U));
  c->now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
}

static void sf_close(sf_ctx_t *c) {
  femu_arena_destroy(&c->arena);
  femu_services_destroy(&c->svc);
  femu_btree_destroy(&c->tree);
}

static void sf_allow_all(sf_ctx_t *c) {
  CHECK(femu_services_set_rules(&c->svc,
                                femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                     "/databases/{db}/documents/{p=**} { allow read, write: if true; } }"),
                                NULL, NULL) == FEMU_CEL_OK);
}

/* An unsigned emulator ID token of `uid` for project p1 (the shape the official emulators mint). */
static const char *sf_user(sf_ctx_t *c, const char *uid) {
  char claims[256];
  snprintf(claims, sizeof(claims), "{\"aud\":\"p1\",\"sub\":\"%s\",\"user_id\":\"%s\"}", uid, uid);
  return it_unsigned(&c->arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", claims);
}

static uint32_t sf_grpc(sf_ctx_t *c, const char *rpc, const char *authorization, const uint8_t *pb, size_t pb_len,
                        const char **out_msg) {
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  uint32_t st = fsc_grpc(&c->svc, &c->arena, c->now, rpc, authorization, pb, pb_len, out_msg, &framed, &framed_len, NULL);
  free(framed);
  return st;
}

/* `GetDocument` of `name`. */
static uint32_t sf_grpc_get(sf_ctx_t *c, const char *authorization, const char *name, const char **out_msg) {
  uint8_t pb[512];
  size_t n = fsc_pb_str(pb, 0U, 1U, name);
  return sf_grpc(c, "GetDocument", authorization, pb, n, out_msg);
}

/* Reference `rules.rs` `without_ruleset` and `require_owner`: production refuses every end-user request to a database
 * that has no ruleset with its usual denial (strict); the official emulator allows it (emulator). The owner is never
 * judged. */
static FEMU_TEST_NOINLINE void test_strict_firestore_refuse_without_ruleset(void) {
  static const char kDenied[] = "{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":"
                                "\"Missing or insufficient permissions.\"}}";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner",
                  "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
    const char *user = sf_user(&c, "alice");
    const char *bearers[] = {NULL, user};
    for (size_t b = 0U; b < 2U; b++) {
      uint16_t want = strict ? 403U : 200U;
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/a", "", bearers[b], NULL, &rb) == want);
      if (strict) CHECK(fsc_is(rb, kDenied));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/b", "", bearers[b],
                    "{\"fields\":{\"n\":{\"integerValue\":\"2\"}}}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", bearers[b],
                    "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/c/d\",\"fields\":{}}}]}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", bearers[b],
                    "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/c/b", "", bearers[b], NULL, &rb) == want);
      /* Methods with no rule of their own are the owner's once requests are refused without a ruleset. */
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":listCollectionIds", "", bearers[b], "{}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchWrite", "", bearers[b],
                    "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/c/e\",\"fields\":{}}}]}", &rb) == want);
      char authz[700];
      snprintf(authz, sizeof(authz), "Bearer %s", user);
      const char *msg = NULL;
      CHECK(sf_grpc_get(&c, b == 0U ? "" : authz, FSC_NAME "/c/a", &msg) == (strict ? 7U : 0U));
      if (strict) CHECK(msg != NULL && strcmp(msg, "Missing or insufficient permissions.") == 0);
    }
    /* The owner is not an end user. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/a", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":listCollectionIds", "", "owner", "{}", &rb) == 200U);
    const char *msg = NULL;
    CHECK(sf_grpc_get(&c, "Bearer owner", FSC_NAME "/c/a", &msg) == 0U);
    /* A loaded ruleset decides from then on, for anyone. */
    sf_allow_all(&c);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/a", "", NULL, NULL, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/c/a", "", user, NULL, &rb) == 200U);
    CHECK(sf_grpc_get(&c, "", FSC_NAME "/c/a", &msg) == 0U);
    sf_close(&c);
  }
}

/* Reference `rules.rs` `check_new_transaction`: production refuses an end user, signed in or not, a read-write
 * transaction with its usual denial whatever the rules say, and opens a read-only one (strict); the official emulator
 * opens both (emulator). A read's `newTransaction` is judged the same way. */
static FEMU_TEST_NOINLINE void test_strict_firestore_end_user_transactions(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf_allow_all(&c);
    femu_slice_t rb;
    uint16_t want = strict ? 403U : 200U;
    const char *user = sf_user(&c, "alice");
    const char *bearers[] = {NULL, user};
    for (size_t b = 0U; b < 2U; b++) {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", bearers[b], "{}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", bearers[b], "", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", bearers[b],
                    "{\"options\":{\"readWrite\":{}}}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", bearers[b],
                    "{\"options\":{\"readOnly\":{}}}", &rb) == 200U);
      CHECK(fsc_has(rb, "\"transaction\""));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", bearers[b],
                    "{\"documents\":[\"" FSC_NAME "/c/a\"],\"newTransaction\":{}}", &rb) == want);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", bearers[b],
                    "{\"documents\":[\"" FSC_NAME "/c/a\"],\"newTransaction\":{\"readOnly\":{}}}", &rb) == 200U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", bearers[b],
                    "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]},\"newTransaction\":{\"readWrite\":{}}}",
                    &rb) == want);
      /* gRPC `BeginTransaction` (`1: database`, `2: options`; `options.read_only` is field 2). */
      uint8_t pb[256];
      size_t n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/(default)");
      char authz[700];
      snprintf(authz, sizeof(authz), "Bearer %s", user);
      const char *msg = NULL;
      CHECK(sf_grpc(&c, "BeginTransaction", b == 0U ? "" : authz, pb, n, &msg) == (strict ? 7U : 0U));
      if (strict) CHECK(msg != NULL && strcmp(msg, "Missing or insufficient permissions.") == 0);
      static const uint8_t kReadOnly[] = {0x12U, 0x00U};
      static const uint8_t kOptionsReadOnly[] = {0x12U, 0x02U, 0x12U, 0x00U};
      (void)kReadOnly;
      memcpy(pb + n, kOptionsReadOnly, sizeof(kOptionsReadOnly));
      CHECK(sf_grpc(&c, "BeginTransaction", b == 0U ? "" : authz, pb, n + sizeof(kOptionsReadOnly), &msg) == 0U);
    }
    /* The owner opens either. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner", "{}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner",
                  "{\"documents\":[\"" FSC_NAME "/c/a\"],\"newTransaction\":{}}", &rb) == 200U);
    sf_close(&c);
  }
}

/* Reference `local.rs` `open_database`: a database exists without anything having created it only when it is
 * `(default)` or the configuration declares it; under strict every other one is production's NOT_FOUND until a create
 * path brings it into being. The emulator profile materializes any database on first touch. */
static FEMU_TEST_NOINLINE void test_strict_firestore_implicit_database(void) {
  static const char kMissing[] =
      "The database named-db does not exist for project p1 Please visit "
      "https://console.cloud.google.com/datastore/setup?project=p1 to add a Cloud Datastore or Cloud Firestore "
      "database. ";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    const char *named = "/v1/projects/p1/databases/named-db/documents";
    char path[256];
    snprintf(path, sizeof(path), "%s/c/a", named);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) ==
          (strict ? 404U : 200U));
    if (strict) {
      CHECK(fsc_has(rb, "\"NOT_FOUND\"") && fsc_has(rb, kMissing));
      CHECK(c.tree.entry_count == 0U);
    }
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", "owner", NULL, &rb) == (strict ? 404U : 200U));
    if (strict) CHECK(fsc_has(rb, kMissing));
    snprintf(path, sizeof(path), "%s:runQuery", named);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", path, "", "owner",
                  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}", &rb) == (strict ? 404U : 200U));
    if (strict) CHECK(rb.len > 0U && rb.ptr[0] == '[' && fsc_has(rb, kMissing));
    const char *msg = NULL;
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/named-db/documents/c/a", &msg) == (strict ? 5U : 0U));
    if (strict) CHECK(msg != NULL && strcmp(msg, kMissing) == 0);
    uint8_t pb[256];
    size_t n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/named-db");
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", pb, n, &msg) == (strict ? 5U : 0U));
    /* `(default)` always exists. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", FSC_NAME "/c/a", &msg) == 0U);
    /* A database that has been declared (the configuration, or a create path) is served under either profile. */
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("named-db")));
    snprintf(path, sizeof(path), "%s/c/b", named);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/named-db/documents/c/b", &msg) == 0U);
    /* Another undeclared id is still refused. */
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/other-db/documents/c/a", &msg) == 5U);
    CHECK(msg != NULL && (strncmp(msg, "The database other-db does not exist for project p1 ", 52U) == 0) == (strict != 0));
    /* Declarations are ids: an invalid one is refused, and the table is bounded. */
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("Bad_Id")));
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("")));
    sf_close(&c);
  }
}

/* `fsw_send` as the owner. */
static int sf_owner_send(femu_server_t *srv, uint16_t port, const char *method, const char *path, const char *body) {
  char req[2048];
  int n = snprintf(req, sizeof(req),
                   "%s %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   method, path, strlen(body), body);
  int fd = m7_connect_loopback(port);
  m7_send_all(srv, fd, req, (size_t)n);
  return fd;
}

static void sf_owner_http(femu_server_t *srv, uint16_t port, const char *method, const char *path, const char *body,
                          uint8_t *resp, size_t cap) {
  int fd = sf_owner_send(srv, port, method, path, body);
  (void)fsw_poll(srv, fd, resp, cap, 2000);
  close(fd);
  (void)femu_server_step(srv, 0);
}

static femu_i128_t sf_monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return femu_i128_from_sec_nanos((int64_t)ts.tv_sec, (uint32_t)ts.tv_nsec);
}

/* Reference `daemon.rs` `contention_for` and `local.rs` (the virtual-clock deadline): a write held behind another
 * transaction's locks waits 20 s under strict, counted on the virtual clock as well as the wall clock, so a test that
 * moves the clock past it gets production's ABORTED at once; the emulator profile waits 15 s of wall time whatever
 * the virtual clock does. */
static FEMU_TEST_NOINLINE void test_strict_firestore_contention_wait(void) {
  for (int strict = 0; strict <= 1; strict++) {
    femu_profile_t prof;
    femu_profile_init(&prof);
    femu_profile_set(&prof, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_profile_set_production_exact(&prof, false);
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-txw";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    cfg.profile = &prof;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));
    CHECK(srv.tx_contention_wait_ms == (strict ? 20000U : 15000U));
    const uint16_t fport = srv.bound_firestore_port;
    uint8_t resp[8192];
    char tok[128], body[512];
    sf_owner_http(&srv, fport, "PATCH", FSW_DOCS "/tx/counter", "{\"fields\":{\"v\":{\"integerValue\":\"0\"}}}", resp,
                  sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL);
    /* The owner's transaction reads the document, so it holds its lock. */
    sf_owner_http(&srv, fport, "POST", FSW_DOCS ":beginTransaction", "{}", resp, sizeof(resp));
    const char *rb = strstr((const char *)resp, "\r\n\r\n");
    CHECK(rb != NULL && fsc_json_str(femu_slice_from_cstr(rb + 4), "transaction", tok, sizeof(tok)));
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"documents\":[\"" FSW_NAME "/tx/counter\"]}", tok);
    sf_owner_http(&srv, fport, "POST", FSW_DOCS ":batchGet", body, resp, sizeof(resp));
    CHECK(strstr((const char *)resp, "200 OK") != NULL);

    int held = sf_owner_send(&srv, fport, "PATCH", FSW_DOCS "/tx/counter", "{\"fields\":{\"v\":{\"integerValue\":\"7\"}}}");
    CHECK(fsw_poll(&srv, held, resp, sizeof(resp), 150) == 0U);
    CHECK(fsw_held_count(&srv) == 1U);
    /* Short of the wait on the virtual clock, the write is still held. */
    CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(19LL, 999000000U), sf_monotonic_ns()) ==
          FEMU_CLOCK_OK);
    CHECK(fsw_poll(&srv, held, resp, sizeof(resp), 100) == 0U);
    CHECK(fsw_held_count(&srv) == 1U);
    /* The virtual clock reaches the wait: strict answers ABORTED now; the emulator profile keeps waiting. */
    CHECK(femu_vclock_advance(&srv.clock, femu_i128_from_sec_nanos(0LL, 1000000U), sf_monotonic_ns()) == FEMU_CLOCK_OK);
    size_t got = fsw_poll(&srv, held, resp, sizeof(resp), strict ? 2000 : 200);
    if (strict) {
      CHECK(got > 0U && strstr((const char *)resp, "409 Conflict") != NULL &&
            strstr((const char *)resp, "Too much contention on these documents. Please try again.") != NULL);
      CHECK(fsw_held_count(&srv) == 0U);
    } else {
      CHECK(got == 0U && fsw_held_count(&srv) == 1U);
    }
    /* The holder's rollback releases the lock; a write still held then goes through. */
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tok);
    sf_owner_http(&srv, fport, "POST", FSW_DOCS ":rollback", body, resp, sizeof(resp));
    if (!strict) {
      CHECK(fsw_poll(&srv, held, resp, sizeof(resp), 2000) > 0U && strstr((const char *)resp, "200 OK") != NULL);
    }
    close(held);
    for (int i = 0; i < 5; i++) (void)femu_server_step(&srv, 1);
    CHECK(fsw_held_count(&srv) == 0U && femu_services_tx_wait_count(&srv.services) == 0U);
    femu_server_destroy(&srv);
  }
}

/* Reference core-rules `ast.rs` `LoneSurrogates` and `eval.rs` `ill_formed_string_call`: under the strict profile a lone
 * surrogate escape is its own unit, not U+FFFD and not the half an index cuts from a pair (production answered false to
 * `"é🔥x"[1] == "\ud83d"`, `string-escape#esc-high`); a pattern holding one does not compile when it is evaluated
 * (`m-hi-lit`), and replace() or split() with one fails (`rep-hi`, `split-hi`), each failing only its own rule. The
 * emulator profile keeps U+FFFD for both. */
static FEMU_TEST_NOINLINE void test_strict_firestore_lone_surrogates(void) {
  /* Each case: its expression, and whether its rule allows under the emulator profile and under strict. */
  static const struct {
    const char *expr;
    bool emulator_allows;
    bool strict_allows;
  } kCases[] = {
      {"'\xC3\xA9\xF0\x9F\x94\xA5x'[1] == '\\ud83d'", true, false},
      {"'\\ud83d' == '\\ufffd'", true, false},
      {"'\\udd25' == '\\ufffd'", true, false},
      {"'\\ud83d' == '\\ud83d'", true, true},
      {"'\\ud83d' != '\\udd25'", false, true},
      {"'\\ud83d\\udd25' == '\xF0\x9F\x94\xA5'", true, true},
      {"'\\ud83d'.size() == 1", true, true},
      {"('a' + '\\ud83d' + 'b').size() == 3", true, true},
      {"'a\\ud83db'[1] == '\\ud83d'", true, true},
      {"'a\\ud83db'[1:3] == '\\ud83db'", true, true},
      {"'\\ud83d'.matches('\\ud83d')", true, false},
      {"'x'.matches('x|\\ud83d')", true, false},
      {"'x'.matches('x')", true, true},
      {"'a'.replace('a', '\\ud83d') == '\\ud83d'", true, false},
      {"'a'.replace('\\ud83d', 'b') == 'a'", true, false},
      {"'a\\ud83d'.replace('z', 'b').size() == 2", true, false},
      {"'a\\ud83d'.split(',').size() == 1", true, false},
      {"'a,b'.split('\\ud83d').size() == 1", true, false},
      {"'a,b'.split(',').size() == 2", true, true},
  };
  const size_t n = sizeof(kCases) / sizeof(kCases[0]);
  char rules[8192];
  size_t used = (size_t)snprintf(rules, sizeof(rules), "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents {");
  for (size_t i = 0U; i < n; i++) {
    used += (size_t)snprintf(rules + used, sizeof(rules) - used, " match /c%zu/{d} { allow get: if %s; }", i, kCases[i].expr);
    CHECK(used < sizeof(rules));
  }
  used += (size_t)snprintf(rules + used, sizeof(rules) - used, " } }");
  CHECK(used < sizeof(rules));
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    /* The ruleset compiles in both profiles: a pattern holding a lone surrogate fails only where it is evaluated. */
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    const char *user = sf_user(&c, "alice");
    for (size_t i = 0U; i < n; i++) {
      char path[96];
      snprintf(path, sizeof(path), FSC_DOCS "/c%zu/x", i);
      femu_slice_t rb;
      bool allows = strict ? kCases[i].strict_allows : kCases[i].emulator_allows;
      uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", user, NULL, &rb);
      if (got != (allows ? 404U : 403U)) fprintf(stderr, "lone surrogates: profile %d case %zu (%s) answered %u\n", strict, i, kCases[i].expr, got);
      CHECK(got == (allows ? 404U : 403U));
    }
    sf_close(&c);
  }
}

/* Reference core-rules `eval.rs` `read_document` and adapter-grpc `rules.rs` `document_segments` (FS-8): a get() or
 * exists() of a path that is no document of the request's database (a collection, another database, no `documents`
 * segment) fails its rule under strict, as production answered PERMISSION_DENIED for `exists`, `!exists` and
 * `get() == null` alike; a document path that holds nothing is a missing document. The emulator profile answers a
 * missing document for all of them. */
static FEMU_TEST_NOINLINE void test_strict_firestore_non_document_access(void) {
  static const struct {
    const char *expr;
    bool emulator_allows;
    bool strict_allows;
  } kCases[] = {
      {"exists(/databases/$(database)/documents/ctl/real)", true, true},
      {"!exists(/databases/$(database)/documents/ctl/absent)", true, true},
      {"get(/databases/$(database)/documents/ctl/absent) == null", true, true},
      {"exists(/databases/(default)/documents/ctl/real)", true, true},
      {"!exists(/databases/$(database)/documents/ctl)", true, false},
      {"get(/databases/$(database)/documents/ctl) == null", true, false},
      {"!exists(/databases/$(database)/documents/ctl/real/sub)", true, false},
      {"!exists(/databases/$(database)/documents)", true, false},
      {"!exists(/databases/other/documents/ctl/real)", true, false},
      {"get(/databases/other/documents/ctl/real) == null", true, false},
      {"!exists(/databases/$(database)/ctl/real)", true, false},
      {"!exists(/databases/$(database)/ctl/real/x/y)", true, false},
      {"!exists(/databases/$(database)/documents/ctl) || true", true, true},
      {"!existsAfter(/databases/$(database)/documents/ctl)", true, false},
  };
  const size_t n = sizeof(kCases) / sizeof(kCases[0]);
  char rules[8192];
  size_t used = (size_t)snprintf(rules, sizeof(rules),
                                 "rules_version = '2'; service cloud.firestore { match /databases/{database}/documents {");
  for (size_t i = 0U; i < n; i++) {
    used += (size_t)snprintf(rules + used, sizeof(rules) - used, " match /c%zu/{d} { allow get: if %s; }", i, kCases[i].expr);
    CHECK(used < sizeof(rules));
  }
  used += (size_t)snprintf(rules + used, sizeof(rules) - used, " } }");
  CHECK(used < sizeof(rules));
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/ctl/real", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    const char *user = sf_user(&c, "alice");
    for (size_t i = 0U; i < n; i++) {
      char path[96];
      snprintf(path, sizeof(path), FSC_DOCS "/c%zu/x", i);
      bool allows = strict ? kCases[i].strict_allows : kCases[i].emulator_allows;
      uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", user, NULL, &rb);
      if (got != (allows ? 404U : 403U)) fprintf(stderr, "non-document access: profile %d case %zu (%s) answered %u\n", strict, i, kCases[i].expr, got);
      CHECK(got == (allows ? 404U : 403U));
    }
    sf_close(&c);
  }
}

/* Reference core-firestore `store.rs` `validate_transaction_commit`: production ends a read-only transaction whose
 * write commit it refused, so an empty commit or a read on that token then answers INVALID_ARGUMENT "The referenced
 * transaction has expired or is no longer valid." and a rollback answers OK (`transactions/lifecycle
 * #read-only-commit-without-writes`, P02/P02b); the emulator profile keeps the transaction open. */
static FEMU_TEST_NOINLINE void test_strict_firestore_read_only_commit_refused(void) {
  static const char kGone[] = "The referenced transaction has expired or is no longer valid.";
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    char tok[128], body[512];
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                  "{\"options\":{\"readOnly\":{}}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "transaction", tok, sizeof(tok)));
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/c/b\",\"fields\":{}}}]}", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 400U);
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tok);
    if (strict) {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 400U);
      CHECK(fsc_has(rb, kGone) && fsc_has(rb, "INVALID_ARGUMENT"));
      snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"documents\":[\"" FSC_NAME "/c/a\"]}", tok);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", body, &rb) == 400U);
      CHECK(fsc_has(rb, kGone));
      snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tok);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":rollback", "", "owner", body, &rb) == 200U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":rollback", "", "owner", body, &rb) == 200U);
    } else {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 200U);
    }
    /* A read-write transaction and a read-only one that writes nothing are unaffected. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                  "{\"options\":{\"readOnly\":{}}}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "transaction", tok, sizeof(tok)));
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner", "{}", &rb) == 200U);
    CHECK(fsc_json_str(rb, "transaction", tok, sizeof(tok)));
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/c/b\",\"fields\":{}}}]}", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 200U);
    sf_close(&c);
  }
}
