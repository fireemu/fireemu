/* Compatibility regressions for the Firestore data plane under the strict profile (limits, production wording, ruleset and database existence).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE and in
   test/suites/44-strict-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FIRESTORE(X) \
  X(test_strict_firestore_refuse_without_ruleset) \
  X(test_strict_firestore_end_user_transactions) \
  X(test_strict_firestore_implicit_database)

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
