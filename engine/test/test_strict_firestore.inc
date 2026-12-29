/* Compatibility regressions for the Firestore data plane under the strict profile (limits, production wording, ruleset and database existence).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE and in
   test/suites/44-strict-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FIRESTORE(X) \
  X(test_strict_firestore_refuse_without_ruleset) \
  X(test_strict_firestore_rest_modes) \
  X(test_strict_firestore_end_user_transactions) \
  X(test_strict_firestore_implicit_database) \
  X(test_strict_firestore_contention_wait) \
  X(test_strict_firestore_lone_surrogates) \
  X(test_strict_firestore_non_document_access) \
  X(test_strict_firestore_read_only_commit_refused) \
  X(test_strict_firestore_token_acceptance) \
  X(test_strict_firestore_list_documents_wording) \
  X(test_strict_firestore_list_diagnostics) \
  X(test_strict_firestore_list_parameter_binding) \
  X(test_strict_firestore_list_wide_query) \
  X(test_strict_firestore_gate_pairs)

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

/* The SDK's mock ID token of `uid` for project p1 (`createMockUserToken`, which `@firebase/rules-unit-testing` sends;
 * both profiles take it while unsigned ID tokens are allowed). */
static const char *sf_user(sf_ctx_t *c, const char *uid) {
  char claims[256];
  snprintf(claims, sizeof(claims), "{\"aud\":\"p1\",\"sub\":\"%s\",\"user_id\":\"%s\"}", uid, uid);
  return it_unsigned(&c->arena, "{\"alg\":\"none\",\"type\":\"JWT\"}", claims);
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

/* A Listen request opening a documents target (`target_id` 1) on `doc`, in `database`. */
static size_t sf_listen_request_in(uint8_t *req, const char *database, const char *doc) {
  uint8_t docs[256], target[300];
  size_t dn = m5_pb_cstr(docs, 2U, doc);
  size_t tn = m5_pb_bytes(target, 3U, docs, dn);
  tn += m5_pb_varint_field(target + tn, 5U, 1U);
  size_t rn = m5_pb_cstr(req, 1U, database);
  return rn + m5_pb_bytes(req + rn, 2U, target, tn);
}

static size_t sf_listen_request(uint8_t *req, const char *doc) {
  return sf_listen_request_in(req, "projects/p1/databases/(default)", doc);
}

/* Whether `len` bytes at `p` hold `needle`. */
static bool sf_bytes_have(const uint8_t *p, size_t len, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0U; p != NULL && i + n <= len; i++) {
    if (memcmp(p + i, needle, n) == 0) return true;
  }
  return false;
}

/* Reference `rules.rs` `without_ruleset` and `require_owner`: production refuses every end-user request to a database
 * that has no ruleset with its usual denial (strict); the official emulator allows it (emulator). The owner is never
 * judged. */
static FEMU_TEST_NOINLINE void test_strict_firestore_refuse_without_ruleset(void) {
  static const char kDenied[] = "{\"error\":{\"code\":403,\"message\":"
                                "\"Missing or insufficient permissions.\",\"status\":\"PERMISSION_DENIED\"}}";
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
    /* `fireemu exec` reminds its user of the missing rules with this count: eight refusals for each caller. */
    uint64_t refusals = strict ? 16U : 0U;
    CHECK(c.svc.unruled_denials.firestore == refusals);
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
    CHECK(c.svc.unruled_denials.firestore == refusals && c.svc.unruled_denials.storage == 0U);
    sf_close(&c);
  }
}

static FEMU_TEST_NOINLINE void test_strict_firestore_rest_modes(void) {
  FILE *fp = fopen("verification/pict/firestore-rest-tx.tsv", "r");
  char line[128];
  CHECK(fp && fgets(line, sizeof(line), fp));
  unsigned rows = 0U;
  while (fgets(line, sizeof(line), fp)) {
    unsigned count, snake, optimistic;
    CHECK(sscanf(line, "%u%u%u", &count, &snake, &optimistic) == 3 && count <= 65U && count > 0U);
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    femu_slice_t rb;
    char query[4096] = "", body[512], tok[128];
    for (unsigned i = 0; i < count; ++i) {
      size_t n = strlen(query);
      snprintf(query + n, sizeof(query) - n, "updateMask.fieldPaths=f%u&", i);
    }
    size_t n = strlen(query);
    strcpy(query + n, "documentId=d");
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS "/items", query, "owner", "{\"fields\":{}}", &rb) == 200U);
    CHECK(fsc_has(rb, "/items/d\""));
    strcpy(query + n, "currentDocument.exists=false");
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/d", query, "owner", "{}", &rb) == 409U);
    strcpy(query + n, "currentDocument.updateTime=2000-01-01T00:00:00Z");
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/d", query, "owner", "{}", &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/items/d", query, "owner", NULL, &rb) == 400U);
    strcpy(query + n, "currentDocument.exists=true");
    snprintf(body, sizeof(body), "{\"fields\":{\"f%u\":{\"stringValue\":\"last\"},\"other\":{\"stringValue\":\"skip\"}}}", count - 1U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/d", query, "owner", body, &rb) == 200U);
    CHECK(fsc_has(rb, "last") && !fsc_has(rb, "skip"));
    snprintf(body, sizeof(body), "{\"documents\":[\"" FSC_NAME "/items/d\"],\"%s\":{\"%s\":{\"%s\":\"%s\"}}}",
             snake ? "new_transaction" : "newTransaction", snake ? "read_write" : "readWrite",
             snake ? "concurrency_mode" : "concurrencyMode", optimistic ? "OPTIMISTIC" : "PESSIMISTIC");
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner", body, &rb) == 200U);
    CHECK(fsc_json_str(rb, "transaction", tok, sizeof(tok)));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/d", "", "owner", "{\"fields\":{}}", &rb) == (optimistic ? 200U : 409U));
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == (optimistic ? 409U : 200U));
    sf_close(&c);
    rows++;
  }
  CHECK(rows >= 8U && feof(fp));
  for (unsigned enterprise = 0; enterprise <= 1; ++enterprise) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    c.svc.profile.firestore_enterprise = enterprise != 0;
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner", "{}", &rb) == 200U);
    CHECK(c.svc.txs[0].optimistic == (enterprise != 0));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", "/v1/projects/p1/databases/named-db/documents:beginTransaction",
                  "", "owner", "{}", &rb) == 200U);
    CHECK(!c.svc.txs[1].optimistic);
    sf_close(&c);
  }
  for (unsigned strict = 0; strict <= 1; ++strict) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    for (unsigned snake = 0; snake <= 1; ++snake) {
      const char *fields = "{\"fields\":{\"a\":{\"stringValue\":\"old\"},\"b\":{\"stringValue\":\"keep\"}}}";
      const char *create = snake ? "document_id=m&mask.field_paths=b" : "documentId=m&mask.fieldPaths=b";
      const char *patch = (snake && strict) ? "update_mask.field_paths=a&mask.field_paths=b"
                          : snake ? "updateMask.fieldPaths=a&mask.field_paths=b" : "updateMask.fieldPaths=a&mask.fieldPaths=b";
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS "/items", snake ? "document_id=a%2Fsub%2Fb" : "documentId=a%2Fsub%2Fb", "owner", fields, &rb) == 400U &&
            fsc_has(rb, "INVALID_ARGUMENT"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS "/items", snake ? "document_id=.." : "documentId=.", "owner", fields, &rb) == 400U &&
            fsc_has(rb, "INVALID_ARGUMENT"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/a/sub/b", "", "owner", NULL, &rb) == 404U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS "/items", "documentId=m&mask.fieldPaths=a..b", "owner", fields, &rb) == 400U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/m", "", "owner", NULL, &rb) == 404U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS "/items", create, "owner", fields, &rb) == 200U);
      CHECK(fsc_has(rb, "/items/m\"") && fsc_has(rb, "keep") && fsc_has(rb, "old") == (snake && !strict));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/m", "", "owner", NULL, &rb) == 200U && fsc_has(rb, "old"));
      if (strict) {
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/m", "zzz=1", "owner",
                      "{\"fields\":{\"a\":{\"stringValue\":\"bad\"}}}", &rb) == 400U && fsc_has(rb, "Unknown name"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/m", "", "owner", NULL, &rb) == 200U &&
              fsc_has(rb, "old") && fsc_has(rb, "keep"));
      }
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/m", patch, "owner",
                    "{\"fields\":{\"a\":{\"stringValue\":\"new\"},\"b\":{\"stringValue\":\"skip\"}}}", &rb) == 200U);
      CHECK(fsc_has(rb, "keep") && fsc_has(rb, "new") == (snake && !strict));
      if (strict && snake) {
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/m", "updateMask.field_paths=a&mask.field_paths=b", "owner",
                      "{\"fields\":{\"a\":{\"stringValue\":\"new2\"},\"b\":{\"stringValue\":\"skip2\"}}}", &rb) == 200U &&
              fsc_has(rb, "keep") && !fsc_has(rb, "new2"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/m", "", "owner", NULL, &rb) == 200U &&
              fsc_has(rb, "new2") && fsc_has(rb, "keep"));
      }
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/m", "mask.fieldPaths=a..b", "owner",
                    "{\"fields\":{\"a\":{\"stringValue\":\"corrupt\"}}}", &rb) == 400U);
      const char *invalid[] = {"current_document.updateTime=bad",
                               "current_document.exists=true&currentDocument.updateTime=2000-01-01T00:00:00Z"};
      for (unsigned del = 0; del <= 1; ++del) {
        const char *method = del ? "DELETE" : "PATCH";
        const char *payload = del ? NULL : "{}";
        for (size_t j = 0; j < sizeof(invalid) / sizeof(*invalid); ++j)
          CHECK(fsc_req(&c.svc, &c.arena, c.now, method, FSC_DOCS "/items/m", invalid[j], "owner", payload, &rb) == 400U &&
                fsc_has(rb, "INVALID_ARGUMENT"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, method, FSC_DOCS "/items/m", "current_document.update_time=2000-01-01T00:00:00Z", "owner", payload, &rb) == 400U &&
              fsc_has(rb, "FAILED_PRECONDITION"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, method, FSC_DOCS "/items/m", "currentDocument.update_time=2000-01-01T00:00:00Z", "owner", payload, &rb) == 400U &&
              fsc_has(rb, "FAILED_PRECONDITION"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, method, FSC_DOCS "/items/m", "current_document.updateTime=2000-01-01T00:00:00Z", "owner", payload, &rb) == 400U &&
              fsc_has(rb, "FAILED_PRECONDITION"));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, method, FSC_DOCS "/items/m", "current_document.exists=false", "owner", payload, &rb) == 409U &&
              fsc_has(rb, "ALREADY_EXISTS"));
      }
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/m", "", "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "new") && fsc_has(rb, "keep") && !fsc_has(rb, "corrupt"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/items/m", "current_document.exists=true", "owner", NULL, &rb) == 200U);
    }
    const char *bad[] = {
      "{\"options\":{\"read_only\":{\"readTime\":\"2020-01-01T00:00:00Z\",\"read_time\":\"2020-01-01T00:00:00Z\"}}}",
      "{\"options\":{\"read_write\":{\"concurrency_mode\":\"UNKNOWN\"}}}",
      "{\"options\":{\"readOnly\":{},\"read_only\":{}}}",
      "{\"options\":{\"read_only\":{},\"readWrite\":{}}}",
      "{\"options\":{\"read_only\":{\"read_time\":\"bad\"}}}",
      "{\"options\":{\"read_write\":{\"retry_transaction\":\"!\"}}}",
      "{\"options\":{\"read_write\":{\"concurrency_mode\":3}}}",
      "{\"options\":{\"readWrite\":{\"concurrencyMode\":1,\"concurrency_mode\":2}}}"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner", bad[i], &rb) == 400U);
    const char *null_tx[] = {
      "{\"options\":null}",
      "{\"options\":{\"readOnly\":null}}",
      "{\"options\":{\"read_only\":null,\"readWrite\":{}}}"
    };
    for (size_t i = 0; i < sizeof(null_tx) / sizeof(*null_tx); ++i)
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner", null_tx[i], &rb) == 200U &&
            fsc_has(rb, "\"transaction\""));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                  "{\"options\":{\"read_only\":{}}}", &rb) == 200U);
    CHECK(c.svc.txs[3].state == FEMU_TX_SLOT_ACTIVE_RO);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                  "{\"options\":{\"read_write\":{\"concurrency_mode\":1}}}", &rb) == 200U);
    CHECK(c.svc.txs[4].optimistic);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                  "{\"options\":{\"readWrite\":{\"retryTransaction\":null,\"concurrencyMode\":null}}}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner",
                  "{\"documents\":[],\"transaction\":null,\"readTime\":null,\"newTransaction\":null}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":batchGet", "", "owner",
                  "{\"new_transaction\":{},\"readTime\":\"2020-01-01T00:00:00Z\"}", &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", "owner",
                  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},\"transaction\":null}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", "owner",
                  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},\"new_transaction\":{\"read_only\":{}}}", &rb) == 200U);
    CHECK(fsc_has(rb, "\"transaction\""));
    const char *count = "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]},"
                        "\"aggregations\":[{\"alias\":\"n\",\"count\":{\"upTo\":0}}]},";
    char request[512];
    snprintf(request, sizeof(request), "%s\"readTime\":null}", count);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runAggregationQuery", "", "owner", request, &rb) == 200U);
    snprintf(request, sizeof(request), "%s\"new_transaction\":{\"read_only\":{}}}", count);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runAggregationQuery", "", "owner", request, &rb) == 200U);
    CHECK(fsc_has(rb, "\"transaction\""));
    snprintf(request, sizeof(request), "%s\"read_time\":\"bad\"}", count);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runAggregationQuery", "", "owner", request, &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/a", "", "owner",
                  "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"integerValue\":\"2\"}}}", &rb) == 200U);
    if (strict) {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/a", "update_mask.field_paths=a", "owner",
                    "{\"fields\":{\"a\":{\"integerValue\":\"3\"}}}", &rb) == 200U);
      CHECK(fsc_has(rb, "\"integerValue\":\"3\"") && fsc_has(rb, "\"b\"") && fsc_has(rb, "\"integerValue\":\"2\""));
    }
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/a", "", "owner", "{}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/items/a", "", "owner", "{\"fields\":false}", &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/items/a", "mask.fieldPaths=a..b", "owner", NULL, &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/items/a", "currentDocument.exists=bad", "owner", NULL, &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/items/a", "currentDocument.exists=bad", "owner", NULL, &rb) == 400U);
    uint8_t pb[128];
    size_t n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/(default)");
    const uint8_t mode[] = {0x12, 4, 0x1a, 2, 0x10, 3};
    memcpy(pb + n, mode, sizeof(mode));
    const char *msg = NULL;
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", pb, n + sizeof(mode), &msg) == 3U);
    pb[n + 4U] = 0x18;
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", pb, n + sizeof(mode), &msg) == 0U);
    c.svc.profile.firestore_enterprise = true;
    const char *pipeline = "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/items\"}]}]}},";
    const char *conflicts[] = {"\"new_transaction\":{\"read_only\":{},\"readWrite\":{}}}", "\"new_transaction\":{},\"newTransaction\":{}}"};
    for (size_t i = 0; i < sizeof(conflicts) / sizeof(*conflicts); ++i) {
      snprintf(request, sizeof(request), "%s%s", pipeline, conflicts[i]);
      uint64_t before = c.svc.next_tx_id;
      uint16_t status = fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &rb);
      /* Strict can report an unobserved Pipeline refusal as UNIMPLEMENTED. */
      CHECK((status == 400U || (strict && status == 501U)) && c.svc.next_tx_id == before);
    }
    sf_close(&c);
  }
  fclose(fp);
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
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", bearers[b],
                    "{\"options\":{\"read_only\":{}}}", &rb) == 200U);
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
    FILE *notes = tmpfile();
    int saved = dup(STDERR_FILENO);
    CHECK(notes != NULL && saved >= 0 && dup2(fileno(notes), STDERR_FILENO) >= 0);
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
    if (strict) {
      femu_slice_t frame, decoded;
      CHECK(femu_grpc_encode_response_trailers(&c.arena, 1U, 5U, femu_slice_from_cstr(msg), &frame));
      CHECK(fsc_has(frame, "grpc-message") && fsc_has(frame, "database.%20"));
      size_t len = strlen(msg) + 2U;
      CHECK(frame.len >= len && femu_svc_percent_decode_bytes(
          femu_slice_from_bytes(frame.ptr + frame.len - len, len), false, &c.arena, &decoded));
      CHECK(femu_slice_eq(decoded, femu_slice_from_cstr(kMissing)));
    }
    uint8_t pb[256];
    size_t n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/named-db");
    CHECK(sf_grpc(&c, "BeginTransaction", "Bearer owner", pb, n, &msg) == (strict ? 5U : 0U));
    /* The Write and Listen streams' first requests name the database too. */
    {
      femu_grpc_write_stream_t *ws = femu_services_write_stream_create(&c.svc);
      CHECK(ws != NULL);
      uint32_t st = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0U;
      bool mutated = false;
      CHECK(femu_services_write_stream_step(&c.svc, ws, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(pb, n),
                                            c.now, &c.arena, &st, &msg, &framed, &flen, &mutated));
      free(framed);
      CHECK(st == (strict ? 5U : 0U));
      if (strict) CHECK(msg != NULL && strcmp(msg, kMissing) == 0);
      femu_services_write_stream_destroy(ws);
      uint8_t req[512];
      size_t rn = sf_listen_request_in(req, "projects/p1/databases/named-db", "projects/p1/databases/named-db/documents/c/a");
      femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c.svc);
      CHECK(ls != NULL);
      framed = NULL;
      flen = 0U;
      CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn),
                                             c.now, &c.arena, &st, &msg, &framed, &flen));
      free(framed);
      CHECK(st == (strict ? 5U : 0U));
      if (strict) CHECK(msg != NULL && strcmp(msg, kMissing) == 0);
      femu_services_listen_stream_destroy(ls);
      /* Only emulator gRPC accepts the exact documents root as a database. */
      const char *roots[] = {FSC_NAME, FSC_NAME "/c/a", FSC_NAME "/documents"};
      for (size_t k = 0; k < 3U; ++k) {
        rn = sf_listen_request_in(req, roots[k], FSC_NAME "/c/a");
        ls = femu_services_listen_stream_create(&c.svc);
        CHECK(ls != NULL);
        framed = NULL;
        flen = 0U;
        CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn),
                                               c.now, &c.arena, &st, &msg, &framed, &flen));
        free(framed);
        CHECK(st == (!strict && k == 0U ? FEMU_GRPC_OK : FEMU_GRPC_INVALID_ARGUMENT));
        femu_services_listen_stream_destroy(ls);
      }
    }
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
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    rewind(notes);
    char line[512];
    if (strict) {
      CHECK(fgets(line, sizeof(line), notes) && strstr(line, "note: firestore:") && strstr(line, "named-db"));
      CHECK(fgets(line, sizeof(line), notes) && strstr(line, "note: firestore:") && strstr(line, "other-db"));
    }
    CHECK(fgets(line, sizeof(line), notes) == NULL);
    fclose(notes);
    /* Declarations are ids: an invalid one is refused, and the table is bounded. */
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("Bad_Id")));
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("")));
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abc")));
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("abcdefghij0123456789abcdefghij0123456789abcdefghij0123456789abcd")));
    for (int i = 2; i < 100; i++) {
      char id[16];
      snprintf(id, sizeof(id), "db-%d", i);
      CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr(id)));
    }
    CHECK(!femu_services_declare_database(&c.svc, femu_slice_from_cstr("db-100")));
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("db-99")));
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/db-99/documents/c/a", &msg) == 5U);
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p1/databases/db-100/documents/c/a", &msg) == 5U);
    CHECK((msg != NULL && strncmp(msg, "The database db-100 does not exist", 34U) == 0) == (strict != 0));
    /* With `projects.unknownProjects` `refuse` (strict only) another project is production's PERMISSION_DENIED. */
    c.svc.project_id = femu_slice_from_cstr("p1");
    c.svc.profile.refuse_unknown_projects = true;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", "/v1/projects/p2/databases/(default)/documents/c/a", "", "owner", NULL,
                  &rb) == (strict ? 403U : 404U));
    if (strict) CHECK(fsc_has(rb, "Permission denied on resource project p2."));
    CHECK(sf_grpc_get(&c, "Bearer owner", "projects/p2/databases/(default)/documents/c/a", &msg) == (strict ? 7U : 5U));
    CHECK(sf_grpc_get(&c, "Bearer owner", FSC_NAME "/c/a", &msg) == 0U);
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

/* Reference core-rules `ast.rs:16-31` & `eval.rs:5365-5447`: both profiles keep lone surrogate escapes
 * (`\ud83d`, `\udd25`) as `IllFormed` UTF-16 units (never U+FFFD). Under strict (`LoneSurrogates::Production`),
 * a half cut from a surrogate pair is a `Fragment` (`"é🔥x"[1] == "\ud83d"` is false, `string-escape#esc-high`),
 * a pattern holding a lone surrogate fails when evaluated (`m-hi-lit`), and `replace()`/`split()` with one fail
 * (`rep-hi`, `split-hi`). Under emulator (`LoneSurrogates::Official`), cut halves stay as lone UTF-16 units
 * equal to the escape and regexes match lone units. */
static FEMU_TEST_NOINLINE void test_strict_firestore_lone_surrogates(void) {
  /* Each case: its expression, and whether its rule allows under the emulator profile and under strict. */
  static const struct {
    const char *expr;
    bool emulator_allows;
    bool strict_allows;
  } kCases[] = {
      {"'\xC3\xA9\xF0\x9F\x94\xA5x'[1] == '\\ud83d'", true, false},
      /* Reference `parse.rs:667-714`: lone surrogate escapes stay `IllFormed` (not U+FFFD) in both profiles. */
      {"'\\ud83d' == '\\ufffd'", false, false},
      {"'\\udd25' == '\\ufffd'", false, false},
      {"'\\ud83d' == '\\ud83d'", true, true},
      {"'\\ud83d' != '\\udd25'", true, true},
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
      /* Each end of the surrogate ranges is one unit; the characters either side of them are ordinary ones. */
      {"'\\ud800'.size() == 1 && '\\udbff'.size() == 1 && '\\udc00'.size() == 1 && '\\udfff'.size() == 1", true, true},
      {"'\\ud7ff'.size() == 1 && '\\ue000'.size() == 1 && '\\ud7ff' != '\\ufffd'", true, true},
      {"'\\ud800' != '\\udfff'", true, true},
      {"'\\udbff' == '\\ufffd'", false, false},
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
    /* Storage rules are compiled with the same profile lone-surrogate mode: `"é🔥x"[1] == "\ud83d"` is true
     * under emulator (`Official`) and false under strict (`Production`) (`ast.rs:18-21`). */
    c.svc.project_id = femu_slice_from_cstr("p1");
    CHECK(femu_services_set_storage_rules(&c.svc,
                                          femu_slice_from_cstr("rules_version = '2'; service firebase.storage { match "
                                                               "/b/{bucket}/o/{name} { allow read: if "
                                                               "'\xC3\xA9\xF0\x9F\x94\xA5x'[1] == '\\ud83d'; } }"),
                                          NULL, NULL) == FEMU_CEL_OK);
    femu_slice_t rb;
    uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", "/v0/b/p1.appspot.com/o/x", "", user, NULL, &rb);
    if (got != (strict ? 403U : 404U)) fprintf(stderr, "lone storage: profile %d answered %u %.*s\n", strict, got, (int)rb.len, (const char *)rb.ptr);
    CHECK(got == (strict ? 403U : 404U));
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
  /* A query is judged the same way. */
  used += (size_t)snprintf(rules + used, sizeof(rules) - used,
                           " match /q/{d} { allow list: if !exists(/databases/$(database)/documents/ctl); } } }");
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
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":runQuery", "", user,
                  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}]}}", &rb) == (strict ? 403U : 200U));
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

/* A REST GET of `path` with the whole `Authorization` value `authz` (none when NULL). */
static uint16_t sf_get_authz(sf_ctx_t *c, const char *path, const char *authz, femu_slice_t *out_rbody) {
  femu_http_header_t hdrs[1] = {{{NULL, 0U}, {NULL, 0U}}};
  size_t hdr_cnt = 0U;
  if (authz != NULL) {
    hdrs[0].name = femu_slice_from_cstr("authorization");
    hdrs[0].value = femu_slice_from_cstr(authz);
    hdr_cnt = 1U;
  }
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  return m6_dispatch_req(&c->svc, &c->arena, c->now, "GET", path, "", hdrs, hdr_cnt, femu_slice_from_cstr(""), xh, &xhc,
                         out_rbody);
}

/* `Bearer ` and an unsigned token of `header` whose claims are the standard ID token claims of uid alice for project
 * p1 at `now` (issuer, audience, subject, issued and signed in 10 s ago, expiring in an hour), with `edit` (a JSON
 * member list starting with a comma, or "") appended and the members `drop` names (comma-separated) left out. A token
 * that keeps its issuer is in the shape the session issues, with a `firebase` block; the SDK's mock token, which has
 * no issuer, has none. */
static const char *sf_id_token(sf_ctx_t *c, const char *header, const char *edit, const char *drop) {
  int64_t now_s = femu_services_i128_to_ts(c->now).seconds;
  static const char *const kNames[] = {"iss", "aud", "sub", "iat", "auth_time", "exp"};
  char vals[6][96];
  snprintf(vals[0], sizeof(vals[0]), "\"https://securetoken.google.com/p1\"");
  snprintf(vals[1], sizeof(vals[1]), "\"p1\"");
  snprintf(vals[2], sizeof(vals[2]), "\"alice\"");
  snprintf(vals[3], sizeof(vals[3]), "%lld", (long long)(now_s - 10));
  snprintf(vals[4], sizeof(vals[4]), "%lld", (long long)(now_s - 10));
  snprintf(vals[5], sizeof(vals[5]), "%lld", (long long)(now_s + 3600));
  char claims[1024];
  size_t used = (size_t)snprintf(claims, sizeof(claims), "{\"user_id\":\"alice\"");
  for (size_t i = 0U; i < 6U; i++) {
    char needle[32];
    snprintf(needle, sizeof(needle), ",%s,", kNames[i]);
    char hay[128];
    snprintf(hay, sizeof(hay), ",%s,", drop);
    if (strstr(hay, needle) != NULL) continue;
    used += (size_t)snprintf(claims + used, sizeof(claims) - used, ",\"%s\":%s", kNames[i], vals[i]);
  }
  char drops[128];
  snprintf(drops, sizeof(drops), ",%s,", drop);
  if (strstr(drops, ",iss,") == NULL) {
    used += (size_t)snprintf(claims + used, sizeof(claims) - used, ",\"firebase\":{}");
  }
  snprintf(claims + used, sizeof(claims) - used, "%s}", edit);
  const char *tok = it_unsigned(&c->arena, header, claims);
  char *out = (char *)femu_arena_alloc(&c->arena, strlen(tok) + 8U);
  CHECK(out != NULL);
  snprintf(out, strlen(tok) + 8U, "Bearer %s", tok);
  return out;
}

/* Reference core-auth `jwt.rs` `verify_firestore_rules_token` under `TokenAcceptance::Verified` and adapter-grpc
 * `rules.rs` `principal_from_authorization_with_project`: under strict an ID token reaches Rules only with this
 * project's issuer and audience, a subject, whole-number `iat` and `auth_time` not in the future and an `exp` less
 * than 30 s past; an unsigned token without those is taken only in the exact shape of the SDK's mock token, and only
 * while unsigned ID tokens are allowed. Refusals take production's shapes: an expired token UNAUTHENTICATED "Missing
 * or invalid authentication.", a bearer value that is no JWT the front end's OAuth text, the rest PERMISSION_DENIED.
 * The emulator profile takes any unsigned token of the project's audience naming a subject. */
static FEMU_TEST_NOINLINE void test_strict_firestore_token_acceptance(void) {
  static const char kTyp[] = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
  static const char kMock[] = "{\"alg\":\"none\",\"type\":\"JWT\"}";
  static const char kExpired[] = "Missing or invalid authentication.";
  static const char kOauth[] = "Request had invalid authentication credentials. Expected OAuth 2 access token, login cookie "
                               "or other valid authentication credential. See "
                               "https://developers.google.com/identity/sign-in/web/devconsole-project.";
  /* Listen probes the default project before the first request names the actual database. Only a refusal
   * for an actual target may consume the once-per-daemon warning. */
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    sf_allow_all(&c);
    const char *authz = sf_id_token(&c, kTyp, "", "");
    femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c.svc);
    CHECK(ls != NULL);
    femu_services_listen_stream_open(&c.svc, ls, femu_slice_from_cstr(authz), femu_slice_from_cstr("other-proj"),
                                     c.now, &c.arena);
    CHECK(femu_services_listen_stream_is_end_user(ls));
    uint8_t req[512];
    size_t rn = sf_listen_request(req, FSC_NAME "/c/a");
    uint32_t st = 99U;
    const char *msg = NULL;
    uint8_t *framed = NULL;
    size_t flen = 0U;
    CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr(authz), femu_slice_from_bytes(req, rn),
                                           c.now, &c.arena, &st, &msg, &framed, &flen));
    CHECK(st == FEMU_GRPC_OK && !c.svc.fs_cross_project_noted);
    free(framed);
    femu_services_listen_stream_destroy(ls);
    CHECK(sf_grpc_get(&c, authz, "projects/other-proj/databases/(default)/documents/c/a", &msg) == 7U);
    CHECK(c.svc.fs_cross_project_noted);
    sf_close(&c);
  }
  for (int strict = 0; strict <= 1; strict++) {
    for (int exact = 0; exact <= 1; exact++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      femu_profile_set_production_exact(&c.svc.profile, exact != 0);
      sf_allow_all(&c);
      femu_slice_t rb;
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
      int64_t now_s = femu_services_i128_to_ts(c.now).seconds;
      char e1[96], e2[96], e3[96], e4[96], e5[96], e6[96];
      snprintf(e1, sizeof(e1), ",\"exp\":%lld", (long long)(now_s - 29));
      snprintf(e2, sizeof(e2), ",\"exp\":%lld", (long long)(now_s - 30));
      snprintf(e3, sizeof(e3), ",\"iat\":%lld", (long long)(now_s + 1));
      snprintf(e4, sizeof(e4), ",\"auth_time\":%lld", (long long)(now_s + 1));
      snprintf(e5, sizeof(e5), ",\"iat\":%lld", (long long)now_s);
      snprintf(e6, sizeof(e6), ",\"auth_time\":%lld", (long long)now_s);
      const struct {
        const char *authz;
        uint16_t strict_status; /* the emulator profile's is 200 or 401: `emulator_ok` */
        bool emulator_ok;
        const char *strict_text;
      } cases[] = {
          {sf_id_token(&c, kTyp, "", ""), 200U, true, NULL},
          {sf_id_token(&c, kTyp, e1, "exp"), 200U, true, NULL},
          {sf_id_token(&c, kTyp, e2, "exp"), 401U, true, kExpired},
          {sf_id_token(&c, kTyp, "", "exp"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, ",\"exp\":\"9999999999\"", "exp"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, e3, "iat"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, "", "iat"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, e4, "auth_time"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, e5, "iat"), 200U, true, NULL},
          {sf_id_token(&c, kTyp, e6, "auth_time"), 200U, true, NULL},
          {sf_id_token(&c, kTyp, "", "auth_time"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, "", "iss"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, ",\"iss\":\"https://securetoken.google.com/p2\"", "iss"), 403U, true, NULL},
          {sf_id_token(&c, kTyp, ",\"aud\":\"p2\"", "aud"), 403U, false, NULL},
          {sf_id_token(&c, kTyp, "", "sub"), 403U, false, NULL},
          {sf_id_token(&c, "{\"alg\":\"RS256\",\"typ\":\"JWT\"}", "", ""), 403U, false, NULL},
          /* The SDK's mock token: only while unsigned ID tokens are allowed (not under productionExact). */
          {sf_id_token(&c, kMock, "", "iss,iat,auth_time,exp"), exact ? 403U : 200U, true, NULL},
          {sf_id_token(&c, kMock, ",\"aud\":\"p2\"", "aud,iss,iat,auth_time,exp"), 403U, false, NULL},
          {sf_id_token(&c, "{\"type\":\"JWT\",\"alg\":\"none\"}", "", "iss,iat,auth_time,exp"), 403U, true, NULL},
          {"Basic abc", 403U, false, NULL},
          {"Bearer ", 403U, false, NULL},
          {"Bearer abc", 401U, false, kOauth},
      };
      for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* When strict==0 && exact==1, auth_allow_unsigned_id_tokens is false so emulator profile also refuses
         * unverified/mock tokens with 401 (matching Rust jwt.rs mock_fallback). */
        uint16_t want = strict ? cases[i].strict_status
                               : ((exact ? (cases[i].strict_status == 200U) : cases[i].emulator_ok) ? 200U : 401U);
        uint16_t got = sf_get_authz(&c, FSC_DOCS "/c/a", cases[i].authz, &rb);
        if (got != want) fprintf(stderr, "token acceptance: strict %d exact %d case %zu answered %u\n", strict, exact, i, got);
        CHECK(got == want);
        if (strict && want == 403U) CHECK(fsc_has(rb, "Missing or insufficient permissions."));
        if (strict && cases[i].strict_text != NULL) CHECK(fsc_has(rb, cases[i].strict_text) && fsc_has(rb, "UNAUTHENTICATED"));
      }
      /* gRPC answers the same refusals. */
      const char *msg = NULL;
      CHECK(sf_grpc_get(&c, sf_id_token(&c, kTyp, e2, "exp"), FSC_NAME "/c/a", &msg) == ((strict || exact) ? 16U : 0U));
      if (strict) CHECK(msg != NULL && strcmp(msg, kExpired) == 0);
      CHECK(sf_grpc_get(&c, sf_id_token(&c, kTyp, "", "iat"), FSC_NAME "/c/a", &msg) == (strict ? 7U : (exact ? 16U : 0U)));
      CHECK(sf_grpc_get(&c, sf_id_token(&c, kTyp, "", ""), FSC_NAME "/c/a", &msg) == 0U);
      /* A Listen stream keeps its caller's token: a sync after a write is judged as that caller, not anonymously. */
      CHECK(femu_services_set_rules(&c.svc,
                                    femu_slice_from_cstr("rules_version = '2'; service cloud.firestore { match "
                                                         "/databases/{db}/documents/{p=**} { allow read: if "
                                                         "request.auth != null; allow write: if true; } }"),
                                    NULL, NULL) == FEMU_CEL_OK);
      for (int signed_in = 0; signed_in <= 1; signed_in++) {
        uint8_t req[512];
        size_t rn = sf_listen_request(req, FSC_NAME "/c/a");
        femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c.svc);
        CHECK(ls != NULL);
        uint32_t st = 99U;
        uint8_t *framed = NULL;
        size_t flen = 0U;
        const char *authz = signed_in ? sf_id_token(&c, kTyp, "", "") : "";
        CHECK(femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr(authz), femu_slice_from_bytes(req, rn), c.now,
                                               &c.arena, &st, &msg, &framed, &flen));
        bool denied = sf_bytes_have(framed, flen, "Missing or insufficient permissions.");
        free(framed);
        CHECK(st == 0U && denied == (signed_in == 0));
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner",
                      signed_in ? "{\"fields\":{\"n\":{\"integerValue\":\"6\"}}}" : "{\"fields\":{\"n\":{\"integerValue\":\"5\"}}}",
                      &rb) == 200U);
        if (signed_in) {
          framed = NULL;
          flen = 0U;
          CHECK(femu_services_listen_stream_sync(&c.svc, ls, c.now, &c.arena, &st, &msg, &framed, &flen));
          denied = sf_bytes_have(framed, flen, "Missing or insufficient permissions.");
          bool changed = sf_bytes_have(framed, flen, FSC_NAME "/c/a");
          free(framed);
          if (!(st == 0U && !denied && changed)) fprintf(stderr, "listen sync: strict %d exact %d st %u denied %d changed %d len %zu\n", strict, exact, st, denied, changed, flen);
          CHECK(st == 0U && !denied && changed);
        }
        femu_services_listen_stream_destroy(ls);
      }
      sf_close(&c);
    }
  }
}

/* Reference adapter-grpc `local.rs` `list_documents` and `list_order_by`, `partition.rs` token texts (FS-DATA-WRITE-LIST,
 * recorded 2026-09-24). Both profiles report input violations. Duplicate order fields are only refused in strict. */
static FEMU_TEST_NOINLINE void test_strict_firestore_list_documents_wording(void) {
  static const struct {
    const char *query;
    const char *refusal; /* NULL: answered 200 */
    bool strict_only;
  } kCases[] = {
      {"pageSize=-1", "Page size must be nonnegative.", false},
      {"pageSize=abc", "Invalid value at 'page_size' (TYPE_INT32), \\\"abc\\\"", false},
      {"pageSize=1.5", "Invalid value at 'page_size' (TYPE_INT32), \\\"1.5\\\"", false},
      {"pageSize=2147483648", "Invalid value at 'page_size' (TYPE_INT32), \\\"2147483648\\\"", false},
      {"pageSize=", "Invalid value at 'page_size' (TYPE_INT32), \\\"\\\"", false},
      {"pageSize=%2B2", NULL, false},
      {"pageSize=2147483647", NULL, false},
      {"pageSize=-2147483648", "Page size must be nonnegative.", false},
      {"pageSize=-2147483649", "Invalid value at 'page_size' (TYPE_INT32), \\\"-2147483649\\\"", false},
      {"orderBy=a..b", "Invalid order by clause \\\"a..b\\\".", false},
      {"orderBy=a%20sideways", "Invalid order by clause \\\"a sideways\\\".", false},
      {"orderBy=a,", "Invalid order by clause \\\"a,\\\".", false},
      {"orderBy=a,a", "order by clause cannot contain duplicate fields a", true},
      {"orderBy=a,b", "FAILED_PRECONDITION", true},
      {"orderBy=b,a,b", "order by clause cannot contain duplicate fields b", true},
      {"pageSize=%2B", "Invalid value at 'page_size' (TYPE_INT32), \\\"+\\\"", false},
      {"showMissing=true&orderBy=a", "cannot specify an order when show_missing is true", false},
      {"showMissing=", "Invalid value at 'show_missing' (TYPE_BOOL), \\\"\\\"", false},
      {"pageToken=garbage", "invalid page token", false},
      {"readTime=2023-11-14T22:13:20Z&transaction=AAAA",
       "Invalid value (oneof), oneof field 'consistency_selector' is already set. Cannot set 'transaction'", false},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/d01", "", "owner",
                  "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/d02", "", "owner",
                  "{\"fields\":{\"a\":{\"integerValue\":\"2\"}}}", &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/other/d01", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
      uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", kCases[i].query, "owner", NULL, &rb);
      const char *refusal = !strict && kCases[i].strict_only ? NULL : kCases[i].refusal;
      if (got != (refusal == NULL ? 200U : 400U) || (refusal != NULL && !fsc_has(rb, refusal))) {
        fprintf(stderr, "list wording: case %zu (%s) answered %u %.*s\n", i, kCases[i].query, got, (int)rb.len,
                (const char *)rb.ptr);
      }
      CHECK(got == (refusal == NULL ? 200U : 400U));
      if (refusal != NULL) CHECK(fsc_has(rb, refusal));
    }
    /* A token of another listing is production's other refusal. */
    char tok[512], q[600];
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", "pageSize=1", "owner", NULL, &rb) == 200U);
    CHECK(fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
    snprintf(q, sizeof(q), "pageToken=%s", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", q, "owner", NULL, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/other", q, "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, strict ? "\"Invalid page token.\"" : "\"Invalid argument\""));
    snprintf(q, sizeof(q), "pageToken=%s&orderBy=a", tok);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", q, "owner", NULL, &rb) == 400U);
    CHECK(fsc_has(rb, strict ? "\"Invalid page token.\"" : "\"Invalid argument\""));
    /* A token is this build's shape (16 lower-case hex digits, a newline, a name) or garbage; production answers the
     * first with "Invalid page token." when it is not this listing's, the second with "invalid page token". */
    static const struct {
      const char *raw;
      bool ours;
    } kTokens[] = {
        {"0123456789abcdef\nx", true},  {"0123456789abcdef\n", false}, {"0123456789abcdeg\nx", false},
        {"/123456789abcdef\nx", false}, {":123456789abcdef\nx", false}, {"`123456789abcdef\nx", false},
        {"g123456789abcdef\nx", false}, {"0123456789abcdef-x", false},  {"9fa0456789abcdef\nx", true},
    };
    for (size_t i = 0U; i < sizeof(kTokens) / sizeof(kTokens[0]); i++) {
      femu_slice_t enc;
      CHECK(femu_base64url_encode(femu_slice_from_cstr(kTokens[i].raw), &c.arena, &enc) == FEMU_CRYPTO_OK);
      snprintf(q, sizeof(q), "pageToken=%.*s", (int)enc.len, (const char *)enc.ptr);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", q, "owner", NULL, &rb) == 400U);
      const char *want = !kTokens[i].ours ? "\"invalid page token\"" :
                         strict ? "\"Invalid page token.\"" : "\"Invalid argument\"";
      if (!fsc_has(rb, want)) fprintf(stderr, "page token %zu answered %.*s\n", i, (int)rb.len, (const char *)rb.ptr);
      CHECK(fsc_has(rb, want));
    }
    /* The longest token read is 16 KiB of text (`FEMU_FS_MAX_PAGE_TOKEN_BYTES`); one byte more is no token at all. */
    {
      enum { SF_MAX_PAGE_TOKEN_BYTES = 16384 };
      size_t raw_len = (SF_MAX_PAGE_TOKEN_BYTES / 4U) * 3U;
      char *raw = (char *)femu_arena_alloc(&c.arena, raw_len);
      CHECK(raw != NULL);
      memset(raw, 'x', raw_len);
      memcpy(raw, "0123456789abcdef\n", 17U);
      femu_slice_t enc;
      CHECK(femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)raw, raw_len), &c.arena, &enc) == FEMU_CRYPTO_OK);
      CHECK(enc.len == SF_MAX_PAGE_TOKEN_BYTES);
      char *big = (char *)femu_arena_alloc(&c.arena, enc.len + 16U);
      CHECK(big != NULL);
      snprintf(big, enc.len + 16U, "pageToken=%.*s", (int)enc.len, (const char *)enc.ptr);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", big, "owner", NULL, &rb) == 400U);
      CHECK(fsc_has(rb, strict ? "\"Invalid page token.\"" : "\"Invalid argument\""));
    }
    sf_close(&c);
  }
}

/* Scalar REST diagnostics use a BadRequest field violation when the transcoder rejects the input. */
static FEMU_TEST_NOINLINE void test_strict_firestore_list_diagnostics(void) {
  const char *strict_time = "Invalid value at 'read_time' (type.googleapis.com/google.protobuf.Timestamp), Field "
                            "'read_time', Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset.";
  const struct {
    const char *input, *query, *prefix, *field, *message, *emulator;
  } cases[] = {
      {"Page", "pageSize=bad", "pageSize=1&", "page_size",
       "Invalid value at 'page_size' (TYPE_INT32), \"bad\"", NULL},
      {"Overflow", "pageSize=2147483648", "pageSize=1&", "page_size",
       "Invalid value at 'page_size' (TYPE_INT32), \"2147483648\"", NULL},
      {"Read", "readTime=bad", "readTime=2020-01-01T00:00:00Z&", "read_time", strict_time,
       "invalid timestamp \"bad\": invalid RFC 3339 timestamp at byte 0: expected four-digit year"},
      {"EmptyRead", "readTime=", "readTime=2020-01-01T00:00:00Z&", "read_time", strict_time,
       "invalid timestamp \"\": invalid RFC 3339 timestamp at byte 0: expected four-digit year"},
      {"ReadMonth", "readTime=2020-13-01T00:00:00Z", "readTime=2020-01-01T00:00:00Z&", NULL,
       "invalid timestamp \"2020-13-01T00:00:00Z\": invalid RFC 3339 timestamp at byte 5: expected month 01-12", NULL},
      {"ReadOffset", "readTime=2020-01-01T00:00:00%2B24:00", "readTime=2020-01-01T00:00:00Z&", NULL,
       "invalid timestamp \"2020-01-01T00:00:00+24:00\": invalid RFC 3339 timestamp at byte 25: expected offset within +-23:59", NULL},
      {"ReadFraction", "readTime=2020-01-01T00:00:00.1234567890Z", "readTime=2020-01-01T00:00:00Z&", "read_time",
       "Invalid value at 'read_time' (type.googleapis.com/google.protobuf.Timestamp), Field 'read_time', Timestamp value exceeds limits",
       "invalid timestamp \"2020-01-01T00:00:00.1234567890Z\": invalid RFC 3339 timestamp at byte 29: expected at most nine fractional digits"},
      {"Oneof", "readTime=2020-01-01T00:00:00Z&transaction=AAAA", "readTime=invalid&", "",
       "Invalid value (oneof), oneof field 'consistency_selector' is already set. Cannot set 'transaction'", NULL},
      {"Transaction", "transaction=bad%21", "transaction=AAAA&", NULL,
       "Invalid value at 'transaction' (TYPE_BYTES), Base64 decoding failed for \"bad!\"", NULL},
      {"EmptyTransaction", "transaction=", "transaction=AAAA&", NULL, "missing transaction", NULL},
      {"ShowMissing", "showMissing=bad", "showMissing=true&", "show_missing",
       "Invalid value at 'show_missing' (TYPE_BOOL), \"bad\"", NULL},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t body;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", "upload_protocol=x", "owner", NULL, &body) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", "key=x&unknown=1", "owner", NULL, &body) ==
          (strict ? 400U : 200U));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", "z=0&fields=x&b=1&y=2", "owner", NULL, &body) ==
          (strict ? 400U : 200U));
    if (strict) {
      femu_json_val_t root;
      CHECK(femu_json_parse(body, &c.arena, &root) == FEMU_JSON_OK);
      const femu_json_val_t *error = femu_json_object_get(&root, femu_slice_from_cstr("error"));
      const femu_json_val_t *got = femu_json_object_get(error, femu_slice_from_cstr("message"));
      CHECK(got && got->kind == FEMU_JSON_STRING && femu_slice_eq(got->u.str_val, femu_slice_from_cstr(
          "Invalid JSON payload received. Unknown name \"b\": Cannot bind query parameter. Field 'b' could not be found in request message.")));
    }
    sf_close(&c);
  }
  FILE *table = fopen("verification/pict/firestore-list-diagnostics.tsv", "r");
  CHECK(table != NULL);
  char row[96];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[12], input[24], form[12];
    CHECK(sscanf(row, "%11s %23s %11s", profile, input, form) == 3);
    bool strict = strcmp(profile, "Strict") == 0;
    size_t i = 0U;
    while (i < sizeof(cases) / sizeof(cases[0]) && strcmp(input, cases[i].input) != 0) i++;
    CHECK(i < sizeof(cases) / sizeof(cases[0]));
    bool legacy_time = !strict && cases[i].emulator != NULL;
    const char *message = legacy_time ? cases[i].emulator : cases[i].message;
    const char *field = legacy_time ? NULL : cases[i].field;
    char query[128];
    snprintf(query, sizeof(query), "%s%s", strcmp(form, "Duplicate") == 0 ? cases[i].prefix : "", cases[i].query);
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t body;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/lst", query, "owner", NULL, &body) == 400U);
    femu_json_val_t root;
    CHECK(femu_json_parse(body, &c.arena, &root) == FEMU_JSON_OK);
    const femu_json_val_t *error = femu_json_object_get(&root, femu_slice_from_cstr("error"));
    const femu_json_val_t *got = femu_json_object_get(error, femu_slice_from_cstr("message"));
    CHECK(got != NULL && got->kind == FEMU_JSON_STRING && femu_slice_eq(got->u.str_val, femu_slice_from_cstr(message)));
    const femu_json_val_t *details = femu_json_object_get(error, femu_slice_from_cstr("details"));
    if (field != NULL) {
      CHECK(details != NULL && details->kind == FEMU_JSON_ARRAY && details->u.array_val.count == 1U);
      const femu_json_val_t *detail = &details->u.array_val.items[0];
      got = femu_json_object_get(detail, femu_slice_from_cstr("@type"));
      CHECK(got != NULL && got->kind == FEMU_JSON_STRING &&
            femu_slice_eq(got->u.str_val, femu_slice_from_cstr("type.googleapis.com/google.rpc.BadRequest")));
      const femu_json_val_t *violations = femu_json_object_get(detail, femu_slice_from_cstr("fieldViolations"));
      CHECK(violations != NULL && violations->kind == FEMU_JSON_ARRAY && violations->u.array_val.count == 1U);
      const femu_json_val_t *entry = &violations->u.array_val.items[0];
      got = femu_json_object_get(entry, femu_slice_from_cstr("field"));
      if (field[0] == '\0') CHECK(got == NULL);
      else CHECK(got != NULL && got->kind == FEMU_JSON_STRING &&
                 femu_slice_eq(got->u.str_val, femu_slice_from_cstr(field)));
      got = femu_json_object_get(entry, femu_slice_from_cstr("description"));
      CHECK(got != NULL && got->kind == FEMU_JSON_STRING && femu_slice_eq(got->u.str_val, femu_slice_from_cstr(message)));
    } else {
      CHECK(details == NULL);
    }
    sf_close(&c);
  }
  CHECK(!ferror(table));
  fclose(table);
}

/* REST ListDocuments repeats scalar names, binds strict aliases and collects every mask path. */
static FEMU_TEST_NOINLINE void test_strict_firestore_list_parameter_binding(void) {
  static const char root[] = FSC_DOCS "/lst";
  static const char data[] = "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"integerValue\":\"2\"},"
                             "\"c\":{\"integerValue\":\"3\"}}}";
  FILE *table = fopen("verification/pict/firestore-list-parameters.tsv", "r");
  CHECK(table != NULL);
  char row[64];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[12], parameter[16], form[12];
    CHECK(sscanf(row, "%11s %15s %11s", profile, parameter, form) == 3);
    bool strict = strcmp(profile, "Strict") == 0;
    bool repeated = strcmp(form, "Duplicate") == 0;
    bool alias = strcmp(form, "Alias") == 0;
    CHECK(strict || strcmp(profile, "Emulator") == 0);
    CHECK(repeated || alias || strcmp(form, "Mixed") == 0);
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    char at[64], query[2048];
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/d01", "", "owner", data, &rb) == 200U);
    CHECK(fsc_json_str(rb, "updateTime", at, sizeof(at)));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/d02", "", "owner", data, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/d03", "", "owner", data, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/lst/absent/sub/child", "", "owner", data, &rb) == 200U);

    uint16_t status = 200U;
    size_t count = 3U;
    bool projected = false, second_field = false, second_page = false;
    if (strcmp(parameter, "PageSize") == 0) {
      snprintf(query, sizeof(query), "%s", repeated ? "pageSize=bad&pageSize=1" :
               alias ? "page_size=1" : "page_size=1&pageSize=2");
      count = repeated || strict ? 1U : alias ? 3U : 2U;
    } else if (strcmp(parameter, "PageToken") == 0) {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "pageSize=1", "owner", NULL, &rb) == 200U);
      char tok[512];
      CHECK(fsc_json_str(rb, "nextPageToken", tok, sizeof(tok)));
      snprintf(query, sizeof(query), repeated ? "pageSize=1&pageToken=bad&pageToken=%s" :
               alias ? "pageSize=1&page_token=%s" : "pageSize=1&pageToken=bad&page_token=%s", tok);
      second_page = repeated || strict;
      count = 1U;
      if (!second_page && !alias) status = 400U;
    } else if (strcmp(parameter, "OrderBy") == 0) {
      snprintf(query, sizeof(query), "%s", repeated ? "showMissing=true&orderBy=a&orderBy=" :
               alias ? "showMissing=true&order_by=a" : "showMissing=true&order_by=&orderBy=a");
      if (!repeated && (alias == strict)) status = 400U;
      count = 4U;
    } else if (strcmp(parameter, "Mask") == 0) {
      snprintf(query, sizeof(query), "%s", repeated ? "mask.fieldPaths=a&mask.fieldPaths=b" :
               alias ? "mask.field_paths=a" : "mask.field_paths=b&mask.fieldPaths=a");
      projected = !alias || strict;
      second_field = repeated || (!alias && strict);
    } else if (strcmp(parameter, "ShowMissing") == 0) {
      snprintf(query, sizeof(query), "%s", repeated ? "showMissing=false&showMissing=true" :
               alias ? "show_missing=true" : "show_missing=true&showMissing=false");
      count = repeated || strict ? 4U : 3U;
    } else if (strcmp(parameter, "ReadTime") == 0) {
      snprintf(query, sizeof(query), repeated ? "readTime=bad&readTime=%s" :
               alias ? "read_time=%s" : "readTime=bad&read_time=%s", at);
      count = repeated || strict ? 1U : 3U;
      if (!repeated && !alias && !strict) status = 400U;
    } else {
      CHECK(strcmp(parameter, "Transaction") == 0 && repeated);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":beginTransaction", "", "owner",
                    "{\"options\":{\"readOnly\":{}}}", &rb) == 200U);
      char tok[128], escaped[sizeof(tok) * 3U];
      CHECK(fsc_json_str(rb, "transaction", tok, sizeof(tok)));
      size_t n = 0U;
      for (size_t i = 0U; tok[i] != '\0'; i++) {
        if (tok[i] == '+') {
          memcpy(escaped + n, "%2B", 3U);
          n += 3U;
        } else {
          escaped[n++] = tok[i];
        }
      }
      escaped[n] = '\0';
      snprintf(query, sizeof(query), "transaction=%s&transaction=", escaped);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, query, "owner", NULL, &rb) == 400U);
      snprintf(query, sizeof(query), "transaction=bad%%21&transaction=%s", escaped);
    }
    uint16_t got = fsc_req(&c.svc, &c.arena, c.now, "GET", root, query, "owner", NULL, &rb);
    if (got != status) fprintf(stderr, "%s %s: %s answered %u, want %u\n", profile, parameter, query, got, status);
    CHECK(got == status);
    if (got == 200U) {
      CHECK(fsc_count(rb, "\"name\":") == count);
      if (second_page) CHECK(fsc_has(rb, "/lst/d02\"") && !fsc_has(rb, "/lst/d01\""));
      if (projected) {
        CHECK(fsc_has(rb, "\"a\":") && !fsc_has(rb, "\"c\":"));
        CHECK(fsc_has(rb, "\"b\":") == second_field);
      }
    }
    /* Both profiles bind the same signed int32 and treat an empty final selector as present. */
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "pageSize=%2B1", "owner", NULL, &rb) == 200U);
    CHECK(fsc_count(rb, "\"name\":") == 1U);
    if (strict) {
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "page_size=1&pageSize=2", "owner", NULL, &rb) == 200U);
      CHECK(fsc_count(rb, "\"name\":") == 1U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "pageSize=2&page_size=1", "owner", NULL, &rb) == 200U);
      CHECK(fsc_count(rb, "\"name\":") == 1U);
    }
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "pageSize=1&pageSize=2147483648", "owner", NULL, &rb) == 400U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, "pageSize=%2B-0", "owner", NULL, &rb) == 400U);
    snprintf(query, sizeof(query), "readTime=%s&readTime=", at);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", root, query, "owner", NULL, &rb) == 400U);
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases > 0U);
}

/* The shared 32-pair scratch limit does not truncate REST ListDocuments. */
static FEMU_TEST_NOINLINE void test_strict_firestore_list_wide_query(void) {
  FILE *table = fopen("verification/pict/firestore-list-wide-query.tsv", "r");
  CHECK(table != NULL);
  char row[64];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t cases = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile[12], fields[12], layout[16];
    CHECK(sscanf(row, "%11s %11s %15s", profile, fields, layout) == 3);
    bool strict = strcmp(profile, "Strict") == 0;
    bool wide = strcmp(fields, "Wide") == 0;
    bool alias = strcmp(layout, "AliasTail") == 0;
    bool scalar = strcmp(layout, "ScalarTail") == 0;
    CHECK(strict || strcmp(profile, "Emulator") == 0);
    CHECK(wide || strcmp(fields, "Boundary") == 0);
    CHECK(alias || scalar || strcmp(layout, "Canonical") == 0);

    char body[2048] = "{\"fields\":{";
    char query[2048] = "";
    size_t body_len = strlen(body);
    size_t query_len = 0U;
    if (scalar) {
      strcpy(query, "pageSize=1&");
      query_len = strlen(query);
    }
    unsigned count = wide ? 33U : 32U;
    for (unsigned i = 1U; i <= count; i++) {
      int n = snprintf(body + body_len, sizeof(body) - body_len,
                       "%s\"field%02u\":{\"integerValue\":\"%u\"}", i == 1U ? "" : ",", i, i);
      CHECK(n > 0 && (size_t)n < sizeof(body) - body_len);
      body_len += (size_t)n;
      n = snprintf(query + query_len, sizeof(query) - query_len, "%smask.%s=field%02u", i == 1U ? "" : "&",
                   alias && i == count ? "field_paths" : "fieldPaths", i);
      CHECK(n > 0 && (size_t)n < sizeof(query) - query_len);
      query_len += (size_t)n;
    }
    CHECK(sizeof(body) - body_len > 2U);
    strcpy(body + body_len, "}}");
    if (scalar) {
      CHECK(sizeof(query) - query_len > strlen("&&pageSize=2&"));
      strcpy(query + query_len, "&&pageSize=2&");
    }

    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/wide/a", "", "owner", body, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/wide/b", "", "owner", body, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/wide", query, "owner", NULL, &rb) == 200U);
    CHECK(fsc_count(rb, "\"name\":") == 2U);
    for (unsigned i = 1U; i <= count; i++) {
      char key[16];
      snprintf(key, sizeof(key), "\"field%02u\":", i);
      size_t occurrences = i == count && alias && !strict ? 0U : 2U;
      CHECK(fsc_count(rb, key) == occurrences);
    }
    sf_close(&c);
    cases++;
  }
  CHECK(ferror(table) == 0 && fclose(table) == 0 && cases > 0U);
}

/* The gate before Rules over profile x caller x ruleset x operation x transport, as the PICT table of the unit's
 * ledger generated it (gate.pict with gate.seed.tsv: 25 rows, every pair). Expected answers from the reference
 * (`rules.rs` `principal_from_authorization_with_project`, `without_ruleset`, `check_new_transaction`): under strict
 * an expired token is refused before anything else; an end user without a ruleset, or opening a read-write
 * transaction, is denied; a read-only transaction always opens. The emulator profile lets every one through. */
static FEMU_TEST_NOINLINE void test_strict_firestore_gate_pairs(void) {
  static const char *const kRows[][5] = {
      {"emulator", "owner", "loaded", "get", "rest"},      {"strict", "anonymous", "none", "write", "rest"},
      {"strict", "mock", "loaded", "beginRW", "rest"},     {"strict", "verified", "loaded", "beginRO", "grpc"},
      {"strict", "expired", "loaded", "get", "grpc"},      {"emulator", "expired", "none", "query", "rest"},
      {"emulator", "mock", "none", "get", "grpc"},         {"emulator", "verified", "none", "get", "rest"},
      {"emulator", "expired", "none", "beginRO", "rest"},  {"emulator", "expired", "loaded", "write", "grpc"},
      {"emulator", "verified", "none", "beginRW", "grpc"}, {"strict", "mock", "loaded", "write", "rest"},
      {"strict", "owner", "loaded", "query", "grpc"},      {"emulator", "mock", "none", "query", "grpc"},
      {"emulator", "owner", "loaded", "write", "grpc"},    {"strict", "owner", "loaded", "beginRO", "grpc"},
      {"strict", "verified", "none", "query", "grpc"},     {"emulator", "mock", "none", "beginRO", "rest"},
      {"emulator", "anonymous", "loaded", "beginRW", "grpc"}, {"strict", "owner", "loaded", "beginRW", "rest"},
      {"emulator", "expired", "loaded", "beginRW", "grpc"}, {"strict", "anonymous", "loaded", "beginRO", "rest"},
      {"emulator", "anonymous", "loaded", "query", "grpc"}, {"emulator", "verified", "loaded", "write", "rest"},
      {"emulator", "anonymous", "none", "get", "grpc"},
  };
  static const char kTyp[] = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
  static const char kMock[] = "{\"alg\":\"none\",\"type\":\"JWT\"}";
  for (size_t r = 0U; r < sizeof(kRows) / sizeof(kRows[0]); r++) {
    bool strict = strcmp(kRows[r][0], "strict") == 0;
    const char *caller = kRows[r][1];
    bool ruled = strcmp(kRows[r][2], "loaded") == 0;
    const char *op = kRows[r][3];
    bool grpc = strcmp(kRows[r][4], "grpc") == 0;
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/c/a", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    if (ruled) sf_allow_all(&c);
    int64_t now_s = femu_services_i128_to_ts(c.now).seconds;
    char expired_exp[64];
    snprintf(expired_exp, sizeof(expired_exp), ",\"exp\":%lld", (long long)(now_s - 30));
    const char *authz = NULL; /* the whole Authorization value */
    if (strcmp(caller, "owner") == 0) authz = "Bearer owner";
    else if (strcmp(caller, "mock") == 0) authz = sf_id_token(&c, kMock, "", "iss,iat,auth_time,exp");
    else if (strcmp(caller, "verified") == 0) authz = sf_id_token(&c, kTyp, "", "");
    else if (strcmp(caller, "expired") == 0) authz = sf_id_token(&c, kTyp, expired_exp, "exp");
    /* The oracle. */
    bool end_user = strcmp(caller, "owner") != 0;
    int want = 0; /* 0 OK, 1 denied, 2 credential refused */
    if (strict && strcmp(caller, "expired") == 0) {
      want = 2;
    } else if (strict && end_user && strcmp(op, "beginRO") != 0 && (!ruled || strcmp(op, "beginRW") == 0)) {
      want = 1;
    }
    bool ro = strcmp(op, "beginRO") == 0;
    if (!grpc) {
      static const uint16_t kRest[] = {200U, 403U, 401U};
      femu_http_header_t hdrs[1] = {{{NULL, 0U}, {NULL, 0U}}};
      size_t hn = 0U;
      if (authz != NULL) {
        hdrs[0].name = femu_slice_from_cstr("authorization");
        hdrs[0].value = femu_slice_from_cstr(authz);
        hn = 1U;
      }
      const char *method = "GET", *path = FSC_DOCS "/c/a", *body = "";
      if (strcmp(op, "write") == 0) {
        method = "PATCH";
        path = FSC_DOCS "/c/b";
        body = "{\"fields\":{}}";
      } else if (strcmp(op, "query") == 0) {
        method = "POST";
        path = FSC_DOCS ":runQuery";
        body = "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}";
      } else if (strncmp(op, "begin", 5U) == 0) {
        method = "POST";
        path = FSC_DOCS ":beginTransaction";
        body = ro ? "{\"options\":{\"readOnly\":{}}}" : "{}";
      }
      femu_http_header_t xh[12];
      size_t xhc = 0U;
      uint16_t got = m6_dispatch_req(&c.svc, &c.arena, c.now, method, path, "", hdrs, hn, femu_slice_from_cstr(body), xh,
                                     &xhc, &rb);
      if (got != kRest[want]) fprintf(stderr, "gate pairs: row %zu answered %u\n", r, got);
      CHECK(got == kRest[want]);
    } else {
      static const uint32_t kGrpc[] = {0U, 7U, 16U};
      uint8_t pb[512], inner[256], inner2[128];
      size_t n = 0U;
      const char *rpc = "GetDocument";
      if (strcmp(op, "get") == 0) {
        n = fsc_pb_str(pb, 0U, 1U, FSC_NAME "/c/a");
      } else if (strcmp(op, "write") == 0) {
        rpc = "Commit";
        size_t d = fsc_pb_str(inner2, 0U, 1U, FSC_NAME "/c/b");     /* Document.name */
        size_t w = fsc_pb_bytes(inner, 0U, 1U, inner2, d);           /* Write.update */
        n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/(default)"); /* CommitRequest.database */
        n = fsc_pb_bytes(pb, n, 2U, inner, w);                        /* CommitRequest.writes */
      } else if (strcmp(op, "query") == 0) {
        rpc = "RunQuery";
        size_t f = fsc_pb_str(inner2, 0U, 2U, "c");     /* CollectionSelector.collection_id */
        size_t q = fsc_pb_bytes(inner, 0U, 2U, inner2, f); /* StructuredQuery.from */
        n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);              /* RunQueryRequest.parent */
        n = fsc_pb_bytes(pb, n, 2U, inner, q);             /* RunQueryRequest.structured_query */
      } else {
        rpc = "BeginTransaction";
        size_t o = fsc_pb_bytes(inner, 0U, ro ? 2U : 3U, "", 0U); /* TransactionOptions.read_only / read_write */
        n = fsc_pb_str(pb, 0U, 1U, "projects/p1/databases/(default)");
        n = fsc_pb_bytes(pb, n, 2U, inner, o);
      }
      const char *msg = NULL;
      uint32_t got = sf_grpc(&c, rpc, authz != NULL ? authz : "", pb, n, &msg);
      if (got != kGrpc[want]) fprintf(stderr, "gate pairs: row %zu answered grpc %u %s\n", r, got, msg != NULL ? msg : "");
      CHECK(got == kGrpc[want]);
    }
    sf_close(&c);
  }
}
