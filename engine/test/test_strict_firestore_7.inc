/* Compatibility regressions for the seventh strict Firestore unit: the whole-collection delete of the Admin SDK, the
   proof of a `list` rule from a query's filters, a retried transaction and the memory of large array comparisons.
   test/test_main.c includes this file after test_strict_firestore_6.inc (it uses the `sf_`, `sf4_` and `fsc_`
   helpers); each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_7 and in
   test/suites/49-strict-firestore-6.suite. */

#include "femu_report_policy.h"
#include "femu_fs_timeline_policy.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_7(X) \
  X(test_strict_firestore_7_recursive_delete) \
  X(test_strict_firestore_7_filter_keys) \
  X(test_strict_firestore_7_numeric_cursor) \
  X(test_strict_firestore_7_retry_releases_locks) \
  X(test_strict_firestore_7_retry_refusals) \
  X(test_strict_firestore_7_array_equality) \
  X(test_strict_firestore_7_array_memory) \
  X(test_strict_firestore_7_list_proofs) \
  X(test_strict_firestore_7_list_proof_pairs) \
  X(test_strict_firestore_7_list_names) \
  X(test_strict_firestore_7_list_soundness) \
  X(test_fs_query_name_descending) \
  X(test_fs_query_bounded_heap) \
  X(test_fs_query_raw_rows) \
  X(test_fs_query_raw_written) \
  X(test_fs_listen_targets_resume) \
  X(test_fs_listen_targets_property) \
  X(test_fs_read_time_micros) \
  X(test_fs_integer_operators) \
  X(test_fs_get_alt_parameter) \
  X(test_fs_aggregate_name_cursor) \
  X(test_fs_read_time_before_start)

static uint16_t sf7_post(sf_ctx_t *c, const char *method, const char *user, const char *body, femu_slice_t *rb) {
  char path[128];
  snprintf(path, sizeof(path), FSC_DOCS "%s", method);
  return fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", user, body, rb);
}

static void sf7_put(sf_ctx_t *c, const char *doc, const char *fields) {
  char body[2048];
  snprintf(body, sizeof(body), "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{%s}}}]}", doc, fields);
  femu_slice_t rb;
  uint16_t st = sf7_post(c, ":commit", "owner", body, &rb);
  if (st != 200U) fprintf(stderr, "put %s: %u %.*s\n", doc, st, (int)rb.len, (const char *)rb.ptr);
  CHECK(st == 200U);
}

/* The Admin SDK's `recursiveDelete(db.collection("c"))`: pages of the keys from `c/__id-9223372036854775808__` to
 * `c` NUL `/__id-9223372036854775808__` over every descendant, each page after the last document of the one before.
 * Every document ID sorts after the numeric IDs, whatever it starts with, so nothing is left. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_recursive_delete(void) {
  static const char *const k_ids[] = {"0doc", "9doc", "Adoc", "Zdoc", "_doc", "adoc", "zdoc", "\303\251doc"};
  static const char *const k_kept[] = {"b/0", "c!/x", "c0/0doc", "d/_"};
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    char doc[64], body[2048];
    femu_slice_t rb;
    for (size_t i = 0U; i < sizeof(k_ids) / sizeof(*k_ids); ++i) {
      snprintf(doc, sizeof(doc), "c/%s", k_ids[i]);
      sf7_put(&c, doc, "");
      snprintf(doc, sizeof(doc), "c/%s/sub/%s", k_ids[i], k_ids[i]);
      sf7_put(&c, doc, "");
    }
    for (size_t i = 0U; i < sizeof(k_kept) / sizeof(*k_kept); ++i) sf7_put(&c, k_kept[i], "");
    size_t deleted = 0U;
    char last[128] = "";
    for (;;) {
      char cursor[256] = "";
      if (last[0]) snprintf(cursor, sizeof(cursor), "\"startAt\":{\"before\":false,\"values\":[{\"referenceValue\":\"%s\"}]},", last);
      snprintf(body, sizeof(body),
               "{\"structuredQuery\":{\"from\":[{\"allDescendants\":true}],\"select\":{\"fields\":[{\"fieldPath\":\"__name__\"}]},"
               "\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":["
               "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"__name__\"},\"op\":\"GREATER_THAN_OR_EQUAL\",\"value\":{\"referenceValue\":\""
               SF4_NAME "c/__id-9223372036854775808__\"}}},"
               "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"__name__\"},\"op\":\"LESS_THAN\",\"value\":{\"referenceValue\":\""
               SF4_NAME "c\\u0000/__id-9223372036854775808__\"}}}]}},"
               "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"ASCENDING\"}],%s\"limit\":3}}", cursor);
      uint16_t st = sf7_post(&c, ":runQuery", "owner", body, &rb);
      if (st != 200U) fprintf(stderr, "strict %d: %u %.*s\n", strict, st, (int)rb.len, (const char *)rb.ptr);
      CHECK(st == 200U);
      size_t page = 0U;
      char writes[1024] = "{\"writes\":[";
      size_t w = strlen(writes);
      static const char kName[] = "\"name\":\"";
      char *names = (char *)malloc(rb.len + 1U);
      CHECK(names != NULL);
      memcpy(names, rb.ptr, rb.len);
      names[rb.len] = '\0';
      for (char *name = strstr(names, kName); name; name = strstr(name, kName)) {
        name += sizeof(kName) - 1U;
        size_t n = strcspn(name, "\"");
        snprintf(last, sizeof(last), "%.*s", (int)n, name);
        w = sf4_appendf(writes, sizeof(writes), w, "%s{\"delete\":\"%s\"}", page ? "," : "", last);
        page++;
      }
      free(names);
      if (page == 0U) break;
      (void)sf4_appendf(writes, sizeof(writes), w, "]}");
      CHECK(sf7_post(&c, ":commit", "owner", writes, &rb) == 200U);
      deleted += page;
    }
    CHECK(deleted == 2U * sizeof(k_ids) / sizeof(*k_ids));
    CHECK(sf7_post(&c, ":runQuery", "owner", "{\"structuredQuery\":{\"from\":[{\"allDescendants\":true}]}}", &rb) == 200U);
    for (size_t i = 0U; i < sizeof(k_kept) / sizeof(*k_kept); ++i) {
      snprintf(doc, sizeof(doc), SF4_NAME "%s\"", k_kept[i]);
      CHECK(fsc_has(rb, doc));
    }
    CHECK(!fsc_has(rb, SF4_NAME "c/"));
    sf_close(&c);
  }
}

/* A key of a filter is a position: production takes one no document can have, but refuses a name that is no document's
 * (firestore-production-matrix, write-reference-to-a-collection names the words). */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_filter_keys(void) {
  static const struct {
    const char *key;
    uint16_t strict_status;
    const char *text;
  } k_rows[] = {
      {SF4_NAME "c/__id7__", 200U, NULL},
      {SF4_NAME "c/__id-9223372036854775808__", 200U, NULL},
      {SF4_NAME "c\\u0000/__id-9223372036854775808__", 200U, NULL},
      {SF4_NAME "c/d/s/__id0__", 200U, NULL},
      {SF4_NAME "c/d/s\\u0000/__id0__", 200U, NULL},
      /* Only those two forms: any other name that is not one of a document is refused as before. */
      {SF4_NAME "__c__/__id7__", 400U, "because it is reserved"},
      {SF4_NAME "c/__d__", 400U, "reserved pattern"},
      {SF4_NAME "c/__id07__", 400U, "reserved pattern"},
      {SF4_NAME "c/__id9223372036854775808__", 400U, "reserved pattern"},
      {SF4_NAME "c/d\\u0000", 400U, "control character"},
      {SF4_NAME "\\u0000/d", 400U, NULL},
      {SF4_NAME "c\\u0000\\u0000/d", 400U, "control character"},
      {SF4_NAME "c\\n/d", 400U, "control character"},
      {SF4_NAME "c", 400U, "Document parent name"},
      {SF4_NAME "c/d/__id7__", 400U, "Document parent name"},
      {SF4_NAME "c/", 400U, NULL},
      {SF4_NAME "c//d/x", 400U, NULL},
      {SF4_NAME "c/..", 400U, NULL},
      {SF4_NAME "./__id7__", 400U, NULL},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "c/d", "");
    char body[1024];
    femu_slice_t rb;
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(*k_rows); ++i) {
      for (int in = 0; in <= 1; ++in) {
        snprintf(body, sizeof(body),
                 "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                 "\"__name__\"},\"op\":\"%s\",\"value\":%s{\"referenceValue\":\"%s\"}%s}}}}",
                 in ? "IN" : "GREATER_THAN", in ? "{\"arrayValue\":{\"values\":[" : "", k_rows[i].key, in ? "]}}" : "");
        uint16_t st = sf7_post(&c, ":runQuery", "owner", body, &rb);
        uint16_t want = strict ? k_rows[i].strict_status : 200U;
        if (st != want) fprintf(stderr, "filter key %s strict %d in %d: %u %.*s\n", k_rows[i].key, strict, in, st, (int)rb.len, (const char *)rb.ptr);
        CHECK(st == want);
        if (strict && k_rows[i].text) CHECK(fsc_has(rb, k_rows[i].text));
      }
    }
    /* Another database is refused in both profiles, a numeric ID or not. */
    CHECK(sf7_post(&c, ":runQuery", "owner",
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":"
                   "\"__name__\"},\"op\":\"GREATER_THAN\",\"value\":{\"referenceValue\":\"projects/p2/databases/(default)/documents/c/__id7__\"}}}}}",
                   &rb) == 400U);
    sf_close(&c);
  }
}

/* A cursor at a numeric ID is a position before every string ID, whatever byte the string starts with. It does not bound
 * the stored keys, which are in byte order: `0doc` and `Adoc` are stored before `__id0__`. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_numeric_cursor(void) {
  static const char *const k_ids[] = {"0doc", "Adoc", "adoc"};
  static const char *const k_numbers[] = {"-9223372036854775808", "-1", "0", "9223372036854775807"};
  enum { IDS = 3 };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    char doc[96], body[1024];
    femu_slice_t rb;
    for (size_t i = 0U; i < IDS; ++i) {
      snprintf(doc, sizeof(doc), "c/%s", k_ids[i]);
      sf7_put(&c, doc, "");
    }
    sf7_put(&c, "b/zdoc", "");
    sf7_put(&c, "d/0doc", "");
    for (size_t n = 0U; n < sizeof(k_numbers) / sizeof(*k_numbers); ++n) {
      for (int bits = 0; bits < 8; ++bits) {
        bool start = (bits & 1) != 0, before = (bits & 2) != 0, descending = (bits & 4) != 0;
        snprintf(body, sizeof(body),
                 "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},"
                 "\"direction\":\"%s\"}],\"%s\":{\"before\":%s,\"values\":[{\"referenceValue\":\"" SF4_NAME "c/__id%s__\"}]}}}",
                 descending ? "DESCENDING" : "ASCENDING", start ? "startAt" : "endAt", before ? "true" : "false", k_numbers[n]);
        uint16_t st = sf7_post(&c, ":runQuery", "owner", body, &rb);
        if (strict && descending) {
          CHECK(st == 400U && fsc_has(rb, "index"));
          continue;
        }
        CHECK(st == 200U);
        size_t want = start != descending ? IDS : 0U;
        size_t got = fsc_count(rb, "\"name\":\"");
        if (got != want) fprintf(stderr, "strict %d number %s bits %d: %zu documents, not %zu\n", strict, k_numbers[n], bits, got, want);
        CHECK(got == want);
        for (size_t i = 0U; want && i < IDS; ++i) {
          snprintf(doc, sizeof(doc), SF4_NAME "c/%s\"", k_ids[i]);
          CHECK(fsc_has(rb, doc));
        }
      }
    }
    /* A string ID, even one shaped almost like a number, still bounds the scan at its bytes. */
    CHECK(sf7_post(&c, ":runQuery", "owner",
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},"
                   "\"direction\":\"ASCENDING\"}],\"startAt\":{\"before\":true,\"values\":[{\"referenceValue\":\"" SF4_NAME
                   "c/_id0_\"}]}}}",
                   &rb) == 200U);
    CHECK(fsc_count(rb, "\"name\":\"") == 1U && fsc_has(rb, SF4_NAME "c/adoc\""));
    sf_close(&c);
  }
}

/* --- `retryTransaction` (reference core-firestore `store.rs` `retry_transaction`) --- */

/* `beginTransaction` over REST or gRPC, as the retry of `retry` unless it is empty; the token in base64, or the refusal's
 * text, in `out`. */
static uint32_t sf7_begin(sf_ctx_t *c, bool grpc, const char *database, bool read_only, const char *retry, char out[256]) {
  char body[512];
  femu_slice_t rb;
  if (!grpc) {
    char path[128];
    if (read_only) snprintf(body, sizeof(body), "{\"options\":{\"readOnly\":{}}}");
    else if (retry[0]) snprintf(body, sizeof(body), "{\"options\":{\"readWrite\":{\"retryTransaction\":\"%s\"}}}", retry);
    else snprintf(body, sizeof(body), "{\"options\":{\"readWrite\":{}}}");
    snprintf(path, sizeof(path), "/v1/projects/p1/databases/%s/documents:beginTransaction", database);
    uint16_t st = fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", "owner", body, &rb);
    CHECK(fsc_json_str(rb, st == 200U ? "transaction" : "message", out, 256U));
    return st == 200U ? 0U : st == 400U ? 3U : 99U;
  }
  uint8_t raw[FEMU_TX_TOKEN_BYTES], request[256], options[96], mode[64];
  size_t m = 0U;
  if (retry[0]) {
    femu_slice_t token;
    CHECK(femu_base64_std_decode(femu_slice_from_cstr(retry), &c->arena, &token) == FEMU_CRYPTO_OK && token.len <= 48U);
    m = fsc_pb_bytes(mode, 0U, 1U, (const char *)token.ptr, token.len);
  }
  char name[96];
  snprintf(name, sizeof(name), "projects/p1/databases/%s", database);
  size_t o = fsc_pb_bytes(options, 0U, read_only ? 2U : 3U, (const char *)mode, m);
  size_t n = fsc_pb_str(request, 0U, 1U, name);
  n = fsc_pb_bytes(request, n, 2U, options, o);
  const char *reason = NULL;
  femu_slice_t reply;
  uint32_t st = sf3_grpc(c, "BeginTransaction", request, n, &reason, &reply);
  if (st != 0U) {
    snprintf(out, 256U, "%s", reason ? reason : "");
    return st;
  }
  femu_slice_t text;
  CHECK(sf3_pb_extract_tx(reply, 1U, raw));
  CHECK(femu_base64_std_encode(femu_slice_from_bytes(raw, sizeof(raw)), &c->arena, &text) == FEMU_CRYPTO_OK && text.len < 256U);
  memcpy(out, text.ptr, text.len);
  out[text.len] = '\0';
  return 0U;
}

static void sf7_tx_read(sf_ctx_t *c, const char *token, const char *doc) {
  char body[512];
  femu_slice_t rb;
  snprintf(body, sizeof(body), "{\"documents\":[\"" SF4_NAME "%s\"],\"transaction\":\"%s\"}", doc, token);
  CHECK(sf7_post(c, ":batchGet", "owner", body, &rb) == 200U);
}

static uint16_t sf7_tx_commit(sf_ctx_t *c, const char *token, const char *doc, int value) {
  char body[768];
  femu_slice_t rb;
  snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "%s\",\"fields\":{\"n\":{"
                               "\"integerValue\":\"%d\"}}}}]}", token, doc, value);
  return sf7_post(c, ":commit", "owner", body, &rb);
}

/* A and B read one document; A's commit runs into B's lock and is ABORTED, with A still live. The retry of A gives A up:
 * once B is over, the retry commits at once. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_retry_releases_locks(void) {
  for (int row = 0; row < 8; row++) {
    const bool strict = (row & 1) != 0, grpc = (row & 2) != 0, b_commits = (row & 4) != 0;
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "r/d", "\"n\":{\"integerValue\":\"0\"}");
    char a[256], b[256], again[256], body[512];
    femu_slice_t rb;
    CHECK(sf7_begin(&c, grpc, "(default)", false, "", a) == 0U && sf7_begin(&c, grpc, "(default)", false, "", b) == 0U);
    sf7_tx_read(&c, a, "r/d");
    sf7_tx_read(&c, b, "r/d");
    CHECK(sf7_tx_commit(&c, a, "r/d", 1) == 409U);
    CHECK(sf7_begin(&c, grpc, "(default)", false, a, again) == 0U && strcmp(a, again) != 0);
    if (b_commits) {
      CHECK(sf7_tx_commit(&c, b, "r/d", 2) == 200U); /* The abandoned attempt no longer holds B up either. */
      sf7_tx_read(&c, again, "r/d");
    } else {
      sf7_tx_read(&c, again, "r/d");
      snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", b);
      CHECK(sf7_post(&c, ":rollback", "owner", body, &rb) == 200U);
    }
    CHECK(sf7_tx_commit(&c, a, "r/d", 9) != 200U); /* The abandoned attempt is over. */
    CHECK(sf7_tx_commit(&c, again, "r/d", 3) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/r/d", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"integerValue\":\"3\""));
    /* A committed attempt can be named too, and nothing holds the document once the last one is over. */
    CHECK(sf7_begin(&c, grpc, "(default)", false, again, b) == 0U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/r/d", "", "owner", "{\"fields\":{}}", &rb) == 200U);
    sf_close(&c);
  }
}

/* A token this database never issued and one of a read-only transaction, live or over, name no attempt to retry. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_retry_refusals(void) {
  for (int row = 0; row < 4; row++) {
    const bool strict = (row & 1) != 0, grpc = (row & 2) != 0;
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "r/d", "");
    char rw[256], ro[256], out[256], forged[256], body[512];
    femu_slice_t rb;
    CHECK(sf7_begin(&c, grpc, "(default)", false, "", rw) == 0U && sf7_begin(&c, grpc, "(default)", true, "", ro) == 0U);
    snprintf(forged, sizeof(forged), "%s", rw);
    forged[2] = forged[2] == 'A' ? 'B' : 'A';
    CHECK(sf7_begin(&c, grpc, "(default)", false, forged, out) == 3U && strcmp(out, "Invalid transaction.") == 0);
    CHECK(sf7_begin(&c, grpc, "(default)", false, ro, out) == 3U && strcmp(out, "Cannot retry a read-only transaction") == 0);
    snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", ro);
    CHECK(sf7_post(&c, ":rollback", "owner", body, &rb) == 200U);
    CHECK(sf7_begin(&c, grpc, "(default)", false, ro, out) == 3U && strcmp(out, "Cannot retry a read-only transaction") == 0);
    /* The refusals leave the live transaction alone. */
    sf7_tx_read(&c, rw, "r/d");
    CHECK(sf7_tx_commit(&c, rw, "r/d", 1) == 200U);
    sf_close(&c);
  }
  /* An attempt idle for 90 seconds is over in one profile and live in the other. One that is over answers as before
   * after its retry. */
  for (int strict = 0; strict <= 1; strict++) {
    char answers[2][512];
    uint16_t status[2];
    for (int retried = 0; retried <= 1; retried++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      sf7_put(&c, "r/d", "");
      char old[256], again[256], body[768];
      femu_slice_t rb;
      CHECK(sf7_begin(&c, false, "(default)", false, "", old) == 0U);
      sf7_tx_read(&c, old, "r/d");
      c.now = femu_i128_from_sec_nanos(femu_services_i128_to_ts(c.now).seconds + 90, 0U);
      if (retried) CHECK(sf7_begin(&c, false, "(default)", false, old, again) == 0U);
      snprintf(body, sizeof(body), "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "r/d\",\"fields\":{}}}]}", old);
      status[retried] = sf7_post(&c, ":commit", "owner", body, &rb);
      snprintf(answers[retried], sizeof(answers[retried]), "%.*s", (int)rb.len, (const char *)rb.ptr);
      sf_close(&c);
    }
    CHECK((status[0] == 200U) == (strict != 0) && status[1] != 200U);
    if (!strict && strcmp(answers[0], answers[1]) != 0) fprintf(stderr, "expired attempt: %s | %s\n", answers[0], answers[1]);
    CHECK((strcmp(answers[0], answers[1]) == 0) == !strict);
  }
}

/* --- Arrays compared with arrays --- */

static size_t sf7_arena_bytes(const femu_arena_t *arena) {
  size_t bytes = 0U;
  for (const femu_arena_chunk_t *chunk = arena->head; chunk; chunk = chunk->next) bytes += chunk->cap;
  return bytes;
}

/* `{"integerValue":"<from>"},...`, `count` values from `from` by `step`. */
static size_t sf7_integers(char *out, size_t cap, size_t n, long from, long step, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    n = sf4_appendf(out, cap, n, "%s{\"integerValue\":\"%ld\"}", i ? "," : "", from + step * (long)i);
  }
  return n;
}

static size_t sf7_count(femu_slice_t body, const char *needle) {
  size_t found = 0U, len = strlen(needle);
  for (size_t i = 0U; i + len <= body.len; i++) found += memcmp(body.ptr + i, needle, len) == 0;
  return found;
}

/* What the array transforms and the list operators of a query take for equal: numbers by value across the two number types, and NaN
 * with NaN in a transform but with nothing in a query. The base keeps its duplicates and both keep their order. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_array_equality(void) {
  static const char k_base[] =
      "{\"integerValue\":\"1\"},{\"stringValue\":\"a\"},{\"integerValue\":\"1\"},{\"doubleValue\":\"NaN\"},{\"nullValue\":null},"
      "{\"timestampValue\":\"2020-01-01T00:00:00Z\"},{\"mapValue\":{\"fields\":{\"k\":{\"integerValue\":\"2\"}}}}";
  static const struct {
    const char *op, *operands, *want;
  } k_rows[] = {
      {"appendMissingElements", "{\"doubleValue\":1.0},{\"stringValue\":\"b\"},{\"doubleValue\":2.0},{\"integerValue\":\"2\"},{\"stringValue\":\"b\"},"
       "{\"stringValue\":\"a\"},{\"doubleValue\":\"NaN\"},{\"nullValue\":null},{\"stringValue\":\"0\"}",
       "1 a 1 NaN null 2020-01-01T00:00:00Z {k:2} b 2.0 0"},
      {"appendMissingElements", "{\"mapValue\":{\"fields\":{\"k\":{\"doubleValue\":2.0}}}},{\"booleanValue\":false}", "1 a 1 NaN null 2020-01-01T00:00:00Z {k:2} false"},
      {"removeAllFromArray", "{\"doubleValue\":1.0},{\"nullValue\":null},{\"mapValue\":{\"fields\":{\"k\":{\"doubleValue\":2.0}}}}", "a NaN 2020-01-01T00:00:00Z"},
      {"removeAllFromArray", "{\"doubleValue\":\"NaN\"},{\"stringValue\":\"A\"}", "1 a 1 null 2020-01-01T00:00:00Z {k:2}"},
      {"removeAllFromArray", "", "1 a 1 NaN null 2020-01-01T00:00:00Z {k:2}"},
      {"appendMissingElements", "", "1 a 1 NaN null 2020-01-01T00:00:00Z {k:2}"},
  };
  static const struct {
    const char *op, *value;
    bool match;
  } k_queries[] = {
      {"ARRAY_CONTAINS", "{\"doubleValue\":1.0}", true},
      {"ARRAY_CONTAINS", "{\"stringValue\":\"b\"}", false},
      {"ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[{\"stringValue\":\"b\"},{\"stringValue\":\"a\"}]}}", true},
      {"ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[{\"stringValue\":\"b\"},{\"stringValue\":\"c\"}]}}", false},
      {"ARRAY_CONTAINS_ANY", "{\"arrayValue\":{\"values\":[{\"doubleValue\":\"NaN\"},{\"stringValue\":\"c\"}]}}", false},
      {"IN", "{\"arrayValue\":{\"values\":[{\"stringValue\":\"b\"},{\"integerValue\":\"1\"}]}}", false},
  };
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  char fields[1024], body[2048];
  femu_slice_t rb;
  snprintf(fields, sizeof(fields), "\"v\":{\"arrayValue\":{\"values\":[%s]}}", k_base);
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(*k_rows); i++) {
    sf7_put(&c, "a/d", fields);
    snprintf(body, sizeof(body), "{\"writes\":[{\"transform\":{\"document\":\"" SF4_NAME "a/d\",\"fieldTransforms\":[{\"fieldPath\":\"v\",\"%s\":{"
                                 "\"values\":[%s]}}]}}]}", k_rows[i].op, k_rows[i].operands);
    CHECK(sf7_post(&c, ":commit", "owner", body, &rb) == 200U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/a/d", "", "owner", NULL, &rb) == 200U);
    /* Spell the values in one line. */
    femu_json_val_t doc;
    CHECK(femu_json_parse(rb, &c.arena, &doc) == FEMU_JSON_OK);
    const femu_json_val_t *v = femu_json_object_get(femu_json_object_get(&doc, femu_slice_from_cstr("fields")), femu_slice_from_cstr("v"));
    v = femu_json_object_get(femu_json_object_get(v, femu_slice_from_cstr("arrayValue")), femu_slice_from_cstr("values"));
    char got[256] = "";
    size_t n = 0U;
    for (size_t k = 0U; v && k < v->u.array_val.count; k++) {
      const femu_json_val_t *item = &v->u.array_val.items[k];
      CHECK(item->kind == FEMU_JSON_OBJECT && item->u.object_val.count == 1U);
      const char *sep = k ? " " : "";
      femu_slice_t kind = item->u.object_val.members[0].key;
      const femu_json_val_t *value = item->u.object_val.members[0].value;
      if (value->kind == FEMU_JSON_STRING) n = sf4_appendf(got, sizeof(got), n, "%s%.*s", sep, (int)value->u.str_val.len, (const char *)value->u.str_val.ptr);
      else if (femu_slice_eq(kind, femu_slice_from_cstr("doubleValue"))) n = sf4_appendf(got, sizeof(got), n, "%s2.0", sep);
      else if (femu_slice_eq(kind, femu_slice_from_cstr("booleanValue"))) n = sf4_appendf(got, sizeof(got), n, "%sfalse", sep);
      else n = sf4_appendf(got, sizeof(got), n, "%s%s", sep, value->kind == FEMU_JSON_NULL ? "null" : "{k:2}");
    }
    if (strcmp(got, k_rows[i].want) != 0) fprintf(stderr, "array transform %zu: %s\n", i, got);
    CHECK(strcmp(got, k_rows[i].want) == 0);
  }
  sf7_put(&c, "a/d", fields);
  for (size_t i = 0U; i < sizeof(k_queries) / sizeof(*k_queries); i++) {
    snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"a\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"v\"},"
                                 "\"op\":\"%s\",\"value\":%s}}}}", k_queries[i].op, k_queries[i].value);
    CHECK(sf7_post(&c, ":runQuery", "owner", body, &rb) == 200U);
    if (fsc_has(rb, "a/d") != k_queries[i].match) fprintf(stderr, "array query %zu\n", i);
    CHECK(fsc_has(rb, "a/d") == k_queries[i].match);
  }
  sf_close(&c);
}

/* 28,000 elements against 500 and 10,000 operands, and 40 such documents against 30 candidates none of which is there:
 * the arena holds the parsed request and the answer, not a pair of keys for each comparison. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_array_memory(void) {
  enum { BASE = 28000, UNION = 500, REMOVE = 10000, DOCS = 40, CAP = 2000000 };
  char *body = (char *)malloc(CAP);
  CHECK(body != NULL);
  femu_slice_t rb;
  sf_ctx_t c;
  for (int step = 0; step < 2; step++) {
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    size_t n = sf4_appendf(body, CAP, 0U, "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "m/d\",\"fields\":{\"v\":{\"arrayValue\":{\"values\":[");
    n = sf7_integers(body, CAP, n, 0, 1, BASE);
    (void)sf4_appendf(body, CAP, n, "]}}}}}]}");
    CHECK(sf7_post(&c, ":commit", "owner", body, &rb) == 200U);
    femu_arena_destroy(&c.arena);
    CHECK(femu_arena_init(&c.arena, 262144U));
    n = sf4_appendf(body, CAP, 0U, "{\"writes\":[{\"transform\":{\"document\":\"" SF4_NAME "m/d\",\"fieldTransforms\":[{\"fieldPath\":\"v\",\"%s\":{"
                                   "\"values\":[", step ? "removeAllFromArray" : "appendMissingElements");
    /* Half of the operands are in the base. */
    n = sf7_integers(body, CAP, n, step ? BASE - REMOVE / 2 : BASE - UNION / 2, 1, step ? REMOVE : UNION);
    (void)sf4_appendf(body, CAP, n, "]}}]}}]}");
    CHECK(sf7_post(&c, ":commit", "owner", body, &rb) == 200U);
    size_t used = sf7_arena_bytes(&c.arena);
    if (used > 64U << 20U) fprintf(stderr, "array transform %d: arena of %zu bytes\n", step, used);
    CHECK(used <= 64U << 20U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/m/d", "", "owner", NULL, &rb) == 200U);
    CHECK(sf7_count(rb, "integerValue") == (step ? BASE - REMOVE / 2 : BASE + UNION / 2));
    sf_close(&c);
  }
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  size_t n = sf4_appendf(body, CAP, 0U, "{\"writes\":[");
  for (int d = 0; d < DOCS; d++) {
    n = sf4_appendf(body, CAP, n, "%s{\"update\":{\"name\":\"" SF4_NAME "m/d%d\",\"fields\":{\"v\":{\"arrayValue\":{\"values\":[", d ? "," : "", d);
    n = sf7_integers(body, CAP, n, 0, 1, 1000U);
    n = sf4_appendf(body, CAP, n, "]}}}}}");
  }
  (void)sf4_appendf(body, CAP, n, "]}");
  CHECK(sf7_post(&c, ":commit", "owner", body, &rb) == 200U);
  for (int any = 0; any <= 1; any++) {
    femu_arena_destroy(&c.arena);
    CHECK(femu_arena_init(&c.arena, 262144U));
    n = sf4_appendf(body, CAP, 0U, "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"m\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"v\"},"
                                   "\"op\":\"%s\",\"value\":{\"arrayValue\":{\"values\":[", any ? "ARRAY_CONTAINS_ANY" : "IN");
    n = sf7_integers(body, CAP, n, -30, 1, 30U);
    (void)sf4_appendf(body, CAP, n, "]}}}}}}");
    CHECK(sf7_post(&c, ":runQuery", "owner", body, &rb) == 200U && !fsc_has(rb, "m/d"));
    size_t used = sf7_arena_bytes(&c.arena);
    if (used > 2U << 20U) fprintf(stderr, "array query %d: arena of %zu bytes\n", any, used);
    CHECK(used <= 2U << 20U);
  }
  sf_close(&c);
  free(body);
}

/* --- The proof of a `list` rule from the query's filters --- */

#define SF7_S(v) "{\"stringValue\":\"" v "\"}"
#define SF7_I(v) "{\"integerValue\":\"" v "\"}"
#define SF7_D(v) "{\"doubleValue\":" v "}"
#define SF7_L(v) "{\"arrayValue\":{\"values\":[" v "]}}"
#define SF7_M(v) "{\"mapValue\":{\"fields\":{" v "}}}"
#define SF7_F(field, op, v) "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" field "\"},\"op\":\"" op "\",\"value\":" v "}}"
#define SF7_U(field, op) "{\"unaryFilter\":{\"field\":{\"fieldPath\":\"" field "\"},\"op\":\"" op "\"}}"
#define SF7_AND(v) "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" v "]}}"
#define SF7_OR(v) "{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[" v "]}}"
#define SF7_EQ(field, v) SF7_F(field, "EQUAL", v)

/* runQuery on collection `col` with `where` (a JSON filter, or NULL) in the order of `order` (a field, or NULL). */
static uint16_t sf7_list(sf_ctx_t *c, const char *bearer, const char *col, const char *where, const char *order, femu_slice_t *rb) {
  char body[4096];
  size_t n = sf4_appendf(body, sizeof(body), 0U, "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"%s\"}]", col);
  if (where != NULL) n = sf4_appendf(body, sizeof(body), n, ",\"where\":%s", where);
  if (order != NULL) n = sf4_appendf(body, sizeof(body), n, ",\"orderBy\":[{\"field\":{\"fieldPath\":\"%s\"}}]", order);
  (void)sf4_appendf(body, sizeof(body), n, "}}");
  return sf7_post(c, ":runQuery", bearer, body, rb);
}

typedef struct {
  const char *rule; /* The condition of `allow list`; `D` is `resource.data`, `U` is `request.auth.uid`. */
  const char *where, *order;
  uint16_t status;
} sf7_proof_row_t;

/* Reference adapter-grpc `rules.rs` `abstract_resource` over the disjuncts of core-firestore `query.rs` `dnf_of`. The
 * rows named after a step are recorded production answers (`fs-rules-v1/diffs/queries`, `fs-rules-v1/shapes`). */
static const sf7_proof_row_t k_sf7_proofs[] = {
    /* Nested field paths. */
    {"D.owner.id == U", SF7_EQ("owner.id", SF7_S("alice")), NULL, 200U},
    {"D.owner.id == U", SF7_EQ("owner.id", SF7_S("bob")), NULL, 403U},
    {"D.owner.id == U", SF7_EQ("owner.other", SF7_S("alice")), NULL, 403U},
    {"D.owner.id == U", SF7_EQ("`owner.id`", SF7_S("alice")), NULL, 403U},
    {"D['owner.id'] == U", SF7_EQ("`owner.id`", SF7_S("alice")), NULL, 200U},
    {"D.owner.id == U", SF7_EQ("owner", SF7_M("\"id\":" SF7_S("alice"))), NULL, 200U},
    {"D.a.b.c == 1 && D.a.b.d == 2", SF7_AND(SF7_EQ("a.b.c", SF7_I("1")) "," SF7_EQ("a.b.d", SF7_I("2"))), NULL, 200U},
    {"D.members[U].role in ['ADMIN', 'EDITOR']", SF7_F("members.alice.role", "IN", SF7_L(SF7_S("ADMIN") "," SF7_S("EDITOR"))), NULL, 200U},
    {"D.members[U].role in ['ADMIN', 'EDITOR']", SF7_F("members.alice.role", "IN", SF7_L(SF7_S("ADMIN") "," SF7_S("VIEWER"))), NULL, 403U},
    {"D.members[U].role == 'ADMIN'", SF7_F("members.bob.role", "IN", SF7_L(SF7_S("ADMIN"))), NULL, 403U},
    /* members-guarded-in: the constrained key is in the partial map. */
    {"U in D.members && D.members[U].role in ['ADMIN']", SF7_F("members.alice.role", "IN", SF7_L(SF7_S("ADMIN"))), NULL, 200U},
    {"'bob' in D.members", SF7_F("members.alice.role", "IN", SF7_L(SF7_S("ADMIN"))), NULL, 403U},
    {"D.owner is map", SF7_EQ("owner.id", SF7_S("alice")), NULL, 200U},
    {"D.owner != null", SF7_EQ("owner.id", SF7_S("alice")), NULL, 200U},
    {"D.owner.size() == 1", SF7_EQ("owner.id", SF7_S("alice")), NULL, 403U},
    {"D.owner.keys().hasOnly(['id'])", SF7_EQ("owner.id", SF7_S("alice")), NULL, 403U},
    {"D.owner.get('id', '') == U", SF7_EQ("owner.id", SF7_S("alice")), NULL, 200U},
    {"D.owner.get('x', U) == U", SF7_EQ("owner.id", SF7_S("alice")), NULL, 403U},
    {"D.owner != {'id': 'bob'}", SF7_EQ("owner.id", SF7_S("alice")), NULL, 200U},
    {"D.owner != {'id': 'alice'}", SF7_EQ("owner.id", SF7_S("alice")), NULL, 403U},
    {"D.owner == {'id': 'alice'}", SF7_EQ("owner.id", SF7_S("alice")), NULL, 403U},
    /* Escaped names, each read into the same scratch bytes. */
    {"D['a`b'] == 1 && D['c`d'] == 2", SF7_AND(SF7_EQ("`a\\\\`b`", SF7_I("1")) "," SF7_EQ("`c\\\\`d`", SF7_I("2"))), NULL, 200U},
    {"D['a`b'] == 2", SF7_AND(SF7_EQ("`a\\\\`b`", SF7_I("1")) "," SF7_EQ("`c\\\\`d`", SF7_I("2"))), NULL, 403U},
    /* `in`: a disjunct per value. */
    {"D.status in ['a', 'b', 'c']", SF7_F("status", "IN", SF7_L(SF7_S("a") "," SF7_S("b"))), NULL, 200U},
    {"D.status in ['a', 'b']", SF7_F("status", "IN", SF7_L(SF7_S("a") "," SF7_S("z"))), NULL, 403U},
    {"D.n is number", SF7_F("n", "IN", SF7_L(SF7_I("1") "," SF7_I("2"))), NULL, 200U},
    {"D.n is int", SF7_F("n", "IN", SF7_L(SF7_I("1") "," SF7_I("2"))), NULL, 403U},
    /* `array-contains` and `array-contains-any`. */
    {"U in D.members", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 200U},
    {"U in D.members", SF7_F("members", "ARRAY_CONTAINS", SF7_S("bob")), NULL, 403U},
    {"!('bob' in D.members)", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"D.members.hasAny([U, 'x'])", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 200U},
    {"D.members.hasAll([U])", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 200U},
    {"D.members.hasAll([U, 'bob'])", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"D.members.hasAll([U, 'bob'])", SF7_F("members", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("alice") "," SF7_S("bob"))), NULL, 403U},
    {"D.members.hasOnly([U])", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"!D.members.hasAny(['bob'])", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"D.members.size() == 1", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"D.members[0] == U", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 403U},
    {"D.members is list", SF7_F("members", "ARRAY_CONTAINS", SF7_S("alice")), NULL, 200U},
    {"D.tags.hasAny(['x', 'y'])", SF7_F("tags", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("x") "," SF7_S("y"))), NULL, 200U},
    {"D.tags.hasAny(['x', 'y'])", SF7_F("tags", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("x") "," SF7_S("z"))), NULL, 403U},
    {"'x' in D.tags || 'y' in D.tags", SF7_F("tags", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("x") "," SF7_S("y"))), NULL, 200U},
    {"'x' in D.tags", SF7_F("tags", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("x") "," SF7_S("y"))), NULL, 403U},
    {"D.m.tags.hasAny(['x'])", SF7_F("m.tags", "ARRAY_CONTAINS", SF7_S("x")), NULL, 200U},
    /* Ranges. */
    {"D.n >= 10", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 200U},
    {"D.n > 10", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 200U},
    {"D.n > 10", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 403U},
    {"D.n >= 10", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 200U},
    {"D.n > 9.5", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 200U},
    {"10 <= D.n", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 200U},
    {"10 >= D.n", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 403U},
    {"D.n >= 11", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 403U},
    {"!(D.n < 10)", SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")), NULL, 200U},
    {"D.n < 10", SF7_F("n", "LESS_THAN", SF7_I("10")), NULL, 200U},
    {"D.n < 10", SF7_F("n", "LESS_THAN_OR_EQUAL", SF7_I("10")), NULL, 403U},
    {"D.n <= 10", SF7_F("n", "LESS_THAN_OR_EQUAL", SF7_I("10")), NULL, 200U},
    {"D.n != 3 && D.n is number", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 200U},
    {"D.n is int", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 403U},
    {"D.n != null && D.n != 'x'", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 200U},
    {"D.n > 'x'", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 403U},
    {"!(D.n in [1, 2, 'x'])", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 200U},
    {"!(D.n in [1, 11])", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 403U},
    {"D.n == 10", SF7_AND(SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("10")) "," SF7_F("n", "LESS_THAN_OR_EQUAL", SF7_I("10"))), NULL, 200U},
    {"D.n >= 1 && D.n < 10", SF7_AND(SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("1")) "," SF7_F("n", "LESS_THAN", SF7_I("10"))), NULL, 200U},
    {"D.n >= 1 && D.n < 5", SF7_AND(SF7_F("n", "GREATER_THAN_OR_EQUAL", SF7_I("1")) "," SF7_F("n", "LESS_THAN", SF7_I("10"))), NULL, 403U},
    /* A range and `!=` on one field: the excluded value says nothing about an order. */
    {"!(D.n < 5)", SF7_AND(SF7_F("n", "GREATER_THAN", SF7_I("1")) "," SF7_F("n", "NOT_EQUAL", SF7_I("5"))), NULL, 403U},
    {"D.n > 1 && D.n != 5", SF7_AND(SF7_F("n", "GREATER_THAN", SF7_I("1")) "," SF7_F("n", "NOT_EQUAL", SF7_I("5"))), NULL, 200U},
    /* No value is in two ranges of different types, nor beside NaN. */
    {"D.n is number", SF7_AND(SF7_F("n", "GREATER_THAN", SF7_I("1")) "," SF7_F("n", "LESS_THAN", SF7_S("x"))), NULL, 403U},
    {"D.n is string", SF7_AND(SF7_F("n", "GREATER_THAN", SF7_I("1")) "," SF7_F("n", "LESS_THAN", SF7_S("x"))), NULL, 403U},
    {"!(D.n is number)", SF7_AND(SF7_F("n", "GREATER_THAN", SF7_I("1")) "," SF7_F("n", "LESS_THAN", SF7_S("x"))), NULL, 403U},
    {"D.n is number", SF7_F("n", "GREATER_THAN", SF7_D("\"NaN\"")), NULL, 403U},
    {"!(D.n < 'x')", SF7_F("n", "GREATER_THAN", SF7_I("1")), NULL, 403U},
    {"D.n + 1 > 10", SF7_F("n", "GREATER_THAN", SF7_I("10")), NULL, 403U},
    {"D.at < request.time", SF7_F("at", "LESS_THAN", "{\"timestampValue\":\"2001-01-01T00:00:00Z\"}"), NULL, 200U},
    {"D.at < request.time", SF7_F("at", "GREATER_THAN", "{\"timestampValue\":\"2001-01-01T00:00:00Z\"}"), NULL, 403U},
    {"D.s >= 'b' && D.s is string", SF7_F("s", "GREATER_THAN_OR_EQUAL", SF7_S("b")), NULL, 200U},
    {"D.s.matches('b.*')", SF7_AND(SF7_F("s", "GREATER_THAN_OR_EQUAL", SF7_S("b")) "," SF7_F("s", "LESS_THAN", SF7_S("c"))), NULL, 403U},
    /* `!=` and `not-in`. */
    {"D.status != 'draft'", SF7_F("status", "NOT_EQUAL", SF7_S("draft")), NULL, 200U},
    {"!(D.status == 'draft')", SF7_F("status", "NOT_EQUAL", SF7_S("draft")), NULL, 200U},
    {"D.status != 'other'", SF7_F("status", "NOT_EQUAL", SF7_S("draft")), NULL, 403U},
    {"D.status == 'other'", SF7_F("status", "NOT_EQUAL", SF7_S("draft")), NULL, 403U},
    {"D.status != 'a' && 'b' != D.status", SF7_F("status", "NOT_IN", SF7_L(SF7_S("a") "," SF7_S("b"))), NULL, 200U},
    {"!(D.status in ['a', 'b'])", SF7_F("status", "NOT_IN", SF7_L(SF7_S("a") "," SF7_S("b"))), NULL, 200U},
    {"!(D.status in ['a', 'c'])", SF7_F("status", "NOT_IN", SF7_L(SF7_S("a") "," SF7_S("b"))), NULL, 403U},
    {"D.status is string", SF7_F("status", "NOT_EQUAL", SF7_S("draft")), NULL, 403U},
    {"D.n != 1.0", SF7_F("n", "NOT_EQUAL", SF7_I("1")), NULL, 200U},
    {"D.m != {'k': 'x'}", SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_S("x"))), NULL, 200U},
    {"D.m != {'k': 'x'} && D.m.k == 'x'",
     SF7_AND(SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_S("x"))) "," SF7_EQ("m.k", SF7_S("x"))), NULL, 200U},
    {"'j' in D.m", SF7_AND(SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_S("x"))) "," SF7_EQ("m.k", SF7_S("x"))), NULL, 403U},
    {"!('j' in D.m)", SF7_AND(SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_S("x"))) "," SF7_EQ("m.k", SF7_S("x"))), NULL, 403U},
    /* An OR below an AND: every disjunct. */
    {"D.owner == U && (D.public == true || D.open == true)",
     SF7_AND(SF7_EQ("owner", SF7_S("alice")) "," SF7_OR(SF7_EQ("public", "{\"booleanValue\":true}") "," SF7_EQ("open", "{\"booleanValue\":true}"))), NULL, 200U},
    {"D.owner == U && D.public == true",
     SF7_AND(SF7_EQ("owner", SF7_S("alice")) "," SF7_OR(SF7_EQ("public", "{\"booleanValue\":true}") "," SF7_EQ("open", "{\"booleanValue\":true}"))), NULL, 403U},
    {"D.owner == U", SF7_AND(SF7_EQ("n", SF7_I("1")) "," SF7_OR(SF7_EQ("owner", SF7_S("alice")) "," SF7_EQ("owner", SF7_S("bob")))), NULL, 403U},
    {"D.owner == U || D.editor == U",
     SF7_OR(SF7_AND(SF7_EQ("owner", SF7_S("alice")) "," SF7_EQ("n", SF7_I("1"))) "," SF7_EQ("editor", SF7_S("alice"))), NULL, 200U},
    {"D.owner == U || D.editor == U",
     SF7_OR(SF7_AND(SF7_EQ("owner", SF7_S("alice")) "," SF7_EQ("n", SF7_I("1"))) "," SF7_EQ("viewer", SF7_S("alice"))), NULL, 403U},
    /* Nothing of one disjunct is left over in the next, shorter one. */
    {"D.n == 1", SF7_OR(SF7_AND(SF7_EQ("owner", SF7_S("alice")) "," SF7_EQ("n", SF7_I("1"))) "," SF7_EQ("viewer", SF7_S("alice"))), NULL, 403U},
    /* An unconstrained key is absent, and its value is not known (blocked-nofilter, FS-RULES-SHAPES). */
    {"!('blocked' in D)", NULL, NULL, 200U},
    {"'owner' in D", NULL, NULL, 403U},
    {"'owner' in D", SF7_EQ("owner", SF7_S("x")), NULL, 200U},
    {"!('blocked' in D) || D.blocked == false", SF7_EQ("a", SF7_I("1")), NULL, 200U},
    {"D.blocked == false", SF7_EQ("a", SF7_I("1")), NULL, 403U},
    {"D.blocked != true", SF7_EQ("a", SF7_I("1")), NULL, 403U},
    {"D['blocked'] != true", NULL, NULL, 403U},
    {"!(D.blocked == true)", NULL, NULL, 403U},
    {"!('blocked' in D)", SF7_EQ("blocked", "{\"booleanValue\":false}"), NULL, 403U},
    {"!('blocked' in D)", SF7_U("blocked", "IS_NOT_NULL"), NULL, 403U},
    {"'blocked' in D", SF7_U("blocked", "IS_NOT_NULL"), NULL, 200U},
    {"!('blocked' in D)", NULL, "blocked", 403U},
    {"'n' in D", NULL, "n", 200U},
    {"D.n != null", NULL, "n", 403U},
    {"D.keys().hasOnly(['a'])", SF7_EQ("a", SF7_I("1")), NULL, 200U},
    {"D.keys().hasOnly(['b'])", SF7_EQ("a", SF7_I("1")), NULL, 403U},
    {"D.size() == 1", SF7_EQ("a", SF7_I("1")), NULL, 200U},
    {"D.size() == 0", SF7_EQ("a", SF7_I("1")), NULL, 403U},
    {"D.size() > 0", NULL, NULL, 403U},
    {"D.get('blocked', false) == false", SF7_EQ("a", SF7_I("1")), NULL, 200U},
    {"D.get('a', 0) == 1", NULL, NULL, 403U},
    {"D.get('a', 0) == 1", SF7_EQ("a", SF7_I("1")), NULL, 200U},
    {"resource.get(['data', 'owner'], U) == U", NULL, NULL, 403U},
    {"resource != null && D != null", NULL, NULL, 200U},
    /* An equality with one value. */
    {"D.a == 1 && D.b == 'x'", SF7_AND(SF7_EQ("a", SF7_I("1")) "," SF7_EQ("b", SF7_S("x"))), NULL, 200U},
    {"D.a == null", SF7_U("a", "IS_NULL"), NULL, 200U},
    {"D.a.b == null", SF7_U("a.b", "IS_NULL"), NULL, 200U},
    {"D.a is int", SF7_EQ("a", SF7_I("1")), NULL, 403U},
    {"string(D.a) == '0'", SF7_EQ("a", SF7_I("0")), NULL, 403U},
    {"1.0 / D.a > 0.0", SF7_EQ("a", SF7_I("0")), NULL, 403U},
    {"D.m != {'p': [1.0]}", SF7_EQ("m.p", SF7_L(SF7_I("1"))), NULL, 403U},
    {"{'v': 1} in D.tags", SF7_F("tags", "ARRAY_CONTAINS", SF7_M("\"v\":" SF7_I("1"))), NULL, 403U},
    {"{'v': 'x'} in D.tags", SF7_F("tags", "ARRAY_CONTAINS", SF7_M("\"v\":" SF7_S("x"))), NULL, 200U},
    {"[D.a] == [1]", SF7_F("a", "GREATER_THAN", SF7_I("0")), NULL, 403U},
};

static bool sf7_word(char ch) {
  return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

/* `rule` with `D` and `U` written out, as the condition of `/<col>/{d}`. */
static size_t sf7_match(char *out, size_t cap, size_t n, const char *col, const char *methods, const char *rule) {
  n = sf4_appendf(out, cap, n, "match /%s/{d} { allow %s: if ", col, methods);
  for (const char *s = rule; *s; s++) {
    bool alone = (s == rule || !sf7_word(s[-1])) && !sf7_word(s[1]) && s[1] != '\'';
    n = alone && *s == 'D' ? sf4_appendf(out, cap, n, "resource.data")
        : alone && *s == 'U' ? sf4_appendf(out, cap, n, "request.auth.uid")
                             : sf4_appendf(out, cap, n, "%c", *s);
  }
  return sf4_appendf(out, cap, n, "; } ");
}

static void sf7_rules(sf_ctx_t *c, const char *matches) {
  static char src[32768];
  snprintf(src, sizeof(src), "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { %s } }", matches);
  femu_cel_err_t err = femu_services_set_rules(&c->svc, femu_slice_from_cstr(src), NULL, NULL);
  if (err != FEMU_CEL_OK) fprintf(stderr, "rules %d: %s\n", (int)err, src);
  CHECK(err == FEMU_CEL_OK);
}

static FEMU_TEST_NOINLINE void test_strict_firestore_7_list_proofs(void) {
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 123456789U);
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, femu_i128_from_sec_nanos(1893456000LL, 0U), "PATCH",
                  "/v1/projects/p1/databases/future/documents/t/a", "", "owner", "{}", &rb) == 200U);
    femu_fs_timeline_reset_database(&c.svc, femu_slice_from_cstr("p1"), femu_slice_from_cstr("future"), true);
    femu_services_bump_incarnation(&c.svc);
    sf7_rules(&c, "match /t/{id} { allow write: if request.resource.data.ts == request.time; allow read: if resource.data.ts <= request.time; }");
    const char *write = "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/t/a\"},\"updateTransforms\":[{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"}]}]}";
    for (int i = 0; i < 2; i++) {
      CHECK(sf7_post(&c, ":commit", NULL, write, &rb) == 200U);
      CHECK(fsc_has(rb, i ? "12:01:00.123457Z" : "12:01:00.123456Z"));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/t/a", "", NULL, "", &rb) == 200U);
      CHECK(sf7_list(&c, NULL, "t", SF7_F("ts", "LESS_THAN_OR_EQUAL", "{\"timestampValue\":\"2026-08-29T12:01:00.123456Z\"}"), NULL, &rb) == 200U);
    }
    sf_close(&c);
  }
  size_t wrong = 0U;
  /* The coverage report names a value known in part by its type. */
  CHECK(femu_report_composite(FEMU_CEL_VAL_PARTIAL_LIST) == femu_report_composite(FEMU_CEL_VAL_LIST));
  CHECK(femu_report_composite(FEMU_CEL_VAL_PARTIAL_MAP_EXCLUDING) == femu_report_composite(FEMU_CEL_VAL_MAP));
  CHECK(femu_report_composite(FEMU_CEL_VAL_QUERY_DATA) == femu_report_composite(FEMU_CEL_VAL_MAP));
  CHECK(femu_report_composite(FEMU_CEL_VAL_BOUNDED) == 11U && femu_report_composite(FEMU_CEL_VAL_FRAGMENT) == 11U);
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    const char *alice = sf_user(&c, "alice");
    for (size_t i = 0U; i < sizeof(k_sf7_proofs) / sizeof(*k_sf7_proofs); i++) {
      const sf7_proof_row_t *row = &k_sf7_proofs[i];
      char match[1024];
      (void)sf7_match(match, sizeof(match), 0U, "q", "list", row->rule);
      sf7_rules(&c, match);
      femu_slice_t rb;
      uint16_t got = sf7_list(&c, alice, "q", row->where, row->order, &rb);
      if (got == row->status) continue;
      wrong++;
      fprintf(stderr, "list proof (strict %d) %s | %s | %s: %u, want %u\n", strict, row->rule, row->where ? row->where : "-",
              row->order ? row->order : "-", got, row->status);
    }
    sf_close(&c);
  }
  CHECK(wrong == 0U);
}

/* One row for each pair of verification/pict/firestore-rules-list-proof.tsv. A condition holds for the list when the
 * filter alone implies it, and a branch without the filter implies nothing. A list known by some members compares with
 * no value, as in the reference. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_list_proof_pairs(void) {
  static const struct {
    const char *name, *op, *value;
    const char *implies; /* One character for each of k_rules. */
  } k_ops[] = {
      {"None", NULL, NULL, "......."},
      {"Equal", "EQUAL", SF7_S("a"), "yy..yyy"},
      {"One", "IN", SF7_L(SF7_S("a")), "yy..yyy"},
      {"Two", "IN", SF7_L(SF7_S("a") "," SF7_S("b")), ".y..yyy"},
      {"Contains", "ARRAY_CONTAINS", SF7_S("a"), "..yy..."},
      {"Any", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("a") "," SF7_S("b")), "...y..."},
      {"Below", "LESS_THAN", SF7_S("c"), "....yyy"},
      {"Unequal", "NOT_EQUAL", SF7_S("x"), ".....y."},
      {"Outside", "NOT_IN", SF7_L(SF7_S("x") "," SF7_S("y")), ".....yy"},
  };
  static const struct {
    const char *name, *before, *after;
  } k_rules[] = {{"Is", "", " == 'a'"},         {"OneOf", "", " in ['a', 'b']"}, {"Holds", "'a' in ", ""},
                 {"HoldsAny", "", ".hasAny(['a', 'b'])"}, {"UpTo", "", " <= 'm'"}, {"Not", "", " != 'x'"},
                 {"NoneOf", "!(", " in ['x', 'y'])"}};
  FILE *fp = fopen("verification/pict/firestore-rules-list-proof.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, allowed = 0U, wrong = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *col[5];
    CHECK(sf4_split(line, '\t', col, 5U) == 5U);
    size_t op = 0U, rule = 0U;
    while (op < sizeof(k_ops) / sizeof(*k_ops) && !sf4_is(col[0], k_ops[op].name)) op++;
    while (rule < sizeof(k_rules) / sizeof(*k_rules) && !sf4_is(col[1], k_rules[rule].name)) rule++;
    CHECK(op < sizeof(k_ops) / sizeof(*k_ops) && rule < sizeof(k_rules) / sizeof(*k_rules));
    const bool top = sf4_is(col[2], "Top"), nested = sf4_is(col[2], "Nested");
    const char *field = top ? "f" : nested ? "m.f" : "m.alice", *read = top ? "D.f" : nested ? "D.m.f" : "D.m[U]";
    char cond[128], match[512], filter[512], where[1024];
    snprintf(cond, sizeof(cond), "%s%s%s", k_rules[rule].before, read, k_rules[rule].after);
    if (k_ops[op].op == NULL) snprintf(filter, sizeof(filter), "%s", SF7_EQ("o", SF7_I("0")));
    else snprintf(filter, sizeof(filter), "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"%s\"},\"op\":\"%s\",\"value\":%s}}", field, k_ops[op].op, k_ops[op].value);
    const bool alone = sf4_is(col[3], "Alone"), either = sf4_is(col[3], "Or");
    if (alone) {
      snprintf(where, sizeof(where), "%s", filter);
    } else {
      snprintf(where, sizeof(where), "{\"compositeFilter\":{\"op\":\"%s\",\"filters\":[%s,%s]}}", either ? "OR" : "AND", filter,
               sf4_is(col[3], "AndOr") ? SF7_OR(SF7_EQ("n", SF7_I("1")) "," SF7_EQ("n", SF7_I("2"))) : SF7_EQ("n", SF7_I("1")));
    }
    sf_ctx_t c;
    sf_open(&c, sf4_is(col[4], "Strict") ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    (void)sf7_match(match, sizeof(match), 0U, "q", "list", cond);
    sf7_rules(&c, match);
    femu_slice_t rb;
    const bool implied = !either && k_ops[op].implies[rule] == 'y';
    uint16_t got = sf7_list(&c, sf_user(&c, "alice"), "q", where, NULL, &rb), want = implied ? 200U : 403U;
    if (got != want) {
      wrong++;
      fprintf(stderr, "list proof row %s %s %s %s %s: %u, want %u %.*s\n", col[0], col[1], col[2], col[3], col[4], got, want, (int)rb.len, (const char *)rb.ptr);
    }
    allowed += implied;
    sf_close(&c);
    rows++;
  }
  fclose(fp);
  CHECK(wrong == 0U && rows >= 60U && allowed >= 15U);
}

/* A disjunct that names one document is judged on that document (reference `name_plan` and `authorize_exact_names`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_list_names(void) {
#define SF7_REF(doc) "{\"referenceValue\":\"" SF4_NAME doc "\"}"
#define SF7_NAMES(v) SF7_F("__name__", "IN", SF7_L(v))
#define SF7_NAME(doc) SF7_EQ("__name__", SF7_REF(doc))
  static const struct {
    const char *where;
    uint16_t lenient, strict;
  } k_rows[] = {
      {SF7_NAME("n/a1"), 200U, 200U},
      {SF7_NAME("n/b1"), 403U, 403U},
      {SF7_NAME("n/none"), 403U, 403U},
      {SF7_NAMES(SF7_REF("n/a2") "," SF7_REF("n/a1")), 200U, 200U},
      {SF7_NAMES(SF7_REF("n/a1") "," SF7_REF("n/b1")), 403U, 403U},
      {SF7_NAMES(SF7_REF("n/b1") "," SF7_REF("n/a1")), 403U, 403U},
      {SF7_NAMES(SF7_REF("n/a1") "," SF7_REF("n/none")), 403U, 403U},
      {SF7_AND(SF7_NAME("n/a1") "," SF7_EQ("v", SF7_I("1"))), 200U, 200U},
      {SF7_AND(SF7_NAME("n/b1") "," SF7_EQ("owner", SF7_S("alice"))), 403U, 403U},
      /* Two names in one disjunct: no document is both, and the constraints alone prove nothing. */
      {SF7_AND(SF7_NAME("n/a1") "," SF7_NAME("n/a2")), 403U, 403U},
      {SF7_AND(SF7_NAME("n/a1") "," SF7_NAME("n/a1")), 200U, 200U},
      /* A named disjunct beside one that is not: strict proves both from their constraints too. */
      {SF7_OR(SF7_NAME("n/a1") "," SF7_EQ("owner", SF7_S("alice"))), 200U, 403U},
      {SF7_OR(SF7_NAME("n/a1") "," SF7_EQ("owner", SF7_S("bob"))), 403U, 403U},
      {SF7_OR(SF7_NAME("n/b1") "," SF7_EQ("owner", SF7_S("alice"))), 403U, 403U},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    sf7_put(&c, "n/a1", "\"owner\":" SF7_S("alice"));
    sf7_put(&c, "n/a2", "\"owner\":" SF7_S("alice"));
    sf7_put(&c, "n/b1", "\"owner\":" SF7_S("bob"));
    char match[1024];
    (void)sf7_match(match, sizeof(match), 0U, "n", "list", "D.owner == U");
    sf7_rules(&c, match);
    const char *alice = sf_user(&c, "alice");
    size_t wrong = 0U;
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(*k_rows); i++) {
      femu_slice_t rb;
      uint16_t got = sf7_list(&c, alice, "n", k_rows[i].where, NULL, &rb), want = strict ? k_rows[i].strict : k_rows[i].lenient;
      if (got == want) continue;
      wrong++;
      fprintf(stderr, "named list (strict %d) %s: %u, want %u\n", strict, k_rows[i].where, got, want);
    }
    /* A named document is judged as it was at the read time of the query. */
    char read_time[64], body[1024];
    femu_slice_t rb;
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/n/a1", "", "owner", NULL, &rb) == 200U && fsc_json_str(rb, "updateTime", read_time, sizeof(read_time)));
    c.now = femu_i128_from_sec_nanos(femu_services_i128_to_ts(c.now).seconds + 5, 0U);
    sf7_put(&c, "n/a1", "\"owner\":" SF7_S("bob"));
    snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"n\"}],\"where\":%s},\"readTime\":\"%s\"}", SF7_NAME("n/a1"), read_time);
    CHECK(sf7_post(&c, ":runQuery", alice, body, &rb) == 200U && fsc_has(rb, "n/a1"));
    CHECK(sf7_list(&c, alice, "n", SF7_NAME("n/a1"), NULL, &rb) == 403U);
    CHECK(wrong == 0U);
    sf_close(&c);
  }
}

/* A proven `list` never returns a document whose own `get` the same condition refuses: random queries over documents
 * chosen for the values two filters or two rules tell apart. The conditions read values; whether a key the query does
 * not constrain is there is answered as production answers it, without this property. */
static FEMU_TEST_NOINLINE void test_strict_firestore_7_list_soundness(void) {
  static const char *const k_docs[] = {
      "\"a\":" SF7_I("1") ",\"m\":" SF7_M("\"k\":" SF7_S("x")) ",\"tags\":" SF7_L(SF7_S("x")) ",\"s\":" SF7_S("b"),
      "\"a\":" SF7_D("1.0") ",\"m\":" SF7_M("\"k\":" SF7_S("x") ",\"n\":" SF7_I("2")) ",\"tags\":" SF7_L(SF7_S("x") "," SF7_S("y")) ",\"z\":" SF7_I("0"),
      "\"a\":" SF7_I("2") ",\"m\":" SF7_M("\"k\":" SF7_S("y") ",\"n\":" SF7_I("1")) ",\"tags\":" SF7_L(SF7_S("y")) ",\"z\":" SF7_D("-0.0") ",\"s\":" SF7_S("c"),
      "\"a\":" SF7_I("5") ",\"b\":" SF7_I("1") ",\"tags\":" SF7_L(SF7_I("1")) ",\"z\":" SF7_D("0.0"),
      "\"a\":" SF7_D("1.5") ",\"b\":" SF7_I("2") ",\"tags\":" SF7_L(SF7_D("1.0") "," SF7_S("y") "," SF7_S("x")) ",\"m\":" SF7_M(""),
      "\"a\":{\"nullValue\":null},\"b\":" SF7_D("1.0") ",\"tags\":" SF7_L("") ",\"m\":{\"nullValue\":null},\"s\":" SF7_S("bb"),
      "\"a\":" SF7_S("x") ",\"m\":" SF7_S("x") ",\"tags\":" SF7_S("x") ",\"s\":" SF7_I("1"),
      "\"a\":" SF7_D("\"NaN\"") ",\"m\":" SF7_M("\"n\":" SF7_D("2.5")) ",\"tags\":" SF7_L(SF7_M("\"v\":" SF7_I("1"))),
      "\"a\":{\"booleanValue\":true},\"m\":" SF7_L(SF7_S("k")) ",\"tags\":" SF7_L(SF7_M("\"v\":" SF7_D("1.0"))),
      "\"a\":" SF7_I("0") ",\"b\":" SF7_I("0") ",\"m\":" SF7_M("\"k\":" SF7_I("1")) ",\"s\":" SF7_S(""),
      "\"a\":" SF7_D("-1e300") ",\"m\":" SF7_M("\"k\":" SF7_S("x") ",\"j\":" SF7_S("x")) ",\"tags\":" SF7_L(SF7_S("y") "," SF7_S("x")),
      "\"a\":" SF7_L(SF7_I("1")) ",\"m\":" SF7_M("\"k\":" SF7_D("1.0")),
      "\"b\":" SF7_I("1") ",\"blocked\":{\"booleanValue\":true}",
  };
  static const char *const k_atoms[] = {
      SF7_EQ("a", SF7_I("1")), SF7_EQ("a", SF7_D("1.0")), SF7_EQ("a", SF7_S("x")), SF7_EQ("b", SF7_I("1")),
      SF7_F("a", "IN", SF7_L(SF7_I("1") "," SF7_I("2"))), SF7_F("a", "IN", SF7_L(SF7_S("x") "," SF7_I("1"))),
      SF7_F("a", "GREATER_THAN", SF7_I("0")), SF7_F("a", "GREATER_THAN_OR_EQUAL", SF7_I("1")), SF7_F("a", "LESS_THAN", SF7_I("5")),
      SF7_F("a", "LESS_THAN_OR_EQUAL", SF7_I("1")), SF7_F("a", "GREATER_THAN", SF7_S("a")), SF7_F("a", "LESS_THAN", SF7_D("1.5")),
      SF7_F("a", "GREATER_THAN_OR_EQUAL", "{\"booleanValue\":false}"), SF7_F("a", "GREATER_THAN_OR_EQUAL", SF7_L("")),
      SF7_F("a", "NOT_EQUAL", SF7_I("2")), SF7_F("a", "NOT_IN", SF7_L(SF7_I("2") "," SF7_D("1.0"))), SF7_F("a", "NOT_EQUAL", SF7_L(SF7_D("1.0"))),
      SF7_U("a", "IS_NULL"), SF7_U("a", "IS_NOT_NULL"), SF7_U("a", "IS_NAN"), SF7_U("a", "IS_NOT_NAN"),
      SF7_EQ("m.k", SF7_S("x")), SF7_F("m.k", "IN", SF7_L(SF7_S("x") "," SF7_I("1"))), SF7_EQ("m", SF7_M("\"k\":" SF7_S("x"))),
      SF7_EQ("m", SF7_M("\"k\":" SF7_I("1"))), SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_S("x"))), SF7_F("m", "NOT_EQUAL", SF7_M("\"k\":" SF7_I("1"))),
      SF7_F("m.n", "GREATER_THAN_OR_EQUAL", SF7_I("2")), SF7_F("m.k", "NOT_EQUAL", SF7_S("y")), SF7_F("m", "GREATER_THAN", SF7_M("")),
      SF7_F("tags", "ARRAY_CONTAINS", SF7_S("x")), SF7_F("tags", "ARRAY_CONTAINS", SF7_I("1")), SF7_F("tags", "ARRAY_CONTAINS", SF7_M("\"v\":" SF7_I("1"))),
      SF7_F("tags", "ARRAY_CONTAINS_ANY", SF7_L(SF7_S("x") "," SF7_S("y"))), SF7_EQ("tags", SF7_L(SF7_S("x"))), SF7_EQ("tags", SF7_L(SF7_I("1"))),
      SF7_F("tags", "NOT_EQUAL", SF7_L(SF7_S("x"))), SF7_F("tags", "NOT_EQUAL", SF7_L(SF7_S("x") "," SF7_S("y"))), SF7_EQ("z", SF7_I("0")), SF7_EQ("z", SF7_D("-0.0")),
      SF7_F("s", "GREATER_THAN_OR_EQUAL", SF7_S("b")), SF7_F("s", "LESS_THAN", SF7_S("c")), SF7_EQ("s", SF7_S("b")),
  };
  static const char *const k_rules[] = {
      "D.a == 1", "D.a is int", "D.a is number", "D.a >= 1", "D.a < 5", "D.a != 2", "D.a in [1, 2]", "!(D.a in [2, 3])",
      "D.a > 0 && D.a < 10", "D.a == null", "D.a != null", "D.a == 1 || D.a == 2", "!(D.a == 5 || D.a == 'x')", "D.a is string",
      "string(D.a) == '1'", "D.a + 1 == 2", "D.a / 2 == 0", "[D.a] == [1]", "{'a': D.a} == {'a': 1}", "D.a != D.b", "D.a <= 1.5", "D.a > 'a'",
      "D.m.k == 'x'", "D.m is map", "D.m != {'k': 'x'}", "D.m == {'k': 'x'}", "D.m != {'k': 1.0}", "D.m.n >= 2", "D.m.k != 'y'", "D.m.get('k', 'x') == 'x'",
      "D.m.get('q', 'x') == 'x'", "D.m.keys().hasOnly(['k'])", "D.m.size() == 1", "'x' in D.tags", "1 in D.tags", "{'v': 1} in D.tags", "D.tags.hasAny(['x', 'y'])",
      "D.tags.hasAll(['x', 'y'])", "!('y' in D.tags)", "D.tags.size() == 1", "D.tags == ['x']", "D.tags != ['x']", "D.tags != ['y', 'x']", "D.tags is list",
      "D.tags != null", "D.tags == [1.0]", "1.0 / D.z > 0.0", "string(D.z) == '0'", "D.s >= 'b'", "D.s < 'c' && D.s is string", "D.s.size() == 1", "D.s != 'c'",
      "resource.get(['data', 'a'], 1) == 1", "!(D.blocked == true)", "D.blocked != true", "D != {'b': 1}", "D.a != [1]", "D.a != 1",
  };
  enum { DOCS = sizeof(k_docs) / sizeof(*k_docs), ATOMS = sizeof(k_atoms) / sizeof(*k_atoms), RULES = sizeof(k_rules) / sizeof(*k_rules), QUERIES = 1500 };
  static char matches[24576];
  size_t n = 0U;
  char col[16], doc[32];
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  for (size_t r = 0U; r < RULES; r++) {
    snprintf(col, sizeof(col), "s%zu", r);
    n = sf7_match(matches, sizeof(matches), n, col, "get, list", k_rules[r]);
    for (size_t d = 0U; d < DOCS; d++) {
      snprintf(doc, sizeof(doc), "s%zu/d%zu", r, d);
      sf7_put(&c, doc, k_docs[d]);
    }
  }
  sf7_rules(&c, matches);
  static bool readable[RULES][DOCS];
  femu_slice_t rb;
  char user[2048];
  snprintf(user, sizeof(user), "%s", sf_user(&c, "alice"));
  for (size_t r = 0U; r < RULES; r++) {
    for (size_t d = 0U; d < DOCS; d++) {
      char path[128];
      snprintf(path, sizeof(path), FSC_DOCS "/s%zu/d%zu", r, d);
      readable[r][d] = fsc_req(&c.svc, &c.arena, c.now, "GET", path, "", user, NULL, &rb) == 200U;
    }
  }
  uint32_t seed = 20261222U;
#define SF7_PICK() (k_atoms[(seed = seed * 1664525U + 1013904223U) / 65536U % ATOMS])
  size_t proven = 0U, wrong = 0U, ran = 0U;
  for (size_t q = 0U; q < QUERIES; q++) {
    char where[2048];
    const char *x = q < ATOMS ? k_atoms[q] : SF7_PICK(), *y = SF7_PICK(), *z = SF7_PICK();
    switch (q < ATOMS ? 0U : q % 4U) {
      case 0U: snprintf(where, sizeof(where), "%s", x); break;
      case 1U: snprintf(where, sizeof(where), SF7_AND("%s,%s"), x, y); break;
      case 2U: snprintf(where, sizeof(where), SF7_OR("%s,%s"), x, y); break;
      default: snprintf(where, sizeof(where), SF7_AND("%s," SF7_OR("%s,%s")), x, y, z); break;
    }
    bool returned[DOCS];
    if (sf7_list(&c, "owner", "s0", where, NULL, &rb) != 200U) continue;
    ran++;
    for (size_t d = 0U; d < DOCS; d++) {
      snprintf(doc, sizeof(doc), "/s0/d%zu\"", d);
      returned[d] = fsc_has(rb, doc);
    }
    for (size_t r = 0U; r < RULES; r++) {
      snprintf(col, sizeof(col), "s%zu", r);
      if (sf7_list(&c, user, col, where, NULL, &rb) != 200U) continue;
      proven++;
      for (size_t d = 0U; d < DOCS; d++) {
        if (!returned[d] || readable[r][d]) continue;
        wrong++;
        fprintf(stderr, "unsound list: %s | %s returns d%zu\n", k_rules[r], where, d);
      }
    }
    femu_arena_destroy(&c.arena);
    CHECK(femu_arena_init(&c.arena, 262144U));
  }
  sf_close(&c);
  if (proven < 5000U || ran < 1000U) fprintf(stderr, "list soundness: %zu queries, %zu proven\n", ran, proven);
  CHECK(wrong == 0U && ran >= 1000U && proven >= 5000U);
#undef SF7_PICK
}

/* --- Resume tokens of a gRPC Listen stream with several targets ---
 *
 * A client keeps one stream for every document it reads. The token of an answer that names no target belongs to every
 * target of the stream, and the client sends the last one it holds when it listens to a document again. These suites
 * keep tokens as such a client does. */

#define SF7_TARGETS 4U

typedef struct {
  sf_ctx_t *c;
  femu_grpc_listen_stream_t *ls;
  bool live[SF7_TARGETS];
  size_t token_len[SF7_TARGETS];
  uint8_t token[SF7_TARGETS][64];
  /* What the last answers said. */
  size_t resets, currents, documents, refusals, filters, deletes;
  int64_t last_nanos;
  uint64_t update_nanos;
} sf7_listen_t;

/* Reads the frames of an answer and frees them. Target `i` of the client has the id `i + 1`. */
static void sf7_listen_read(sf7_listen_t *l, uint8_t *frames, size_t len) {
  l->resets = l->currents = l->documents = l->refusals = l->filters = l->deletes = 0U;
  size_t at = 0U;
  while (at < len) {
    CHECK(len - at >= 5U && frames[at] == 0U);
    size_t n = ((size_t)frames[at + 1U] << 24) | ((size_t)frames[at + 2U] << 16) | ((size_t)frames[at + 3U] << 8) | frames[at + 4U];
    const uint8_t *msg = frames + at + 5U, *change = NULL, *token = NULL, *part = NULL;
    CHECK(n <= len - at - 5U);
    at += 5U + n;
    size_t change_len = 0U, token_len = 0U, part_len = 0U;
    if (fsc_pb_get(msg, n, 3U, 0U, &part, &part_len, NULL)) {
      l->documents++;
      CHECK(fsc_pb_get(part, part_len, 1U, 0U, &part, &part_len, NULL));
      CHECK(fsc_pb_get(part, part_len, 4U, 0U, &part, &part_len, NULL));
      l->update_nanos = 0U;
      (void)fsc_pb_get(part, part_len, 2U, 0U, NULL, NULL, &l->update_nanos);
    }
    if (fsc_pb_get(msg, n, 4U, 0U, NULL, NULL, NULL)) l->deletes++;
    if (fsc_pb_get(msg, n, 5U, 0U, NULL, NULL, NULL)) l->filters++;
    if (!fsc_pb_get(msg, n, 2U, 0U, &change, &change_len, NULL)) continue;
    uint64_t type = 0U, id = 0U, nanos = 0U;
    (void)fsc_pb_get(change, change_len, 1U, 0U, NULL, NULL, &type);
    bool names = fsc_pb_get(change, change_len, 2U, 0U, NULL, NULL, &id);
    if (type == 4U) l->resets++;
    if (type == 3U) l->currents++;
    if (fsc_pb_get(change, change_len, 3U, 0U, NULL, NULL, NULL)) l->refusals++;
    if (fsc_pb_get(change, change_len, 6U, 0U, &part, &part_len, NULL)) {
      (void)fsc_pb_get(part, part_len, 2U, 0U, NULL, NULL, &nanos);
      l->last_nanos = (int64_t)nanos;
    }
    if (!fsc_pb_get(change, change_len, 4U, 0U, &token, &token_len, NULL)) continue;
    CHECK(token_len > 0U && token_len <= sizeof(l->token[0]));
    for (size_t i = 0U; i < SF7_TARGETS; i++) {
      if (names ? id != i + 1U : !l->live[i]) continue;
      memcpy(l->token[i], token, token_len);
      l->token_len[i] = token_len;
    }
  }
  free(frames);
}

static void sf7_listen_send(sf7_listen_t *l, const uint8_t *req, size_t len) {
  uint32_t st = 99U;
  const char *msg = NULL;
  uint8_t *frames = NULL;
  size_t n = 0U;
  CHECK(femu_services_listen_stream_step(&l->c->svc, l->ls, femu_slice_from_cstr("Bearer owner"),
                                         femu_slice_from_bytes(req, len), l->c->now, &l->c->arena, &st, &msg, &frames, &n));
  if (st != FEMU_GRPC_OK) fprintf(stderr, "listen: %u %s\n", st, msg != NULL ? msg : "");
  CHECK(st == FEMU_GRPC_OK);
  sf7_listen_read(l, frames, n);
}

/* Listens to `<project>` document `path` (a query of collection `path` when `query`) as target `i`, resuming from the
 * token the client holds. */
static void sf7_listen_add(sf7_listen_t *l, const char *project, size_t i, const char *path, bool query) {
  uint8_t inner[256], nested[256], target[512], req[700];
  char name[160], database[96];
  snprintf(database, sizeof(database), "projects/%s/databases/(default)", project);
  size_t tn;
  if (query) {
    size_t n = m5_pb_cstr(inner, 2U, path);
    size_t q = m5_pb_bytes(nested, 2U, inner, n);
    snprintf(name, sizeof(name), "%s/documents", database);
    n = m5_pb_cstr(inner, 1U, name);
    n += m5_pb_bytes(inner + n, 2U, nested, q);
    tn = m5_pb_bytes(target, 2U, inner, n);
  } else {
    snprintf(name, sizeof(name), "%s/documents/%s", database, path);
    tn = m5_pb_bytes(target, 3U, inner, m5_pb_cstr(inner, 2U, name));
  }
  if (l->token_len[i] > 0U) tn += m5_pb_bytes(target + tn, 4U, l->token[i], l->token_len[i]);
  tn += m5_pb_varint_field(target + tn, 5U, i + 1U);
  size_t rn = m5_pb_cstr(req, 1U, database);
  rn += m5_pb_bytes(req + rn, 2U, target, tn);
  l->live[i] = true;
  sf7_listen_send(l, req, rn);
}

static void sf7_listen_remove(sf7_listen_t *l, size_t i) {
  uint8_t req[200];
  size_t rn = m5_pb_cstr(req, 1U, "projects/p1/databases/(default)");
  rn += m5_pb_varint_field(req + rn, 3U, i + 1U);
  l->live[i] = false;
  sf7_listen_send(l, req, rn);
}

static void sf7_listen_sync(sf7_listen_t *l) {
  uint32_t st = 99U;
  const char *msg = NULL;
  uint8_t *frames = NULL;
  size_t n = 0U;
  CHECK(femu_services_listen_stream_sync(&l->c->svc, l->ls, l->c->now, &l->c->arena, &st, &msg, &frames, &n));
  CHECK(st == FEMU_GRPC_OK);
  sf7_listen_read(l, frames, n);
}

static void sf7_listen_open(sf7_listen_t *l, sf_ctx_t *c) {
  memset(l, 0, sizeof(*l));
  l->c = c;
  l->ls = femu_services_listen_stream_create(&c->svc);
  CHECK(l->ls != NULL);
}

/* The stream ends and another one takes its place; the client keeps its tokens. */
static void sf7_listen_reconnect(sf7_listen_t *l) {
  femu_services_listen_stream_destroy(l->ls);
  l->ls = femu_services_listen_stream_create(&l->c->svc);
  CHECK(l->ls != NULL);
  memset(l->live, 0, sizeof(l->live));
}

static FEMU_TEST_NOINLINE void test_fs_listen_targets_resume(void) {
  const int sizes[] = {0, 1, 31, 32, 200};
  for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    sf7_listen_t l;
    sf7_listen_open(&l, &c);
    femu_slice_t rb;
    char path[128];
    for (int j = 0; j < sizes[k]; j++) {
      snprintf(path, sizeof(path), FSC_DOCS "/diff/d%03d", j);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", path, "", "owner", "{}", &rb) == 200U);
    }
    sf7_listen_add(&l, "p1", 0U, "diff", true);
    CHECK(l.documents == (size_t)sizes[k]);
    sf7_listen_sync(&l);
    CHECK(l.documents == 0U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/diff/a", "", "owner", "{}", &rb) == 200U);
    sf7_listen_sync(&l);
    CHECK(l.documents == 1U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", FSC_DOCS "/diff/a", "", "owner",
                  "{\"fields\":{\"v\":{\"integerValue\":\"2\"}}}", &rb) == 200U);
    sf7_listen_sync(&l);
    CHECK(l.documents == 1U);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/diff/a", "", "owner", NULL, &rb) == 200U);
    sf7_listen_sync(&l);
    CHECK(l.documents == 0U && l.deletes == 1U);
    if (sizes[k] == 32) {
      /* A duplicate documents target must retain all 32 occurrences. */
      uint8_t inner[2048], target[2100], req[2200];
      size_t n = 0;
      for (int j = 0; j < 32; j++) n += m5_pb_cstr(inner + n, 2U, FSC_NAME "/diff/d000");
      size_t tn = m5_pb_bytes(target, 3U, inner, n);
      tn += m5_pb_varint_field(target + tn, 5U, 2U);
      size_t rn = m5_pb_cstr(req, 1U, "projects/p1/databases/(default)");
      rn += m5_pb_bytes(req + rn, 2U, target, tn);
      sf7_listen_send(&l, req, rn);
      CHECK(l.documents == 32U);
      sf7_listen_sync(&l);
      CHECK(!l.documents && !l.deletes);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "DELETE", FSC_DOCS "/diff/d000", "", "owner", NULL, &rb) == 200U);
      sf7_listen_sync(&l);
      CHECK(l.deletes == 33U);
    }
    femu_services_listen_stream_destroy(l.ls);
    sf_close(&c);
  }
  femu_i128_t boundary = fs_restore_tick((femu_i128_t){-1, UINT64_MAX - 1000U});
  CHECK(boundary.hi == -1 && boundary.lo == UINT64_MAX);
  boundary = fs_restore_tick((femu_i128_t){-1, UINT64_MAX - 999U});
  CHECK(boundary.hi == 0 && boundary.lo == 0U);
  boundary = fs_restore_tick((femu_i128_t){1, UINT64_MAX});
  CHECK(boundary.hi == 2 && boundary.lo == 999U);
  femu_i128_t wall = femu_i128_from_i64(1000), version = femu_i128_from_i64(2000);
  CHECK(fs_restore_request_time(false, true, wall, version).lo == 2000U);
  CHECK(fs_restore_request_time(true, false, wall, version).lo == 2000U);
  CHECK(fs_restore_request_time(true, true, wall, version).lo == 1000U);
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    femu_slice_t name = femu_slice_from_cstr("scope"), rb;
    femu_slice_t legacy = femu_slice_from_cstr(SF4_NAME "legacy/a");
    femu_slice_t raw = femu_slice_from_cstr("{\"value\":\"012345678901234567890123456789\"}");
    CHECK(femu_btree_upsert(&c.tree, legacy, raw, NULL) == FEMU_STORE_OK);
    const char *paths[] = {FSC_DOCS "/r/a", "/v1/projects/p2/databases/(default)/documents/r/a",
                           "/v1/projects/p1/databases/other/documents/r/a"};
    for (size_t i = 0; i < 3; ++i) {
      c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, (uint32_t)i * 100000U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "PATCH", paths[i], "", "owner", "{}", &rb) == 200U);
    }
    CHECK(femu_services_checkpoint(&c.svc, name) == FEMU_STORE_OK);
    femu_cow_btree_t staged;
    femu_btree_fork_view(&c.tree, &staged);
    femu_restore_clock_t clock = {c.now, c.now, &staged};
#ifdef FEMU_TEST_ALLOC_COUNTERS
    extern void femu_test_fail_pipeline_allocation(unsigned site);
    for (unsigned site = 18U; site <= 19U; ++site) {
      uint64_t epoch = c.svc.stream_epoch;
      femu_test_fail_pipeline_allocation(site);
      CHECK(femu_services_restore(&c.svc, name, &clock) == FEMU_STORE_ERR_OOM);
      CHECK(c.svc.stream_epoch == epoch);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", paths[0], "", "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "2026-08-29T12:01:00Z"));
      femu_btree_destroy(&staged);
      femu_btree_fork_view(&c.tree, &staged);
    }
#endif
    CHECK(femu_services_restore(&c.svc, name, &clock) == FEMU_STORE_OK);
    femu_btree_adopt_fork(&c.tree, &staged);
    CHECK(femu_btree_get(&c.tree, legacy, &rb) && femu_slice_eq(raw, rb));
    for (size_t i = 0; i < 3; ++i) {
      char stamp[64];
      snprintf(stamp, sizeof stamp, "2026-08-29T12:01:00.%06uZ", (unsigned)i * 100U + 1U);
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", paths[i], "", "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, stamp));
    }
    clock.staged = NULL;
    uint64_t seq = c.svc.mutation_seq;
    CHECK(femu_services_restore(&c.svc, name, &clock) == FEMU_STORE_OK);
    CHECK(femu_services_restore(&c.svc, name, NULL) == FEMU_STORE_OK);
    CHECK(c.svc.mutation_seq == seq + 2U);
    sf_close(&c);
  }
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    femu_slice_t name = femu_slice_from_cstr("services"), rb;
    sf7_put(&c, "r/a", "\"n\":" SF7_I("1"));
    CHECK(femu_services_checkpoint(&c.svc, name) == FEMU_STORE_OK);
    CHECK(femu_services_restore(&c.svc, name, NULL) == FEMU_STORE_OK);
    sf7_put(&c, "r/a", "\"n\":" SF7_I("2"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/r/a", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"updateTime\":\"2026-08-29T12:01:00.000001Z\""));
    sf_close(&c);
  }
  for (int wc = 0; wc < 2; wc++) for (int action = 0; action < 3; action++) for (int query = 0; query < 2; query++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "r/a", "\"n\":" SF7_I("1"));
    femu_slice_t name = femu_slice_from_cstr("baseline");
    femu_cow_btree_t staged;
    femu_btree_fork_view(&c.tree, &staged);
    CHECK(femu_services_checkpoint(&c.svc, name) == FEMU_STORE_OK);
    femu_restore_clock_t clock = {c.now, c.now, &staged};
    if (action == 2) c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 500000U);
    clock.current = c.now;
    sf7_put(&c, "r/a", "\"n\":" SF7_I("2"));
    sf7_listen_t l = {.c = &c};
    l.ls = wc ? femu_services_wc_listen_stream_create(&c.svc) : femu_services_listen_stream_create(&c.svc);
    const char *path = query ? "r" : "r/a";
    sf7_listen_add(&l, "p1", 0U, path, query);
    CHECK(l.documents == 1U && l.token_len[0] > 0U);
    uint8_t token[64];
    memcpy(token, l.token[0], l.token_len[0]);
    int64_t before = l.last_nanos;
    femu_services_listen_stream_destroy(l.ls);
    if (!action) {
      c.svc.jwt_secret_buf[0] ^= 1U;
    } else {
      CHECK(femu_services_restore(&c.svc, name, &clock) == FEMU_STORE_OK);
      femu_btree_adopt_fork(&c.tree, &staged);
      c.now = clock.restored;
    }
    l.ls = wc ? femu_services_wc_listen_stream_create(&c.svc) : femu_services_listen_stream_create(&c.svc);
    sf7_listen_add(&l, "p1", 0U, path, query);
    if (action) {
      femu_slice_t rb;
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/r/a", "readTime=2026-08-29T12:01:00Z",
                    "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "\"integerValue\":\"1\""));
      CHECK(l.last_nanos == before + 1000);
      CHECK(l.update_nanos == (uint64_t)l.last_nanos);
    }
    CHECK(l.resets == 1U && l.currents == 1U && l.documents == 1U);
    CHECK(memcmp(token, l.token[0], l.token_len[0]) != 0);
    sf7_listen_add(&l, "p1", 1U, path, query);
    CHECK(l.documents == 1U && l.currents == 1U);
    before = l.last_nanos;
    femu_services_listen_stream_destroy(l.ls);
    if (action) {
      femu_slice_t rb;
      CHECK(sf7_post(&c, ":commit", "owner", "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "r/a\"},"
                     "\"updateTransforms\":[{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"}]}]}", &rb) == 200U);
      char commit_at[80];
      snprintf(commit_at, sizeof commit_at, "\"updateTime\":\"2026-08-29T12:01:00.%06uZ\"", (unsigned)(before / 1000) + 1U);
      CHECK(fsc_has(rb, commit_at) && fsc_has(rb, "\"timestampValue\":\"2026-08-29T12:01:00Z\""));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/r/a", "", "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "\"timestampValue\":\"2026-08-29T12:01:00Z\""));
      char read_at[80];
      snprintf(read_at, sizeof read_at, "readTime=2026-08-29T12:01:00.%06uZ", (unsigned)(before / 1000));
      CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/r/a", read_at, "owner", NULL, &rb) == 200U);
      CHECK(fsc_has(rb, "\"integerValue\":\"1\"") && fsc_has(rb, read_at + 9));
      before += 1000;
      if (action == 2 && query) {
        c.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 501000U);
        CHECK(sf7_post(&c, ":commit", "owner", "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "r/a\",\"fields\":{\"n\":{\"integerValue\":\"9\"}}},"
                       "\"updateTransforms\":[{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"}]}]}", &rb) == 200U);
        CHECK(fsc_has(rb, "\"updateTime\":\"2026-08-29T12:01:00.000503Z\"") &&
              fsc_has(rb, "\"timestampValue\":\"2026-08-29T12:01:00Z\""));
      }
    }
    CHECK(femu_services_reset_all(&c.svc));
    CHECK(femu_btree_reset_state(&c.tree) == FEMU_STORE_OK);
    sf7_put(&c, "r/a", "\"n\":" SF7_I("3"));
    l.ls = wc ? femu_services_wc_listen_stream_create(&c.svc) : femu_services_listen_stream_create(&c.svc);
    sf7_listen_add(&l, "p1", 0U, path, query);
    CHECK(l.resets == 1U && l.documents == 1U && l.last_nanos > before);
    CHECK(l.update_nanos == (uint64_t)l.last_nanos);
    femu_services_listen_stream_destroy(l.ls);
    if (action == 2) {
      femu_slice_t rb;
      for (unsigned i = 1; i <= 2; i++) {
        char body[256];
        snprintf(body, sizeof body,
                 "{\"writes\":[{\"update\":{\"name\":\"" SF4_NAME "r/a\",\"fields\":{\"n\":{\"integerValue\":\"%u\"}}},"
                 "\"updateTransforms\":[{\"fieldPath\":\"ts\",\"setToServerValue\":\"REQUEST_TIME\"}]}]}",
                 10U + i);
        CHECK(sf7_post(&c, ":commit", "owner", body, &rb) == 200U);
        char expected[80], expected_ts[80];
        unsigned us = (unsigned)(l.last_nanos / 1000) + i;
        snprintf(expected, sizeof expected, "\"updateTime\":\"2026-08-29T12:01:00.%06uZ\"", us);
        if (us / 1000U) snprintf(expected_ts, sizeof expected_ts, "\"timestampValue\":\"2026-08-29T12:01:00.%03uZ\"", us / 1000U);
        else snprintf(expected_ts, sizeof expected_ts, "\"timestampValue\":\"2026-08-29T12:01:00Z\"");
        CHECK(fsc_has(rb, expected));
        CHECK(fsc_has(rb, expected_ts));
      }
    }
    femu_btree_destroy(&staged);
    sf_close(&c);
  }
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "r/a", "\"n\":" SF7_I("1"));
    sf7_put(&c, "r/b", "\"n\":" SF7_I("1"));
    /* Two documents read at the same time, then again, on one stream. */
    sf7_listen_t l;
    sf7_listen_open(&l, &c);
    sf7_listen_add(&l, "p1", 0U, "r/a", false);
    CHECK(l.documents == 1U && l.currents == 1U && l.token_len[0] > 0U);
    sf7_listen_add(&l, "p1", 1U, "r/b", false);
    CHECK(l.documents == 1U && l.token_len[1] > 0U);
    sf7_listen_remove(&l, 0U);
    sf7_listen_remove(&l, 1U);
    for (size_t i = 0U; i < 2U; i++) {
      sf7_listen_add(&l, "p1", i, i == 0U ? "r/a" : "r/b", false);
      CHECK(l.refusals == 0U && l.resets == 0U && l.documents == 0U && l.currents == 1U);
    }
    /* A change while both listen: the token of its boundary serves either, here and on another stream. */
    sf7_put(&c, "r/a", "\"n\":" SF7_I("2"));
    sf7_listen_sync(&l);
    CHECK(l.documents == 1U && l.refusals == 0U);
    sf7_listen_reconnect(&l);
    for (size_t i = 0U; i < 2U; i++) {
      sf7_listen_add(&l, "p1", i, i == 0U ? "r/a" : "r/b", false);
      CHECK(l.refusals == 0U && l.resets == 0U && l.documents == 0U && l.currents == 1U);
    }
    /* One the client was away for: the target starts over. */
    sf7_listen_reconnect(&l);
    sf7_put(&c, "r/b", "\"n\":" SF7_I("3"));
    for (size_t i = 0U; i < 2U; i++) {
      sf7_listen_add(&l, "p1", i, i == 0U ? "r/a" : "r/b", false);
      CHECK(l.refusals == 0U && l.resets == 1U && l.documents == 1U && l.currents == 1U);
    }
    /* A query beside a document: resume from both the shared token and its own token. Never a refusal. */
    sf7_listen_add(&l, "p1", 2U, "r", true);
    CHECK(l.documents == 2U && l.refusals == 0U);
    sf7_listen_reconnect(&l);
    sf7_listen_add(&l, "p1", 2U, "r", true);
    CHECK(l.refusals == 0U && l.currents == 1U && l.documents == 0U && l.resets == 0U && l.filters == 1U);
    sf7_listen_reconnect(&l);
    sf7_listen_add(&l, "p1", 2U, "r", true);
    CHECK(l.refusals == 0U && l.currents == 1U && l.documents == 0U && l.resets == 0U && l.filters == 1U);
    /* The token of several targets is still bound to its database and whole: another project's stream, and one with a
     * changed byte, are refused under strict and start over in the emulator profile. */
    sf7_listen_reconnect(&l);
    sf7_listen_add(&l, "p1", 0U, "r/a", false);
    sf7_listen_add(&l, "p1", 1U, "r/b", false);
    uint8_t shared[64];
    size_t shared_len = l.token_len[0];
    CHECK(shared_len == l.token_len[1] && memcmp(l.token[0], l.token[1], shared_len) == 0);
    memcpy(shared, l.token[0], shared_len);
    sf7_listen_reconnect(&l);
    sf7_listen_add(&l, "p2", 0U, "r/a", false);
    CHECK(l.refusals == (strict ? 1U : 0U) && l.currents == (strict ? 0U : 1U));
    for (size_t at = 0U; at < shared_len; at++) {
      sf7_listen_reconnect(&l);
      memcpy(l.token[0], shared, shared_len);
      l.token_len[0] = shared_len;
      l.token[0][at] ^= 1U;
      sf7_listen_add(&l, "p1", 0U, "r/a", false);
      CHECK(l.refusals == (strict ? 1U : 0U) && (strict || l.resets == 1U));
    }
    sf7_listen_reconnect(&l);
    memcpy(l.token[2], shared, shared_len);
    l.token_len[2] = shared_len;
    sf7_listen_add(&l, "p2", 2U, "r", true);
    CHECK(l.resets == 1U && l.refusals == 0U);
    /* A reset of the project ends every token's life, not the client's: it starts over. */
    femu_services_bump_incarnation(&c.svc);
    sf7_listen_reconnect(&l);
    memcpy(l.token[2], shared, shared_len);
    l.token_len[2] = shared_len;
    sf7_listen_add(&l, "p1", 2U, "r", true);
    CHECK(l.resets == 1U && l.refusals == 0U);
    sf7_listen_reconnect(&l);
    memcpy(l.token[0], shared, shared_len);
    l.token_len[0] = shared_len;
    sf7_listen_add(&l, "p1", 0U, "r/a", false);
    CHECK(l.refusals == 0U && l.currents == 1U);
    femu_services_listen_stream_destroy(l.ls);
    sf_close(&c);
  }
}

/* Fixed-seed property: whatever order a client listens, stops, writes and reconnects in, no token the server gave it is
 * ever refused, and what it holds after listening is the stored value. */
static FEMU_TEST_NOINLINE void test_fs_listen_targets_property(void) {
  uint64_t seed = 0x2545f4914f6cdd1dULL;
#define SF7_NEXT(n) (seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17, (size_t)(seed % (n)))
  static const char *const k_paths[SF7_TARGETS] = {"q/a", "q/b", "q/c", "q"};
  size_t skipped = 0U;
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    for (size_t i = 0U; i < 3U; i++) sf7_put(&c, k_paths[i], "\"n\":" SF7_I("0"));
    uint64_t version[3] = {0U}, seen[SF7_TARGETS] = {0U}, writes = 0U;
    sf7_listen_t l;
    sf7_listen_open(&l, &c);
    for (size_t step = 0U; step < 600U; step++) {
      size_t i = SF7_NEXT(SF7_TARGETS);
      switch (SF7_NEXT(8U)) {
        case 0U: {
          char fields[64];
          size_t doc = i % 3U;
          snprintf(fields, sizeof(fields), "\"n\":{\"integerValue\":\"%zu\"}", step + 1U);
          sf7_put(&c, k_paths[doc], fields);
          version[doc] = ++writes;
          sf7_listen_sync(&l);
          CHECK(l.refusals == 0U);
          size_t watching = (l.live[doc] ? 1U : 0U) + (l.live[3] ? 1U : 0U);
          CHECK((l.documents > 0U) == (watching > 0U));
          for (size_t t = 0U; t < SF7_TARGETS; t++) {
            if (l.live[t]) seen[t] = writes;
          }
          break;
        }
        case 1U: sf7_listen_reconnect(&l); break;
        default:
          if (l.live[i]) {
            sf7_listen_remove(&l, i);
            break;
          }
          sf7_listen_add(&l, "p1", i, k_paths[i], i == 3U);
          CHECK(l.refusals == 0U && l.currents == 1U);
          /* Nothing is sent again only when the client holds the last version of what it listens to. */
          if (l.documents == 0U) {
            uint64_t last = i == 3U ? writes : version[i];
            CHECK(l.resets == 0U && seen[i] >= last);
            skipped++;
          }
          seen[i] = writes;
          break;
      }
      femu_arena_destroy(&c.arena);
      CHECK(femu_arena_init(&c.arena, 262144U));
    }
    femu_services_listen_stream_destroy(l.ls);
    sf_close(&c);
  }
  CHECK(skipped > 100U);
#undef SF7_NEXT
}

/* --- A read time in an answer can be asked for again --- */

/* Every `readTime` has at most microseconds, whatever the clock's nanoseconds, and the read that names it is accepted and
 * sees the same data: queries, batches, counts, transactions and Listen, before the first write, after it and at an
 * instant the clock has not left. */
static FEMU_TEST_NOINLINE void test_fs_read_time_micros(void) {
  static const uint32_t k_nanos[] = {0U, 1U, 999U, 1000U, 1001U, 123456789U, 999999999U};
  static const struct {
    const char *method, *body;
  } k_reads[] = {
      {":runQuery", "{%s\"structuredQuery\":{\"from\":[{\"collectionId\":\"t\"}]}}"},
      {":batchGet", "{%s\"documents\":[\"" SF4_NAME "t/a\"]}"},
      {":runAggregationQuery",
       "{%s\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"t\"}]},"
       "\"aggregations\":[{\"alias\":\"c\",\"count\":{}}]}}"},
  };
  for (int strict = 0; strict <= 1; strict++) {
    for (size_t n = 0U; n < sizeof(k_nanos) / sizeof(k_nanos[0]); n++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      int64_t second = femu_services_i128_to_ts(c.now).seconds;
      for (size_t round = 0U; round < 3U; round++) {
        /* Before any write, right after one at the same instant, and later. */
        c.now = femu_i128_from_sec_nanos(second + (round == 2U ? 1 : 0), k_nanos[n]);
        if (round == 1U) sf7_put(&c, "t/a", "\"n\":" SF7_I("1"));
        for (size_t r = 0U; r < sizeof(k_reads) / sizeof(k_reads[0]); r++) {
          char body[1024], instant[64], selector[96];
          femu_slice_t rb;
          snprintf(body, sizeof(body), k_reads[r].body, "");
          CHECK(sf7_post(&c, k_reads[r].method, "owner", body, &rb) == 200U);
          CHECK(fsc_json_str(rb, "readTime", instant, sizeof(instant)));
          const char *point = strchr(instant, '.');
          if (point != NULL && strlen(point) > 8U) fprintf(stderr, "%s %u: %s\n", k_reads[r].method, k_nanos[n], instant);
          CHECK(point == NULL || strlen(point) <= 8U); /* ".123456Z" */
          bool found = fsc_has(rb, "\"t/a\"") || fsc_has(rb, "/t/a\"");
          snprintf(selector, sizeof(selector), "\"readTime\":\"%s\",", instant);
          snprintf(body, sizeof(body), k_reads[r].body, selector);
          uint16_t st = sf7_post(&c, k_reads[r].method, "owner", body, &rb);
          if (st != 200U) fprintf(stderr, "%s at %s: %u %.*s\n", k_reads[r].method, instant, st, (int)rb.len, (const char *)rb.ptr);
          CHECK(st == 200U && fsc_has(rb, instant));
          CHECK((fsc_has(rb, "\"t/a\"") || fsc_has(rb, "/t/a\"")) == found);
          /* A read-only transaction at that instant. */
          snprintf(selector, sizeof(selector), "{\"options\":{\"readOnly\":{\"readTime\":\"%s\"}}}", instant);
          CHECK(sf7_post(&c, ":beginTransaction", "owner", selector, &rb) == 200U);
        }
        sf7_listen_t l;
        sf7_listen_open(&l, &c);
        sf7_listen_add(&l, "p1", 0U, "t/a", false);
        CHECK(l.last_nanos % 1000 == 0 && (round == 1U || l.last_nanos == (int64_t)(k_nanos[n] / 1000U * 1000U)));
        femu_services_listen_stream_destroy(l.ls);
      }
      sf_close(&c);
    }
  }
}

/* The ids of the documents in `rb`, in order, one character each. */
static void sf7_ids(femu_slice_t rb, char *out, size_t cap) {
  static const char k_mark[] = "/documents/q/";
  size_t n = 0U;
  for (size_t i = 0U; i + sizeof(k_mark) <= rb.len && n + 1U < cap; i++) {
    if (memcmp(rb.ptr + i, k_mark, sizeof(k_mark) - 1U) == 0) out[n++] = (char)rb.ptr[i + sizeof(k_mark) - 1U];
  }
  out[n] = '\0';
}

/* Protobuf JSON reads an enum by its number as well as its name, in both profiles: every operator of `fieldFilter` and
 * `compositeFilter` answers the same either way, and a number that names none is refused. */
static FEMU_TEST_NOINLINE void test_fs_integer_operators(void) {
#define SF7_ONE_OP(op, field, value) \
  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}],\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" field \
  "\"},\"op\":" op ",\"value\":" value "}}}}"
#define SF7_PAIR_OP(op) \
  "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}],\"where\":{\"compositeFilter\":{\"op\":" op ",\"filters\":[" \
  SF7_EQ("n", SF7_I("1")) "," SF7_EQ("m", SF7_I("1")) "]}}}}"
#define SF7_LIST(v) "{\"arrayValue\":{\"values\":[" v "]}}"
  static const struct {
    const char *name, *number, *want;
  } k_same[] = {
      {SF7_ONE_OP("\"LESS_THAN\"", "n", SF7_I("2")), SF7_ONE_OP("1", "n", SF7_I("2")), "ab"},
      {SF7_ONE_OP("\"LESS_THAN_OR_EQUAL\"", "n", SF7_I("2")), SF7_ONE_OP("2", "n", SF7_I("2")), "abc"},
      {SF7_ONE_OP("\"GREATER_THAN\"", "n", SF7_I("1")), SF7_ONE_OP("3", "n", SF7_I("1")), "cd"},
      {SF7_ONE_OP("\"GREATER_THAN_OR_EQUAL\"", "n", SF7_I("2")), SF7_ONE_OP("4", "n", SF7_I("2")), "cd"},
      {SF7_ONE_OP("\"EQUAL\"", "n", SF7_I("1")), SF7_ONE_OP("5", "n", SF7_I("1")), "ab"},
      {SF7_ONE_OP("\"NOT_EQUAL\"", "n", SF7_I("1")), SF7_ONE_OP("6", "n", SF7_I("1")), "cd"},
      {SF7_ONE_OP("\"ARRAY_CONTAINS\"", "t", SF7_I("7")), SF7_ONE_OP("7", "t", SF7_I("7")), "ac"},
      {SF7_ONE_OP("\"IN\"", "n", SF7_LIST(SF7_I("2") "," SF7_I("3"))), SF7_ONE_OP("8", "n", SF7_LIST(SF7_I("2") "," SF7_I("3"))), "cd"},
      {SF7_ONE_OP("\"ARRAY_CONTAINS_ANY\"", "t", SF7_LIST(SF7_I("8"))), SF7_ONE_OP("9", "t", SF7_LIST(SF7_I("8"))), "b"},
      {SF7_ONE_OP("\"NOT_IN\"", "n", SF7_LIST(SF7_I("2"))), SF7_ONE_OP("10", "n", SF7_LIST(SF7_I("2"))), "abd"},
      {SF7_PAIR_OP("\"AND\""), SF7_PAIR_OP("1"), "b"},
      {SF7_PAIR_OP("\"OR\""), SF7_PAIR_OP("2"), "abc"},
  };
  static const char *const k_refused[] = {
      SF7_ONE_OP("0", "n", SF7_I("1")),  SF7_ONE_OP("-1", "n", SF7_I("1")), SF7_ONE_OP("11", "n", SF7_I("1")),
      SF7_ONE_OP("4294967301", "n", SF7_I("1")), SF7_PAIR_OP("0"), SF7_PAIR_OP("3"), SF7_PAIR_OP("-1"),
      SF7_PAIR_OP("4294967297"),         SF7_PAIR_OP("true"),
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "q/a", "\"n\":" SF7_I("1") ",\"m\":" SF7_I("2") ",\"t\":" SF7_LIST(SF7_I("7")));
    sf7_put(&c, "q/b", "\"n\":" SF7_I("1") ",\"m\":" SF7_I("1") ",\"t\":" SF7_LIST(SF7_I("8")));
    sf7_put(&c, "q/c", "\"n\":" SF7_I("2") ",\"m\":" SF7_I("1") ",\"t\":" SF7_LIST(SF7_I("7")));
    sf7_put(&c, "q/d", "\"n\":" SF7_I("3") ",\"m\":" SF7_I("3"));
    femu_slice_t rb;
    char got[16];
    for (size_t i = 0U; i < sizeof(k_same) / sizeof(k_same[0]); i++) {
      for (int numbered = 0; numbered <= 1; numbered++) {
        uint16_t st = sf7_post(&c, ":runQuery", "owner", numbered ? k_same[i].number : k_same[i].name, &rb);
        sf7_ids(rb, got, sizeof(got));
        if (st != 200U || strcmp(got, k_same[i].want) != 0)
          fprintf(stderr, "strict %d row %zu numbered %d: %u %s\n", strict, i, numbered, st, got);
        CHECK(st == 200U && strcmp(got, k_same[i].want) == 0);
      }
    }
    for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
      uint16_t st = sf7_post(&c, ":runQuery", "owner", k_refused[i], &rb);
      if (st != 400U) fprintf(stderr, "strict %d refused %zu: %u\n", strict, i, st);
      CHECK(st == 400U);
    }
    sf_close(&c);
  }
#undef SF7_LIST
#undef SF7_PAIR_OP
#undef SF7_ONE_OP
}

/* `$alt` is a system parameter, as `alt` is: Google's HTTP clients add `$alt=json` to every request. */
static FEMU_TEST_NOINLINE void test_fs_get_alt_parameter(void) {
  static const struct {
    const char *path, *query;
    uint16_t strict;
  } k_rows[] = {
      {FSC_DOCS "/q", "$alt=json", 200U},
      {FSC_DOCS "/q", "%24alt=json&pageSize=1", 200U},
      {FSC_DOCS "/q", "$alt=json;enum-encoding=int", 200U},
      {FSC_DOCS "/q/a", "$alt=json", 200U},
      {FSC_DOCS "/q", "$alts=json", 400U},
      {FSC_DOCS "/q", "$al=json", 400U},
  };
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    sf7_put(&c, "q/a", "\"n\":" SF7_I("1"));
    for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
      femu_slice_t rb;
      uint16_t st = fsc_req(&c.svc, &c.arena, c.now, "GET", k_rows[i].path, k_rows[i].query, "owner", "", &rb);
      if (strict && st != k_rows[i].strict) fprintf(stderr, "%s: %u %.*s\n", k_rows[i].query, st, (int)rb.len, (const char *)rb.ptr);
      CHECK(!strict || st == k_rows[i].strict);
      CHECK(st != 200U || fsc_has(rb, "/documents/q/a\""));
    }
    sf_close(&c);
  }
}

/* `sum` and `avg` with an explicit `__name__` order and a cursor, against a direct model: the documents that hold the
 * field, in the order of their names, from the cursor and up to the limit. Production has no index for it (recorded
 * 2026-09-10, spec/compatibility/evidence/aggregation/production.json) and says so; strict answers the same unless it
 * only reports missing indexes. */
static FEMU_TEST_NOINLINE void test_fs_aggregate_name_cursor(void) {
  static const int k_num[] = {1, 0, 4, 8, 0, 32}; /* documents a to f; 0: the field is missing */
  static const char *const k_modes[] = {"emulator", "strict report", "strict"};
  for (size_t mode = 0U; mode < 3U; mode++) {
    sf_ctx_t c;
    sf_open(&c, mode == 0U ? FEMU_PROFILE_EMULATOR : FEMU_PROFILE_STRICT);
    if (mode == 1U) c.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    for (size_t i = 0U; i < 6U; i++) {
      char doc[8], fields[64];
      snprintf(doc, sizeof(doc), "q/%c", (char)('a' + i));
      if (k_num[i] != 0) snprintf(fields, sizeof(fields), "\"num\":{\"integerValue\":\"%d\"}", k_num[i]);
      else snprintf(fields, sizeof(fields), "\"other\":" SF7_I("9"));
      sf7_put(&c, doc, fields);
    }
    femu_slice_t rb;
    for (size_t shape = 0U; shape < 2U * 5U * 3U * 3U; shape++) {
      bool desc = shape % 2U == 1U;
      size_t cursor = shape / 2U % 5U, limit = shape / 10U % 3U, kind = shape / 30U;
      /* 0 none, 1 startAt, 2 startAfter, 3 endAt, 4 endBefore; each at document c. */
      static const char *const k_cursors[] = {"", "\"startAt\":{\"before\":true,", "\"startAt\":{\"before\":false,",
                                             "\"endAt\":{\"before\":false,", "\"endAt\":{\"before\":true,"};
      static const char *const k_aggs[] = {"{\"alias\":\"s\",\"sum\":{\"field\":{\"fieldPath\":\"num\"}}}",
                                          "{\"alias\":\"s\",\"avg\":{\"field\":{\"fieldPath\":\"num\"}}}",
                                          "{\"alias\":\"s\",\"count\":{}}"};
      char body[1024], at[256] = "", cap[32] = "", want[64];
      if (cursor != 0U)
        snprintf(at, sizeof(at), ",%s\"values\":[{\"referenceValue\":\"" SF4_NAME "q/c\"}]}", k_cursors[cursor]);
      if (limit != 0U) snprintf(cap, sizeof(cap), ",\"limit\":%zu", limit);
      snprintf(body, sizeof(body),
               "{\"structuredAggregationQuery\":{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}],\"orderBy\":[{\"field\":"
               "{\"fieldPath\":\"__name__\"},\"direction\":\"%s\"}]%s%s},\"aggregations\":[%s]}}",
               desc ? "DESCENDING" : "ASCENDING", at, cap, k_aggs[kind]);
      int sum = 0, count = 0;
      for (int step = 0; step < 6; step++) {
        int d = desc ? 5 - step : step, side = desc ? 2 - d : d - 2; /* below 0: before document c in the order */
        bool in = cursor == 0U || (cursor == 1U && side >= 0) || (cursor == 2U && side > 0) ||
                  (cursor == 3U && side <= 0) || (cursor == 4U && side < 0);
        if (!in || (kind != 2U && k_num[d] == 0) || (limit != 0U && count == (int)limit)) continue;
        sum += k_num[d];
        count++;
      }
      if (kind == 0U) snprintf(want, sizeof(want), "\"s\":{\"integerValue\":\"%d\"}", sum);
      else if (kind == 2U) snprintf(want, sizeof(want), "\"s\":{\"integerValue\":\"%d\"}", count);
      uint16_t st = sf7_post(&c, ":runAggregationQuery", "owner", body, &rb);
      if (mode == 2U && kind != 2U) {
        CHECK(st == 400U && fsc_has(rb, "\"INVALID_ARGUMENT\""));
        CHECK(fsc_has(rb, "This query requires an index with fields [num] after __name__ and Firestore does not currently support "
                          "such an index. Please try the query again with additional ordering on those fields."));
        continue;
      }
      if (mode == 2U && st == 400U && fsc_has(rb, "FAILED_PRECONDITION")) continue; /* a descending count's own index */
      bool ok = st == 200U;
      if (kind != 1U) ok = ok && fsc_has(rb, want);
      else if (count == 0) ok = ok && fsc_has(rb, "\"s\":{\"nullValue\":null}");
      else {
        const char *found = ok ? (const char *)memmem(rb.ptr, rb.len, "\"doubleValue\":", 14U) : NULL;
        double mean = found != NULL ? strtod(found + 14, NULL) : -1.0;
        double delta = mean - (double)sum / count;
        ok = found != NULL && delta < 1e-9 && delta > -1e-9;
      }
      if (!ok) fprintf(stderr, "%s: %s\n%u %.*s (sum %d count %d)\n", k_modes[mode], body, st, (int)rb.len, (const char *)rb.ptr, sum, count);
      CHECK(ok);
    }
    /* A clause of the query's own after the key is still the query's error, with an aggregation or without. */
#define SF7_AFTER_KEY \
  "\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}],\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}," \
  "{\"field\":{\"fieldPath\":\"num\"}}]}"
    CHECK(sf7_post(&c, ":runQuery", "owner", "{" SF7_AFTER_KEY "}", &rb) == 400U);
    CHECK(fsc_has(rb, "order by clause cannot contain more fields after the key"));
    static const char *const k_own[] = {"{\"sum\":{\"field\":{\"fieldPath\":\"num\"}}}", "{\"sum\":{\"field\":{\"fieldPath\":\"other\"}}}",
                                        "{\"count\":{}}"};
    for (size_t i = 0U; i < 3U; i++) {
      char body[512];
      snprintf(body, sizeof(body), "{\"structuredAggregationQuery\":{" SF7_AFTER_KEY ",\"aggregations\":[%s]}}", k_own[i]);
      CHECK(sf7_post(&c, ":runAggregationQuery", "owner", body, &rb) == 400U);
      CHECK(fsc_has(rb, "order by clause cannot contain more fields after the key"));
    }
#undef SF7_AFTER_KEY
    sf_close(&c);
  }
}

/* A `readTime` before the engine started reads the state it started with, which is empty, in both profiles. A creation
 * time that was configured, or `productionExact`, keeps production's refusal; so do the future, a time below a
 * microsecond and one past the retention window. */
static FEMU_TEST_NOINLINE void test_fs_read_time_before_start(void) {
  static const struct {
    int64_t back;
    const char *nanos;
    uint16_t open, exact;
  } k_times[] = {
      {0, "", 200U, 200U},        {1, "", 200U, 400U},          {60, ".25", 200U, 400U},  {3000, "", 200U, 400U},
      {90000, "", 400U, 400U},    {-86400, "", 400U, 400U},     {60, ".0000001", 400U, 400U},
  };
  for (int strict = 0; strict <= 1; strict++) {
    for (int mode = 0; mode < 3; mode++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      int64_t start = femu_services_i128_to_ts(c.now).seconds;
      c.svc.has_fs_created_ns = true;
      c.svc.fs_created_ns = c.now;
      c.svc.fs_created_configured = mode == 1;
      if (mode == 2) femu_profile_set_production_exact(&c.svc.profile, true);
      c.now = femu_i128_from_sec_nanos(start + 5, 0U);
      sf7_put(&c, "q/a", "\"n\":" SF7_I("1"));
      c.now = femu_i128_from_sec_nanos(start + 10, 0U);
      for (size_t i = 0U; i < sizeof(k_times) / sizeof(k_times[0]); i++) {
        time_t second = (time_t)(start - k_times[i].back);
        struct tm tm;
        char stamp[40], body[512];
        CHECK(gmtime_r(&second, &tm) != NULL && strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tm) > 0U);
        femu_slice_t rb;
        snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}]},\"readTime\":\"%s%sZ\"}", stamp,
                 k_times[i].nanos);
        uint16_t want = mode == 0 ? k_times[i].open : k_times[i].exact;
        uint16_t st = sf7_post(&c, ":runQuery", "owner", body, &rb);
        if (st != want) fprintf(stderr, "strict %d mode %d %s%s: %u %.*s\n", strict, mode, stamp, k_times[i].nanos, st, (int)rb.len, (const char *)rb.ptr);
        CHECK(st == want && !fsc_has(rb, "/documents/q/a\""));
        snprintf(body, sizeof(body), "{\"documents\":[\"" SF4_NAME "q/a\"],\"readTime\":\"%s%sZ\"}", stamp, k_times[i].nanos);
        CHECK(sf7_post(&c, ":batchGet", "owner", body, &rb) == want);
        CHECK(want != 200U || fsc_has(rb, "\"missing\":"));
      }
      sf_close(&c);
    }
  }
}
