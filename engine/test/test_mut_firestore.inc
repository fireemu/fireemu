/* Mutation-testing regressions for femu_services.c (Firestore REST, gRPC, and query validation).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_FIRESTORE and in
   test/suites/43-mut-firestore.suite, so the main table and the shared files need no edit to add one. */

#include "femu_svc_wire.h"
#include "femu_fs_listing_policy.h"
#include "femu_svc_pb.h"
#include "femu_svc_write.h"
#include "femu_svc_rules.h"
#include "femu_svc_stage.h"

#define FEMU_TEST_SUITES_MUT_FIRESTORE(X)        \
  X(test_mut_firestore_boundaries)               \
  X(test_mut_firestore_transcoder)               \
  X(test_mut_firestore_rust_debug_str)           \
  X(test_mut_firestore_field_paths)              \
  X(test_mut_firestore_list_order_by)            \
  X(test_mut_firestore_page_tokens)              \
  X(test_mut_firestore_request_query)            \
  X(test_mut_firestore_auto_id_and_doubles)      \
  X(test_mut_firestore_query_limits)             \
  X(test_mut_firestore_value_limits)             \
  X(test_mut_firestore_query_shape)              \
  X(test_mut_firestore_token_audience)           \
  X(test_mut_firestore_database_ids)             \
  X(test_mut_firestore_double_output)            \
  X(test_mut_firestore_json_write_doubles)       \
  X(test_mut_firestore_many_orders)              \
  X(test_mut_firestore_list_in_transaction)      \
  X(test_mut_firestore_partition_pages)          \
  X(test_mut_firestore_list_pages)               \
  X(test_mut_firestore_rest_routes)              \
  X(test_mut_firestore_tx_find_nearest)          \
  X(test_mut_firestore_collection_ids)           \
  X(test_mut_firestore_grpc_collection_ids)      \
  X(test_mut_firestore_grpc_batch_write_framing) \
  X(test_mut_firestore_request_numbers)

typedef struct {
  femu_cow_btree_t tree;
  femu_services_t svc;
  femu_arena_t arena;
  femu_i128_t now;
  femu_slice_t rb;
} mf_env_t;

static void mf_env_init(mf_env_t *e) {
  femu_btree_init(&e->tree);
  CHECK(femu_services_init(&e->svc, &e->tree));
  CHECK(femu_arena_init(&e->arena, 8U * 1048576U));
  e->now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  e->rb = femu_slice_from_bytes(NULL, 0U);
}

static void mf_env_destroy(mf_env_t *e) {
  femu_arena_destroy(&e->arena);
  femu_services_destroy(&e->svc);
  femu_btree_destroy(&e->tree);
}

static uint16_t mf_req(mf_env_t *e, const char *method, const char *path, const char *query, const char *body) {
  return fsc_req(&e->svc, &e->arena, e->now, method, path, query, "owner", body, &e->rb);
}

/* Whether the last response body is exactly `want`; prints both when not. */
static bool mf_is(const mf_env_t *e, const char *want) {
  if (fsc_is(e->rb, want)) return true;
  fprintf(stderr, "  want: %s\n  got:  %.*s\n", want, (int)e->rb.len, (const char *)e->rb.ptr);
  return false;
}

static bool mf_has(const mf_env_t *e, const char *needle) {
  if (fsc_has(e->rb, needle)) return true;
  fprintf(stderr, "  missing: %s\n  in: %.*s\n", needle, (int)(e->rb.len > 2000U ? 2000U : e->rb.len),
          (const char *)e->rb.ptr);
  return false;
}

static __attribute__((unused)) void mf_probe(mf_env_t *e, const char *method, const char *path, const char *query, const char *body) {
  uint16_t st = mf_req(e, method, path, query, body);
  fprintf(stderr, "PROBE %s %s?%s %s\n  -> %u %.*s\n", method, path, query, body, (unsigned)st,
          (int)(e->rb.len > 1500U ? 1500U : e->rb.len), (const char *)e->rb.ptr);
}

/* --- Values written as text: `doubleValue` strings (Rust `f64::from_str`) --- */

/* PATCHes `{"a":{"doubleValue":"<text>"}}` and returns the status. */
static uint16_t mf_double_text(mf_env_t *e, const char *text) {
  size_t tl = strlen(text);
  char *body = (char *)malloc(tl + 64U);
  CHECK(body != NULL);
  if (body == NULL) return 0U;
  (void)snprintf(body, tl + 64U, "{\"fields\":{\"a\":{\"doubleValue\":\"%s\"}}}", text);
  uint16_t st = mf_req(e, "PATCH", FSC_DOCS "/dbl/a", "", body);
  free(body);
  return st;
}

static FEMU_TEST_NOINLINE void test_mut_firestore_boundaries(void) {
  mf_env_t e;
  mf_env_init(&e);

  /* Digits at every place of the grammar, including 0 and 9 (the ends of the digit range): an
   * integer part alone, a fraction, an exponent with and without a sign. */
  static const struct {
    const char *text;
    const char *json;
  } kDoubles[] = {
      {"15", "\"a\":{\"doubleValue\":15.0}"},
      {"10", "\"a\":{\"doubleValue\":10.0}"},
      {"9", "\"a\":{\"doubleValue\":9.0}"},
      {"90", "\"a\":{\"doubleValue\":90.0}"},
      {"1.05", "\"a\":{\"doubleValue\":1.05}"},
      {"2.5", "\"a\":{\"doubleValue\":2.5}"},
      {"0.9", "\"a\":{\"doubleValue\":0.9}"},
      {"1.09", "\"a\":{\"doubleValue\":1.09}"},
      {"1e+5", "\"a\":{\"doubleValue\":100000.0}"},
      {"1e-1", "\"a\":{\"doubleValue\":0.1}"},
      {"1e10", "\"a\":{\"doubleValue\":10000000000.0}"},
      {"1e9", "\"a\":{\"doubleValue\":1000000000.0}"},
      {"1E19", "\"a\":{\"doubleValue\":1e+19}"},
      {"-0", "\"a\":{\"doubleValue\":-0.0}"},
      {"Infinity", "\"a\":{\"doubleValue\":\"Infinity\"}"},
      {"-Infinity", "\"a\":{\"doubleValue\":\"-Infinity\"}"},
      {"NaN", "\"a\":{\"doubleValue\":\"NaN\"}"},
  };
  for (size_t i = 0U; i < sizeof(kDoubles) / sizeof(kDoubles[0]); i++) {
    CHECK(mf_double_text(&e, kDoubles[i].text) == 200U);
    CHECK(mf_has(&e, kDoubles[i].json));
  }
  static const char *const kBad[] = {"1e+", "1e-", "e5", "+", "-", "+.", "1.5e5.5", "--1", "1/2", "1:2", "nan1",
                                     "infinit", "1e5e5", "1..5", "+Infinity", "INF", "inf", "-nan", "1e999", "-1e999"};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    CHECK(mf_double_text(&e, kBad[i]) == 400U);
  }
  /* The reference reads a text of any length (`str::parse::<f64>` has no bound): 511, 512 and
   * 2000 characters are all one double. */
  {
    static const size_t kLens[] = {511U, 512U, 513U, 2000U};
    for (size_t i = 0U; i < sizeof(kLens) / sizeof(kLens[0]); i++) {
      char *text = (char *)malloc(kLens[i] + 1U);
      CHECK(text != NULL);
      if (text == NULL) break;
      memcpy(text, "1.5", 3U);
      memset(text + 3U, '0', kLens[i] - 3U);
      text[kLens[i]] = '\0';
      CHECK(mf_double_text(&e, text) == 200U);
      CHECK(mf_has(&e, "\"a\":{\"doubleValue\":1.5}"));
      text[kLens[i] - 1U] = 'x';
      CHECK(mf_double_text(&e, text) == 400U);
      free(text);
    }
  }

  /* `int32` members as decimal text (Rust `str::parse::<i32>`): a sign, then digits only. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lim/a", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lim/b", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lim/c", "", "{\"fields\":{}}") == 200U);
  CHECK(fsc_query(&e.svc, &e.arena, e.now, "{\"from\":[{\"collectionId\":\"lim\"}],\"limit\":\"+2\"}", &e.rb) == 200U);
  CHECK(fsc_count(e.rb, "\"document\":") == 2U);
  CHECK(fsc_query(&e.svc, &e.arena, e.now, "{\"from\":[{\"collectionId\":\"lim\"}],\"limit\":\"2\"}", &e.rb) == 200U);
  CHECK(fsc_count(e.rb, "\"document\":") == 2U);
  CHECK(fsc_query(&e.svc, &e.arena, e.now, "{\"from\":[{\"collectionId\":\"lim\"}],\"offset\":\"+1\"}", &e.rb) == 200U);
  CHECK(fsc_count(e.rb, "\"document\":") == 2U);
  CHECK(fsc_query(&e.svc, &e.arena, e.now, "{\"from\":[{\"collectionId\":\"lim\"}],\"limit\":\"9\"}", &e.rb) == 200U);
  CHECK(fsc_count(e.rb, "\"document\":") == 3U);
  CHECK(fsc_query(&e.svc, &e.arena, e.now, "{\"from\":[{\"collectionId\":\"lim\"}],\"limit\":\"0\"}", &e.rb) == 200U);
  CHECK(fsc_count(e.rb, "\"document\":") == 0U);
  static const char *const kBadInt[] = {"", "+", "-", "/", ":", "1/", "1:", "2147483648", "-2147483649", " 1", "1 "};
  for (size_t i = 0U; i < sizeof(kBadInt) / sizeof(kBadInt[0]); i++) {
    char q[128];
    (void)snprintf(q, sizeof(q), "{\"from\":[{\"collectionId\":\"lim\"}],\"limit\":\"%s\"}", kBadInt[i]);
    CHECK(fsc_query(&e.svc, &e.arena, e.now, q, &e.rb) == 400U);
    CHECK(mf_is(&e, "[{\"error\":{\"code\":400,\"message\":\"limit must be an int32\",\"status\":\"INVALID_ARGUMENT\"}}]"));
  }

  mf_env_destroy(&e);
}

/* --- The transcoder's refusals (`rest/transcode.rs`), reached through an unknown operator --- */

#define MF_NOPE_FILTER "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"NOPE\"}}"
#define MF_NOPE_WHERE "\"where\":" MF_NOPE_FILTER
#define MF_NOPE_MSG                                                                                          \
  "Invalid value at 'structured_query.where.field_filter.op' (type.googleapis.com/google.firestore.v1." \
  "StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\""
#define MF_TS_FORMAT "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."
#define MF_TS_LIMITS "Timestamp value exceeds limits"

/* Copies the first `"message":"..."` of the last response (JSON-escaped as it stands). */
static bool mf_message(const mf_env_t *e, char *out, size_t cap) {
  static const char kKey[] = "\"message\":\"";
  for (size_t i = 0U; i + sizeof(kKey) - 1U <= e->rb.len; i++) {
    if (memcmp(e->rb.ptr + i, kKey, sizeof(kKey) - 1U) != 0) continue;
    size_t st = i + sizeof(kKey) - 1U;
    size_t en = st;
    while (en < e->rb.len && !(e->rb.ptr[en] == '"' && e->rb.ptr[en - 1U] != '\\')) en++;
    if (en - st >= cap) return false;
    memcpy(out, e->rb.ptr + st, en - st);
    out[en - st] = '\0';
    return true;
  }
  return false;
}

static bool mf_message_is(const mf_env_t *e, const char *want) {
  char got[8192];
  if (mf_message(e, got, sizeof(got)) && strcmp(got, want) == 0) return true;
  fprintf(stderr, "  want message: %s\n  got: %.*s\n", want, (int)(e->rb.len > 3000U ? 3000U : e->rb.len),
          (const char *)e->rb.ptr);
  return false;
}

/* runQuery with `readTime` set to `ts` next to an unknown operator: the transcoder's message. */
static void mf_check_read_time(mf_env_t *e, const char *ts, const char *problem) {
  char body[512];
  (void)snprintf(body, sizeof(body), "{\"readTime\":\"%s\",\"structuredQuery\":{" MF_NOPE_WHERE "}}", ts);
  CHECK(mf_req(e, "POST", FSC_DOCS ":runQuery", "", body) == 400U);
  char want[1024];
  if (problem == NULL) {
    (void)snprintf(want, sizeof(want), "%s", MF_NOPE_MSG);
  } else {
    (void)snprintf(want, sizeof(want),
                   "Invalid value at 'read_time' (type.googleapis.com/google.protobuf.Timestamp), Field 'readTime', "
                   "%s\\n" MF_NOPE_MSG,
                   problem);
  }
  bool same = mf_message_is(e, want);
  if (!same) fprintf(stderr, "  readTime %s\n", ts);
  CHECK(same);
}

static FEMU_TEST_NOINLINE void test_mut_firestore_transcoder(void) {
  mf_env_t e;
  mf_env_init(&e);

  /* Exercise wire normalization and JSON display through their public service entry points. */
  {
    const uint8_t input[] = {0x4a, 0x04, 0x0a, 0x02, 0x08, 0x02};
    const uint8_t normalized[] = {0x4a, 0x04, 0x0a, 0x02, 0x08, 0x01};
    femu_slice_t result;
    CHECK(femu_fs_roundtrip_pb_value(femu_slice_from_bytes(input, sizeof(input)), &e.arena, &result));
    CHECK(femu_slice_eq(result, femu_slice_from_bytes(normalized, sizeof(normalized))));
    CHECK(!femu_fs_roundtrip_pb_value(femu_slice_from_bytes(input, sizeof(input) - 1U), &e.arena, &result));
    const femu_value_t integer = {.kind = FEMU_VAL_INT64, .u.int64_val = INT64_MIN};
    CHECK(femu_fs_value_to_json(&integer, &e.arena, &result));
    CHECK(fsc_is(result, "{\"integerValue\":\"-9223372036854775808\"}"));
    CHECK(!femu_fs_value_to_json(NULL, &e.arena, &result));
  }
  {
    FILE *table = fopen("verification/pict/service-scratch.tsv", "r");
    char line[256], *cols[7];
    CHECK(table && fgets(line, sizeof(line), table));
    size_t rows = 0U;
    while (fgets(line, sizeof(line), table)) {
      CHECK(split_tsv_cols(line, cols, 7U) == 6U);
      uint64_t limit = strcmp(cols[2], "Pointer") == 0 ? PTRDIFF_MAX : SIZE_MAX;
      uint64_t cap = strcmp(cols[0], "Empty") == 0 ? 0U : strcmp(cols[0], "Small") == 0 ? 12U :
                     strcmp(cols[0], "Half") == 0 ? limit / 2U : limit;
      uint64_t used = cap / 2U;
      uint64_t extra = strcmp(cols[1], "None") == 0 ? 0U : strcmp(cols[1], "Fit") == 0 ? cap - used :
                       strcmp(cols[1], "Grow") == 0 ? cap - used + 1U : UINT64_MAX;
      bool failed = strcmp(cols[3], "Failed") == 0;
      uint32_t action = failed ? 0U : !extra ? 1U : extra > limit - used ? 0U : extra <= cap - used ? 2U : 3U;
      CHECK(femu_svc_append_action(failed, used, cap, extra, limit) == action);
      if (action == 3U) {
        uint64_t next = cap ? cap : 256U;
        while (next < used + extra) next = next > limit / 2U ? used + extra : next * 2U;
        CHECK(femu_svc_grow(cap, used + extra, limit) == next);
      }
      const char *kind = cols[4];
      const char *text = !strcmp(kind, "Empty") ? "" : !strcmp(kind, "Separators") ? "&&" :
                         !strcmp(kind, "Literal") ? "x+y" : !strcmp(kind, "Pairs") ? "x=1&&y=2&" :
                         !strcmp(kind, "Escaped") ? "%41+%20%26" : !strcmp(kind, "Invalid") ? "%g0+" :
                         !strcmp(kind, "Decimal") ? "0123" : !strcmp(kind, "Max") ? "18446744073709551615" : "18446744073709551616";
      bool plus = strcmp(cols[5], "Space") == 0;
      femu_slice_t raw = femu_slice_from_cstr(text), decoded = femu_slice_from_cstr("unchanged");
      CHECK(femu_svc_count_qparams(raw) == (!raw.len || text[0] == '&' ? 0U : !strcmp(kind, "Pairs") ? 2U : 1U));
      CHECK(femu_svc_percent_decode_ex(raw, plus, &e.arena, &decoded) == (strcmp(kind, "Invalid") != 0));
      const char *want = !strcmp(kind, "Invalid") ? "unchanged" : !strcmp(kind, "Escaped") ? (plus ? "A  &" : "A+ &") :
                         !strcmp(kind, "Literal") && plus ? "x y" : text;
      CHECK(fsc_is(decoded, want));
      uint64_t value = 12345U;
      CHECK(femu_svc_parse_u64_strict(raw, &value) == (!strcmp(kind, "Max") || !strcmp(kind, "Decimal")));
      CHECK(value == (!strcmp(kind, "Max") ? UINT64_MAX : !strcmp(kind, "Decimal") ? 123U : 12345U));
      rows++;
    }
    CHECK(!ferror(table) && rows > 0U);
    fclose(table);
  }
  /* Denial logging uses the request method and escapes control characters, quotes and backslashes in a UID. */
  {
    const char *deny = "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read: if false; } }";
    CHECK(femu_services_set_rules(&e.svc, femu_slice_from_cstr(deny), NULL, NULL) == FEMU_CEL_OK);
    e.svc.rules_denial_log_active = true;
    FILE *log = tmpfile();
    CHECK(log != NULL);
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    CHECK(saved >= 0 && dup2(fileno(log), STDERR_FILENO) == STDERR_FILENO);
    femu_fs_doc_t doc;
    femu_cel_auth_t principal = {.present = true, .uid = femu_slice_from_cstr("u\"\\\x1f\x7f")};
    femu_svc_err_t result = femu_fs_get_doc(&e.svc, femu_slice_from_cstr("projects/p1/databases/(default)/documents/c/d"),
                                             &principal, false, e.now, &e.arena, &doc);
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    close(saved);
    CHECK(result == FEMU_SVC_ERR_PERMISSION_DENIED);
    rewind(log);
    char line[512];
    CHECK(fgets(line, sizeof(line), log) != NULL);
    CHECK(strcmp(line, "note: firestore: Security Rules denied get on \"c/d\" in \"database (default)\" (request.auth.uid \"u\\\"\\\\\\u{1f}\\u{7f}\"): no allow rule matched\n") == 0);
    fclose(log);
    e.svc.rules_denial_log_active = false;
    CHECK(femu_services_set_rules(&e.svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  }

  /* Check the encoded bytes and the untouched surroundings of a reversed wire suffix. */
  {
    FILE *table = fopen("verification/pict/service-wire.tsv", "r");
    char line[256], *cols[7];
    CHECK(table && fgets(line, sizeof(line), table));
    size_t rows = 0U;
    while (fgets(line, sizeof(line), table)) {
      CHECK(split_tsv_cols(line, cols, 7U) == 6U);
      uint64_t x = !strcmp(cols[0], "Zero") ? 0U : !strcmp(cols[0], "Small") ? 42U :
                   !strcmp(cols[0], "LastSingle") ? 127U : !strcmp(cols[0], "FirstPair") ? 128U :
                   !strcmp(cols[0], "LastPair") ? 16383U : !strcmp(cols[0], "FirstTriple") ? 16384U :
                   !strcmp(cols[0], "HighBit") ? UINT64_C(1) << 63U : UINT64_MAX;
      uint8_t actual[16], expected[16];
      memset(actual, 0xa5, sizeof(actual));
      memset(expected, 0xa5, sizeof(expected));
      size_t width = put_varint(actual, x);
      size_t n = 0U;
      do {
        uint8_t low = (uint8_t)(x & 127U);
        x >>= 7U;
        expected[n++] = x ? (uint8_t)(low | 128U) : low;
      } while (x);
      CHECK(width == n && !memcmp(actual, expected, sizeof(actual)));
      size_t length = !strcmp(cols[1], "Empty") ? 0U : !strcmp(cols[1], "Single") ? 1U :
                      !strcmp(cols[1], "Even") ? 8U : !strcmp(cols[1], "Odd") ? 9U : sizeof(actual);
      size_t start = !strcmp(cols[2], "Zero") ? 0U : !strcmp(cols[2], "End") ? length : length / 2U;
      for (size_t j = 0; j < sizeof(actual); j++) {
        actual[j] = (uint8_t)j;
        expected[j] = (uint8_t)(start <= j && j < length ? start + length - 1U - j : j);
      }
      fs_reverse_tail(actual, start, length);
      CHECK(!memcmp(actual, expected, sizeof(actual)));
      uint32_t field = !strcmp(cols[3], "Name") ? 1U : !strcmp(cols[3], "Entry") ? 2U : 17U;
      uint32_t type = !strcmp(cols[4], "Length") ? 2U : !strcmp(cols[4], "Varint") ? 0U : 1U;
      CHECK(femu_svc_doc_member(field, type, 2U, true) == (type == 2U && field <= 2U ? field : 0U));
      CHECK(femu_svc_doc_member(field, type, 1U, false) == (type == 2U && field == 1U ? 2U : 0U));
      CHECK(femu_svc_map_member(field, type) == (type == 2U && field <= 2U ? field : 0U));
      size_t used = !strcmp(cols[5], "Missing") ? 0U : 2U;
      bool duplicate = !strcmp(cols[5], "Duplicate");
      size_t after;
      CHECK(femu_svc_entry_slot(duplicate ? 1U : used, used, 3U, &after) == (duplicate ? 1U : used));
      CHECK(after == (duplicate ? used : used + 1U));
      rows++;
    }
    CHECK(!ferror(table) && rows > 0U);
    fclose(table);
  }
  {
    FILE *table = fopen("verification/pict/service-rules.tsv", "r");
    char line[256], *cols[8];
    CHECK(table && fgets(line, sizeof(line), table));
    size_t rows = 0U;
    while (fgets(line, sizeof(line), table)) {
      CHECK(split_tsv_cols(line, cols, 8U) == 7U);
      size_t count = !strcmp(cols[0], "Fresh") ? 0U : !strcmp(cols[0], "Last") ? 19U : !strcmp(cols[0], "Full") ? 20U : 21U;
      bool seen = !strcmp(cols[1], "Seen");
      bool evaluated = strcmp(cols[2], "Error") != 0;
      bool allowed = !strcmp(cols[2], "Allow");
      bool replay = !strcmp(cols[3], "Replay");
      bool existing = !strcmp(cols[4], "Exists");
      bool referenced = !strcmp(cols[4], "Referenced");
      bool fail_absent = !strcmp(cols[5], "Yes");
      bool exhausted = !seen && count >= FEMU_CEL_DOC_READS_MULTI;
      size_t next = SIZE_MAX;
      CHECK(femu_svc_read_step(seen, count, &next) == (seen ? 0U : exhausted ? 2U : 1U));
      CHECK(next == count + (!seen && !exhausted ? 1U : 0U));

      uint32_t reason = UINT32_MAX;
      femu_svc_err_t verdict = femu_svc_rules_verdict(evaluated, replay, exhausted, fail_absent, existing, referenced, allowed, &reason);
      uint32_t expected_reason = 0U;
      if (evaluated && !replay) {
        if (exhausted) expected_reason = 1U;
        else if (referenced && fail_absent) expected_reason = 2U;
        else if (!allowed) expected_reason = 3U;
      }
      CHECK(reason == expected_reason);
      CHECK(verdict == (!evaluated ? FEMU_SVC_ERR_OOM : allowed && !expected_reason ? FEMU_SVC_OK : FEMU_SVC_ERR_PERMISSION_DENIED));

      const char *kind = cols[6];
      bool both = !strcmp(kind, "Both");
      bool present = !strcmp(kind, "Exists");
      bool missing = !strcmp(kind, "Missing");
      bool time = !strcmp(kind, "Time");
      bool stale = !strcmp(kind, "Stale");
      femu_timestamp_t current = {10, 456U};
      femu_fs_precond_t pc = {both || present || missing, present, both || time || stale, {10, stale ? 123U : 456U}};
      femu_svc_err_t expected = FEMU_SVC_OK;
      if (both) expected = FEMU_SVC_ERR_INVALID_ARGUMENT;
      else if (present && !existing) expected = FEMU_SVC_ERR_NOT_FOUND;
      else if (missing && existing) expected = FEMU_SVC_ERR_ALREADY_EXISTS;
      else if (stale || (time && !existing)) expected = FEMU_SVC_ERR_FAILED_PRECONDITION;
      CHECK(femu_svc_precondition(pc, existing, current) == expected);
      bool create = missing || (!existing && !both && !present && !time && !stale);
      CHECK(femu_svc_update_method(pc, existing) == (create ? FEMU_CEL_METHOD_CREATE : FEMU_CEL_METHOD_UPDATE));
      rows++;
    }
    CHECK(rows && !ferror(table) && fclose(table) == 0);
  }
  {
    FILE *table = fopen("verification/pict/service-staging.tsv", "r");
    char line[256], *cols[7];
    CHECK(table && fgets(line, sizeof(line), table));
    size_t rows = 0U;
    while (fgets(line, sizeof(line), table)) {
      CHECK(split_tsv_cols(line, cols, 7U) == 6U);
      bool capture = !strcmp(cols[0], "Capture");
      bool reset = !strcmp(cols[0], "Reset");
      bool first = !strcmp(cols[1], "Ready");
      bool second = !strcmp(cols[2], "Ready");
      bool carry = !strcmp(cols[3], "Ready");
      bool final = !strcmp(cols[4], "Ready");
      uint32_t release = UINT32_MAX;
      if (capture) {
        CHECK(femu_svc_capture_ready(first, second, final, &release) == (first && second && final));
        CHECK(release == (!first ? 0U : !second ? 1U : !final ? 2U : 0U));
      } else {
        bool auth = reset || first;
        bool storage = reset || second;
        femu_store_err_t err = femu_svc_restore_status(auth, storage, carry, final, &release);
        CHECK(err == (!auth ? FEMU_STORE_ERR_OOM : !storage ? FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND :
                      carry && final ? FEMU_STORE_OK : FEMU_STORE_ERR_OOM));
        CHECK(release == (!auth || err == FEMU_STORE_OK ? 0U : !storage ? 1U : 2U));
        if (reset) {
          uint32_t targets = femu_svc_reset_targets(first, second);
          CHECK(((targets & 1U) != 0U) == first && ((targets & 2U) != 0U) == second);
        }
      }
      bool declared = !strcmp(cols[5], "Declared");
      bool missing = !strcmp(cols[5], "Missing");
      bool last = !strcmp(cols[5], "Last");
      size_t next = SIZE_MAX;
      CHECK(femu_svc_forget_rules(3U, missing ? 3U : last ? 2U : 1U, declared, &next) ==
            (missing || declared ? 0U : last ? 1U : 2U));
      CHECK(next == (missing || declared ? 3U : 2U));
      rows++;
    }
    CHECK(rows && !ferror(table) && fclose(table) == 0);
  }
  /* `timestamp_problem`: the offset, the year before the first `-`, and the fraction digits. */
  static const struct {
    const char *ts;
    const char *problem;
  } kTs[] = {
      {"Z", NULL},
      {"", MF_TS_FORMAT},
      {"2000-01-01T00:00:00", MF_TS_FORMAT},
      {"+00:00", MF_TS_FORMAT},
      {"1+00:00", MF_TS_LIMITS},
      {"2000-01-01T00:00:00-01:00", NULL},
      {"2000-01-01T00:00:00+01:00", NULL},
      {"2000-01-01T00:00:00*01:00", MF_TS_FORMAT},
      {"2000-01-01T00:00:00+01-00", MF_TS_FORMAT},
      {"000Z", NULL},
      {"0000Z", MF_TS_LIMITS},
      {"+000-01-01T00:00:00Z", MF_TS_LIMITS},
      {"+001-01-01T00:00:00Z", NULL},
      {"+-01-01T00:00:00Z", NULL},
      {"-0001-01-01T00:00:00Z", NULL},
      {"0-01-01T00:00:00Z", MF_TS_LIMITS},
      {"0001-01-01T00:00:00Z", NULL},
      {"1000-01-01T00:00:00Z", NULL},
      {"0000-01-01T00:00:00Z", MF_TS_LIMITS},
      {"10000-01-01T00:00:00Z", MF_TS_LIMITS},
      {"2000-01-01T00:00:00.123456789Z", NULL},
      {"2000-01-01T00:00:00.1234567890Z", MF_TS_LIMITS},
      {"2000-01-01T00:00:00.123456789/Z", NULL},
      {"2000-01-01T00:00:00.123456789:Z", NULL},
      {"2000-01-01T00:00:00.12345678/9Z", NULL},
      {"2000-01-01T00:00:00.000000000+01:00", NULL},
      {"2000-01-01T00:00:00.0000000000+01:00", MF_TS_LIMITS},
  };
  for (size_t i = 0U; i < sizeof(kTs) / sizeof(kTs[0]); i++) mf_check_read_time(&e, kTs[i].ts, kTs[i].problem);

  /* Enum names in any case, the last name of each table included, and null / a number. A name of
   * another enum is refused. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" MF_NOPE_FILTER ","
               "{\"unaryFilter\":{\"op\":\"is_not_null\",\"field\":{\"fieldPath\":\"a\"}}},"
               "{\"unaryFilter\":{\"op\":\"Is_Nan\",\"field\":{\"fieldPath\":\"a\"}}},"
               "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"not_in\",\"value\":{\"nullValue\":\"null_value\"}}},"
               "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":\"Array_Contains_Any\",\"value\":{\"nullValue\":null}}},"
               "{\"compositeFilter\":{\"op\":\"or\",\"filters\":[]}},"
               "{\"compositeFilter\":{\"op\":7,\"filters\":[]}}]}}}}") == 400U);
  CHECK(mf_message_is(&e, "Invalid value at 'structured_query.where.composite_filter.filters[0].field_filter.op' "
                          "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\""));
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" MF_NOPE_FILTER ","
               "{\"unaryFilter\":{\"op\":\"DIRECTION_UNSPECIFIED\",\"field\":{\"fieldPath\":\"a\"}}},"
               "{\"compositeFilter\":{\"op\":\"IS_NAN\"}},"
               "{\"fieldFilter\":{\"op\":\"AND\",\"value\":{\"nullValue\":\"NULL_VALUEX\"}}}]}}}}") == 400U);
  CHECK(mf_message_is(
      &e,
      "Invalid value at 'structured_query.where.composite_filter.filters[0].field_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[1].unary_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter.Operator), \\\"DIRECTION_UNSPECIFIED\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[2].composite_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.CompositeFilter.Operator), \\\"IS_NAN\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[3].field_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"AND\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[3].field_filter.value.null_value' "
      "(type.googleapis.com/google.protobuf.NullValue), \\\"NULL_VALUEX\\\""));
  /* A name of the right length that differs only in its last character. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" MF_NOPE_FILTER ","
               "{\"unaryFilter\":{\"op\":\"is_nax\",\"field\":{\"fieldPath\":\"a\"}}}]}}}}") == 400U);
  CHECK(mf_message_is(
      &e,
      "Invalid value at 'structured_query.where.composite_filter.filters[0].field_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[1].unary_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.UnaryFilter.Operator), \\\"is_nax\\\""));

  /* Scalars: integers as numbers, integral doubles and decimal text; doubles as text. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" MF_NOPE_FILTER ","
               "{\"fieldFilter\":{\"value\":{\"integerValue\":\"+9\"}}},"
               "{\"fieldFilter\":{\"value\":{\"integerValue\":2.0}}},"
               "{\"fieldFilter\":{\"value\":{\"integerValue\":\"-9223372036854775808\"}}},"
               "{\"fieldFilter\":{\"value\":{\"doubleValue\":\"1e9\"}}},"
               "{\"fieldFilter\":{\"value\":{\"doubleValue\":\"-Infinity\"}}},"
               "{\"fieldFilter\":{\"value\":{\"booleanValue\":\"false\"}}}]}},"
               "\"offset\":\"0\",\"limit\":{\"value\":\"-2147483648\"}}}") == 400U);
  CHECK(mf_message_is(&e, "Invalid value at 'structured_query.where.composite_filter.filters[0].field_filter.op' "
                          "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\""));
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"where\":{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" MF_NOPE_FILTER ","
               "{\"fieldFilter\":{\"value\":{\"integerValue\":\"9223372036854775808\"}}},"
               "{\"fieldFilter\":{\"value\":{\"integerValue\":2.5}}},"
               "{\"fieldFilter\":{\"value\":{\"doubleValue\":\"1e999\"}}},"
               "{\"fieldFilter\":{\"value\":{\"doubleValue\":\"inf\"}}},"
               "{\"fieldFilter\":{\"value\":{\"booleanValue\":\"False\"}}}]}},"
               "\"offset\":\"2147483648\"}}") == 400U);
  CHECK(mf_message_is(
      &e,
      "Invalid value at 'structured_query.offset' (TYPE_INT32), \\\"2147483648\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[0].field_filter.op' "
      "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), \\\"NOPE\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[1].field_filter.value.integer_value' "
      "(TYPE_INT64), \\\"9223372036854775808\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[2].field_filter.value.integer_value' "
      "(TYPE_INT64), 2.5\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[3].field_filter.value.double_value' "
      "(TYPE_DOUBLE), \\\"1e999\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[4].field_filter.value.double_value' "
      "(TYPE_DOUBLE), \\\"inf\\\"\\n"
      "Invalid value at 'structured_query.where.composite_filter.filters[5].field_filter.value.boolean_value' "
      "(TYPE_BOOL), \\\"False\\\""));

  /* The echo bound: a JSON form of exactly 1024 bytes is whole; one more byte is cut to 1024 and
   * `...`; a cut never splits a UTF-8 character; a value echoed piece by piece (an array) is cut
   * inside the piece that crosses the bound. */
  {
    static const struct {
      size_t xs;
      const char *tail; /* after the quote and the x's */
      size_t want_x;
      const char *want_end;
    } kEcho[] = {
        {1022U, "", 1022U, "x\\\""},             /* "x..x" is 1024 bytes */
        {1023U, "", 1023U, "x..."},              /* 1025 bytes: cut after the 1023rd x */
        {1022U, "\xc3\xa9", 1022U, "x..."},          /* é would straddle the bound: dropped whole */
        {1021U, "\xc3\xa9", 1021U, "x\xc3\xa9..."},     /* é ends at the bound, the quote is cut */
        {1020U, "\xc3\xa9", 1020U, "x\xc3\xa9\\\""}, /* 1024 bytes with the closing quote */
    };
    for (size_t i = 0U; i < sizeof(kEcho) / sizeof(kEcho[0]); i++) {
      size_t cap = kEcho[i].xs + 512U;
      char *body = (char *)malloc(cap);
      CHECK(body != NULL);
      if (body == NULL) break;
      size_t n = (size_t)snprintf(body, cap, "{\"structuredQuery\":{\"where\":{\"fieldFilter\":{\"op\":\"");
      memset(body + n, 'x', kEcho[i].xs);
      n += kEcho[i].xs;
      (void)snprintf(body + n, cap - n, "%s\"}}}}", kEcho[i].tail);
      CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 400U);
      free(body);
      char *msg = (char *)malloc(4096U);
      CHECK(msg != NULL && mf_message(&e, msg, 4096U));
      if (msg == NULL) break;
      size_t ml = strlen(msg);
      size_t xs = 0U;
      for (size_t k = 0U; k < ml; k++) xs += msg[k] == 'x' ? 1U : 0U;
      size_t we = strlen(kEcho[i].want_end);
      if (xs != kEcho[i].want_x || ml < we || memcmp(msg + ml - we, kEcho[i].want_end, we) != 0) {
        fprintf(stderr, "  echo row %zu: %zu x, ends %s\n", i, xs, ml > 12U ? msg + ml - 12U : msg);
      }
      CHECK(xs == kEcho[i].want_x);
      CHECK(ml >= we && memcmp(msg + ml - we, kEcho[i].want_end, we) == 0);
      free(msg);
    }
    /* An array is echoed element by element: `[`, a 1021-byte string, `,` fill 1023 bytes, and the
     * next element has one byte of room. */
    char *body = (char *)malloc(2048U);
    CHECK(body != NULL);
    if (body != NULL) {
      size_t n = (size_t)snprintf(body, 2048U, "{\"structuredQuery\":{" MF_NOPE_WHERE ",\"offset\":[\"");
      memset(body + n, 'x', 1019U);
      n += 1019U;
      (void)snprintf(body + n, 2048U - n, "\",\"yz\"]}}");
      CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 400U);
      free(body);
      CHECK(mf_has(&e, "x\\\",\\\"...\""));
    }
  }

  mf_env_destroy(&e);
}

/* --- Rust's `{:?}` of a string, byte for byte (`unknown order direction {:?}`, `rest/json.rs`) --- */

/* The decoded `message` of the last response: `[{"error":{"message":...}}]`. */
static bool mf_error_message(mf_env_t *e, femu_slice_t *out) {
  femu_json_val_t root;
  if (femu_json_parse(e->rb, &e->arena, &root) != FEMU_JSON_OK) return false;
  const femu_json_val_t *err = &root;
  if (err->kind == FEMU_JSON_ARRAY) {
    if (err->u.array_val.count != 1U) return false;
    err = &err->u.array_val.items[0];
  }
  err = femu_json_object_get(err, femu_slice_from_cstr("error"));
  const femu_json_val_t *msg = err != NULL ? femu_json_object_get(err, femu_slice_from_cstr("message")) : NULL;
  if (msg == NULL || msg->kind != FEMU_JSON_STRING) return false;
  *out = msg->u.str_val;
  return true;
}

static FEMU_TEST_NOINLINE void test_mut_firestore_rust_debug_str(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* Rows printed by rustc 1.100.0 (`format!("unknown order direction {:?}", s)`): the short
   * escapes, controls, a combining mark inside a string, and for every 23rd range of escaped
   * code points the code points just outside it and its two ends. */
  static const struct {
    const char *json;
    const char *message;
  } kRows[] = {
      {"\"a\\u0009b\\u000dc\\u000ad\\u005ce\\u0022f'g\\u0000h\"", "unknown order direction \"a\\tb\\rc\\nd\\\\e\\\"f'g\\0h\""},
      {"\"\\u0001\\u000f\\u0010\\u001f ~\\u007f\"", "unknown order direction \"\\u{1}\\u{f}\\u{10}\\u{1f} ~\\u{7f}\""},
      {"\"x\\u0300a\\u0300\\u0085\\u00e9\\u65e5\\u672c\\ud83d\\ude00\"", "unknown order direction \"x\\u{300}a\\u{300}\\u{85}\303\251\346\227\245\346\234\254\360\237\230\200\""},
      {"\"\\u0001\\u0008\\u0009\\u064a\\u064b\\u065f\\u0660\\u0939\\u093a\\u093a\\u093b\\u0a0a\\u0a0b\\u0a0e\\u0a0f\\u0ad0\\u0ad1\\u0adf\\u0ae0\\u0b9c\\u0b9d\\u0b9d\\u0b9e\\u0c8c\\u0c8d\\u0c8d\\u0c8e\\u0d83\\u0d84\\u0d84\\u0d85\\u0ec6\\u0ec7\\u0ecf\\u0ed0\\u1084\\u1085\\u1086\\u1087\\u137c\\u137d\\u137f\\u1380\\u1884\\u1885\\u1886\\u1887\\u1a99\\u1a9a\\u1a9f\\u1aa0\\u1cf7\\u1cf8\\u1cf9\\u1cfa\\u218b\\u218c\\u218f\\u2190\\u2ef3\\u2ef4\\u2eff\\u2f00\"", "unknown order direction \"\\u{1}\\u{8}\\t\331\212\\u{64b}\\u{65f}\331\240\340\244\271\\u{93a}\\u{93a}\340\244\273\340\250\212\\u{a0b}\\u{a0e}\340\250\217\340\253\220\\u{ad1}\\u{adf}\340\253\240\340\256\234\\u{b9d}\\u{b9d}\340\256\236\340\262\214\\u{c8d}\\u{c8d}\340\262\216\340\266\203\\u{d84}\\u{d84}\340\266\205\340\273\206\\u{ec7}\\u{ecf}\340\273\220\341\202\204\\u{1085}\\u{1086}\341\202\207\341\215\274\\u{137d}\\u{137f}\341\216\200\341\242\204\\u{1885}\\u{1886}\341\242\207\341\252\231\\u{1a9a}\\u{1a9f}\341\252\240\341\263\267\\u{1cf8}\\u{1cf9}\341\263\272\342\206\213\\u{218c}\\u{218f}\342\206\220\342\273\263\\u{2ef4}\\u{2eff}\342\274\200\""},
      {"\"\\ua805\\ua806\\ua806\\ua807\\uaa34\\uaa35\\uaa3f\\uaa40\\uabf9\\uabfa\\uabff\\uac00\\uff9f\\uffa0\\uffa0\\uffa1\\ud800\\uded0\\ud800\\uded1\\ud800\\udee0\\ud800\\udee1\\ud801\\udf36\\ud801\\udf37\\ud801\\udf3f\\ud801\\udf40\\ud802\\ude17\\ud802\\ude18\\ud802\\ude18\\ud802\\ude19\\ud803\\udead\\ud803\\udeae\\ud803\\udeaf\\ud803\\udeb0\\ud804\\udcf9\\ud804\\udcfa\\ud804\\udd02\\ud804\\udd03\\ud804\\udee2\\ud804\\udee3\\ud804\\udeef\\ud804\\udef0\\ud804\\udfcd\\ud804\\udfce\\ud804\\udfd0\\ud804\\udfd1\\ud805\\ude32\\ud805\\ude33\\ud805\\ude3a\\ud805\\ude3b\\ud806\\udd13\\ud806\\udd14\\ud806\\udd14\\ud806\\udd15\\ud806\\udf61\\ud806\\udf62\\ud806\\udf64\\ud806\\udf65\\ud807\\udd96\\ud807\\udd97\\ud807\\udd97\\ud807\\udd98\\ud818\\udd2c\\ud818\\udd2d\\ud818\\udd2f\\ud818\\udd30\"", "unknown order direction \"\352\240\205\\u{a806}\\u{a806}\352\240\207\352\250\264\\u{aa35}\\u{aa3f}\352\251\200\352\257\271\\u{abfa}\\u{abff}\352\260\200\357\276\237\\u{ffa0}\\u{ffa0}\357\276\241\360\220\213\220\\u{102d1}\\u{102e0}\360\220\213\241\360\220\234\266\\u{10737}\\u{1073f}\360\220\235\200\360\220\250\227\\u{10a18}\\u{10a18}\360\220\250\231\360\220\272\255\\u{10eae}\\u{10eaf}\360\220\272\260\360\221\203\271\\u{110fa}\\u{11102}\360\221\204\203\360\221\213\242\\u{112e3}\\u{112ef}\360\221\213\260\360\221\217\215\\u{113ce}\\u{113d0}\360\221\217\221\360\221\230\262\\u{11633}\\u{1163a}\360\221\230\273\360\221\244\223\\u{11914}\\u{11914}\360\221\244\225\360\221\255\241\\u{11b62}\\u{11b64}\360\221\255\245\360\221\266\226\\u{11d97}\\u{11d97}\360\221\266\230\360\226\204\254\\u{1612d}\\u{1612f}\360\226\204\260\""},
      {"\"\\ud81b\\udff6\\ud81b\\udff7\\ud81b\\udfff\\ud81c\\udc00\\ud833\\uded0\\ud833\\uded1\\ud833\\uded1\\ud833\\uded2\\ud835\\udca6\\ud835\\udca7\\ud835\\udca8\\ud835\\udca9\\ud837\\udf96\\ud837\\udf97\\ud837\\udfcc\\ud837\\udfcd\\ud839\\udfeb\\ud839\\udfec\\ud839\\udfec\\ud839\\udfed\\ud83b\\ude4b\\ud83b\\ude4c\\ud83b\\ude4c\\ud83b\\ude4d\\ud83c\\udc93\\ud83c\\udc94\\ud83c\\udc9f\\ud83c\\udca0\\ud83e\\udcd8\\ud83e\\udcd9\\ud83e\\udcff\\ud83e\\udd00\\ud8bf\\udc3f\\ud8bf\\udc40\\udbff\\udfff\"", "unknown order direction \"\360\226\277\266\\u{16ff7}\\u{16fff}\360\227\200\200\360\234\273\220\\u{1ced1}\\u{1ced1}\360\234\273\222\360\235\222\246\\u{1d4a7}\\u{1d4a8}\360\235\222\251\360\235\276\226\\u{1df97}\\u{1dfcc}\360\235\277\215\360\236\237\253\\u{1e7ec}\\u{1e7ec}\360\236\237\255\360\236\271\213\\u{1ee4c}\\u{1ee4c}\360\236\271\215\360\237\202\223\\u{1f094}\\u{1f09f}\360\237\202\240\360\237\243\230\\u{1f8d9}\\u{1f8ff}\360\237\244\200\360\277\260\277\\u{3fc40}\\u{10ffff}\""},
  };
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
    size_t cap = strlen(kRows[i].json) + 256U;
    char *query = (char *)malloc(cap);
    CHECK(query != NULL);
    if (query == NULL) break;
    (void)snprintf(query, cap, "{\"orderBy\":[{\"field\":{\"fieldPath\":\"a\"},\"direction\":%s}]}", kRows[i].json);
    CHECK(fsc_query(&e.svc, &e.arena, e.now, query, &e.rb) == 400U);
    free(query);
    femu_slice_t msg;
    bool same = mf_error_message(&e, &msg) && fsc_is(msg, kRows[i].message);
    if (!same) fprintf(stderr, "  row %zu: %.*s\n", i, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(same);
  }
  mf_env_destroy(&e);
}

/* --- Field paths (`field_path.rs` FieldPath::parse / canonical) --- */

/* Percent-encodes every byte of `s` but ASCII letters and digits into `out`. */
static void mf_pct(const char *s, size_t len, char *out, size_t cap) {
  static const char kHex[] = "0123456789ABCDEF";
  size_t o = 0U;
  for (size_t i = 0U; i < len && o + 4U < cap; i++) {
    uint8_t c = (uint8_t)s[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
      out[o++] = (char)c;
    } else {
      out[o++] = '%';
      out[o++] = kHex[c >> 4];
      out[o++] = kHex[c & 0xFU];
    }
  }
  out[o] = '\0';
}

/* GET of an existing document with `mask.fieldPaths=<fp>`: 200 for a path the reference parses. */
static uint16_t mf_mask_get(mf_env_t *e, const char *fp, size_t len) {
  size_t cap = 3U * len + 64U;
  char *q = (char *)malloc(cap);
  CHECK(q != NULL);
  if (q == NULL) return 0U;
  memcpy(q, "mask.fieldPaths=", 16U);
  mf_pct(fp, len, q + 16U, cap - 16U);
  uint16_t st = mf_req(e, "GET", FSC_DOCS "/fp/a", q, "");
  free(q);
  return st;
}

static FEMU_TEST_NOINLINE void test_mut_firestore_field_paths(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/fp/a", "", "{\"fields\":{\"a\":{\"integerValue\":\"1\"}}}") == 200U);

  static const char *const kValid[] = {
      "a", "z", "A", "Z", "_", "a0", "a9", "aZ", "Za", "a_b", "__name__", "`__name__`", "a.b", "a.b.c", "`x`.y",
      "x.`y`", "`a b`", "` `", "`~`", "`0`", "`9a`", "`a-b`", "`a\\`b`", "`a\\\\b`", "`\\``", "`\xc3\xa9`",
      "`\xc2\xa0`", "`\xc2\xa1x`", "`__x_`", "`_x__`", "`___`", "a.__name__",
  };
  for (size_t i = 0U; i < sizeof(kValid) / sizeof(kValid[0]); i++) {
    uint16_t st = mf_mask_get(&e, kValid[i], strlen(kValid[i]));
    if (st != 200U) fprintf(stderr, "  valid field path refused: %s\n", kValid[i]);
    CHECK(st == 200U);
  }
  static const char *const kInvalid[] = {
      "0a", "9", "a-b", "a.", ".a", "a..b", "`a", "`a`b", "a`b`", "`a\\b`", "`a\\`", "`\\", "@", "[", "{", "`",
      "a@", "a[", "a{", "a/", "a:", "a`", "``", "a.``", "__x__", "`__x__`", "a.__x__", "____", "`a\x01`", "`a\x1f`",
      "`a\x7f`", "`\xc2\x80`", "`\xc2\x85`", "`\xc2\x9f`", "`a`.", "`a`x", "a b", "a\xc3\xa9",
  };
  for (size_t i = 0U; i < sizeof(kInvalid) / sizeof(kInvalid[0]); i++) {
    uint16_t st = mf_mask_get(&e, kInvalid[i], strlen(kInvalid[i]));
    if (st != 400U) fprintf(stderr, "  invalid field path taken: %s\n", kInvalid[i]);
    CHECK(st == 400U);
  }
  /* A space in a quoted segment is no control character. */
  CHECK(mf_mask_get(&e, "` a`", 4U) == 200U);

  /* The REST mask admits up to 1,499 decoded bytes. Dots count; backticks and escape overhead do not. */
  {
    char *fp = (char *)malloc(1600U);
    CHECK(fp != NULL);
    if (fp != NULL) {
      memset(fp, 'a', 1501U);
      CHECK(mf_mask_get(&e, fp, 1499U) == 200U);
      CHECK(mf_mask_get(&e, fp, 1500U) == 400U);
      CHECK(mf_mask_get(&e, fp, 1501U) == 400U);
      /* A quoted segment with one escaped backslash. */
      fp[0] = '`';
      memset(fp + 1, 'a', 1498U);
      memcpy(fp + 1499U, "\\\\`", 3U);
      CHECK(mf_mask_get(&e, fp, 1502U) == 200U);
      memcpy(fp + 1499U, "a\\\\`", 4U);
      CHECK(mf_mask_get(&e, fp, 1503U) == 400U);
      /* A separator contributes one decoded byte. */
      memset(fp, 'a', 749U);
      fp[749] = '.';
      memset(fp + 750U, 'b', 751U);
      CHECK(mf_mask_get(&e, fp, 1499U) == 200U);
      CHECK(mf_mask_get(&e, fp, 1500U) == 400U);
      CHECK(mf_mask_get(&e, fp, 1501U) == 400U);
      /* The backticks around a segment contribute no decoded bytes. */
      fp[0] = '`';
      memset(fp + 1, 'a', 749U);
      memcpy(fp + 750U, "`.", 2U);
      memset(fp + 752U, 'b', 751U);
      CHECK(mf_mask_get(&e, fp, 1501U) == 200U);
      CHECK(mf_mask_get(&e, fp, 1502U) == 400U);
      CHECK(mf_mask_get(&e, fp, 1503U) == 400U);
      free(fp);
    }
  }

  /* The canonical form `request.query.orderBy` keys: simple segments plain, any other quoted with
   * `` ` `` and `\` escaped (the rules literal escapes the backslash once more). */
  static const struct {
    const char *path;  /* as the query names it */
    const char *rules; /* the canonical form, as a rules string literal */
  } kCanon[] = {
      {"a", "a"},           {"z", "z"},           {"A", "A"},           {"Z", "Z"},           {"_", "_"},
      {"a0", "a0"},         {"a9", "a9"},         {"`a`", "a"},         {"`0`", "`0`"},       {"`9`", "`9`"},
      {"`0a`", "`0a`"},     {"`@`", "`@`"},       {"`[`", "`[`"},       {"`{`", "`{`"},       {"`/`", "`/`"},
      {"`:`", "`:`"},       {"`a/`", "`a/`"},     {"`a:`", "`a:`"},     {"`\\``", "`\\\\``"}, {"`a b`", "`a b`"},
      {"`a\\\\b`", "`a\\\\\\\\b`"}, {"a.b", "a.b"}, {"`x`.y", "x.y"}, {"x.`y-z`.w", "x.`y-z`.w"},
      {"`a.b`", "`a.b`"},
  };
  {
    size_t cap = 65536U;
    char *rules = (char *)malloc(cap);
    CHECK(rules != NULL);
    if (rules == NULL) {
      mf_env_destroy(&e);
      return;
    }
    size_t n = (size_t)snprintf(rules, cap,
                                "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { ");
    for (size_t i = 0U; i < sizeof(kCanon) / sizeof(kCanon[0]); i++) {
      n += (size_t)snprintf(rules + n, cap - n,
                            "match /cp%zu/{id} { allow list: if request.query.orderBy.keys() == ['%s']; } ", i,
                            kCanon[i].rules);
    }
    (void)snprintf(rules + n, cap - n, "} }");
    CHECK(femu_services_set_rules(&e.svc, femu_slice_from_cstr(rules), NULL, NULL) == FEMU_CEL_OK);
    free(rules);
    for (size_t i = 0U; i < sizeof(kCanon) / sizeof(kCanon[0]); i++) {
      char body[512];
      char jpath[128];
      size_t o = 0U;
      for (const char *p = kCanon[i].path; *p != '\0' && o + 2U < sizeof(jpath); p++) {
        if (*p == '\\' || *p == '"') jpath[o++] = '\\';
        jpath[o++] = *p;
      }
      jpath[o] = '\0';
      (void)snprintf(body, sizeof(body),
                     "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"cp%zu\"}],"
                     "\"orderBy\":[{\"field\":{\"fieldPath\":\"%s\"},\"direction\":\"ASCENDING\"}]}}",
                     i, jpath);
      uint16_t st = fsc_req(&e.svc, &e.arena, e.now, "POST", FSC_DOCS ":runQuery", "", NULL, body, &e.rb);
      if (st != 200U) fprintf(stderr, "  canonical row %zu (%s): %u %.*s\n", i, kCanon[i].path, (unsigned)st,
                              (int)e.rb.len, (const char *)e.rb.ptr);
      CHECK(st == 200U);
      /* Another collection's rule (another key) refuses it. */
      (void)snprintf(body, sizeof(body),
                     "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"cp%zu\"}],"
                     "\"orderBy\":[{\"field\":{\"fieldPath\":\"%s\"},\"direction\":\"ASCENDING\"}]}}",
                     (i + 1U) % (sizeof(kCanon) / sizeof(kCanon[0])), jpath);
      st = fsc_req(&e.svc, &e.arena, e.now, "POST", FSC_DOCS ":runQuery", "", NULL, body, &e.rb);
      if (st != 403U) fprintf(stderr, "  canonical row %zu crossed: %u\n", i, (unsigned)st);
      CHECK(st == 403U);
    }
  }
  mf_env_destroy(&e);
}

/* --- ListDocuments `orderBy` (`local.rs` list_order_by): `str::trim` / `split_whitespace` --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_list_order_by(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lo/a", "", "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lo/b", "", "{\"fields\":{\"n\":{\"integerValue\":\"2\"}}}") == 200U);
  /* Every Unicode `White_Space` character separates words, and only those. */
  static const char *const kSpaces[] = {
      "%20", "%09", "%0A", "%0B", "%0C", "%0D", "%C2%85", "%C2%A0", "%E1%9A%80", "%E2%80%80", "%E2%80%8A",
      "%E2%80%A8", "%E2%80%A9", "%E2%80%AF", "%E2%81%9F", "%E3%80%80", "%20%E3%80%80%09",
  };
  for (size_t i = 0U; i < sizeof(kSpaces) / sizeof(kSpaces[0]); i++) {
    char q[128];
    (void)snprintf(q, sizeof(q), "orderBy=%sn%sDesc%s", kSpaces[i], kSpaces[i], kSpaces[i]);
    uint16_t st = mf_req(&e, "GET", FSC_DOCS "/lo", q, "");
    bool desc = st == 200U && fsc_has(e.rb, "/lo/b\"") && fsc_has(e.rb, "/lo/a\"");
    if (desc) {
      const char *body = (const char *)e.rb.ptr;
      const char *pb = NULL, *pa = NULL;
      for (size_t k = 0U; k + 6U <= e.rb.len; k++) {
        if (pb == NULL && memcmp(body + k, "/lo/b\"", 6U) == 0) pb = body + k;
        if (pa == NULL && memcmp(body + k, "/lo/a\"", 6U) == 0) pa = body + k;
      }
      desc = pb != NULL && pa != NULL && pb < pa;
    }
    if (!desc) fprintf(stderr, "  space %s: %u %.*s\n", kSpaces[i], (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(desc);
  }
  /* Characters next to the white space ranges are part of a word: the clause is refused. */
  static const char *const kWords[] = {"%08", "%0E", "%1F", "%21", "%C2%84", "%C2%86", "%C2%9F", "%C2%A1",
                                       "%E1%9A%81", "%E2%80%8B", "%E2%80%A7", "%E2%80%AA", "%E2%80%AE",
                                       "%E2%80%B0", "%E2%81%9E", "%E2%81%A0", "%E3%80%81", "%E2%80%7F"};
  for (size_t i = 0U; i < sizeof(kWords) / sizeof(kWords[0]); i++) {
    char q[128];
    (void)snprintf(q, sizeof(q), "orderBy=n%sdesc", kWords[i]);
    uint16_t st = mf_req(&e, "GET", FSC_DOCS "/lo", q, "");
    if (st != 400U) fprintf(stderr, "  word %s: %u\n", kWords[i], (unsigned)st);
    CHECK(st == 400U);
  }
  /* Blank text is no order; a blank clause, a third word or another direction is refused. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=%20%C2%A0%09", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n,", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=,n", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20asc%20x", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20up", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20ASC,__name__%20DESC", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20desc", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20descx", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20des", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20desx", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20asd", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20DESC", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20aSc", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20as@", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20as%5B", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lo", "orderBy=n%20@sc", "") == 400U);
  mf_env_destroy(&e);
}

/* --- ListDocuments page tokens and page sizes --- */

/* The base64url-decoded `nextPageToken` of the last response, into `raw`. */
static bool mf_next_token_raw(mf_env_t *e, femu_slice_t *raw) {
  char tok[32768];
  if (!fsc_json_str(e->rb, "nextPageToken", tok, sizeof(tok))) return false;
  return femu_base64url_decode(femu_slice_from_cstr(tok), &e->arena, raw) == FEMU_CRYPTO_OK;
}

/* GET of collection `pt` with `extra` query members and `pageToken` = base64url(raw). */
static uint16_t mf_list_with_raw_token(mf_env_t *e, const char *extra, const uint8_t *raw, size_t raw_len) {
  femu_slice_t b64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(raw, raw_len), &e->arena, &b64) == FEMU_CRYPTO_OK);
  size_t cap = b64.len + strlen(extra) + 32U;
  char *q = (char *)malloc(cap);
  CHECK(q != NULL);
  if (q == NULL) return 0U;
  (void)snprintf(q, cap, "%s%spageToken=%.*s", extra, extra[0] != '\0' ? "&" : "", (int)b64.len,
                 (const char *)b64.ptr);
  uint16_t st = mf_req(e, "GET", FSC_DOCS "/pt", q, "");
  free(q);
  return st;
}

/* Appends a protobuf varint. */
static size_t mf_varint(uint8_t *out, size_t v) {
  size_t n = 0U;
  while (v >= 0x80U) {
    out[n++] = (uint8_t)(v | 0x80U);
    v >>= 7;
  }
  out[n++] = (uint8_t)v;
  return n;
}

static FEMU_TEST_NOINLINE void test_mut_firestore_page_tokens(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/pt/a", "", "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/pt/b", "", "{\"fields\":{\"n\":{\"integerValue\":\"2\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/pt/c", "", "{\"fields\":{\"n\":{\"integerValue\":\"3\"}}}") == 200U);

  /* An unordered listing's token: `<identity hex>\n<name>`. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=1", "") == 200U);
  femu_slice_t raw;
  CHECK(mf_next_token_raw(&e, &raw));
  CHECK(raw.len == 17U + strlen(FSC_NAME "/pt/a") && raw.ptr[16] == '\n');
  CHECK(memcmp(raw.ptr + 17U, FSC_NAME "/pt/a", raw.len - 17U) == 0);
  uint8_t *buf = (uint8_t *)malloc(20000U);
  CHECK(buf != NULL);
  if (buf == NULL) {
    mf_env_destroy(&e);
    return;
  }
  memcpy(buf, raw.ptr, 17U);
  /* The token as issued resumes after `a`. */
  memcpy(buf + 17U, FSC_NAME "/pt/a", strlen(FSC_NAME "/pt/a"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a")) == 200U);
  CHECK(mf_has(&e, "/pt/b\"") && !fsc_has(e.rb, "/pt/a\""));
  /* A name with a space resumes after it; a control character in it is refused. */
  memcpy(buf + 17U, FSC_NAME "/pt/a b", strlen(FSC_NAME "/pt/a b"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a b")) == 200U);
  CHECK(mf_has(&e, "/pt/b\""));
  buf[17U + strlen(FSC_NAME "/pt/a")] = 0x1FU;
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a b")) == 400U);
  buf[17U + strlen(FSC_NAME "/pt/a")] = 0x7FU;
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a b")) == 400U);
  /* No name, or a name not directly in the collection. */
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U) == 400U);
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 16U) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pt/", strlen(FSC_NAME "/pt/"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/")) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pt", strlen(FSC_NAME "/pt"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt")) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pt/a/b", strlen(FSC_NAME "/pt/a/b"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a/b")) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pt/a/", strlen(FSC_NAME "/pt/a/"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt/a/")) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pt//", strlen(FSC_NAME "/pt//"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pt//")) == 400U);
  memcpy(buf + 17U, FSC_NAME "/pu/a", strlen(FSC_NAME "/pu/a"));
  CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + strlen(FSC_NAME "/pu/a")) == 400U);
  /* An unordered listing takes no order values. */
  {
    size_t n = 17U;
    memcpy(buf + n, FSC_NAME "/pt/a\nAA", strlen(FSC_NAME "/pt/a\nAA"));
    n += strlen(FSC_NAME "/pt/a\nAA");
    CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, n) == 400U);
  }
  /* The longest token is 16384 characters (12288 bytes before base64url). */
  {
    size_t name_len = 12288U - 17U;
    size_t pfx = strlen(FSC_NAME "/pt/");
    memcpy(buf + 17U, FSC_NAME "/pt/", pfx);
    memset(buf + 17U + pfx, 'z', name_len - pfx);
    CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 17U + name_len) == 200U);
    CHECK(fsc_count(e.rb, "\"name\":") == 0U);
    buf[17U + name_len] = 'z';
    CHECK(mf_list_with_raw_token(&e, "pageSize=1", buf, 18U + name_len) == 400U);
  }

  /* An ordered listing's token carries the order values: `n`, then the name. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=1&orderBy=n", "") == 200U);
  CHECK(mf_next_token_raw(&e, &raw));
  {
    size_t nl = 0U;
    for (size_t i = 17U; i < raw.len; i++) nl += raw.ptr[i] == '\n' ? 1U : 0U;
    CHECK(nl == 1U);
  }
  /* Ordered by `__name__` only: one value, the name. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=1&orderBy=__name__", "") == 200U);
  CHECK(mf_next_token_raw(&e, &raw));
  {
    size_t nl = 0U;
    for (size_t i = 17U; i < raw.len; i++) nl += raw.ptr[i] == '\n' ? 1U : 0U;
    CHECK(nl == 1U);
    memcpy(buf, raw.ptr, raw.len);
    CHECK(mf_list_with_raw_token(&e, "pageSize=1&orderBy=__name__", buf, raw.len) == 200U);
    CHECK(mf_has(&e, "/pt/b\"") && !fsc_has(e.rb, "/pt/a\""));
  }

  /* Order values of exactly 1536 bytes are carried and read back; 1537 are not issued and refused. */
  {
    static const char kName[] = FSC_NAME "/pt/a";
    size_t name_len = strlen(kName);
    for (int over = 0; over <= 1; over++) {
      /* cursor = values{string_value S} values{reference_value name} */
      uint8_t cur[2048];
      uint8_t v2[256];
      size_t v2n = 0U;
      v2[v2n++] = 0x2AU;
      v2n += mf_varint(v2 + v2n, name_len);
      memcpy(v2 + v2n, kName, name_len);
      v2n += name_len;
      size_t want = 1536U + (size_t)over;
      /* fixed part: 0x0A len(v1) v1 0x0A len(v2) v2, v1 = 0x8A 0x01 len(S) S */
      size_t s_len = want - (1U + 2U + 2U + 2U) - (1U + 1U + v2n);
      size_t c = 0U;
      cur[c++] = 0x0AU;
      c += mf_varint(cur + c, 2U + 2U + s_len);
      cur[c++] = 0x8AU;
      cur[c++] = 0x01U;
      c += mf_varint(cur + c, s_len);
      memset(cur + c, 's', s_len);
      c += s_len;
      cur[c++] = 0x0AU;
      c += mf_varint(cur + c, v2n);
      memcpy(cur + c, v2, v2n);
      c += v2n;
      CHECK(c == want);
      femu_slice_t cb64;
      CHECK(femu_base64url_encode(femu_slice_from_bytes(cur, c), &e.arena, &cb64) == FEMU_CRYPTO_OK);
      memcpy(buf, raw.ptr, 17U);
      size_t n = 17U;
      memcpy(buf + n, kName, name_len);
      n += name_len;
      buf[n++] = '\n';
      memcpy(buf + n, cb64.ptr, cb64.len);
      n += cb64.len;
      /* The identity of `orderBy=n` is another: take it from that listing's token. */
      CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=1&orderBy=n", "") == 200U);
      femu_slice_t ordered;
      CHECK(mf_next_token_raw(&e, &ordered));
      memcpy(buf, ordered.ptr, 17U);
      uint16_t st = mf_list_with_raw_token(&e, "pageSize=1&orderBy=n", buf, n);
      if (st != (over ? 400U : 200U)) fprintf(stderr, "  cursor %zu: %u %.*s\n", want, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
      CHECK(st == (over ? 400U : 200U));
    }
    /* A cursor with no value (only an unknown member) is refused. */
    uint8_t empty[2] = {0x10U, 0x00U};
    femu_slice_t cb64;
    CHECK(femu_base64url_encode(femu_slice_from_bytes(empty, 2U), &e.arena, &cb64) == FEMU_CRYPTO_OK);
    CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=1&orderBy=n", "") == 200U);
    femu_slice_t ordered;
    CHECK(mf_next_token_raw(&e, &ordered));
    size_t n = 17U;
    memcpy(buf, ordered.ptr, 17U);
    memcpy(buf + n, kName, name_len);
    n += name_len;
    buf[n++] = '\n';
    memcpy(buf + n, cb64.ptr, cb64.len);
    n += cb64.len;
    CHECK(mf_list_with_raw_token(&e, "pageSize=1&orderBy=n", buf, n) == 400U);
  }

  /* A value that makes the order values longer than 1536 bytes: the token carries the name only. */
  {
    char *body = (char *)malloc(4096U);
    CHECK(body != NULL);
    /* `t` sorts after the long string, so `s` ends the first page of four. */
    CHECK(mf_req(&e, "PATCH", FSC_DOCS "/pt/t", "", "{\"fields\":{\"n\":{\"stringValue\":\"t\"}}}") == 200U);
    if (body != NULL) {
      for (int over = 0; over <= 1; over++) {
        /* values{string_value S} values{reference_value .../pt/s} */
        size_t name_len = strlen(FSC_NAME "/pt/s");
        size_t v2n = 1U + 1U + name_len;
        size_t s_len = 1536U + (size_t)over - (1U + 2U + 2U + 2U) - (1U + 1U + v2n);
        size_t n = (size_t)snprintf(body, 4096U, "{\"fields\":{\"n\":{\"stringValue\":\"");
        memset(body + n, 's', s_len);
        n += s_len;
        (void)snprintf(body + n, 4096U - n, "\"}}}");
        CHECK(mf_req(&e, "PATCH", FSC_DOCS "/pt/s", "", body) == 200U);
        CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=4&orderBy=n", "") == 200U);
        CHECK(mf_next_token_raw(&e, &raw));
        size_t nl = 0U;
        for (size_t i = 17U; i < raw.len; i++) nl += raw.ptr[i] == '\n' ? 1U : 0U;
        CHECK(nl == (over ? 0U : 1U));
        CHECK(mf_req(&e, "DELETE", FSC_DOCS "/pt/s", "", "") == 200U);
      }
      free(body);
    }
  }
  free(buf);

  /* pageSize: up to INT32_MAX, capped at 300; more is refused; 0 is the default of 100. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=2147483647", "") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=2147483648", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/pt", "pageSize=-1", "") == 400U);
  for (int i = 0; i < 301; i++) {
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/ps/d%03d", i);
    CHECK(mf_req(&e, "PATCH", path, "", "{\"fields\":{}}") == 200U);
  }
  CHECK(mf_req(&e, "GET", FSC_DOCS "/ps", "pageSize=301", "") == 200U);
  CHECK(fsc_count(e.rb, "\"name\":") == 300U && fsc_has(e.rb, "\"nextPageToken\":"));
  CHECK(mf_req(&e, "GET", FSC_DOCS "/ps", "pageSize=300", "") == 200U);
  CHECK(fsc_count(e.rb, "\"name\":") == 300U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/ps", "pageSize=299", "") == 200U);
  CHECK(fsc_count(e.rb, "\"name\":") == 299U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/ps", "", "") == 200U);
  CHECK(fsc_count(e.rb, "\"name\":") == 100U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/ps", "pageSize=0", "") == 200U);
  CHECK(fsc_count(e.rb, "\"name\":") == 100U);
  mf_env_destroy(&e);
}

/* --- `request.query` of a list (`rules.rs` query_value): the orderBy map and the parent path --- */

#define MF_RULES_RQ                                                                                              \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents { "                          \
  "match /o3/{id} { allow list: if request.query.orderBy.keys() == ['a', 'b', 'c'] && "                        \
  "request.query.orderBy['a'] == 'ASC' && request.query.orderBy['b'] == 'DESC' && "                            \
  "request.query.orderBy['c'] == 'ASC'; } "                                                                    \
  "match /o1/{id} { allow list: if request.query.orderBy.keys() == ['n'] && request.query.orderBy['n'] == 'DESC'; } " \
  "match /t/{t}/m/{m}/s/{id} { allow list: if request.query.parent == /databases/$(db)/documents/t/$(t)/m/$(m); } " \
  "match /x/{x}/s/{id} { allow list: if request.query.parent == /databases/$(db)/documents/x/$(x); } "          \
  "} }"

static uint16_t mf_rq_run(mf_env_t *e, const char *parent, const char *sq) {
  char path[256];
  char body[1024];
  (void)snprintf(path, sizeof(path), FSC_DOCS "%s:runQuery", parent);
  (void)snprintf(body, sizeof(body), "{\"structuredQuery\":%s}", sq);
  return fsc_req(&e->svc, &e->arena, e->now, "POST", path, "", NULL, body, &e->rb);
}

#define MF_ORD(f, d) "{\"field\":{\"fieldPath\":\"" f "\"},\"direction\":\"" d "\"}"

static FEMU_TEST_NOINLINE void test_mut_firestore_request_query(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(femu_services_set_rules(&e.svc, femu_slice_from_cstr(MF_RULES_RQ), NULL, NULL) == FEMU_CEL_OK);
  /* Keys sorted whatever order the clauses come in; a repeated field keeps its last direction. */
  static const char *const kAllowed[] = {
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("a", "ASCENDING") "," MF_ORD("b", "DESCENDING") ","
      MF_ORD("c", "ASCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("c", "ASCENDING") "," MF_ORD("b", "DESCENDING") ","
      MF_ORD("a", "ASCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("b", "DESCENDING") "," MF_ORD("c", "ASCENDING") ","
      MF_ORD("a", "ASCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("c", "ASCENDING") "," MF_ORD("a", "ASCENDING") ","
      MF_ORD("b", "DESCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("b", "ASCENDING") "," MF_ORD("a", "ASCENDING") ","
      MF_ORD("c", "ASCENDING") "," MF_ORD("b", "DESCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o1\"}],\"orderBy\":[" MF_ORD("n", "ASCENDING") "," MF_ORD("n", "DESCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o1\"}],\"orderBy\":[" MF_ORD("n", "DESCENDING") "]}",
  };
  for (size_t i = 0U; i < sizeof(kAllowed) / sizeof(kAllowed[0]); i++) {
    uint16_t st = mf_rq_run(&e, "", kAllowed[i]);
    if (st != 200U) fprintf(stderr, "  request.query row %zu: %u %.*s\n", i, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 200U);
  }
  static const char *const kRefused[] = {
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("a", "ASCENDING") "," MF_ORD("b", "DESCENDING") ","
      MF_ORD("c", "ASCENDING") "," MF_ORD("b", "ASCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o3\"}],\"orderBy\":[" MF_ORD("a", "ASCENDING") "," MF_ORD("b", "DESCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o1\"}],\"orderBy\":[" MF_ORD("n", "DESCENDING") "," MF_ORD("n", "ASCENDING") "]}",
      "{\"from\":[{\"collectionId\":\"o1\"}],\"orderBy\":[" MF_ORD("n", "DESCENDING") "," MF_ORD("m", "DESCENDING") "]}",
  };
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    uint16_t st = mf_rq_run(&e, "", kRefused[i]);
    if (st != 403U) fprintf(stderr, "  request.query refused row %zu: %u\n", i, (unsigned)st);
    CHECK(st == 403U);
  }
  /* The parent path, segment by segment, one-character ids included. */
  CHECK(mf_rq_run(&e, "/t/a/m/b", "{\"from\":[{\"collectionId\":\"s\"}]}") == 200U);
  CHECK(mf_rq_run(&e, "/t/ab/m/cd", "{\"from\":[{\"collectionId\":\"s\"}]}") == 200U);
  CHECK(mf_rq_run(&e, "/x/q", "{\"from\":[{\"collectionId\":\"s\"}]}") == 200U);
  CHECK(mf_rq_run(&e, "/x/qr", "{\"from\":[{\"collectionId\":\"s\"}]}") == 200U);
  mf_env_destroy(&e);
}

/* --- Auto ids and the shortest double text --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_auto_id_and_doubles(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* Five auto ids: 20 characters of [A-Za-z0-9] each, and between them more than the eight
   * letters a byte of 248 or more would give (8/62 per character: never all 100 by chance). */
  bool beyond_h = false;
  for (int k = 0; k < 5; k++) {
    CHECK(mf_req(&e, "POST", FSC_DOCS "/gen", "", "{\"fields\":{}}") == 200U);
    static const char kPfx[] = "\"name\":\"" FSC_NAME "/gen/";
    size_t at = 0U;
    bool found = false;
    for (; at + sizeof(kPfx) - 1U <= e.rb.len; at++) {
      if (memcmp(e.rb.ptr + at, kPfx, sizeof(kPfx) - 1U) == 0) {
        found = true;
        break;
      }
    }
    CHECK(found);
    at += sizeof(kPfx) - 1U;
    size_t idl = 0U;
    while (at + idl < e.rb.len && e.rb.ptr[at + idl] != '"') {
      uint8_t c = e.rb.ptr[at + idl];
      CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'));
      if (!(c >= 'A' && c <= 'H')) beyond_h = true;
      idl++;
    }
    CHECK(idl == 20U);
  }
  CHECK(beyond_h);

  /* A double the transcoder echoes: plain up to 16 integer digits, with a fraction too. */
  static const struct {
    const char *num;
    const char *echo;
  } kEcho[] = {
      {"1234567890123456.8", "1234567890123456.8"},
      {"123456789012345.6", "123456789012345.6"},
      {"12345678901234567.0", "1.2345678901234568e+16"},
      {"0.5", "0.5"},
      {"-0.0001", "-0.0001"},
      {"100.0", "100.0"},
      {"1.0", "1.0"},
  };
  for (size_t i = 0U; i < sizeof(kEcho) / sizeof(kEcho[0]); i++) {
    char body[512];
    char want[512];
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":%s}}}}",
                   kEcho[i].num);
    (void)snprintf(want, sizeof(want),
                   "Invalid value at 'structured_query.where.field_filter.op' "
                   "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), %s",
                   kEcho[i].echo);
    CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 400U);
    CHECK(mf_message_is(&e, want));
  }
  mf_env_destroy(&e);
}

/* --- Query shape limits: disjunctions, array-contains per disjunction, findNearest projection --- */

/* `{"fieldFilter":{field, op, {"arrayValue":{"values":[1..n]}}}}` into `out`. */
static size_t mf_in_filter(char *out, size_t cap, const char *field, const char *op, int n) {
  size_t o = (size_t)snprintf(out, cap,
                              "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"%s\"},\"op\":\"%s\","
                              "\"value\":{\"arrayValue\":{\"values\":[",
                              field, op);
  for (int i = 0; i < n && o < cap; i++) {
    o += (size_t)snprintf(out + o, cap - o, "%s{\"integerValue\":\"%d\"}", i > 0 ? "," : "", i);
  }
  o += (size_t)snprintf(out + o, cap - o, "]}}}}");
  return o;
}

static uint16_t mf_where(mf_env_t *e, const char *where) {
  size_t cap = strlen(where) + 256U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  if (body == NULL) return 0U;
  (void)snprintf(body, cap, "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"q\"}],\"where\":%s}}", where);
  uint16_t st = mf_req(e, "POST", FSC_DOCS ":runQuery", "", body);
  free(body);
  return st;
}

#define MF_EQ(f) "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" f "\"},\"op\":\"EQUAL\",\"value\":{\"integerValue\":\"1\"}}}"
#define MF_AC(f) \
  "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" f "\"},\"op\":\"ARRAY_CONTAINS\",\"value\":{\"integerValue\":\"1\"}}}"
#define MF_AND(x) "{\"compositeFilter\":{\"op\":\"AND\",\"filters\":[" x "]}}"
#define MF_OR(x) "{\"compositeFilter\":{\"op\":\"OR\",\"filters\":[" x "]}}"

static FEMU_TEST_NOINLINE void test_mut_firestore_query_limits(void) {
  mf_env_t e;
  mf_env_init(&e);
  char a[2048], b[2048], c[2048], w[8192];

  /* IN and ARRAY_CONTAINS_ANY count one disjunction per value; at most 30. */
  mf_in_filter(a, sizeof(a), "x", "IN", 30);
  CHECK(mf_where(&e, a) == 200U);
  mf_in_filter(a, sizeof(a), "x", "IN", 31);
  CHECK(mf_where(&e, a) == 400U);
  mf_in_filter(a, sizeof(a), "x", "ARRAY_CONTAINS_ANY", 30);
  CHECK(mf_where(&e, a) == 200U);
  mf_in_filter(a, sizeof(a), "x", "ARRAY_CONTAINS_ANY", 31);
  CHECK(mf_where(&e, a) == 400U);
  /* EQUAL to an array of 31 values is one disjunction. */
  mf_in_filter(a, sizeof(a), "x", "EQUAL", 31);
  CHECK(mf_where(&e, a) == 200U);
  /* AND multiplies, the last child included; a repeated child counts once. */
  mf_in_filter(a, sizeof(a), "x", "IN", 5);
  mf_in_filter(b, sizeof(b), "y", "IN", 6);
  (void)snprintf(w, sizeof(w), MF_AND("%s,%s"), a, b);
  CHECK(mf_where(&e, w) == 200U);
  mf_in_filter(b, sizeof(b), "y", "IN", 7);
  (void)snprintf(w, sizeof(w), MF_AND("%s,%s"), a, b);
  CHECK(mf_where(&e, w) == 400U);
  (void)snprintf(w, sizeof(w), MF_AND(MF_EQ("z") ",%s"), b);
  mf_in_filter(b, sizeof(b), "y", "IN", 31);
  (void)snprintf(w, sizeof(w), MF_AND(MF_EQ("z") ",%s"), b);
  CHECK(mf_where(&e, w) == 400U);
  (void)snprintf(w, sizeof(w), MF_AND("%s," MF_EQ("z")), b);
  CHECK(mf_where(&e, w) == 400U);
  mf_in_filter(b, sizeof(b), "y", "IN", 6);
  (void)snprintf(w, sizeof(w), MF_AND("%s,%s,%s"), a, b, b);
  CHECK(mf_where(&e, w) == 200U);
  /* OR adds, the last child included; an empty OR counts as one. */
  mf_in_filter(a, sizeof(a), "x", "IN", 15);
  mf_in_filter(b, sizeof(b), "y", "IN", 15);
  (void)snprintf(w, sizeof(w), MF_OR("%s,%s"), a, b);
  CHECK(mf_where(&e, w) == 200U);
  mf_in_filter(b, sizeof(b), "y", "IN", 16);
  (void)snprintf(w, sizeof(w), MF_OR("%s,%s"), a, b);
  CHECK(mf_where(&e, w) == 400U);
  mf_in_filter(b, sizeof(b), "y", "IN", 31);
  (void)snprintf(w, sizeof(w), MF_OR(MF_EQ("z") ",%s"), b);
  CHECK(mf_where(&e, w) == 400U);
  mf_in_filter(a, sizeof(a), "x", "IN", 30);
  (void)snprintf(w, sizeof(w), MF_AND("%s," MF_OR("")), a);
  CHECK(mf_where(&e, w) == 200U);
  mf_in_filter(a, sizeof(a), "x", "IN", 16);
  mf_in_filter(b, sizeof(b), "y", "IN", 2);
  mf_in_filter(c, sizeof(c), "z", "IN", 2);
  (void)snprintf(w, sizeof(w), MF_AND("%s," MF_OR("%s,%s")), a, b, c);
  CHECK(mf_where(&e, w) == 400U);

  /* At most one ARRAY_CONTAINS (and one ARRAY_CONTAINS_ANY) per disjunction. */
  CHECK(mf_where(&e, MF_AND(MF_EQ("a") "," MF_EQ("b") "," MF_EQ("c"))) == 200U);
  CHECK(mf_where(&e, MF_AND(MF_AC("a") "," MF_EQ("b"))) == 200U);
  CHECK(mf_where(&e, MF_AND(MF_EQ("b") "," MF_AC("a") "," MF_AC("c"))) == 400U);
  CHECK(mf_where(&e, MF_OR(MF_AC("a") "," MF_AC("b"))) == 200U);
  CHECK(mf_where(&e, MF_OR(MF_EQ("c") "," MF_AND(MF_AC("a") "," MF_AC("b")))) == 400U);
  CHECK(mf_where(&e, MF_OR(MF_AND(MF_AC("a") "," MF_AC("b")) "," MF_EQ("c"))) == 400U);
  CHECK(mf_where(&e, MF_AND(MF_AC("a") "," MF_OR(MF_EQ("c") "," MF_AC("b")))) == 400U);
  CHECK(mf_where(&e, MF_AND(MF_AC("a") "," MF_OR(MF_EQ("c") "," MF_EQ("b")))) == 200U);
  mf_in_filter(a, sizeof(a), "x", "ARRAY_CONTAINS_ANY", 2);
  mf_in_filter(b, sizeof(b), "y", "ARRAY_CONTAINS_ANY", 2);
  (void)snprintf(w, sizeof(w), MF_AND("%s,%s"), a, b);
  CHECK(mf_where(&e, w) == 400U);
  (void)snprintf(w, sizeof(w), MF_AND("%s," MF_AC("z")), a);
  CHECK(mf_where(&e, w) == 200U);

  /* findNearest: the distance goes into the result unless a projection leaves its path out. */
#define MF_VEC(x, y)                                                                         \
  "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{" \
  "\"values\":[{\"doubleValue\":" x "},{\"doubleValue\":" y "}]}}}}}"
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/nn/a", "", "{\"fields\":{\"v\":" MF_VEC("3", "4") ",\"k\":{\"integerValue\":\"7\"}}}") == 200U);
  static const struct {
    const char *select; /* NULL: no projection */
    const char *dist;   /* distanceResultField */
    bool injected;
    bool has_k;
  } kNn[] = {
      {NULL, "d", true, true},
      {"[{\"fieldPath\":\"k\"}]", "d", false, true},
      {"[{\"fieldPath\":\"d\"}]", "d", true, false},
      {"[{\"fieldPath\":\"k\"},{\"fieldPath\":\"d\"}]", "d", true, true},
      {"[{\"fieldPath\":\"x\"}]", "x.y.z", true, false},
      {"[{\"fieldPath\":\"x.y\"}]", "x.y", true, false},
      {"[{\"fieldPath\":\"x.y.z\"}]", "x.y", false, false},
      {"[{\"fieldPath\":\"x.q\"}]", "x.y", false, false},
      {"[{\"fieldPath\":\"q.y\"}]", "x.y", false, false},
      {"[]", "d", false, false},
  };
  for (size_t i = 0U; i < sizeof(kNn) / sizeof(kNn[0]); i++) {
    char body[1024];
    char sel[256] = "";
    if (kNn[i].select != NULL) (void)snprintf(sel, sizeof(sel), "\"select\":{\"fields\":%s},", kNn[i].select);
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{%s\"from\":[{\"collectionId\":\"nn\"}],\"findNearest\":{"
                   "\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":" MF_VEC("0", "0") ","
                   "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":5,\"distanceResultField\":\"%s\"}}}",
                   sel, kNn[i].dist);
    uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
    bool injected = fsc_has(e.rb, "{\"doubleValue\":5");
    bool has_k = fsc_has(e.rb, "\"k\":{\"integerValue\":\"7\"}");
    if (st != 200U || injected != kNn[i].injected || has_k != kNn[i].has_k) {
      fprintf(stderr, "  findNearest row %zu: %u %.*s\n", i, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    }
    CHECK(st == 200U && injected == kNn[i].injected && has_k == kNn[i].has_k);
  }
#undef MF_VEC
  mf_env_destroy(&e);
}

/* --- Stored values: nesting depth, string size and timestamp range (`store.rs` validate_value) --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_value_limits(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* A value of 20 nested maps is stored, 21 are not; an array counts as a level too
   * (`rest/json.rs` nested_depth, FS-LIMIT-NESTED-MAP-ARRAY-DEPTH). */
  for (int depth = 19; depth <= 21; depth++) {
    char body[4096];
    size_t n = (size_t)snprintf(body, sizeof(body), "{\"fields\":{\"m\":");
    for (int i = 0; i < depth; i++) n += (size_t)snprintf(body + n, sizeof(body) - n, "{\"mapValue\":{\"fields\":{\"m\":");
    n += (size_t)snprintf(body + n, sizeof(body) - n, "{\"integerValue\":\"1\"}");
    for (int i = 0; i < depth; i++) n += (size_t)snprintf(body + n, sizeof(body) - n, "}}}");
    (void)snprintf(body + n, sizeof(body) - n, "}}");
    uint16_t st = mf_req(&e, "PATCH", FSC_DOCS "/vl/d", "", body);
    if (st != (depth <= 20 ? 200U : 400U)) fprintf(stderr, "  map depth %d: %u\n", depth, (unsigned)st);
    CHECK(st == (depth <= 20 ? 200U : 400U));
    n = (size_t)snprintf(body, sizeof(body), "{\"fields\":{\"m\":");
    for (int i = 0; i < depth - 1; i++) n += (size_t)snprintf(body + n, sizeof(body) - n, "{\"mapValue\":{\"fields\":{\"m\":");
    n += (size_t)snprintf(body + n, sizeof(body) - n, "{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}");
    for (int i = 0; i < depth - 1; i++) n += (size_t)snprintf(body + n, sizeof(body) - n, "}}}");
    (void)snprintf(body + n, sizeof(body) - n, "}}");
    st = mf_req(&e, "PATCH", FSC_DOCS "/vl/d", "", body);
    if (st != (depth <= 20 ? 200U : 400U)) fprintf(stderr, "  array depth %d: %u\n", depth, (unsigned)st);
    CHECK(st == (depth <= 20 ? 200U : 400U));
  }
  /* A map's every entry is checked, the last one included. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/vl/d", "",
               "{\"fields\":{\"m\":{\"mapValue\":{\"fields\":{\"a\":{\"integerValue\":\"1\"},"
               "\"b\":{\"arrayValue\":{\"values\":[{\"arrayValue\":{}}]}}}}}}}") == 400U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/vl/d", "",
               "{\"fields\":{\"m\":{\"mapValue\":{\"fields\":{\"a\":{\"arrayValue\":{\"values\":[{\"arrayValue\":{}}]}},"
               "\"b\":{\"integerValue\":\"1\"}}}}}}") == 400U);
  /* The first and the last second a timestamp may hold. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/vl/t", "",
               "{\"fields\":{\"a\":{\"timestampValue\":\"0001-01-01T00:00:00Z\"},"
               "\"b\":{\"timestampValue\":\"9999-12-31T23:59:59.999999999Z\"}}}") == 200U);
  mf_env_destroy(&e);
}

/* --- Query validation: filter nesting, OR with NOT_IN, implicit order of inequalities, cursor length --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_query_shape(void) {
  mf_env_t e;
  mf_env_init(&e);

  /* NOT_IN with an OR of one distinct filter is allowed (the OR is that filter), with two it is not. */
#define MF_NOT_IN(f) \
  "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" f "\"},\"op\":\"NOT_IN\",\"value\":{\"arrayValue\":{\"values\":[{\"integerValue\":\"1\"}]}}}}"
  CHECK(mf_where(&e, MF_AND(MF_NOT_IN("n") "," MF_OR(MF_EQ("a")))) == 200U);
  CHECK(mf_where(&e, MF_AND(MF_NOT_IN("n") "," MF_OR(MF_EQ("a") "," MF_EQ("a")))) == 200U);
  CHECK(mf_where(&e, MF_AND(MF_NOT_IN("n") "," MF_OR(MF_EQ("a") "," MF_EQ("b")))) == 400U);
#undef MF_NOT_IN

  /* Inequality fields join the order in field path order, not in the order the filters name them. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/iq/d1", "", "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"integerValue\":\"2\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/iq/d2", "", "{\"fields\":{\"a\":{\"integerValue\":\"2\"},\"b\":{\"integerValue\":\"1\"}}}") == 200U);
#define MF_GT(f) "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"" f "\"},\"op\":\"GREATER_THAN\",\"value\":{\"integerValue\":\"0\"}}}"
  static const char *const kIneq[] = {MF_AND(MF_GT("b") "," MF_GT("a")), MF_AND(MF_GT("a") "," MF_GT("b"))};
  for (size_t i = 0U; i < 2U; i++) {
    char body[1024];
    (void)snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"iq\"}],\"where\":%s}}", kIneq[i]);
    CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 200U);
    const char *d1 = strstr((const char *)e.rb.ptr, "/iq/d1\"");
    const char *d2 = strstr((const char *)e.rb.ptr, "/iq/d2\"");
    CHECK(d1 != NULL && d2 != NULL && d1 < d2);
  }
  /* Three of them, named last to first, order the same way: by a, then b, then c. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/iq/d1", "",
               "{\"fields\":{\"a\":{\"integerValue\":\"1\"},\"b\":{\"integerValue\":\"2\"},\"c\":{\"integerValue\":\"2\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/iq/d2", "",
               "{\"fields\":{\"a\":{\"integerValue\":\"2\"},\"b\":{\"integerValue\":\"1\"},\"c\":{\"integerValue\":\"1\"}}}") == 200U);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"iq\"}],\"where\":" MF_AND(MF_GT("c") "," MF_GT("b") "," MF_GT("a")) "}}") ==
        200U);
  {
    const char *d1 = strstr((const char *)e.rb.ptr, "/iq/d1\"");
    const char *d2 = strstr((const char *)e.rb.ptr, "/iq/d2\"");
    CHECK(d1 != NULL && d2 != NULL && d1 < d2);
  }
#undef MF_GT

  /* A cursor holds at most one value per clause of the effective order (here `a`, then `__name__`). */
  static const struct {
    const char *values;
    uint16_t status;
  } kCursor[] = {
      {"{\"integerValue\":\"1\"}", 200U},
      {"{\"integerValue\":\"1\"},{\"referenceValue\":\"projects/p1/databases/(default)/documents/iq/d1\"}", 200U},
      {"{\"integerValue\":\"1\"},{\"referenceValue\":\"projects/p1/databases/(default)/documents/iq/d1\"},{\"integerValue\":\"1\"}",
       400U},
  };
  for (size_t i = 0U; i < sizeof(kCursor) / sizeof(kCursor[0]); i++) {
    for (int end = 0; end < 2; end++) {
      char body[1024];
      (void)snprintf(body, sizeof(body),
                     "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"iq\"}],\"orderBy\":[" MF_ORD("a", "ASCENDING")
                     "],\"%s\":{\"values\":[%s]}}}",
                     end ? "endAt" : "startAt", kCursor[i].values);
      uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
      if (st != kCursor[i].status) fprintf(stderr, "  cursor row %zu/%d: %u %.*s\n", i, end, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
      CHECK(st == kCursor[i].status);
    }
  }

  /* A filter's timestamp may be the last second of year 9999. */
  CHECK(mf_where(&e, "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"t\"},\"op\":\"LESS_THAN\",\"value\":"
                     "{\"timestampValue\":\"9999-12-31T23:59:59.999999999Z\"}}}") == 200U);
  CHECK(mf_where(&e, "{\"fieldFilter\":{\"field\":{\"fieldPath\":\"t\"},\"op\":\"GREATER_THAN\",\"value\":"
                     "{\"timestampValue\":\"0001-01-01T00:00:00Z\"}}}") == 200U);
  /* `z` inside a plain segment, and a plain segment of one `z`. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/iq/d1", "mask.fieldPaths=az", NULL) == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/iq/d1", "mask.fieldPaths=z.zz", NULL) == 200U);
  mf_env_destroy(&e);
}

/* --- The project a token must name: from the path of a REST request, the resource of a gRPC one --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_token_audience(void) {
  mf_env_t e;
  mf_env_init(&e);
  e.svc.project_id = femu_slice_from_cstr("p1");
  static const char kNone[] = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
  const char *tok_x = it_unsigned(&e.arena, kNone, "{\"aud\":\"x\",\"sub\":\"u1\"}");
  const char *tok_p1 = it_unsigned(&e.arena, kNone, "{\"aud\":\"p1\",\"sub\":\"u1\"}");
  const char *tok_other = it_unsigned(&e.arena, kNone, "{\"aud\":\"other-proj\",\"sub\":\"u1\"}");
  static char h_x[1024], h_p1[1024];
  (void)snprintf(h_x, sizeof(h_x), "Bearer %s", tok_x);
  (void)snprintf(h_p1, sizeof(h_p1), "Bearer %s", tok_p1);
  femu_http_header_t hx = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(h_x)};
  femu_http_header_t hp = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(h_p1)};
  femu_http_header_t xh[16];
  size_t xhc = 0U;
  femu_slice_t body;
  femu_slice_t empty = femu_slice_from_cstr("");
  /* A one-character project names that project: x's token passes, p1's does not. */
  static const char kX[] = "/v1/projects/x/databases/(default)/documents/c/d";
  uint16_t sx = m6_dispatch_req(&e.svc, &e.arena, e.now, "GET", kX, "", &hx, 1U, empty, xh, &xhc, &body);
  uint16_t sp = m6_dispatch_req(&e.svc, &e.arena, e.now, "GET", kX, "", &hp, 1U, empty, xh, &xhc, &body);
  if (sx == 401U || sp != 401U) fprintf(stderr, "  /v1/projects/x: %u %u\n", (unsigned)sx, (unsigned)sp);
  CHECK(sx != 401U && sp == 401U);
  /* An empty project segment names none: the emulator's own project is the audience. */
  static const char kEmpty[] = "/v1/projects//databases/(default)/documents/c/d";
  uint16_t ep = m6_dispatch_req(&e.svc, &e.arena, e.now, "GET", kEmpty, "", &hp, 1U, empty, xh, &xhc, &body);
  uint16_t ex = m6_dispatch_req(&e.svc, &e.arena, e.now, "GET", kEmpty, "", &hx, 1U, empty, xh, &xhc, &body);
  if (ep == 401U || ex != 401U) fprintf(stderr, "  empty project: %u %u\n", (unsigned)ep, (unsigned)ex);
  CHECK(ep != 401U && ex == 401U);
  /* The common audience gate can refuse a request even when no service handles its path. */
  for (unsigned key = 0; key < 4U; ++key) {
    bool explicit_project = key < 2U;
    bool matching = key % 2U == 0U;
    femu_http1_req_t common = {0};
    common.method = femu_slice_from_cstr("GET");
    common.path_raw = femu_slice_from_cstr(explicit_project ? "/v1/projects/x" : "/v1/projects");
    common.query_raw = empty;
    common.body = empty;
    common.headers[0] = explicit_project == matching ? hx : hp;
    common.header_count = 1U;
    uint16_t status = 0U;
    const char *reason = NULL, *content_type = NULL;
    bool handled = femu_services_dispatch_http1(&e.svc, &common, e.svc.project_id, e.now, &e.arena,
                                                &status, &reason, &content_type, xh, &xhc, &body);
    if (matching) CHECK(!handled || status != 401U);
    else CHECK(handled && status == 401U);
  }
  /* gRPC: `projects/other-proj` with nothing after it still names other-proj. */
  uint8_t pb[200];
  size_t n = m5_pb_cstr(pb, 1U, "projects/other-proj");
  uint32_t go = aud_grpc(&e.svc, &e.arena, "/google.firestore.v1.Firestore/GetDocument", tok_other, pb, n);
  uint32_t gp = aud_grpc(&e.svc, &e.arena, "/google.firestore.v1.Firestore/GetDocument", tok_p1, pb, n);
  if (go == 16U || gp != 16U) fprintf(stderr, "  grpc projects/other-proj: %u %u\n", (unsigned)go, (unsigned)gp);
  CHECK(go != 16U && gp == 16U);
  mf_env_destroy(&e);
}

/* --- Database ids (`ids.rs` validate_lowercase_hyphenated, 63 bytes; `(default)`) --- */

static FEMU_TEST_NOINLINE void test_mut_firestore_database_ids(void) {
  mf_env_t e;
  mf_env_init(&e);
  char d63[64], d64[65];
  memset(d63, 'd', 63U);
  d63[63] = '\0';
  memset(d64, 'd', 64U);
  d64[64] = '\0';
  static const char *const kValid[] = {"(default)", "a", "z", "0", "9", "a-b", "a0-9z", "0-a"};
  /* The neighbours of each range (`` ` `` `{` `:`), upper case, a control character, non-ASCII and
   * the hyphen rule. A `/` or NUL in the segment never reaches the check: the path is refused first. */
  static const char *const kInvalid[] = {"-a", "a-",  "-",   "A",          "Z",    "%60",    "%7B",
                                         "%3A", "_", "a.b", "(default)x", "a%1F", "a%C3%A9"};
  for (size_t i = 0U; i < sizeof(kValid) / sizeof(kValid[0]) + 1U; i++) {
    const char *db = i < sizeof(kValid) / sizeof(kValid[0]) ? kValid[i] : d63;
    char path[256];
    (void)snprintf(path, sizeof(path), "/v1/projects/p1/databases/%s/documents:runQuery", db);
    uint16_t st = mf_req(&e, "POST", path, "", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}");
    if (st != 200U) fprintf(stderr, "  database %s: %u %.*s\n", db, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 200U);
  }
  for (size_t i = 0U; i < sizeof(kInvalid) / sizeof(kInvalid[0]) + 1U; i++) {
    const char *db = i < sizeof(kInvalid) / sizeof(kInvalid[0]) ? kInvalid[i] : d64;
    char path[256];
    (void)snprintf(path, sizeof(path), "/v1/projects/p1/databases/%s/documents:runQuery", db);
    uint16_t st = mf_req(&e, "POST", path, "", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}");
    if (st != 404U) fprintf(stderr, "  database %s: %u %.*s\n", db, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 404U);
  }
  mf_env_destroy(&e);
}

/* --- Doubles as the reference writes them: serde_json 1.0.157 (`zmij` format_finite), the shortest
 * digits that read back as the same double, plain from 1e-5 below 1e16, otherwise `1e+16` / `1e-7`.
 * The expected texts were printed by serde_json 1.0.157 itself (`serde_json::to_string(&f64)`). --- */

static const struct {
  const char *in;  /* JSON number as sent */
  const char *out; /* serde_json's text of the double it reads as */
} kMfDoubles[] = {
    {"1.9", "1.9"},
    {"1.0", "1.0"},
    {"-0.0", "-0.0"},
    {"0.0", "0.0"},
    {"1e15", "1000000000000000.0"},
    {"9999999999999998.0", "9999999999999998.0"},
    {"1e16", "1e+16"},
    {"1.5e16", "1.5e+16"},
    {"1e21", "1e+21"},
    {"1e-5", "0.00001"},
    {"0.000015", "0.000015"},
    {"1e-6", "1e-6"},
    {"1e-7", "1e-7"},
    {"0.1", "0.1"},
    {"5e-324", "5e-324"},
    {"1.7976931348623157e308", "1.7976931348623157e+308"},
    {"7.120236347223045e-307", "7.120236347223045e-307"}, /* 2^-1017: the interval below is half as wide */
    {"-2.5", "-2.5"},
    {"123456.789", "123456.789"},
    {"2.9802322387695312e-08", "2.9802322387695312e-8"},
    {"9007199254740993.0", "9007199254740992.0"},
    {"-1.9e-300", "-1.9e-300"},
};

static FEMU_TEST_NOINLINE void test_mut_firestore_double_output(void) {
  mf_env_t e;
  mf_env_init(&e);
  const size_t nd = sizeof(kMfDoubles) / sizeof(kMfDoubles[0]);

  /* A document's doubleValue fields (`rest/json.rs` value_to_json: `json!({"doubleValue": d})`). */
  char body[4096];
  size_t n = (size_t)snprintf(body, sizeof(body), "{\"fields\":{");
  for (size_t i = 0U; i < nd; i++) {
    n += (size_t)snprintf(body + n, sizeof(body) - n, "%s\"f%02zu\":{\"doubleValue\":%s}", i > 0U ? "," : "", i,
                          kMfDoubles[i].in);
  }
  n += (size_t)snprintf(body + n, sizeof(body) - n,
                        ",\"nan\":{\"doubleValue\":\"NaN\"},\"inf\":{\"doubleValue\":\"Infinity\"},"
                        "\"ninf\":{\"doubleValue\":\"-Infinity\"}}}");
  CHECK(n < sizeof(body));
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/dbl/d", "", body) == 200U);
  for (int pass = 0; pass < 2; pass++) {
    /* The write's answer, then a read of the stored document. */
    if (pass == 1) CHECK(mf_req(&e, "GET", FSC_DOCS "/dbl/d", "", NULL) == 200U);
    for (size_t i = 0U; i < nd; i++) {
      char want[128];
      (void)snprintf(want, sizeof(want), "\"f%02zu\":{\"doubleValue\":%s}", i, kMfDoubles[i].out);
      if (!fsc_has(e.rb, want)) fprintf(stderr, "  document double %s: want %s in %.*s\n", kMfDoubles[i].in, want, (int)e.rb.len, (const char *)e.rb.ptr);
      CHECK(fsc_has(e.rb, want));
    }
    CHECK(fsc_has(e.rb, "\"nan\":{\"doubleValue\":\"NaN\"}"));
    CHECK(fsc_has(e.rb, "\"inf\":{\"doubleValue\":\"Infinity\"}"));
    CHECK(fsc_has(e.rb, "\"ninf\":{\"doubleValue\":\"-Infinity\"}"));
  }

  /* A geo point leaves out a coordinate whose bits are zero (`-0.0` stays), as proto3 JSON does. */
  static const struct {
    const char *in;
    const char *out;
  } kGeo[] = {
      {"{\"latitude\":1.9,\"longitude\":-2.5}", "{\"geoPointValue\":{\"latitude\":1.9,\"longitude\":-2.5}}"},
      {"{\"latitude\":0.0,\"longitude\":1.9}", "{\"geoPointValue\":{\"longitude\":1.9}}"},
      {"{\"latitude\":1e-7,\"longitude\":0}", "{\"geoPointValue\":{\"latitude\":1e-7}}"},
      {"{\"latitude\":-0.0,\"longitude\":0.0}", "{\"geoPointValue\":{\"latitude\":-0.0}}"},
      {"{\"latitude\":0,\"longitude\":-0.0}", "{\"geoPointValue\":{\"longitude\":-0.0}}"},
      {"{}", "{\"geoPointValue\":{}}"},
  };
  for (size_t i = 0U; i < sizeof(kGeo) / sizeof(kGeo[0]); i++) {
    (void)snprintf(body, sizeof(body), "{\"fields\":{\"g\":{\"geoPointValue\":%s}}}", kGeo[i].in);
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/dbl/g%zu", i);
    CHECK(mf_req(&e, "PATCH", path, "", body) == 200U);
    CHECK(fsc_has(e.rb, kGeo[i].out));
    /* The same stored coordinate keeps its original representation on a no-op write. */
    if (i >= 3U) {
      CHECK(mf_req(&e, "PATCH", FSC_DOCS "/dbl/zero", "", body) == 200U);
      CHECK(fsc_has(e.rb, kGeo[3].out));
      CHECK(mf_req(&e, "GET", FSC_DOCS "/dbl/zero", "", NULL) == 200U);
      CHECK(fsc_has(e.rb, kGeo[3].out));
      CHECK(mf_req(&e, "GET", path, "", NULL) == 200U);
    }
    if (!fsc_has(e.rb, kGeo[i].out)) fprintf(stderr, "  geo point %s: %.*s\n", kGeo[i].in, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(fsc_has(e.rb, kGeo[i].out));
  }

  /* A vector's dimensions. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/dbl/v", "",
               "{\"fields\":{\"v\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
               "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.9},{\"doubleValue\":-0.0},"
               "{\"doubleValue\":1e16},{\"doubleValue\":1e-7}]}}}}}}}") == 200U);
  CHECK(fsc_has(e.rb, "{\"doubleValue\":1.9},{\"doubleValue\":-0.0},{\"doubleValue\":1e+16},{\"doubleValue\":1e-7}]"));

  /* A commit's update is read back from its JSON text before it is applied: its doubles keep
   * their value and sign there too. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":commit", "",
               "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/dbl/c\",\"fields\":{\"z\":{\"doubleValue\":-0.0},"
               "\"p\":{\"doubleValue\":7.120236347223045e-307},\"q\":{\"doubleValue\":1.9}}}}]}") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/dbl/c", "", NULL) == 200U);
  CHECK(fsc_has(e.rb, "\"z\":{\"doubleValue\":-0.0}"));
  CHECK(fsc_has(e.rb, "\"p\":{\"doubleValue\":7.120236347223045e-307}"));
  CHECK(fsc_has(e.rb, "\"q\":{\"doubleValue\":1.9}"));

  /* A query's document rows go through the same writer. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"dbl\"}]}}") == 200U);
  CHECK(fsc_has(e.rb, "\"f00\":{\"doubleValue\":1.9}"));

  /* The transcoder's echo of a double in a refused request. */
  static const char *const kEchoIn[] = {"7.120236347223045e-307", "-0.0", "1e-7", "1.9"};
  static const char *const kEchoOut[] = {"7.120236347223045e-307", "-0.0", "1e-7", "1.9"};
  for (size_t i = 0U; i < sizeof(kEchoIn) / sizeof(kEchoIn[0]); i++) {
    char want[512];
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"a\"},\"op\":%s}}}}", kEchoIn[i]);
    (void)snprintf(want, sizeof(want),
                   "Invalid value at 'structured_query.where.field_filter.op' "
                   "(type.googleapis.com/google.firestore.v1.StructuredQuery.FieldFilter.Operator), %s",
                   kEchoOut[i]);
    CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 400U);
    CHECK(mf_message_is(&e, want));
  }
  mf_env_destroy(&e);
}

/* `femu_json_write`, which Auth, Storage, App Check and Functions answer through, writes a double
 * the same way serde_json does there (`serde_json::to_string`). */
static FEMU_TEST_NOINLINE void test_mut_firestore_json_write_doubles(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1048576U));
  const size_t nd = sizeof(kMfDoubles) / sizeof(kMfDoubles[0]);
  for (size_t i = 0U; i < nd; i++) {
    femu_json_val_t v;
    CHECK(femu_json_parse(femu_slice_from_cstr(kMfDoubles[i].in), &arena, &v) == FEMU_JSON_OK);
    CHECK(v.kind == FEMU_JSON_DOUBLE);
    femu_slice_t out;
    CHECK(femu_json_write(&v, &arena, &out) == FEMU_JSON_OK);
    if (!femu_slice_eq(out, femu_slice_from_cstr(kMfDoubles[i].out))) {
      fprintf(stderr, "  femu_json_write mismatch at case %zu\n", i);
    }
    CHECK(femu_slice_eq(out, femu_slice_from_cstr(kMfDoubles[i].out)));
  }
  /* The shared formatter alone: finite values only, and a length that fits its buffer. */
  char buf[FEMU_JSON_F64_MAX_BYTES];
  CHECK(femu_json_format_f64(NAN, buf) == 0U);
  CHECK(femu_json_format_f64(INFINITY, buf) == 0U);
  CHECK(femu_json_format_f64(-INFINITY, buf) == 0U);
  CHECK(femu_json_format_f64(-1.2345678901234567e-300, buf) == strlen("-1.2345678901234568e-300") &&
        strcmp(buf, "-1.2345678901234568e-300") == 0);
  CHECK(femu_json_format_f64(-0.000012345678901234567, buf) == strlen("-0.000012345678901234568") &&
        strcmp(buf, "-0.000012345678901234568") == 0);
  femu_arena_destroy(&arena);
}

/* --- Order clauses past 32 (the reference has no such bound: `rest/json.rs` structured query,
 * `local.rs` list_order_by; the 100-component limit is only observed under its default profile) --- */

/* The first position of `needle` in the last response, or SIZE_MAX. */
static size_t mf_find(const mf_env_t *e, const char *needle) {
  size_t nl = strlen(needle);
  for (size_t i = 0U; i + nl <= e->rb.len; i++) {
    if (memcmp(e->rb.ptr + i, needle, nl) == 0) return i;
  }
  return SIZE_MAX;
}

/* Byte position of `needle` in `hay`, or SIZE_MAX. */
static size_t mf_find_bytes(const uint8_t *hay, size_t len, const char *needle) {
  size_t nl = strlen(needle);
  for (size_t i = 0U; i + nl <= len; i++) {
    if (memcmp(hay + i, needle, nl) == 0) return i;
  }
  return SIZE_MAX;
}

static FEMU_TEST_NOINLINE void test_mut_firestore_many_orders(void) {
  mf_env_t e;
  mf_env_init(&e);
  enum { kFields = 70 };
  /* Two documents equal in f00..f68 and told apart by f69 only: d1 has the larger value. */
  for (int d = 1; d <= 2; d++) {
    char body[8192];
    size_t n = (size_t)snprintf(body, sizeof(body), "{\"fields\":{");
    for (int f = 0; f < kFields; f++) {
      int v = (f == kFields - 1) ? (d == 1 ? 2 : 1) : 0;
      n += (size_t)snprintf(body + n, sizeof(body) - n, "%s\"f%02d\":{\"integerValue\":\"%d\"}", f > 0 ? "," : "", f, v);
    }
    (void)snprintf(body + n, sizeof(body) - n, "}}");
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/mo/d%d", d);
    CHECK(mf_req(&e, "PATCH", path, "", body) == 200U);
  }

  /* runQuery over REST: 33, 40 and 70 explicit clauses, the last one deciding. */
  static const int kCounts[] = {33, 40, 70};
  for (size_t c = 0U; c < sizeof(kCounts) / sizeof(kCounts[0]); c++) {
    int cnt = kCounts[c];
    char body[16384];
    size_t n = (size_t)snprintf(body, sizeof(body), "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mo\"}],\"orderBy\":[");
    for (int i = 0; i < cnt; i++) {
      int f = kFields - cnt + i; /* the last `cnt` fields, ending with f69 */
      n += (size_t)snprintf(body + n, sizeof(body) - n, "%s{\"field\":{\"fieldPath\":\"f%02d\"},\"direction\":\"%s\"}",
                            i > 0 ? "," : "", f, i == cnt - 1 ? "DESCENDING" : "ASCENDING");
    }
    (void)snprintf(body + n, sizeof(body) - n, "]}}");
    uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
    if (st != 200U) fprintf(stderr, "  %d orderBy clauses: %u %.*s\n", cnt, (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 200U);
    size_t p1 = mf_find(&e, "/mo/d1\"");
    size_t p2 = mf_find(&e, "/mo/d2\"");
    CHECK(p1 != SIZE_MAX && p2 != SIZE_MAX && p1 < p2); /* f69 descending: d1 (2) first */
  }

  /* 70 inequality filters, one per field: their implicit order (field path order) reaches f69. */
  {
    char body[16384];
    size_t n = (size_t)snprintf(body, sizeof(body),
                                "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"mo\"}],\"where\":{\"compositeFilter\":{"
                                "\"op\":\"AND\",\"filters\":[");
    for (int f = kFields - 1; f >= 0; f--) {
      n += (size_t)snprintf(body + n, sizeof(body) - n,
                            "%s{\"fieldFilter\":{\"field\":{\"fieldPath\":\"f%02d\"},\"op\":\"GREATER_THAN\","
                            "\"value\":{\"integerValue\":\"-1\"}}}",
                            f < kFields - 1 ? "," : "", f);
    }
    (void)snprintf(body + n, sizeof(body) - n, "]}},\"orderBy\":[{\"field\":{\"fieldPath\":\"f00\"},\"direction\":\"DESCENDING\"}]}}");
    uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
    if (st != 200U) fprintf(stderr, "  70 inequality fields: %u %.*s\n", (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 200U);
    size_t p1 = mf_find(&e, "/mo/d1\"");
    size_t p2 = mf_find(&e, "/mo/d2\"");
    CHECK(p1 != SIZE_MAX && p2 != SIZE_MAX && p1 < p2); /* the implicit f69 inherits DESCENDING */
  }

  /* ListDocuments: 40 clauses. */
  {
    char q[4096];
    size_t n = (size_t)snprintf(q, sizeof(q), "orderBy=");
    for (int i = 0; i < 40; i++) {
      int f = kFields - 40 + i;
      n += (size_t)snprintf(q + n, sizeof(q) - n, "%sf%02d%s", i > 0 ? "," : "", f, i == 39 ? "%20desc" : "");
    }
    uint16_t st = mf_req(&e, "GET", FSC_DOCS "/mo", q, NULL);
    if (st != 200U) fprintf(stderr, "  ListDocuments 40 clauses: %u %.*s\n", (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
    CHECK(st == 200U);
    size_t p1 = mf_find(&e, "/mo/d1\"");
    size_t p2 = mf_find(&e, "/mo/d2\"");
    CHECK(p1 != SIZE_MAX && p2 != SIZE_MAX && p1 < p2);
  }

  /* runQuery over gRPC: 40 clauses (`StructuredQuery.order_by` = 4, `Order.field` = 1,
   * `FieldReference.field_path` = 2, `Order.direction` = 2). */
  {
    static uint8_t sq[8192];
    size_t sn = 0U;
    uint8_t from[16];
    size_t fn = fsc_pb_str(from, 0U, 2U, "mo");
    sn = fsc_pb_bytes(sq, sn, 2U, from, fn);
    for (int i = 0; i < 40; i++) {
      char fp[8];
      (void)snprintf(fp, sizeof(fp), "f%02d", kFields - 40 + i);
      uint8_t ref[16], ord[32];
      size_t rn = fsc_pb_str(ref, 0U, 2U, fp);
      size_t on = fsc_pb_bytes(ord, 0U, 1U, ref, rn);
      ord[on++] = (2U << 3) | 0U;
      ord[on++] = i == 39 ? 2U : 1U; /* DESCENDING last */
      sn = fsc_pb_bytes(sq, sn, 4U, ord, on);
    }
    static uint8_t req[8400];
    size_t qn = fsc_pb_str(req, 0U, 1U, FSC_NAME);
    qn = fsc_pb_bytes(req, qn, 2U, sq, sn);
    const char *msg = NULL;
    uint8_t *framed = NULL;
    size_t flen = 0U;
    uint32_t gst = fsc_grpc(&e.svc, &e.arena, e.now, "RunQuery", "Bearer owner", req, qn, &msg, &framed, &flen, NULL);
    if (gst != 0U) fprintf(stderr, "  gRPC 40 orders: %u %s\n", (unsigned)gst, msg != NULL ? msg : "");
    CHECK(gst == 0U);
    size_t p1 = mf_find_bytes(framed, flen, "/mo/d1");
    size_t p2 = mf_find_bytes(framed, flen, "/mo/d2");
    CHECK(p1 != SIZE_MAX && p2 != SIZE_MAX && p1 < p2);
    free(framed);
  }
  mf_env_destroy(&e);
}

/* --- A listing inside a read-write transaction locks the collection (`local.rs` list_documents:
 * "Inside a transaction the scan is recorded like a query") --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_list_in_transaction(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/a", "", "{\"fields\":{\"v\":{\"integerValue\":\"1\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/c", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/d", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/other/a", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":beginTransaction", "", "{}") == 200U);
  char tx[256];
  CHECK(fsc_json_str(e.rb, "transaction", tx, sizeof(tx)));
  char q[1024];
  memcpy(q, "transaction=", 12U);
  mf_pct(tx, strlen(tx), q + 12U, sizeof(q) - 12U);
  /* A missing database still checks the transaction selector before rejecting the read. */
  bool implicit_creation = e.svc.profile.implicit_database_creation;
  e.svc.profile.implicit_database_creation = false;
  const char *missing = "/v1/projects/p1/databases/missing/documents/lt";
  const char *missing_doc = "/v1/projects/p1/databases/missing/documents/lt/a";
  CHECK(mf_req(&e, "GET", missing_doc, "transaction=", "") == 400U);
  CHECK(mf_message_is(&e, "missing transaction"));
  CHECK(mf_req(&e, "GET", missing, "transaction=AAAA", "") == 400U);
  CHECK(mf_message_is(&e, "Invalid transaction."));
  CHECK(mf_req(&e, "GET", missing_doc, q, "") == 400U);
  CHECK(mf_message_is(&e, "Invalid transaction."));
  femu_profile_kind_t saved_kind = e.svc.profile.kind;
  e.svc.profile.kind = FEMU_PROFILE_STRICT;
  for (unsigned i = 0; i < 100; ++i) {
    char path[128];
    snprintf(path, sizeof(path), "/v1/projects/p1/databases/unknown-%u/documents/lt/a", i);
    CHECK(mf_req(&e, "GET", path, "", "") == 404U);
    CHECK(e.svc.fs_noted_databases.entry_count == (i < 32U ? i + 1U : 32U));
    CHECK(e.svc.fs_notes_suppressed == (i >= 32U));
  }
  e.svc.profile.kind = saved_kind;
  e.svc.profile.implicit_database_creation = implicit_creation;
  char limited[1100];
  snprintf(limited, sizeof(limited), "%s&pageSize=1", q);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lt", limited, "") == 200U);
  CHECK(mf_has(&e, "nextPageToken") && !fsc_has(e.rb, "/lt/d\""));
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/d", "", "{\"fields\":{}}") == 409U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/lt", q, "") == 200U);
  CHECK(mf_has(&e, "/lt/a\""));
  /* A new document in the listed collection is refused while the transaction lives; one elsewhere is not. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/b", "", "{\"fields\":{}}") == 409U);
  CHECK(mf_has(&e, "Too much contention on these documents. Please try again."));
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/other/b", "", "{\"fields\":{}}") == 200U);
  char body[512];
  (void)snprintf(body, sizeof(body), "{\"transaction\":\"%s\"}", tx);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":rollback", "", body) == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/lt/b", "", "{\"fields\":{}}") == 200U);
  mf_env_destroy(&e);
}

/* --- PartitionQuery pages, tokens and bodies (`local.rs` partition_query, `rest/mod.rs`) --- */

#define MF_GROUP_QUERY                                                                    \
  "\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\",\"allDescendants\":true}]," \
  "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"},\"direction\":\"ASCENDING\"}]}"

static uint16_t mf_partition(mf_env_t *e, const char *body) {
  return mf_req(e, "POST", FSC_DOCS ":partitionQuery", "", body);
}

static FEMU_TEST_NOINLINE void test_mut_firestore_partition_pages(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* Sampled keys of the reference's corpus (`lean-firestore-partition-query.corpus`, wide/root):
   * seven cursors are item1197, item613, é900, 🐦1370, 🐦391, 🐦470, 🐦58. */
  static const char *const kSamples[] = {"items/item1197", "items/item613", "items/é1300", "items/é248",
                                         "items/é900",     "items/🐦1046",  "items/🐦1370", "items/🐦1431",
                                         "items/🐦1595",   "items/🐦391",   "items/🐦470",  "items/🐦58"};
  for (size_t i = 0U; i < sizeof(kSamples) / sizeof(kSamples[0]); i++) {
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/%s", kSamples[i]);
    CHECK(mf_req(&e, "PATCH", path, "", "{\"fields\":{}}") == 200U);
  }
  char update_time[64];
  CHECK(fsc_json_str(e.rb, "updateTime", update_time, sizeof(update_time)));

  /* Pages of one: each holds a single cursor and a token while one follows. */
  char body[1024], tok[256];
  CHECK(mf_partition(&e, "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"pageSize\":1}") == 200U);
  CHECK(mf_has(&e, "{\"partitions\":[{\"values\":[{\"referenceValue\":\"" FSC_NAME "/items/item1197\"}]}],"
                   "\"nextPageToken\":"));
  CHECK(fsc_count(e.rb, "referenceValue") == 1U);
  CHECK(fsc_json_str(e.rb, "nextPageToken", tok, sizeof(tok)));
  (void)snprintf(body, sizeof(body), "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"pageSize\":1,\"pageToken\":\"%s\"}",
                 tok);
  CHECK(mf_partition(&e, body) == 200U);
  CHECK(fsc_count(e.rb, "referenceValue") == 1U && mf_has(&e, "/items/item613\"") && mf_has(&e, "\"nextPageToken\""));

  /* The token is `version:bound:start`; the bound does not cover the start. A start at the end
   * gives an empty page, one past it is refused. */
  char *last_colon = strrchr(tok, ':');
  CHECK(last_colon != NULL);
  if (last_colon != NULL) {
    static const struct {
      const char *start;
      uint16_t status;
      const char *want;
    } kStarts[] = {
        {"7", 200U, "{}"},
        {"6", 200U, "{\"partitions\":[{\"values\":[{\"referenceValue\":\"" FSC_NAME "/items/🐦58\"}]}]}"},
        {"8", 400U, NULL},
    };
    for (size_t i = 0U; i < sizeof(kStarts) / sizeof(kStarts[0]); i++) {
      char edited[256];
      (void)snprintf(edited, sizeof(edited), "%.*s%s", (int)(last_colon + 1 - tok), tok, kStarts[i].start);
      (void)snprintf(body, sizeof(body),
                     "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"pageSize\":5,\"pageToken\":\"%s\"}", edited);
      CHECK(mf_partition(&e, body) == kStarts[i].status);
      if (kStarts[i].want != NULL) {
        CHECK(mf_is(&e, kStarts[i].want));
      } else {
        CHECK(mf_message_is(&e, "invalid page_token"));
      }
    }
  }
  /* A one-character token is still a token. */
  CHECK(mf_partition(&e, "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"pageToken\":\"x\"}") == 400U);
  CHECK(mf_message_is(&e, "invalid page token"));

  /* A read time is honoured: at the last write's time every sample is there. */
  (void)snprintf(body, sizeof(body), "{" MF_GROUP_QUERY ",\"partitionCount\":\"100\",\"readTime\":\"%s\"}",
                 update_time);
  CHECK(mf_partition(&e, body) == 200U);
  CHECK(fsc_count(e.rb, "referenceValue") == 12U);
  CHECK(mf_partition(&e, "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"readTime\":\"yesterday\"}") == 400U);

  /* An empty body is an empty request (no query); a one-byte body is read as JSON. */
  CHECK(mf_partition(&e, "") == 400U);
  CHECK(mf_message_is(&e, "Query is required."));
  CHECK(mf_partition(&e, "7") == 400U);
  CHECK(!fsc_has(e.rb, "Query is required."));
  mf_env_destroy(&e);
}

/* --- ListDocuments: showMissing order, one-character tokens, a token whose document left --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_list_pages(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* `sm/a` is missing but has a child; `sm/b` exists: two entries, the missing one first by name. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/sm/b", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/sm/a/sub/x", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/sm", "showMissing=true", "") == 200U);
  size_t pa = mf_find(&e, "/sm/a\"");
  size_t pb = mf_find(&e, "/sm/b\"");
  CHECK(pa != SIZE_MAX && pb != SIZE_MAX && pa < pb);

  /* A one-character page token is decoded (and refused), not taken as none. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/sm", "pageToken=x", "") == 400U);

  /* Ordered by `__name__` alone the token's values are one reference; when that document is
   * deleted, the next page continues after its place instead of starting over. */
  static const char *const kNames[] = {"a", "b", "c"};
  for (size_t i = 0U; i < 3U; i++) {
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/nd/%s", kNames[i]);
    CHECK(mf_req(&e, "PATCH", path, "", "{\"fields\":{}}") == 200U);
  }
  CHECK(mf_req(&e, "GET", FSC_DOCS "/nd", "orderBy=__name__%20desc&pageSize=2", "") == 200U);
  CHECK(mf_has(&e, "/nd/c\"") && mf_has(&e, "/nd/b\"") && !fsc_has(e.rb, "/nd/a\""));
  char tok[1024];
  CHECK(fsc_json_str(e.rb, "nextPageToken", tok, sizeof(tok)));
  CHECK(mf_req(&e, "DELETE", FSC_DOCS "/nd/b", "", "") == 200U);
  char q[1200];
  (void)snprintf(q, sizeof(q), "orderBy=__name__%%20desc&pageSize=2&pageToken=%s", tok);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/nd", q, "") == 200U);
  CHECK(mf_has(&e, "/nd/a\"") && !fsc_has(e.rb, "/nd/c\"") && !fsc_has(e.rb, "nextPageToken"));
  mf_env_destroy(&e);
}

/* --- REST routing: custom methods, parents below a document, masks, a failed query in a transaction --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_rest_routes(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/a/b", "", "{\"fields\":{\"x\":{\"integerValue\":\"1\"},\"y\":{\"integerValue\":\"2\"}}}") ==
        200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/a/b/c/in", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/c/out", "", "{\"fields\":{}}") == 200U);

  /* A one-letter custom method is an unknown one, answered like any other. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":nosuchmethod", "", "{}") == 404U);
  char unknown[512];
  CHECK(e.rb.len < sizeof(unknown));
  (void)snprintf(unknown, sizeof(unknown), "%.*s", (int)e.rb.len, (const char *)e.rb.ptr);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":x", "", "{}") == 404U);
  CHECK(mf_is(&e, unknown));

  /* A collection is no parent: the query is refused, not run at the root. */
  CHECK(mf_req(&e, "POST", FSC_DOCS "/c:runQuery", "", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}") ==
        400U);
  /* Below a document: collection ids, a query and a partition query keep the parent. */
  CHECK(mf_req(&e, "POST", FSC_DOCS "/a/b:listCollectionIds", "", "{}") == 200U);
  CHECK(mf_is(&e, "{\"collectionIds\":[\"c\"]}"));
  CHECK(mf_req(&e, "POST", FSC_DOCS "/a/b:runQuery", "", "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}]}}") ==
        200U);
  CHECK(mf_has(&e, "/a/b/c/in\"") && !fsc_has(e.rb, "/c/out\""));
  CHECK(mf_req(&e, "POST", FSC_DOCS "/a/b:partitionQuery", "",
               "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\",\"allDescendants\":true}]},\"partitionCount\":\"1\"}") ==
        400U);
  CHECK(mf_message_is(&e, "Ancestor queries are not supported."));

  /* A mask of one field keeps that field only. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/a/b", "mask.fieldPaths=x", "") == 200U);
  CHECK(mf_has(&e, "\"x\":") && !fsc_has(e.rb, "\"y\":"));
  CHECK(mf_req(&e, "GET", FSC_DOCS "/a/b", "", "") == 200U);
  CHECK(mf_has(&e, "\"x\":") && mf_has(&e, "\"y\":"));

  /* A query that fails inside an existing transaction leaves the transaction alive. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":beginTransaction", "", "{}") == 200U);
  char tx[256];
  CHECK(fsc_json_str(e.rb, "transaction", tx, sizeof(tx)));
  char body[1024];
  (void)snprintf(body, sizeof(body),
                 "{\"transaction\":\"%s\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"c\"}],"
                 "\"orderBy\":[{\"field\":{\"fieldPath\":\"x\"}}],"
                 "\"startAt\":{\"values\":[{\"integerValue\":\"1\"},{\"referenceValue\":\"" FSC_NAME "/c/out\"},"
                 "{\"integerValue\":\"3\"}]}}}",
                 tx);
  uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
  if (st != 400U) fprintf(stderr, "  failing query: %u %.*s\n", (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
  CHECK(st == 400U);
  (void)snprintf(body, sizeof(body),
                 "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/c/out\",\"fields\":{}}}]}", tx);
  st = mf_req(&e, "POST", FSC_DOCS ":commit", "", body);
  if (st != 200U) fprintf(stderr, "  commit: %u %.*s\n", (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
  CHECK(st == 200U);

  /* DELETE distinguishes a documents root from an incomplete collection path. */
  CHECK(mf_req(&e, "DELETE", FSC_DOCS, "", "") == 400U);
  CHECK(mf_message_is(&e, "invalid parent: " FSC_NAME " is not a document name"));
  CHECK(mf_req(&e, "DELETE", FSC_DOCS "/c", "", "") == 400U);
  CHECK(mf_message_is(&e, "Document name \\\"" FSC_NAME "/c\\\" lacks \\\"/\\\" at index 43."));
  mf_env_destroy(&e);
}

/* --- A findNearest query read in a transaction is kept by value (`clone_structured_query_to_arena`):
 * the commit re-runs it after the request's memory has been reused --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_tx_find_nearest(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* One dimension: the query vector has a single value to copy. */
#define MF_VEC1(x)                                                                                        \
  "{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},\"value\":{\"arrayValue\":{" \
  "\"values\":[{\"doubleValue\":" x "}]}}}}}"
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/nv/a", "", "{\"fields\":{\"v\":" MF_VEC1("1") "}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/nv/b", "", "{\"fields\":{\"v\":" MF_VEC1("0") "}}") == 200U);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":beginTransaction", "", "{}") == 200U);
  char tx[256], tx2[256];
  CHECK(fsc_json_str(e.rb, "transaction", tx, sizeof(tx)));
  CHECK(mf_req(&e, "POST", FSC_DOCS ":beginTransaction", "", "{}") == 200U);
  CHECK(fsc_json_str(e.rb, "transaction", tx2, sizeof(tx2)));
  CHECK(strlen(tx) == strlen(tx2));
  static const char kShape[] =
      "{%s\"structuredQuery\":{\"from\":[{\"collectionId\":\"nv\"}],\"findNearest\":{"
      "\"vectorField\":{\"fieldPath\":\"v\"},\"queryVector\":%s,"
      "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":1,\"distanceResultField\":\"%s\"}}}";
  char txpart[300];
  (void)snprintf(txpart, sizeof(txpart), "\"transaction\":\"%s\",", tx);
  char body[2048];
  CHECK(femu_arena_checkpoint(&e.arena, 77U));
  (void)snprintf(body, sizeof(body), kShape, txpart, MF_VEC1("1"), "d");
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 200U);
  CHECK(mf_has(&e, "/nv/a\"") && !fsc_has(e.rb, "/nv/b\""));
  /* The request's memory is reused by one of the same shape, in another transaction, that looks
   * the other way. */
  CHECK(femu_arena_restore(&e.arena, 77U));
  (void)snprintf(txpart, sizeof(txpart), "\"transaction\":\"%s\",", tx2);
  (void)snprintf(body, sizeof(body), kShape, txpart, MF_VEC1("0"), "e");
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body) == 200U);
  CHECK(mf_has(&e, "/nv/b\"") && !fsc_has(e.rb, "/nv/a\""));
  /* Nothing the transaction read has changed: the commit goes through. */
  (void)snprintf(body, sizeof(body),
                 "{\"transaction\":\"%s\",\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/other/x\",\"fields\":{}}}]}", tx);
  uint16_t st = mf_req(&e, "POST", FSC_DOCS ":commit", "", body);
  if (st != 200U) fprintf(stderr, "  commit: %u %.*s\n", (unsigned)st, (int)e.rb.len, (const char *)e.rb.ptr);
  CHECK(st == 200U);
#undef MF_VEC1
  mf_env_destroy(&e);
}

/* --- ListCollectionIds: name order, a token past every id of another parent --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_collection_ids(void) {
  for (size_t i = 0; i < 5U; ++i) {
    CHECK(femu_fs_listing_query_default(i, false, 0U) == (i <= 1U));
    CHECK(femu_fs_listing_query_default(i, true, FEMU_JSON_NULL) == (i <= 1U));
    CHECK(!femu_fs_listing_query_default(i, true, FEMU_JSON_STRING));
  }
  mf_env_t e;
  mf_env_init(&e);
  /* `a-b/x` sorts before `a/x` as a key ('-' < '/'), but the ids are listed by name: a, a-b. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/a-b/x", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/a/x", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "", "{}") == 200U);
  CHECK(mf_is(&e, "{\"collectionIds\":[\"a\",\"a-b\"]}"));
  /* A token after `a-b` used below `a/x`, whose only collection is `a`: nothing is left. */
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/a/x/a/y", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/b/x", "", "{\"fields\":{}}") == 200U);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "", "{\"pageSize\":2}") == 200U);
  CHECK(mf_has(&e, "{\"collectionIds\":[\"a\",\"a-b\"],\"nextPageToken\":"));
  char tok[512];
  CHECK(fsc_json_str(e.rb, "nextPageToken", tok, sizeof(tok)));
  char body[700];
  (void)snprintf(body, sizeof(body), "{\"pageToken\":\"%s\"}", tok);
  CHECK(mf_req(&e, "POST", FSC_DOCS "/a/x:listCollectionIds", "", body) == 200U);
  CHECK(mf_is(&e, "{}"));
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "", body) == 200U);
  CHECK(mf_is(&e, "{\"collectionIds\":[\"b\"]}"));
  /* A token after a one-letter id (the identity line and one byte) continues. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "", "{\"pageSize\":1}") == 200U);
  CHECK(mf_has(&e, "{\"collectionIds\":[\"a\"],\"nextPageToken\":"));
  CHECK(fsc_json_str(e.rb, "nextPageToken", tok, sizeof(tok)));
  (void)snprintf(body, sizeof(body), "{\"pageSize\":1,\"pageToken\":\"%s\"}", tok);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "", body) == 200U);
  CHECK(mf_has(&e, "{\"collectionIds\":[\"a-b\"],\"nextPageToken\":"));
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_STRICT);
  const char *sizes[] = {"pageSize=2", "page_size=2&key=test"};
  const char *tokens[] = {"pageToken", "page_token"};
  const char *bodies[] = {"", "{}", "{\"pageSize\":null,\"pageToken\":null}"};
  for (size_t i = 0U; i < 2U; i++) {
    for (size_t j = 0U; j < 3U; j++) {
      CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", sizes[i], bodies[j]) == 200U);
      CHECK(mf_has(&e, "{\"collectionIds\":[\"a\",\"a-b\"],\"nextPageToken\":"));
      CHECK(fsc_json_str(e.rb, "nextPageToken", tok, sizeof(tok)));
      snprintf(body, sizeof(body), "%s=%s", tokens[i], tok);
      CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", body, bodies[j]) == 200U);
      CHECK(mf_is(&e, "{\"collectionIds\":[\"b\"]}"));
    }
  }
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "pageSize=bad&pageToken=bad",
               "{\"page_size\":1,\"page_token\":\"\"}") == 200U);
  CHECK(mf_has(&e, "{\"collectionIds\":[\"a\"],\"nextPageToken\":"));
  const char *bad[] = {"zzz=1", "pageSize=2&zzz=1", "pageSize=", "pageSize=-1", "pageSize=2147483648", "pageSize=1x", "pageToken=bad"};
  for (size_t i = 0U; i < sizeof(bad) / sizeof(*bad); i++) {
    CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", bad[i], "{}") == 400U);
    CHECK(mf_has(&e, "INVALID_ARGUMENT"));
  }
  femu_profile_set(&e.svc.profile, FEMU_PROFILE_EMULATOR);
  CHECK(mf_req(&e, "POST", FSC_DOCS ":listCollectionIds", "zzz=1", "{}") == 200U);
  mf_env_destroy(&e);
}

/* --- gRPC ListCollectionIds: its four fields, unknown fields, short tokens, a trailing byte --- */

/* ListCollectionIds over gRPC with `extra` appended after `parent` (field 1). */
static uint32_t mf_grpc_lcids(mf_env_t *e, const uint8_t *extra, size_t extra_len, uint8_t **framed, size_t *flen,
                              const char **msg) {
  uint8_t req[512];
  size_t n = fsc_pb_str(req, 0U, 1U, FSC_NAME);
  CHECK(n + extra_len <= sizeof(req));
  if (extra_len > 0U) memcpy(req + n, extra, extra_len);
  return fsc_grpc(&e->svc, &e->arena, e->now, "ListCollectionIds", "Bearer owner", req, n + extra_len, msg, framed, flen,
                  NULL);
}

static FEMU_TEST_NOINLINE void test_mut_firestore_grpc_collection_ids(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/gc/x", "", "{\"fields\":{}}") == 200U);
  uint8_t *framed = NULL;
  size_t flen = 0U;
  const char *msg = NULL;

  /* No extra field: the one collection. */
  CHECK(mf_grpc_lcids(&e, NULL, 0U, &framed, &flen, &msg) == 0U);
  CHECK(mf_find_bytes(framed, flen, "gc") != SIZE_MAX);
  free(framed);

  /* Field 5 is request_options. A genuine unknown varint is still skipped. */
  {
    uint8_t x[8];
    size_t xn = fsc_pb_varint(x, 0U, 5U, 1U);
    uint32_t st = mf_grpc_lcids(&e, x, xn, &framed, &flen, &msg);
    CHECK(st == FEMU_GRPC_INTERNAL);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: ListCollectionIdsRequest.request_options: invalid wire type: Varint (expected LengthDelimited)") == 0);
    free(framed);
    xn = fsc_pb_varint(x, 0U, 15U, 1U);
    st = mf_grpc_lcids(&e, x, xn, &framed, &flen, &msg);
    CHECK(st == 0U && mf_find_bytes(framed, flen, "gc") != SIZE_MAX);
    free(framed);
  }

  /* `read_time` (field 4) between the first collection and a second one ten seconds later. */
  e.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 10, 0U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/gd/x", "", "{\"fields\":{}}") == 200U);
  {
    uint8_t ts[16], x[24];
    size_t tn = fsc_pb_varint(ts, 0U, 1U, (uint64_t)(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 5));
    size_t xn = fsc_pb_bytes(x, 0U, 4U, ts, tn);
    uint32_t st = mf_grpc_lcids(&e, x, xn, &framed, &flen, &msg);
    if (st != 0U) fprintf(stderr, "  read_time: %u %s\n", (unsigned)st, msg != NULL ? msg : "");
    CHECK(st == 0U && mf_find_bytes(framed, flen, "gc") != SIZE_MAX && mf_find_bytes(framed, flen, "gd") == SIZE_MAX);
    free(framed);
    CHECK(mf_grpc_lcids(&e, NULL, 0U, &framed, &flen, &msg) == 0U);
    CHECK(mf_find_bytes(framed, flen, "gd") != SIZE_MAX);
    free(framed);
  }

  /* A one-byte page token (field 3) is decoded and refused. */
  {
    uint8_t x[8];
    size_t xn = fsc_pb_bytes(x, 0U, 3U, "x", 1U);
    CHECK(mf_grpc_lcids(&e, x, xn, &framed, &flen, &msg) == FEMU_GRPC_INVALID_ARGUMENT);
    CHECK(msg != NULL && strcmp(msg, "Invalid page token") == 0);
    free(framed);
  }

  /* Field number 0 is no field (prost: "invalid tag value: 0"). */
  {
    uint8_t x[2] = {0x00U, 0x01U};
    CHECK(mf_grpc_lcids(&e, x, 2U, &framed, &flen, &msg) == FEMU_GRPC_INTERNAL);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: invalid tag value: 0") == 0);
    free(framed);
  }
  /* A lone trailing byte (the tag of a varint field 2 without its value) is malformed. */
  {
    uint8_t x[1] = {0x10U};
    CHECK(mf_grpc_lcids(&e, x, 1U, &framed, &flen, &msg) == FEMU_GRPC_INTERNAL);
    CHECK(msg != NULL && strcmp(msg, "failed to decode Protobuf message: ListCollectionIdsRequest.page_size: invalid varint") == 0);
    free(framed);
  }
  mf_env_destroy(&e);
}

/* --- gRPC BatchWrite request framing: wire types of fields 1-3, unknown fields, a trailing byte --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_grpc_batch_write_framing(void) {
  mf_env_t e;
  mf_env_init(&e);
  uint8_t *framed = NULL;
  size_t flen = 0U;
  const char *msg = NULL;
  /* `Write { 1: update Document { 1: name } }` */
  uint8_t doc[160], wr[192];
  size_t dn = fsc_pb_str(doc, 0U, 1U, FSC_NAME "/bw/a");
  size_t wn = fsc_pb_bytes(wr, 0U, 1U, doc, dn);
  static const struct {
    uint8_t field;
    bool varint;
    bool ok;
  } kExtra[] = {
      {0U, false, true},  /* none */
      {9U, true, true},   /* an unknown varint field is skipped */
      {1U, true, false},  /* `database` as a varint */
      {2U, true, false},  /* a write as a varint */
      {3U, true, false},  /* `labels` as a varint */
  };
  for (size_t i = 0U; i < sizeof(kExtra) / sizeof(kExtra[0]); i++) {
    uint8_t req[512];
    size_t n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/(default)");
    n = fsc_pb_bytes(req, n, 2U, wr, wn);
    if (kExtra[i].field != 0U) n = fsc_pb_varint(req, n, kExtra[i].field, 1U);
    uint32_t st = fsc_grpc(&e.svc, &e.arena, e.now, "BatchWrite", "Bearer owner", req, n, &msg, &framed, &flen, NULL);
    if ((st == 0U) != kExtra[i].ok) fprintf(stderr, "  batchWrite extra %zu: %u %s\n", i, (unsigned)st, msg != NULL ? msg : "");
    CHECK((st == 0U) == kExtra[i].ok);
    if (!kExtra[i].ok) CHECK(st == 13U && msg != NULL && strstr(msg, "failed to decode Protobuf message: BatchWriteRequest.") != NULL);
    free(framed);
  }
  /* A lone trailing byte is malformed. */
  {
    uint8_t req[512];
    size_t n = fsc_pb_str(req, 0U, 1U, "projects/p1/databases/(default)");
    n = fsc_pb_bytes(req, n, 2U, wr, wn);
    req[n++] = 0x48U; /* the tag of varint field 9, without its value */
    CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "BatchWrite", "Bearer owner", req, n, &msg, &framed, &flen, NULL) ==
          FEMU_GRPC_INTERNAL);
    CHECK(msg != NULL && strcmp(msg, "failed to decode Protobuf message: invalid varint") == 0);
    free(framed);
  }
  mf_env_destroy(&e);
}

/* --- Numbers in requests: int32 page sizes, numeric order directions, partition token numbers,
 * empty and one-character list parameters, the separators of a listing --- */
static FEMU_TEST_NOINLINE void test_mut_firestore_request_numbers(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/rn/a", "", "{\"fields\":{\"k\":{\"integerValue\":\"1\"}}}") == 200U);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/rn/b", "", "{\"fields\":{\"k\":{\"integerValue\":\"2\"}}}") == 200U);

  /* `pageSize` is an int32, as a number or its text (partitionQuery reads it so). */
  static const struct {
    const char *size;
    const char *message; /* NULL: accepted */
  } kSizes[] = {
      {"2147483647", NULL},
      {"\"2147483647\"", NULL},
      {"\"3\"", NULL},
      {"2147483648", "pageSize must be an int32"},
      {"\"2147483648\"", "pageSize must be an int32"},
      {"-2147483648", "Page size must be nonnegative."},
      {"-2147483649", "pageSize must be an int32"},
      {"\"-2147483649\"", "pageSize must be an int32"},
      {"\"-2147483648\"", "Page size must be nonnegative."},
  };
  for (size_t i = 0U; i < sizeof(kSizes) / sizeof(kSizes[0]); i++) {
    char body[512];
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"rn\",\"allDescendants\":true}],"
                   "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}]},\"partitionCount\":\"1\",\"pageSize\":%s}",
                   kSizes[i].size);
    uint16_t st = mf_req(&e, "POST", FSC_DOCS ":partitionQuery", "", body);
    if (kSizes[i].message == NULL) {
      if (st != 200U) fprintf(stderr, "  pageSize %s: %u\n", kSizes[i].size, (unsigned)st);
      CHECK(st == 200U);
    } else {
      CHECK(st == 400U);
      CHECK(mf_message_is(&e, kSizes[i].message));
    }
  }

  /* A numeric direction is 0, 1 or 2 (DIRECTION_UNSPECIFIED, ASCENDING, DESCENDING). */
  static const struct {
    const char *dir;
    const char *message;
  } kDirs[] = {
      {"0", NULL}, {"1", NULL}, {"2", NULL}, {"-1", "unknown order direction -1"}, {"3", "unknown order direction 3"},
  };
  for (size_t i = 0U; i < sizeof(kDirs) / sizeof(kDirs[0]); i++) {
    char body[512];
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"rn\"}],"
                   "\"orderBy\":[{\"field\":{\"fieldPath\":\"k\"},\"direction\":%s}]}}",
                   kDirs[i].dir);
    uint16_t st = mf_req(&e, "POST", FSC_DOCS ":runQuery", "", body);
    if (kDirs[i].message == NULL) {
      CHECK(st == 200U);
    } else {
      CHECK(st == 400U);
      CHECK(mf_message_is(&e, kDirs[i].message));
    }
  }
  /* DESCENDING (2) puts b first. */
  CHECK(mf_req(&e, "POST", FSC_DOCS ":runQuery", "",
               "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"rn\"}],"
               "\"orderBy\":[{\"field\":{\"fieldPath\":\"k\"},\"direction\":2}]}}") == 200U);
  CHECK(mf_find(&e, "/rn/b\"") < mf_find(&e, "/rn/a\""));

  /* Partition tokens: each number is decimal up to UINT64_MAX; a bad number is "invalid page
   * token", a well-formed one that does not belong is "Invalid page token.". */
  static const struct {
    const char *token;
    const char *message;
  } kTokens[] = {
      {"9:1:0", "Invalid page token."},
      {"1:1:18446744073709551615", "Invalid page token."},
      {"1:1:18446744073709551616", "invalid page token"},
      {"18446744073709551615:1:0", "Invalid page token."},
      {"18446744073709551619:1:0", "invalid page token"},
      {"/:1:0", "invalid page token"},
      {"1:1:/", "invalid page token"},
  };
  for (size_t i = 0U; i < sizeof(kTokens) / sizeof(kTokens[0]); i++) {
    char body[512];
    (void)snprintf(body, sizeof(body),
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"rn\",\"allDescendants\":true}],"
                   "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}]},\"partitionCount\":\"1\",\"pageToken\":\"%s\"}",
                   kTokens[i].token);
    CHECK(mf_req(&e, "POST", FSC_DOCS ":partitionQuery", "", body) == 400U);
    CHECK(mf_message_is(&e, kTokens[i].message));
  }

  /* ListDocuments rejects present empty parameters. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/rn", "transaction=", "") == 400U);
  CHECK(mf_message_is(&e, "missing transaction"));
  CHECK(mf_req(&e, "GET", FSC_DOCS "/rn", "readTime=", "") == 400U);
  {
    femu_json_val_t parsed;
    CHECK(femu_json_parse(e.rb, &e.arena, &parsed) == FEMU_JSON_OK);
    const femu_json_val_t *error = femu_json_object_get(&parsed, femu_slice_from_cstr("error"));
    const femu_json_val_t *message = femu_json_object_get(error, femu_slice_from_cstr("message"));
    CHECK(message != NULL && message->kind == FEMU_JSON_STRING);
    CHECK(femu_slice_eq(message->u.str_val, femu_slice_from_cstr(
        "invalid timestamp \"\": invalid RFC 3339 timestamp at byte 0: expected four-digit year")));
  }
  CHECK(mf_req(&e, "GET", FSC_DOCS "/rn", "transaction=x", "") == 400U);
  CHECK(mf_req(&e, "GET", FSC_DOCS "/rn", "readTime=x", "") == 400U);
  /* Two documents are separated by a comma: the page is JSON. */
  CHECK(mf_req(&e, "GET", FSC_DOCS "/rn", "", "") == 200U);
  {
    femu_json_val_t parsed;
    CHECK(femu_json_parse(e.rb, &e.arena, &parsed) == FEMU_JSON_OK);
    CHECK(fsc_count(e.rb, "\"name\":") == 2U);
  }
  mf_env_destroy(&e);
}
