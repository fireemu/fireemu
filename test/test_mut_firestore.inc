/* Mutation-testing regressions for femu_services.c（Firestore REST・gRPC・クエリ検証）.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_FIRESTORE and in
   test/suites/43-mut-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_FIRESTORE(X) \
  X(test_mut_firestore_boundaries)        \
  X(test_mut_firestore_transcoder)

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
      {"15", "\"a\":{\"doubleValue\":15}"},
      {"10", "\"a\":{\"doubleValue\":10}"},
      {"9", "\"a\":{\"doubleValue\":9}"},
      {"90", "\"a\":{\"doubleValue\":90}"},
      {"1.05", "\"a\":{\"doubleValue\":1.05}"},
      {"2.5", "\"a\":{\"doubleValue\":2.5}"},
      {"0.9", "\"a\":{\"doubleValue\":0.9"},
      {"1.09", "\"a\":{\"doubleValue\":1.09"},
      {"1e+5", "\"a\":{\"doubleValue\":100000}"},
      {"1e-1", "\"a\":{\"doubleValue\":0.1"},
      {"1e10", "\"a\":{\"doubleValue\":10000000000}"},
      {"1e9", "\"a\":{\"doubleValue\":1000000000}"},
      {"1E19", "\"a\":{\"doubleValue\":1e+19}"},
      {"-0", "\"a\":{\"doubleValue\":-0}"},
      {"+Infinity", "\"a\":{\"doubleValue\":\"Infinity\"}"},
      {"INF", "\"a\":{\"doubleValue\":\"Infinity\"}"},
      {"-nan", "\"a\":{\"doubleValue\":\"NaN\"}"},
  };
  for (size_t i = 0U; i < sizeof(kDoubles) / sizeof(kDoubles[0]); i++) {
    CHECK(mf_double_text(&e, kDoubles[i].text) == 200U);
    CHECK(mf_has(&e, kDoubles[i].json));
  }
  static const char *const kBad[] = {"1e+", "1e-", "e5", "+", "-", "+.", "1.5e5.5", "--1", "1/2", "1:2", "nan1",
                                     "infinit", "1e5e5", "1..5"};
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
    CHECK(mf_is(&e, "[{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"limit must be an int32\"}}]"));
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
  if (!mf_message_is(e, want)) fprintf(stderr, "  readTime %s\n", ts);
}

static FEMU_TEST_NOINLINE void test_mut_firestore_transcoder(void) {
  mf_env_t e;
  mf_env_init(&e);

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
