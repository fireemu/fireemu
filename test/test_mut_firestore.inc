/* Mutation-testing regressions for femu_services.c（Firestore REST・gRPC・クエリ検証）.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_FIRESTORE and in
   test/suites/43-mut-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_FIRESTORE(X)   \
  X(test_mut_firestore_boundaries)          \
  X(test_mut_firestore_transcoder)          \
  X(test_mut_firestore_rust_debug_str)      \
  X(test_mut_firestore_field_paths)         \
  X(test_mut_firestore_list_order_by)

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

  /* Lengths count the written-out segment: 1500 bytes for one segment and for the whole path
   * (dots included, backticks and escaping backslashes not). */
  {
    char *fp = (char *)malloc(1600U);
    CHECK(fp != NULL);
    if (fp != NULL) {
      memset(fp, 'a', 1500U);
      CHECK(mf_mask_get(&e, fp, 1500U) == 200U);
      memset(fp, 'a', 1501U);
      CHECK(mf_mask_get(&e, fp, 1501U) == 400U);
      /* `a..a` with one escaped backslash: 1499 + 1 written out. */
      fp[0] = '`';
      memset(fp + 1, 'a', 1499U);
      memcpy(fp + 1500U, "\\\\`", 3U);
      CHECK(mf_mask_get(&e, fp, 1503U) == 200U);
      memcpy(fp + 1500U, "a\\\\`", 4U);
      CHECK(mf_mask_get(&e, fp, 1504U) == 400U);
      /* 749 + 1 + 750 = 1500 for the path; one byte more is too long. */
      memset(fp, 'a', 749U);
      fp[749] = '.';
      memset(fp + 750U, 'b', 750U);
      CHECK(mf_mask_get(&e, fp, 1500U) == 200U);
      memset(fp + 750U, 'b', 751U);
      CHECK(mf_mask_get(&e, fp, 1501U) == 400U);
      /* Quoted: the backticks are not counted. */
      fp[0] = '`';
      memset(fp + 1, 'a', 749U);
      memcpy(fp + 750U, "`.", 2U);
      memset(fp + 752U, 'b', 751U);
      CHECK(mf_mask_get(&e, fp, 1502U) == 200U);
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
