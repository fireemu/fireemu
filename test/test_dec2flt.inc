/* femu_parse_f64 / femu_parse_f32 and the places that used strtod. macOS strtod aborts the process on
 * test/data/dec2flt/macos-strtod-abort-*.txt. The bits are Rust's `str::parse`; scripts/dec2flt-diff.sh compares
 * millions of texts with it. */
#include "femu_dec2flt.h"

static uint64_t d2f_bits64(const char *text, size_t n) {
  double d = 0.0;
  uint64_t bits;
  CHECK(femu_parse_f64((const uint8_t *)text, n, &d));
  memcpy(&bits, &d, sizeof bits);
  return bits;
}

static FEMU_TEST_NOINLINE void test_dec2flt_values(void) {
  static const struct { const char *text; uint64_t bits; } rows[] = {
      {"0", 0U}, {"-0", 0x8000000000000000ULL}, {"1", 0x3FF0000000000000ULL}, {"+1.", 0x3FF0000000000000ULL},
      {".5", 0x3FE0000000000000ULL}, {"1e23", 0x44B52D02C7E14AF6ULL}, {"0.1", 0x3FB999999999999AULL},
      {"9007199254740993", 0x4340000000000000ULL}, {"9007199254740993.00000000000000000000001", 0x4340000000000001ULL},
      {"2.2250738585072011e-308", 0x000FFFFFFFFFFFFFULL}, {"2.2250738585072014e-308", 0x0010000000000000ULL},
      {"4.9e-324", 1U}, {"2.4703282292062327e-324", 0U}, {"2.4703282292062328e-324", 1U},
      {"1.7976931348623157e308", 0x7FEFFFFFFFFFFFFFULL}, {"1.7976931348623159e308", 0x7FF0000000000000ULL},
      {"1e-999999999999999999999", 0U}, {"1e999999999999999999999", 0x7FF0000000000000ULL},
      {"inf", 0x7FF0000000000000ULL}, {"-iNfInItY", 0xFFF0000000000000ULL}, {"NaN", 0x7FF8000000000000ULL},
      {"-nan", 0xFFF8000000000000ULL}};
  static const char *const refused[] = {"", "+", "-", ".", "-.", "e5", ".e5", "1e", "1e+", " 1", "1 ", "\t1", "0x10", "1_0",
                                        "nan(1)", "infinit", "infinityx", "1,5", "+-1", "1e5.0", "in"};
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    uint64_t bits = d2f_bits64(rows[i].text, strlen(rows[i].text));
    if (bits != rows[i].bits) fprintf(stderr, "femu_parse_f64(%s): %016llx\n", rows[i].text, (unsigned long long)bits);
    CHECK(bits == rows[i].bits);
  }
  for (size_t i = 0U; i < sizeof refused / sizeof refused[0]; i++) {
    double d = 7.0;
    float f = 7.0f;
    CHECK(!femu_parse_f64((const uint8_t *)refused[i], strlen(refused[i]), &d) && d == 7.0);
    CHECK(!femu_parse_f32((const uint8_t *)refused[i], strlen(refused[i]), &f) && f == 7.0f);
  }
  /* Only the given bytes are read, and the binary32 result is rounded once. */
  CHECK(d2f_bits64("1e56", 3U) == d2f_bits64("100000", 6U));
  float f = 0.0f;
  CHECK(femu_parse_f32((const uint8_t *)"16777217.0000001", 16U, &f) && f == 16777218.0f);
  CHECK(femu_parse_f32((const uint8_t *)"1e-46", 5U, &f) && f == 0.0f);
}

static uint32_t d2f_bits32(const char *text, size_t n) {
  float f = 0.0f;
  uint32_t bits;
  CHECK(femu_parse_f32((const uint8_t *)text, n, &f));
  memcpy(&bits, &f, sizeof bits);
  return bits;
}

/* The edges of binary32. The bits are what Rust's str::parse::<f32> gives (tools/dec2flt-oracle). */
static FEMU_TEST_NOINLINE void test_dec2flt_f32_edges(void) {
  static const struct { const char *text; uint32_t bits; } rows[] = {
      {"1e-45", 0x00000001U}, {"7.006492321624085354618e-46", 0U}, {"7.006492321624085354619e-46", 0x00000001U},
      {"1.17549421e-38", 0x007FFFFFU}, {"1.17549428e-38", 0x007FFFFFU}, {"1.17549435e-38", 0x00800000U},
      {"3.4028234e38", 0x7F7FFFFFU}, {"3.40282356e38", 0x7F7FFFFFU}, {"3.4028235677973366e38", 0x7F7FFFFFU},
      {"3.4028235677973367e38", 0x7F800000U}, {"-3.5e38", 0xFF800000U},
      {"16777217", 0x4B800000U}, {"16777217.0000001", 0x4B800001U}, {"16777219", 0x4B800002U},
      /* Read as binary64 first, the last one would be a tie and round down. */
      {"1.00000005960464477539", 0x3F800000U}, {"1.000000059604644775390625", 0x3F800000U},
      {"1.00000005960464477540", 0x3F800001U},
      {"8388608.5", 0x4B000000U}, {"1e-5", 0x3727C5ACU}, {"123456789012345678901234567890", 0x6FC77488U},
      {"-0", 0x80000000U}, {"inf", 0x7F800000U}, {"-inf", 0xFF800000U}, {"nan", 0x7FC00000U}, {"-nan", 0xFFC00000U}};
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    uint32_t bits = d2f_bits32(rows[i].text, strlen(rows[i].text));
    if (bits != rows[i].bits) fprintf(stderr, "femu_parse_f32(%s): %08x\n", rows[i].text, (unsigned)bits);
    CHECK(bits == rows[i].bits);
  }
}

/* No bytes, and a NUL among the bytes: the length says where the text ends. */
static FEMU_TEST_NOINLINE void test_dec2flt_bytes(void) {
  double d = 7.0;
  float f = 7.0f;
  CHECK(!femu_parse_f64(NULL, 0U, &d) && !femu_parse_f32(NULL, 0U, &f));
  static const struct { const char *text; size_t n; } rows[] = {
      {"1\0", 2U}, {"\0", 1U}, {"\0001", 2U}, {"1\0002", 3U}, {"1.\0", 3U}, {"1e5\0", 4U}, {"inf\0", 4U}, {"-\0", 2U}};
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    CHECK(!femu_parse_f64((const uint8_t *)rows[i].text, rows[i].n, &d) && d == 7.0);
    CHECK(!femu_parse_f32((const uint8_t *)rows[i].text, rows[i].n, &f) && f == 7.0f);
  }
}

/* `head`, `zeros` zeros, `tail`. */
static size_t d2f_zeros(char *buf, const char *head, size_t zeros, const char *tail) {
  size_t h = strlen(head), t = strlen(tail);
  memcpy(buf, head, h);
  memset(buf + h, '0', zeros);
  memcpy(buf + h + zeros, tail, t);
  return h + zeros + t;
}

/* More zeros than the kernels count (2,097,152), against exponents past where Rust stops reading (65,536 and one more
 * digit): the bits are Rust's (tools/dec2flt-oracle). 600,000 zeros and their exponent still cancel exactly. */
static FEMU_TEST_NOINLINE void test_dec2flt_saturation(void) {
  static const struct { const char *head; size_t zeros; const char *tail; uint64_t bits64; uint32_t bits32; } rows[] = {
      {"0.", 2500000U, "1e2500001", 0U, 0U}, {"0.", 2500000U, "1e655360", 0U, 0U}, {"0.", 2500000U, "1", 0U, 0U},
      {"1", 2500000U, "e-2500000", 0x7FF0000000000000ULL, 0x7F800000U},
      {"1", 2500000U, "e-655359", 0x7FF0000000000000ULL, 0x7F800000U},
      {"1", 2500000U, "", 0x7FF0000000000000ULL, 0x7F800000U},
      {"", 2500000U, "1.5", 0x3FF8000000000000ULL, 0x3FC00000U},
      {"0.", 600000U, "25e600001", 0x4004000000000000ULL, 0x40200000U},
      {"25", 600000U, "e-600001", 0x4004000000000000ULL, 0x40200000U}};
  char *text = malloc(2500064U);
  CHECK(text != NULL);
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    size_t n = d2f_zeros(text, rows[i].head, rows[i].zeros, rows[i].tail);
    CHECK(d2f_bits64(text, n) == rows[i].bits64 && d2f_bits32(text, n) == rows[i].bits32);
  }
  free(text);
}

/* The shortest digits of a double are found by printing it and reading it back, and a locale with a decimal comma
 * changes neither: string(float) in rules, and a number in a blocking function's answer. */
static FEMU_TEST_NOINLINE void test_dec2flt_comma_locale(void) {
  char saved[128] = "C";
  const char *now = setlocale(LC_NUMERIC, NULL);
  if (now != NULL) snprintf(saved, sizeof saved, "%s", now);
  if (setlocale(LC_NUMERIC, "de_DE.UTF-8") == NULL && setlocale(LC_NUMERIC, "fr_FR.UTF-8") == NULL) {
    printf("[note] no locale with a decimal comma on this host; test_dec2flt_comma_locale not run\n");
    return;
  }
  CHECK(localeconv()->decimal_point[0] == ',');
  double d = 0.0;
  CHECK(femu_parse_f64((const uint8_t *)"1.5", 3U, &d) && d == 1.5 && !femu_parse_f64((const uint8_t *)"1,5", 3U, &d));
  test_mut_core_cel_values();
  test_m7_blocking_response_update_mask();
  CHECK(setlocale(LC_NUMERIC, saved) != NULL);
}

static size_t d2f_abort_text(const char *path, char *buf, size_t cap) {
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  size_t n = fread(buf, 1U, cap - 1U, fp);
  fclose(fp);
  while (n > 0U && (buf[n - 1U] == '\n' || buf[n - 1U] == '\r')) n--;
  buf[n] = '\0';
  CHECK(n > 100U);
  return n;
}

/* The text that aborts macOS strtod, through the parsers that used it. */
static FEMU_TEST_NOINLINE void test_dec2flt_macos_abort(void) {
  char text[1024], doc[2048];
  size_t n = d2f_abort_text("test/data/dec2flt/macos-strtod-abort-2.txt", text, sizeof text);
  CHECK(d2f_bits64(text, n) == 0x5F138D3495C15F36ULL);
  n = d2f_abort_text("test/data/dec2flt/macos-strtod-abort-1.txt", text, sizeof text);
  const double expected = 8.0001605508107492;
  double d = 0.0;
  CHECK(femu_parse_f64((const uint8_t *)text, n, &d) && d == expected);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_json_val_t v;
  CHECK(femu_json_parse(femu_slice_from_cstr(text), &arena, &v) == FEMU_JSON_OK);
  CHECK(v.kind == FEMU_JSON_DOUBLE && v.u.double_val == expected);
  /* A rules literal has no exponent: the same digits without the final E-2 (Python's repr gives the short form). */
  snprintf(doc, sizeof doc, "float('%s') == 8.0001605508107492 && %.*s == 800.016055081075", text, (int)(n - 3U), text);
  CHECK(cel_probe_decision(&arena, doc, FEMU_CEL_METHOD_GET) == FEMU_CEL_DECISION_ALLOW);
  femu_arena_destroy(&arena);
}

static double d2f_cpu(const char *text, size_t n, unsigned rounds) {
  double best = 1e9;
  for (unsigned k = 0U; k < 5U; k++) {
    clock_t start = clock();
    for (unsigned i = 0U; i < rounds; i++) {
      double d;
      CHECK(femu_parse_f64((const uint8_t *)text, n, &d));
    }
    double t = (double)(clock() - start) / CLOCKS_PER_SEC;
    if (t < best) best = t;
  }
  return best;
}

/* Linear time: four times the digits take about four times the CPU time. The text has a tie's prefix, so both the
 * fast path and the slow path read all of it. */
static FEMU_TEST_NOINLINE void test_dec2flt_linear(void) {
  const size_t small = 1U << 20, large = 4U << 20;
  char *text = malloc(large);
  CHECK(text != NULL);
  memset(text, '0', large);
  memcpy(text, "9007199254740993.", 17U);
  text[small - 1U] = '1';
  text[large - 1U] = '1';
  CHECK(d2f_bits64(text, large) == 0x4340000000000001ULL);
  double a = d2f_cpu(text, small, 4U), b = d2f_cpu(text, large, 4U);
  if (b > 8.0 * a + 0.02) fprintf(stderr, "femu_parse_f64: %zu bytes %.4f s, %zu bytes %.4f s\n", small, a, large, b);
  CHECK(b <= 8.0 * a + 0.02);
  free(text);
}

/* The q of Accept-Encoding in a Remote Config fetch is `quality.trim().parse::<f64>()`. */
static FEMU_TEST_NOINLINE void test_dec2flt_accept_encoding(void) {
  static const struct { const char *value; bool gzip; } rows[] = {
      {"gzip;q=0.5", true}, {"gzip;q= 0.5 ", true}, {"gzip;q=0", false}, {"gzip;q=-1", false}, {"gzip;q=1e-400", false},
      {"gzip;q=inf", true}, {"gzip;q=nan", false}, {"gzip;q=0x0", true}, {"gzip;q=nan(0)", true}, {"gzip;q=0 0", true},
      {"gzip;q=0.0000000000000000000000000000000000000000000000000000000000000000000000000000", false}};
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 65536U));
    femu_http1_req_t req = {0};
    req.header_count = 1U;
    req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("accept-encoding"), femu_slice_from_cstr(rows[i].value)};
    femu_rc_reply_t reply = {0};
    reply.status = 200U;
    reply.body = femu_slice_from_cstr("{\"parameters\": {}}");
    reply.tag = femu_slice_from_cstr("etag-p-1");
    femu_http_header_t wire[5];
    size_t count = 0U;
    CHECK(femu_rc_wire(&arena, &req, &reply, wire, &count));
    bool gzip = reply.body.len >= 2U && reply.body.ptr[0] == 0x1FU && reply.body.ptr[1] == 0x8BU;
    if (gzip != rows[i].gzip) fprintf(stderr, "accept-encoding %s: gzip %d\n", rows[i].value, (int)gzip);
    CHECK(gzip == rows[i].gzip);
    femu_arena_destroy(&arena);
  }
}

/* With the emulator profile, validDuration of createSessionCookie as a string is `text.trim().parse::<f64>()`; a text that is no number, zero or
 * not finite gives the longest lifetime, and one outside the limits is refused. */
static FEMU_TEST_NOINLINE void test_dec2flt_session_cookie(void) {
  static const struct { const char *text; int64_t lifetime; } rows[] = {
      {"3600", 3600}, {" 3600.9\\t", 3600}, {"\\u00a03.6e3\\u3000", 3600}, {"0xE10", 1209600}, {"inf", 1209600},
      {"1e400", 1209600}, {"nan(1)", 1209600}, {"", 1209600}, {"1e300", 0}, {"-1e300", 0},
      {"3600.00000000000000000000000000000000000000000000000000000", 3600}};
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  (void)ora_sign_in(&x, "");
  char id[4096];
  snprintf(id, sizeof id, "%s", sa2_member(&x.e, "idToken"));
  x.e.svc.profile.kind = FEMU_PROFILE_EMULATOR; /* Strict reads an int64 instead. */
  for (size_t i = 0U; i < sizeof rows / sizeof rows[0]; i++) {
    const char *body = sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"validDuration\":\"%s\"}", id, rows[i].text);
    uint16_t status = sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", body);
    if (status != (rows[i].lifetime == 0 ? 400U : 200U)) fprintf(stderr, "validDuration \"%s\": %u\n", rows[i].text, status);
    CHECK(status == (rows[i].lifetime == 0 ? 400U : 200U));
    if (rows[i].lifetime == 0) continue;
    femu_json_val_t claims;
    const char *cookie = sa2_member(&x.e, "sessionCookie");
    CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&x.e.arena, cookie).claims), &x.e.arena, &claims) == FEMU_JSON_OK);
    const femu_json_val_t *iat = femu_json_object_get(&claims, femu_slice_from_cstr("iat"));
    const femu_json_val_t *exp = femu_json_object_get(&claims, femu_slice_from_cstr("exp"));
    CHECK(iat != NULL && exp != NULL && iat->kind == FEMU_JSON_INT64 && exp->kind == FEMU_JSON_INT64);
    if (exp->u.int64_val - iat->u.int64_val != rows[i].lifetime)
      fprintf(stderr, "validDuration \"%s\": %lld\n", rows[i].text, (long long)(exp->u.int64_val - iat->u.int64_val));
    CHECK(exp->u.int64_val - iat->u.int64_val == rows[i].lifetime);
  }
  sac_close(&x.e);
}

static FEMU_TEST_NOINLINE void test_dec2flt(void) {
  test_dec2flt_values();
  test_dec2flt_f32_edges();
  test_dec2flt_bytes();
  test_dec2flt_saturation();
  test_dec2flt_comma_locale();
  test_dec2flt_macos_abort();
  test_dec2flt_linear();
  test_dec2flt_accept_encoding();
  test_dec2flt_session_cookie();
}
