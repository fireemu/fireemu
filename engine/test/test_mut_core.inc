/* Mutation-testing regressions for femu_crypto.c, femu_cel.c, and femu_wire.c.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_CORE and in
   test/suites/15-mut-core.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_CORE(X) \
  X(test_mut_core_boundaries)        \
  X(test_mut_core_cel_values)        \
  X(test_mut_core_cel_call_graph)    \
  X(test_mut_core_hashes)            \
  X(test_mut_core_base32_hotp)       \
  X(test_mut_core_rsa_limbs)         \
  X(test_mut_core_chunked)           \
  X(test_mut_core_h2_status_origin)

/* `len` bytes from the lower-case hex string `hex`; the test aborts on a malformed string. */
static void mut_core_unhex(const char *hex, uint8_t *out, size_t len) {
  CHECK(strlen(hex) == len * 2U);
  for (size_t i = 0U; i < len; i++) {
    unsigned v = 0U;
    CHECK(sscanf(hex + i * 2U, "%2x", &v) == 1);
    out[i] = (uint8_t)v;
  }
}

static bool mut_core_bytes_are(const uint8_t *got, size_t len, const char *hex) {
  uint8_t want[256];
  CHECK(len <= sizeof(want));
  mut_core_unhex(hex, want, len);
  return memcmp(got, want, len) == 0;
}

static FEMU_TEST_NOINLINE void test_mut_core_boundaries(void) {
}

/* `string(float)`, `math.round` / `math.pow`, `int(float)`, `path()`, bytes and list methods, float `%`:
 * the boundaries of `cel_stringify`, `eval_global_builtin`, `eval_method_call` and `eval_binop_values`. */
static FEMU_TEST_NOINLINE void test_mut_core_cel_values(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));

  static const cel_probe_claim_t kClaims[] = {
      /* Shortest round-trip digits, written positionally like Rust's `f64::to_string` (`eval.rs:6764`) */
      {"string(0.1 + 0.2) == '0.30000000000000004'", FEMU_CEL_DECISION_ALLOW}, /* needs all 17 significant digits */
      {"string(0.1 + 0.2) == '0.3'", FEMU_CEL_DECISION_DENY},
      {"string(0.5) == '0.5'", FEMU_CEL_DECISION_ALLOW},                        /* exponent -1 */
      {"string(0.001) == '0.001'", FEMU_CEL_DECISION_ALLOW},
      {"string(1.05) == '1.05'", FEMU_CEL_DECISION_ALLOW},                      /* an inner `0` digit */
      {"string(1.9) == '1.9'", FEMU_CEL_DECISION_ALLOW},                        /* a `9` digit */
      {"string(123.456) == '123.456'", FEMU_CEL_DECISION_ALLOW},
      {"string(100.5) == '100.5'", FEMU_CEL_DECISION_ALLOW},                    /* exponent 2 with a fraction */
      {"string(100.0) == '100.0'", FEMU_CEL_DECISION_ALLOW},                      /* whole digits past the significant ones */
      {"string(100000000000000000000.0) == '1.0E20'", FEMU_CEL_DECISION_ALLOW},
      {"string(0.0) == '0.0'", FEMU_CEL_DECISION_ALLOW},
      {"string(0.0 * -1.0) == '-0.0'", FEMU_CEL_DECISION_ALLOW},                  /* negative zero keeps its sign */
      {"string(-2.5) == '-2.5'", FEMU_CEL_DECISION_ALLOW},
      /* `math.round` answers an int in [-2^63, 2^63) (`eval.rs:4189`) */
      {"math.round(-9223372036854775808.0) == -9223372036854775807 - 1", FEMU_CEL_DECISION_ALLOW},
      {"math.round(9223372036854775808.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"math.round(9223372036854774784.0) == 9223372036854774784", FEMU_CEL_DECISION_ALLOW},
      /* `math.pow` takes ints and floats in either place and answers a float */
      {"math.pow(2, 10) == 1024.0", FEMU_CEL_DECISION_ALLOW},
      {"math.pow(2.0, 3) == 8.0", FEMU_CEL_DECISION_ALLOW},
      {"math.pow(9, 0.5) == 3.0", FEMU_CEL_DECISION_ALLOW},
      {"math.pow(2.5, 2.0) == 6.25", FEMU_CEL_DECISION_ALLOW},
      {"math.pow(2, 10) is float", FEMU_CEL_DECISION_ALLOW},
      {"math.pow('a', 2) == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"math.pow(2, 'a') == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"math.pow(2) == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      /* `int(float)` truncates and needs |trunc(x)| < 2^63 (`eval.rs:5811`) */
      {"int(2.7) == 2", FEMU_CEL_DECISION_ALLOW},
      {"int(-2.7) == -2", FEMU_CEL_DECISION_ALLOW},
      {"int(9223372036854774784.0) == 9223372036854774784", FEMU_CEL_DECISION_ALLOW},
      {"int(-9223372036854774784.0) == -9223372036854774784", FEMU_CEL_DECISION_ALLOW},
      {"int(9223372036854775808.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"int(-9223372036854775808.0) == -9223372036854775807 - 1", FEMU_CEL_DECISION_ALLOW},
      /* `int(string)` is Rust's `i64::from_str`: one optional sign, then ASCII digits (`eval.rs:5808`) */
      {"int('0') == 0 && int('9') == 9 && int('123') == 123", FEMU_CEL_DECISION_ALLOW},
      {"int('-123') == -123 && int('+7') == 7", FEMU_CEL_DECISION_ALLOW},
      {"int('9223372036854775807') == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"int('-9223372036854775808') == -9223372036854775807 - 1", FEMU_CEL_DECISION_ALLOW},
      {"int('9223372036854775808') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('-9223372036854775809') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('-') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('+') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('1a') == 1", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int(' 1') == 1", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('/') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int(':') == 0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('--1') == 1", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int(5) == 5 && int(5) is int", FEMU_CEL_DECISION_ALLOW},
      {"int(true) == 1", FEMU_CEL_DECISION_SOFT_ERROR},
      {"int('1', '2') == 1", FEMU_CEL_DECISION_SOFT_ERROR},
      /* `float(string)` is Rust's `f64::from_str`: no blanks, no hex, `inf` / `infinity` / `nan` in any case */
      {"float('1.5') == 1.5 && float('-2.5e1') == -25.0 && float('+1e2') == 100.0", FEMU_CEL_DECISION_ALLOW},
      {"float('.5') == 0.5 && float('1.') == 1.0 && float('1.e5') == 100000.0", FEMU_CEL_DECISION_ALLOW},
      {"float('1E-5') == 0.00001 && float('00012') == 12.0", FEMU_CEL_DECISION_ALLOW},
      {"float('Infinity') == 1.0 / 0.0 && float('-Infinity') == -1.0 / 0.0", FEMU_CEL_DECISION_ALLOW},
      {"float('inf') == 1.0 / 0.0", FEMU_CEL_DECISION_SOFT_ERROR}, {"float('INF') == 1.0 / 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"math.isNaN(float('NaN')) && math.isNaN(float('-NaN'))", FEMU_CEL_DECISION_ALLOW},
      {"math.isNaN(float('-nan'))", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float(' 1.5') == 1.5", FEMU_CEL_DECISION_ALLOW},
      {"float('\\t1') == 1.0", FEMU_CEL_DECISION_ALLOW},
      {"float('0x10') == 16.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"math.isNaN(float('nan(1)'))", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('infinit') > 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1e') == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1e+') == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('e5') == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('.') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('-.e1') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('-') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1.5x') == 1.5", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1.5 ') == 1.5", FEMU_CEL_DECISION_ALLOW},
      {"float('1,5') == 1.5", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('+-1') == -1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('5') == 5.0 && float('9.5') == 9.5 && float('0') == 0.0 && float('-9') == -9.0", FEMU_CEL_DECISION_ALLOW},
      {"math.isNaN(float('NaN')) && float('Infinity') == 1.0 / 0.0 && float('-Infinity') == -1.0 / 0.0", FEMU_CEL_DECISION_ALLOW},
      {"float(' 12') == 12.0", FEMU_CEL_DECISION_ALLOW},
      {"float(' 0x1p+03') == 8.0", FEMU_CEL_DECISION_ALLOW},
      /* A substring is read to its own end, not to the end of the string it was cut from */
      {"float('15'[0:1]) == 1.0 && float('1.5'[0:1]) == 1.0 && float('1e5'[0:1]) == 1.0", FEMU_CEL_DECISION_ALLOW},
      {"float('1e56'[0:3]) == 100000.0 && float('1e+56'[0:4]) == 100000.0", FEMU_CEL_DECISION_ALLOW},
      {"float('-5'[0:1]) == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1e5'[0:2]) == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float(3) == 3.0 && float(3) is float && float(2.5) == 2.5", FEMU_CEL_DECISION_ALLOW},
      {"float(true) == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      /* Infinities and NaN as strings, and a path */
      {"string(1.0 / 0.0) == 'Infinity' && string(-1.0 / 0.0) == '-Infinity'", FEMU_CEL_DECISION_ALLOW},
      {"string(0.0 / 0.0) == 'NaN'", FEMU_CEL_DECISION_ALLOW},
      {"string(path('/a/b')) == '/a/b'", FEMU_CEL_DECISION_ALLOW},
      /* `hashing.sha256` takes bytes as well as a string */
      {"hashing.sha256('abc'.toUtf8()) == hashing.sha256('abc')", FEMU_CEL_DECISION_ALLOW},
      {"hashing.sha256('abc'.toUtf8()).size() == 32", FEMU_CEL_DECISION_ALLOW},
      /* Float remainder with an int on either side */
      {"7 % 2.5 == 2.0", FEMU_CEL_DECISION_ALLOW},
      {"7.5 % 2 == 1.5", FEMU_CEL_DECISION_ALLOW},
      {"-7 % 2.5 == -2.0", FEMU_CEL_DECISION_ALLOW},
      /* The result of `toBase64` / `join` stays intact when a later value is allocated after it */
      {"['abcdefghijklmnopqrstuvwxyz0123'.toUtf8().toBase64(), 'xyz'.toUtf8().toHexString()][0] == "
       "'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIz'",
       FEMU_CEL_DECISION_ALLOW},
      {"[['abcdefghijklmnopqrstuvwxyz', 'b', 'c'].join(''), 'xyz'.toUtf8().toHexString()][0] == "
       "'abcdefghijklmnopqrstuvwxyzbc'",
       FEMU_CEL_DECISION_ALLOW},
      {"[['a', 'b', 'c', 'd', 'e'].join('------------------'), 'xyz'.toUtf8().toHexString()][0] == "
       "'a------------------b------------------c------------------d------------------e'",
       FEMU_CEL_DECISION_ALLOW},
      {"[[1, 2, 3].join('-'), 'xyz'.toUtf8().toHexString()][0] == '1-2-3'", FEMU_CEL_DECISION_ALLOW},
      {"['abc'].join('') == 'abc' && ['abc', ''].join('') == 'abc'", FEMU_CEL_DECISION_ALLOW},
      /* `toSet` takes no argument */
      {"[1, 1, 2].toSet().size() == 2", FEMU_CEL_DECISION_ALLOW},
      {"[1, 2].toSet() == [2, 1].toSet()", FEMU_CEL_DECISION_ALLOW},
      {"[1, 2].toSet(1).size() == 2", FEMU_CEL_DECISION_SOFT_ERROR},
      /* `keys()` / `values()` of one entry and of none */
      {"{'a': 1}.values() == [1] && {'a': 1}.keys() == ['a']", FEMU_CEL_DECISION_ALLOW},
      {"{}.values() == [] && {}.keys() == []", FEMU_CEL_DECISION_ALLOW},
      /* LatLng accessors take no argument */
      {"latlng.value(1.5, -2.5).latitude() == 1.5", FEMU_CEL_DECISION_ALLOW},
      {"latlng.value(1.5, -2.5).longitude() == -2.5", FEMU_CEL_DECISION_ALLOW},
      {"latlng.value(1.5, -2.5).latitude(1) == 1.5", FEMU_CEL_DECISION_SOFT_ERROR},
      {"latlng.value(1.5, -2.5).longitude(1) == -2.5", FEMU_CEL_DECISION_SOFT_ERROR},
      /* `path.bind`: every binding must be used, also when an int placeholder value is stringified */
      {"path('/{a}/{b}/{c}/{d}/{e}/{f}/{g}/{h}').bind({'a': 'x', 'b': 'x', 'c': 'x', 'd': 'x', 'e': 'x', "
       "'f': 'x', 'g': 'x', 'h': 123456789}) == path('/x/x/x/x/x/x/x/123456789')",
       FEMU_CEL_DECISION_ALLOW},
      {"path('/{a}/{b}/{c}/{d}/{e}/{f}/{g}/{h}').bind({'a': 'x', 'b': 'x', 'c': 'x', 'd': 'x', 'e': 'x', "
       "'f': 'x', 'g': 'x', 'h': 123456789, 'i': 'unused'}) == path('/x/x/x/x/x/x/x/123456789')",
       FEMU_CEL_DECISION_SOFT_ERROR},
      {"path('/a/{x}').bind({'y': 'b', 'z': 'c'}) == path('/a/b')", FEMU_CEL_DECISION_SOFT_ERROR},
  };
  check_cel_probe_claims(&arena, kClaims, sizeof(kClaims) / sizeof(kClaims[0]), FEMU_CEL_METHOD_GET);

  /* `path()` keeps at most FEMU_CEL_MAX_PATH_SEGS segments */
  {
    char seg256[600];
    char seg257[600];
    size_t p = 0U;
    for (int i = 0; i < 256; i++) {
      seg256[p++] = '/';
      seg256[p++] = 'a';
    }
    seg256[p] = '\0';
    memcpy(seg257, seg256, p);
    memcpy(seg257 + p, "/a", 3U);
    char expr[1400];
    int n = snprintf(expr, sizeof(expr), "path('%s') == path('%s')", seg256, seg256);
    CHECK(n > 0 && (size_t)n < sizeof(expr));
    CHECK(cel_probe_decision(&arena, expr, FEMU_CEL_METHOD_GET) == FEMU_CEL_DECISION_ALLOW);
    n = snprintf(expr, sizeof(expr), "path('%s') == path('%s')", seg257, seg257);
    CHECK(n > 0 && (size_t)n < sizeof(expr));
    CHECK(cel_probe_decision(&arena, expr, FEMU_CEL_METHOD_GET) == FEMU_CEL_DECISION_SOFT_ERROR);
  }
  /* `float(string)` has no length limit of its own: 127 and 300 characters read as Rust reads them */
  {
    char digits[400];
    char expr[512];
    for (size_t len = 127U; len <= 300U; len += 173U) {
      memset(digits, '0', len - 3U);
      memcpy(digits + len - 3U, "1.5", 4U);
      int n = snprintf(expr, sizeof(expr), "float('%s') == 1.5", digits);
      CHECK(n > 0 && (size_t)n < sizeof(expr));
      CHECK(cel_probe_decision(&arena, expr, FEMU_CEL_METHOD_GET) == FEMU_CEL_DECISION_ALLOW);
    }
  }
  femu_arena_destroy(&arena);
}

/* Function `f<i>` for i = 0..count-1 where `f<i>` calls `f<i-1>` (so the last declared one heads the chain),
 * and the condition calls the last one. */
static femu_cel_err_t mut_core_compile_reverse_chain(int count) {
  char src[4096];
  size_t pos = (size_t)snprintf(src, sizeof(src),
                                "rules_version = '2';\nservice cloud.firestore {\n"
                                "  match /databases/{db}/documents {\n");
  for (int i = 0; i < count; i++) {
    if (i == 0) {
      pos += (size_t)snprintf(src + pos, sizeof(src) - pos, "    function f0() { return true; }\n");
    } else {
      pos += (size_t)snprintf(src + pos, sizeof(src) - pos, "    function f%d() { return f%d(); }\n", i, i - 1);
    }
    CHECK(pos < sizeof(src));
  }
  pos += (size_t)snprintf(src + pos, sizeof(src) - pos,
                          "    match /probe/{id} { allow get: if f%d(); }\n  }\n}\n", count - 1);
  CHECK(pos < sizeof(src));
  femu_cel_ruleset_t *rs = NULL;
  femu_cel_err_t err = femu_cel_compile(femu_slice_from_cstr(src), &rs, NULL, NULL);
  if (rs != NULL) femu_cel_destroy(rs);
  return err;
}

static femu_cel_err_t mut_core_compile(const char *src) {
  femu_cel_ruleset_t *rs = NULL;
  femu_cel_err_t err = femu_cel_compile(femu_slice_from_cstr(src), &rs, NULL, NULL);
  if (rs != NULL) femu_cel_destroy(rs);
  return err;
}

/* `verify_call_graph` looks at every function, the last declared one included: its cycles and its depth. */
static FEMU_TEST_NOINLINE void test_mut_core_cel_call_graph(void) {
  /* The depth counts from a root declared last: 21 functions in a row compile, 22 do not (`lint.rs:541`) */
  CHECK(mut_core_compile_reverse_chain(21) == FEMU_CEL_OK);
  CHECK(mut_core_compile_reverse_chain(22) == FEMU_CEL_ERR_CALL_DEPTH);
  /* A cycle is an error even in a function nothing calls, and also when it is the last or only one */
  CHECK(mut_core_compile("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
                         "    function f0() { return true; }\n"
                         "    function f1() { return f1(); }\n"
                         "    match /probe/{id} { allow get: if f0(); }\n  }\n}\n") == FEMU_CEL_ERR_RECURSION);
  CHECK(mut_core_compile("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
                         "    function f0() { return f0(); }\n"
                         "    match /probe/{id} { allow get: if true; }\n  }\n}\n") == FEMU_CEL_ERR_RECURSION);
  CHECK(mut_core_compile("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
                         "    function f0() { return true; }\n"
                         "    function f1() { return f0(); }\n"
                         "    match /probe/{id} { allow get: if f1(); }\n  }\n}\n") == FEMU_CEL_OK);
}

/* MD5 tail lengths around the 64-byte block and the 56-byte padding limit, the digest's 16-byte bound,
 * and HMAC-SHA1 keys of zero and one byte. */
static FEMU_TEST_NOINLINE void test_mut_core_hashes(void) {
  uint8_t data[127];
  for (size_t i = 0U; i < sizeof(data); i++) data[i] = (uint8_t)i;
  uint8_t out[20];

  memset(out, 0xA5, sizeof(out));
  femu_md5(femu_slice_from_cstr("a"), out);
  CHECK(mut_core_bytes_are(out, 16U, "0cc175b9c0f1b6a831c399e269772661"));
  /* Nothing past the 16 digest bytes is written */
  CHECK(out[16] == 0xA5U && out[17] == 0xA5U && out[18] == 0xA5U && out[19] == 0xA5U);
  femu_md5(femu_slice_from_bytes(data, 63U), out);
  CHECK(mut_core_bytes_are(out, 16U, "48a6295221902e8e0938f773a7185e72"));
  femu_md5(femu_slice_from_bytes(data, 127U), out);
  CHECK(mut_core_bytes_are(out, 16U, "8402b21e7bc7906493bae0dac017f1f9"));
  CHECK(out[16] == 0xA5U && out[19] == 0xA5U);

  femu_slice_t msg = femu_slice_from_cstr("The quick brown fox");
  femu_hmac_sha1(femu_slice_from_cstr("k"), msg, out);
  CHECK(mut_core_bytes_are(out, 20U, "34871e69803f15c8cc67db1cd6f208cc0b453194"));
  femu_hmac_sha1(femu_slice_from_bytes(NULL, 0U), msg, out);
  CHECK(mut_core_bytes_are(out, 20U, "9e093dd5cc7e80ca6b1a1d83aea4551bf6968dc7"));
  femu_hmac_sha1(femu_slice_from_cstr(""), msg, out);
  CHECK(mut_core_bytes_are(out, 20U, "9e093dd5cc7e80ca6b1a1d83aea4551bf6968dc7"));
}

/* RFC 4226 HOTP digit counts (at most 9 are honoured) and RFC 4648 Base32 with fixed alphabets: the
 * edges of both ranges ('A', 'Z', '2', '7') and the characters just outside them ('@', '[', '1', '8'). */
static FEMU_TEST_NOINLINE void test_mut_core_base32_hotp(void) {
  femu_slice_t secret = femu_slice_from_cstr("12345678901234567890");
  CHECK(femu_hotp(secret, 0U, 6U) == 755224U);
  CHECK(femu_hotp(secret, 0U, 8U) == 84755224U);
  CHECK(femu_hotp(secret, 0U, 9U) == 284755224U);
  CHECK(femu_hotp(secret, 0U, 10U) == 284755224U);
  CHECK(femu_hotp(secret, 3U, 10U) == 726969429U); /* truncated value 1726969429 */
  CHECK(femu_hotp(secret, 6U, 12U) == 918287922U); /* truncated value 1918287922 */

  uint8_t out[16];
  size_t out_len = 99U;
  CHECK(femu_base32_decode(femu_slice_from_cstr("AZ234567"), out, sizeof(out), &out_len));
  CHECK(out_len == 5U && mut_core_bytes_are(out, 5U, "0675be77df"));
  CHECK(femu_base32_decode(femu_slice_from_cstr("ZZZZZZZZ"), out, sizeof(out), &out_len));
  CHECK(out_len == 5U && mut_core_bytes_are(out, 5U, "ce739ce739"));
  CHECK(femu_base32_decode(femu_slice_from_cstr("77777777"), out, sizeof(out), &out_len));
  CHECK(out_len == 5U && mut_core_bytes_are(out, 5U, "ffffffffff"));
  CHECK(femu_base32_decode(femu_slice_from_cstr("22222222"), out, sizeof(out), &out_len));
  CHECK(out_len == 5U && mut_core_bytes_are(out, 5U, "d6b5ad6b5a"));
  CHECK(femu_base32_decode(femu_slice_from_cstr("MZXW6==="), out, sizeof(out), &out_len));
  CHECK(out_len == 3U && memcmp(out, "foo", 3U) == 0);
  static const char *const kBad[] = {"AAAAAAA@", "AAAAAAA[", "AAAAAAA1", "AAAAAAA8", "AAAAAAAa", "@", "[", "1", "8"};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    CHECK(!femu_base32_decode(femu_slice_from_cstr(kBad[i]), out, sizeof(out), &out_len));
  }
  /* Empty input, padding only, and NULL with and without a length */
  out_len = 99U;
  CHECK(femu_base32_decode(femu_slice_from_bytes(NULL, 0U), out, sizeof(out), &out_len) && out_len == 0U);
  out_len = 99U;
  CHECK(femu_base32_decode(femu_slice_from_cstr("="), out, sizeof(out), &out_len) && out_len == 0U);
  CHECK(!femu_base32_decode(femu_slice_from_bytes(NULL, 1U), out, sizeof(out), &out_len));
  /* An empty slice never looks at the byte before it */
  static const uint8_t kBefore[] = {'!', '=', '?'};
  out_len = 99U;
  CHECK(femu_base32_decode(femu_slice_from_bytes(kBefore + 2, 0U), out, sizeof(out), &out_len) && out_len == 0U);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t enc;
  CHECK(femu_base32_encode(femu_slice_from_bytes(NULL, 0U), &arena, &enc) == FEMU_CRYPTO_OK && enc.len == 0U);
  CHECK(femu_base32_encode(femu_slice_from_bytes(NULL, 1U), &arena, &enc) == FEMU_CRYPTO_ERR_INVALID_INPUT);
  CHECK(femu_base32_encode(femu_slice_from_cstr("foo"), &arena, &enc) == FEMU_CRYPTO_OK && enc.len == 8U &&
        memcmp(enc.ptr, "MZXW6===", 8U) == 0);
  femu_arena_destroy(&arena);
}

/* RS256 known answers for two prime "moduli" (verification needs only an odd 2048-bit n with its top bit
 * set): n = 2^2047 + 1919, whose limbs 1..30 are zero, and n = 2^2048 - 1557, whose limbs 1..31 are all
 * ones. Equal limbs in a subtraction are what `rsa_sub`'s borrow has to get right. */
static FEMU_TEST_NOINLINE void test_mut_core_rsa_limbs(void) {
  static const char kSigZero[] =
      "2f5261bda58e3c8fa94eac6918d6706f5f615ccdb6f030ae3e90a36e04911a5dcb5b6df5999a2c6ad085411fefb31f91"
      "b113986ad1f37bd072550b330e3802a97aade3e829772de530db20c56b32f26973b454135478ec0a66b5f49c69be6806"
      "d9331775a66baf5fc2a06159d7a8ed4f8da2e7746b6e14cf2a0677e7e97eb74a694f676c11ddf1f878be523fce218535"
      "7f05ed07dc94921f728c6e574ffaf3910c0f06b9f505313ac089c92a47fd097021b9ec6d109bd195613206889299c53f"
      "7692c1486dad8472fbd9e007772eb96f7f4a19008bee1a845a649e56946d245ad2823333c856da760293bf0798af6598"
      "c08c3000ffb494e211fd1c74ab832bb9";
  static const char kSigOnes[] =
      "5d3cb04dad9923cfe55178232bcec78fad1662840bc36d11dc0cd3ab9ad7019ba21866eb4c7ce160e3ecced04cd35e00"
      "1a3817cba0d652facc76708f782f5b93bf74aa4aafd2188186c36428d62ced63c8dedb032b7f1e79f83e9a17e9358616"
      "c54756dea229aa0a522393f766e31f426e5cf9f161747b799c71de74613ddf1c55609867c9969d074568612725cdf2c7"
      "bcfed2425881409df7153a6bb305dbf15fbd21cec72d6981c9611476a2ef2a952c091f8c81f508e8df28e2e200e24fb5"
      "e35e71d381235ffcb9ca2a20dc007a3ca49027e3962c71d81b8d220d884aa89ab034117cfbfc8984aa7eb729f7dc9697"
      "f365b7f3acfbf97fbbc55e1a4070f1e6";
  femu_slice_t msg = femu_slice_from_cstr("fireemu-fstar mut-core RS256 limbs");
  uint8_t n_zero[256];
  uint8_t n_ones[256];
  uint8_t sig[256];
  memset(n_zero, 0, sizeof(n_zero));
  n_zero[0] = 0x80U;
  n_zero[254] = 0x07U; /* 1919 = 0x077F */
  n_zero[255] = 0x7FU;
  memset(n_ones, 0xFF, sizeof(n_ones));
  n_ones[254] = 0xF9U; /* 2^16 - 1557 = 0xF9EB */
  n_ones[255] = 0xEBU;

  mut_core_unhex(kSigZero, sig, sizeof(sig));
  CHECK(femu_rsa2048_verify_pkcs1_sha256(n_zero, msg, femu_slice_from_bytes(sig, sizeof(sig))));
  CHECK(!femu_rsa2048_verify_pkcs1_sha256(n_zero, femu_slice_from_cstr("other"), femu_slice_from_bytes(sig, 256U)));
  CHECK(!femu_rsa2048_verify_pkcs1_sha256(n_ones, msg, femu_slice_from_bytes(sig, sizeof(sig))));
  mut_core_unhex(kSigOnes, sig, sizeof(sig));
  CHECK(femu_rsa2048_verify_pkcs1_sha256(n_ones, msg, femu_slice_from_bytes(sig, sizeof(sig))));
  CHECK(!femu_rsa2048_verify_pkcs1_sha256(n_zero, msg, femu_slice_from_bytes(sig, sizeof(sig))));
  /* A signature equal to the modulus, or one limb above it, is refused before any arithmetic */
  CHECK(!femu_rsa2048_verify_pkcs1_sha256(n_zero, msg, femu_slice_from_bytes(n_zero, 256U)));
  memcpy(sig, n_zero, sizeof(sig));
  sig[247] = 0x01U; /* n + 2^64 */
  CHECK(!femu_rsa2048_verify_pkcs1_sha256(n_zero, msg, femu_slice_from_bytes(sig, sizeof(sig))));
}

#define MUT_CORE_CH_HEAD "PUT /b/x/o HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"

/* `MUT_CORE_CH_HEAD` followed by `body_len` bytes of `body`; the bytes of `body` past `body_len` exist in
 * memory but are outside the request, so a parser that reads them is caught. */
static femu_wire_err_t mut_core_chunked_prefix(const char *body, size_t body_len, femu_http1_req_t *req) {
  static uint8_t buf[2048];
  size_t head_len = sizeof(MUT_CORE_CH_HEAD) - 1U;
  size_t body_total = strlen(body);
  CHECK(head_len + body_total <= sizeof(buf) && body_len <= body_total);
  memcpy(buf, MUT_CORE_CH_HEAD, head_len);
  memcpy(buf + head_len, body, body_total);
  return femu_http1_parse_request_ex(femu_slice_from_bytes(buf, head_len + body_len), SIZE_MAX, false, true, req);
}

/* Chunked framing: hex digits at the edges of their ranges, a size line that has not ended yet or is
 * exactly too long, data followed by a broken CRLF, and trailer sections and names at their limits. */
static FEMU_TEST_NOINLINE void test_mut_core_chunked(void) {
  femu_http1_req_t req;
  /* Each edge digit, and each character just outside the digit ranges */
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "9\r\n123456789\r\n0\r\n\r\n", 64U, &req) == FEMU_WIRE_OK &&
        req.chunked_decoded_len == 9U);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "F\r\n123456789abcdef\r\n0\r\n\r\n", 64U, &req) == FEMU_WIRE_OK &&
        req.chunked_decoded_len == 15U);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "f\r\n123456789abcdef\r\n0\r\n\r\n", 64U, &req) == FEMU_WIRE_OK &&
        req.chunked_decoded_len == 15U);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "a\r\n123456789a\r\n0\r\n\r\n", 64U, &req) == FEMU_WIRE_OK &&
        req.chunked_decoded_len == 10U);
  static const char *const kNotHex[] = {":", "/", "`", "@", "G", "g"};
  for (size_t i = 0U; i < sizeof(kNotHex) / sizeof(kNotHex[0]); i++) {
    char body[32];
    snprintf(body, sizeof(body), "%s\r\n", kNotHex[i]);
    CHECK(mut_core_chunked_prefix(body, strlen(body), &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  }

  /* A size line still arriving is incomplete; a bare LF just past the received bytes is not looked at */
  CHECK(mut_core_chunked_prefix("5\n", 1U, &req) == FEMU_WIRE_NEED_MORE);
  CHECK(mut_core_chunked_prefix("5\n", 2U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  {
    char line[300];
    memset(line, 'a', sizeof(line));
    memcpy(line, "1;", 2U);
    /* 255 bytes without CRLF may still end; 256 may not */
    line[255] = '\n';
    line[256] = '\0';
    CHECK(mut_core_chunked_prefix(line, 255U, &req) == FEMU_WIRE_NEED_MORE);
    line[255] = 'a';
    CHECK(mut_core_chunked_prefix(line, 256U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
    /* 254 bytes and its CRLF are a whole size line */
    memcpy(line + 254, "\r\nx\r\n0\r\n\r\n", 11U);
    CHECK(mut_core_chunked_prefix(line, strlen(line), &req) == FEMU_WIRE_OK && req.chunked_decoded_len == 1U);
  }

  /* Data with what follows it: a wrong byte is refused as soon as it is seen */
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "1\r\na\rx", 64U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "1\r\nax", 64U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "1\r\na\r", 64U, &req) == FEMU_WIRE_NEED_MORE);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "1\r\na", 64U, &req) == FEMU_WIRE_NEED_MORE);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "1\r\na\r\n", 64U, &req) == FEMU_WIRE_NEED_MORE);

  /* Trailer names are tokens up to the colon, the first and the last character included */
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "0\r\nXY: v\r\n\r\n", 64U, &req) == FEMU_WIRE_OK);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "0\r\n(Y: v\r\n\r\n", 64U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "0\r\nX(: v\r\n\r\n", 64U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);
  CHECK(chunked_parse(MUT_CORE_CH_HEAD "0\r\nX Y: v\r\n\r\n", 64U, &req) == FEMU_WIRE_ERR_BAD_REQUEST);

  /* The trailer section ends within FEMU_HTTP1_MAX_HEADER_BYTES: 32767 bytes of fields and the empty line
   * are accepted, 32768 are not */
  {
    size_t head_len = sizeof(MUT_CORE_CH_HEAD) - 1U;
    size_t cap = head_len + 3U + (size_t)FEMU_HTTP1_MAX_HEADER_BYTES + 8U;
    uint8_t *raw = (uint8_t *)malloc(cap);
    CHECK(raw != NULL);
    for (size_t used = (size_t)FEMU_HTTP1_MAX_HEADER_BYTES - 1U; used <= (size_t)FEMU_HTTP1_MAX_HEADER_BYTES;
         used++) {
      size_t pos = 0U;
      memcpy(raw, MUT_CORE_CH_HEAD "0\r\nX: ", head_len + 6U);
      pos = head_len + 6U;
      size_t value_len = used - 2U - 3U; /* "X: " and the line's CRLF */
      memset(raw + pos, 'a', value_len);
      pos += value_len;
      memcpy(raw + pos, "\r\n\r\n", 4U);
      pos += 4U;
      femu_wire_err_t want = used < (size_t)FEMU_HTTP1_MAX_HEADER_BYTES ? FEMU_WIRE_OK : FEMU_WIRE_ERR_BAD_REQUEST;
      CHECK(femu_http1_parse_request_ex(femu_slice_from_bytes(raw, pos), SIZE_MAX, false, true, &req) == want);
    }
    free(raw);
  }
}

#undef MUT_CORE_CH_HEAD

/* `femu_h2_encode_status_response` at the edges of its stream id, status and body ranges, and the frames
 * it writes; `femu_origin_is_loopback` with a port followed by a colon. */
static FEMU_TEST_NOINLINE void test_mut_core_h2_status_origin(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  femu_slice_t frames;
  static uint8_t body[16385];
  memset(body, 'b', sizeof(body));

  /* No body: one HEADERS frame that also ends the stream */
  CHECK(femu_h2_encode_status_response(&arena, 1U, 204U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(frames.len == 14U);
  CHECK(frames.ptr[0] == 0U && frames.ptr[1] == 0U && frames.ptr[2] == 5U && frames.ptr[3] == FEMU_H2_FRAME_HEADERS);
  CHECK(frames.ptr[4] == (FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM));
  CHECK(frames.ptr[8] == 1U && memcmp(frames.ptr + 9, "\x08\x03" "204", 5U) == 0);
  /* A one-byte body: HEADERS, then a DATA frame that ends the stream */
  CHECK(femu_h2_encode_status_response(&arena, 3U, 200U, femu_slice_from_bytes(body, 1U), &frames));
  CHECK(frames.len == 24U);
  CHECK(frames.ptr[4] == FEMU_H2_FLAG_END_HEADERS && frames.ptr[8] == 3U);
  CHECK(frames.ptr[14] == 0U && frames.ptr[15] == 0U && frames.ptr[16] == 1U &&
        frames.ptr[17] == FEMU_H2_FRAME_DATA && frames.ptr[18] == FEMU_H2_FLAG_END_STREAM && frames.ptr[22] == 3U &&
        frames.ptr[23] == 'b');
  /* Range edges */
  CHECK(femu_h2_encode_status_response(&arena, 2147483647U, 200U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(!femu_h2_encode_status_response(&arena, 2147483649U, 200U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(!femu_h2_encode_status_response(&arena, 2U, 200U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(femu_h2_encode_status_response(&arena, 1U, 100U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(!femu_h2_encode_status_response(&arena, 1U, 99U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(femu_h2_encode_status_response(&arena, 1U, 999U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(frames.len == 14U && memcmp(frames.ptr + 11, "999", 3U) == 0);
  CHECK(!femu_h2_encode_status_response(&arena, 1U, 1000U, femu_slice_from_bytes(NULL, 0U), &frames));
  CHECK(femu_h2_encode_status_response(&arena, 1U, 200U, femu_slice_from_bytes(body, 16384U), &frames));
  CHECK(frames.len == 14U + 9U + 16384U && frames.ptr[14] == 0x00U && frames.ptr[15] == 0x40U &&
        frames.ptr[16] == 0x00U);
  CHECK(!femu_h2_encode_status_response(&arena, 1U, 200U, femu_slice_from_bytes(body, 16385U), &frames));
  CHECK(!femu_h2_encode_status_response(&arena, 1U, 200U, femu_slice_from_bytes(NULL, 1U), &frames));
  CHECK(!femu_h2_encode_status_response(&arena, 1U, 200U, femu_slice_from_bytes(NULL, 2U), &frames));
  femu_arena_destroy(&arena);

  /* A port is digits only: a colon after it is not a digit */
  CHECK(femu_origin_is_loopback(femu_slice_from_cstr("http://localhost:1")));
  CHECK(!femu_origin_is_loopback(femu_slice_from_cstr("http://localhost:1:")));
  CHECK(!femu_origin_is_loopback(femu_slice_from_cstr("http://localhost:1:0")));
  CHECK(femu_origin_is_loopback(femu_slice_from_cstr("http://[::1]:9")));
  CHECK(!femu_origin_is_loopback(femu_slice_from_cstr("http://[::1]:9:")));
  CHECK(!femu_origin_is_loopback(femu_slice_from_cstr("http://127.0.0.1:9:")));
}
