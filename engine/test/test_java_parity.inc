/* Behavior production's Java runtime gives Security Rules, the regex syntax of Firestore pipelines as production
 * recorded it, and the numbers a REST write takes. */

static FEMU_TEST_NOINLINE void test_cel_java_parity(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  static const cel_probe_claim_t kClaims[] = {
      /* Strings compare by UTF-16 code units: a supplementary character's surrogates precede U+E000..U+FFFF. */
      {"'\360\237\230\200' < '\357\275\236'", FEMU_CEL_DECISION_ALLOW},
      {"'\360\237\230\200' <= '\357\275\236'", FEMU_CEL_DECISION_ALLOW},
      {"'\360\237\230\200' > '\357\275\236'", FEMU_CEL_DECISION_DENY},
      {"'\357\275\236' >= '\360\237\230\200'", FEMU_CEL_DECISION_ALLOW},
      {"'\356\200\200' > '\360\237\230\200'", FEMU_CEL_DECISION_ALLOW},      /* U+E000 */
      {"'\355\237\277' < '\360\237\230\200'", FEMU_CEL_DECISION_ALLOW},      /* U+D7FF, below the surrogates */
      {"'a\360\237\230\200' < 'a\360\237\230\201'", FEMU_CEL_DECISION_ALLOW},
      {"'' < 'a' && 'a' < 'aa' && 'aa' < 'b' && !('b' < 'b') && 'b' <= 'b' && 'b' >= 'b'", FEMU_CEL_DECISION_ALLOW},
      /* Bytes and the order of `keys()` stay in byte order. */
      {"'\360\237\230\200'.toUtf8() > '\357\275\236'.toUtf8()", FEMU_CEL_DECISION_ALLOW},
      {"{'\360\237\230\200': 1, '\357\275\236': 2}.keys()[0] == '\357\275\236'", FEMU_CEL_DECISION_ALLOW},

      /* `trim()` strips characters up to U+0020 only. */
      {"'\\u3000'.trim().size() == 1", FEMU_CEL_DECISION_ALLOW},
      {"'\\u00a0'.trim().size() == 1", FEMU_CEL_DECISION_ALLOW},
      {"'\\u0001a'.trim() == 'a'", FEMU_CEL_DECISION_ALLOW},
      {"'\\u0000 \\t\\n\\r\\u001f a \\u0000b \\u0020\\u0000'.trim() == 'a \\u0000b'", FEMU_CEL_DECISION_ALLOW},
      {"'\\u0021a\\u007f'.trim() == '!a\\u007f'", FEMU_CEL_DECISION_ALLOW},
      {"' \\u00a0 '.trim() == '\\u00a0'", FEMU_CEL_DECISION_ALLOW},
      {"''.trim() == '' && ' '.trim() == '' && ' \\u0000 '.trim() == ''", FEMU_CEL_DECISION_ALLOW},

      /* `string(float)` and `join` write Java's `Double.toString`. */
      {"string(2.0) == '2.0'", FEMU_CEL_DECISION_ALLOW},
      {"string(10000000.0) == '1.0E7'", FEMU_CEL_DECISION_ALLOW},
      {"string(9999999.0) == '9999999.0'", FEMU_CEL_DECISION_ALLOW},
      {"string(12345678.9) == '1.23456789E7'", FEMU_CEL_DECISION_ALLOW},
      {"string(0.001) == '0.001'", FEMU_CEL_DECISION_ALLOW},
      {"string(0.0001) == '1.0E-4'", FEMU_CEL_DECISION_ALLOW},
      {"string(1.0 / 0.0) == 'Infinity'", FEMU_CEL_DECISION_ALLOW},
      {"string(-1.0 / 0.0) == '-Infinity'", FEMU_CEL_DECISION_ALLOW},
      {"string(math.sqrt(-1.0)) == 'NaN'", FEMU_CEL_DECISION_ALLOW},
      {"string(-0.0) == '-0.0'", FEMU_CEL_DECISION_ALLOW},
      {"string(2) == '2'", FEMU_CEL_DECISION_ALLOW},
      {"[2.0, 3, 1.0 / 0.0].join(',') == '2.0,3,Infinity'", FEMU_CEL_DECISION_ALLOW},

      /* `math.round` is Java's `Math.round`, exact where `floor(x + 0.5)` is not. */
      {"math.round(4503599627370497.0) == 4503599627370497", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-4503599627370497.0) == -4503599627370497", FEMU_CEL_DECISION_ALLOW},
      {"math.round(0.49999999999999994) == 0", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-0.49999999999999994) == 0", FEMU_CEL_DECISION_ALLOW},
      {"math.round(0.5) == 1 && math.round(-0.5) == 0", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-0.5000000000000001) == -1", FEMU_CEL_DECISION_ALLOW},
      {"math.round(1.5) == 2 && math.round(-1.5) == -1 && math.round(-2.5) == -2", FEMU_CEL_DECISION_ALLOW},
      {"math.round(4503599627370495.5) == 4503599627370496", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-4503599627370495.5) == -4503599627370495", FEMU_CEL_DECISION_ALLOW},
      {"math.round(math.sqrt(-1.0)) == 0", FEMU_CEL_DECISION_ALLOW},
      {"math.round(1.0 / 0.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-1.0 / 0.0) == -9223372036854775808", FEMU_CEL_DECISION_ALLOW},
      {"math.round(9223372036854775808.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"math.round(-math.pow(10, 300)) == -9223372036854775808", FEMU_CEL_DECISION_ALLOW},
      {"math.round(math.pow(10, -300)) == 0 && math.round(-math.pow(10, -300)) == 0", FEMU_CEL_DECISION_ALLOW},

      /* `int(float)` is Java's narrowing cast. */
      {"int(math.sqrt(-1.0)) == 0", FEMU_CEL_DECISION_ALLOW},
      {"int(1.0 / 0.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"int(-1.0 / 0.0) == -9223372036854775808", FEMU_CEL_DECISION_ALLOW},
      {"int(9223372036854775808.0) == 9223372036854775807", FEMU_CEL_DECISION_ALLOW},
      {"int(-9300000000000000000.0) == -9223372036854775808", FEMU_CEL_DECISION_ALLOW},
      {"int(2.9) == 2 && int(-2.9) == -2 && int(0.9) == 0 && int(-0.9) == 0", FEMU_CEL_DECISION_ALLOW},
      {"int(9007199254740993.0) == 9007199254740992 && int(4503599627370495.5) == 4503599627370495", FEMU_CEL_DECISION_ALLOW},
      {"int(4611686018427387904.0) == 4611686018427387904", FEMU_CEL_DECISION_ALLOW},

      /* `float(string)` reads what `Double.parseDouble` does. */
      {"float('inf') > 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('INFINITY') > 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"math.isNaN(float('nan'))", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('Infinity') == 1.0 / 0.0 && float('+Infinity') == 1.0 / 0.0 && float('-Infinity') == -1.0 / 0.0", FEMU_CEL_DECISION_ALLOW},
      {"math.isNaN(float('NaN')) && math.isNaN(float('-NaN'))", FEMU_CEL_DECISION_ALLOW},
      {"float(' 1.5 ') == 1.5 && float('\\u0001-1.5\\n') == -1.5", FEMU_CEL_DECISION_ALLOW},
      {"float('\\u00a01.5') == 1.5", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('0x1p4') == 16.0 && float('-0X.8P1') == -1.0 && float('0x1.8p-1') == 0.75 && float('0xAp+0d') == 10.0", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1.00000000000008p0') == 1.0 && float('0x1.00000000000018p0') == 1.0 + 2.0 * math.pow(2.0, -52.0)", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1.0000000000000800000000000001p0') == 1.0 + math.pow(2.0, -52.0)", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1p-1074') > 0.0 && float('0x1p-1075') == 0.0 && float('0x1.8p-1075') == float('0x1p-1074')", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1p1024') == float('Infinity') && float('0x1.fffffffffffffp1023') < float('Infinity')", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1p99999999999999999999') == float('Infinity') && float('0x1p-99999999999999999999') == 0.0", FEMU_CEL_DECISION_ALLOW},
      {"float('0x1p18446744073709551617') == float('Infinity') && float('0x1p-18446744073709551617') == 0.0", FEMU_CEL_DECISION_ALLOW},
      {"float('0x0p99999999999999999999') == 0.0 && float('0x00000000000000000000000001p0') == 1.0", FEMU_CEL_DECISION_ALLOW},
      {"float('0x10') == 16.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('0x1p') == 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('0x.p1') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('0x1p4x') == 16.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('0x1.1.1p4') == 16.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1.5f') == 1.5 && float('1.5F') == 1.5 && float('2d') == 2.0 && float('2e1D') == 20.0", FEMU_CEL_DECISION_ALLOW},
      {"float('1.5ff') == 1.5", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('NaNf') == 1.5 || float('Infinityd') > 1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('d') == 0.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('- 1') == -1.0", FEMU_CEL_DECISION_SOFT_ERROR},
      {"float('1e999') == 1.0 / 0.0 && float('1.') == 1.0 && float('.5') == 0.5 && float('+5') == 5.0", FEMU_CEL_DECISION_ALLOW},

      /* No order relation holds with NaN, and asking is no error. */
      {"math.sqrt(-1.0) < 0.0", FEMU_CEL_DECISION_DENY},
      {"!(math.sqrt(-1.0) < 0.0)", FEMU_CEL_DECISION_ALLOW},
      {"!(math.sqrt(-1.0) <= 0) && !(math.sqrt(-1.0) > 0) && !(math.sqrt(-1.0) >= 0)", FEMU_CEL_DECISION_ALLOW},
      {"!(1 < math.sqrt(-1.0)) && !(1.0 >= math.sqrt(-1.0))", FEMU_CEL_DECISION_ALLOW},
      {"!(math.sqrt(-1.0) >= math.sqrt(-1.0)) && math.sqrt(-1.0) != math.sqrt(-1.0)", FEMU_CEL_DECISION_ALLOW},
      {"math.sqrt(-1.0) < 'a'", FEMU_CEL_DECISION_SOFT_ERROR},

      /* `replace()` reads its replacement as RE2/J's `replaceAll`. */
      {"'a'.replace('a', '$$') == '$$'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('(a)', '$10') == 'a0'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '$1') == 'a'", FEMU_CEL_DECISION_SOFT_ERROR},
      {"'b'.replace('a', '$1') == 'b'", FEMU_CEL_DECISION_ALLOW}, /* no match, so the reference is never read */
      {"'a'.replace('a', '\\\\$0') == '$0'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '\\\\\\\\') == '\\\\'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', 'x\\\\') == 'x\\\\'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '\\\\\\u3042') == '\\u3042'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '<$0>$') == '<a>$'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '$x') == '$x'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('a', '$01') == 'a1'", FEMU_CEL_DECISION_ALLOW},
      {"'abcdefghijkl'.replace('(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)', '$12$1$120') == 'lal0'", FEMU_CEL_DECISION_ALLOW},
      {"'b'.replace('(a)?b', '[$1]') == '[]'", FEMU_CEL_DECISION_ALLOW},
      {"'ab'.replace('(?P<x>a)(?P<yy>b)', '${yy}${x}') == 'ba'", FEMU_CEL_DECISION_ALLOW},
      {"'a'.replace('(?P<x>a)', '${y}') == 'a'", FEMU_CEL_DECISION_SOFT_ERROR},
      {"'a'.replace('(?P<x>a)', '${x') == 'a'", FEMU_CEL_DECISION_SOFT_ERROR},

      /* Regex syntax of RE2/J. */
      {"'ab'.matches('(?P<name>a)b')", FEMU_CEL_DECISION_ALLOW},
      {"'a.b'.matches('\\\\Qa.b\\\\E') && !'axb'.matches('\\\\Qa.b\\\\E')", FEMU_CEL_DECISION_ALLOW},
      {"'A'.matches('\\\\101') && 'A'.matches('[\\\\101]')", FEMU_CEL_DECISION_ALLOW},
      {"'a{2x}'.matches('a{2x}')", FEMU_CEL_DECISION_ALLOW},
      {"'a'.matches('(((((((((((((((((((((a)))))))))))))))))))))' + '')", FEMU_CEL_DECISION_SOFT_ERROR},
      {"'a'.matches('((((((((((((((((((((a))))))))))))))))))))')", FEMU_CEL_DECISION_ALLOW},
  };
  check_cel_probe_claims(&arena, kClaims, sizeof(kClaims) / sizeof(kClaims[0]), FEMU_CEL_METHOD_GET);
  femu_arena_destroy(&arena);
}

static femu_re2_err_t jp_compile(const char *pattern, femu_re2_prog_t *prog) {
  return femu_re2_compile(femu_slice_from_cstr(pattern), prog);
}

static bool jp_full(const char *pattern, const char *subject) {
  femu_re2_prog_t prog;
  bool matched = false;
  CHECK(jp_compile(pattern, &prog) == FEMU_RE2_OK);
  CHECK(femu_re2_is_full_match(&prog, femu_slice_from_cstr(subject), &matched) == FEMU_RE2_OK);
  femu_re2_destroy(&prog);
  return matched;
}

static FEMU_TEST_NOINLINE void test_re2_java_syntax(void) {
  femu_re2_prog_t prog;
  char pattern[FEMU_RE2_MAX_PATTERN_BYTES + 2U];

  /* 20 nested groups compile and 21 do not, whatever their kind. */
  for (unsigned named = 0U; named < 2U; named++) {
    for (size_t depth = 20U; depth <= 21U; depth++) {
      size_t at = 0U;
      for (size_t i = 0U; i < depth; i++)
        at += (size_t)snprintf(pattern + at, sizeof(pattern) - at, named ? "(?P<g%zu>" : "(", i);
      pattern[at++] = 'a';
      memset(pattern + at, ')', depth);
      pattern[at + depth] = '\0';
      if (depth == 20U) CHECK(jp_full(pattern, "a"));
      else CHECK(jp_compile(pattern, &prog) == FEMU_RE2_ERR_NESTING_TOO_DEEP);
    }
  }

  /* 4096 bytes compile, 4097 do not; a pattern of that length may be all literals or all quoted. */
  memset(pattern, 'a', 4097U);
  pattern[4096] = '\0';
  CHECK(jp_full(pattern, pattern));
  pattern[4096] = 'a';
  pattern[4097] = '\0';
  CHECK(jp_compile(pattern, &prog) == FEMU_RE2_ERR_PATTERN_TOO_LONG);
  memset(pattern, '.', 4096U);
  memcpy(pattern, "\\Q", 2U);
  pattern[4096] = '\0';
  CHECK(jp_full(pattern, pattern + 2));
  /* Alternatives do not nest: a long list of them needs no deep recursion, and the leftmost one wins. */
  for (size_t i = 0U; i < 4096U; i++) pattern[i] = i % 2U ? '|' : (char)('a' + (i / 2U) % 26U);
  pattern[4095] = 'z';
  pattern[4096] = '\0';
  CHECK(jp_full(pattern, "q") && !jp_full(pattern, "0"));
  CHECK(jp_full("a|b||c", "") && jp_full("(?:ab|cd|ef)+", "efabcd") && !jp_full("(?:ab|cd|ef)+", "efabc"));

  /* Copies of an empty body cost nothing, however they nest. */
  CHECK(jp_full("(?:(?:(?:(?:(?:(?:){1000}){1000}){1000}){1000}){1000}){1000}a", "a"));

  /* Names: letters, digits and `_`, each used once. */
  CHECK(jp_full("(?P<a_1>x)(?P<A_1>y)(?P<1>z)", "xyz"));
  static const char *const kRefused[] = {"(?P<>a)", "(?P<a>b)(?P<a>c)", "(?P<a-b>c)", "(?P<a", "(?P<a>b", "(?P=a)", "(?P>a)",
                                         "(?P", "(?<a>b)", "(?<=a)", "(?<!a)", "(?=a)", "(?!a)", "(?>a)", "(?u)a", "\\1",
                                         "\\8", "\\18(", "\\9", "(a)\\1", "a{1001}", "a{2,1}", "a{0,1001}", "a**"};
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    if (jp_compile(kRefused[i], &prog) == FEMU_RE2_OK) {
      fprintf(stderr, "regex %s compiled\n", kRefused[i]);
      CHECK(false);
    }
  }

  static const struct { const char *pattern, *subject, *miss; } kLiteral[] = {
      {"\\101", "A", "101"}, {"\\1018", "A8", "A"}, {"\\1011", "A1", "A"}, {"\\12", "\n", "12"}, {"\\012", "\n", "12"},
      {"\\129", "\n9", "\n"}, {"\\777", "\307\277", "777"}, {"[\\101-\\103]", "B", "D"},
      {"a{2x}", "a{2x}", "aax}"}, {"a{", "a{", "a"}, {"a{}", "a{}", "a"}, {"a{,2}", "a{,2}", "aa"}, {"a{2", "a{2", "aa"},
      {"a{2,", "a{2,", "aa"}, {"a{2,x}", "a{2,x}", "aa"}, {"a{02}", "a{02}", "aa"}, {"a{1,02}", "a{1,02}", "aa"},
      {"a{2,3x", "a{2,3x", "aa"}, {"a{x}+", "a{x}}", "a{x"}, {"a{99999999999999999999999x}", "a{99999999999999999999999x}", "a"},
      {"a{0}", "", "a"}, {"a{2}", "aa", "a{2}"}, {"a{1,2}", "aa", "aaa"}, {"a{2,}", "aaaa", "a"}, {"a{10}", "aaaaaaaaaa", "a"},
      {"\\Qa+(b\\E+", "a+(bb", "a+(b)"}, {"\\Q\\E", "", "\\"}, {"x\\Q[z", "x[z", "xz"},
  };
  for (size_t i = 0U; i < sizeof(kLiteral) / sizeof(kLiteral[0]); i++) {
    if (!jp_full(kLiteral[i].pattern, kLiteral[i].subject) || jp_full(kLiteral[i].pattern, kLiteral[i].miss)) {
      fprintf(stderr, "regex %s\n", kLiteral[i].pattern);
      CHECK(false);
    }
  }

  /* A group past the recorded ones exists, so a reference to it is refused rather than read as shorter or empty. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_slice_t out;
  CHECK(jp_compile("(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(a)(b)(c)", &prog) == FEMU_RE2_OK);
  CHECK(prog.num_groups == FEMU_RE2_MAX_GROUPS && prog.group_count == 17U);
  femu_slice_t text = femu_slice_from_cstr("aaaaaaaaaaaaaaabc");
  CHECK(femu_re2_replace_all(&prog, text, femu_slice_from_cstr("$16$18"), &arena, &out) == FEMU_RE2_OK);
  CHECK(femu_slice_eq(out, femu_slice_from_cstr("ba8")));
  CHECK(femu_re2_replace_all(&prog, text, femu_slice_from_cstr("$17"), &arena, &out) == FEMU_RE2_ERR_STATE_LIMIT);
  femu_re2_destroy(&prog);
  femu_arena_destroy(&arena);
}

typedef struct {
  femu_cow_btree_t tree;
  femu_services_t svc;
  femu_arena_t arena;
  femu_i128_t now;
  femu_slice_t body;
} jp_env_t;

static void jp_init(jp_env_t *e) {
  memset(e, 0, sizeof(*e));
  femu_btree_init(&e->tree);
  CHECK(femu_services_init(&e->svc, &e->tree));
  CHECK(femu_arena_init(&e->arena, 262144U));
  e->now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
}

static void jp_destroy(jp_env_t *e) {
  femu_services_destroy(&e->svc);
  femu_btree_destroy(&e->tree);
  femu_arena_destroy(&e->arena);
}

static void jp_json_text(char *out, size_t cap, femu_slice_t s) {
  size_t at = 0U;
  out[at++] = '"';
  for (size_t i = 0U; i < s.len; i++) {
    CHECK(at + 8U < cap);
    if (s.ptr[i] < 32U || s.ptr[i] == '"' || s.ptr[i] == '\\') at += (size_t)snprintf(out + at, cap - at, "\\u%04x", s.ptr[i]);
    else out[at++] = (char)s.ptr[i];
  }
  out[at++] = '"';
  out[at] = '\0';
}

/* Answers `op(<field v>, pattern)` for a document whose `v` is the subject, the shape production recorded; `*value` is the answer when the status is 200. */
static uint32_t jp_regex(jp_env_t *e, bool strict, const char *op, femu_slice_t subject, femu_slice_t pattern,
                         const femu_json_val_t **value) {
  static char text[40000], quoted[39000], request[90000];
  e->svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
  jp_json_text(text, sizeof(text), subject);
  jp_json_text(quoted, sizeof(quoted), pattern);
  int n = snprintf(request, sizeof(request), "{\"fields\":{\"v\":{\"stringValue\":%s}}}", text);
  CHECK(n > 0 && (size_t)n < sizeof(request));
  CHECK(fsc_req(&e->svc, &e->arena, e->now, "PATCH", FSC_DOCS "/rx/a", "", "owner", request, &e->body) == 200U);
  n = snprintf(request, sizeof(request),
                   "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/rx\"}]},"
                   "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"r\":{\"functionValue\":{\"name\":\"%s\",\"args\":["
                   "{\"fieldReferenceValue\":\"v\"},{\"stringValue\":%s}]}}}}}]}]}}}", op, quoted);
  CHECK(n > 0 && (size_t)n < sizeof(request));
  uint32_t status = fsc_req(&e->svc, &e->arena, e->now, "POST", FSC_DOCS ":executePipeline", "", "owner", request, &e->body);
  *value = NULL;
  if (status != 200U) return status;
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(&e->arena, sizeof(*root));
  CHECK(root != NULL && femu_json_parse(e->body, &e->arena, root) == FEMU_JSON_OK);
  const femu_json_val_t *at = root->kind == FEMU_JSON_ARRAY ? &root->u.array_val.items[0] : root;
  at = femu_json_object_get(at, femu_slice_from_cstr("results"));
  CHECK(at != NULL && at->kind == FEMU_JSON_ARRAY && at->u.array_val.count == 1U);
  at = femu_json_object_get(&at->u.array_val.items[0], femu_slice_from_cstr("fields"));
  CHECK(at != NULL);
  *value = femu_json_object_get(at, femu_slice_from_cstr("r"));
  CHECK(*value != NULL);
  return status;
}

/* Whether a returned Value is the recorded outcome `want` ({kind, value | items}). */
static bool jp_outcome(const femu_json_val_t *want, const femu_json_val_t *got) {
  femu_slice_t kind = femu_json_object_get(want, femu_slice_from_cstr("kind"))->u.str_val;
  const femu_json_val_t *value = femu_json_object_get(want, femu_slice_from_cstr("value"));
  if (femu_slice_eq(kind, femu_slice_from_cstr("null"))) return femu_json_object_get(got, femu_slice_from_cstr("nullValue")) != NULL;
  if (femu_slice_eq(kind, femu_slice_from_cstr("bool"))) {
    const femu_json_val_t *b = femu_json_object_get(got, femu_slice_from_cstr("booleanValue"));
    return b != NULL && b->u.bool_val == value->u.bool_val;
  }
  if (femu_slice_eq(kind, femu_slice_from_cstr("string"))) {
    const femu_json_val_t *s = femu_json_object_get(got, femu_slice_from_cstr("stringValue"));
    return s != NULL && femu_slice_eq(s->u.str_val, value->u.str_val);
  }
  CHECK(femu_slice_eq(kind, femu_slice_from_cstr("array")));
  const femu_json_val_t *items = femu_json_object_get(want, femu_slice_from_cstr("items"));
  const femu_json_val_t *array = femu_json_object_get(got, femu_slice_from_cstr("arrayValue"));
  if (array == NULL) return false;
  const femu_json_val_t *values = femu_json_object_get(array, femu_slice_from_cstr("values"));
  size_t count = values == NULL ? 0U : values->u.array_val.count;
  if (count != items->u.array_val.count) return false;
  for (size_t i = 0U; i < count; i++) {
    if (!jp_outcome(&items->u.array_val.items[i], &values->u.array_val.items[i])) return false;
  }
  return true;
}

static FEMU_TEST_NOINLINE void test_pipeline_regex_production(void) {
  static const char *const kOps[] = {"regex_contains", "regex_match", "regex_find", "regex_find_all"};
  jp_env_t e;
  jp_init(&e);
  e.svc.profile.firestore_enterprise = true;

  /* 1. Every recorded production answer, in both profiles. */
  FILE *file = fopen("test/data/firestore/pipeline-regex-production.json", "rb");
  static uint8_t json[65536];
  CHECK(file != NULL);
  size_t len = fread(json, 1U, sizeof(json), file);
  CHECK(feof(file) && fclose(file) == 0);
  femu_arena_t rows_arena;
  CHECK(femu_arena_init(&rows_arena, 262144U));
  femu_json_val_t rows;
  CHECK(femu_json_parse(femu_slice_from_bytes(json, len), &rows_arena, &rows) == FEMU_JSON_OK);
  CHECK(rows.kind == FEMU_JSON_ARRAY && rows.u.array_val.count == 68U);
  size_t failures = 0U, answers = 0U;
  for (size_t r = 0U; r < rows.u.array_val.count; r++) {
    const femu_json_val_t *row = &rows.u.array_val.items[r];
    femu_slice_t subject = femu_json_object_get(row, femu_slice_from_cstr("subject"))->u.str_val;
    femu_slice_t pattern = femu_json_object_get(row, femu_slice_from_cstr("pattern"))->u.str_val;
    const femu_json_val_t *recorded = femu_json_object_get(row, femu_slice_from_cstr("answers"));
    for (size_t op = 0U; op < 4U; op++) {
      const femu_json_val_t *want = femu_json_object_get(recorded, femu_slice_from_cstr(kOps[op]));
      femu_slice_t kind = femu_json_object_get(want, femu_slice_from_cstr("kind"))->u.str_val;
      bool syntax = femu_slice_eq(kind, femu_slice_from_cstr("refused-syntax"));
      bool captures = femu_slice_eq(kind, femu_slice_from_cstr("refused-captures"));
      for (unsigned strict = 0U; strict < 2U; strict++, answers++) {
        femu_arena_reset_state(&e.arena);
        const femu_json_val_t *value;
        uint32_t status = jp_regex(&e, strict != 0U, kOps[op], subject, pattern, &value);
        bool ok = syntax ? status == 400U && fsc_has(e.body, "Unsupported regex syntax.")
                : captures ? status == 400U && fsc_has(e.body, "At most one capture group is supported.")
                           : status == 200U && jp_outcome(want, value);
        if (!ok) {
          fprintf(stderr, "%s %s(%.*s) strict=%u: %u %.*s\n", femu_json_object_get(row, femu_slice_from_cstr("label"))->u.str_val.ptr,
                  kOps[op], (int)pattern.len, pattern.ptr, strict, status, (int)e.body.len, e.body.ptr);
          failures++;
        }
      }
    }
  }
  CHECK(answers == 544U && failures == 0U);

  /* 2. Patterns no recorded row covers: the strict profile says so, the emulator profile evaluates or refuses them.
   * `emulator` is the status there and `hit` the answer of regex_contains. */
  static const struct { const char *pattern, *subject; uint32_t strict, emulator; bool hit; } kPatterns[] = {
      {"(?-u)(?u)k", "k", 200U, 200U, true},
      {"(?i)K", "k", 200U, 200U, true},
      {"(?i)K", "\342\204\252", 200U, 200U, false},
      {"(?i:s)", "\305\277", 200U, 200U, false},
      {"(?i)(a(?-i)b)c", "AbC", 200U, 200U, true},
      {"(?i)(a(?-i)b)c", "ABC", 200U, 200U, false},
      {"\\.\\*\\~\\#\\&\\-", ".*~#&-", 200U, 200U, true},
      {"\\p{Nd}|\\pL", "a", 200U, 200U, true},
      {"(?U)a*b", "aab", 200U, 200U, true},
      {"[^a]", "a", 200U, 200U, false},
      {"[]a]", "]", 200U, 200U, true},
      {"(?m:a)", "a", 400U, 400U, false},
      {"[[:^digit:]]", "a", 400U, 400U, false},
      {"\\n(?m)", "a", 400U, 400U, false},
      {"(a", "a", 400U, 400U, false},
      {"a)", "a", 400U, 400U, false},
      {"[a", "a", 400U, 400U, false},
      {"*a", "a", 400U, 400U, false},
      {"{2}", "a", 400U, 400U, false},
      {"(?i)*", "a", 400U, 400U, false},
      {"(?)a", "a", 400U, 400U, false},
      {"(?", "a", 400U, 400U, false},
      {"\\x4", "a", 400U, 400U, false},
      {"\\x{4", "a", 400U, 400U, false},
      {"\\p", "a", 400U, 400U, false},
      {"\\p{L", "a", 400U, 400U, false},
      {"\\n", "\n", 501U, 200U, true},
      {"\\Aa\\z", "a", 501U, 200U, true},
      {"\\!", "!", 501U, 200U, true},
      {"\\101", "A", 501U, 200U, true},
      {"\\07", "\007", 501U, 200U, true},
      {"\\Qa.\\E", "a.", 501U, 200U, true},
      {"a{2}", "aa", 200U, 200U, true},
      {"(?i)[a-c]", "B", 501U, 200U, true},
      {"(?i)[^a-c]", "B", 501U, 200U, false},
      {"(?i)[k]", "\342\204\252", 501U, 200U, false},
      {"(?i)[\\x{100}k]", "K", 501U, 200U, true},
      {"(?i)\\d", "1", 501U, 200U, true},
      {"\\p{L}", "a", 501U, 200U, true},
      {"\\PL", "a", 501U, 200U, false},
      {"[\\pL]", "a", 501U, 200U, true},
      {"(?i)\\pL", "a", 501U, 200U, true},
      {"[a&&b]", "&", 501U, 200U, true},
      {"[[a]", "[", 501U, 200U, true},
      {"(?U).", "a", 501U, 200U, true},
      {"(?U)a+?", "a", 501U, 200U, true},
      {"(?U)(?:a)+", "a", 501U, 200U, true},
      {"(?is)a", "A", 501U, 200U, true},
      {"(?s:.)", "\n", 501U, 200U, true},
      {"(?-s).", "\n", 501U, 200U, false},
      {"(?i-)a", "A", 501U, 200U, true},
      {"(?<x>a)", "a", 501U, 200U, true},
      {"a{2x}", "a", 501U, 400U, false},
      {"a{1001}", "a", 501U, 400U, false},
      {"(?-)a", "a", 501U, 400U, false},
      {"(?P<1>a)", "a", 501U, 400U, false},
      {"(?P<x>a)(?P<x>b)", "a", 501U, 400U, false},
      {"(?=a)", "a", 501U, 400U, false},
      {"\\8", "a", 501U, 400U, false},
      {"\\q", "a", 501U, 400U, false},
      {"\\xg0", "a", 501U, 400U, false},
      {"[b-a]", "a", 501U, 400U, false},
      {"[[:foo:]]", "a", 501U, 400U, false},
      {"(((((((((((((((((((((a)))))))))))))))))))))", "a", 501U, 501U, false},
  };
  for (size_t i = 0U; i < sizeof(kPatterns) / sizeof(kPatterns[0]); i++) {
    for (unsigned strict = 0U; strict < 2U; strict++) {
      femu_arena_reset_state(&e.arena);
      const femu_json_val_t *value;
      uint32_t want = strict ? kPatterns[i].strict : kPatterns[i].emulator;
      uint32_t status = jp_regex(&e, strict != 0U, "regex_contains", femu_slice_from_cstr(kPatterns[i].subject),
                                 femu_slice_from_cstr(kPatterns[i].pattern), &value);
      bool ok = status == want;
      if (ok && want == 200U) ok = femu_json_object_get(value, femu_slice_from_cstr("booleanValue"))->u.bool_val == kPatterns[i].hit;
      if (ok && want == 400U) ok = fsc_has(e.body, "Unsupported regex syntax.");
      if (ok && want == 501U) ok = fsc_has(e.body, "not observed locally");
      if (!ok) {
        fprintf(stderr, "pattern %s strict=%u: %u %.*s\n", kPatterns[i].pattern, strict, status, (int)e.body.len, e.body.ptr);
        CHECK(false);
      }
    }
  }

  /* 3. A pattern past the local bound is refused as such; one at the bound is evaluated. */
  static uint8_t longest[FEMU_RE2_MAX_PATTERN_BYTES + 1U];
  memset(longest, 'a', sizeof(longest));
  for (unsigned strict = 0U; strict < 2U; strict++) {
    const femu_json_val_t *value;
    femu_arena_reset_state(&e.arena);
    CHECK(jp_regex(&e, strict != 0U, "regex_match", femu_slice_from_bytes(longest, sizeof(longest) - 1U),
                   femu_slice_from_bytes(longest, sizeof(longest) - 1U), &value) == 200U);
    CHECK(femu_json_object_get(value, femu_slice_from_cstr("booleanValue"))->u.bool_val);
    CHECK(jp_regex(&e, strict != 0U, "regex_match", femu_slice_from_cstr("a"), femu_slice_from_bytes(longest, sizeof(longest)),
                   &value) == 501U);
    CHECK(fsc_has(e.body, "regex_match: regex compilation exceeded local resources"));
    /* `like` escapes every special character itself: its pattern keeps matching the text it names. */
    CHECK(jp_regex(&e, strict != 0U, "like", femu_slice_from_cstr("a{2}\\n"), femu_slice_from_cstr("a{2}\\\\_"), &value) == 200U);
    CHECK(femu_json_object_get(value, femu_slice_from_cstr("booleanValue"))->u.bool_val);
  }
  femu_arena_destroy(&rows_arena);
  jp_destroy(&e);
}

static FEMU_TEST_NOINLINE void test_firestore_rest_write_numbers(void) {
  /* The JSON payload of a value, whether production takes the write, and what a read then holds. */
  static const struct { const char *key, *payload; uint32_t status; const char *stored; } kNumbers[] = {
      {"integerValue", "5.0", 200U, "\"integerValue\":\"5\""},
      {"integerValue", "-5.0", 200U, "\"integerValue\":\"-5\""},
      {"integerValue", "5e2", 200U, "\"integerValue\":\"500\""},
      {"integerValue", "5", 200U, "\"integerValue\":\"5\""},
      {"integerValue", "\"5\"", 200U, "\"integerValue\":\"5\""},
      {"integerValue", "5.5", 400U, NULL},
      {"integerValue", "1e19", 400U, NULL},
      {"integerValue", "9223372036854775808", 400U, NULL},
      {"integerValue", "\"5.0\"", 400U, NULL},
      {"integerValue", "true", 400U, NULL},
      {"doubleValue", "\"Infinity\"", 200U, "\"doubleValue\":\"Infinity\""},
      {"doubleValue", "\"-Infinity\"", 200U, "\"doubleValue\":\"-Infinity\""},
      {"doubleValue", "\"NaN\"", 200U, "\"doubleValue\":\"NaN\""},
      {"doubleValue", "\"1.5\"", 200U, "\"doubleValue\":1.5"},
      {"doubleValue", "\"1e999\"", 400U, NULL},
      {"doubleValue", "\"-1e999\"", 400U, NULL},
      {"doubleValue", "\"inf\"", 400U, NULL},
      {"doubleValue", "\"INF\"", 400U, NULL},
      {"doubleValue", "\"+Infinity\"", 400U, NULL},
      {"doubleValue", "\"infinity\"", 400U, NULL},
      {"doubleValue", "\"-nan\"", 400U, NULL},
      {"doubleValue", "\"-NaN\"", 400U, NULL},
      {"doubleValue", "\"nan\"", 400U, NULL},
  };
  jp_env_t e;
  jp_init(&e);
  for (unsigned strict = 0U; strict < 2U; strict++) {
    e.svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
    for (size_t i = 0U; i < sizeof(kNumbers) / sizeof(kNumbers[0]); i++) {
      /* As a field, inside an array and through a commit. */
      static const char *const kShapes[] = {
          "{\"fields\":{\"a\":{\"%s\":%s}}}",
          "{\"fields\":{\"a\":{\"arrayValue\":{\"values\":[{\"%s\":%s}]}}}}",
          "{\"writes\":[{\"update\":{\"name\":\"" FSC_NAME "/n/d\",\"fields\":{\"a\":{\"%s\":%s}}}}]}"};
      for (size_t shape = 0U; shape < 3U; shape++) {
        char request[512];
        femu_arena_reset_state(&e.arena);
        snprintf(request, sizeof(request), kShapes[shape], kNumbers[i].key, kNumbers[i].payload);
        uint32_t status = shape == 2U
            ? fsc_req(&e.svc, &e.arena, e.now, "POST", FSC_DOCS ":commit", "", "owner", request, &e.body)
            : fsc_req(&e.svc, &e.arena, e.now, "PATCH", FSC_DOCS "/n/d", "", "owner", request, &e.body);
        if (status != kNumbers[i].status) {
          fprintf(stderr, "strict=%u %s: %u %.*s\n", strict, request, status, (int)e.body.len, e.body.ptr);
          CHECK(false);
        }
        if (status != 200U) continue;
        CHECK(fsc_req(&e.svc, &e.arena, e.now, "GET", FSC_DOCS "/n/d", "", "owner", "", &e.body) == 200U);
        CHECK(fsc_has(e.body, kNumbers[i].stored));
      }
    }
  }
  jp_destroy(&e);
}
