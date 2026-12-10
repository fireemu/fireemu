/* Realtime Database unit 12b: load-time admission of the regular-expression literals of rules, checked twice.
   The product's check is femu_rtdb_rules_regex_admit (native/rtdb/femu_rtdb_rules_regex.c), asked through
   rt12b_admit (test/rtdb12b/femu_rtdb_regex_probe.h). test/rtdb12b/ holds a second implementation of the same
   decision, written independently from the reference and compiled into the tests only; every literal these suites
   check is put to both, and the two must agree (rx_check_n). The suites that look inside (trees, automata, bounds,
   allocation failures) look inside the second implementation. test/test_main.c includes this file; each suite here
   is listed in FEMU_TEST_SUITES_RTDB_12B and in test/suites/113-rtdb-12b.suite. The expectations are the reference's
   (fireemu-core-database/src/rules/regex_admission/tests.rs, tests/regex_admission.rs) and, in
   test/data/rtdb/regex-admission.golden, the reference's answers for the literals of the recorded rules files and
   of the differential oracle's generators. */

#include "rtdb12b/femu_rtdb_regex_probe.h"
#include "rtdb12b/femu_rtdb_java21_case.c"
#include "rtdb12b/femu_rtdb_regex_admission.c"
#include "rtdb12b/femu_rtdb_regex_admission_dfa.c"

#define FEMU_TEST_SUITES_RTDB_12B(X)       \
  X(test_rtdb_12b_kernels)                 \
  X(test_rtdb_12b_messages)                \
  X(test_rtdb_12b_case_tables)             \
  X(test_rtdb_12b_reader_trees)            \
  X(test_rtdb_12b_reader_grammar_digests)  \
  X(test_rtdb_12b_observed_refusals)       \
  X(test_rtdb_12b_guard_boundaries)        \
  X(test_rtdb_12b_counts)                  \
  X(test_rtdb_12b_canonical_automata)      \
  X(test_rtdb_12b_encoding)                \
  X(test_rtdb_12b_deep_nesting)            \
  X(test_rtdb_12b_limits)                  \
  X(test_rtdb_12b_oom)                     \
  X(test_rtdb_12b_golden)                  \
  X(test_rtdb_12b_product_regressions)

/* --- Helpers --- */

#define RX_RESOURCE "Illegal regular expression, could not determinize efficiently"
#define RX_OOM "Could not check regular expression: allocation failed"
#define RX_CASE_RANGE "Could not check regular expression: case-insensitive range ends at U+FFFF"
#define RX_GRAMMAR "Could not check regular expression: admission grammar disagrees with the literal parser"
#define RX_LIMIT "Could not check regular expression: work limit exceeded"
#define RX_ENCODING "Could not check regular expression: pattern is not UTF-8"

/* Expectations that did not hold, so that one run reports all of them; every suite ends by checking for none. */
static size_t rx_failures = 0U;

/* The product's answers that were a bound of its own rather than the reference's answer. */
static size_t rx_product_limited = 0U;

/* The product against the second implementation's answer `second` for the same literal: the same answer, or a
   bound of the product (which refuses; counted). It never admits what the second implementation refuses. */
static void rx_expect_product(const char *pattern, size_t len, bool ci, femu_rtdb_regex_admission_kind_t second) {
  rt12b_answer_t want;
  switch (second) {
    case FEMU_RTDB_REGEX_ADMITTED: want = RT12B_OK; break;
    case FEMU_RTDB_REGEX_REFUSED_RESOURCE: want = RT12B_RESOURCE; break;
    case FEMU_RTDB_REGEX_REFUSED_CASE_RANGE: want = RT12B_CASE_RANGE; break;
    case FEMU_RTDB_REGEX_REFUSED_GRAMMAR: want = RT12B_GRAMMAR; break;
    case FEMU_RTDB_REGEX_REFUSED_ENCODING: want = RT12B_ENCODING; break;
    default: return; /* a bound of the second implementation: nothing to compare with */
  }
  rt12b_answer_t got = rt12b_admit((const uint8_t *)pattern, len, ci);
  if (got == RT12B_LIMIT) {
    rx_product_limited++;
    return;
  }
  if (got != want) {
    fprintf(stderr, "rtdb-12b: /%.300s/%s: the product answers %s, the second implementation %s\n", pattern,
            ci ? "i" : "", rt12b_name(got), rt12b_name(want));
    rx_failures++;
  }
}

static femu_rtdb_regex_admission_kind_t rx_check_n(const char *pattern, size_t len, bool ci) {
  femu_rtdb_regex_admission_t out;
  memset(&out, 0x5a, sizeof(out));
  CHECK(femu_rtdb_regex_admission_check((const uint8_t *)pattern, len, ci, NULL, &out) == FEMU_RTDB_OK);
  CHECK((out.kind == FEMU_RTDB_REGEX_ADMITTED) == (out.message == NULL));
  if (out.message != NULL) CHECK(strcmp(out.message, femu_rtdb_regex_admission_message(out.kind)) == 0);
  rx_expect_product(pattern, len, ci, out.kind);
  return out.kind;
}

static femu_rtdb_regex_admission_kind_t rx_check(const char *pattern, bool ci) {
  return rx_check_n(pattern, strlen(pattern), ci);
}

static void rx_expect(const char *pattern, bool ci, femu_rtdb_regex_admission_kind_t want) {
  femu_rtdb_regex_admission_kind_t got = rx_check(pattern, ci);
  if (got != want) {
    fprintf(stderr, "rtdb-12b: /%.300s/%s: want kind %d, got %d\n", pattern, ci ? "i" : "", (int)want, (int)got);
    rx_failures++;
  }
}

/* `text` repeated `times` times between `head` and `tail`; free with free(). */
static char *rx_repeat(const char *head, const char *text, size_t times, const char *tail) {
  size_t h = strlen(head), n = strlen(text), t = strlen(tail);
  char *out = (char *)malloc(h + n * times + t + 1U);
  CHECK(out != NULL);
  memcpy(out, head, h);
  for (size_t i = 0U; i < times; i++) memcpy(out + h + i * n, text, n);
  memcpy(out + h + n * times, tail, t + 1U);
  return out;
}

static void rx_debug(const char *pattern, bool ci, bool want_tree, femu_rtdb_regex_admission_debug_t *out) {
  CHECK(femu_rtdb_regex_admission_debug((const uint8_t *)pattern, strlen(pattern), ci, NULL, want_tree, out) ==
        FEMU_RTDB_OK);
}

/* The tree of a literal, checked against the reference's encoding. */
static void rx_expect_tree(const char *pattern, bool ci, const char *want) {
  femu_rtdb_regex_admission_debug_t d;
  rx_debug(pattern, ci, true, &d);
  if (d.tree == NULL || strcmp(d.tree, want) != 0) {
    fprintf(stderr, "rtdb-12b tree of /%.200s/: want %.600s\n  got %.600s\n", pattern, want,
            d.tree != NULL ? d.tree : "(refused)");
    rx_failures++;
  }
  femu_rtdb_regex_admission_debug_free(&d);
}

/* The automaton of an admitted literal and the guard count of its last node (`guard` < 0: none). */
static void rx_expect_normal(const char *pattern, bool ci, const char *normal, long guard) {
  femu_rtdb_regex_admission_debug_t d;
  rx_debug(pattern, ci, false, &d);
  bool ok = d.outcome.kind == FEMU_RTDB_REGEX_ADMITTED && d.normal != NULL &&
            (normal == NULL || strcmp(d.normal, normal) == 0) &&
            (guard < 0 ? !d.has_guard : d.has_guard && d.guard == (uint64_t)guard);
  if (!ok) {
    fprintf(stderr, "rtdb-12b automaton of /%.200s/: want %s guard %ld\n  got kind %d %s guard %s%llu\n", pattern,
            normal != NULL ? normal : "(any)", guard, (int)d.outcome.kind, d.normal != NULL ? d.normal : "(none)",
            d.has_guard ? "" : "none:", (unsigned long long)d.guard);
    rx_failures++;
  }
  femu_rtdb_regex_admission_debug_free(&d);
}

static uint64_t rx_fnv(uint64_t digest, const char *text) {
  for (const char *p = text; *p != '\0'; p++) digest = (digest ^ (uint64_t)(uint8_t)*p) * 1099511628211ULL;
  return digest;
}

#define RX_FNV_BASIS 14695981039346656037ULL

/* --- O1: the kernels --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_kernels(void) {
  /* tests.rs `postincrement_guard_boundary`. */
  CHECK(!femu_rtdb_regex_guard_exceeded(1U, 0U));
  CHECK(femu_rtdb_regex_guard_exceeded(2U, 0U));
  CHECK(!femu_rtdb_regex_guard_exceeded(5001U, 5000U));
  CHECK(femu_rtdb_regex_guard_exceeded(5002U, 5000U));
  CHECK(!femu_rtdb_regex_guard_exceeded(0U, 0U));
  /* tests.rs `counted_repetition_uses_java_signed_integer_domain`. */
  CHECK(femu_rtdb_regex_count_push(0U, 0U) == 0U);
  CHECK(femu_rtdb_regex_count_push(0U, 9U) == 9U);
  CHECK(femu_rtdb_regex_count_push(12U, 3U) == 123U);
  CHECK(femu_rtdb_regex_count_push(214748364U, 7U) == 2147483647U);
  CHECK(femu_rtdb_regex_count_push(214748364U, 8U) == FEMU_RTDB_REGEX_COUNT_OVERFLOW);
  CHECK(femu_rtdb_regex_count_push(214748365U, 0U) == FEMU_RTDB_REGEX_COUNT_OVERFLOW);
  CHECK(femu_rtdb_regex_count_push(214748363U, 9U) == 2147483639U);
  CHECK(femu_rtdb_regex_count_push(FEMU_RTDB_REGEX_COUNT_OVERFLOW, 0U) == FEMU_RTDB_REGEX_COUNT_OVERFLOW);
  CHECK(femu_rtdb_regex_count_push(2147483647U, 0U) == FEMU_RTDB_REGEX_COUNT_OVERFLOW);
  CHECK(femu_rtdb_regex_adjacent(4U, 5U));
  CHECK(!femu_rtdb_regex_adjacent(4U, 6U));
  CHECK(!femu_rtdb_regex_adjacent(4U, 4U));
  CHECK(!femu_rtdb_regex_adjacent(5U, 4U));
  CHECK(femu_rtdb_regex_adjacent(65534U, 65535U));
  CHECK(!femu_rtdb_regex_adjacent(65535U, 0U));
  /* The table lookups on tables of their own. */
  static const femu_rtdb_java21_pair_t ranges[] = {{3U, 5U}, {9U, 9U}, {20U, 30U}};
  static const bool in[] = {false, false, false, true, true, true, false, false, false, true, false};
  for (uint16_t u = 0U; u < 11U; u++) CHECK(femu_rtdb_java21_in_ranges(ranges, 3U, u) == in[u]);
  CHECK(!femu_rtdb_java21_in_ranges(ranges, 3U, 19U) && femu_rtdb_java21_in_ranges(ranges, 3U, 20U));
  CHECK(femu_rtdb_java21_in_ranges(ranges, 3U, 30U) && !femu_rtdb_java21_in_ranges(ranges, 3U, 31U));
  CHECK(!femu_rtdb_java21_in_ranges(ranges, 3U, 65535U) && !femu_rtdb_java21_in_ranges(ranges, 0U, 4U));
  CHECK(!femu_rtdb_java21_in_ranges(ranges, 2U, 25U) && femu_rtdb_java21_in_ranges(ranges, 1U, 3U));
  static const femu_rtdb_java21_pair_t pairs[] = {{2U, 100U}, {4U, 200U}, {7U, 300U}, {9U, 400U}};
  static const uint16_t to[] = {0U, 1U, 100U, 3U, 200U, 5U, 6U, 300U, 8U, 400U, 10U};
  for (uint16_t u = 0U; u < 11U; u++) CHECK(femu_rtdb_java21_mapped(pairs, 4U, u) == to[u]);
  CHECK(femu_rtdb_java21_mapped(pairs, 3U, 9U) == 9U && femu_rtdb_java21_mapped(pairs, 0U, 2U) == 2U);
  CHECK(femu_rtdb_java21_mapped(pairs, 1U, 2U) == 100U && femu_rtdb_java21_mapped(pairs, 4U, 65535U) == 65535U);
  CHECK(rx_failures == 0U);
}

/* --- O2: the kinds and their messages (regex_admission.rs `failure_message`) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_messages(void) {
  CHECK(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_ADMITTED) == NULL);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_REFUSED_RESOURCE), RX_RESOURCE) == 0);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_REFUSED_CASE_RANGE), RX_CASE_RANGE) == 0);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_REFUSED_GRAMMAR), RX_GRAMMAR) == 0);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_REFUSED_LIMIT), RX_LIMIT) == 0);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_REFUSED_ENCODING), RX_ENCODING) == 0);
  CHECK(strcmp(femu_rtdb_regex_admission_message(FEMU_RTDB_REGEX_UNCHECKED_OOM), RX_OOM) == 0);
  CHECK(femu_rtdb_regex_admission_message((femu_rtdb_regex_admission_kind_t)99) != NULL);
  /* tests/regex_admission.rs `ordinary_admitted_patterns_and_short_circuits_still_load` and
     `admission_receives_the_existing_literal_lexer_output`. */
  static const char *const admitted[] = {"^a$", "^(a+?){2}$", "\\W", "^a\\/$", "[\\]a]", "(?a)", "a**", "\\D",
                                         "^[\xf0\x9f\x98\x80]$", "", "^", "$", "^$", "a", "a|b", "()", "(a|))"};
  for (size_t i = 0U; i < sizeof(admitted) / sizeof(admitted[0]); i++) {
    rx_expect(admitted[i], false, FEMU_RTDB_REGEX_ADMITTED);
    rx_expect(admitted[i], true, FEMU_RTDB_REGEX_ADMITTED);
  }
  /* What the shape check refuses before this one and this grammar cannot read either. */
  static const char *const grammar[] = {"^\\s$", "[\\S]", "^(a$", "^a)$", "^a{}$", "^a{1$", "^a{1,2$", "^a{,2}$",
                                        "^[a$", "^[]$", "a^", "a$b", "^^$", "^\\$", "^a|$", "^($", "^a{2147483648}$",
                                        "^a{1,2147483648}$", "^a{99999999999999999999}$", "^a{2147483648,}$", "^[a-$", "(a|)", "^[^]$", "^[]$"};
  for (size_t i = 0U; i < sizeof(grammar) / sizeof(grammar[0]); i++) {
    rx_expect(grammar[i], false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
    rx_expect(grammar[i], true, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  }
  /* tests.rs `nonterminating_case_range_has_a_distinct_admission_error`. */
  rx_expect("^[\xef\xbf\xbe-\xef\xbf\xbf]$", true, FEMU_RTDB_REGEX_REFUSED_CASE_RANGE);
  rx_expect("^[\xef\xbf\xbe-\xef\xbf\xbf]$", false, FEMU_RTDB_REGEX_ADMITTED);
  rx_expect("^\xef\xbf\xbf$", true, FEMU_RTDB_REGEX_ADMITTED);
  rx_expect("^[a-\xef\xbf\xbf]$", true, FEMU_RTDB_REGEX_REFUSED_CASE_RANGE);
  rx_expect("^[\xef\xbf\xbf-a]$", true, FEMU_RTDB_REGEX_ADMITTED);
  rx_expect("^[a-\xef\xbf\xbe]$", true, FEMU_RTDB_REGEX_ADMITTED);
  rx_expect("^.$", true, FEMU_RTDB_REGEX_ADMITTED);
  rx_expect("^[^a]$", true, FEMU_RTDB_REGEX_ADMITTED);
  /* The outcome reports what the check cost. */
  femu_rtdb_regex_admission_t out;
  CHECK(femu_rtdb_regex_admission_check((const uint8_t *)"^(a|b)*c{3}$", 12U, false, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_ADMITTED && out.work > 0U && out.peak_bytes > 0U);
  /* The pattern is `len` bytes, whatever follows them. */
  CHECK(rx_check_n("^a$)", 3U, false) == FEMU_RTDB_REGEX_ADMITTED);
  CHECK(rx_check_n("^a$)", 4U, false) == FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  CHECK(rx_check_n(NULL, 0U, false) == FEMU_RTDB_REGEX_ADMITTED);
  /* The same answers for UTF-16 units; a lone surrogate is a unit like any other. */
  static const uint16_t units[] = {'^', 'a', 0xD83DU, '{', '2', '}', 0xDC00U, '$'};
  CHECK(femu_rtdb_regex_admission_check_units(units, 8U, true, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_ADMITTED && out.message == NULL);
  CHECK(femu_rtdb_regex_admission_check_units(units, 7U, true, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_ADMITTED);
  static const uint16_t range[] = {'^', '[', 'a', '-', 0xFFFFU, ']', '$'};
  CHECK(femu_rtdb_regex_admission_check_units(range, 7U, true, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_REFUSED_CASE_RANGE && strcmp(out.message, RX_CASE_RANGE) == 0);
  CHECK(femu_rtdb_regex_admission_check_units(NULL, 0U, false, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_ADMITTED);
  CHECK(rx_failures == 0U);
}

/* --- O3: the flag `i` (ast.rs `ascii_char` and `ascii_range`, java21_case.rs) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_case_tables(void) {
  /* tests.rs `java21_all_bmp_case_constructor_records`: every unit against the pinned Java 21 record. */
  uint64_t digest = RX_FNV_BASIS;
  for (uint32_t unit = 0U; unit <= 65535U; unit++) {
    char *tree = femu_rtdb_regex_admission_debug_case_char((uint16_t)unit);
    CHECK(tree != NULL);
    char want[64];
    if (femu_rtdb_java21_alphabetic((uint16_t)unit)) {
      snprintf(want, sizeof(want), "U(L(%u),L(%u))", (unsigned)femu_rtdb_java21_lower((uint16_t)unit),
               (unsigned)femu_rtdb_java21_upper((uint16_t)unit));
    } else {
      snprintf(want, sizeof(want), "L(%u)", (unsigned)unit);
    }
    CHECK(strcmp(tree, want) == 0);
    digest = rx_fnv(rx_fnv(digest, tree), "\n");
    free(tree);
  }
  CHECK(digest == 13610395294619413009ULL);
  CHECK(femu_rtdb_java21_alphabetic('A') && femu_rtdb_java21_alphabetic('z') && !femu_rtdb_java21_alphabetic('@'));
  CHECK(!femu_rtdb_java21_alphabetic('[') && !femu_rtdb_java21_alphabetic(0U) && !femu_rtdb_java21_alphabetic(65535U));
  CHECK(femu_rtdb_java21_lower('A') == 'a' && femu_rtdb_java21_upper('a') == 'A');
  CHECK(femu_rtdb_java21_lower('a') == 'a' && femu_rtdb_java21_upper('A') == 'A' && femu_rtdb_java21_lower('1') == '1');
  CHECK(femu_rtdb_java21_lower(0x130U) == 'i' && femu_rtdb_java21_upper(0x17FU) == 'S');
  CHECK(femu_rtdb_java21_upper(0xFF5AU) == 0xFF3AU && femu_rtdb_java21_lower(0xFF3AU) == 0xFF5AU);

  /* tests.rs `ascii_i_character_and_range_construction_matches_actual_jar_trees`. */
  static const struct {
    uint16_t lo, hi;
    const char *want;
  } ranges[] = {
      {65U, 90U, "U(E,U(R(97,122),R(65,90)))"},
      {90U, 97U, "U(U(E,U(R(122,122),R(90,90))),R(90,97))"},
      {33U, 90U, "U(U(E,R(33,64)),U(R(33,122),R(33,90)))"},
      {65U, 97U, "U(U(E,U(R(97,122),R(65,90))),R(65,97))"},
      {97U, 97U, "U(E,U(R(97,97),R(65,65)))"},
      {122U, 97U, "E"},
  };
  for (size_t i = 0U; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
    char *tree = femu_rtdb_regex_admission_debug_case_range(ranges[i].lo, ranges[i].hi);
    CHECK(tree != NULL && strcmp(tree, ranges[i].want) == 0);
    free(tree);
  }
  /* tests.rs `every_ascii_i_range_ast_matches_the_offline_jar_reference_digest`. */
  digest = 0xcbf29ce484222325ULL;
  for (uint16_t lo = 0U; lo < 128U; lo++) {
    for (uint16_t hi = 0U; hi < 128U; hi++) {
      char *tree = femu_rtdb_regex_admission_debug_case_range(lo, hi);
      CHECK(tree != NULL);
      digest = rx_fnv(rx_fnv(digest, tree), "\n");
      free(tree);
    }
  }
  CHECK(digest == 9261829714427812715ULL);
  /* tests.rs `unicode_range_trees_match_pinned_actual_jar`. */
  static const struct {
    uint16_t lo, hi;
    uint64_t want;
  } pinned[] = {
      {127U, 304U, 4244167995726107161ULL},     {304U, 305U, 16992878993420153695ULL},
      {383U, 384U, 9989053418628567423ULL},     {8490U, 8491U, 10980001434733955442ULL},
      {55295U, 55297U, 17496290649030190801ULL}, {65533U, 65534U, 5313257699847433550ULL},
      {0U, 65534U, 14200542552053570895ULL},    {1000U, 100U, 12638217986881231904ULL},
      {65U, 65534U, 17308574090342897842ULL},
  };
  for (size_t i = 0U; i < sizeof(pinned) / sizeof(pinned[0]); i++) {
    char *tree = femu_rtdb_regex_admission_debug_case_range(pinned[i].lo, pinned[i].hi);
    CHECK(tree != NULL);
    CHECK(rx_fnv(RX_FNV_BASIS, tree) == pinned[i].want);
    free(tree);
  }
  /* tests.rs `only_case_range_constructor_with_maximum_endpoint_is_nonterminating`. */
  CHECK(femu_rtdb_regex_admission_debug_case_range(65534U, 65535U) == NULL);
  CHECK(femu_rtdb_regex_admission_debug_case_range(65535U, 65535U) == NULL);
  char *last = femu_rtdb_regex_admission_debug_case_char(65535U);
  CHECK(last != NULL && strcmp(last, "L(65535)") == 0);
  free(last);
  CHECK(rx_failures == 0U);
}

/* --- O4: the reader (reader.rs; tests.rs `canonical_literal_reader_matches_independent_jar_grammar_cases`) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_reader_trees(void) {
  static const struct {
    const char *source;
    bool ci;
    const char *want;
  } cases[] = {
      {"^a**$", false, "T(T(L(97)))"},
      {"^a+?$", false, "O(M(1,L(97)))"},
      {"^(|a)$", false, "S(124,97)"},
      {"^(a|))$", false, "U(L(97),L(41))"},
      {"^[a-\\d]$", false, "R(97,100)"},
      {"^[\\\\a]$", false, "L(97)"},
      {"^\\W$", false, "N(U(U(R(48,57),R(97,122)),U(R(65,90),L(95))))"},
      {"^\\w$", false, "U(U(R(48,57),R(97,122)),U(R(65,90),L(95)))"},
      {"^\\D$", true, "N(R(48,57))"},
      {"^\\d$", true, "R(48,57)"},
      {"^\\n$", false, "L(110)"},
      {"^\"$", false, "L(34)"},
      {"^a{2147483647}$", false, "B(2147483647,2147483647,L(97))"},
      {"^a{0000000000000000000000000000000000000000000001}$", false, "B(1,1,L(97))"},
      {"^a{2,1}$", false, "B(2,1,L(97))"},
      {"^a{2,}$", false, "M(2,L(97))"},
      {"^a{2,3}$", false, "B(2,3,L(97))"},
      {"^a{0}$", false, "B(0,0,L(97))"},
      {"^\xf0\x9f\x98\x80$", false, "S(55357,56832)"},
      {"^[\xef\xbf\xbe-\xef\xbf\xbf]$", false, "R(65534,65535)"},
      {"^$", false, "S()"},
      {"", false, "C(T(A),T(A))"},
      {"^", false, "T(A)"},
      {"$", false, "T(A)"},
      {"^abc$", false, "S(97,98,99)"},
      {"a|b", false, "U(C(T(A),L(97)),C(L(98),T(A)))"},
      {"^[A-Z]$", true, "U(E,U(R(97,122),R(65,90)))"},
      {"^[Z-a]$", true, "U(U(E,U(R(122,122),R(90,90))),R(90,97))"},
      {"^a$", true, "U(L(97),L(65))"},
      {"^\xc4\xb0$", true, "U(L(105),L(304))"},
      {"^-$", true, "L(45)"},
      {"^\\a$", true, "U(L(97),L(65))"},
      {"^[a]$", true, "U(L(97),L(65))"},
      {"^[\\a]$", true, "U(L(97),L(65))"},
      {"^[a-]$", true, "U(U(L(97),L(65)),L(45))"},
      {"^[a-]$", false, "U(L(97),L(45))"},
      {"^[\\d-a]$", false, "U(U(R(48,57),L(45)),L(97))"},
      {"^[ab]$", false, "U(L(97),L(98))"},
      {"^[abc]$", false, "U(U(L(97),L(98)),L(99))"},
      {"^[^a]$", false, "I(A,N(L(97)))"},
      {"^[^\\W]$", false, "I(A,N(N(U(U(R(48,57),R(97,122)),U(R(65,90),L(95))))))"},
      {"^[\\]-a]$", false, "R(93,97)"},
      {"^[a-\\]]$", false, "R(97,93)"},
      {"^[^^]$", false, "I(A,N(L(94)))"},
      {"^[$]$", false, "L(36)"},
      {"^.$", false, "A"},
      {"^()$", false, "S()"},
      {"^()a$", false, "S(97)"},
      {"^(a)(b)$", false, "S(97,98)"},
      {"^a|b|c$", false, "U(L(97),U(L(98),L(99)))"},
      {"^a.b$", false, "C(L(97),C(A,L(98)))"},
      {"^ab.cd$", false, "C(S(97,98),C(A,S(99,100)))"},
      {"^(.a)b$", false, "C(A,S(97,98))"},
      {"^a(b.)$", false, "C(S(97,98),A)"},
      {"^(.a)(b.)$", false, "C(C(A,L(97)),C(L(98),A))"},
      {"^.(a)(b)$", false, "C(A,S(97,98))"},
      {"^(a.)b$", false, "C(C(L(97),A),L(98))"},
      {"^a*b$", false, "C(T(L(97)),L(98))"},
      {"^a?*+$", false, "M(1,T(O(L(97))))"},
      {"^(a|b)c$", false, "C(U(L(97),L(98)),L(99))"},
      {"^((a))$", false, "L(97)"},
      {"^(a|(b|c))$", false, "U(L(97),U(L(98),L(99)))"},
      {"^*$", false, "L(42)"},
      {"^{$", false, "L(123)"},
      {"^a|*$", false, "U(L(97),L(42))"},
      {"^\\.$", false, "L(46)"},
      {"^\\\\$", false, "L(92)"},
      {"^a{1,}{2}$", false, "B(2,2,M(1,L(97)))"},
      {"^\xed\x9f\xbf\xee\x80\x80$", false, "S(55295,57344)"},
      {"a", false, "C(T(A),C(L(97),T(A)))"},
      {"^a", false, "C(L(97),T(A))"},
      {"a$", false, "C(T(A),L(97))"},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    rx_expect_tree(cases[i].source, cases[i].ci, cases[i].want);
  }
  /* A refused literal has no tree. */
  femu_rtdb_regex_admission_debug_t d;
  rx_debug("^a{2147483648}$", false, true, &d);
  CHECK(d.tree == NULL && d.normal == NULL && d.outcome.kind == FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  CHECK(strcmp(d.outcome.message, RX_GRAMMAR) == 0);
  femu_rtdb_regex_admission_debug_free(&d);
  /* tests.rs `reader_has_no_prototype_group_or_source_length_refusal` and `..._branch_class_or_repeat_part_refusal`. */
  char *deep_open = rx_repeat("^(", "(", 9999U, "a");
  char *deep = rx_repeat(deep_open, ")", 10000U, "$");
  rx_expect(deep, false, FEMU_RTDB_REGEX_ADMITTED);
  free(deep);
  free(deep_open);
  char *text = rx_repeat("^", "a", 30000U, "$");
  rx_expect(text, false, FEMU_RTDB_REGEX_ADMITTED);
  free(text);
  text = rx_repeat("^a", "|a", 299U, "$");
  rx_expect(text, false, FEMU_RTDB_REGEX_ADMITTED);
  free(text);
  text = rx_repeat("^[", "a", 300U, "]$");
  rx_expect(text, false, FEMU_RTDB_REGEX_ADMITTED);
  free(text);
  /* tests.rs `a_large_reader_class_does_not_require_large_complement_storage`. */
  text = rx_repeat("^[^", "a", 20001U, "]$");
  rx_expect_normal(text, false, "G:0-[0-96:1,98-65535:1,]1+[]", -1L);
  free(text);
  CHECK(rx_failures == 0U);
}

/* tests.rs `iterative_reader_matches_9331_actual_jar_short_grammar_trees`: every text of up to five of `a|()*?`. */
static void rx_grammar_visit(char *source, size_t at, size_t remaining, uint64_t *digest) {
  if (remaining != 0U) {
    static const char alphabet[] = "a|()*?";
    for (size_t i = 0U; i < 6U; i++) {
      source[at] = alphabet[i];
      rx_grammar_visit(source, at + 1U, remaining - 1U, digest);
    }
    return;
  }
  source[at] = '$';
  source[at + 1U] = '\0';
  femu_rtdb_regex_admission_debug_t d;
  CHECK(femu_rtdb_regex_admission_debug((const uint8_t *)source, at + 1U, false, NULL, true, &d) == FEMU_RTDB_OK);
  if (d.tree != NULL) {
    *digest = rx_fnv(rx_fnv(rx_fnv(*digest, "OK\t"), d.tree), "\n");
    CHECK(d.outcome.kind == FEMU_RTDB_REGEX_ADMITTED);
  } else {
    CHECK(d.outcome.kind == FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
    *digest = rx_fnv(*digest, "SYNTAX\n");
  }
  femu_rtdb_regex_admission_debug_free(&d);
}

static FEMU_TEST_NOINLINE void test_rtdb_12b_reader_grammar_digests(void) {
  static const uint64_t want[] = {3055408861054588246ULL, 7204934046240591565ULL, 5236810536733279ULL,
                                  7751056885520992922ULL, 5032910289307481147ULL, 4491928091250344226ULL};
  for (size_t length = 0U; length < 6U; length++) {
    char source[16] = "^";
    uint64_t digest = RX_FNV_BASIS;
    rx_grammar_visit(source, 1U, length, &digest);
    CHECK(digest == want[length]);
  }
  CHECK(rx_failures == 0U);
}

/* --- O5: the literals the official emulator refused (tests.rs OBSERVED_*, tests/regex_admission.rs OBSERVED) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_observed_refusals(void) {
  FILE *fp = rt1_open_corpus("regex-admission-trees.txt");
  static char line[8192];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *pattern = strchr(line, '\t');
    CHECK(pattern != NULL);
    *pattern++ = '\0';
    char *tree = strchr(pattern, '\t');
    CHECK(tree != NULL);
    *tree++ = '\0';
    bool ci = strcmp(line, "1") == 0;
    rx_expect_tree(pattern, ci, tree);
    femu_rtdb_regex_admission_t out;
    CHECK(femu_rtdb_regex_admission_check((const uint8_t *)pattern, strlen(pattern), ci, NULL, &out) == FEMU_RTDB_OK);
    CHECK(out.kind == FEMU_RTDB_REGEX_REFUSED_RESOURCE && strcmp(out.message, RX_RESOURCE) == 0);
    rows++;
  }
  fclose(fp);
  CHECK(rows == 4U);
  CHECK(rx_failures == 0U);
}

/* --- O6: the guard (regex_admission.rs `guard_count`; tests.rs symbolic_* and canonical_huge_*) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_guard_boundaries(void) {
  /* `ast_compound_nodes_retain_constructor_observations`. */
  rx_expect_normal("^ab$", false, "S:0061,0062", -1L);
  rx_expect_normal("^a{1}$", false, "G:0-[97-97:1,]1+[]", -1L);
  rx_expect_normal("^[aa]$", false, "G:0-[97-97:1,]1+[]", 3L);
  rx_expect_normal("^()*$", false, "G:0+[]", 2L);
  rx_expect_normal("^a+$", false, "G:0-[97-97:1,]1+[97-97:1,]", 4L);
  /* The oracle cases of tests.rs that a literal can spell. */
  rx_expect_normal("^a?$", false, "G:0+[97-97:1,]1+[]", 3L);
  rx_expect_normal("^a*$", false, "G:0+[97-97:0,]", 3L);
  rx_expect_normal("^a{0,2}$", false, "G:0+[97-97:1,]1+[97-97:2,]2+[]", 4L);
  rx_expect_normal("^a{2}$", false, "G:0-[97-97:1,]1-[97-97:2,]2+[]", 4L);
  rx_expect_normal("^(){2}$", false, "G:0+[]", 2L);
  rx_expect_normal("^a{1}b$", false, "G:0-[97-97:1,]1-[98-98:2,]2+[]", 4L);
  rx_expect_normal("^$", false, "S:", -1L);
  rx_expect_normal("^a{0}$", false, "S:", -1L);
  rx_expect_normal("^a{2,1}$", false, "G:0-[]", -1L);
  /* `minimum_parent_guard_keeps_the_unminimized_star_tail`. */
  rx_expect_normal("^(a*b?)+$", false, "G:0+[97-98:0,]", 6L);
  /* `canonical_huge_nullable_minimum_is_not_an_implicit_copy_limit` and `symbolic_minimum_huge_*`. */
  rx_expect_normal("^(a*){2147483647,}$", false, "G:0+[97-97:0,]", 3L);
  rx_expect_normal("^(){2147483647,}$", false, "G:0+[]", 2L);
  rx_expect_normal("^a{0,}$", false, "G:0+[97-97:0,]", 3L);
  rx_expect_normal("^a{4998,}$", false, NULL, 5001L);
  rx_expect("^a{4999,}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^a{2147483647,}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  /* `symbolic_nullable_huge_counts_preserve_constant_construction_cost`. */
  static const char *const nullable[] = {"^(a*){2}$",    "^(a*){0,2}$",    "^(a*){1,2}$",   "^(a*){5000}$", "^(a*){0,5000}$",
                                         "^(a*){1,5000}$", "^(a*){2147483647}$", "^(a*){0,2147483647}$",
                                         "^(a*){1,2147483647}$"};
  for (size_t i = 0U; i < sizeof(nullable) / sizeof(nullable[0]); i++) {
    rx_expect_normal(nullable[i], false, "G:0+[97-97:0,]", 3L);
  }
  rx_expect_normal("^(){2147483647}$", false, "G:0+[]", 2L);
  /* `symbolic_nonnullable_huge_counts_follow_the_actual_chain_guard`. */
  rx_expect_normal("^a{4999}$", false, NULL, 5001L);
  rx_expect("^a{5000}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^a{2147483647}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^a{0,2147483647}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  /* `symbolic_nullable_progress_is_not_silently_clamped`: root, M suffixes of each family, and the sink. */
  rx_expect_normal("^(a*b?){2}$", false, NULL, 6L);
  rx_expect_normal("^(a*b?){3}$", false, NULL, 8L);
  rx_expect_normal("^(a*b?){10}$", false, NULL, 22L);
  rx_expect_normal("^(a*b?){2499}$", false, NULL, 5000L);
  rx_expect("^(a*b?){2500}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^(a*b?){2147483647}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  /* `locally_swept_unique_word_reaches_true_admitted_guard_boundary`: a chain of L units visits L + 2 subsets. A
     literal alone takes no guard; an empty group in braces after it makes the chain a graph that does. */
  char *word = rx_repeat("^", "a", 4999U, "(){1}$");
  rx_expect_normal(word, false, NULL, 5001L);
  free(word);
  word = rx_repeat("^", "a", 5000U, "(){1}$");
  rx_expect(word, false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  free(word);
  word = rx_repeat("^", "a", 4998U, "b?$");
  rx_expect_normal(word, false, NULL, 5001L);
  free(word);
  word = rx_repeat("^", "a", 4999U, "b?$");
  rx_expect(word, false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  free(word);
  word = rx_repeat("^(", "a", 4999U, ")?$");
  rx_expect_normal(word, false, NULL, 5001L);
  free(word);
  word = rx_repeat("^(", "a", 5000U, ")?$");
  rx_expect(word, false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  free(word);
  word = rx_repeat("^(", "a", 4999U, ")*$");
  rx_expect_normal(word, false, NULL, 5001L);
  free(word);
  word = rx_repeat("^(", "a", 5000U, ")*$");
  rx_expect(word, false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  free(word);
  /* Subsets that double with every unit: 2^k + 1 of them (the subsets that hold the loop state, and none). */
  rx_expect_normal("^[ab]*a[ab]{10}$", false, NULL, 2049L);
  rx_expect_normal("^[ab]*a[ab]{11}$", false, NULL, 4097L);
  rx_expect("^[ab]*a[ab]{12}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^(a|b)*a(a|b){20}c$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  /* A union of words: the root, each state past it, and the empty subset. */
  word = rx_repeat("^(b|", "a", 4998U, ")$");
  rx_expect_normal(word, false, NULL, 5001L);
  free(word);
  word = rx_repeat("^(b|", "a", 4999U, ")$");
  rx_expect(word, false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  free(word);
  /* A refusal anywhere refuses the literal, also under a count of zero (`canonical_resource_children_are_compiled_
     before_zero_or_intersection_operations`). */
  rx_expect("^(a{5000}){0}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^b|(a{5000}){0}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect_normal("^(a{4999}){0}$", false, "S:", -1L);
  CHECK(rx_failures == 0U);
}

/* --- O7: counts (regex_admission.rs `jar_integer`; symbolic.rs and minimum.rs shortcuts) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_counts(void) {
  rx_expect("^a{2147483647}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE);
  rx_expect("^a{2147483648}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{4294967296}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{4294967297}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{0,2147483648}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect_normal("^(a*){000000000000000000002147483647}$", false, "G:0+[97-97:0,]", 3L);
  rx_expect_normal("^a{00003}$", false, "G:0-[97-97:1,]1-[97-97:2,]2-[97-97:3,]3+[]", 5L);
  /* A count needs a digit; a comma with nothing after it is "at least". */
  rx_expect("^a{,}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{1,a}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{1 }$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect("^a{1,2,3}$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  rx_expect_normal("^a{1,}$", false, "G:0-[97-97:1,]1+[97-97:1,]", 4L);
  /* symbolic.rs `construct`: the shortcuts take no guard. */
  rx_expect_normal("^a{3,2}$", false, "G:0-[]", -1L);
  rx_expect_normal("^(a|b){0}$", false, "S:", -1L);
  rx_expect_normal("^[ab]{1}$", false, "G:0-[97-98:1,]1+[]", -1L);
  rx_expect_normal("^[b-a]{2}$", false, "G:0-[]", -1L);
  rx_expect_normal("^[b-a]{3,3}$", false, "G:0-[]", -1L);
  /* An empty child under `{1,2}`, `{0,2}` and `{0,}` is counted: the first key and the dead one. */
  rx_expect_normal("^[b-a]{1,2}$", false, "G:0-[]", 2L);
  rx_expect_normal("^[b-a]{0,2}$", false, "G:0+[]", 2L);
  rx_expect_normal("^[b-a]{0,}$", false, "G:0+[]", 2L);
  /* minimum.rs `construct`: a positive minimum of an empty child is empty without a guard. */
  rx_expect_normal("^[b-a]{1,}$", false, "G:0-[]", -1L);
  rx_expect_normal("^[b-a]+$", false, "G:0-[]", -1L);
  /* Exact, at least, and ranges of a two-unit word. */
  rx_expect_normal("^(ab){2}$", false, "G:0-[97-97:1,]1-[98-98:2,]2-[97-97:3,]3-[98-98:4,]4+[]", 6L);
  rx_expect_normal("^(ab){1,2}$", false, "G:0-[97-97:1,]1-[98-98:2,]2+[97-97:3,]3-[98-98:4,]4+[]", 6L);
  rx_expect_normal("^(ab){2,}$", false, "G:0-[97-97:1,]1-[98-98:2,]2-[97-97:3,]3-[98-98:4,]4+[97-97:3,]", 8L);
  rx_expect_normal("^(ab){0,1}$", false, "G:0+[97-97:1,]1-[98-98:2,]2+[]", 4L);
  rx_expect_normal("^(a?){3}$", false, "G:0+[97-97:1,]1+[97-97:2,]2+[97-97:3,]3+[]", 5L);
  rx_expect_normal("^(a?){2,}$", false, "G:0+[97-97:0,]", 5L);
  rx_expect_normal("^(a|ab){2}$", false, "G:0-[97-97:1,]1-[97-97:2,98-98:3,]2+[98-98:4,]3-[97-97:2,]4+[]", 6L);
  rx_expect_normal("^(a|ab){2,}$", false, NULL, 8L);
  CHECK(rx_failures == 0U);
}

/* --- O8: every automaton is the minimal one, so literals of one language give one automaton (minimize.rs) --- */

static void rx_expect_same(const char *a, bool a_ci, const char *b, bool b_ci) {
  femu_rtdb_regex_admission_debug_t x, y;
  rx_debug(a, a_ci, false, &x);
  rx_debug(b, b_ci, false, &y);
  if (x.normal == NULL || y.normal == NULL || strcmp(x.normal, y.normal) != 0) {
    fprintf(stderr, "rtdb-12b: /%s/ and /%s/ differ:\n  %.400s\n  %.400s\n", a, b, x.normal != NULL ? x.normal : "-",
            y.normal != NULL ? y.normal : "-");
    rx_failures++;
  }
  femu_rtdb_regex_admission_debug_free(&x);
  femu_rtdb_regex_admission_debug_free(&y);
}

static FEMU_TEST_NOINLINE void test_rtdb_12b_canonical_automata(void) {
  rx_expect_normal("^(a|b)*abb$", false, "G:0-[97-97:1,98-98:0,]1-[97-97:1,98-98:2,]2-[97-97:1,98-98:3,]3+[97-97:1,98-98:0,]", 5L);
  /* Lengths 0, 2, 3 and 4 modulo 6; the subsets are the root, the six pairs of positions, and none. */
  rx_expect_normal("^((aa)*|(aaa)*)$", false,
                   "G:0+[97-97:1,]1-[97-97:2,]2+[97-97:3,]3+[97-97:4,]4+[97-97:5,]5-[97-97:0,]", 8L);
  rx_expect_normal("^.$", false, "G:0-[0-65535:1,]1+[]", -1L);
  rx_expect_normal("^[a-c]$", false, "G:0-[97-99:1,]1+[]", -1L);
  rx_expect_normal("^[^a]$", false, "G:0-[0-96:1,98-65535:1,]1+[]", -1L);
  /* `\D` and `\W` outside a class are complements of languages, as in the official emulator: every word that is
     not one digit (one word character), the empty word and longer words among them. In a class the complement is
     cut down to one unit. */
  rx_expect_normal("^\\D$", false, "G:0+[0-47:1,48-57:2,58-65535:1,]1+[0-65535:1,]2-[0-65535:1,]", -1L);
  rx_expect_normal("^\\W$", false,
                   "G:0+[0-47:1,48-57:2,58-64:1,65-90:2,91-94:1,95-95:2,96-96:1,97-122:2,123-65535:1,]1+[0-65535:1,]"
                   "2-[0-65535:1,]",
                   -1L);
  rx_expect_normal("^[\\D]$", false, "G:0+[0-47:1,48-57:2,58-65535:1,]1+[0-65535:1,]2-[0-65535:1,]", -1L);
  rx_expect_normal("^[^\\d]$", false, "G:0-[0-47:1,58-65535:1,]1+[]", -1L);
  rx_expect_normal("^[^\\W]$", false, "G:0-[48-57:1,65-90:1,95-95:1,97-122:1,]1+[]", -1L);
  /* `\x00` is the characters `x`, `0` and `0`. */
  rx_expect_normal("^[^\\x00-\xef\xbf\xbf]$", false, "G:0-[0-47:1,]1+[]", -1L);
  rx_expect_normal("^[\\d\\D]$", false, "G:0+[0-65535:0,]", 3L);
  rx_expect_normal("^[^\\d\\D]$", false, "G:0-[]", -1L);
  rx_expect_normal("^a$", true, "G:0-[65-65:1,97-97:1,]1+[]", 4L);
  rx_expect_normal("a", false, "G:0-[0-96:0,97-97:1,98-65535:0,]1+[0-65535:1,]", 4L);
  rx_expect_normal("", false, "G:0+[0-65535:0,]", 2L);
  rx_expect_normal("^[A-Z]$", true, "G:0-[65-90:1,97-122:1,]1+[]", 4L);
  /* A repetition after an astral character repeats its second unit. */
  rx_expect_normal("^\xf0\x9f\x98\x80?$", false, "G:0-[55357-55357:1,]1+[56832-56832:2,]2+[]", 4L);
  static const char *const same[][2] = {
      {"^(a|b)*$", "^[ab]*$"},        {"^(a*b*)*$", "^[ab]*$"},        {"^a{2,3}$", "^aaa?$"},
      {"^(a+)+$", "^a+$"},            {"^a{0,}$", "^a*$"},             {"^(a?){3}$", "^a{0,3}$"},
      {"^a{1,}$", "^aa*$"},           {"^(a|b|c)$", "^[a-c]$"},        {"^(ab|ac)$", "^a[bc]$"},
      {"^[^a-z0-9]$", "^[^0-9a-z]$"}, {"^a**$", "^a*$"},    {"^a??$", "^a?$"},
      {"^(a{2}){3}$", "^a{6}$"},      {"^(a{2,3}){2}$", "^a{4,6}$"},   {"^(a{2,}){2}$", "^a{4,}$"},
      {"^(a|aa){3}$", "^a{3,6}$"},    {"^(a*b){2,}$", "^(a*b)(a*b)+$"}, {"^(ab?){2}$", "^ab?ab?$"},
      {"^(a?b?){2}$", "^a?b?a?b?$"},  {"^(a|b){2,3}c?$", "^[ab][ab][ab]?c?$"}, {"^[ab]{0,2}$", "^([ab][ab]?)?$"},
      {"^(aa|a)(a|aa)$", "^a{2,4}$"}, {"^((a|b)(c|d))+$", "^([ab][cd])+$"}, {"^\\w$", "^[0-9a-zA-Z_]$"},
      {"^\\d+$", "^[0-9][0-9]*$"},    {"^(a|())$", "^a?$"},            {"^a()b?$", "^a{1}b?$"},
      {"^(.*a.*|b)$", "^(b|.*a.*)$"}, {"(a|b)", "[ab]"},                 {"^(abc|abd|aec)$", "^a(b[cd]|ec)$"},
  };
  for (size_t i = 0U; i < sizeof(same) / sizeof(same[0]); i++) rx_expect_same(same[i][0], false, same[i][1], false);
  /* With the flag `i` a letter is both of its cases. */
  rx_expect_same("^k$", true, "^[kK]$", false);
  rx_expect_same("^[a-c]x$", true, "^[a-cA-C][xX]$", false);
  rx_expect_same("^(ab){2}$", true, "^[aA][bB][aA][bB]$", false);
  rx_expect_same("^[^a]$", true, "^[^aA]$", false);
  rx_expect_same("^\\d$", true, "^\\d$", false);
  rx_expect_same("^\xc4\xb0$", true, "^[i\xc4\xb0]$", false);
  rx_expect_same("^[Z-a]$", true, "^[Z-az]$", false);
  CHECK(rx_failures == 0U);
}

/* --- O9: the pattern is UTF-8; NUL and control characters are units like any other, as in the reference --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_encoding(void) {
  static const struct {
    const char *bytes;
    size_t len;
  } bad[] = {
      {"\x80", 1U},             {"a\xc3", 2U},           {"\xc0\xaf", 2U},         {"\xc1\xbf", 2U},
      {"\xe0\x80\x80", 3U},     {"\xe0\x9f\xbf", 3U},    {"\xed\xa0\x80", 3U},     {"\xed\xbf\xbf", 3U},
      {"\xf0\x8f\xbf\xbf", 4U}, {"\xf4\x90\x80\x80", 4U}, {"\xf5\x80\x80\x80", 4U}, {"\xff", 1U},
      {"\xe2\x82", 2U},         {"\xf0\x9f\x98", 3U},    {"a\xe2\x28\xa1", 4U},    {"\xc3\x28", 2U},
      {"\xf0\x28\x8c\xbc", 4U}, {"\xf0\x90\x28\xbc", 4U}, {"\xf0\x90\x8c\x28", 4U}, {"\xfe", 1U},
      {"\xe1\x80\xc0", 3U},     {"\xc2\xc0", 2U},        {"\xf1\x80\x80\xc0", 4U}, {"\xf1\xc0\x80\x80", 4U},
      {"\xf8\x88\x80\x80\x80", 5U},
  };
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    femu_rtdb_regex_admission_t out;
    CHECK(femu_rtdb_regex_admission_check((const uint8_t *)bad[i].bytes, bad[i].len, false, NULL, &out) == FEMU_RTDB_OK);
    if (out.kind != FEMU_RTDB_REGEX_REFUSED_ENCODING) {
      fprintf(stderr, "rtdb-12b: bad UTF-8 #%zu gave kind %d\n", i, (int)out.kind);
      CHECK(!"encoding");
    }
    CHECK(strcmp(out.message, RX_ENCODING) == 0);
  }
  /* The ends of every length. */
  rx_expect_tree("^\x7f\xc2\x80\xdf\xbf\xe0\xa0\x80\xed\x9f\xbf\xee\x80\x80\xef\xbf\xbf$", false,
                 "S(127,128,2047,2048,55295,57344,65535)");
  rx_expect_tree("^\xf0\x90\x80\x80\xf4\x8f\xbf\xbf$", false, "S(55296,56320,56319,57343)");
  rx_expect_tree("^\xf1\x80\x80\x80\xf3\xbf\xbf\xbf$", false, "S(55488,56320,56255,57343)");
  rx_expect_tree("^\xe1\x80\x80\xec\xbf\xbf$", false, "S(4096,53247)");
  /* NUL and controls. */
  CHECK(rx_check_n("^a\0b$", 5U, false) == FEMU_RTDB_REGEX_ADMITTED);
  CHECK(rx_check_n("^[\0-\x1f]+\x7f$", 9U, true) == FEMU_RTDB_REGEX_ADMITTED);
  CHECK(rx_check_n("\0", 1U, false) == FEMU_RTDB_REGEX_ADMITTED);
  femu_rtdb_regex_admission_debug_t d;
  CHECK(femu_rtdb_regex_admission_debug((const uint8_t *)"^a\0b$", 5U, false, NULL, true, &d) == FEMU_RTDB_OK);
  CHECK(d.tree != NULL && strcmp(d.tree, "S(97,0,98)") == 0);
  femu_rtdb_regex_admission_debug_free(&d);
  /* An astral character in a class is its two units, as in the reference: a range between surrogates. */
  rx_expect_tree("^[\xf0\x9f\x98\x80]$", false, "U(L(55357),L(56832))");
  rx_expect_tree("^[a-\xf0\x9f\x98\x80]$", false, "U(R(97,55357),L(56832))");
  CHECK(rx_failures == 0U);
}

/* --- O10: nesting costs heap, not stack (tests.rs `deeply_nested_ast_compilation_...`, `parse_error_disposes_...`) --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_deep_nesting(void) {
  char *text = rx_repeat("^a", "?", 10000U, "$");
  femu_rtdb_regex_admission_debug_t d;
  rx_debug(text, false, false, &d);
  CHECK(d.outcome.kind == FEMU_RTDB_REGEX_ADMITTED && d.steps == 10001U);
  CHECK(strcmp(d.normal, "G:0+[97-97:1,]1+[]") == 0);
  femu_rtdb_regex_admission_debug_free(&d);
  free(text);
  text = rx_repeat("^a", "?", 10000U, "($");
  rx_expect(text, false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  free(text);
  text = rx_repeat("^", "(", 100000U, "$");
  rx_expect(text, false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR);
  free(text);
  text = rx_repeat("^a", "*", 100000U, "$");
  rx_expect(text, false, FEMU_RTDB_REGEX_ADMITTED);
  free(text);
  text = rx_repeat("^", "(a|", 20000U, "b");
  char *closed = rx_repeat(text, ")", 20000U, "$");
  rx_expect(closed, false, FEMU_RTDB_REGEX_ADMITTED);
  free(closed);
  free(text);
  text = rx_repeat("^", "[^a]", 3000U, "$");
  rx_expect(text, true, FEMU_RTDB_REGEX_ADMITTED);
  free(text);
  CHECK(rx_failures == 0U);
}

/* --- O11: the bounds of work and memory (not in the reference, which has none) --- */

static femu_rtdb_regex_admission_kind_t rx_limited(const char *pattern, bool ci, uint64_t work, size_t bytes,
                                                   femu_rtdb_regex_admission_t *out) {
  femu_rtdb_regex_admission_limits_t limits = {work, bytes};
  CHECK(femu_rtdb_regex_admission_check((const uint8_t *)pattern, strlen(pattern), ci, &limits, out) == FEMU_RTDB_OK);
  return out->kind;
}

static FEMU_TEST_NOINLINE void test_rtdb_12b_limits(void) {
  femu_rtdb_regex_admission_t out, base;
  static const char pattern[] = "^(a|b)*a(a|b){5}[^x-z]{2,3}\\W$";
  CHECK(rx_limited(pattern, true, FEMU_RTDB_REGEX_DEFAULT_MAX_WORK, FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES, &base) ==
        FEMU_RTDB_REGEX_ADMITTED);
  CHECK(base.work > 1000U && base.peak_bytes > 1000U);
  /* The work the check took is exactly enough; one unit less is not. */
  CHECK(rx_limited(pattern, true, base.work, base.peak_bytes, &out) == FEMU_RTDB_REGEX_ADMITTED);
  CHECK(out.work == base.work && out.peak_bytes == base.peak_bytes);
  CHECK(rx_limited(pattern, true, base.work - 1U, base.peak_bytes, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT);
  CHECK(strcmp(out.message, RX_LIMIT) == 0);
  CHECK(rx_limited(pattern, true, base.work, base.peak_bytes - 1U, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT);
  CHECK(out.peak_bytes <= base.peak_bytes - 1U);
  CHECK(rx_limited(pattern, true, 0U, base.peak_bytes, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT);
  CHECK(rx_limited(pattern, true, base.work, 0U, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT && out.peak_bytes == 0U);
  /* Every bound below what the check needs refuses, and none admits what the full check refuses. */
  for (uint64_t work = 1U; work < base.work; work += 1U + work / 7U) {
    CHECK(rx_limited(pattern, true, work, base.peak_bytes, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT);
    CHECK(out.work <= work);
  }
  for (size_t bytes = 1U; bytes < base.peak_bytes; bytes += 1U + bytes / 7U) {
    CHECK(rx_limited(pattern, true, base.work, bytes, &out) == FEMU_RTDB_REGEX_REFUSED_LIMIT);
    CHECK(out.peak_bytes <= bytes);
  }
  CHECK(rx_limited("^a{5000}$", false, 1U << 20, 1U << 20, &out) != FEMU_RTDB_REGEX_ADMITTED);
  /* Pathological literals stop within the default bounds, as a refusal. */
  static const char *const hard[] = {
      "^((a|aa)*(b|bb)*)*((a|aa)*(b|bb)*)*((a|aa)*(b|bb)*){1000}c$",
      "^(((a|aa)*){2,}){2,}(((a|aa)*){3,}){4,}$",
      "^(a|b|c|d)*a(a|b|c|d){30}$",
      "^(.*a.*b.*c.*d.*e.*f.*g.*h){9}$",
      "^((((a{20}){20}){20}){20}){20}$",
      "^(a{4999}|b{4999}|c{4999}|d{4999}){4999}$",
      "^(\\W|\\d|[^a-f]|.){2147483647}x{2147483647,}$",
      "(a?){4000}(b?){4000}(c?){4000}",
  };
  for (size_t i = 0U; i < sizeof(hard) / sizeof(hard[0]); i++) {
    CHECK(femu_rtdb_regex_admission_check((const uint8_t *)hard[i], strlen(hard[i]), i % 2U == 0U, NULL, &out) ==
          FEMU_RTDB_OK);
    CHECK(out.work <= FEMU_RTDB_REGEX_DEFAULT_MAX_WORK && out.peak_bytes <= FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES);
  }
  /* A long union of long words: quadratic in the reference; here it stops at the bound of work. */
  size_t alts = 3000U, each = 1500U;
  char *text = (char *)malloc(alts * (each + 1U) + 8U);
  CHECK(text != NULL);
  size_t at = 0U;
  text[at++] = '^';
  for (size_t i = 0U; i < alts; i++) {
    if (i > 0U) text[at++] = '|';
    for (size_t j = 0U; j < each; j++) text[at++] = (char)('a' + (i + j) % 26U);
  }
  text[at++] = '$';
  text[at] = '\0';
  CHECK(femu_rtdb_regex_admission_check((const uint8_t *)text, at, true, NULL, &out) == FEMU_RTDB_OK);
  CHECK(out.kind == FEMU_RTDB_REGEX_REFUSED_RESOURCE || out.kind == FEMU_RTDB_REGEX_REFUSED_LIMIT);
  CHECK(out.work <= FEMU_RTDB_REGEX_DEFAULT_MAX_WORK && out.peak_bytes <= FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES);
  free(text);
  CHECK(rx_failures == 0U);
}

/* --- O12: memory that runs out is its own error, at every allocation, and nothing leaks --- */

static FEMU_TEST_NOINLINE void test_rtdb_12b_oom(void) {
  static const struct {
    const char *pattern;
    bool ci;
    femu_rtdb_regex_admission_kind_t kind;
  } cases[] = {
      {"^a{2,3}$", false, FEMU_RTDB_REGEX_ADMITTED},
      {"(a|b)*[^c-e]+\\W?(x|yz){2,}.{1}[k]()", true, FEMU_RTDB_REGEX_ADMITTED},
      {"^[ab]*a[ab]{12}$", false, FEMU_RTDB_REGEX_REFUSED_RESOURCE},
      {"^(a|b$", false, FEMU_RTDB_REGEX_REFUSED_GRAMMAR},
      {"^abc[a-\xef\xbf\xbf]$", true, FEMU_RTDB_REGEX_REFUSED_CASE_RANGE},
      {"^(ab|cd)(){1}x{0}(e.)f$", false, FEMU_RTDB_REGEX_ADMITTED},
  };
  for (size_t c = 0U; c < sizeof(cases) / sizeof(cases[0]); c++) {
    const uint8_t *pattern = (const uint8_t *)cases[c].pattern;
    size_t len = strlen(cases[c].pattern);
    femu_rtdb_regex_admission_t out;
    femu_rtdb_regex_admission_debug_fail_at(0U);
    CHECK(femu_rtdb_regex_admission_check(pattern, len, cases[c].ci, NULL, &out) == FEMU_RTDB_OK);
    CHECK(out.kind == cases[c].kind);
    size_t steps = femu_rtdb_regex_admission_debug_steps();
    CHECK(steps >= 2U);
    for (size_t at = 1U; at <= steps + 1U; at++) {
      memset(&out, 0, sizeof(out));
      femu_rtdb_regex_admission_debug_fail_at(at);
      femu_rtdb_err_t err = femu_rtdb_regex_admission_check(pattern, len, cases[c].ci, NULL, &out);
      if (at <= steps) {
        /* tests.rs `admission_facade_reports_checked_allocation_failure_without_acceptance`. */
        CHECK(err == FEMU_RTDB_ERR_OOM && out.kind == FEMU_RTDB_REGEX_UNCHECKED_OOM);
        CHECK(strcmp(out.message, RX_OOM) == 0);
      } else {
        CHECK(err == FEMU_RTDB_OK && out.kind == cases[c].kind);
      }
    }
    femu_rtdb_regex_admission_debug_fail_at(0U);
  }
  /* The debug entry too. */
  femu_rtdb_regex_admission_debug_t d;
  femu_rtdb_regex_admission_debug_fail_at(0U);
  rx_debug("^(a|b)c$", true, true, &d);
  femu_rtdb_regex_admission_debug_free(&d);
  size_t steps = femu_rtdb_regex_admission_debug_steps();
  for (size_t at = 1U; at <= steps; at++) {
    femu_rtdb_regex_admission_debug_fail_at(at);
    femu_rtdb_err_t err = femu_rtdb_regex_admission_debug((const uint8_t *)"^(a|b)c$", 8U, true, NULL, true, &d);
    CHECK(err == FEMU_RTDB_ERR_OOM && d.tree == NULL && d.normal == NULL);
    CHECK(d.outcome.kind == FEMU_RTDB_REGEX_UNCHECKED_OOM);
    femu_rtdb_regex_admission_debug_free(&d);
  }
  femu_rtdb_regex_admission_debug_fail_at(0U);
  CHECK(rx_failures == 0U);
}

/* --- O13: test/data/rtdb/regex-admission.golden: a literal and the reference's answer per row --- */

/* The bounds of the golden rows (see test_rtdb_12b_golden). */
#define RX_GOLDEN_PRODUCT_STEPS 4000000U
#define RX_GOLDEN_SECOND_WORK (1ULL << 22)

static FEMU_TEST_NOINLINE void test_rtdb_12b_golden(void) {
  FILE *fp = rt1_open_corpus("regex-admission.golden");
  static char line[1 << 16];
  static uint8_t pattern[1 << 15];
  size_t rows = 0U, kinds[4] = {0U, 0U, 0U, 0U}, ci_rows = 0U, product_limited[2] = {0U, 0U}, second_limited = 0U;
  /* Both implementations under lowered bounds, so that the few rows that take seconds at the full bounds (the
     differential oracle asks those at the full bounds) stop early: a lowered bound can only turn an answer into
     the bound's refusal, which this test counts and never takes for an admission. */
  femu_rtdb_rules_regex_debug_max_work(RX_GOLDEN_PRODUCT_STEPS);
  const femu_rtdb_regex_admission_limits_t second_bounds = {RX_GOLDEN_SECOND_WORK, FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES};
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *cols[4];
    CHECK(split_tsv_cols(line, cols, 4U) == 3U);
    size_t hex_len = strlen(cols[0]), plen = 0U;
    CHECK(hex_len % 2U == 0U && hex_len / 2U <= sizeof(pattern));
    for (size_t i = 0U; i < hex_len; i += 2U) {
      unsigned byte = 0U;
      CHECK(sscanf(cols[0] + i, "%2x", &byte) == 1);
      pattern[plen++] = (uint8_t)byte;
    }
    bool ci = strcmp(cols[1], "1") == 0;
    CHECK(ci || strcmp(cols[1], "0") == 0);
    femu_rtdb_regex_admission_kind_t want;
    if (strcmp(cols[2], "ok") == 0) {
      want = FEMU_RTDB_REGEX_ADMITTED;
    } else if (strcmp(cols[2], "resource") == 0) {
      want = FEMU_RTDB_REGEX_REFUSED_RESOURCE;
    } else if (strcmp(cols[2], "case-range") == 0) {
      want = FEMU_RTDB_REGEX_REFUSED_CASE_RANGE;
    } else {
      CHECK(strcmp(cols[2], "grammar") == 0);
      want = FEMU_RTDB_REGEX_REFUSED_GRAMMAR;
    }
    /* The product: the reference's answer, or a bound of its own (a refusal; listed and counted). It never admits
       what the reference refuses. */
    rt12b_answer_t product = rt12b_admit(pattern, plen, ci);
    if (product == RT12B_LIMIT) {
      product_limited[want == FEMU_RTDB_REGEX_ADMITTED ? 0 : 1]++;
      fprintf(stderr, "rtdb-12b golden row %zu: the product stops at its own bound (the reference: %s)\n", rows, cols[2]);
    } else if (strcmp(rt12b_name(product), cols[2]) != 0) {
      fprintf(stderr, "rtdb-12b golden row %zu: /%.*s/%s: the reference answers %s, the product %s\n", rows, (int)plen,
              (const char *)pattern, ci ? "i" : "", cols[2], rt12b_name(product));
      CHECK(!"golden (product)");
    }
    /* The second implementation: the same, or a bound of its own. */
    femu_rtdb_regex_admission_t out;
    CHECK(femu_rtdb_regex_admission_check(pattern, plen, ci, &second_bounds, &out) == FEMU_RTDB_OK);
    if (out.kind == FEMU_RTDB_REGEX_REFUSED_LIMIT) {
      second_limited++;
    } else if (out.kind != want) {
      fprintf(stderr, "rtdb-12b golden row %zu: /%.*s/%s: want %s, the second implementation answers kind %d\n", rows,
              (int)plen, (const char *)pattern, ci ? "i" : "", cols[2], (int)out.kind);
      CHECK(!"golden (second implementation)");
    }
    rows++;
    kinds[(size_t)want - (size_t)FEMU_RTDB_REGEX_ADMITTED]++;
    if (ci) ci_rows++;
  }
  fclose(fp);
  femu_rtdb_rules_regex_debug_max_work(0U);
  fprintf(stderr, "rtdb-12b golden: %zu rows; the product stopped at its own bound on %zu the reference admits and %zu it "
          "refuses; the second implementation on %zu (in the tables of the other suites, the product stopped at its own bound "
          "on %zu literals)\n", rows, product_limited[0], product_limited[1], second_limited, rx_product_limited);
  CHECK(rows >= 3000U && ci_rows >= 500U);
  CHECK(kinds[0] >= 1000U && kinds[1] >= 100U && kinds[2] >= 5U && kinds[3] >= 20U);
  CHECK(rx_failures == 0U);
}

/* --- test/data/rtdb/regex-admission-regress.golden: literals a version of the product once answered wrongly --- */

/* At the product's full bounds: exactly the reference's answer (no bound of its own on these). */
static FEMU_TEST_NOINLINE void test_rtdb_12b_product_regressions(void) {
  FILE *fp = rt1_open_corpus("regex-admission-regress.golden");
  static char line[1 << 14];
  static uint8_t pattern[1 << 13];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *cols[4];
    CHECK(split_tsv_cols(line, cols, 4U) == 3U);
    size_t hex_len = strlen(cols[0]), plen = 0U;
    CHECK(hex_len % 2U == 0U && hex_len / 2U <= sizeof(pattern));
    for (size_t i = 0U; i < hex_len; i += 2U) {
      unsigned byte = 0U;
      CHECK(sscanf(cols[0] + i, "%2x", &byte) == 1);
      pattern[plen++] = (uint8_t)byte;
    }
    bool ci = strcmp(cols[1], "1") == 0;
    rt12b_answer_t got = rt12b_admit(pattern, plen, ci);
    if (strcmp(rt12b_name(got), cols[2]) != 0) {
      fprintf(stderr, "rtdb-12b regression row %zu: /%.*s/%s: the reference answers %s, the product %s\n", rows,
              (int)plen, (const char *)pattern, ci ? "i" : "", cols[2], rt12b_name(got));
      rx_failures++;
    }
    rows++;
  }
  fclose(fp);
  CHECK(rows == 7U);
  CHECK(rx_failures == 0U);
}
