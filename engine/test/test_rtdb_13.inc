/* Realtime Database unit 13: the read and write decisions of loaded rules.
   test/test_main.c includes this file (after test_rtdb_12.inc and test_rtdb_5.inc, whose table reader and REST helpers it shares); each suite here is
   listed in FEMU_TEST_SUITES_RTDB_13 and in test/suites/114-rtdb-13.suite.

   The expected decisions are the official emulator's (test/data/rtdb/rules-eval-records.tsv, written by
   verification/rtdb-rules/gen_eval_records.py from the reference's fixtures) and the reference's tests
   (fireemu-core-database/tests/rules.rs). */

#include "femu_rtdb_json.h"
#include "femu_rtdb_rules_eval.h"
#include "femu_rtdb_rules_store.h"

#define FEMU_TEST_SUITES_RTDB_13(X)          \
  X(test_rtdb_13_kernels)                    \
  X(test_rtdb_13_number_text)                \
  X(test_rtdb_13_case)                       \
  X(test_rtdb_13_strict_matches)             \
  X(test_rtdb_13_recorded_reads)             \
  X(test_rtdb_13_recorded_writes)            \
  X(test_rtdb_13_cascade)                    \
  X(test_rtdb_13_validate)                   \
  X(test_rtdb_13_priority_paths)             \
  X(test_rtdb_13_index_on)                   \
  X(test_rtdb_13_identity)                   \
  X(test_rtdb_13_query_members)              \
  X(test_rtdb_13_string_bounds)              \
  X(test_rtdb_13_work_bounds)                \
  X(test_rtdb_13_hostile)                    \
  X(test_rtdb_13_oom)                        \
  X(test_rtdb_13_rest_settings)              \
  X(test_rtdb_13_rest_reads)                 \
  X(test_rtdb_13_rest_patch_views)           \
  X(test_rtdb_13_rest_patch_priority)      \
  X(test_rtdb_13_rest_patch_oom)           \
  X(test_rtdb_13_pict_patch)               \
  X(test_rtdb_13_pict_patch_response_cap) \
  X(test_rtdb_13_rest_writes)                \
  X(test_rtdb_13_rest_namespaces)            \
  X(test_rtdb_13_rest_verified_auth)         \
  X(test_rtdb_13_rest_token_resources)     \
  X(test_rtdb_13_rest_oom)                    \
  X(test_rtdb_13_pict_decisions)                \
  X(test_rtdb_13_store_unit)                    \
  X(test_rtdb_13_rest_index_names)

/* --- Helpers --- */

static femu_arena_t rt13_arena;
static bool rt13_arena_ready;

static femu_arena_t *rt13_heap(void) {
  if (!rt13_arena_ready) {
    CHECK(femu_arena_init(&rt13_arena, 1U << 16));
    rt13_arena_ready = true;
  }
  return &rt13_arena;
}

static const femu_rtdb_json_t *rt13_json(const char *text) {
  femu_rtdb_json_read_t read;
  CHECK(femu_rtdb_json_read((const uint8_t *)text, strlen(text), NULL, rt13_heap(), &read) == FEMU_RTDB_JSON_READ_OK);
  return read.json;
}

static femu_rtdb_path_t rt13_path(const char *text) {
  femu_rtdb_path_t path;
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, strlen(text), &limits, &path) == FEMU_RTDB_OK);
  return path;
}

/* A tree holding `json` at its root. */
static femu_rtdb_tree_t *rt13_tree(const char *json) {
  femu_rtdb_tree_t *tree = (femu_rtdb_tree_t *)malloc(sizeof(*tree));
  CHECK(tree != NULL);
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  CHECK(femu_rtdb_tree_init(tree, &limits));
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  femu_rtdb_sv_context_t sv = {1700000000000};
  CHECK(femu_rtdb_tree_set(tree, &root, rt13_json(json), sv, NULL) == FEMU_RTDB_OK);
  return tree;
}

static void rt13_tree_free(femu_rtdb_tree_t *tree) {
  femu_rtdb_tree_destroy(tree);
  free(tree);
}

/* The data the expression corpora were recorded against (tests/rules.rs `seed`). */
static femu_rtdb_tree_t *rt13_seed(void) {
  return rt13_tree("{\"t\": {\"s\": \"Hello\", \"n\": 5, \"d\": 2.5, \"b\": true, \"z\": 0, \"o\": {\"k\": \"v\", \"m\": 1},"
                   " \"arr\": {\"0\": \"a\", \"1\": \"b\"}, \".priority\": 7}, \"u\": \"u1\"}");
}

/* `auth` as the official emulator showed it for the corpus token (tests/rules.rs `auth`). */
static const femu_rtdb_json_t *rt13_auth(void) {
  static const femu_rtdb_json_t *auth;
  if (auth == NULL) {
    auth = rt13_json("{\"uid\": \"u1\", \"provider\": \"anonymous\", \"email\": \"A@b.co\", \"admin\": true, \"n\": 3,"
                     " \"roles\": [\"x\"], \"token\": {\"sub\": \"u1\", \"uid\": \"u1\", \"iat\": 1, \"exp\": 9999999999,"
                     " \"email\": \"A@b.co\", \"admin\": true, \"n\": 3, \"roles\": [\"x\"]}}");
  }
  return auth;
}

/* `expr` as JSON.stringify writes it, into a new string. */
static char *rt13_stringify(const char *expr) {
  size_t len = strlen(expr);
  char *out = (char *)malloc(len * 6U + 3U);
  CHECK(out != NULL);
  size_t n = 0U;
  out[n++] = '"';
  for (size_t i = 0U; i < len; i++) {
    unsigned char c = (unsigned char)expr[i];
    if (c == '"' || c == '\\') {
      out[n++] = '\\';
      out[n++] = (char)c;
    } else if (c == '\n') {
      out[n++] = '\\';
      out[n++] = 'n';
    } else if (c < 0x20U) {
      n += (size_t)snprintf(out + n, 7U, "\\u%04x", c);
    } else {
      out[n++] = (char)c;
    }
  }
  out[n++] = '"';
  out[n] = '\0';
  return out;
}

/* Loads a rules file that must load. */
static femu_rtdb_rules_t *rt13_load(const char *text) {
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)text, strlen(text));
  CHECK(rules != NULL && rules->status == FEMU_RTDB_OK);
  if (!rules->ok) fprintf(stderr, "rtdb-13: refused %.300s: %s\n", text, rules->error->message);
  CHECK(rules->ok);
  return rules;
}

/* `{"rules":{"t":{<kind>:<expr>}}}` (kind `.read` or `.write`; both when NULL). */
static femu_rtdb_rules_t *rt13_rule_at_t(const char *kind, const char *expr) {
  char *quoted = rt13_stringify(expr);
  size_t cap = strlen(quoted) * 2U + 64U;
  char *text = (char *)malloc(cap);
  CHECK(text != NULL);
  if (kind == NULL) {
    snprintf(text, cap, "{\"rules\":{\"t\":{\".read\":%s,\".write\":%s}}}", quoted, quoted);
  } else {
    snprintf(text, cap, "{\"rules\":{\"t\":{\"%s\":%s}}}", kind, quoted);
  }
  femu_rtdb_rules_t *rules = rt13_load(text);
  free(text);
  free(quoted);
  return rules;
}

static femu_rtdb_requester_t rt13_who(const femu_rtdb_json_t *auth, int64_t now) {
  femu_rtdb_requester_t who = {auth, now, true};
  return who;
}

/* Whether user u1 may read `/t` of `tree` with `expr` as its `.read` rule. */
static bool rt13_reads_in(const femu_rtdb_tree_t *tree, const char *expr) {
  femu_rtdb_rules_t *rules = rt13_rule_at_t(".read", expr);
  femu_rtdb_path_t t = rt13_path("/t");
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 123);
  bool allowed = femu_rtdb_rules_can_read(rules, tree, &t, NULL, FEMU_RTDB_READ_GET, &who);
  femu_rtdb_rules_free(rules);
  return allowed;
}

static bool rt13_reads(const char *expr) {
  femu_rtdb_tree_t *tree = rt13_seed();
  bool allowed = rt13_reads_in(tree, expr);
  rt13_tree_free(tree);
  return allowed;
}

/* `count` copies of `unit` between `head` and `tail`, joined by `glue`. */
static char *rt13_repeat(const char *head, const char *unit, const char *glue, size_t count, const char *tail) {
  size_t cap = strlen(head) + (strlen(unit) + strlen(glue)) * count + strlen(tail) + 1U;
  char *text = (char *)malloc(cap);
  CHECK(text != NULL);
  size_t n = 0U;
  n += (size_t)snprintf(text + n, cap - n, "%s", head);
  for (size_t i = 0U; i < count; i++) {
    n += (size_t)snprintf(text + n, cap - n, "%s%s", i > 0U ? glue : "", unit);
  }
  snprintf(text + n, cap - n, "%s", tail);
  return text;
}

/* --- Kernels --- */

static FEMU_TEST_NOINLINE void test_rtdb_13_kernels(void) {
  /* The work bound: exactly the bound fits, one unit more does not (eval.rs:1514). */
  uint64_t bound = FEMU_RTDB_RULES_MAX_WORK;
  CHECK(bound == 1073741824U);
  CHECK(femu_rtdb_rules_charge_fits(0U, bound));
  CHECK(!femu_rtdb_rules_charge_fits(0U, bound + 1U));
  CHECK(femu_rtdb_rules_charge_fits(bound - 3U, 3U));
  CHECK(femu_rtdb_rules_charge_fits(bound, 0U));
  CHECK(!femu_rtdb_rules_charge_fits(bound, 1U));
  CHECK(!femu_rtdb_rules_charge_fits(bound + 1U, 0U));
  CHECK(!femu_rtdb_rules_charge_fits(5U, UINT64_MAX));
  CHECK(femu_rtdb_coverage_fits(63U, 65535U, 1U));
  CHECK(femu_rtdb_coverage_fits(0U, 65536U, 0U));
  CHECK(!femu_rtdb_coverage_fits(64U, 0U, 0U));
  CHECK(!femu_rtdb_coverage_fits(0U, 65536U, 1U));
  CHECK(!femu_rtdb_coverage_fits(1U, 65537U, 0U));
  CHECK(!femu_rtdb_coverage_fits(1U, 2U, UINT32_MAX));
  CHECK(FEMU_RTDB_RULES_MAX_STRING_UNITS == 67108864U);

  /* `Integer.parseInt` (eval.rs:561). */
  int32_t v = 0;
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"12", 2U, &v) && v == 12);
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"+7", 2U, &v) && v == 7);
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"-0", 2U, &v) && v == 0);
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"2147483647", 10U, &v) && v == 2147483647);
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"2147483648", 10U, &v));
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"-2147483648", 11U, &v) && v == INT32_MIN);
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"-2147483649", 11U, &v));
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"", 0U, &v));
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"-", 1U, &v));
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"1a", 2U, &v));
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)" 1", 2U, &v));
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"99999999999999999999999", 23U, &v));
  /* Arabic-Indic three, fullwidth one and nine (Character.digit), not a mathematical digit beyond the BMP. */
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"\xd9\xa3", 2U, &v) && v == 3);
  CHECK(femu_rtdb_rules_java_int((const uint8_t *)"\xef\xbc\x91\xef\xbc\x99", 6U, &v) && v == 19);
  CHECK(!femu_rtdb_rules_java_int((const uint8_t *)"\xf0\x9d\x9f\x8f", 4U, &v));
}

/* --- `number_text` --- */

static FEMU_TEST_NOINLINE void test_rtdb_13_number_text(void) {
  struct {
    double n;
    const char *text;
  } cases[] = {
      {0.0, "0"},
      {-0.0, "0"},
      {5.0, "5"},
      {-3.0, "-3"},
      {2.5, "2.5"},
      {0.001, "0.001"},
      {0.0001, "1.0E-4"},
      {1.5e-7, "1.5E-7"},
      {1234567.5, "1234567.5"},
      {12345678.5, "1.23456785E7"},
      {1e7, "10000000"},
      {1e21, "1.0E21"},
      {9223372036854775807.0, "9223372036854775807"},
      {-9223372036854775808.0, "-9223372036854775808"},
      {1.8446744073709552e19, "1.8446744073709552E19"},
      {-1e300, "-1.0E300"},
      {0.1, "0.1"},
      {1.0 / 3.0, "0.3333333333333333"},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char out[32];
    size_t n = femu_rtdb_rules_number_text(cases[i].n, out);
    if (n != strlen(cases[i].text) || strcmp(out, cases[i].text) != 0) {
      fprintf(stderr, "number_text(%.17g): %s, want %s\n", cases[i].n, out, cases[i].text);
      CHECK(!"number_text");
    }
  }
  char out[32];
  CHECK(femu_rtdb_rules_number_text(NAN, out) == 3U && strcmp(out, "NaN") == 0);
  CHECK(femu_rtdb_rules_number_text(INFINITY, out) == 8U && strcmp(out, "Infinity") == 0);
  CHECK(femu_rtdb_rules_number_text(-INFINITY, out) == 9U && strcmp(out, "-Infinity") == 0);
  /* Through a rule: a number joined to a string. */
  CHECK(rt13_reads("'' + 1 == '1'"));
  CHECK(rt13_reads("'' + 2.5 == '2.5'"));
  CHECK(rt13_reads("'' + (0 / 0) == 'NaN'"));
  CHECK(rt13_reads("'x' + data.child('d').val() == 'x2.5'"));
}

/* --- Java's case changes (eval.rs:588-670, rules/mod.rs:763-871) --- */

static bool rt13_case_is(const char *text, bool lower, const char *want) {
  uint8_t *out = NULL;
  size_t len = 0U;
  bool ok = femu_rtdb_rules_java_case((const uint8_t *)text, strlen(text), lower, FEMU_RTDB_RULES_MAX_STRING_UNITS,
                                      &out, &len);
  bool same = ok && want != NULL && len == strlen(want) && (len == 0U || memcmp(out, want, len) == 0);
  free(out);
  return want == NULL ? !ok : same;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_case(void) {
  CHECK(rt13_case_is("", true, ""));
  CHECK(rt13_case_is("AbC", true, "abc"));
  CHECK(rt13_case_is("AbC", false, "ABC"));
  CHECK(rt13_case_is("\xc3\x9f", false, "SS"));                     /* ß */
  CHECK(rt13_case_is("\xc4\xb0", true, "i\xcc\x87"));               /* İ */
  CHECK(rt13_case_is("\xef\xac\x83", false, "FFI"));                /* ﬃ */
  CHECK(rt13_case_is("\xf0\x90\x90\x80", true, "\xf0\x90\x90\xa8")); /* Deseret */
  /* `Σ` between plain neighbours (mod.rs:810-823). */
  CHECK(rt13_case_is("\xce\xa3", true, "\xcf\x83"));
  CHECK(rt13_case_is("\xce\x91\xce\xa3", true, "\xce\xb1\xcf\x82"));
  CHECK(rt13_case_is("\xce\x91\xce\xa3\xce\x91", true, "\xce\xb1\xcf\x83\xce\xb1"));
  CHECK(rt13_case_is("\xce\x91\xce\xa3 \xce\x91", true, "\xce\xb1\xcf\x82 \xce\xb1"));
  CHECK(rt13_case_is("a \xce\xa3", true, "a \xcf\x83"));
  CHECK(rt13_case_is("\xce\xa3\xce\xa3", true, "\xcf\x83\xcf\x82"));
  CHECK(rt13_case_is("\xd0\x96\xce\xa3", true, "\xd0\xb6\xcf\x82"));
  /* and the others: an error in a lowercase, not in an uppercase (mod.rs:825-842). */
  const char *refused[] = {"\xce\x91:\xce\xa3", "\xce\x91\xce\xa3.", "\xce\x91\xcc\x81\xce\xa3", "1\xce\xa3",
                           "\xce\x91\xce\xa3\xcd\x85"};
  for (size_t i = 0U; i < sizeof(refused) / sizeof(refused[0]); i++) {
    CHECK(rt13_case_is(refused[i], true, NULL));
    uint8_t *out = NULL;
    size_t len = 0U;
    CHECK(femu_rtdb_rules_java_case((const uint8_t *)refused[i], strlen(refused[i]), false,
                                    FEMU_RTDB_RULES_MAX_STRING_UNITS, &out, &len));
    free(out);
  }
  /* Garay (U+10D50) maps differently in Java 21 and newer Unicode: an error both ways. */
  CHECK(rt13_case_is("\xf0\x90\xb5\x90", true, NULL));
  CHECK(rt13_case_is("\xf0\x90\xb5\x90", false, NULL));
  CHECK(rt13_case_is("a\xc6\x9b", false, NULL)); /* U+019B */
  CHECK(rt13_case_is("\xc6\x9a", false, "\xc8\xbd")); /* U+019A, just below it */
  /* The room: exactly the result fits, one byte less does not (eval.rs:1539). */
  uint8_t *out = NULL;
  size_t len = 0U;
  CHECK(femu_rtdb_rules_java_case((const uint8_t *)"abc", 3U, true, 3U, &out, &len) && len == 3U);
  free(out);
  CHECK(!femu_rtdb_rules_java_case((const uint8_t *)"abc", 3U, true, 2U, &out, &len));
  CHECK(femu_rtdb_rules_java_case((const uint8_t *)"\xc3\x9f", 2U, false, 2U, &out, &len) && len == 2U);
  free(out);
  CHECK(!femu_rtdb_rules_java_case((const uint8_t *)"\xc3\x9f", 2U, false, 1U, &out, &len));
  /* Every BMP code unit with a mapping, against the fixture (rules/mod.rs:764). */
  FILE *fp = rt1_open_corpus("java21-chars.txt");
  char *line = NULL;
  size_t cap = 0U;
  size_t checked = 0U;
  while (getline(&line, &cap, fp) > 0) {
    bool lower = strncmp(line, "lower_map ", 10U) == 0;
    if (!lower && strncmp(line, "upper_map ", 10U) != 0) continue;
    char *save = NULL;
    for (char *tok = strtok_r(line + 10, " \n", &save); tok != NULL; tok = strtok_r(NULL, " \n", &save)) {
      unsigned from = 0U;
      CHECK(sscanf(tok, "%X>", &from) == 1);
      if (from >= 0xD800U && from <= 0xDFFFU) continue;
      uint16_t units[4];
      size_t nu = 0U;
      for (char *p = strchr(tok, '>') + 1; *p != '\0'; p++) {
        unsigned u = 0U;
        CHECK(sscanf(p, "%X", &u) == 1 && nu < 4U);
        units[nu++] = (uint16_t)u;
        while (*p != ',' && *p != '\0') p++;
        if (*p == '\0') break;
      }
      char in[8], want[16];
      size_t in_len = 0U, want_len = 0U;
      uint32_t cps[1] = {from};
      for (size_t k = 0U; k < 1U; k++) {
        uint32_t c = cps[k];
        if (c < 0x80U) {
          in[in_len++] = (char)c;
        } else if (c < 0x800U) {
          in[in_len++] = (char)(0xC0U | (c >> 6));
          in[in_len++] = (char)(0x80U | (c & 0x3FU));
        } else if (c < 0x10000U) {
          in[in_len++] = (char)(0xE0U | (c >> 12));
          in[in_len++] = (char)(0x80U | ((c >> 6) & 0x3FU));
          in[in_len++] = (char)(0x80U | (c & 0x3FU));
        } else {
          in[in_len++] = (char)(0xF0U | (c >> 18));
          in[in_len++] = (char)(0x80U | ((c >> 12) & 0x3FU));
          in[in_len++] = (char)(0x80U | ((c >> 6) & 0x3FU));
          in[in_len++] = (char)(0x80U | (c & 0x3FU));
        }
      }
      in[in_len] = '\0';
      for (size_t k = 0U; k < nu; k++) {
        uint32_t c = units[k];
        if (c >= 0xD800U && c <= 0xDBFFU && k + 1U < nu) {
          c = 0x10000U + ((c - 0xD800U) << 10) + ((uint32_t)units[k + 1U] - 0xDC00U);
          k++;
        }
        if (c < 0x80U) {
          want[want_len++] = (char)c;
        } else if (c < 0x800U) {
          want[want_len++] = (char)(0xC0U | (c >> 6));
          want[want_len++] = (char)(0x80U | (c & 0x3FU));
        } else if (c < 0x10000U) {
          want[want_len++] = (char)(0xE0U | (c >> 12));
          want[want_len++] = (char)(0x80U | ((c >> 6) & 0x3FU));
          want[want_len++] = (char)(0x80U | (c & 0x3FU));
        } else {
          want[want_len++] = (char)(0xF0U | (c >> 18));
          want[want_len++] = (char)(0x80U | ((c >> 12) & 0x3FU));
          want[want_len++] = (char)(0x80U | ((c >> 6) & 0x3FU));
          want[want_len++] = (char)(0x80U | (c & 0x3FU));
        }
      }
      want[want_len] = '\0';
      uint8_t *got = NULL;
      size_t got_len = 0U;
      if (femu_rtdb_rules_java_case((const uint8_t *)in, in_len, lower, FEMU_RTDB_RULES_MAX_STRING_UNITS, &got,
                                    &got_len)) {
        CHECK(got_len == want_len && memcmp(got, want, want_len) == 0);
        free(got);
        checked++;
      }
    }
  }
  free(line);
  fclose(fp);
  CHECK(checked > 2700U);
  /* Through rules. */
  CHECK(rt13_reads("data.child('s').val().toUpperCase() == 'HELLO'"));
  CHECK(rt13_reads("'\\uD83DAb'.toLowerCase() == '\\uD83Dab'"));
  CHECK(rt13_reads("'\\uD83D\\u03A3'.toLowerCase() == '\\uD83D\\u03C3'"));
}

/* --- The recorded decisions --- */

/* The query a row's REST parameters ask for, in `*q` (`*has` false for none); false when the REST layer refuses it
   before the rules (an order without its index), as tests/rules.rs `query` skips it. */
static bool rt13_query(char *params, const char *index_on, femu_rtdb_query_t *q, femu_rtdb_path_t *child, bool *has) {
  *has = false;
  if (params[0] == '\0') return true;
  *has = true;
  femu_rtdb_query_init(q, FEMU_RTDB_ORDER_PRIORITY, NULL);
  char *save = NULL;
  for (char *pair = strtok_r(params, "&", &save); pair != NULL; pair = strtok_r(NULL, "&", &save)) {
    char *eq = strchr(pair, '=');
    CHECK(eq != NULL);
    *eq = '\0';
    char value[512];
    size_t n = 0U;
    for (const char *p = eq + 1; *p != '\0' && n + 1U < sizeof(value); p++) {
      if (strncmp(p, "%22", 3U) == 0) {
        value[n++] = '"';
        p += 2;
      } else if (strncmp(p, "%24", 3U) == 0) {
        value[n++] = '$';
        p += 2;
      } else if (strncmp(p, "%2F", 3U) == 0) {
        value[n++] = '/';
        p += 2;
      } else {
        value[n++] = *p;
      }
    }
    value[n] = '\0';
    if (strcmp(pair, "orderBy") == 0) {
      char order[512];
      size_t on = 0U;
      for (const char *p = value; *p != '\0'; p++) {
        if (*p != '"') order[on++] = *p;
      }
      order[on] = '\0';
      bool indexed = false;
      const char *at = index_on;
      while (*at != '\0') {
        const char *end = strchr(at, '\n');
        size_t len = end != NULL ? (size_t)(end - at) : strlen(at);
        if (len == on && memcmp(at, order, on) == 0) indexed = true;
        at += len + (end != NULL ? 1U : 0U);
      }
      if (strcmp(order, "$key") == 0) {
        femu_rtdb_query_init(q, FEMU_RTDB_ORDER_KEY, NULL);
      } else if (strcmp(order, "$priority") == 0) {
        femu_rtdb_query_init(q, FEMU_RTDB_ORDER_PRIORITY, NULL);
      } else if (strcmp(order, "$value") == 0) {
        bool value_indexed = false;
        at = index_on;
        while (*at != '\0') {
          const char *end = strchr(at, '\n');
          size_t len = end != NULL ? (size_t)(end - at) : strlen(at);
          if (len == 6U && memcmp(at, ".value", 6U) == 0) value_indexed = true;
          at += len + (end != NULL ? 1U : 0U);
        }
        if (!value_indexed) return false;
        femu_rtdb_query_init(q, FEMU_RTDB_ORDER_VALUE, NULL);
      } else {
        if (!indexed) return false;
        *child = rt13_path(order);
        femu_rtdb_query_init(q, FEMU_RTDB_ORDER_CHILD, child);
      }
      continue;
    }
    if (strcmp(pair, "limitToFirst") == 0) {
      femu_rtdb_query_limit_to_first(q, (uint32_t)atoi(value));
      continue;
    }
    if (strcmp(pair, "limitToLast") == 0) {
      femu_rtdb_query_limit_to_last(q, (uint32_t)atoi(value));
      continue;
    }
    const femu_rtdb_json_t *bound = rt13_json(value);
    if (strcmp(pair, "equalTo") == 0) {
      femu_rtdb_query_equal_to(q, bound, NULL, 0U);
    } else if (strcmp(pair, "startAt") == 0) {
      femu_rtdb_query_start_at(q, bound, NULL, 0U);
    } else if (strcmp(pair, "startAfter") == 0) {
      femu_rtdb_query_start_after(q, bound, NULL, 0U);
    } else if (strcmp(pair, "endAt") == 0) {
      femu_rtdb_query_end_at(q, bound, NULL, 0U);
    } else if (strcmp(pair, "endBefore") == 0) {
      femu_rtdb_query_end_before(q, bound, NULL, 0U);
    } else {
      fprintf(stderr, "rtdb-13: query parameter %s\n", pair);
      CHECK(!"query parameter");
    }
  }
  return true;
}

/* Splits a table line into `cols` (at most `max`); the count. */
static size_t rt13_split(char *line, char **cols, size_t max) {
  size_t len = strlen(line);
  if (len > 0U && line[len - 1U] == '\n') line[len - 1U] = '\0';
  size_t n = 0U;
  char *p = line;
  cols[n++] = p;
  while (n < max && (p = strchr(p, '\t')) != NULL) {
    *p++ = '\0';
    cols[n++] = p;
  }
  return n;
}

/* Under negation, distinguish a valid non-match from an evaluation error.
 * Expected decisions come from the strict v0.79.4 read evaluator. */
static FEMU_TEST_NOINLINE void test_rtdb_13_strict_matches(void) {
  static const struct { const char *pattern; bool allowed; } cases[] = {
      {"/^\\0$/", false}, {"/^\\9$/", false}, {"/^\\A$/", false}, {"/^\\Z$/", false},
      {"/^\\a$/", false}, {"/^\\z$/", false}, {"/^\\/$/", true}, {"/^\\:$/", true},
      {"/^\\@$/", true}, {"/^\\[$/", true}, {"/^\\`$/", true}, {"/^\\{$/", true},
      {"/^[a-a]$/", true}, {"/^[b-a]$/", false}, {"/[[:alpha:]]/", false}, {"/^[a]$/", true},
      {"/^\x7f$/i", true}, {"/^\xc2\x80$/i", false}, {"/^[\\\\a]$/", false},
      {"/^[a]\\\\$/", true}, {"/^\\]$/", true},
  };
  femu_rtdb_tree_t *tree = rt13_seed();
  femu_rtdb_path_t path = rt13_path("/t");
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 123);
  who.jar_dialect = false;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char expr[64];
    snprintf(expr, sizeof(expr), "!'!'.matches(%s)", cases[i].pattern);
    femu_rtdb_rules_t *rules = rt13_rule_at_t(".read", expr);
    bool allowed = femu_rtdb_rules_can_read(rules, tree, &path, NULL, FEMU_RTDB_READ_GET, &who);
    femu_rtdb_rules_free(rules);
    CHECK(allowed == cases[i].allowed);
  }
  rt13_tree_free(tree);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_recorded_reads(void) {
  femu_rtdb_tree_t *tree = rt13_seed();
  FILE *fp = rt1_open_corpus("rules-eval-records.tsv");
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U, compared = 0U, skipped = 0U, allowed_total = 0U;
  while (getline(&line, &cap, fp) > 0) {
    if (strncmp(line, "read\t", 5U) != 0) continue;
    char *cols[8];
    CHECK(rt13_split(line, cols, 8U) == 8U);
    const char *mark = cols[3];
    size_t rules_len = rt12_unescape(cols[4]);
    rt12_unescape(cols[6]);
    bool expected = strcmp(cols[7], "1") == 0;
    femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)cols[4], rules_len);
    CHECK(rules != NULL && rules->status == FEMU_RTDB_OK && rules->ok);
    femu_rtdb_query_t query;
    femu_rtdb_path_t child;
    bool has_query = false;
    rows++;
    if (!rt13_query(cols[5], cols[6], &query, &child, &has_query)) {
      skipped++;
      femu_rtdb_rules_free(rules);
      continue;
    }
    femu_rtdb_path_t t = rt13_path("/t");
    femu_rtdb_requester_t who = rt13_who(rt13_auth(), 1792464733000);
    bool allowed = femu_rtdb_rules_can_read(rules, tree, &t, has_query ? &query : NULL, FEMU_RTDB_READ_GET, &who);
    femu_rtdb_rules_free(rules);
    if (allowed) allowed_total++;
    CHECK(!mark[0] || strcmp(mark, "matches") == 0 || strcmp(mark, "denies") == 0);
    compared++;
    if (allowed != expected) {
      fprintf(stderr, "rtdb-13 %s/%s: read %d, expected %d\n", cols[1], cols[2], allowed, expected);
      CHECK(!"recorded read");
    }
  }
  free(line);
  fclose(fp);
  rt13_tree_free(tree);
  fprintf(stderr, "rtdb-13 recorded reads: %zu rows, %zu compared, %zu skipped (no index)\n",
          rows, compared, skipped);
  CHECK(rows == 11544U && compared == 11537U && skipped == 7U);
  CHECK(compared > 6000U && allowed_total > 2500U);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_recorded_writes(void) {
  const femu_rtdb_json_t *token = rt13_json(
      "{\"uid\": \"u1\", \"provider\": \"anonymous\", \"token\": {\"sub\": \"u1\", \"uid\": \"u1\", \"iat\": 1,"
      " \"exp\": 9999999999, \"admin\": true}}");
  FILE *fp = rt1_open_corpus("rules-eval-records.tsv");
  char *line = NULL;
  size_t cap = 0U;
  size_t writes = 0U, allowed_total = 0U;
  while (getline(&line, &cap, fp) > 0) {
    if (strncmp(line, "write\t", 6U) != 0) continue;
    char *cols[10];
    CHECK(rt13_split(line, cols, 10U) == 10U);
    size_t rules_len = rt12_unescape(cols[4]);
    rt12_unescape(cols[7]);
    femu_rtdb_rules_t *rules = femu_rtdb_rules_load((const uint8_t *)cols[4], rules_len);
    CHECK(rules != NULL && rules->ok);
    femu_rtdb_tree_t *tree = rt13_tree("{\"t\": {\"x\": {\"name\": \"a\", \"n\": 1}, \"y\": 5}, \"u\": \"u1\"}");
    femu_rtdb_tree_t before;
    femu_rtdb_tree_save_scope(tree, &before);
    femu_rtdb_path_t path = rt13_path(cols[6]);
    femu_rtdb_sv_context_t sv = {1700000000000};
    femu_rtdb_path_t written[16];
    size_t count = 0U;
    const femu_rtdb_json_t *body = rt13_json(cols[7]);
    if (strcmp(cols[5], "PATCH") == 0) {
      CHECK(body->kind == FEMU_RTDB_JSON_OBJECT && body->count <= 16U);
      femu_rtdb_update_entry_t entries[16];
      for (size_t i = 0U; i < body->count; i++) {
        entries[i].path = body->members[i].key;
        entries[i].path_len = body->members[i].key_len;
        entries[i].value = body->members[i].value;
        femu_rtdb_limits_t limits = femu_rtdb_limits_production();
        CHECK(femu_rtdb_path_join_parse(&path, entries[i].path, entries[i].path_len, &limits, &written[i]) ==
              FEMU_RTDB_OK);
      }
      count = body->count;
      CHECK(femu_rtdb_tree_update(tree, &path, entries, count, sv) == FEMU_RTDB_OK);
    } else {
      const femu_rtdb_json_t *value = strcmp(cols[5], "DELETE") == 0 ? rt13_json("null") : body;
      CHECK(femu_rtdb_tree_set(tree, &path, value, sv, NULL) == FEMU_RTDB_OK);
      written[0] = path;
      count = 1U;
    }
    femu_rtdb_requester_t who = rt13_who(strcmp(cols[8], "1") == 0 ? token : NULL, 1792464733000);
    bool allowed = femu_rtdb_rules_can_write(rules, &before, tree, written, count, &who);
    bool expected = strcmp(cols[9], "1") == 0;
    if (allowed != expected) {
      fprintf(stderr, "rtdb-13 write %s: %s %s %s: %d, expected %d\n", cols[2], cols[4], cols[5], cols[6], allowed,
              expected);
      CHECK(!"recorded write");
    }
    if (allowed) allowed_total++;
    writes++;
    femu_rtdb_tree_destroy(&before);
    rt13_tree_free(tree);
    femu_rtdb_rules_free(rules);
  }
  free(line);
  fclose(fp);
  CHECK(writes == 34U && allowed_total > 5U && allowed_total < 30U);
}

/* --- The cascades (tests/rules.rs:388-505) --- */

static FEMU_TEST_NOINLINE void test_rtdb_13_cascade(void) {
  femu_rtdb_rules_t *rules = rt13_load(
      "{\"rules\":{\"users\":{\"$uid\":{\".read\":\"auth.uid == $uid\"}},"
      "\"open\":{\".read\":true,\"inner\":{\".read\":false}}}}");
  femu_rtdb_tree_t *tree = rt13_tree("{\"users\": {\"u1\": 1, \"u2\": 2}}");
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 0);
  struct {
    const char *path;
    bool allowed;
  } reads[] = {{"/users/u1", true}, {"/users/u1/deeper", true}, {"/users/u2", false}, {"/users", false},
               {"/open/inner", true}, {"/open/inner/x/y", true}, {"/", false}, {"/other", false}};
  for (size_t i = 0U; i < sizeof(reads) / sizeof(reads[0]); i++) {
    femu_rtdb_path_t path = rt13_path(reads[i].path);
    CHECK(femu_rtdb_rules_can_read(rules, tree, &path, NULL, FEMU_RTDB_READ_GET, &who) == reads[i].allowed);
  }
  /* No user: `auth.uid` is the empty object, which is no key. */
  femu_rtdb_requester_t anonymous = rt13_who(NULL, 0);
  femu_rtdb_path_t u1 = rt13_path("/users/u1");
  CHECK(!femu_rtdb_rules_can_read(rules, tree, &u1, NULL, FEMU_RTDB_READ_GET, &anonymous));
  /* No tree at all: the rules still decide. */
  femu_rtdb_path_t open = rt13_path("/open");
  CHECK(femu_rtdb_rules_can_read(rules, NULL, &open, NULL, FEMU_RTDB_READ_GET, &anonymous));
  /* A rule at the root allows everything below, and nothing allows writes here. */
  femu_rtdb_rules_free(rules);
  rules = rt13_load("{\"rules\":{\".read\":\"auth != null\",\"a\":{\".read\":false,\".write\":\"auth != null\"}}}");
  femu_rtdb_path_t deep = rt13_path("/a/b/c");
  CHECK(femu_rtdb_rules_can_read(rules, tree, &deep, NULL, FEMU_RTDB_READ_GET, &who));
  CHECK(!femu_rtdb_rules_can_read(rules, tree, &deep, NULL, FEMU_RTDB_READ_GET, &anonymous));
  CHECK(femu_rtdb_rules_can_write(rules, tree, tree, &deep, 1U, &who));
  CHECK(!femu_rtdb_rules_can_write(rules, tree, tree, &deep, 1U, &anonymous));
  femu_rtdb_path_t root = rt13_path("/");
  CHECK(!femu_rtdb_rules_can_write(rules, tree, tree, &root, 1U, &who));
  /* An update needs `.write` at every location it writes (the same request's every path). */
  femu_rtdb_path_t two[2] = {rt13_path("/a/x"), rt13_path("/b")};
  CHECK(!femu_rtdb_rules_can_write(rules, tree, tree, two, 2U, &who));
  CHECK(femu_rtdb_rules_can_write(rules, tree, tree, two, 1U, &who));
  CHECK(femu_rtdb_rules_can_write(rules, tree, tree, two, 0U, &who));
  femu_rtdb_rules_free(rules);
  /* A rule's error denies even negated, and a later rule below may still allow. */
  rules = rt13_load("{\"rules\":{\".read\":\"!(data.val() < 1)\",\"a\":{\".read\":true}}}");
  CHECK(!femu_rtdb_rules_can_read(rules, tree, &root, NULL, FEMU_RTDB_READ_GET, &who));
  femu_rtdb_path_t a = rt13_path("/a");
  CHECK(femu_rtdb_rules_can_read(rules, tree, &a, NULL, FEMU_RTDB_READ_GET, &who));
  femu_rtdb_rules_free(rules);
  /* An exact key wins over the wildcard, which binds the key otherwise; nested wildcards bind each level. */
  rules = rt13_load(
      "{\"rules\":{\"$a\":{\".read\":\"$a == 'w'\",\"x\":{\".read\":false},"
      "\"$b\":{\".read\":\"$a + '/' + $b == 'v/q'\"}}}}");
  const char *allowed[] = {"/w", "/w/x", "/v/q", "/v/q/r"};
  const char *denied[] = {"/v", "/v/x", "/v/r", "/q/v"};
  for (size_t i = 0U; i < 4U; i++) {
    femu_rtdb_path_t p = rt13_path(allowed[i]);
    CHECK(femu_rtdb_rules_can_read(rules, tree, &p, NULL, FEMU_RTDB_READ_GET, &who));
    p = rt13_path(denied[i]);
    CHECK(!femu_rtdb_rules_can_read(rules, tree, &p, NULL, FEMU_RTDB_READ_GET, &who));
  }
  femu_rtdb_rules_free(rules);
  rt13_tree_free(tree);
}

/* A write of `body` (JSON) by `method` at `path` against `*tree`, adopted when allowed. */
static bool rt13_write(const femu_rtdb_rules_t *rules, femu_rtdb_tree_t *tree, const char *method, const char *path_text,
                       const char *body_text, const femu_rtdb_requester_t *who) {
  femu_rtdb_tree_t before;
  femu_rtdb_tree_save_scope(tree, &before);
  femu_rtdb_path_t path = rt13_path(path_text);
  femu_rtdb_sv_context_t sv = {1700000000000};
  const femu_rtdb_json_t *body = rt13_json(body_text);
  femu_rtdb_path_t written[8];
  size_t count = 0U;
  if (strcmp(method, "PATCH") == 0) {
    femu_rtdb_update_entry_t entries[8];
    CHECK(body->count <= 8U);
    for (size_t i = 0U; i < body->count; i++) {
      entries[i].path = body->members[i].key;
      entries[i].path_len = body->members[i].key_len;
      entries[i].value = body->members[i].value;
      femu_rtdb_limits_t limits = femu_rtdb_limits_production();
      CHECK(femu_rtdb_path_join_parse(&path, entries[i].path, entries[i].path_len, &limits, &written[i]) ==
            FEMU_RTDB_OK);
    }
    count = body->count;
    CHECK(femu_rtdb_tree_update(tree, &path, entries, count, sv) == FEMU_RTDB_OK);
  } else {
    CHECK(femu_rtdb_tree_set(tree, &path, body, sv, NULL) == FEMU_RTDB_OK);
    written[0] = path;
    count = 1U;
  }
  bool allowed = femu_rtdb_rules_can_write(rules, &before, tree, written, count, who);
  if (allowed) {
    femu_rtdb_tree_destroy(&before);
  } else {
    femu_rtdb_tree_restore_scope(tree, &before);
  }
  return allowed;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_validate(void) {
  /* The rules of the recorded probe validate-1.txt (tests/rules.rs:428). */
  femu_rtdb_rules_t *rules = rt13_load(
      "{\"rules\":{\".write\":true,\"users\":{\"$uid\":{\".validate\":\"newData.hasChildren(['name'])\","
      "\"age\":{\".validate\":\"newData.isNumber()\"}}},\"leaf\":{\".validate\":\"newData.val() < 5\"}}}");
  femu_rtdb_tree_t *tree = rt13_tree("{}");
  femu_rtdb_requester_t who = rt13_who(NULL, 0);
  CHECK(!rt13_write(rules, tree, "PUT", "/users/u1/age", "1", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/users/u2", "{\"name\": \"a\"}", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/users/u2/age", "2", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/users/u2/age", "\"x\"", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/users/u2/name", "null", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/leaf", "3", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/leaf", "9", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/", "{\"leaf\": 9}", &who));
  CHECK(!rt13_write(rules, tree, "PATCH", "/users/u3", "{\"age\": 1}", &who));
  CHECK(!rt13_write(rules, tree, "PATCH", "/users/u2", "{\"name\": null}", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/users/u4", "{\"name\": 1, \"extra\": {\"deep\": 1}}", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/users/u5", "{\"name\": 1, \"age\": \"x\"}", &who));
  /* A deletion leaves nothing to validate below; the parent left non-null still is validated. */
  CHECK(rt13_write(rules, tree, "PUT", "/users/u4/extra", "null", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/leaf", "null", &who));
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  const femu_rtdb_json_t *json = NULL;
  CHECK(femu_rtdb_tree_get_json(tree, &root, FEMU_RTDB_FORMAT_PLAIN, &arena, &json) == FEMU_RTDB_OK);
  femu_rtdb_text_t text;
  memset(&text, 0, sizeof(text));
  CHECK(femu_rtdb_json_render(json, FEMU_RTDB_JSON_COMPACT, &text));
  const char *want = "{\"users\":{\"u2\":{\"age\":2,\"name\":\"a\"},\"u4\":{\"name\":1}}}";
  CHECK(text.len == strlen(want) && memcmp(text.bytes, want, text.len) == 0);
  femu_rtdb_text_free(&text);
  femu_arena_destroy(&arena);
  femu_rtdb_rules_free(rules);
  /* `.validate` does not cascade: a true one above does not excuse a false one below, and `.write` is needed too. */
  rules = rt13_load(
      "{\"rules\":{\".validate\":true,\"a\":{\".write\":true,\"b\":{\".validate\":false}},"
      "\"c\":{\".validate\":true}}}");
  CHECK(!rt13_write(rules, tree, "PUT", "/a/b", "1", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/a", "{\"b\": 1}", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/a", "{\"x\": 1}", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/c", "1", &who));
  /* `data` and `newData` read the tree before and after; `root` the tree before. */
  femu_rtdb_rules_free(rules);
  rules = rt13_load(
      "{\"rules\":{\"n\":{\".write\":\"!data.exists() || newData.val() == data.val() + 1\","
      "\".validate\":\"root.child('n').val() != newData.val()\"}}}");
  CHECK(rt13_write(rules, tree, "PUT", "/n", "4", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/n", "6", &who));
  CHECK(rt13_write(rules, tree, "PUT", "/n", "5", &who));
  CHECK(!rt13_write(rules, tree, "PUT", "/n", "5", &who));
  femu_rtdb_rules_free(rules);
  rt13_tree_free(tree);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_priority_paths(void) {
  /* A read of `<path>/.priority` is a read of a child of `<path>`; a write of it is a write of `<path>`
     (rules/mod.rs:289-350). */
  femu_rtdb_rules_t *rules = rt13_load(
      "{\"rules\":{\"a\":{\"$c\":{\".read\":\"$c == '.priority'\",\".write\":true}},"
      "\"b\":{\".write\":true,\"$c\":{\".write\":false}}}}");
  femu_rtdb_tree_t *tree = rt13_tree("{\"a\": {\".priority\": 3, \"x\": 1}, \"b\": {\"y\": 1}}");
  femu_rtdb_requester_t who = rt13_who(NULL, 0);
  femu_rtdb_path_t p = rt13_path("/a/.priority");
  CHECK(femu_rtdb_rules_can_read(rules, tree, &p, NULL, FEMU_RTDB_READ_GET, &who));
  p = rt13_path("/a/x");
  CHECK(!femu_rtdb_rules_can_read(rules, tree, &p, NULL, FEMU_RTDB_READ_GET, &who));
  p = rt13_path("/a/.priority");
  CHECK(!femu_rtdb_rules_can_write(rules, tree, tree, &p, 1U, &who));
  p = rt13_path("/b/.priority");
  CHECK(femu_rtdb_rules_can_write(rules, tree, tree, &p, 1U, &who));
  femu_rtdb_rules_free(rules);
  rt13_tree_free(tree);
  /* `data.child('.priority')` is the priority as a leaf; `getPriority()` keeps an integer written to the
     `.priority` path a Long (equal to its number, no number to `+`). */
  CHECK(rt13_reads("data.child('.priority').val() == 7"));
  CHECK(rt13_reads("data.child('.priority').isNumber()"));
  CHECK(rt13_reads("data.child('.priority').exists()"));
  CHECK(rt13_reads("!data.child('.priority/x').exists()"));
  CHECK(rt13_reads("data.getPriority() == 7"));
  CHECK(rt13_reads("data.child('.priority').getPriority() == null"));
  CHECK(!rt13_reads("data.child('a#b').getPriority() == null"));
  femu_rtdb_tree_t *longs = rt13_tree("{\"t\": {\"s\": 1}}");
  femu_rtdb_path_t pp = rt13_path("/t/.priority");
  femu_rtdb_sv_context_t sv = {0};
  CHECK(femu_rtdb_tree_set(longs, &pp, rt13_json("7"), sv, NULL) == FEMU_RTDB_OK);
  CHECK(rt13_reads_in(longs, "data.getPriority() == 7"));
  CHECK(!rt13_reads_in(longs, "data.getPriority() + 1 == 8"));
  CHECK(!rt13_reads_in(longs, "!(data.getPriority() + 1 == 8)"));
  CHECK(rt13_reads_in(longs, "data.getPriority() == data.getPriority()"));
  rt13_tree_free(longs);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_index_on(void) {
  femu_rtdb_rules_t *rules = rt13_load(
      "{\"rules\":{\"q\":{\".indexOn\":\"n\"},\"$w\":{\"r\":{\".indexOn\":[\"a\",\"b/c\"]}}}}");
  size_t count = 9U;
  femu_rtdb_path_t p = rt13_path("/q");
  const femu_rtdb_rules_name_t *names = femu_rtdb_rules_index_on(rules, &p, &count);
  CHECK(count == 1U && names[0].len == 1U && names[0].text[0] == 'n');
  p = rt13_path("/r");
  names = femu_rtdb_rules_index_on(rules, &p, &count);
  CHECK(count == 0U);
  p = rt13_path("/x/r");
  names = femu_rtdb_rules_index_on(rules, &p, &count);
  CHECK(count == 2U && names[1].len == 3U && memcmp(names[1].text, "b/c", 3U) == 0);
  p = rt13_path("/q/r");
  names = femu_rtdb_rules_index_on(rules, &p, &count);
  CHECK(count == 0U);
  p = rt13_path("/x/r/s");
  names = femu_rtdb_rules_index_on(rules, &p, &count);
  CHECK(count == 0U && names == NULL);
  femu_rtdb_rules_free(rules);
}

/* Identity of objects (tests/rules.rs:1585-1826). */
static FEMU_TEST_NOINLINE void test_rtdb_13_identity(void) {
  CHECK(rt13_reads("auth != null && auth.uid == 'u1' && auth == auth"));
  CHECK(!rt13_reads("auth != null && !(auth == auth)"));
  CHECK(rt13_reads("(true ? query : 'a') == (true ? query : 'a')"));
  CHECK(!rt13_reads("(true ? query : 'a') != (true ? query : 'a')"));
  CHECK(!rt13_reads("(true ? query : 'a') == (true ? data : 'a')"));
  CHECK(rt13_reads("(true ? data : 'a') == (true ? root.child('t') : 'a')"));
  CHECK(!rt13_reads("(true ? data.val() : 'a') == (true ? data.val() : 'a')"));
  CHECK(!rt13_reads("(true ? auth.token : 'a') == (true ? auth.token : 'a')"));
  CHECK(rt13_reads("(true ? http : null) == (true ? http : null)"));
  CHECK(!rt13_reads("(true ? http : null) != (true ? http : null)"));
  /* Two snapshots: one version, one location. */
  femu_rtdb_tree_t *before = rt13_seed();
  femu_rtdb_tree_t *after = rt13_seed();
  femu_rtdb_path_t k = rt13_path("/t/o/k");
  femu_rtdb_sv_context_t sv = {0};
  CHECK(femu_rtdb_tree_set(after, &k, rt13_json("\"w\""), sv, NULL) == FEMU_RTDB_OK);
  struct {
    const char *left;
    const char *right;
    bool equal;
  } pairs[] = {
      {"data", "root.child('t')", true},
      {"data", "newData", false},
      {"newData.parent()", "newData.child('o').parent().parent()", true},
      {"root.child('t').child('o')", "data.child('o')", true},
      {"data.child('o/k')", "data.child('o').child('k')", true},
      {"data.child('o')", "data.child('k')", false},
      {"newData.child('o')", "newData.child('o')", true},
  };
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 0);
  femu_rtdb_path_t t = rt13_path("/t/o/k");
  for (size_t i = 0U; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
    for (int op = 0; op < 2; op++) {
      char text[512];
      snprintf(text, sizeof(text), "(auth != null ? %s : 'a') %s (auth != null ? %s : 'a')", pairs[i].left,
               op == 0 ? "==" : "!=", pairs[i].right);
      femu_rtdb_rules_t *rules = rt13_rule_at_t(".write", text);
      bool allowed = femu_rtdb_rules_can_write(rules, before, after, &t, 1U, &who);
      femu_rtdb_rules_free(rules);
      CHECK(allowed == (op == 0 ? pairs[i].equal : !pairs[i].equal));
    }
  }
  /* The parent of the root is an error, negated or not. */
  femu_rtdb_rules_t *rules = rt13_rule_at_t(".write", "!root.parent().exists()");
  CHECK(!femu_rtdb_rules_can_write(rules, before, after, &t, 1U, &who));
  femu_rtdb_rules_free(rules);
  rules = rt13_rule_at_t(".write", "root.parent().exists()");
  CHECK(!femu_rtdb_rules_can_write(rules, before, after, &t, 1U, &who));
  femu_rtdb_rules_free(rules);
  rules = rt13_rule_at_t(".write", "!data.parent().parent().exists()");
  CHECK(!femu_rtdb_rules_can_write(rules, before, after, &t, 1U, &who));
  femu_rtdb_rules_free(rules);
  rules = rt13_rule_at_t(".write", "data.parent().child('t').exists() == data.exists()");
  CHECK(femu_rtdb_rules_can_write(rules, before, after, &t, 1U, &who));
  femu_rtdb_rules_free(rules);
  rt13_tree_free(before);
  rt13_tree_free(after);
}

static bool rt13_reads_query(const char *expr, const femu_rtdb_query_t *query, femu_rtdb_read_kind_t kind) {
  femu_rtdb_tree_t *tree = rt13_seed();
  femu_rtdb_rules_t *rules = rt13_rule_at_t(".read", expr);
  femu_rtdb_path_t t = rt13_path("/t");
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 0);
  bool allowed = femu_rtdb_rules_can_read(rules, tree, &t, query, kind, &who);
  femu_rtdb_rules_free(rules);
  rt13_tree_free(tree);
  return allowed;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_query_members(void) {
  /* A read without a query: ordered by key for a REST GET, by priority for a stream, not at all in a check
     (eval.rs:735-762). */
  CHECK(rt13_reads_query("query.orderByKey == true", NULL, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("query.orderByKey == true", NULL, FEMU_RTDB_READ_STREAM));
  CHECK(rt13_reads_query("query.orderByPriority == true", NULL, FEMU_RTDB_READ_STREAM));
  CHECK(rt13_reads_query("query.orderBy == null", NULL, FEMU_RTDB_READ_CHECK));
  CHECK(!rt13_reads_query("query.orderBy == null", NULL, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.orderBy == OrderByKey", NULL, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.orderBy == OrderByPriority", NULL, FEMU_RTDB_READ_STREAM));
  CHECK(rt13_reads_query("query.limitToFirst == null && query.startAt == null", NULL, FEMU_RTDB_READ_GET));
  /* With a query. */
  femu_rtdb_query_t q;
  femu_rtdb_path_t child = rt13_path("a/b");
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_CHILD, &child);
  femu_rtdb_query_equal_to(&q, rt13_json("2"), NULL, 0U);
  femu_rtdb_query_limit_to_last(&q, 3U);
  CHECK(rt13_reads_query("query.orderByChild == 'a/b' && query.orderBy == '/a//b/'", &q, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.isOrderByChild('a/b') && !query.isOrderByChild('a')", &q, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.equalTo == 2 && query.startAt == 2 && query.endAt == 2", &q, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.endBefore == null && query.limitToLast == 3", &q, FEMU_RTDB_READ_GET));
  /* An integer bound is a Long: equal to its number, no number to `+` or `<`. */
  CHECK(!rt13_reads_query("query.equalTo + 1 == 3", &q, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("!(query.equalTo < 3)", &q, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("query.orderByKey || query.orderByValue || query.orderByPriority", &q, FEMU_RTDB_READ_GET));
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_start_after(&q, rt13_json("\"a\""), NULL, 0U);
  femu_rtdb_query_end_before(&q, rt13_json("\"m\""), NULL, 0U);
  CHECK(rt13_reads_query("query.startAt == 'a' && query.endBefore == 'm' && query.endAt == null", &q,
                         FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("query.orderByKey && query.orderBy == OrderByKey && query.equalTo == null", &q,
                         FEMU_RTDB_READ_GET));
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_PRIORITY, NULL);
  CHECK(rt13_reads_query("query.isOrderByChild('.priority')", &q, FEMU_RTDB_READ_GET));
  /* A path argument that names no valid path is an error, negated or not (tests/rules.rs:1724). */
  char *ok32 = rt13_repeat("query.isOrderByChild('", "a", "/", 32U, "')");
  char *bad33 = rt13_repeat("!query.isOrderByChild('", "a", "/", 33U, "')");
  CHECK(!rt13_reads_query(ok32, NULL, FEMU_RTDB_READ_GET));
  char *negated32 = rt13_repeat("!query.isOrderByChild('", "a", "/", 32U, "')");
  CHECK(rt13_reads_query(negated32, NULL, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query(bad33, NULL, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("!query.isOrderByChild('.info')", NULL, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("!query.isOrderByChild('.info/child')", NULL, FEMU_RTDB_READ_GET));
  CHECK(!rt13_reads_query("!query.isOrderByChild('//')", NULL, FEMU_RTDB_READ_GET));
  CHECK(rt13_reads_query("!query.isOrderByChild('normal')", NULL, FEMU_RTDB_READ_GET));
  free(ok32);
  free(bad33);
  free(negated32);
  /* `http.encodeURL`: Java's URLEncoder with `%20` for a space; a lone surrogate as `?`. */
  CHECK(rt13_reads("http.encodeURL('a b+') == 'a%20b%2B'"));
  CHECK(rt13_reads("http.encodeURL('\\uD83D') == '%3F'"));
  CHECK(rt13_reads("http.encodeURL('.-*_~\\u00e9') == '.-*_%7E%C3%A9'"));
}

/* Lengths of built strings (tests/rules.rs:1831-1972). */
static FEMU_TEST_NOINLINE void test_rtdb_13_string_bounds(void) {
  CHECK(rt13_reads("'\\ud83d\\ude00'.replace('', 'x').length == 5"));
  CHECK(!rt13_reads("!('\\ud83d\\ude00'.replace('', 'x').length == 5)"));
  CHECK(rt13_reads("'\\uD83D\\uDE00'.replace('', 'y').length == 5"));
  CHECK(rt13_reads("'\\ud83d\\ude00'.replace('', 'x') == 'x\\uD83Dx\\uDE00x'"));
  CHECK(rt13_reads("'\\ud83d\\ude00a'.replace('', '').length == 3"));
  CHECK(rt13_reads("'abc'.replace('b', 'xy') == 'axyc' && 'aaa'.replace('aa', 'b') == 'ba'"));
  const char *bases[] = {"'\\uD83D'", "'a'"};
  for (size_t b = 0U; b < 2U; b++) {
    char *seven = rt13_repeat(bases[b], ".replace('', '0123456789')", "", 7U, ".length == 38974341");
    CHECK(rt13_reads(seven));
    free(seven);
    for (size_t n = 8U; n <= 9U; n++) {
      char *chain = rt13_repeat(bases[b], ".replace('', '0123456789')", "", n, ".length == 0");
      CHECK(!rt13_reads(chain));
      char *negated = rt13_repeat("!(", "", "", 0U, "");
      size_t cap = strlen(chain) + 8U;
      negated = (char *)realloc(negated, cap);
      snprintf(negated, cap, "!(%s)", chain);
      CHECK(!rt13_reads(negated));
      free(negated);
      free(chain);
    }
    char *six = rt13_repeat(bases[b], ".replace('', '0123456789')", "", 6U, "");
    char *seven2 = rt13_repeat(bases[b], ".replace('', '0123456789')", "", 7U, "");
    size_t cap = strlen(seven2) * 2U + 64U;
    char *text = (char *)malloc(cap);
    CHECK(text != NULL);
    snprintf(text, cap, "(%s + %s).length == 7086242", six, six);
    CHECK(rt13_reads(text));
    snprintf(text, cap, "!((%s + %s).length == 0)", seven2, seven2);
    CHECK(!rt13_reads(text));
    free(text);
    free(six);
    free(seven2);
  }
  /* A target that is not empty grows as fast. */
  char hundred[160];
  snprintf(hundred, sizeof(hundred), ".replace('a', '%s')", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  const char *starts[] = {"'a'", "'a\\uD83D'"};
  for (size_t s = 0U; s < 2U; s++) {
    char *three = rt13_repeat(starts[s], hundred, "", 3U, ".length >= 1000000");
    CHECK(rt13_reads(three));
    char *four = rt13_repeat(starts[s], hundred, "", 4U, ".length == 0");
    CHECK(!rt13_reads(four));
    free(three);
    free(four);
  }
  /* A case change measured before it allocates (tests/rules.rs:1945). */
  char *units = rt13_repeat("'\\uD83D'", ".replace('', '\\uFB03')", "", 24U, "");
  size_t cap = strlen(units) + 64U;
  char *text = (char *)malloc(cap);
  CHECK(text != NULL);
  snprintf(text, cap, "%s.length == 33554431", units);
  CHECK(rt13_reads(text));
  snprintf(text, cap, "%s.toUpperCase().length > 67108864", units);
  CHECK(!rt13_reads(text));
  snprintf(text, cap, "!(%s.toUpperCase().length > 67108864)", units);
  CHECK(!rt13_reads(text));
  free(text);
  free(units);
  char *greek = rt13_repeat("'\xce\x90'", ".replace('', '\xce\x90')", "", 23U, "");
  cap = strlen(greek) + 64U;
  text = (char *)malloc(cap);
  CHECK(text != NULL);
  snprintf(text, cap, "%s.length == 16777215", greek);
  CHECK(rt13_reads(text));
  snprintf(text, cap, "%s.toUpperCase().length > 0", greek);
  CHECK(!rt13_reads(text));
  snprintf(text, cap, "!(%s.toUpperCase().length > 0)", greek);
  CHECK(!rt13_reads(text));
  free(text);
  free(greek);
  CHECK(rt13_reads("'\\uD83D'.replace('', '\\uFB03').toUpperCase().length == 7"));
}

/* Big strings in the data (`len` bytes of `c`) for the work tests. */
static femu_rtdb_tree_t *rt13_tree_with_string(const char *key, size_t len, char c, const char *key2, const char *s2) {
  size_t cap = len + (s2 != NULL ? strlen(s2) : 0U) + 128U;
  char *json = (char *)malloc(cap);
  CHECK(json != NULL);
  size_t n = (size_t)snprintf(json, cap, "{\"t\": {\"%s\": \"", key);
  memset(json + n, c, len);
  n += len;
  if (key2 != NULL) {
    n += (size_t)snprintf(json + n, cap - n, "\", \"%s\": \"%s\"}}", key2, s2);
  } else {
    n += (size_t)snprintf(json + n, cap - n, "\"}}");
  }
  femu_rtdb_tree_t *tree = rt13_tree(json);
  free(json);
  return tree;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_work_bounds(void) {
  /* Joining a long stored string again and again stops (tests/rules.rs:1978). */
  femu_rtdb_tree_t *tree = rt13_tree_with_string("h", 8U * 1024U * 1024U, 'a', NULL, NULL);
  char *join = rt13_repeat("(root.child('t').child('h').val()", " + ''", "", 10U, ").length > 0");
  CHECK(rt13_reads_in(tree, join));
  free(join);
  join = rt13_repeat("(root.child('t').child('h').val()", " + ''", "", 200U, ").length > 0");
  CHECK(!rt13_reads_in(tree, join));
  free(join);
  join = rt13_repeat("!((root.child('t').child('h').val()", " + ''", "", 200U, ").length > 0)");
  CHECK(!rt13_reads_in(tree, join));
  free(join);
  rt13_tree_free(tree);
  /* The bound is sized: thirteen to fifty searches of 10 MiB fit, fifty-two do not (tests/rules.rs:2024). */
  tree = rt13_tree_with_string("h", 10U * 1024U * 1024U, 'a', NULL, NULL);
  const char *search = "root.child('t').child('h').val().contains('a')";
  char *rule = rt13_repeat("", search, " && ", 50U, "");
  CHECK(rt13_reads_in(tree, rule));
  free(rule);
  rule = rt13_repeat("", search, " && ", 52U, "");
  CHECK(!rt13_reads_in(tree, rule));
  free(rule);
  rule = rt13_repeat("!(", search, " && ", 120U, ")");
  CHECK(!rt13_reads_in(tree, rule));
  free(rule);
  rt13_tree_free(tree);
  /* A search is linear: 1 MiB of `a` and an almost matching needle of 512 KiB answer false, not an error. */
  char *needle = (char *)malloc(512U * 1024U + 2U);
  CHECK(needle != NULL);
  memset(needle, 'a', 512U * 1024U);
  needle[512U * 1024U] = 'b';
  needle[512U * 1024U + 1U] = '\0';
  tree = rt13_tree_with_string("h", 1024U * 1024U, 'a', "n", needle);
  free(needle);
  CHECK(!rt13_reads_in(tree, "(root.child('t').child('h').val() + '\\uD83D').contains(root.child('t').child('n').val())"));
  CHECK(rt13_reads_in(tree, "!((root.child('t').child('h').val() + '\\uD83D').contains(root.child('t').child('n').val()))"));
  CHECK(!rt13_reads_in(tree, "root.child('t').child('h').val().contains(root.child('t').child('n').val())"));
  CHECK(rt13_reads_in(tree, "!root.child('t').child('h').val().contains(root.child('t').child('n').val())"));
  rt13_tree_free(tree);
  /* A long path string built into a location once, and a rule that does it again and again (tests/rules.rs:2046). */
  char *path = rt13_repeat("", "a", "/", 50000U, "/");
  size_t cap = strlen(path) + 32U;
  char *json = (char *)malloc(cap);
  CHECK(json != NULL);
  snprintf(json, cap, "{\"t\": {\"p\": \"%s\"}}", path);
  tree = rt13_tree(json);
  free(json);
  free(path);
  CHECK(rt13_reads_in(tree, "!root.child(root.child('t').child('p').val()).exists()"));
  CHECK(rt13_reads_in(tree, "!root.hasChild(root.child('t').child('p').val())"));
  CHECK(rt13_reads_in(tree, "!root.child(root.child('t').child('p').val()).hasChildren()"));
  char *many = rt13_repeat("", "!root.hasChild(root.child('t').child('p').val())", " && ", 12000U, "");
  CHECK(!rt13_reads_in(tree, many));
  free(many);
  rt13_tree_free(tree);
  /* Copies of the claims are charged (tests/rules.rs:2077). */
  char *blob = (char *)malloc(1024U * 1024U + 128U);
  CHECK(blob != NULL);
  int n = snprintf(blob, 128U, "{\"uid\": \"u1\", \"token\": {\"blob\": \"");
  memset(blob + n, 'x', 1024U * 1024U);
  snprintf(blob + n + 1024U * 1024U, 64U, "\"}}");
  femu_rtdb_requester_t who = rt13_who(rt13_json(blob), 0);
  free(blob);
  tree = rt13_tree("{\"t\": {\"s\": 1}}");
  femu_rtdb_path_t t = rt13_path("/t");
  struct {
    const char *unit;
    size_t times;
    bool allowed;
  } claims[] = {{"auth != null", 10U, true},       {"auth != null", 500U, true},       {"auth != null", 2000U, false},
                {"auth.token != null", 10U, true}, {"auth.token != null", 2000U, false}};
  for (size_t i = 0U; i < sizeof(claims) / sizeof(claims[0]); i++) {
    char *text = rt13_repeat("", claims[i].unit, " && ", claims[i].times, "");
    femu_rtdb_rules_t *rules = rt13_rule_at_t(".read", text);
    CHECK(femu_rtdb_rules_can_read(rules, tree, &t, NULL, FEMU_RTDB_READ_GET, &who) == claims[i].allowed);
    femu_rtdb_rules_free(rules);
    free(text);
  }
  rt13_tree_free(tree);
  /* The high-water mark (tests/rules.rs:2203). */
  femu_rtdb_rules_debug_reset_work_high_water();
  CHECK(femu_rtdb_rules_debug_work_high_water() == 0U);
  CHECK(rt13_reads("data.child('s').val().contains('ell')"));
  uint64_t large = femu_rtdb_rules_debug_work_high_water();
  CHECK(large >= 5U);
  CHECK(rt13_reads("data.child('n').val() == 5"));
  CHECK(femu_rtdb_rules_debug_work_high_water() == large);
  femu_rtdb_rules_debug_reset_work_high_water();
  CHECK(rt13_reads("data.child('s').val().length == 5"));
  uint64_t small = femu_rtdb_rules_debug_work_high_water();
  CHECK(small > 0U && small < large + 100U);
}

/* NUL, control characters and long text in values and keys decide as any other character; nothing passes a rule
   because of them. */
static FEMU_TEST_NOINLINE void test_rtdb_13_hostile(void) {
  femu_rtdb_tree_t *tree = rt13_tree("{\"t\": {\"s\": \"a\\u0000b\\u0001\", \"k\": \"x\\u0000\"}}");
  CHECK(rt13_reads_in(tree, "data.child('s').val().length == 4"));
  CHECK(rt13_reads_in(tree, "data.child('s').val() == 'a\\u0000b\\u0001'"));
  CHECK(!rt13_reads_in(tree, "data.child('s').val() == 'a'"));
  CHECK(rt13_reads_in(tree, "data.child('s').val().contains('\\u0000b')"));
  CHECK(rt13_reads_in(tree, "data.child('s').val().beginsWith('a\\u0000') && data.child('s').val().endsWith('\\u0001')"));
  CHECK(rt13_reads_in(tree, "data.child('s').val() > 'a'"));
  /* A key with a NUL or a control character names nothing. */
  CHECK(rt13_reads_in(tree, "!data.child('s\\u0000').exists()"));
  CHECK(rt13_reads_in(tree, "!data.child(data.child('k').val()).exists()"));
  CHECK(rt13_reads_in(tree, "!data.hasChild('\\u0001')"));
  CHECK(!rt13_reads_in(tree, "data.child('s\\u0000').getPriority() == null"));
  rt13_tree_free(tree);
  /* The wildcard binds the key as it is. */
  femu_rtdb_rules_t *rules = rt13_load("{\"rules\":{\"$k\":{\".read\":\"$k.length == 3 && $k.contains('\\u00e9')\"}}}");
  femu_rtdb_requester_t who = rt13_who(NULL, 0);
  femu_rtdb_path_t p = rt13_path("/ab\xc3\xa9");
  CHECK(femu_rtdb_rules_can_read(rules, NULL, &p, NULL, FEMU_RTDB_READ_GET, &who));
  p = rt13_path("/abc");
  CHECK(!femu_rtdb_rules_can_read(rules, NULL, &p, NULL, FEMU_RTDB_READ_GET, &who));
  femu_rtdb_rules_free(rules);
  /* `auth` members with odd names read as absent, never as present. */
  femu_rtdb_requester_t user = rt13_who(rt13_json("{\"uid\": \"u\\u0000\", \"a\\u0000\": true, \"l\": [1, 2]}"), 0);
  rules = rt13_load("{\"rules\":{\".read\":\"auth.uid == 'u\\\\u0000' && auth['a\\\\u0000'] == true && auth['a'] == null"
                    " && auth.l[1] == 2 && auth.l['1'] == 2 && auth.l[2] == null && auth.l['+1'] == 2 && auth.l.length == null\"}}");
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  CHECK(femu_rtdb_rules_can_read(rules, NULL, &root, NULL, FEMU_RTDB_READ_GET, &user));
  CHECK(!femu_rtdb_rules_can_read(rules, NULL, &root, NULL, FEMU_RTDB_READ_GET, &who));
  femu_rtdb_rules_free(rules);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_oom(void) {
  /* Memory running out while a rule runs makes it false, negated or not: never an allow. */
  femu_rtdb_tree_t *tree = rt13_seed();
  const char *exprs[] = {"data.child('s').val().toUpperCase() == 'HELLO'", "!(data.child('s').val() + 'x' == 'y')",
                         "auth.token.roles[0] == 'x'", "'a\\uD83D'.replace('a', 'bb').length == 3"};
  femu_rtdb_path_t t = rt13_path("/t");
  femu_rtdb_requester_t who = rt13_who(rt13_auth(), 0);
  for (size_t e = 0U; e < sizeof(exprs) / sizeof(exprs[0]); e++) {
    femu_rtdb_rules_t *rules = rt13_rule_at_t(".read", exprs[e]);
    CHECK(femu_rtdb_rules_can_read(rules, tree, &t, NULL, FEMU_RTDB_READ_GET, &who));
    bool reached_end = false;
    for (size_t n = 1U; n < 64U && !reached_end; n++) {
      femu_rtdb_rules_eval_debug_fail_at(n);
      bool allowed = femu_rtdb_rules_can_read(rules, tree, &t, NULL, FEMU_RTDB_READ_GET, &who);
      femu_rtdb_rules_eval_debug_fail_at(0U);
      /* Once the failure lies past the last allocation, the answer is the true one again. */
      if (allowed) reached_end = true;
    }
    CHECK(reached_end);
    femu_rtdb_rules_free(rules);
  }
  rt13_tree_free(tree);
}

/* --- REST: the rules route, and the decisions of loaded rules for every method (access.rs, rest.rs) --- */

#define RT13_RULES                                                                                                    \
  "{\"rules\":{\"pub\":{\".read\":true,\".write\":true},"                                                            \
  "\"priv\":{\".read\":\"auth != null && auth.uid == 'u1'\",\".write\":\"auth.uid == 'u1'\","                          \
  "\"$k\":{\".validate\":\"newData.isNumber()\"}},"                                                                   \
  "\"q\":{\".read\":\"query.orderByChild == 'h' && query.limitToFirst <= 2\",\".indexOn\":[\"h\"]},"                  \
  "\"cond\":{\".read\":false,\".write\":true}}}"
/* Unsigned JWTs: `{"sub":"u2","iat":1700000000}`, and `{"sub":"u1","iat":1700000000,"uid":"u2","admin":true,
   "firebase":{"sign_in_provider":"password"}}` (a `uid` claim never replaces the subject). */
#define RT13_JWT_U2 "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MiIsImlhdCI6MTcwMDAwMDAwMH0."
#define RT13_JWT_RICH                                                                                                 \
  "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSIsImlhdCI6MTcwMDAwMDAwMCwidWlkIjoidTIiLCJhZG1pbiI6dHJ1ZSwiZmlyZWJhc2UiOnsic2lnbl9p" \
  "bl9wcm92aWRlciI6InBhc3N3b3JkIn19."

static femu_rtdb_db_t *rt13_rest_db(bool strict, bool locked, const char *rules) {
  femu_rtdb_db_t *db = rt5_db(strict, locked);
  if (rules != NULL) {
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, rules) == 200U && rt5_body_is("{\"status\":\"ok\"}"));
  }
  return db;
}

static bool rt13_denied(unsigned status) { return rt5_refused(status, 401U, "Permission denied"); }

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_settings(void) {
  static const char k_open[] = "{\n    \"rules\": {\n        \".read\": true,\n        \".write\": true\n    }\n}";
  femu_rtdb_db_t *db = rt13_rest_db(false, false, NULL);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(k_open));
  /* Loaded rules answer their own text, byte for byte. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, RT13_RULES) == 200U && rt5_body_is("{\"status\":\"ok\"}"));
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(RT13_RULES));
  /* An administrator other than the owner while everything is allowed (the emulator profile) loads rules too. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", "Authorization: Bearer any", RT13_RULES) == 200U);
  /* Text that does not compile is refused with its diagnostics and changes nothing. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, "{\"rules\":{\".read\":\"nope(\"}}") == 400U);
  CHECK(g_rt5_resp.pending == FEMU_RTDB_PENDING_NONE && g_rt5_resp.body.len > 0U);
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, "{\"rules\":{\".read\":true}") == 400U);
  CHECK(rt5_send(db, false, "PUT", "/.settings/rules.json", 21U, RT5_OWNER, "{\"rules\":\0{}}", 13U) == 400U);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(RT13_RULES));
  /* Who may not load rules: anyone but an administrator, whatever the token claims, and a remote peer. */
  CHECK(rt5_refused(rt5_do(db, "PUT", "/.settings/rules.json", NULL, "{\"rules\":{\".read\":true}}"), 403U,
                    "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/.settings/rules.json?auth=" RT5_JWT, NULL, "{\"rules\":{\".read\":true}}"), 403U,
                    "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/.settings/rules.json?auth_variable_override=%7B%22admin%22%3Atrue%7D", NULL,
                           "{\"rules\":{\".read\":true}}"),
                    403U, "Permission denied."));
  CHECK(rt5_send(db, true, "PUT", "/.settings/rules.json", 21U, RT5_OWNER, "{\"rules\":{}}", 12U) == 403U);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(RT13_RULES));
  /* A body that is not UTF-8 is read as `from_utf8_lossy` reads it, and answered so. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=lossy", RT5_OWNER, "{\"rules\":{\".read\":\"'\xff' != 'x'\"}}") == 200U);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json?ns=lossy", RT5_OWNER, NULL) == 200U &&
        rt5_body_is("{\"rules\":{\".read\":\"'\xef\xbf\xbd' != 'x'\"}}"));
  CHECK(rt5_do(db, "GET", "/a.json?ns=lossy", NULL, NULL) == 200U);
  /* Loading rules does not make the namespace (the inspection makes its own, `fake-server`). */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=ghost", RT5_OWNER, "{\"rules\":{}}") == 200U);
  CHECK(rt5_do(db, "GET", "/.inspect/databases.json", NULL, NULL) == 200U &&
        rt5_body_is("[{\"name\":\"fake-server\"},{\"name\":\"lossy\"}]"));
  rt5_end(db);
  /* Locked: only the owner loads rules. */
  db = rt13_rest_db(false, true, NULL);
  CHECK(rt5_refused(rt5_do(db, "PUT", "/.settings/rules.json", "Authorization: Bearer any", "{\"rules\":{\".read\":true}}"),
                    403U, "Permission denied."));
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, "{\"rules\":{\".read\":true}}") == 200U);
  rt5_end(db);
  /* Loading from outside a request (a rules file): the name must be one the router answers. */
  db = rt13_rest_db(false, true, NULL);
  char *detail = NULL;
  size_t detail_len = 0U;
  CHECK(femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("fake-server"), femu_slice_from_cstr("{\"rules\":{\".read\":true}}"),
                                &detail, &detail_len));
  CHECK(detail == NULL && rt5_do(db, "GET", "/a.json", NULL, NULL) == 200U);
  CHECK(!femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("Bad Name"), femu_slice_from_cstr("{\"rules\":{}}"), &detail,
                                 &detail_len));
  CHECK(detail == NULL);
  CHECK(!femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("x"), femu_slice_from_cstr("{\"rules\":{\".read\":1+}}"), &detail,
                                 &detail_len));
  CHECK(detail != NULL && detail_len > 0U);
  free(detail);
  CHECK(rt5_do(db, "GET", "/a.json?ns=x", NULL, NULL) == 401U);
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_reads(void) {
  femu_rtdb_db_t *db = rt13_rest_db(false, false, RT13_RULES);
  CHECK(rt5_do(db, "PUT", "/priv/a.json", RT5_OWNER, "5") == 200U);
  CHECK(rt5_do(db, "GET", "/pub.json", NULL, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json", NULL, NULL)));
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv/a.json", NULL, NULL)));
  CHECK(rt13_denied(rt5_do(db, "GET", "/other.json", NULL, NULL)));
  CHECK(rt13_denied(rt5_do(db, "GET", "/.json", NULL, NULL)));
  /* A user: `auth` from the token's claims. */
  CHECK(rt5_do(db, "GET", "/priv.json?auth=" RT5_JWT, NULL, NULL) == 200U && rt5_body_is("{\"a\":5}"));
  CHECK(rt5_do(db, "GET", "/priv/a.json?auth=" RT5_JWT, NULL, NULL) == 200U && rt5_body_is("5"));
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?auth=" RT13_JWT_U2, NULL, NULL)));
  CHECK(rt5_do(db, "GET", "/priv.json?auth=" RT13_JWT_RICH, NULL, NULL) == 200U);
  /* A token that names no one is anonymous here (the emulator profile). */
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?auth=" RT5_JWT_NO_SUB, NULL, NULL)));
  /* The owner and, while everything is allowed, any administrator pass by. */
  CHECK(rt5_do(db, "GET", "/other.json", RT5_OWNER, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/other.json", "Authorization: Bearer any", NULL) == 200U);
  /* An administrator with an override is judged as the override says, the owner included. */
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?auth_variable_override=null", RT5_OWNER, NULL)));
  CHECK(rt5_do(db, "GET", "/priv.json?auth_variable_override=%7B%22uid%22%3A%22u1%22%7D", RT5_OWNER, NULL) == 200U);
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?auth_variable_override=%7B%22uid%22%3A%22u2%22%7D", RT5_OWNER, NULL)));
  /* An override without an administrator's token is not `auth`. */
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?auth_variable_override=%7B%22uid%22%3A%22u1%22%7D", NULL, NULL)));
  /* Queries: the rules see the query and come before the index. */
  CHECK(rt5_do(db, "GET", "/q.json?orderBy=%22h%22&limitToFirst=2", NULL, NULL) == 200U);
  CHECK(rt13_denied(rt5_do(db, "GET", "/q.json?orderBy=%22h%22&limitToFirst=3", NULL, NULL)));
  CHECK(rt13_denied(rt5_do(db, "GET", "/q.json", NULL, NULL)));
  CHECK(rt13_denied(rt5_do(db, "GET", "/q.json?shallow=true", NULL, NULL)));
  CHECK(rt5_refused(rt5_do(db, "GET", "/pub.json?orderBy=%22z%22", NULL, NULL), 400U,
                    "Index not defined, add \\\".indexOn\\\": \\\"z\\\", for path \\\"/pub\\\", to the rules"));
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv.json?orderBy=%22z%22", NULL, NULL)));
  /* `.indexOn` comes from the loaded rules, not from what was declared directly. */
  femu_rtdb_path_t pub = rt13_path("/pub");
  CHECK(femu_rtdb_db_declare_index(db, femu_slice_from_cstr("fake-server"), &pub, femu_slice_from_cstr("z")));
  CHECK(rt5_do(db, "GET", "/pub.json?orderBy=%22z%22", NULL, NULL) == 400U);
  CHECK(rt5_do(db, "GET", "/q.json?orderBy=%22h%22&limitToFirst=1", RT5_OWNER, NULL) == 200U);
  /* `.priority` is read as a child of its node. */
  CHECK(rt13_denied(rt5_do(db, "GET", "/priv/.priority.json", NULL, NULL)));
  CHECK(rt5_do(db, "GET", "/priv/.priority.json?auth=" RT5_JWT, NULL, NULL) == 200U);
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_writes(void) {
  femu_rtdb_db_t *db = rt13_rest_db(false, false, RT13_RULES);
  CHECK(rt5_do(db, "PUT", "/priv/a.json?auth=" RT5_JWT, NULL, "5") == 200U);
  CHECK(rt13_denied(rt5_do(db, "PUT", "/priv/a.json?auth=" RT13_JWT_U2, NULL, "6")));
  CHECK(rt13_denied(rt5_do(db, "PUT", "/priv/a.json", NULL, "6")));
  /* `.validate` on the written node. */
  CHECK(rt13_denied(rt5_do(db, "PUT", "/priv/a.json?auth=" RT5_JWT, NULL, "\"x\"")));
  /* `.validate` below the written node, for every child the new data holds. */
  CHECK(rt13_denied(rt5_do(db, "PUT", "/priv.json?auth=" RT5_JWT, NULL, "{\"a\":1,\"b\":\"x\"}")));
  CHECK(rt5_do(db, "PUT", "/priv.json?auth=" RT5_JWT, NULL, "{\"a\":1,\"b\":2}") == 200U);
  /* Nothing a refused write tried is left behind. */
  CHECK(rt5_do(db, "GET", "/priv.json", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"a\":1,\"b\":2}"));
  /* A deletion: no `.validate` holds a node that ends up absent. */
  CHECK(rt13_denied(rt5_do(db, "DELETE", "/priv/a.json", NULL, NULL)));
  CHECK(rt5_do(db, "DELETE", "/priv/a.json?auth=" RT5_JWT, NULL, NULL) == 200U);
  /* A push is judged at the new child. */
  CHECK(rt13_denied(rt5_do(db, "POST", "/priv.json", NULL, "7")));
  CHECK(rt13_denied(rt5_do(db, "POST", "/priv.json?auth=" RT5_JWT, NULL, "\"x\"")));
  CHECK(rt5_do(db, "POST", "/priv.json?auth=" RT5_JWT, NULL, "7") == 200U);
  CHECK(rt5_do(db, "PUT", "/pub/x.json", NULL, "{\"y\":1}") == 200U);
  CHECK(rt13_denied(rt5_do(db, "PUT", "/elsewhere.json", NULL, "1")));
  /* A priority is written as part of its node. */
  CHECK(rt5_do(db, "PUT", "/pub/x/.priority.json", NULL, "3") == 200U);
  CHECK(rt5_do(db, "PUT", "/priv/b/.priority.json?auth=" RT5_JWT, NULL, "3") == 200U);
  CHECK(rt13_denied(rt5_do(db, "PUT", "/priv/b/.priority.json", NULL, "4")));
  /* A conditional write needs the read too, before the comparison. */
  CHECK(rt13_denied(rt5_do(db, "PUT", "/cond.json", "If-Match: \"anything\"", "1")));
  CHECK(rt5_do(db, "PUT", "/cond.json", NULL, "1") == 200U);
  CHECK(rt5_do(db, "PUT", "/pub/c.json", "If-Match: \"wrong\"", "1") == 412U);
  /* The owner passes by; an override is judged. */
  CHECK(rt5_do(db, "PUT", "/elsewhere.json", RT5_OWNER, "1") == 200U);
  CHECK(rt13_denied(rt5_do(db, "PUT", "/elsewhere.json?auth_variable_override=null", RT5_OWNER, "1")));
  CHECK(rt5_do(db, "PUT", "/priv/z.json?auth_variable_override=%7B%22uid%22%3A%22u1%22%7D", RT5_OWNER, "1") == 200U);
  /* A write the tree refuses keeps its own answer. */
  CHECK(rt5_do(db, "PUT", "/pub/n/.priority.json", NULL, "3") == 400U);
  rt5_end(db);
}

/* Both rules see the original sibling values and the final values of the entire PATCH. */
static FEMU_TEST_NOINLINE void test_rtdb_13_rest_patch_views(void) {
  static const char k_rules[] =
      "{\"rules\":{\"pair\":{"
      "\"a\":{\".write\":\"root.child('pair').child('b').val() == 7 && data.val() == 1 && "
      "newData.val() == 2 && newData.parent().child('b').val() == 3\"},"
      "\"b\":{\".write\":true,\".validate\":\"newData.parent().child('a').val() == 2\"}}}}";
  femu_rtdb_db_t *db = rt13_rest_db(true, true, k_rules);
  CHECK(rt5_do(db, "PUT", "/pair.json", RT5_OWNER, "{\"a\":1,\"b\":7}") == 200U);
  const femu_rtdb_tree_t *tree = femu_rtdb_db_tree(db, femu_slice_from_cstr("fake-server"));
  CHECK(tree != NULL);
  uint64_t version = tree->store.commit_version;
  CHECK(rt5_do(db, "PATCH", "/pair.json", NULL, "{\"a\":{\".sv\":{\"increment\":1}},\"b\":3}") == 200U);
  CHECK(rt5_body_is("{\"a\":2,\"b\":3}"));
  CHECK(rt5_do(db, "GET", "/pair.json", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"a\":2,\"b\":3}"));
  CHECK(tree->store.commit_version == version + 1U);
  CHECK(rt5_do(db, "PATCH", "/pair.json", NULL, "{}") == 200U && rt5_body_is("{}"));
  CHECK(tree->store.commit_version == version + 1U);
  rt5_end(db);
}

/* Rules judge a priority at its parent, and the tree's own priority refusal takes precedence. */
static FEMU_TEST_NOINLINE void test_rtdb_13_rest_patch_priority(void) {
  static const char k_rules[] =
      "{\"rules\":{\"pair\":{\"a\":{\".write\":true,\".validate\":\"newData.getPriority() == 9\"}}}}";
  femu_rtdb_db_t *db = rt13_rest_db(true, true, k_rules);
  CHECK(rt5_do(db, "PUT", "/pair/a.json", RT5_OWNER, "1") == 200U);
  CHECK(rt5_do(db, "PATCH", "/pair.json", NULL, "{\"a/.priority\":9}") == 200U);
  CHECK(rt13_denied(rt5_do(db, "PATCH", "/pair.json", NULL, "{\"a/.priority\":8}")));
  CHECK(rt5_refused(rt5_do(db, "PATCH", "/pair.json", NULL, "{\"missing/.priority\":9}"), 400U,
                    "could not set priority on non-existent node"));
  CHECK(rt5_do(db, "GET", "/pair/a.json?format=export", RT5_OWNER, NULL) == 200U);
  CHECK(rt5_body_is("{\".value\":1,\".priority\":9.0}"));
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_patch_oom(void) {
  const char *rules = "{\"rules\":{\".write\":\"newData.child('a').isNumber() && newData.child('b').isNumber()\"}}";
  const char *body = "{\"a\":1,\"b\":2}";
  femu_rtdb_db_t *db = rt13_rest_db(true, true, rules);
  CHECK(femu_rtdb_db_namespace_count(db) == 0U);
  femu_rtdb_tree_debug_fail_at(1U);
  unsigned status = rt5_do(db, "PATCH", "/.json", NULL, body);
  femu_rtdb_tree_debug_fail_at(0U);
  CHECK(status == 500U && femu_rtdb_db_namespace_count(db) == 0U);
  femu_rtdb_rules_eval_debug_fail_at(1U);
  status = rt5_do(db, "PATCH", "/.json", NULL, body);
  femu_rtdb_rules_eval_debug_fail_at(0U);
  CHECK(status == 401U && femu_rtdb_db_namespace_count(db) == 0U);
  /* The attachment header is allocated while assembling the response, before publication. */
  femu_rtdb_rest_debug_fail_at(1U);
  status = rt5_do(db, "PATCH", "/.json?download=patch.json", NULL, body);
  femu_rtdb_rest_debug_fail_at(0U);
  CHECK(status == 500U && femu_rtdb_db_namespace_count(db) == 0U);
  /* Materializing the authorized namespace can fail allocating the list, record, or name. */
  for (size_t step = 1U; step <= 3U; step++) {
    rt5_end(db);
    db = rt13_rest_db(true, true, rules);
    femu_rtdb_rest_debug_fail_at(step);
    status = rt5_do(db, "PATCH", "/.json", NULL, body);
    femu_rtdb_rest_debug_fail_at(0U);
    CHECK(status == 500U && femu_rtdb_db_namespace_count(db) == 0U);
  }
  CHECK(rt5_do(db, "PATCH", "/.json", NULL, body) == 200U);
  CHECK(femu_rtdb_db_namespace_count(db) == 1U);
  CHECK(rt5_do(db, "GET", "/.json", RT5_OWNER, NULL) == 200U && rt5_body_is(body));
  rt5_end(db);
}

/* End-to-end rows from the loaded PATCH rules PICT model. */
static FEMU_TEST_NOINLINE void test_rtdb_13_pict_patch(void) {
  static const char k_views[] =
      "{\"rules\":{\"pair\":{"
      "\"a\":{\".write\":\"data.val() == root.child('pair').child('a').val() && "
      "newData.val() == 2 && newData.parent().child('b').val() == 3\"},"
      "\"b\":{\".write\":true,\".validate\":\"newData.parent().child('a').val() == 2\"}}}}";
  static const char k_write_denied[] =
      "{\"rules\":{\"pair\":{\"a\":{\".write\":true},\"b\":{\".write\":false}}}}";
  static const char k_validate_denied[] =
      "{\"rules\":{\"pair\":{\".write\":true,\"b\":{\".validate\":\"newData.isString()\"}}}}";
  FILE *fp = fopen("verification/pict/rtdb-patch-rules.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *cols[4];
    CHECK(rt5_split(line, cols, 4U) == 4U);
    bool empty = strcmp(cols[0], "empty") == 0;
    bool views = strcmp(cols[0], "views") == 0;
    const char *rules = empty ? "{\"rules\":{\".write\":false}}" :
        views ? k_views : strcmp(cols[0], "write_denied") == 0 ? k_write_denied : k_validate_denied;
    bool seeded = strcmp(cols[1], "seeded") == 0;
    bool strict = strcmp(cols[2], "strict_locked") == 0;
    bool silent = strcmp(cols[3], "silent") == 0;
    femu_rtdb_db_t *db = rt13_rest_db(strict, strict, rules);
    const char *before = seeded ? "{\"a\":1,\"b\":7}" : "null";
    if (seeded) CHECK(rt5_do(db, "PUT", "/pair.json", RT5_OWNER, before) == 200U);
    const char *body = empty ? "{}" : "{\"a\":2,\"b\":3}";
    unsigned status = rt5_do(db, "PATCH", silent ? "/pair.json?print=silent" : "/pair.json", NULL, body);
    if (views || empty) {
      if (silent) {
        CHECK(status == 204U && g_rt5_resp.body.len == 0U);
      } else {
        CHECK(status == 200U && rt5_body_is(body));
      }
    } else {
      CHECK(rt13_denied(status));
      CHECK(femu_rtdb_db_namespace_count(db) == (seeded ? 1U : 0U));
    }
    CHECK(rt5_do(db, "GET", "/pair.json", RT5_OWNER, NULL) == 200U);
    CHECK(rt5_body_is(views ? body : before));
    rt5_end(db);
    rows++;
  }
  CHECK(fclose(fp) == 0);
  CHECK(rows == 8U);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_pict_patch_response_cap(void) {
  static const char k_rules[] =
      "{\"rules\":{\"pair\":{\".write\":\"newData.child('a').val() == 2 && newData.child('b').val() == 3\"}}}";
  static const char k_body[] = "{\"a\":2,\"b\":3}";
  FILE *fp = fopen("verification/pict/rtdb-patch-response-cap.tsv", "r");
  CHECK(fp != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *cols[3];
    CHECK(rt5_split(line, cols, 3U) == 3U);
    bool seeded = strcmp(cols[0], "seeded") == 0;
    bool below_echo = strcmp(cols[1], "below_echo") == 0;
    bool above_echo = strcmp(cols[1], "above_echo") == 0;
    bool silent = strcmp(cols[2], "silent") == 0;
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    femu_rtdb_options_init(&options.core, true);
    options.credentials_strict = true;
    options.rules = FEMU_RTDB_RULES_DENY_ALL;
    if (seeded && below_echo && !silent) {
      options.response_max_bytes = 3U;
      femu_rtdb_db_t *limited = femu_rtdb_db_create(&options, 7U);
      CHECK(limited != NULL);
      CHECK(rt5_do(limited, "PUT", "/p.json", RT5_OWNER, "1") == 200U);
      CHECK(rt5_do(limited, "PATCH", "/p.json", RT5_OWNER, "null") == 500U);
      CHECK(rt5_do(limited, "GET", "/p.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
      rt5_end(limited);
    }
    options.response_max_bytes = strlen(k_body) + (above_echo ? 1U : 0U) - (below_echo ? 1U : 0U);
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
    CHECK(db != NULL);
    char *detail = NULL;
    size_t detail_len = 0U;
    CHECK(femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr("fake-server"), femu_slice_from_cstr(k_rules),
                                 &detail, &detail_len));
    free(detail);
    if (seeded) {
      CHECK(rt5_do(db, "PUT", "/pair.json?print=silent", RT5_OWNER, "{\"a\":1,\"b\":7}") == 204U);
    }
    CHECK(femu_rtdb_db_namespace_count(db) == (seeded ? 1U : 0U));
    unsigned status = rt5_do(db, "PATCH", silent ? "/pair.json?print=silent" : "/pair.json", NULL, k_body);
    bool committed = silent || !below_echo;
    if (silent) {
      CHECK(status == 204U && g_rt5_resp.body.len == 0U);
    } else if (committed) {
      CHECK(status == 200U && rt5_body_is(k_body));
    } else {
      CHECK(rt5_refused(status, 500U, "The answer is larger than this server sends"));
    }
    CHECK(femu_rtdb_db_namespace_count(db) == (seeded || committed ? 1U : 0U));
    CHECK(rt5_do(db, "GET", "/pair/a.json", RT5_OWNER, NULL) == 200U);
    CHECK(rt5_body_is(committed ? "2" : seeded ? "1" : "null"));
    CHECK(rt5_do(db, "GET", "/pair/b.json", RT5_OWNER, NULL) == 200U);
    CHECK(rt5_body_is(committed ? "3" : seeded ? "7" : "null"));
    rt5_end(db);
    rows++;
  }
  CHECK(fclose(fp) == 0 && rows >= 6U);
}

/* The rules of one namespace never judge another; a namespace without rules follows the rules mode. */
static FEMU_TEST_NOINLINE void test_rtdb_13_rest_namespaces(void) {
  {
    femu_rtdb_db_t *db = rt13_rest_db(false, false, NULL);
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=a", RT5_OWNER, "{\"rules\":{\".read\":true}}") == 200U);
    FILE *notes = tmpfile();
    int saved = dup(STDERR_FILENO);
    CHECK(notes && saved >= 0 && dup2(fileno(notes), STDERR_FILENO) >= 0);
    for (int i = 0; i < 33; ++i) {
      char path[64];
      snprintf(path, sizeof(path), "/x.json?ns=other%d", i);
      CHECK(rt5_do(db, "GET", path, NULL, NULL) == 200U);
      CHECK(rt5_do(db, "GET", path, NULL, NULL) == 200U);
    }
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    rewind(notes);
    for (int i = 0; i < 32; ++i) {
      char line[256], expected[64];
      snprintf(expected, sizeof(expected), "ns=other%d has no rules loaded", i);
      CHECK(fgets(line, sizeof(line), notes) && strstr(line, expected));
    }
    CHECK(fgetc(notes) == EOF);
    fclose(notes);
    rt5_end(db);
  }
  for (int locked = 0; locked < 2; locked++) {
    femu_rtdb_db_t *db = rt13_rest_db(false, locked == 1, NULL);
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=a", RT5_OWNER, "{\"rules\":{\".read\":false,\".write\":false}}") == 200U);
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=b", RT5_OWNER, "{\"rules\":{\".read\":true,\".write\":true}}") == 200U);
    CHECK(rt13_denied(rt5_do(db, "GET", "/x.json?ns=a", NULL, NULL)));
    CHECK(rt13_denied(rt5_do(db, "PUT", "/x.json?ns=a", NULL, "1")));
    CHECK(rt5_do(db, "GET", "/x.json?ns=b", NULL, NULL) == 200U);
    CHECK(rt5_do(db, "PUT", "/x.json?ns=b", NULL, "1") == 200U);
    /* The namespace a Host header names is judged by its own rules. */
    CHECK(rt13_denied(rt5_do(db, "GET", "/x.json", "Host: a.firebaseio.com", NULL)));
    CHECK(rt5_do(db, "GET", "/x.json", "Host: b.firebaseio.com", NULL) == 200U);
    FILE *notes = tmpfile();
    int saved = dup(STDERR_FILENO);
    CHECK(notes && saved >= 0 && dup2(fileno(notes), STDERR_FILENO) >= 0);
    unsigned status = rt5_do(db, "GET", "/x.json?ns=c", NULL, NULL);
    CHECK(locked == 1 ? rt13_denied(status) : status == 200U);
    status = rt5_do(db, "GET", "/x.json?ns=c", "Authorization: Bearer any", NULL);
    CHECK(locked == 1 ? rt13_denied(status) : status == 200U);
    fflush(stderr);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    rewind(notes);
    char line[512];
    CHECK(fgets(line, sizeof(line), notes) && strstr(line, "ns=c has no rules loaded"));
    CHECK(fgetc(notes) == EOF);
    fclose(notes);
    /* Under locked access an administrator other than the owner is judged by the rules. */
    status = rt5_do(db, "GET", "/x.json?ns=a", "Authorization: Bearer any", NULL);
    CHECK(locked == 1 ? rt13_denied(status) : status == 200U);
    CHECK(rt5_do(db, "GET", "/x.json?ns=b", "Authorization: Bearer any", NULL) == 200U);
    CHECK(rt5_do(db, "GET", "/x.json?ns=a", RT5_OWNER, NULL) == 200U);
    rt5_end(db);
  }
}

/* A token's claims become `auth` only after the verifier accepts it; strict refuses one it does not. */
static femu_rtdb_token_result_t rt13_verifier(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now_ms, femu_arena_t *arena,
                          femu_slice_t *claims) {
  (void)ctx;
  (void)now_ms;
  (void)arena;
  static const char k_claims[] = "{\"sub\":\"u1\",\"iat\":1700000000,\"firebase\":{\"sign_in_provider\":\"custom\"}}";
  if (!femu_slice_eq(token, femu_slice_from_cstr("good")) || !femu_slice_eq(ns, femu_slice_from_cstr("fake-server"))) {
    return FEMU_RTDB_TOKEN_INVALID;
  }
  *claims = femu_slice_from_cstr(k_claims);
  return FEMU_RTDB_TOKEN_VALID;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_verified_auth(void) {
  static const char k_rules[] =
      "{\"rules\":{\"p\":{\".read\":\"auth.uid == 'u1' && auth.provider == 'custom' && auth.token.sub == 'u1'\"}}}";
  for (int strict = 0; strict < 2; strict++) {
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    femu_rtdb_options_init(&options.core, strict == 1);
    options.credentials_strict = strict == 1;
    options.id_tokens = rt13_verifier;
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
    CHECK(db != NULL);
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, k_rules) == 200U);
    CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=other", RT5_OWNER, k_rules) == 200U);
    CHECK(rt5_do(db, "GET", "/p.json?auth=good", NULL, NULL) == 200U);
    /* An unsigned token claiming the same user is no one: refused under strict, anonymous otherwise. */
    CHECK(rt5_do(db, "GET", "/p.json?auth=" RT5_JWT, NULL, NULL) == 401U);
    /* The verifier judges per namespace: a token of this one is no user of another. */
    CHECK(rt5_do(db, "GET", "/p.json?ns=other&auth=good", NULL, NULL) == 401U);
    rt5_end(db);
  }
}

/* A stub verifier can report a resource failure directly or through a nested allocation. */
static femu_rtdb_token_result_t rt13_token_result(void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now_ms,
                                                 femu_arena_t *arena, femu_slice_t *claims) {
  const char *outcome = ctx;
  if (strcmp(outcome, "valid") == 0) return rt13_verifier(NULL, token, ns, now_ms, arena, claims);
  if (strcmp(outcome, "resource") == 0) return FEMU_RTDB_TOKEN_RESOURCE_FAILURE;
  if (strcmp(outcome, "nested") == 0) CHECK(femu_arena_alloc(arena, SIZE_MAX) == NULL);
  return FEMU_RTDB_TOKEN_INVALID;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_token_resources(void) {
  FILE *fp = fopen("verification/pict/rtdb-credential-result.tsv", "r");
  CHECK(fp != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *cols[3];
    CHECK(rt5_split(line, cols, 3U) == 3U);
    bool strict = strcmp(cols[0], "strict") == 0;
    bool valid = strcmp(cols[1], "valid") == 0;
    bool invalid = strcmp(cols[1], "invalid") == 0;
    bool write = strcmp(cols[2], "put") == 0;
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    femu_rtdb_options_init(&options.core, strict);
    options.credentials_strict = strict;
    options.id_tokens = rt13_token_result;
    options.id_tokens_ctx = cols[1];
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
    CHECK(db != NULL);
    const char *path = valid ? "/probe.json?auth=good" : "/probe.json?auth=fixture.rejected";
    unsigned status = rt5_do(db, write ? "PUT" : "GET", path, NULL, write ? "1" : NULL);
    unsigned expected = valid || (invalid && !strict) ? 200U : invalid ? 401U : 500U;
    CHECK(status == expected);
    if (expected == 500U) {
      CHECK(rt5_body_is("{\n  \"error\" : \"Internal server error: out of memory\"\n}\n"));
      CHECK(femu_rtdb_db_namespace_count(db) == 0U);
    }
    rt5_end(db);
    rows++;
  }
  CHECK(fclose(fp) == 0 && rows >= 5U);
}

/* An evaluation that runs out of memory denies (the safe side); a request is never allowed that rules deny. */
static FEMU_TEST_NOINLINE void test_rtdb_13_rest_oom(void) {
  femu_rtdb_db_t *db = rt13_rest_db(false, false, RT13_RULES);
  bool reached_end = false;
  for (size_t n = 1U; n < 200U && !reached_end; n++) {
    femu_rtdb_rules_eval_debug_fail_at(n);
    unsigned denied = rt5_do(db, "PUT", "/priv/a.json?auth=" RT13_JWT_U2, NULL, "6");
    femu_rtdb_rules_eval_debug_fail_at(n);
    unsigned read = rt5_do(db, "GET", "/priv.json?auth=" RT5_JWT, NULL, NULL);
    femu_rtdb_rules_eval_debug_fail_at(0U);
    CHECK(denied == 401U);
    CHECK(read == 200U || read == 401U);
    reached_end = read == 200U;
  }
  CHECK(reached_end);
  CHECK(rt5_do(db, "GET", "/priv.json", RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
  rt5_end(db);
}

/* --- PICT: verification/pict/rtdb-rules-decisions.tsv (rule x op x who x depth x data x mode) --- */

typedef struct {
  const char *rule, *op, *who, *data, *mode;
  int depth;
} rt13_pict_row_t;

static bool rt13_is(const char *a, const char *b) { return strcmp(a, b) == 0; }

/* The rules of each `rule` value (`unloaded`: none). */
static const char *rt13_pict_rules(const char *rule) {
  if (rt13_is(rule, "upper_true")) {
    return "{\"rules\":{\"r\":{\".read\":true,\".write\":true,\"a\":{\".read\":false,\".write\":false}}}}";
  }
  if (rt13_is(rule, "lower_only")) return "{\"rules\":{\"r\":{\"a\":{\".read\":true,\".write\":true}}}}";
  if (rt13_is(rule, "auth_uid")) {
    return "{\"rules\":{\"r\":{\".read\":\"auth != null && auth.uid == 'u1'\",\".write\":\"auth.uid == 'u1'\"}}}";
  }
  if (rt13_is(rule, "validate_number")) {
    return "{\"rules\":{\"r\":{\".read\":true,\".write\":true,\"$k\":{\".validate\":\"newData.isNumber()\"}}}}";
  }
  if (rt13_is(rule, "query_order")) {
    return "{\"rules\":{\"r\":{\".read\":\"query.orderByChild == 'h'\",\".write\":true,\".indexOn\":[\"h\"]}}}";
  }
  if (rt13_is(rule, "none")) return "{\"rules\":{\"other\":{\".read\":true}}}";
  return NULL;
}

/* The oracle: what the request is answered, from the semantics of rules/mod.rs and access.rs written out for these
   rules (independently of the evaluator). */
static unsigned rt13_pict_expected(const rt13_pict_row_t *row) {
  bool open = rt13_is(row->mode, "open");
  bool bypass = rt13_is(row->who, "owner") || (rt13_is(row->who, "admin_other") && open);
  bool u1 = rt13_is(row->who, "user_u1") || rt13_is(row->who, "owner_override_u1");
  bool loaded = !rt13_is(row->rule, "unloaded");
  const char *rule = row->rule, *op = row->op;
  bool query = rt13_is(op, "GET_query");
  bool check = rt13_is(op, "GET_shallow") || rt13_is(op, "PUT_cond");
  bool read;
  if (bypass) {
    read = true;
  } else if (!loaded) {
    read = open;
  } else if (rt13_is(rule, "upper_true") || rt13_is(rule, "validate_number")) {
    read = true;
  } else if (rt13_is(rule, "lower_only")) {
    read = row->depth >= 2;
  } else if (rt13_is(rule, "auth_uid")) {
    read = u1;
  } else if (rt13_is(rule, "query_order")) {
    read = query && !check;
  } else {
    read = false;
  }
  if (rt13_is(op, "GET") || rt13_is(op, "GET_shallow") || query) {
    if (!read) return 401U;
    if (query) return loaded && rt13_is(rule, "query_order") && row->depth == 1 ? 200U : 400U;
    return 200U;
  }
  bool post = rt13_is(op, "POST");
  bool write;
  if (bypass) {
    write = true;
  } else if (!loaded) {
    write = open;
  } else if (rt13_is(rule, "upper_true") || rt13_is(rule, "query_order")) {
    write = true;
  } else if (rt13_is(rule, "lower_only")) {
    write = row->depth >= 2; /* a push below /r lands at /r/<id>, which no level names */
  } else if (rt13_is(rule, "auth_uid")) {
    write = u1;
  } else if (rt13_is(rule, "validate_number")) {
    /* `.validate` at /r/$k: the new /r/a must be a number wherever it exists. */
    if (rt13_is(op, "DELETE")) {
      write = true;
    } else if (post) {
      write = row->depth == 1;
    } else {
      write = row->depth <= 2;
    }
  } else {
    write = false;
  }
  if (rt13_is(op, "PUT_cond")) return write && read ? 412U : 401U;
  return write ? 200U : 401U;
}

static unsigned rt13_pict_run(const rt13_pict_row_t *row) {
  femu_rtdb_db_t *db = rt5_db(false, rt13_is(row->mode, "locked"));
  const char *rules = rt13_pict_rules(row->rule);
  if (rules != NULL) CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, rules) == 200U);
  const char *path = row->depth == 1 ? "/r" : row->depth == 2 ? "/r/a" : "/r/a/b";
  char target[512];
  if (!rt13_is(row->data, "absent")) {
    snprintf(target, sizeof(target), "%s.json", path);
    CHECK(rt5_do(db, "PUT", target, RT5_OWNER, rt13_is(row->data, "number") ? "5" : "\"s\"") == 200U);
  }
  const char *headers = NULL, *params = "";
  if (rt13_is(row->who, "user_u1")) params = "auth=" RT5_JWT;
  if (rt13_is(row->who, "user_u2")) params = "auth=" RT13_JWT_U2;
  if (rt13_is(row->who, "owner")) headers = RT5_OWNER;
  if (rt13_is(row->who, "admin_other")) headers = "Authorization: Bearer any";
  if (rt13_is(row->who, "owner_override_null")) {
    headers = RT5_OWNER;
    params = "auth_variable_override=null";
  }
  if (rt13_is(row->who, "owner_override_u1")) {
    headers = RT5_OWNER;
    params = "auth_variable_override=%7B%22uid%22%3A%22u1%22%7D";
  }
  const char *extra = rt13_is(row->op, "GET_shallow") ? "shallow=true" : rt13_is(row->op, "GET_query") ? "orderBy=%22h%22" : "";
  char cond_headers[256];
  if (rt13_is(row->op, "PUT_cond")) {
    snprintf(cond_headers, sizeof(cond_headers), "%s%sIf-Match: \"stale\"", headers != NULL ? headers : "",
             headers != NULL ? "\n" : "");
    headers = cond_headers;
  }
  snprintf(target, sizeof(target), "%s.json?%s%s%s", path, params, params[0] != '\0' && extra[0] != '\0' ? "&" : "", extra);
  const char *method = rt13_is(row->op, "PUT_cond") ? "PUT" : strncmp(row->op, "GET", 3U) == 0 ? "GET" : row->op;
  const char *body = rt13_is(method, "GET") || rt13_is(method, "DELETE") ? NULL : "1";
  unsigned status = rt5_do(db, method, target, headers, body);
  rt5_end(db);
  return status;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_pict_decisions(void) {
  FILE *fp = fopen("verification/pict/rtdb-rules-decisions.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  char *cols[8];
  size_t rows = 0U, failed = 0U;
  CHECK(fgets(line, sizeof(line), fp) != NULL); /* the header */
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    if (line[0] == '\0') continue;
    CHECK(rt5_split(line, cols, 8U) == 6U);
    rt13_pict_row_t row = {cols[0], cols[1], cols[2], cols[4], cols[5], atoi(cols[3])};
    unsigned want = rt13_pict_expected(&row), got = rt13_pict_run(&row);
    if (want != got) {
      fprintf(stderr, "rtdb-13 pict row %zu (%s %s %s %d %s %s): %u, expected %u\n", rows + 1U, row.rule, row.op, row.who,
              row.depth, row.data, row.mode, got, want);
      failed++;
    }
    rows++;
  }
  fclose(fp);
  CHECK(rows == 62U);
  CHECK(failed == 0U);
}

/* --- The rules store and `auth` (femu_rtdb_rules_store.c) --- */

/* The text a body is kept as: `String::from_utf8_lossy`, each maximal malformed part one U+FFFD. */
static bool rt13_kept_as(femu_rtdb_rules_store_t *store, const char *in, const char *want) {
  char body[256], expect[256];
  snprintf(body, sizeof(body), "{\"rules\":{\".read\":\"'%s' != 'x'\"}}", in);
  snprintf(expect, sizeof(expect), "{\"rules\":{\".read\":\"'%s' != 'x'\"}}", want);
  char *detail = NULL;
  size_t detail_len = 0U;
  if (femu_rtdb_rules_store_set(store, femu_slice_from_cstr("n"), (const uint8_t *)body, strlen(body), &detail,
                                &detail_len) != FEMU_RTDB_RULES_SET_OK) {
    free(detail);
    return false;
  }
  femu_slice_t text = {NULL, 0U};
  if (femu_rtdb_rules_store_get(store, femu_slice_from_cstr("n"), &text) == NULL) return false;
  bool same = text.len == strlen(expect) && memcmp(text.ptr, expect, text.len) == 0;
  if (!same) fprintf(stderr, "rtdb-13 lossy: %.*s, expected %s\n", (int)text.len, (const char *)text.ptr, expect);
  return same;
}

static bool rt13_member_is(const femu_rtdb_json_t *object, size_t index, const char *key) {
  return index < object->count && object->members[index].key_len == strlen(key) &&
         memcmp(object->members[index].key, key, strlen(key)) == 0;
}

static FEMU_TEST_NOINLINE void test_rtdb_13_store_unit(void) {
  femu_rtdb_rules_store_t *store = femu_rtdb_rules_store_create();
  CHECK(store != NULL);
  /* Each class of lead byte, at and around its bounds (Rust's `Utf8Error::error_len`). */
#define FFFD "\xef\xbf\xbd"
  CHECK(rt13_kept_as(store, "\x7f", "\x7f"));
  CHECK(rt13_kept_as(store, "\x80", FFFD));
  CHECK(rt13_kept_as(store, "\xc1\xbf", FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xc2\x80", "\xc2\x80"));
  CHECK(rt13_kept_as(store, "\xdf\xbf", "\xdf\xbf"));
  CHECK(rt13_kept_as(store, "\xc2\x7f", FFFD "\x7f"));
  CHECK(rt13_kept_as(store, "\xc2\xc0", FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xe0\x9f\x80", FFFD FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xe0\xa0\x80", "\xe0\xa0\x80"));
  CHECK(rt13_kept_as(store, "\xe1\x80\x80", "\xe1\x80\x80"));
  CHECK(rt13_kept_as(store, "\xed\x9f\xbf", "\xed\x9f\xbf"));
  CHECK(rt13_kept_as(store, "\xed\xa0\x80", FFFD FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xef\xbf\xbf", "\xef\xbf\xbf"));
  CHECK(rt13_kept_as(store, "\xef\xbf", FFFD));
  CHECK(rt13_kept_as(store, "\xef\xbf\x7f", FFFD "\x7f"));
  CHECK(rt13_kept_as(store, "\xef\xbf\xc0", FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xef\x7f", FFFD "\x7f"));
  CHECK(rt13_kept_as(store, "\xf0\x8f\xbf\xbf", FFFD FFFD FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xf0\x90\x80\x80", "\xf0\x90\x80\x80"));
  CHECK(rt13_kept_as(store, "\xf1\x80\x80\x80", "\xf1\x80\x80\x80"));
  CHECK(rt13_kept_as(store, "\xf4\x8f\xbf\xbf", "\xf4\x8f\xbf\xbf"));
  CHECK(rt13_kept_as(store, "\xf4\x90\x80\x80", FFFD FFFD FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xf0\x90\x80", FFFD));
  CHECK(rt13_kept_as(store, "\xf0\x90", FFFD));
  CHECK(rt13_kept_as(store, "\xf5\x80", FFFD FFFD));
  CHECK(rt13_kept_as(store, "\xe0\x80", FFFD FFFD));
#undef FFFD
  /* The same text keeps what is loaded; another text of the same length replaces it. */
  char *detail = NULL;
  size_t detail_len = 0U;
  static const char k_a[] = "{\"rules\":{\".read\":true }}";
  static const char k_c[] = "{\"rules\":{\".read\": true}}";
  CHECK(sizeof(k_a) == sizeof(k_c));
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr("s"), (const uint8_t *)k_a, strlen(k_a), &detail,
                                  &detail_len) == FEMU_RTDB_RULES_SET_OK);
  const femu_rtdb_rules_t *first = femu_rtdb_rules_store_get(store, femu_slice_from_cstr("s"), NULL);
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr("s"), (const uint8_t *)k_a, strlen(k_a), &detail,
                                  &detail_len) == FEMU_RTDB_RULES_SET_OK);
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("s"), NULL) == first);
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr("s"), (const uint8_t *)k_c, strlen(k_c), &detail,
                                  &detail_len) == FEMU_RTDB_RULES_SET_OK);
  femu_slice_t text = {NULL, 0U};
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("s"), &text) != NULL);
  CHECK(text.len == strlen(k_c) && memcmp(text.ptr, k_c, text.len) == 0);
  /* Namespaces are kept apart, the empty name included; an unknown one has nothing loaded. */
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr(""), (const uint8_t *)k_a, strlen(k_a), &detail,
                                  &detail_len) == FEMU_RTDB_RULES_SET_OK);
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr(""), &text) != NULL && text.len == strlen(k_a));
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("s"), &text) != NULL && text.len == strlen(k_c) &&
        memcmp(text.ptr, k_c, text.len) == 0);
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("t"), &text) == NULL);
  CHECK(femu_rtdb_rules_store_get(NULL, femu_slice_from_cstr("s"), &text) == NULL);
  /* A refusal keeps what was loaded. */
  CHECK(femu_rtdb_rules_store_set(store, femu_slice_from_cstr("s"), (const uint8_t *)"{", 1U, &detail, &detail_len) ==
        FEMU_RTDB_RULES_SET_REFUSED);
  CHECK(detail != NULL && detail_len > 0U);
  free(detail);
  CHECK(femu_rtdb_rules_store_get(store, femu_slice_from_cstr("s"), &text) != NULL && text.len == strlen(k_c));
  femu_rtdb_rules_store_destroy(store);
  femu_rtdb_rules_store_destroy(NULL);

  /* The reserved claims, exactly. */
  static const char *const k_reserved[] = {"sub", "uid", "iat", "exp", "nbf", "aud", "iss", "jti", "auth_time", "firebase"};
  for (size_t i = 0U; i < 10U; i++) CHECK(femu_rtdb_claim_is_reserved((const uint8_t *)k_reserved[i], strlen(k_reserved[i])));
  static const char *const k_free[] = {"", "su", "subs", "auth_tim", "firebase_", "admin", "Sub", "firebas"};
  for (size_t i = 0U; i < 8U; i++) CHECK(!femu_rtdb_claim_is_reserved((const uint8_t *)k_free[i], strlen(k_free[i])));

  /* `auth`: token, provider, every claim that is not reserved (the last one included), uid from `sub`, in key order. */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  const femu_rtdb_json_t *auth = NULL;
  bool oom = true;
  static const char k_claims[] = "{\"sub\":\"u1\",\"iat\":1,\"exp\":2,\"aud\":\"p\",\"iss\":\"i\",\"jti\":\"j\",\"nbf\":0,"
                                 "\"auth_time\":1,\"uid\":\"u2\",\"firebase\":{\"sign_in_provider\":\"password\"},"
                                 "\"zeta\":1,\"admin\":true}";
  CHECK(femu_rtdb_auth_from_claims(femu_slice_from_cstr(k_claims), true, &arena, &auth, &oom, NULL) && !oom);
  CHECK(auth != NULL && auth->kind == FEMU_RTDB_JSON_OBJECT && auth->count == 5U);
  CHECK(rt13_member_is(auth, 0U, "admin") && rt13_member_is(auth, 1U, "provider") && rt13_member_is(auth, 2U, "token") &&
        rt13_member_is(auth, 3U, "uid") && rt13_member_is(auth, 4U, "zeta"));
  const femu_rtdb_json_t *uid = femu_rtdb_json_member(auth, "uid");
  CHECK(uid != NULL && uid->kind == FEMU_RTDB_JSON_STRING && uid->text_len == 2U && memcmp(uid->text, "u1", 2U) == 0);
  const femu_rtdb_json_t *provider = femu_rtdb_json_member(auth, "provider");
  CHECK(provider != NULL && provider->text_len == 8U && memcmp(provider->text, "password", 8U) == 0);
  /* No provider claimed: anonymous. */
  CHECK(femu_rtdb_auth_from_claims(femu_slice_from_cstr("{\"sub\":\"u3\",\"iat\":1}"), true, &arena, &auth, &oom, NULL) && !oom);
  provider = femu_rtdb_json_member(auth, "provider");
  CHECK(auth->count == 3U && provider != NULL && provider->text_len == 9U && memcmp(provider->text, "anonymous", 9U) == 0);
  /* Not claims: no user, and no memory error. */
  CHECK(!femu_rtdb_auth_from_claims(femu_slice_from_cstr("[1]"), true, &arena, &auth, &oom, NULL) && !oom);
  CHECK(!femu_rtdb_auth_from_claims(femu_slice_from_cstr("{\"sub\":1,\"iat\":1}"), true, &arena, &auth, &oom, NULL) && !oom);
  CHECK(!femu_rtdb_auth_from_claims(femu_slice_from_cstr("{\"sub\":\"u\"}"), true, &arena, &auth, &oom, NULL) && !oom);
  CHECK(!femu_rtdb_auth_from_claims(femu_slice_from_cstr("{\"sub\":\"u\",\"iat\":\"1\"}"), false, &arena, &auth, &oom, NULL) &&
        !oom);
  femu_arena_destroy(&arena);
  /* Memory running out while the claims are read is told apart. */
  CHECK(femu_arena_init_bounded(&arena, 64U, 64U));
  CHECK(!femu_rtdb_auth_from_claims(femu_slice_from_cstr(k_claims), true, &arena, &auth, &oom, NULL) && oom);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_rtdb_13_rest_index_names(void) {
  /* An index of another name, even of the same length, does not serve a query. */
  femu_rtdb_db_t *db = rt13_rest_db(false, false, "{\"rules\":{\".read\":true,\"i\":{\".indexOn\":[\"g\",\"hh\"]}}}");
  CHECK(rt5_do(db, "GET", "/i.json?orderBy=%22g%22", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/i.json?orderBy=%22hh%22", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/i.json?orderBy=%22h%22", NULL, NULL) == 400U);
  CHECK(rt5_do(db, "GET", "/i.json?orderBy=%22gg%22", NULL, NULL) == 400U);
  CHECK(rt5_do(db, "GET", "/i.json?orderBy=%22x%22", NULL, NULL) == 400U);
  rt5_end(db);
}
