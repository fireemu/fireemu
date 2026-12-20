/* Realtime Database unit 1: keys, paths, the key order, push ids, server values, numbers and limits.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_RTDB_1 and in
   test/suites/100-rtdb-1.suite. The Lean corpora under test/data/rtdb/ are copies of the reference's
   crates/fireemu-core-database/tests/fixtures/lean-rtdb-*.corpus. */

#include "femu_rtdb_error.h"
#include "femu_rtdb_key.h"
#include "femu_rtdb_limits.h"
#include "femu_rtdb_number.h"
#include "femu_rtdb_options.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_push_id.h"
#include "femu_rtdb_server_value.h"

#define FEMU_TEST_SUITES_RTDB_1(X)          \
  X(test_rtdb_1_lean_key_order)             \
  X(test_rtdb_1_lean_push_id)               \
  X(test_rtdb_1_lean_server_value)          \
  X(test_rtdb_1_lean_path_merge_status)     \
  X(test_rtdb_1_key_validation)             \
  X(test_rtdb_1_int_keys_and_order)         \
  X(test_rtdb_1_paths)                      \
  X(test_rtdb_1_numbers)                    \
  X(test_rtdb_1_push_ids)                   \
  X(test_rtdb_1_server_values)              \
  X(test_rtdb_1_limits_and_options)         \
  X(test_rtdb_1_pict_int_keys)              \
  X(test_rtdb_1_mutation_boundaries)

/* --- Helpers --- */

#define RT1_S(lit) ((const uint8_t *)(lit)), (sizeof(lit) - 1U)

/* Appends the UTF-8 encoding of `cp` to `out` (at least 4 bytes free). */
static size_t rt1_utf8_put(uint32_t cp, uint8_t *out) {
  if (cp < 0x80U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 0x800U) {
    out[0] = (uint8_t)(0xC0U | (cp >> 6));
    out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 2U;
  }
  if (cp < 0x10000U) {
    out[0] = (uint8_t)(0xE0U | (cp >> 12));
    out[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U | (cp >> 18));
  out[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
  out[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
  out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
  return 4U;
}

/* The corpus text field: decimal code points separated by commas (empty for the empty string), as UTF-8. */
static size_t rt1_corpus_text(const char *field, uint8_t *out, size_t cap) {
  size_t n = 0U;
  const char *p = field;
  while (*p != '\0') {
    if (*p == ',') {
      p++;
      continue;
    }
    char *end = NULL;
    unsigned long cp = strtoul(p, &end, 10);
    CHECK(end != p && cp <= 0x10FFFFUL && !(cp >= 0xD800UL && cp <= 0xDFFFUL));
    CHECK(n + 4U <= cap);
    n += rt1_utf8_put((uint32_t)cp, out + n);
    p = end;
  }
  return n;
}

static int rt1_order(const char *field) {
  if (strcmp(field, "lt") == 0) return -1;
  if (strcmp(field, "eq") == 0) return 0;
  CHECK(strcmp(field, "gt") == 0);
  return 1;
}

static femu_rtdb_number_t rt1_double_bits(uint64_t bits) {
  double d;
  memcpy(&d, &bits, sizeof(d));
  femu_rtdb_number_t n;
  CHECK(femu_rtdb_number_from_f64(d, &n));
  return n;
}

static femu_rtdb_number_t rt1_double(double d) {
  femu_rtdb_number_t n;
  CHECK(femu_rtdb_number_from_f64(d, &n));
  return n;
}

static bool rt1_is_double(femu_rtdb_number_t n, double d) {
  return n.is_double && memcmp(&n.d, &d, sizeof(d)) == 0;
}

static bool rt1_is_int(femu_rtdb_number_t n, int64_t i) { return !n.is_double && n.i == i; }

static femu_rtdb_err_t rt1_parse(const char *text, femu_rtdb_path_t *out) {
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  return femu_rtdb_path_parse((const uint8_t *)text, strlen(text), &limits, out);
}

static void rt1_path(const char *text, femu_rtdb_path_t *out) {
  femu_rtdb_err_t err = rt1_parse(text, out);
  if (err != FEMU_RTDB_OK) fprintf(stderr, "rt1_path(%s): %s\n", text, femu_rtdb_err_name(err));
  CHECK(err == FEMU_RTDB_OK);
}

static bool rt1_path_is(const femu_rtdb_path_t *path, const char *display) {
  char buf[FEMU_RTDB_PATH_CAP_BYTES + 2U];
  size_t n = femu_rtdb_path_format(path, buf, sizeof(buf));
  return n == strlen(display) && strcmp(buf, display) == 0;
}

static FILE *rt1_open_corpus(const char *name) {
  char path[256];
  snprintf(path, sizeof(path), "test/data/rtdb/%s", name);
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  return fp;
}

/* --- O1: lean-rtdb-key-order.corpus --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_lean_key_order(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-key-order.corpus");
  static char line[8192];
  static uint8_t a[2048], b[2048];
  char *cols[8];
  size_t counts[3] = {0U, 0U, 0U};
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t n = split_tsv_cols(line, cols, 8U);
    if (n == 6U && strcmp(cols[0], "integer") == 0) {
      counts[0]++;
      size_t len = rt1_corpus_text(cols[4], a, sizeof(a));
      int32_t v = 0;
      bool ok = femu_rtdb_key_as_int(a, len, &v);
      if (strcmp(cols[5], "-") == 0) {
        CHECK(!ok);
      } else {
        CHECK(ok && (long)v == strtol(cols[5], NULL, 10));
      }
    } else if (n == 5U && strcmp(cols[0], "compare") == 0) {
      counts[1]++;
      size_t al = rt1_corpus_text(cols[1], a, sizeof(a));
      size_t bl = rt1_corpus_text(cols[2], b, sizeof(b));
      CHECK(femu_rtdb_name_compare(a, al, b, bl) == rt1_order(cols[3]));
      CHECK(femu_rtdb_utf16_cmp(a, al, b, bl) == rt1_order(cols[4]));
      /* The order is antisymmetric. */
      CHECK(femu_rtdb_name_compare(b, bl, a, al) == -rt1_order(cols[3]));
      CHECK(femu_rtdb_utf16_cmp(b, bl, a, al) == -rt1_order(cols[4]));
    } else if (n == 3U && strcmp(cols[0], "validate") == 0) {
      counts[2]++;
      size_t len = rt1_corpus_text(cols[1], a, sizeof(a));
      femu_rtdb_err_t want = FEMU_RTDB_OK;
      if (strcmp(cols[2], "invalid") == 0) {
        want = FEMU_RTDB_ERR_INVALID_KEY;
      } else {
        CHECK(strcmp(cols[2], "ok") == 0);
      }
      CHECK(femu_rtdb_validate_key(a, len) == want);
    } else {
      CHECK(!"malformed key-order corpus row");
    }
  }
  fclose(fp);
  CHECK(counts[0] == 72U && counts[1] == 625U && counts[2] == 153U);
}

/* --- O2: lean-rtdb-push-id.corpus --- */

static void rt1_decode_suffix(const char *encoded, uint8_t out[FEMU_RTDB_PUSH_ID_RANDOM_LEN]) {
  static const char alphabet[] = FEMU_RTDB_PUSH_CHARS;
  CHECK(strlen(encoded) == FEMU_RTDB_PUSH_ID_RANDOM_LEN);
  for (size_t i = 0U; i < FEMU_RTDB_PUSH_ID_RANDOM_LEN; i++) {
    const char *at = strchr(alphabet, encoded[i]);
    CHECK(at != NULL && encoded[i] != '\0');
    out[i] = (uint8_t)(at - alphabet);
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_1_lean_push_id(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-push-id.corpus");
  char line[512];
  char *cols[10];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    CHECK(split_tsv_cols(line, cols, 10U) == 9U);
    rows++;
    uint8_t suffix[FEMU_RTDB_PUSH_ID_RANDOM_LEN];
    rt1_decode_suffix(cols[4], suffix);
    femu_rtdb_push_id_gen_t gen;
    CHECK(femu_rtdb_push_id_from_state(&gen, strtoull(cols[3], NULL, 10), suffix, strtoull(cols[5], NULL, 10)));
    char before[FEMU_RTDB_PUSH_ID_LEN], after[FEMU_RTDB_PUSH_ID_LEN], again[FEMU_RTDB_PUSH_ID_LEN];
    femu_rtdb_push_id_current(&gen, before);
    CHECK(strlen(cols[7]) == FEMU_RTDB_PUSH_ID_LEN && memcmp(before, cols[7], FEMU_RTDB_PUSH_ID_LEN) == 0);
    femu_rtdb_push_id_next(&gen, strtoull(cols[6], NULL, 10), after);
    CHECK(strlen(cols[8]) == FEMU_RTDB_PUSH_ID_LEN && memcmp(after, cols[8], FEMU_RTDB_PUSH_ID_LEN) == 0);
    femu_rtdb_push_id_current(&gen, again);
    CHECK(memcmp(again, after, FEMU_RTDB_PUSH_ID_LEN) == 0);
    /* The id decreases only where the time wraps at 2^48. */
    bool wraps = strcmp(cols[2], "wrap") == 0 && (strcmp(cols[0], "later") == 0 || strcmp(cols[1], "full") == 0);
    CHECK((memcmp(before, after, FEMU_RTDB_PUSH_ID_LEN) > 0) == wraps);
  }
  fclose(fp);
  CHECK(rows == 81U);
}

/* --- O3: lean-rtdb-server-value.corpus --- */

/* What a stored location holds, as far as a placeholder sees it. */
typedef struct {
  bool present; /* holds a value */
  bool number;  /* that value is a number */
  femu_rtdb_number_t n;
} rt1_stored_t;

static rt1_stored_t rt1_existing(const char *name) {
  rt1_stored_t s = {true, true, femu_rtdb_number_int(0)};
  if (strcmp(name, "absent") == 0) {
    s.present = false;
    s.number = false;
  } else if (strcmp(name, "int") == 0) {
    s.n = femu_rtdb_number_int(11);
  } else if (strcmp(name, "text") == 0) {
    s.number = false;
  } else if (strcmp(name, "high") == 0) {
    s.n = femu_rtdb_number_int(INT64_MAX);
  } else if (strcmp(name, "low") == 0) {
    s.n = femu_rtdb_number_int(INT64_MIN);
  } else if (strcmp(name, "float") == 0) {
    s.n = rt1_double(DBL_MAX);
  } else if (strcmp(name, "negFloat") == 0) {
    s.n = rt1_double(-DBL_MAX);
  } else if (strcmp(name, "negativeZero") == 0) {
    s.n = rt1_double(-0.0);
  } else {
    CHECK(!"unknown stored value");
  }
  return s;
}

/* The `.sv` value of an operation, and whether the placeholder object holds a key other than `.sv`. */
static void rt1_operation(const char *name, femu_rtdb_sv_spec_t *spec, const char **extra_key) {
  memset(spec, 0, sizeof(*spec));
  *extra_key = NULL;
  spec->kind = FEMU_RTDB_JSON_OBJECT;
  spec->members = 1U;
  spec->has_increment = true;
  spec->increment_kind = FEMU_RTDB_JSON_NUMBER;
  if (strcmp(name, "stamp") == 0 || strcmp(name, "extra") == 0) {
    spec->kind = FEMU_RTDB_JSON_STRING;
    spec->text = (const uint8_t *)"timestamp";
    spec->text_len = 9U;
    if (strcmp(name, "extra") == 0) *extra_key = "extra";
  } else if (strcmp(name, "plus") == 0) {
    spec->increment = femu_rtdb_number_int(7);
  } else if (strcmp(name, "minus") == 0) {
    spec->increment = femu_rtdb_number_int(-8);
  } else if (strcmp(name, "float") == 0) {
    spec->increment = rt1_double_bits(0xbfe0000000000000ULL);
  } else if (strcmp(name, "overflowFloat") == 0) {
    spec->increment = rt1_double(DBL_MAX);
  } else if (strcmp(name, "negativeFloat") == 0) {
    spec->increment = rt1_double(-DBL_MAX);
  } else if (strcmp(name, "negativeZero") == 0) {
    spec->increment = rt1_double(-0.0);
  } else if (strcmp(name, "badOp") == 0) {
    spec->increment_kind = FEMU_RTDB_JSON_STRING;
  } else {
    CHECK(!"unknown operation");
  }
}

/* Resolves one placeholder the way `resolve` does at an object holding `.sv`: the siblings first, then the value. */
static femu_rtdb_err_t rt1_resolve_placeholder(const femu_rtdb_sv_spec_t *spec, const char *extra_key,
                                               const rt1_stored_t *at, int64_t now, femu_rtdb_number_t *out) {
  if (extra_key != NULL && !femu_rtdb_sv_sibling_allowed((const uint8_t *)extra_key, strlen(extra_key))) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  femu_rtdb_sv_t sv;
  femu_rtdb_err_t err = femu_rtdb_sv_parse(spec, &sv);
  if (err != FEMU_RTDB_OK) return err;
  *out = femu_rtdb_sv_resolve(&sv, at->number ? &at->n : NULL, now);
  return FEMU_RTDB_OK;
}

static FEMU_TEST_NOINLINE void test_rtdb_1_lean_server_value(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-server-value.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U, errors = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    CHECK(split_tsv_cols(line, cols, 8U) == 5U);
    rows++;
    femu_rtdb_sv_spec_t spec;
    const char *extra_key;
    rt1_operation(cols[0], &spec, &extra_key);
    rt1_stored_t at = rt1_existing(cols[1]);
    const char *slot = cols[2];
    int64_t now = strtoll(cols[3], NULL, 10);
    /* The root, an object member, an array item and `.value` resolve against the stored value itself; `.priority`
       against the stored priority, which the tree holds as a double. */
    if (strcmp(slot, "priority") == 0) {
      if (at.number) at.n = femu_rtdb_number_as_priority(at.n);
      /* The placeholder of the location's value beside it is a timestamp. */
      femu_rtdb_sv_spec_t stamp;
      const char *none;
      rt1_operation("stamp", &stamp, &none);
      femu_rtdb_number_t value;
      rt1_stored_t valued = {true, true, femu_rtdb_number_int(2)};
      CHECK(femu_rtdb_sv_sibling_allowed(RT1_S(".priority")));
      CHECK(rt1_resolve_placeholder(&stamp, NULL, &valued, now, &value) == FEMU_RTDB_OK);
      CHECK(rt1_is_int(value, now));
    } else {
      CHECK(strcmp(slot, "root") == 0 || strcmp(slot, "object") == 0 || strcmp(slot, "array") == 0 ||
            strcmp(slot, "value") == 0);
    }
    femu_rtdb_number_t got;
    femu_rtdb_err_t err = rt1_resolve_placeholder(&spec, extra_key, &at, now, &got);
    if (strcmp(cols[4], "error") == 0) {
      CHECK(err == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
      CHECK(!femu_rtdb_sv_is_placeholder(&spec) || extra_key != NULL);
      errors++;
      continue;
    }
    CHECK(err == FEMU_RTDB_OK && femu_rtdb_sv_is_placeholder(&spec));
    const char *want = cols[4];
    CHECK(want[0] != '\0' && want[1] == ':');
    femu_rtdb_number_t expected;
    if (want[0] == 'i') {
      expected = femu_rtdb_number_int(strtoll(want + 2, NULL, 10));
    } else {
      CHECK(want[0] == 'd');
      expected = rt1_double_bits(strtoull(want + 2, NULL, 10));
    }
    CHECK(femu_rtdb_number_same_form(got, expected));
  }
  fclose(fp);
  CHECK(rows == 720U && errors == 160U);
}

/* --- O4: lean-rtdb-path-merge.corpus, the status column (the tree afterwards is RTDB-2's) --- */

static femu_rtdb_err_t rt1_merge_status(const char *pair, const char *first, const char *second) {
  const char *p = NULL, *q = NULL;
  if (strcmp(pair, "siblings") == 0) {
    p = "items/a", q = "items/b";
  } else if (strcmp(pair, "alias") == 0) {
    p = "items/a", q = "/items//a/";
  } else if (strcmp(pair, "parent") == 0) {
    p = "items", q = "items/a";
  } else if (strcmp(pair, "reverse") == 0) {
    p = "items/a", q = "items";
  } else if (strcmp(pair, "invalid") == 0) {
    p = "items/a", q = "items/b.d";
  } else if (strcmp(pair, "readonly") == 0) {
    p = "items/a", q = ".info/x";
  } else {
    CHECK(!"unknown path shape");
  }
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t root, paths[2];
  femu_rtdb_path_root(&root);
  const char *rel[2] = {p, q};
  for (size_t i = 0U; i < 2U; i++) {
    femu_rtdb_err_t err = femu_rtdb_path_join_parse(&root, (const uint8_t *)rel[i], strlen(rel[i]), &limits, &paths[i]);
    if (err != FEMU_RTDB_OK) return err;
  }
  const femu_rtdb_path_t *sorted[2] = {&paths[0], &paths[1]};
  femu_rtdb_err_t err = femu_rtdb_paths_check_disjoint(sorted, 2U);
  if (err != FEMU_RTDB_OK) return err;
  const char *ops[2] = {first, second};
  for (size_t i = 0U; i < 2U; i++) {
    if (femu_rtdb_path_is_info(&paths[i])) return FEMU_RTDB_ERR_READ_ONLY_PATH;
    if (strcmp(ops[i], "badValue") == 0) {
      femu_rtdb_sv_spec_t spec;
      memset(&spec, 0, sizeof(spec));
      spec.kind = FEMU_RTDB_JSON_STRING;
      spec.text = (const uint8_t *)"invalid";
      spec.text_len = 7U;
      femu_rtdb_sv_t sv;
      err = femu_rtdb_sv_parse(&spec, &sv);
      if (err != FEMU_RTDB_OK) return err;
    } else {
      CHECK(strcmp(ops[i], "set") == 0 || strcmp(ops[i], "delete") == 0 || strcmp(ops[i], "increment") == 0);
    }
  }
  return FEMU_RTDB_OK;
}

static FEMU_TEST_NOINLINE void test_rtdb_1_lean_path_merge_status(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-path-merge.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    CHECK(split_tsv_cols(line, cols, 8U) == 6U);
    rows++;
    femu_rtdb_err_t want = FEMU_RTDB_OK;
    const char *status = cols[4];
    if (strcmp(status, "overlapping") == 0) {
      want = FEMU_RTDB_ERR_OVERLAPPING_UPDATE;
    } else if (strcmp(status, "invalidKey") == 0) {
      want = FEMU_RTDB_ERR_INVALID_KEY;
    } else if (strcmp(status, "readOnly") == 0) {
      want = FEMU_RTDB_ERR_READ_ONLY_PATH;
    } else if (strcmp(status, "invalidValue") == 0) {
      want = FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
    } else {
      CHECK(strcmp(status, "ok") == 0);
    }
    CHECK(rt1_merge_status(cols[1], cols[2], cols[3]) == want);
  }
  fclose(fp);
  CHECK(rows == 216U);
}

/* --- O5: key validation, allowed and refused --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_key_validation(void) {
  /* The reference's refused keys (keys_paths.rs:14) and every forbidden ASCII byte. */
  CHECK(femu_rtdb_validate_key(RT1_S("")) == FEMU_RTDB_ERR_INVALID_KEY);
  CHECK(femu_rtdb_validate_key(NULL, 0U) == FEMU_RTDB_ERR_INVALID_KEY);
  const char *bad[] = {"a.b", "a$", "#", "[x", "x]", "a/b", "a\x1f", "\x7f", "\x01", "\t", "\n", "\r", "x\x1b"};
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    CHECK(femu_rtdb_validate_key((const uint8_t *)bad[i], strlen(bad[i])) == FEMU_RTDB_ERR_INVALID_KEY);
  }
  /* NUL, alone and inside a key. */
  CHECK(femu_rtdb_validate_key(RT1_S("\0")) == FEMU_RTDB_ERR_INVALID_KEY);
  CHECK(femu_rtdb_validate_key(RT1_S("a\0b")) == FEMU_RTDB_ERR_INVALID_KEY);
  for (unsigned c = 0U; c < 128U; c++) {
    uint8_t key[3] = {'k', (uint8_t)c, 'k'};
    bool forbidden = c < 0x20U || c == 0x7FU || c == '.' || c == '$' || c == '#' || c == '[' || c == ']' || c == '/';
    CHECK(femu_rtdb_key_byte_forbidden((uint8_t)c) == forbidden);
    CHECK((femu_rtdb_validate_key(key, 3U) == FEMU_RTDB_ERR_INVALID_KEY) == forbidden);
    CHECK(femu_rtdb_key_find_forbidden(key, 3U) == (forbidden ? 1U : 3U));
  }
  for (unsigned c = 128U; c < 256U; c++) CHECK(!femu_rtdb_key_byte_forbidden((uint8_t)c));
  /* Bytes that are not UTF-8: a stray continuation, 0xFF, an overlong NUL, a truncated sequence, an encoded
     surrogate, and a code point past U+10FFFF. */
  const char *not_utf8[] = {"\x80", "a\xff", "\xc0\x80", "\xe3\x81", "\xed\xa0\x80", "\xed\xbf\xbf", "\xf4\x90\x80\x80",
                            "ok\xc3"};
  for (size_t i = 0U; i < sizeof(not_utf8) / sizeof(not_utf8[0]); i++) {
    CHECK(femu_rtdb_validate_key((const uint8_t *)not_utf8[i], strlen(not_utf8[i])) == FEMU_RTDB_ERR_INVALID_KEY);
  }
  /* Allowed: the reference's good keys, C1 controls (U+0080..U+009F are not forbidden), line separators, BOM. */
  const char *good[] = {"a", "-1", "with space", "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e", "\xc2\x80", "\xc2\x9f",
                        "emoji\xf0\x9f\x98\x80", "a-b_c:d", "\xe2\x80\xa8", "\xef\xbb\xbf", "~!@%^&*()+=\"'<>?,;|`{}\\",
                        "\xf4\x8f\xbf\xbf", "\xee\x80\x80"};
  for (size_t i = 0U; i < sizeof(good) / sizeof(good[0]); i++) {
    CHECK(femu_rtdb_validate_key((const uint8_t *)good[i], strlen(good[i])) == FEMU_RTDB_OK);
  }
  /* A key has no length limit of its own; the path limit holds it (one key of 769 bytes is a too-long path). */
  static uint8_t long_key[100000];
  memset(long_key, 'k', sizeof(long_key));
  CHECK(femu_rtdb_validate_key(long_key, sizeof(long_key)) == FEMU_RTDB_OK);
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  CHECK(femu_rtdb_path_parse(long_key, 769U, &limits, &path) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_parse(long_key, sizeof(long_key), &limits, &path) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  long_key[sizeof(long_key) - 1U] = 0U;
  CHECK(femu_rtdb_validate_key(long_key, sizeof(long_key)) == FEMU_RTDB_ERR_INVALID_KEY);
  /* A bad key decides before the length (path.rs:39-53). */
  CHECK(femu_rtdb_path_parse(long_key, sizeof(long_key), &limits, &path) == FEMU_RTDB_ERR_INVALID_KEY);
  long_key[sizeof(long_key) - 1U] = 'k';
  long_key[5] = 0xFFU;
  CHECK(femu_rtdb_validate_key(long_key, sizeof(long_key)) == FEMU_RTDB_ERR_INVALID_KEY);
  CHECK(femu_rtdb_path_parse(long_key, sizeof(long_key), &limits, &path) == FEMU_RTDB_ERR_INVALID_KEY);
}

/* --- O6: integer keys and the key order --- */

static int rt1_qsort_names(const void *x, const void *y) {
  const char *a = *(const char *const *)x;
  const char *b = *(const char *const *)y;
  return femu_rtdb_name_compare((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b));
}

static bool rt1_int(const char *key, int32_t want) {
  int32_t v = 12345;
  return femu_rtdb_key_as_int((const uint8_t *)key, strlen(key), &v) && v == want;
}

static bool rt1_not_int(const char *key) {
  int32_t v = 12345;
  return !femu_rtdb_key_as_int((const uint8_t *)key, strlen(key), &v) && v == 12345;
}

static int rt1_cmp(const char *a, const char *b) {
  return femu_rtdb_name_compare((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b));
}

static FEMU_TEST_NOINLINE void test_rtdb_1_int_keys_and_order(void) {
  /* keys_paths.rs:52-67 */
  CHECK(rt1_int("0", 0) && rt1_int("-1", -1) && rt1_int("007", 7));
  CHECK(rt1_int("2147483647", INT32_MAX) && rt1_int("-2147483648", INT32_MIN));
  CHECK(rt1_not_int("2147483648") && rt1_not_int("-2147483649") && rt1_not_int("12345678901"));
  CHECK(rt1_not_int("+1") && rt1_not_int("1a") && rt1_not_int("") && rt1_not_int("-") && rt1_not_int("--1"));
  CHECK(rt1_not_int(" 1") && rt1_not_int("1 ") && rt1_not_int("1-") && rt1_not_int("0x1") && rt1_not_int("1e3"));
  CHECK(rt1_int("0000000000001", 1) && rt1_int("-0", 0) && rt1_int("00", 0) && rt1_int("-00", 0));
  CHECK(rt1_int("00000000002147483647", INT32_MAX) && rt1_int("-00000000002147483648", INT32_MIN));
  CHECK(rt1_not_int("00000000002147483648") && rt1_not_int("9999999999") && rt1_not_int("-9999999999"));
  CHECK(rt1_int("999999999", 999999999) && rt1_int("1000000000", 1000000000));
  /* Full-width digits are not ASCII digits. */
  CHECK(rt1_not_int("\xef\xbc\x91"));
  int64_t raw = 0;
  CHECK(femu_rtdb_key_int_value(RT1_S("-9999999999"), &raw) && raw == -9999999999LL);
  CHECK(femu_rtdb_key_int_value(RT1_S("0009999999999"), &raw) && raw == 9999999999LL);
  CHECK(!femu_rtdb_key_int_value(RT1_S("10000000000"), &raw));
  CHECK(!femu_rtdb_key_int_value(RT1_S("-"), &raw));

  /* keys_paths.rs:70-80 */
  const char *keys[] = {"b", "10", "a", "-5", "2", "01", "1", "2147483648", "A", "-"};
  const char *sorted[] = {"-5", "1", "01", "2", "10", "-", "2147483648", "A", "a", "b"};
  qsort(keys, sizeof(keys) / sizeof(keys[0]), sizeof(keys[0]), rt1_qsort_names);
  for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) CHECK(strcmp(keys[i], sorted[i]) == 0);
  CHECK(rt1_cmp("x", "x") == 0);
  /* The i32 bounds: the extremes are integers, one past them are strings. */
  CHECK(rt1_cmp("-2147483648", "2147483647") == -1);
  CHECK(rt1_cmp("2147483647", "2147483648") == -1);
  CHECK(rt1_cmp("2147483648", "-2147483649") == 1); /* both strings: '2' > '-' */
  CHECK(rt1_cmp("-2147483649", "-2147483648") == 1);
  CHECK(rt1_cmp("2147483647", "a") == -1 && rt1_cmp("a", "2147483647") == 1);
  /* Equal numbers by length, then distinct strings of one value and length by string (`-0` < `00`). */
  CHECK(rt1_cmp("1", "01") == -1 && rt1_cmp("01", "001") == -1 && rt1_cmp("001", "1") == 1);
  CHECK(rt1_cmp("-0", "00") == -1 && rt1_cmp("00", "-0") == 1 && rt1_cmp("0", "-0") == -1);
  CHECK(rt1_cmp("-00", "000") == -1);
  /* keys_paths.rs:83-89: UTF-16 order, not code point order. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xf0\x9f\x98\x80"), RT1_S("\xef\xbd\xa1")) == -1);
  CHECK(rt1_cmp("\xf0\x9f\x98\x80", "\xef\xbd\xa1") == -1);
  CHECK(memcmp("\xf0\x9f\x98\x80", "\xef\xbd\xa1", 3U) > 0);
  /* U+D7FF < U+10000 < U+E000 < U+FFFF in UTF-16; supplementary code points among themselves by code point. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xed\x9f\xbf"), RT1_S("\xf0\x90\x80\x80")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xf4\x8f\xbf\xbf"), RT1_S("\xee\x80\x80")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xf0\x90\x80\x80"), RT1_S("\xf0\x90\x80\x81")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xf0\x90\x8f\xbf"), RT1_S("\xf0\x90\x90\x80")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("a\xf0\x90\x80\x80"), RT1_S("a\xef\xbf\xbf")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("ab"), RT1_S("abc")) == -1 && femu_rtdb_utf16_cmp(RT1_S("abc"), RT1_S("ab")) == 1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S(""), RT1_S("")) == 0 && femu_rtdb_utf16_cmp(RT1_S(""), RT1_S("a")) == -1);
  /* Two-byte against three-byte where the lead bytes differ. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xc3\xa9"), RT1_S("\xe3\x81\x82")) == -1);
  /* A difference in a continuation byte. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xe3\x81\x82"), RT1_S("\xe3\x81\x84")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xe3\x82\x80"), RT1_S("\xe3\x81\xbf")) == 1);
  /* Bytes that are not UTF-8 compare by bytes where they differ. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("a\xff"), RT1_S("a\xfe")) == 1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\x80"), RT1_S("a")) == 1);
  /* The same character, then stray continuation bytes: the bytes decide, the same way from both sides. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xc3\xa9\x80"), RT1_S("\xc3\xa9\x81")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\xc3\xa9\x81"), RT1_S("\xc3\xa9\x80")) == 1);
  /* utf16_rank */
  CHECK(femu_rtdb_utf16_rank(0U) == 0U && femu_rtdb_utf16_rank(0xD7FFU) == 0xD7FFU);
  CHECK(femu_rtdb_utf16_rank(0x10000U) == 0xD800U && femu_rtdb_utf16_rank(0x10FFFFU) == 0x10D7FFU);
  CHECK(femu_rtdb_utf16_rank(0xE000U) == 0x10E000U && femu_rtdb_utf16_rank(0xFFFFU) == 0x10FFFFU);
  CHECK(femu_rtdb_int_key_cmp(1, 1U, 2, 1U) == -1 && femu_rtdb_int_key_cmp(2, 1U, 1, 5U) == 1);
  CHECK(femu_rtdb_int_key_cmp(1, 2U, 1, 1U) == 1 && femu_rtdb_int_key_cmp(1, 1U, 1, 2U) == -1);
  CHECK(femu_rtdb_int_key_cmp(-3, 2U, -3, 2U) == 0);

  /* The order is total: antisymmetric and transitive over a mixed set. */
  const char *mix[] = {"",  "0",  "-0", "00", "1",  "01", "-1", "2147483647", "-2147483648", "2147483648",
                       "a", "A",  "-",  "b", "\xc2\x80", "\xef\xbd\xa1", "\xf0\x9f\x98\x80", "a\xf0\x9f\x98\x80",
                       "10", "9", "+1", " 1"};
  size_t m = sizeof(mix) / sizeof(mix[0]);
  for (size_t i = 0U; i < m; i++) {
    for (size_t j = 0U; j < m; j++) {
      int ij = rt1_cmp(mix[i], mix[j]);
      CHECK(ij == -rt1_cmp(mix[j], mix[i]));
      CHECK((ij == 0) == (i == j));
      for (size_t k = 0U; k < m; k++) {
        if (ij < 0 && rt1_cmp(mix[j], mix[k]) < 0) CHECK(rt1_cmp(mix[i], mix[k]) < 0);
      }
    }
  }
}

/* --- O7: paths --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_paths(void) {
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  static char text[4096];
  femu_rtdb_path_t p, q, r;

  /* keys_paths.rs:34-50: 768 bytes with separators. */
  memset(text, 'a', 768U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_byte_len(&p) == 768U && femu_rtdb_path_depth(&p) == 1U);
  memset(text, 'a', 769U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 769U, &limits, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  memset(text, 'a', 383U);
  text[383] = '/';
  memset(text + 384, 'b', 384U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_byte_len(&p) == 768U && femu_rtdb_path_depth(&p) == 2U);
  text[768] = 'c';
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 769U, &limits, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  /* Empty segments are free: separators that do not separate keys do not count. */
  size_t n = 0U;
  text[n++] = '/';
  text[n++] = '/';
  memset(text + n, 'a', 768U);
  n += 768U;
  text[n++] = '/';
  text[n++] = '/';
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, n, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_byte_len(&p) == 768U);
  /* 256 three-byte characters are 768 bytes; one more is too long. */
  n = 0U;
  for (size_t i = 0U; i < 257U; i++) {
    memcpy(text + n, "\xe3\x81\x82", 3U);
    n += 3U;
  }
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, n, &limits, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  /* 384 one-byte keys are 767 bytes; 385 are 769. */
  n = 0U;
  for (size_t i = 0U; i < 385U; i++) {
    text[n++] = 'k';
    text[n++] = '/';
  }
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 384U * 2U, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_depth(&p) == 384U && femu_rtdb_path_byte_len(&p) == 767U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, n, &limits, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  /* A smaller limit, and one above the buffer read as the buffer. */
  femu_rtdb_limits_t tight = limits;
  tight.max_path_bytes = 3U;
  CHECK(femu_rtdb_limits_valid(&tight));
  CHECK(femu_rtdb_path_parse(RT1_S("a/b"), &tight, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_parse(RT1_S("a/bc"), &tight, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  femu_rtdb_limits_t wide = limits;
  wide.max_path_bytes = 100000U;
  CHECK(!femu_rtdb_limits_valid(&wide));
  memset(text, 'a', 769U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 769U, &wide, &p) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  femu_rtdb_path_root(&p);
  CHECK(femu_rtdb_path_byte_len(&p) == 0U && femu_rtdb_path_is_root(&p));

  /* keys_paths.rs:92-99: empty segments are dropped. */
  rt1_path("/a//b/", &p);
  CHECK(femu_rtdb_path_depth(&p) == 2U && rt1_path_is(&p, "/a/b"));
  const uint8_t *key;
  size_t key_len;
  CHECK(femu_rtdb_path_key(&p, 0U, &key, &key_len) && key_len == 1U && key[0] == 'a');
  CHECK(femu_rtdb_path_key(&p, 1U, &key, &key_len) && key_len == 1U && key[0] == 'b');
  CHECK(!femu_rtdb_path_key(&p, 2U, &key, &key_len));
  rt1_path("", &p);
  CHECK(femu_rtdb_path_is_root(&p) && rt1_path_is(&p, "/"));
  rt1_path("/", &p);
  CHECK(femu_rtdb_path_is_root(&p));
  rt1_path("///", &p);
  CHECK(femu_rtdb_path_is_root(&p));
  rt1_path("a/b", &p);
  CHECK(rt1_path_is(&p, "/a/b"));
  CHECK(femu_rtdb_path_format(&p, (char *)text, 4U) == 0U);
  CHECK(femu_rtdb_path_format(&p, (char *)text, 5U) == 4U);
  femu_rtdb_path_root(&q);
  CHECK(femu_rtdb_path_format(&q, (char *)text, 1U) == 0U && femu_rtdb_path_format(&q, (char *)text, 2U) == 1U);

  /* keys_paths.rs:101-116: `.info` first and `.priority` last only. */
  rt1_path("/.info/connected", &p);
  CHECK(femu_rtdb_path_is_info(&p) && !femu_rtdb_path_is_priority(&p));
  rt1_path("/a/.priority", &p);
  CHECK(femu_rtdb_path_is_priority(&p) && !femu_rtdb_path_is_info(&p));
  rt1_path("/.priority", &p);
  CHECK(femu_rtdb_path_is_priority(&p));
  rt1_path("/.info", &p);
  CHECK(femu_rtdb_path_is_info(&p));
  rt1_path("/.info/.priority", &p);
  CHECK(femu_rtdb_path_is_info(&p) && femu_rtdb_path_is_priority(&p));
  rt1_path("/info/x", &q);
  CHECK(!femu_rtdb_path_is_info(&q) && !femu_rtdb_path_is_priority(&q));
  CHECK(rt1_parse("/a/.infox", &q) == FEMU_RTDB_ERR_INVALID_KEY);
  const char *invalid_path[] = {"/a/.info", "/.priority/a", "/.info/.info", "/a/.priority/b", "/.priority/.priority"};
  for (size_t i = 0U; i < sizeof(invalid_path) / sizeof(invalid_path[0]); i++) {
    CHECK(rt1_parse(invalid_path[i], &q) == FEMU_RTDB_ERR_INVALID_PATH);
  }
  const char *invalid_key[] = {"/a/.value", "/a.b", "/a$", "/a/#", "/[", "/]", "/a/\x7f", "/a/\x01", "/a/\xff",
                               "/.info/.sv", "/.Info", "/.priority2"};
  for (size_t i = 0U; i < sizeof(invalid_key) / sizeof(invalid_key[0]); i++) {
    CHECK(rt1_parse(invalid_key[i], &q) == FEMU_RTDB_ERR_INVALID_KEY);
  }
  CHECK(femu_rtdb_path_parse(RT1_S("/a/\0"), &limits, &q) == FEMU_RTDB_ERR_INVALID_KEY);
  /* The first bad key decides: a misplaced `.info` before a bad key, a bad key before a misplaced `.priority`. */
  CHECK(rt1_parse("/a/.info/b$", &q) == FEMU_RTDB_ERR_INVALID_PATH);
  CHECK(rt1_parse("/a$/.info", &q) == FEMU_RTDB_ERR_INVALID_KEY);
  CHECK(rt1_parse("/a$/.priority/b", &q) == FEMU_RTDB_ERR_INVALID_KEY);
  /* A failed parse leaves the output alone. */
  rt1_path("/keep", &q);
  CHECK(rt1_parse("/bad.", &q) == FEMU_RTDB_ERR_INVALID_KEY && rt1_path_is(&q, "/keep"));

  /* keys_paths.rs:118-125: builders. */
  femu_rtdb_path_root(&p);
  rt1_path("/", &q);
  CHECK(femu_rtdb_path_equal(&p, &q));
  rt1_path("/a", &p);
  CHECK(!femu_rtdb_path_is_root(&p));
  CHECK(femu_rtdb_path_child(&p, RT1_S("b"), &q) == FEMU_RTDB_OK && rt1_path_is(&q, "/a/b"));
  CHECK(femu_rtdb_path_depth(&q) == 2U && femu_rtdb_path_byte_len(&q) == 3U);
  femu_rtdb_path_root(&r);
  CHECK(femu_rtdb_path_child(&r, RT1_S("b"), &r) == FEMU_RTDB_OK && femu_rtdb_path_depth(&r) == 1U &&
        rt1_path_is(&r, "/b"));
  CHECK(femu_rtdb_path_child(&p, RT1_S(""), &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_child(&p, RT1_S("x/y"), &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  rt1_path("b/c", &q);
  CHECK(femu_rtdb_path_join(&p, &q, &r) == FEMU_RTDB_OK && rt1_path_is(&r, "/a/b/c") && femu_rtdb_path_depth(&r) == 3U);
  femu_rtdb_path_root(&q);
  CHECK(femu_rtdb_path_join(&p, &q, &r) == FEMU_RTDB_OK && rt1_path_is(&r, "/a"));
  CHECK(femu_rtdb_path_join(&q, &p, &r) == FEMU_RTDB_OK && rt1_path_is(&r, "/a"));
  /* A child of a 768-byte path holds 770 bytes (built, not parsed); the buffer holds two full paths. */
  memset(text, 'a', 768U);
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &p) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_child(&p, RT1_S("b"), &q) == FEMU_RTDB_OK && femu_rtdb_path_byte_len(&q) == 770U);
  CHECK(femu_rtdb_check_path_bytes(femu_rtdb_path_byte_len(&q), &limits) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_join(&p, &p, &r) == FEMU_RTDB_OK && femu_rtdb_path_byte_len(&r) == 1537U);
  CHECK(femu_rtdb_path_child(&r, RT1_S("b"), &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_join(&r, &p, &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_child(&p, (const uint8_t *)text, 768U, &q) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_byte_len(&q) == 1537U);

  /* join_parse: the joined path is parsed again (tree.rs:113-121). */
  rt1_path("/a", &p);
  CHECK(femu_rtdb_path_join_parse(&p, RT1_S("b//c/"), &limits, &q) == FEMU_RTDB_OK && rt1_path_is(&q, "/a/b/c"));
  CHECK(femu_rtdb_path_join_parse(&p, RT1_S(".info/x"), &limits, &q) == FEMU_RTDB_ERR_INVALID_PATH);
  CHECK(femu_rtdb_path_join_parse(&p, RT1_S(".priority"), &limits, &q) == FEMU_RTDB_OK && femu_rtdb_path_is_priority(&q));
  CHECK(femu_rtdb_path_join_parse(&p, RT1_S("b.c"), &limits, &q) == FEMU_RTDB_ERR_INVALID_KEY);
  rt1_path("/a/.priority", &r);
  CHECK(femu_rtdb_path_join_parse(&r, RT1_S("b"), &limits, &q) == FEMU_RTDB_ERR_INVALID_PATH);
  CHECK(femu_rtdb_path_join_parse(&r, RT1_S(""), &limits, &q) == FEMU_RTDB_OK && femu_rtdb_path_equal(&q, &r));
  femu_rtdb_path_root(&r);
  CHECK(femu_rtdb_path_join_parse(&r, RT1_S(".info/x"), &limits, &q) == FEMU_RTDB_OK && femu_rtdb_path_is_info(&q));
  memset(text, 'a', 768U);
  CHECK(femu_rtdb_path_join_parse(&p, (const uint8_t *)text, 766U, &limits, &q) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_join_parse(&p, (const uint8_t *)text, 767U, &limits, &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_path_join_parse(&p, (const uint8_t *)text, 769U, &limits, &q) == FEMU_RTDB_ERR_PATH_TOO_LONG);

  /* keys_paths.rs:139-149: relations. */
  femu_rtdb_path_t a, ab, ab2, root;
  rt1_path("/a", &a);
  rt1_path("/a/b", &ab);
  rt1_path("/ab", &ab2);
  femu_rtdb_path_root(&root);
  CHECK(femu_rtdb_path_contains(&a, &ab) && femu_rtdb_path_contains(&a, &a) && femu_rtdb_path_contains(&root, &a));
  CHECK(femu_rtdb_path_contains(&root, &root));
  CHECK(!femu_rtdb_path_contains(&ab, &a) && !femu_rtdb_path_contains(&a, &ab2) && !femu_rtdb_path_contains(&ab2, &a));
  CHECK(!femu_rtdb_path_contains(&a, &root));
  CHECK(femu_rtdb_path_parent(&ab, &p) && femu_rtdb_path_equal(&p, &a));
  CHECK(femu_rtdb_path_parent(&a, &p) && femu_rtdb_path_is_root(&p));
  CHECK(!femu_rtdb_path_parent(&root, &p));
  CHECK(femu_rtdb_path_last(&ab, &key, &key_len) && key_len == 1U && key[0] == 'b');
  CHECK(!femu_rtdb_path_last(&root, &key, &key_len));
  CHECK(!femu_rtdb_path_equal(&a, &ab2) && !femu_rtdb_path_equal(&a, &ab));

  /* The key-sequence order (`Vec<String>`): a path before its descendants, `a/b` before `a!` and `ab`. */
  femu_rtdb_path_t bang;
  rt1_path("/a!", &bang);
  CHECK(femu_rtdb_path_cmp(&root, &a) == -1 && femu_rtdb_path_cmp(&a, &ab) == -1 && femu_rtdb_path_cmp(&ab, &a) == 1);
  CHECK(femu_rtdb_path_cmp(&ab, &bang) == -1 && femu_rtdb_path_cmp(&ab, &ab2) == -1 && femu_rtdb_path_cmp(&a, &a) == 0);
  CHECK(femu_rtdb_path_cmp(&bang, &ab) == 1 && femu_rtdb_path_cmp(&ab2, &bang) == 1);

  /* check_disjoint */
  femu_rtdb_path_t x, xy, y, z;
  rt1_path("/x", &x);
  rt1_path("/x/y", &xy);
  rt1_path("/y", &y);
  rt1_path("/x!", &z);
  const femu_rtdb_path_t *set1[] = {&y, &z, &x};
  CHECK(femu_rtdb_paths_check_disjoint(set1, 3U) == FEMU_RTDB_OK);
  const femu_rtdb_path_t *set2[] = {&y, &z, &xy, &x};
  CHECK(femu_rtdb_paths_check_disjoint(set2, 4U) == FEMU_RTDB_ERR_OVERLAPPING_UPDATE);
  /* `x/y` and `x` are separated by `x!` in byte order of the joined text but not in key order. */
  const femu_rtdb_path_t *set3[] = {&xy, &z, &x};
  CHECK(femu_rtdb_paths_check_disjoint(set3, 3U) == FEMU_RTDB_ERR_OVERLAPPING_UPDATE);
  const femu_rtdb_path_t *set4[] = {&y, &y};
  CHECK(femu_rtdb_paths_check_disjoint(set4, 2U) == FEMU_RTDB_ERR_OVERLAPPING_UPDATE);
  const femu_rtdb_path_t *set5[] = {&root, &y};
  CHECK(femu_rtdb_paths_check_disjoint(set5, 2U) == FEMU_RTDB_ERR_OVERLAPPING_UPDATE);
  const femu_rtdb_path_t *set6[] = {&y};
  CHECK(femu_rtdb_paths_check_disjoint(set6, 1U) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_paths_check_disjoint(NULL, 0U) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_path_joined_bytes(0U, 0U) == 0U && femu_rtdb_path_joined_bytes(5U, 1U) == 5U &&
        femu_rtdb_path_joined_bytes(5U, 3U) == 7U);
}

/* --- O8: numbers --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_numbers(void) {
  femu_rtdb_number_t n;
  /* keys_paths.rs:152-172 */
  CHECK(femu_rtdb_number_from_f64(1.0, &n) && rt1_is_double(n, 1.0));
  CHECK(femu_rtdb_number_from_f64(-0.0, &n) && rt1_is_double(n, -0.0) && !rt1_is_double(n, 0.0));
  CHECK(femu_rtdb_number_from_f64(1e300, &n) && n.is_double);
  n = femu_rtdb_number_int(77);
  CHECK(!femu_rtdb_number_from_f64(NAN, &n) && rt1_is_int(n, 77));
  CHECK(!femu_rtdb_number_from_f64(INFINITY, &n) && !femu_rtdb_number_from_f64(-INFINITY, &n));
  CHECK(femu_rtdb_number_eq(femu_rtdb_number_int(1), rt1_double(1.0)));
  CHECK(femu_rtdb_number_eq(rt1_double(-0.0), rt1_double(0.0)));
  CHECK(femu_rtdb_number_cmp(rt1_double(-0.0), femu_rtdb_number_int(0)) == 0);
  CHECK(!femu_rtdb_number_eq(femu_rtdb_number_int(1), femu_rtdb_number_int(2)));
  /* same_form */
  CHECK(!femu_rtdb_number_same_form(femu_rtdb_number_int(1), rt1_double(1.0)));
  CHECK(!femu_rtdb_number_same_form(rt1_double(1.0), femu_rtdb_number_int(1)));
  CHECK(!femu_rtdb_number_same_form(rt1_double(0.0), rt1_double(-0.0)));
  CHECK(femu_rtdb_number_same_form(rt1_double(0.5), rt1_double(0.5)));
  CHECK(femu_rtdb_number_same_form(femu_rtdb_number_int(-3), femu_rtdb_number_int(-3)));
  CHECK(!femu_rtdb_number_same_form(femu_rtdb_number_int(-3), femu_rtdb_number_int(3)));

  /* keys_paths.rs:175-210 */
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MAX), rt1_double(9.3e18)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MIN), rt1_double(-9.3e18)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(1), rt1_double(1.5)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(2), rt1_double(1.5)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(-1), rt1_double(-1.5)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(-2), rt1_double(-1.5)) == -1);
  CHECK(femu_rtdb_number_cmp(rt1_double(0.25), rt1_double(0.5)) == -1);
  CHECK(femu_rtdb_number_cmp(rt1_double(0.5), rt1_double(0.25)) == 1);
  CHECK(femu_rtdb_number_cmp(rt1_double(1e300), femu_rtdb_number_int(5)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(5), rt1_double(1e300)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(5), rt1_double(-1e300)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MAX), rt1_double(9223372036854775808.0)) == -1);
  CHECK(femu_rtdb_number_cmp(rt1_double(9223372036854775808.0), femu_rtdb_number_int(INT64_MAX)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(3), femu_rtdb_number_int(4)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(4), femu_rtdb_number_int(3)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(4), femu_rtdb_number_int(4)) == 0);
  /* keys_paths.rs:213-230: integral doubles beyond 2^53. */
  int64_t two60 = 1152921504606846976LL;
  femu_rtdb_number_t d60 = rt1_double((double)two60);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(two60), d60) == 0);
  CHECK(femu_rtdb_number_cmp(d60, femu_rtdb_number_int(two60)) == 0);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(two60 + 1), d60) == 1);
  CHECK(femu_rtdb_number_cmp(d60, femu_rtdb_number_int(two60 + 1)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(two60 - 1), d60) == -1);
  femu_rtdb_number_t min = rt1_double(-9223372036854775808.0);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MIN), min) == 0);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MIN + 1), min) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(INT64_MIN), rt1_double(-9223372036854777856.0)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(-1), rt1_double(-0.5)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(0), rt1_double(-0.5)) == 1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(0), rt1_double(0.5)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(0), rt1_double(4.9e-324)) == -1);
  CHECK(femu_rtdb_number_cmp(femu_rtdb_number_int(0), rt1_double(-4.9e-324)) == 1);
  CHECK(femu_rtdb_number_eq(femu_rtdb_number_int(1), femu_rtdb_number_int(1)));

  /* keys_paths.rs:233-260: increment. */
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(2), femu_rtdb_number_int(3)), 5));
  CHECK(rt1_is_double(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX), femu_rtdb_number_int(1)),
                      9223372036854775808.0));
  CHECK(rt1_is_double(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MIN), femu_rtdb_number_int(-1)),
                      -9223372036854775808.0));
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX), femu_rtdb_number_int(0)), INT64_MAX));
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX), femu_rtdb_number_int(-1)),
                   INT64_MAX - 1));
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MIN), femu_rtdb_number_int(INT64_MAX)), -1));
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MIN + 1), femu_rtdb_number_int(-1)),
                   INT64_MIN));
  CHECK(rt1_is_double(femu_rtdb_number_increment(femu_rtdb_number_int(1), rt1_double(0.5)), 1.5));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(0.5), femu_rtdb_number_int(1)), 1.5));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(0.5), rt1_double(0.5)), 1.0));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(1e308), rt1_double(1e308)), DBL_MAX));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(-1e308), rt1_double(-1e308)), -DBL_MAX));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(-0.0), rt1_double(-0.0)), -0.0));
  CHECK(rt1_is_double(femu_rtdb_number_increment(rt1_double(0.0), rt1_double(-0.0)), 0.0));
  CHECK(rt1_is_double(femu_rtdb_number_increment(femu_rtdb_number_int(0), rt1_double(-0.0)), 0.0));
  /* as_f64 and the widened priority */
  CHECK(femu_rtdb_number_as_f64(femu_rtdb_number_int(INT64_MAX)) == 9223372036854775808.0);
  CHECK(femu_rtdb_number_as_f64(rt1_double(2.5)) == 2.5);
  CHECK(rt1_is_double(femu_rtdb_number_as_priority(femu_rtdb_number_int(11)), 11.0));
  CHECK(rt1_is_double(femu_rtdb_number_as_priority(rt1_double(-0.0)), -0.0));
}

/* --- O9: push ids --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_push_ids(void) {
  static const char alphabet[] = FEMU_RTDB_PUSH_CHARS;
  CHECK(strlen(alphabet) == 64U);
  for (size_t i = 1U; i < 64U; i++) CHECK(alphabet[i - 1U] < alphabet[i]);
  char first[FEMU_RTDB_PUSH_ID_LEN], second[FEMU_RTDB_PUSH_ID_LEN], later[FEMU_RTDB_PUSH_ID_LEN];
  /* hash_push_id.rs:190-201 */
  femu_rtdb_push_id_gen_t ids;
  femu_rtdb_push_id_init(&ids, 42U);
  femu_rtdb_push_id_next(&ids, 1792408481564ULL, first);
  femu_rtdb_push_id_next(&ids, 1792408481564ULL, second);
  femu_rtdb_push_id_next(&ids, 1792408481565ULL, later);
  CHECK(memcmp(first, second, 8U) == 0);
  CHECK(memcmp(first, second, 20U) < 0 && memcmp(second, later, 20U) < 0);
  for (size_t i = 0U; i < 20U; i++) CHECK(strchr(alphabet, first[i]) != NULL && first[i] != '\0');
  CHECK(memcmp(first, "-P4Iri", 6U) == 0);
  /* hash_push_id.rs:251-269: pinned. */
  CHECK(memcmp(first, "-P4IriwRj9GL1rCnKbCU", 20U) == 0);
  /* hash_push_id.rs:204-209: the clock going back. */
  femu_rtdb_push_id_init(&ids, 7U);
  femu_rtdb_push_id_next(&ids, 2000U, first);
  femu_rtdb_push_id_next(&ids, 1000U, second);
  CHECK(memcmp(first, second, 20U) < 0 && memcmp(first, second, 8U) == 0);
  /* hash_push_id.rs:212-215: carry. */
  uint8_t carry[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 63};
  CHECK(femu_rtdb_push_id_from_state(&ids, 5000U, carry, 0U));
  femu_rtdb_push_id_next(&ids, 5000U, first);
  CHECK(memcmp(first + 8, "----------0-", 12U) == 0);
  /* hash_push_id.rs:218-225: an exhausted millisecond moves to the next one. */
  uint8_t full[12];
  memset(full, 63, sizeof(full));
  femu_rtdb_push_id_gen_t before;
  CHECK(femu_rtdb_push_id_from_state(&ids, 5000U, full, 0U));
  CHECK(femu_rtdb_push_id_from_state(&before, 5000U, full, 0U));
  femu_rtdb_push_id_current(&before, second);
  femu_rtdb_push_id_next(&ids, 5000U, first);
  femu_rtdb_push_id_gen_t fresh;
  femu_rtdb_push_id_init(&fresh, 1U);
  femu_rtdb_push_id_next(&fresh, 5001U, later);
  CHECK(memcmp(first, later, 8U) == 0 && memcmp(first, second, 20U) > 0);
  CHECK(ids.last_time == 5001U);
  /* A digit of 64 is refused. */
  uint8_t bad[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64};
  femu_rtdb_push_id_gen_t keep = ids;
  CHECK(!femu_rtdb_push_id_from_state(&ids, 1U, bad, 0U));
  CHECK(memcmp(&keep, &ids, sizeof(ids)) == 0);
  bad[11] = 0U;
  bad[0] = 255U;
  CHECK(!femu_rtdb_push_id_from_state(&ids, 1U, bad, 0U));
  /* hash_push_id.rs:228-235: equal seeds, equal ids. */
  femu_rtdb_push_id_gen_t g1, g2;
  femu_rtdb_push_id_init(&g1, 9U);
  femu_rtdb_push_id_init(&g2, 9U);
  const uint64_t times[] = {10U, 10U, 11U, 50U};
  for (size_t i = 0U; i < 4U; i++) {
    femu_rtdb_push_id_next(&g1, times[i], first);
    femu_rtdb_push_id_next(&g2, times[i], second);
    CHECK(memcmp(first, second, 20U) == 0);
  }
  /* hash_push_id.rs:258-268 */
  femu_rtdb_push_id_init(&g1, 1U);
  femu_rtdb_push_id_init(&g2, 2U);
  femu_rtdb_push_id_next(&g1, 5000U, first);
  femu_rtdb_push_id_next(&g2, 5000U, second);
  CHECK(memcmp(first, second, 20U) != 0);
  femu_rtdb_push_id_init(&g1, 7U);
  femu_rtdb_push_id_next(&g1, 5000U, first);
  femu_rtdb_push_id_next(&g1, 5001U, second);
  CHECK(memcmp(first + 8, second + 8, 12U) != 0);
  /* Strictly increasing over a deterministic stream of times (hash_push_id.rs:236-249). */
  uint64_t state = 0x1234567U;
  for (uint64_t seed = 0U; seed < 40U; seed++) {
    femu_rtdb_push_id_init(&g1, seed * 0x9E3779B97F4A7C15ULL);
    char last[FEMU_RTDB_PUSH_ID_LEN];
    memset(last, 0, sizeof(last));
    for (size_t i = 0U; i < 40U; i++) {
      state = state * 6364136223846793005ULL + 1442695040888963407ULL;
      femu_rtdb_push_id_next(&g1, 1U + (state >> 33) % 999U, first);
      CHECK(memcmp(first, last, 20U) > 0);
      memcpy(last, first, 20U);
    }
  }
  /* The time wraps at 2^48 and the counter at 2^64 (unsigned). */
  memset(full, 63, sizeof(full));
  CHECK(femu_rtdb_push_id_from_state(&g1, UINT64_MAX, full, 0U));
  femu_rtdb_push_id_next(&g1, 0U, first);
  CHECK(g1.last_time == 0U && memcmp(first, "--------", 8U) == 0);
  /* Kernels. */
  uint8_t digits[3] = {1, 63, 63};
  CHECK(femu_rtdb_push_id_increment_random(digits, 3U) && digits[0] == 2 && digits[1] == 0 && digits[2] == 0);
  uint8_t top[2] = {63, 63};
  CHECK(!femu_rtdb_push_id_increment_random(top, 2U) && top[0] == 0 && top[1] == 0);
  CHECK(!femu_rtdb_push_id_increment_random(top, 0U));
  uint8_t stamp[8];
  femu_rtdb_push_id_stamp_digits((1ULL << 48) + 64U + 5U, stamp, 8U);
  for (size_t i = 0U; i < 6U; i++) CHECK(stamp[i] == 0U);
  CHECK(stamp[6] == 1U && stamp[7] == 5U);
  femu_rtdb_push_id_stamp_digits((1ULL << 48) - 1U, stamp, 8U);
  for (size_t i = 0U; i < 8U; i++) CHECK(stamp[i] == 63U);
}

/* --- O10: server values --- */

static femu_rtdb_sv_spec_t rt1_sv_string(const char *text) {
  femu_rtdb_sv_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.kind = FEMU_RTDB_JSON_STRING;
  spec.text = (const uint8_t *)text;
  spec.text_len = strlen(text);
  return spec;
}

static femu_rtdb_sv_spec_t rt1_sv_increment(size_t members, bool has, femu_rtdb_json_kind_t kind,
                                            femu_rtdb_number_t delta) {
  femu_rtdb_sv_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.kind = FEMU_RTDB_JSON_OBJECT;
  spec.members = members;
  spec.has_increment = has;
  spec.increment_kind = kind;
  spec.increment = delta;
  return spec;
}

static FEMU_TEST_NOINLINE void test_rtdb_1_server_values(void) {
  femu_rtdb_sv_t sv;
  femu_rtdb_number_t eleven = femu_rtdb_number_int(11);
  femu_rtdb_sv_spec_t spec = rt1_sv_string("timestamp");
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_OK && sv.kind == FEMU_RTDB_SV_TIMESTAMP);
  CHECK(femu_rtdb_sv_is_placeholder(&spec));
  CHECK(rt1_is_int(femu_rtdb_sv_resolve(&sv, NULL, 1792408481564LL), 1792408481564LL));
  CHECK(rt1_is_int(femu_rtdb_sv_resolve(&sv, &eleven, -5), -5));
  /* Other names, another case, a prefix, a longer string, a NUL inside. */
  const char *names[] = {"Timestamp", "timestam", "timestamps", "", "increment", " timestamp"};
  for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
    spec = rt1_sv_string(names[i]);
    sv.kind = FEMU_RTDB_SV_TIMESTAMP;
    CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE && !femu_rtdb_sv_is_placeholder(&spec));
  }
  spec = rt1_sv_string("timestamp");
  spec.text = (const uint8_t *)"timestamp\0";
  spec.text_len = 10U;
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  /* Other kinds of `.sv` value. */
  femu_rtdb_json_kind_t kinds[] = {FEMU_RTDB_JSON_NULL, FEMU_RTDB_JSON_BOOL, FEMU_RTDB_JSON_NUMBER, FEMU_RTDB_JSON_ARRAY};
  for (size_t i = 0U; i < 4U; i++) {
    spec = rt1_sv_string("timestamp");
    spec.kind = kinds[i];
    CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  }
  /* increment */
  spec = rt1_sv_increment(1U, true, FEMU_RTDB_JSON_NUMBER, femu_rtdb_number_int(7));
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_OK && sv.kind == FEMU_RTDB_SV_INCREMENT && rt1_is_int(sv.delta, 7));
  CHECK(rt1_is_int(femu_rtdb_sv_resolve(&sv, &eleven, 0), 18));
  CHECK(rt1_is_int(femu_rtdb_sv_resolve(&sv, NULL, 0), 7));
  femu_rtdb_number_t half = rt1_double(0.5);
  CHECK(rt1_is_double(femu_rtdb_sv_resolve(&sv, &half, 0), 7.5));
  spec = rt1_sv_increment(1U, true, FEMU_RTDB_JSON_NUMBER, rt1_double(-0.0));
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_OK && rt1_is_double(femu_rtdb_sv_resolve(&sv, NULL, 0), -0.0));
  /* An object of two members, no member, `increment` absent, a non-number delta. */
  femu_rtdb_json_kind_t non_numbers[] = {FEMU_RTDB_JSON_NULL, FEMU_RTDB_JSON_BOOL, FEMU_RTDB_JSON_STRING,
                                         FEMU_RTDB_JSON_ARRAY, FEMU_RTDB_JSON_OBJECT};
  for (size_t i = 0U; i < 5U; i++) {
    spec = rt1_sv_increment(1U, true, non_numbers[i], femu_rtdb_number_int(1));
    CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  }
  spec = rt1_sv_increment(2U, true, FEMU_RTDB_JSON_NUMBER, femu_rtdb_number_int(1));
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  spec = rt1_sv_increment(0U, false, FEMU_RTDB_JSON_NUMBER, femu_rtdb_number_int(1));
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  spec = rt1_sv_increment(1U, false, FEMU_RTDB_JSON_NUMBER, femu_rtdb_number_int(1));
  CHECK(femu_rtdb_sv_parse(&spec, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE);
  CHECK(femu_rtdb_sv_parse(NULL, &sv) == FEMU_RTDB_ERR_INVALID_SERVER_VALUE && !femu_rtdb_sv_is_placeholder(NULL));
  /* Sibling keys of `.sv`. */
  CHECK(femu_rtdb_sv_sibling_allowed(RT1_S(".sv")) && femu_rtdb_sv_sibling_allowed(RT1_S(".priority")));
  CHECK(!femu_rtdb_sv_sibling_allowed(RT1_S(".value")) && !femu_rtdb_sv_sibling_allowed(RT1_S("extra")));
  CHECK(!femu_rtdb_sv_sibling_allowed(RT1_S(".svx")) && !femu_rtdb_sv_sibling_allowed(RT1_S(".s")));
  CHECK(!femu_rtdb_sv_sibling_allowed(RT1_S(".priorit")) && !femu_rtdb_sv_sibling_allowed(RT1_S("")));
  CHECK(!femu_rtdb_sv_sibling_allowed(RT1_S(".priority\0")));
}

/* --- O11: limits and options --- */

static FEMU_TEST_NOINLINE void test_rtdb_1_limits_and_options(void) {
  femu_rtdb_limits_t l = femu_rtdb_limits_production();
  CHECK(l.max_depth == 32U && l.max_path_bytes == 768U && l.max_string_bytes == 10485760U);
  CHECK(femu_rtdb_limits_valid(&l) && !femu_rtdb_limits_valid(NULL));
  CHECK(femu_rtdb_check_path_bytes(768U, &l) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_check_path_bytes(769U, &l) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  CHECK(femu_rtdb_check_depth(32U, &l) == FEMU_RTDB_OK && femu_rtdb_check_depth(33U, &l) == FEMU_RTDB_ERR_PATH_TOO_DEEP);
  CHECK(femu_rtdb_check_string_bytes(10485760U, &l) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_check_string_bytes(10485761U, &l) == FEMU_RTDB_ERR_STRING_TOO_LONG);
  CHECK(femu_rtdb_within_limit(0U, 0U) && !femu_rtdb_within_limit(1U, 0U) && femu_rtdb_within_limit(UINT64_MAX, UINT64_MAX));
  l.max_path_bytes = 769U;
  CHECK(!femu_rtdb_limits_valid(&l));
  /* Both profiles write with the production limits (rest.rs:161); only `production_shapes` differs. */
  femu_rtdb_options_t strict, emulator;
  femu_rtdb_options_init(&strict, true);
  femu_rtdb_options_init(&emulator, false);
  CHECK(strict.production_shapes && !emulator.production_shapes);
  CHECK(strict.limits.max_depth == emulator.limits.max_depth && strict.limits.max_path_bytes == 768U &&
        emulator.limits.max_path_bytes == 768U && strict.limits.max_string_bytes == emulator.limits.max_string_bytes);
  /* Error names follow the reference's kinds. */
  CHECK(strcmp(femu_rtdb_err_name(FEMU_RTDB_OK), "Ok") == 0);
  CHECK(strcmp(femu_rtdb_err_name(FEMU_RTDB_ERR_INVALID_KEY), "InvalidKey") == 0);
  CHECK(strcmp(femu_rtdb_err_name(FEMU_RTDB_ERR_INVALID_QUERY), "InvalidQuery") == 0);
  CHECK(strcmp(femu_rtdb_err_name((femu_rtdb_err_t)99), "Unknown") == 0);
}

/* --- O12: PICT, integer keys (verification/pict/rtdb-int-key.pict) --- */

/* An independent model of `key_as_int`: grammar, ten significant digits, then the range by decimal strings. */
static bool rt1_model_int(const char *key, int64_t *out) {
  bool negative = key[0] == '-';
  const char *digits = negative ? key + 1 : key;
  size_t n = strlen(digits);
  if (n == 0U) return false;
  for (size_t i = 0U; i < n; i++) {
    if (digits[i] < '0' || digits[i] > '9') return false;
  }
  while (n > 1U && digits[0] == '0') {
    digits++;
    n--;
  }
  if (n > 10U) return false;
  const char *bound = negative ? "2147483648" : "2147483647";
  if (n == 10U && strcmp(digits, bound) > 0) return false;
  int64_t v = 0;
  for (size_t i = 0U; i < n; i++) v = v * 10 + (digits[i] - '0');
  *out = negative ? -v : v;
  return true;
}

static FEMU_TEST_NOINLINE void test_rtdb_1_pict_int_keys(void) {
  static const char *const signs[] = {"none", "minus", "plus", "double_minus"};
  static const char *const sign_text[] = {"", "-", "+", "--"};
  static const char *const bodies[] = {"digits", "digit_letter", "letter_digit", "empty", "inner_space", "fullwidth"};
  static const char *const bounds[] = {"zero", "one", "nine_digits", "max", "max_plus1", "min_abs", "min_abs_plus1",
                                       "ten_nines", "eleven_digits"};
  static const char *const bound_text[] = {"0", "1", "999999999", "2147483647", "2147483648", "2147483648",
                                           "2147483649", "9999999999", "12345678901"};
  static const char *const leads[] = {"none", "one_zero", "many_zeros"};
  FILE *fp = fopen("verification/pict/rtdb-int-key.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  char *cols[6];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, ints = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 6U) == 4U);
    size_t s = 0U, b = 0U, v = 0U, z = 0U;
    while (s < 4U && strcmp(cols[0], signs[s]) != 0) s++;
    while (b < 6U && strcmp(cols[1], bodies[b]) != 0) b++;
    while (v < 9U && strcmp(cols[2], bounds[v]) != 0) v++;
    while (z < 3U && strcmp(cols[3], leads[z]) != 0) z++;
    CHECK(s < 4U && b < 6U && v < 9U && z < 3U);
    rows++;
    char key[256];
    size_t n = 0U;
    n += (size_t)snprintf(key + n, sizeof(key) - n, "%s", sign_text[s]);
    size_t zeros = z == 0U ? 0U : (z == 1U ? 1U : 64U);
    for (size_t i = 0U; i < zeros; i++) key[n++] = '0';
    key[n] = '\0';
    const char *digits = bound_text[v];
    size_t dl = strlen(digits);
    if (b == 0U) {
      n += (size_t)snprintf(key + n, sizeof(key) - n, "%s", digits);
    } else if (b == 1U) {
      n += (size_t)snprintf(key + n, sizeof(key) - n, "%sa", digits);
    } else if (b == 2U) {
      n += (size_t)snprintf(key + n, sizeof(key) - n, "a%s", digits);
    } else if (b == 4U) {
      n += (size_t)snprintf(key + n, sizeof(key) - n, "%.*s %s", (int)(dl / 2U), digits, digits + dl / 2U);
    } else if (b == 5U) {
      n += (size_t)snprintf(key + n, sizeof(key) - n, "%s\xef\xbc\x91", digits);
    }
    int64_t want = 0;
    bool want_int = rt1_model_int(key, &want);
    int32_t got = 0;
    bool is_int = femu_rtdb_key_as_int((const uint8_t *)key, n, &got);
    CHECK(is_int == want_int);
    if (is_int) {
      CHECK((int64_t)got == want);
      ints++;
      /* The minimum is the negative bound only. */
      if (v == 5U && s == 1U && b == 0U) CHECK(got == INT32_MIN);
      /* An integer key sorts before every string key, here `-` and `a`. */
      CHECK(rt1_cmp(key, "-") == -1 && rt1_cmp(key, "a") == -1);
    } else if (femu_rtdb_validate_key((const uint8_t *)key, n) == FEMU_RTDB_OK) {
      CHECK(rt1_cmp(key, "0") == 1);
    }
  }
  fclose(fp);
  CHECK(rows >= 50U && ints > 0U);
}

/* --- Boundaries found by mutation testing --- */

/* A heap copy of exactly `len` bytes, so AddressSanitizer reports any read past the end. */
static uint8_t *rt1_exact(const char *text, size_t len) {
  uint8_t *copy = (uint8_t *)malloc(len == 0U ? 1U : len);
  CHECK(copy != NULL);
  memcpy(copy, text, len);
  return copy;
}

static FEMU_TEST_NOINLINE void test_rtdb_1_mutation_boundaries(void) {
  /* Scans stop at the end of the key and of the path text. */
  static const char *const keys[] = {"abc", "0007", "-12", "2147483647", "x", "0", "-00", "100"};
  for (size_t i = 0U; i < sizeof(keys) / sizeof(keys[0]); i++) {
    size_t n = strlen(keys[i]);
    uint8_t *key = rt1_exact(keys[i], n);
    int32_t as_int = 0;
    CHECK(femu_rtdb_validate_key(key, n) == FEMU_RTDB_OK);
    (void)femu_rtdb_key_as_int(key, n, &as_int);
    femu_rtdb_path_t path;
    femu_rtdb_limits_t limits = femu_rtdb_limits_production();
    CHECK(femu_rtdb_path_parse(key, n, &limits, &path) == FEMU_RTDB_OK);
    free(key);
  }
  {
    uint8_t *one = rt1_exact("7", 1U);
    int32_t as_int = 0;
    CHECK(!femu_rtdb_key_as_int(one + 1, 0U, &as_int));
    free(one);
  }

  /* The digit range is exactly '0'..'9'. */
  int32_t value = 0;
  CHECK(!femu_rtdb_key_as_int(RT1_S("1/"), &value));
  CHECK(!femu_rtdb_key_as_int(RT1_S("1:"), &value));
  {
    /* The kernel itself, before the i32 range check hides a byte read as a digit. */
    int64_t wide = 0;
    CHECK(!femu_rtdb_key_int_value(RT1_S("/"), &wide) && wide == 0);
    CHECK(!femu_rtdb_key_int_value(RT1_S(":"), &wide) && wide == 0);
    CHECK(femu_rtdb_key_int_value(RT1_S("9"), &wide) && wide == 9);
  }
  CHECK(femu_rtdb_key_as_int(RT1_S("10"), &value) && value == 10);
  CHECK(femu_rtdb_key_as_int(RT1_S("19"), &value) && value == 19);

  /* U+D800 is the first code unit above the identity range. */
  CHECK(femu_rtdb_utf16_rank(0xD7FFU) == 0xD7FFU);
  CHECK(femu_rtdb_utf16_rank(0xD800U) == 0xD800U + 0x100000U);

  /* Bytes that are not UTF-8 compare as bytes, including neighbours. */
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\x80"), RT1_S("\x81")) == -1);
  CHECK(femu_rtdb_utf16_cmp(RT1_S("\x81"), RT1_S("\x80")) == 1);

  /* Integer increments up to the exact maximum stay integers. */
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX - 1), femu_rtdb_number_int(1)),
                   INT64_MAX));
  CHECK(rt1_is_int(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX - 5), femu_rtdb_number_int(5)),
                   INT64_MAX));
  CHECK(femu_rtdb_number_increment(femu_rtdb_number_int(INT64_MAX), femu_rtdb_number_int(1)).is_double);

  /* A path limit below 768 applies as given; one above it reads as 768. */
  {
    char text[800];
    memset(text, 'a', sizeof(text));
    femu_rtdb_limits_t limits = femu_rtdb_limits_production();
    femu_rtdb_path_t path;
    limits.max_path_bytes = 767U;
    CHECK(femu_rtdb_path_parse((const uint8_t *)text, 767U, &limits, &path) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &path) == FEMU_RTDB_ERR_PATH_TOO_LONG);
    limits.max_path_bytes = 769U;
    CHECK(femu_rtdb_path_parse((const uint8_t *)text, 768U, &limits, &path) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_path_parse((const uint8_t *)text, 769U, &limits, &path) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  }

  /* The parent written to a separate path carries the text. */
  {
    femu_rtdb_path_t path, parent;
    rt1_path("/users/ada/name", &path);
    memset(&parent, 'z', sizeof(parent));
    CHECK(femu_rtdb_path_parent(&path, &parent));
    CHECK(rt1_path_is(&parent, "/users/ada"));
  }

  /* A built path holds exactly FEMU_RTDB_PATH_CAP_BYTES. */
  {
    static uint8_t key[FEMU_RTDB_PATH_CAP_BYTES + 1U];
    memset(key, 'k', sizeof(key));
    femu_rtdb_path_t root, one, out;
    femu_rtdb_path_root(&root);
    CHECK(femu_rtdb_path_child(&root, key, FEMU_RTDB_PATH_CAP_BYTES, &out) == FEMU_RTDB_OK);
    CHECK(out.len == FEMU_RTDB_PATH_CAP_BYTES);
    CHECK(femu_rtdb_path_child(&root, key, FEMU_RTDB_PATH_CAP_BYTES + 1U, &out) == FEMU_RTDB_ERR_PATH_TOO_LONG);
    rt1_path("/a", &one);
    CHECK(femu_rtdb_path_child(&one, key, FEMU_RTDB_PATH_CAP_BYTES - 2U, &out) == FEMU_RTDB_OK);
    CHECK(out.len == FEMU_RTDB_PATH_CAP_BYTES);
    CHECK(femu_rtdb_path_child(&one, key, FEMU_RTDB_PATH_CAP_BYTES - 1U, &out) == FEMU_RTDB_ERR_PATH_TOO_LONG);

    /* Joins: a one-byte relative path gets its separator, and the total is capped. */
    femu_rtdb_path_t b, long_path;
    rt1_path("/b", &b);
    CHECK(femu_rtdb_path_join(&one, &b, &out) == FEMU_RTDB_OK && rt1_path_is(&out, "/a/b"));
    CHECK(femu_rtdb_path_child(&root, key, FEMU_RTDB_PATH_CAP_BYTES - 2U, &long_path) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_path_join(&long_path, &b, &out) == FEMU_RTDB_OK && out.len == FEMU_RTDB_PATH_CAP_BYTES);
    CHECK(femu_rtdb_path_child(&root, key, FEMU_RTDB_PATH_CAP_BYTES - 1U, &long_path) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_path_join(&long_path, &b, &out) == FEMU_RTDB_ERR_PATH_TOO_LONG);
  }

  /* Path order between neighbouring bytes, and a shorter path whose spare bytes are larger. */
  {
    femu_rtdb_path_t a, b;
    rt1_path("/a", &a);
    rt1_path("/b", &b);
    CHECK(femu_rtdb_path_cmp(&a, &b) == -1 && femu_rtdb_path_cmp(&b, &a) == 1);
    rt1_path("/x", &a);
    a.text[1] = '~';
    rt1_path("/xa", &b);
    CHECK(femu_rtdb_path_cmp(&a, &b) == -1 && femu_rtdb_path_cmp(&b, &a) == 1);
  }

  /* A random digit of 62 increments to 63 without a carry. */
  {
    uint8_t digits[3] = {5U, 0U, 62U};
    CHECK(femu_rtdb_push_id_increment_random(digits, 3U));
    CHECK(digits[0] == 5U && digits[1] == 0U && digits[2] == 63U);
    CHECK(femu_rtdb_push_id_increment_random(digits, 3U));
    CHECK(digits[0] == 5U && digits[1] == 1U && digits[2] == 0U);
  }
}
