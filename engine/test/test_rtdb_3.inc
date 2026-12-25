/* Realtime Database unit 3: node hashes, ETags and queries.
   test/test_main.c includes this file after test_rtdb_2.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_3 and
   in test/suites/102-rtdb-3.suite. Trees are built with the script of native/rtdb/femu_rtdb_script.h; lines starting
   with `%` are lines of native/rtdb/femu_rtdb_query_script.h. */

#include "femu_rtdb_hash.h"
#include "femu_rtdb_query.h"
#include "femu_rtdb_query_script.h"

#define FEMU_TEST_SUITES_RTDB_3(X)        \
  X(test_rtdb_3_kernels)                  \
  X(test_rtdb_3_lean_node_hash)           \
  X(test_rtdb_3_lean_query_window)        \
  X(test_rtdb_3_hash_reference_cases)     \
  X(test_rtdb_3_hash_boundaries)          \
  X(test_rtdb_3_query_reference_cases)    \
  X(test_rtdb_3_query_validation)         \
  X(test_rtdb_3_top_k_matches_full_sort)  \
  X(test_rtdb_3_oom)                      \
  X(test_rtdb_3_golden_scripts)           \
  X(test_rtdb_3_mutation_boundaries)

/* --- Helpers --- */

/* Runs one line of either script and returns its answer (valid until the next line). */
static const char *rt3_run(rt2_t *t, const char *line) {
  if (line[0] != '%') return rt2_run(t, line);
  char *copy = (char *)malloc(strlen(line) + 1U);
  CHECK(copy != NULL);
  strcpy(copy, line + 1);
  t->out.len = 0U;
  femu_rtdb_script_puts(&t->out, "");
  femu_rtdb_query_script_line(&t->script, copy, &t->out);
  free(copy);
  CHECK(!t->out.failed && t->out.text != NULL);
  return t->out.text;
}

static void rt3_expect(rt2_t *t, const char *line, const char *want) {
  const char *got = rt3_run(t, line);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "rtdb-3 script: %.300s\n  want: %.600s\n  got:  %.600s\n", line, want, got);
    CHECK(!"script answer");
  }
}

/* Runs `%Q <query columns>` and checks the keys it selects (`want` is the array as the script prints it). */
static void rt3_expect_keys(rt2_t *t, const char *query_cols, const char *want) {
  char line[1024], prefix[1024];
  snprintf(line, sizeof(line), "%%Q\t%s\tq", query_cols);
  snprintf(prefix, sizeof(prefix), "Ok\t%s\t", want);
  const char *got = rt3_run(t, line);
  if (strncmp(got, prefix, strlen(prefix)) != 0) {
    fprintf(stderr, "rtdb-3 query: %.300s\n  want: %.600s\n  got:  %.600s\n", line, want, got);
    CHECK(!"query answer");
  }
}

static femu_rtdb_json_t rt3_null(void) {
  femu_rtdb_json_t json;
  memset(&json, 0, sizeof(json));
  json.kind = FEMU_RTDB_JSON_NULL;
  return json;
}

static femu_rtdb_json_t rt3_bool(bool value) {
  femu_rtdb_json_t json = rt3_null();
  json.kind = FEMU_RTDB_JSON_BOOL;
  json.boolean = value;
  return json;
}

static femu_rtdb_json_t rt3_int(int64_t value) {
  femu_rtdb_json_t json = rt3_null();
  json.kind = FEMU_RTDB_JSON_NUMBER;
  json.number = femu_rtdb_number_int(value);
  return json;
}

static femu_rtdb_json_t rt3_text(const char *text, size_t len) {
  femu_rtdb_json_t json = rt3_null();
  json.kind = FEMU_RTDB_JSON_STRING;
  json.text = (const uint8_t *)text;
  json.text_len = len;
  return json;
}

static femu_rtdb_json_t rt3_str(const char *text) { return rt3_text(text, strlen(text)); }

static femu_rtdb_json_t rt3_container(femu_rtdb_json_kind_t kind) {
  femu_rtdb_json_t json = rt3_null();
  json.kind = kind;
  return json;
}

static femu_rtdb_path_t rt3_path(const char *text) {
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  CHECK(femu_rtdb_path_parse((const uint8_t *)text, strlen(text), &limits, &path) == FEMU_RTDB_OK);
  return path;
}

/* The keys a query selects at `path`, joined by commas. */
static void rt3_joined(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree, const char *path, char *out,
                       size_t cap) {
  femu_rtdb_path_t at = rt3_path(path);
  femu_rtdb_query_result_t result;
  size_t len = 0U;
  CHECK(femu_rtdb_query_validate(query) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_query_run(query, tree, &at, &result) == FEMU_RTDB_OK);
  out[0] = '\0';
  for (size_t i = 0U; i < result.count; i++) {
    CHECK(len + result.keys[i].len + 2U < cap);
    if (i > 0U) out[len++] = ',';
    memcpy(out + len, result.keys[i].ptr, result.keys[i].len);
    len += result.keys[i].len;
    out[len] = '\0';
  }
  femu_rtdb_query_result_destroy(&result);
  CHECK(result.keys == NULL && result.count == 0U);
}

/* The base64 SHA-1 of `text`, by the crypto module's SHA-1 and base64 (not the hash module's own encoder). */
static void rt3_text_hash(const uint8_t *text, size_t len, char out[FEMU_RTDB_HASH_CAP]) {
  uint8_t digest[FEMU_SHA1_DIGEST_BYTES];
  femu_arena_t arena;
  femu_slice_t b64;
  CHECK(femu_arena_init(&arena, 256U));
  femu_sha1(femu_slice_from_bytes(text, len), digest);
  CHECK(femu_base64_std_encode(femu_slice_from_bytes(digest, sizeof(digest)), &arena, &b64) == FEMU_CRYPTO_OK);
  CHECK(b64.len == FEMU_RTDB_HASH_LEN);
  memcpy(out, b64.ptr, b64.len);
  out[b64.len] = '\0';
  femu_arena_destroy(&arena);
}

static void rt3_cstr_hash(const char *text, char out[FEMU_RTDB_HASH_CAP]) {
  rt3_text_hash((const uint8_t *)text, strlen(text), out);
}

/* --- O11: the kernels over their whole domains --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_kernels(void) {
  static const char hex[] = "0123456789abcdef";
  static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (uint8_t i = 0U; i < 16U; i++) CHECK(femu_rtdb_hash_hex_char(i) == (uint8_t)hex[i]);
  for (uint8_t i = 0U; i < 64U; i++) CHECK(femu_rtdb_hash_b64_char(i) == (uint8_t)b64[i]);
  CHECK(femu_rtdb_rank_cmp(0U, 0U) == 0 && femu_rtdb_rank_cmp(0U, 1U) == -1 && femu_rtdb_rank_cmp(1U, 0U) == 1);
  CHECK(femu_rtdb_rank_cmp(4U, 3U) == 1 && femu_rtdb_rank_cmp(3U, 4U) == -1 && femu_rtdb_rank_cmp(4U, 4U) == 0);
  for (int primary = -1; primary <= 1; primary++) {
    for (int secondary = -1; secondary <= 1; secondary++) {
      CHECK(femu_rtdb_order_then(primary, secondary) == (primary != 0 ? primary : secondary));
      CHECK(femu_rtdb_bound_key_tie(FEMU_RTDB_BOUND_KEY_MIN, secondary) == 1);
      CHECK(femu_rtdb_bound_key_tie(FEMU_RTDB_BOUND_KEY_MAX, secondary) == -1);
      CHECK(femu_rtdb_bound_key_tie(FEMU_RTDB_BOUND_KEY_NAME, secondary) == secondary);
    }
  }
  for (int inclusive = 0; inclusive <= 1; inclusive++) {
    CHECK(femu_rtdb_bound_admits(0, inclusive != 0, true) == (inclusive != 0));
    CHECK(femu_rtdb_bound_admits(0, inclusive != 0, false) == (inclusive != 0));
    CHECK(femu_rtdb_bound_admits(1, inclusive != 0, true) && !femu_rtdb_bound_admits(1, inclusive != 0, false));
    CHECK(!femu_rtdb_bound_admits(-1, inclusive != 0, true) && femu_rtdb_bound_admits(-1, inclusive != 0, false));
  }
}

/* --- O1: lean-rtdb-node-hash.corpus --- */

static const char *rt3_pick(const char *name, const char *const names[], const char *const values[], size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(name, names[i]) == 0) return values[i];
  }
  CHECK(!"unknown corpus name");
  return "";
}

/* The rows are built as the reference's replay builds them (rtdb_node_hash_lean_corpus.rs:10-52). */
static FEMU_TEST_NOINLINE void test_rtdb_3_lean_node_hash(void) {
  static const char *const payload_names[] = {"false", "true", "text", "zero", "minusZero", "rounded", "finiteMax"};
  static const char *const payloads[] = {"false", "true", "\"a:\xf0\x90\x80\x80\xf0\x9f\x98\x80\xc3\xa9\"",
                                         "D0000000000000000", "D8000000000000000", "9007199254740993",
                                         "D7fefffffffffffff"};
  static const char *const priority_names[] = {"none", "numeric", "text"};
  static const char *const priorities[] = {"", "7", "\":parent:\xc3\xa9\""};
  static const char children_before[] =
    "\"\xee\x80\x80\":false,"
    "\"z\":{\"in\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\",\".priority\":\"\xc3\xa9\"},"
    "\"2\":{\".value\":true,\".priority\":-3},\"\xf0\x90\x80\x80\":\"caf\xc3\xa9\",\"01\":";
  FILE *fp = rt1_open_corpus("lean-rtdb-node-hash.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U, shapes[4] = {0U, 0U, 0U, 0U};
  while (fgets(line, sizeof(line), fp) != NULL) {
    char write[1024], priority[64];
    rt2_t t;
    if (line[0] == '#') continue;
    CHECK(split_tsv_cols(line, cols, 8U) == 4U);
    rows++;
    const char *value = rt3_pick(cols[2], payload_names, payloads, RT2_COUNT(payloads));
    const char *p = rt3_pick(cols[1], priority_names, priorities, RT2_COUNT(priorities));
    const char *want = strcmp(cols[3], "-") == 0 ? "" : cols[3];
    priority[0] = '\0';
    if (p[0] != '\0') snprintf(priority, sizeof(priority), ",\".priority\":%s", p);
    rt2_open(&t);
    if (strcmp(cols[0], "leaf") == 0) {
      shapes[0]++;
      snprintf(write, sizeof(write), "W\tk:n\t{\".value\":%s%s}", value, priority);
      CHECK(strncmp(rt3_run(&t, write), "Ok\t", 3U) == 0);
      rt3_expect(&t, "%H\tk:n", want);
      rt3_expect(&t, "%E\tk:n", want);
    } else if (strcmp(cols[0], "parent") == 0) {
      shapes[1]++;
      snprintf(write, sizeof(write), "W\tk:n\t{%s%s%s}", children_before, value, priority);
      CHECK(strncmp(rt3_run(&t, write), "Ok\t", 3U) == 0);
      rt3_expect(&t, "%H\tk:n", want);
    } else if (strcmp(cols[0], "selection") == 0) {
      shapes[2]++;
      /* Every child, handed over in reverse key order, as a parent without a priority. */
      snprintf(write, sizeof(write), "W\tk:n\t{%s%s}", children_before, value);
      CHECK(strncmp(rt3_run(&t, write), "Ok\t", 3U) == 0);
      const char *got = rt3_run(&t, "%Q\tk:n\tk\t-\t-\t-\t-\t-\tr");
      const char *hash = strrchr(got, '\t');
      CHECK(hash != NULL && strcmp(hash + 1, want) == 0);
    } else {
      CHECK(strcmp(cols[0], "empty") == 0);
      shapes[3]++;
      rt3_expect(&t, "%H\tk:n", "-");
      rt3_expect(&t, "%E\tk:n", "null_etag");
      rt3_expect(&t, "%Q\tk:n\tk\t-\t-\t-\t-\t-\tr", "Ok\t[]\t-");
      CHECK(want[0] == '\0');
    }
    rt2_close(&t);
  }
  fclose(fp);
  CHECK(rows == 84U);
  CHECK(shapes[0] > 0U && shapes[1] > 0U && shapes[2] > 0U && shapes[3] > 0U);
}

/* --- O2: lean-rtdb-query-window.corpus --- */

/* The query of one row (rtdb_query_window_lean_corpus.rs:50-85); the bound values live in `values`. */
static void rt3_window_query(const char *order, const char *bounds, const char *limit, femu_rtdb_json_t values[2],
                             femu_rtdb_query_t *query) {
  static const uint8_t named_start[] = "01";
  static const uint8_t named_end[] = "\xf0\x90\x80\x80";
  bool by_key = strcmp(order, "key") == 0;
  femu_rtdb_path_t score = rt3_path("score");
  const femu_rtdb_json_t *middle = &values[0], *later = &values[1];
  values[0] = by_key ? rt3_str("01") : rt3_int(2);
  values[1] = by_key ? rt3_str("a") : rt3_int(3);
  if (by_key) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_KEY, NULL);
  } else if (strcmp(order, "value") == 0) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_VALUE, NULL);
  } else if (strcmp(order, "priority") == 0) {
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_PRIORITY, NULL);
  } else {
    CHECK(strcmp(order, "child") == 0);
    femu_rtdb_query_init(query, FEMU_RTDB_ORDER_CHILD, &score);
  }
  if (strcmp(bounds, "lowerClosed") == 0) {
    femu_rtdb_query_start_at(query, middle, NULL, 0U);
  } else if (strcmp(bounds, "lowerOpen") == 0) {
    femu_rtdb_query_start_after(query, middle, NULL, 0U);
  } else if (strcmp(bounds, "upperClosed") == 0) {
    femu_rtdb_query_end_at(query, middle, NULL, 0U);
  } else if (strcmp(bounds, "upperOpen") == 0) {
    femu_rtdb_query_end_before(query, middle, NULL, 0U);
  } else if (strcmp(bounds, "namedSpan") == 0 && by_key) {
    femu_rtdb_query_start_at(query, middle, NULL, 0U);
    femu_rtdb_query_end_before(query, later, NULL, 0U);
  } else if (strcmp(bounds, "namedSpan") == 0) {
    femu_rtdb_query_start_at(query, middle, named_start, 2U);
    femu_rtdb_query_end_before(query, middle, named_end, 4U);
  } else if (strcmp(bounds, "equal") == 0) {
    femu_rtdb_query_equal_to(query, middle, NULL, 0U);
  } else if (strcmp(bounds, "reverse") == 0) {
    femu_rtdb_query_start_at(query, later, NULL, 0U);
    femu_rtdb_query_end_at(query, middle, NULL, 0U);
  } else {
    CHECK(strcmp(bounds, "none") == 0);
  }
  if (strcmp(limit, "firstZero") == 0) {
    femu_rtdb_query_limit_to_first(query, 0U);
  } else if (strcmp(limit, "firstTwo") == 0) {
    femu_rtdb_query_limit_to_first(query, 2U);
  } else if (strcmp(limit, "lastTwo") == 0) {
    femu_rtdb_query_limit_to_last(query, 2U);
  } else if (strcmp(limit, "lastAll") == 0) {
    femu_rtdb_query_limit_to_last(query, 20U);
  } else {
    CHECK(strcmp(limit, "none") == 0);
  }
}

static FEMU_TEST_NOINLINE void test_rtdb_3_lean_query_window(void) {
  FILE *fp = rt1_open_corpus("lean-rtdb-query-window.corpus");
  char line[512];
  char *cols[8];
  size_t rows = 0U;
  rt2_t t;
  rt2_open(&t);
  CHECK(strncmp(rt3_run(&t, "W\tk:f\t{\"1\":{\".value\":2,\".priority\":2},\"01\":{\".value\":2,\".priority\":2},"
                            "\"2\":1,\"10\":false,\"a\":{\".value\":true,\".priority\":1},"
                            "\"z\":{\".value\":\"str\",\".priority\":\"p\"},"
                            "\"\xf0\x90\x80\x80\":{\"score\":2,\".priority\":3},\"\xee\x80\x80\":{\"score\":2}}"),
                "Ok\t", 3U) == 0);
  CHECK(strncmp(rt3_run(&t, "W\tk:leaf\t2"), "Ok\t", 3U) == 0);
  while (fgets(line, sizeof(line), fp) != NULL) {
    char got[256];
    femu_rtdb_json_t values[2];
    femu_rtdb_query_t query;
    if (line[0] == '#') continue;
    CHECK(split_tsv_cols(line, cols, 8U) == 4U);
    rows++;
    rt3_window_query(cols[0], cols[1], cols[2], values, &query);
    rt3_joined(&query, &t.script.tree, "/f", got, sizeof(got));
    if (strcmp(got, strcmp(cols[3], "-") == 0 ? "" : cols[3]) != 0) {
      fprintf(stderr, "query window %s %s %s: want %s, got %s\n", cols[0], cols[1], cols[2], cols[3], got);
      CHECK(!"query window");
    }
    rt3_joined(&query, &t.script.tree, "/missing", got, sizeof(got));
    CHECK(got[0] == '\0');
    rt3_joined(&query, &t.script.tree, "/leaf", got, sizeof(got));
    CHECK(got[0] == '\0');
  }
  fclose(fp);
  rt2_close(&t);
  CHECK(rows == 160U);
}

/* --- O3: the ETags of the official emulator and the hash of a selection --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_hash_reference_cases(void) {
  /* hash_push_id.rs:76-118: what firebase-database-emulator v4.11.2 answered with `X-Firebase-ETag: true`. */
  static const char *const etags[][2] = {
    {"7", "7wQgMram7RVqVIg/xRZWPfygGx0="},
    {"1", "YPVfR2bXt/lcDjiQZ8pOkAd3qkQ="},
    {"{\"x\":1,\"y\":{\"z\":\"s\"}}", "6CNhL/bRBr4qg3PQLZRyxlcsmkg="},
    {"{\".value\":1,\".priority\":2}", "FvGzv2x5RbRTIc6uhMwY3pMW2oU="},
    {"{\"b\":{\".value\":1,\".priority\":\"z\"},\"a\":{\".value\":1,\".priority\":\"y\"},\"c\":true}",
     "mV6kBXu7GiGh0g0Msmdpi1VmPfk="},
    {"\"h\xc3\xa9llo\xf0\x9f\x98\x80\"", "/X5Qhf4oIAMtom1A+iehW8UBBfg="},
    {"false", "aSSNoqcS4oQwJ2xxH20rvpp3zP0="},
    {"1.5", "4MftviR9Z/2MQCMkjh2RNbvlLJc="},
    {"{\"x\":1,\".priority\":3}", "ru6Zen4x3REbVtvAwMSK4M32NiM="},
    {"9007199254740993", "m4qsp/5BbIWTdjthNlnOX+WCTB0="},
    {"{\"10\":1,\"2\":2}", "vnrPKbotvFSK3ZXk/BR0Y/sYfZo="},
  };
  rt2_t t;
  rt2_open(&t);
  for (size_t i = 0U; i < RT2_COUNT(etags); i++) {
    char write[256];
    snprintf(write, sizeof(write), "W\tp:/h\t%s", etags[i][0]);
    CHECK(strncmp(rt3_run(&t, write), "Ok\t", 3U) == 0);
    rt3_expect(&t, "%E\tp:/h", etags[i][1]);
    rt3_expect(&t, "%H\tp:/h", etags[i][1]);
  }
  /* An absent value: the null ETag and the empty hash. */
  rt3_expect(&t, "%E\tp:/absent", "null_etag");
  rt3_expect(&t, "%H\tp:/absent", "-");
  CHECK(strcmp(FEMU_RTDB_NULL_ETAG, "null_etag") == 0);
  /* hash_push_id.rs:128-160: the hash of selected children is the hash of a parent holding only them, without the
     priority of the real parent, in whatever order they are handed over. */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\".priority\":900,"
                            "\"b\":{\"nested\":{\".value\":\"h\xc3\xa9llo\xf0\x9f\x98\x80\",\".priority\":4},\".priority\":9},"
                            "\"a\":{\".value\":2,\".priority\":1},\"c\":{\".value\":false,\".priority\":3}}"),
                "Ok\t", 3U) == 0);
  char selected[FEMU_RTDB_HASH_CAP], swapped[FEMU_RTDB_HASH_CAP], whole[FEMU_RTDB_HASH_CAP];
  femu_rtdb_path_t root = rt3_path("/");
  femu_slice_t keys[3] = {femu_slice_from_cstr("b"), femu_slice_from_cstr("a"), femu_slice_from_cstr("c")};
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys, 2U, selected) == FEMU_RTDB_OK);
  keys[0] = femu_slice_from_cstr("a");
  keys[1] = femu_slice_from_cstr("b");
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys, 2U, swapped) == FEMU_RTDB_OK);
  CHECK(strlen(selected) == FEMU_RTDB_HASH_LEN && strcmp(selected, swapped) == 0);
  /* All three children without the priority of the parent differ from the node with it. */
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys, 3U, whole) == FEMU_RTDB_OK);
  CHECK(strcmp(whole, selected) != 0 && strcmp(whole, rt3_run(&t, "%H\tp:/")) != 0);
  /* A key that names no child is left out, and nothing selected is the empty hash. */
  keys[2] = femu_slice_from_cstr("missing");
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys, 3U, swapped) == FEMU_RTDB_OK);
  CHECK(strcmp(selected, swapped) == 0);
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys + 2, 1U, swapped) == FEMU_RTDB_OK && swapped[0] == '\0');
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys, 0U, swapped) == FEMU_RTDB_OK && swapped[0] == '\0');
  keys[2] = femu_slice_from_cstr(".priority");
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys + 2, 1U, swapped) == FEMU_RTDB_OK && swapped[0] == '\0');
  keys[2] = femu_slice_from_cstr("");
  CHECK(femu_rtdb_children_hash(&t.script.tree, &root, keys + 2, 1U, swapped) == FEMU_RTDB_OK && swapped[0] == '\0');
  rt3_expect(&t, "N", "ok");
  rt3_expect(&t, "W\tp:/\t{\"a\":{\".value\":2,\".priority\":1},"
                 "\"b\":{\"nested\":{\".value\":\"h\xc3\xa9llo\xf0\x9f\x98\x80\",\".priority\":4},\".priority\":9}}",
             "Ok\t{\"a\":{\".priority\":D3ff0000000000000,\".value\":2},\"b\":{\".priority\":D4022000000000000,"
             "\"nested\":{\".priority\":D4010000000000000,\".value\":\"h\\xc3\\xa9llo\\xf0\\x9f\\x98\\x80\"}}}");
  rt3_expect(&t, "%H\tp:/", selected);
  rt2_close(&t);
}

/* --- O8: the text that is hashed, at its boundaries --- */

/* Sets a string of `len` bytes at /s (with a string priority when `priority` is not NULL) and checks its hash
   against the text built here. */
static void rt3_check_string_leaf(size_t len, const char *priority) {
  femu_rtdb_tree_t tree;
  femu_rtdb_sv_context_t context = {0};
  femu_rtdb_path_t at = rt3_path("/s");
  char got[FEMU_RTDB_HASH_CAP], want[FEMU_RTDB_HASH_CAP], direct[FEMU_RTDB_HASH_CAP];
  size_t prefix = 0U;
  uint8_t *text = (uint8_t *)malloc(len + 128U);
  CHECK(text != NULL && femu_rtdb_tree_init(&tree, NULL));
  if (priority != NULL) prefix = (size_t)snprintf((char *)text, 100U, "priority:string:%s:", priority);
  memcpy(text + prefix, "string:", 7U);
  for (size_t i = 0U; i < len; i++) text[prefix + 7U + i] = (uint8_t)('a' + i % 26U);
  femu_rtdb_json_t value = rt3_text((const char *)text + prefix + 7U, len);
  CHECK(femu_rtdb_tree_set(&tree, &at, &value, context, NULL) == FEMU_RTDB_OK);
  if (priority != NULL) {
    femu_rtdb_path_t priority_at = rt3_path("/s/.priority");
    femu_rtdb_json_t p = rt3_str(priority);
    CHECK(femu_rtdb_tree_set(&tree, &priority_at, &p, context, NULL) == FEMU_RTDB_OK);
  }
  rt3_text_hash(text, prefix + 7U + len, want);
  CHECK(femu_rtdb_node_hash(&tree, &at, got) == FEMU_RTDB_OK);
  if (strcmp(got, want) != 0) {
    fprintf(stderr, "string leaf of %zu bytes: want %s, got %s\n", len, want, got);
    CHECK(!"string leaf hash");
  }
  CHECK(femu_rtdb_etag(&tree, &at, direct) == FEMU_RTDB_OK && strcmp(direct, want) == 0);
  /* The same leaf handed over directly. */
  femu_rtdb_node_info_t info;
  CHECK(femu_rtdb_tree_get(&tree, &at, &info) && !info.has_children);
  CHECK(femu_rtdb_leaf_hash(&info.leaf, &info.priority, direct) == FEMU_RTDB_OK && strcmp(direct, want) == 0);
  if (priority == NULL) {
    CHECK(femu_rtdb_leaf_hash(&info.leaf, NULL, direct) == FEMU_RTDB_OK && strcmp(direct, want) == 0);
  }
  femu_rtdb_tree_destroy(&tree);
  free(text);
}

static FEMU_TEST_NOINLINE void test_rtdb_3_hash_boundaries(void) {
  /* With `string:` in front: the SHA-1 padding boundaries (55, 56, 63, 64, 65, 119, 120), the inline text buffer
     (255, 256, 257, and its doublings), and long strings. */
  static const size_t lengths[] = {0U,   1U,   47U,  48U,  49U,  55U,  56U,  57U,   58U,   112U,  113U,
                                   248U, 249U, 250U, 251U, 504U, 505U, 506U, 1017U, 1018U, 4096U, 70000U};
  for (size_t i = 0U; i < RT2_COUNT(lengths); i++) {
    rt3_check_string_leaf(lengths[i], NULL);
    rt3_check_string_leaf(lengths[i], "p");
    rt3_check_string_leaf(lengths[i], "");
  }
  for (size_t len = 225U; len <= 240U; len++) rt3_check_string_leaf(len, "0123456789");

  rt2_t t;
  char want[FEMU_RTDB_HASH_CAP], a[FEMU_RTDB_HASH_CAP], b[FEMU_RTDB_HASH_CAP], text[2048];
  rt2_open(&t);
  /* The leaves, by the text of each. */
  static const char *const leaves[][2] = {
    {"true", "boolean:true"},
    {"false", "boolean:false"},
    {"1", "number:3ff0000000000000"},
    {"D3ff0000000000000", "number:3ff0000000000000"},
    {"0", "number:0000000000000000"},
    {"D0000000000000000", "number:0000000000000000"},
    {"D8000000000000000", "number:8000000000000000"},
    {"-1", "number:bff0000000000000"},
    {"9007199254740993", "number:4340000000000000"},
    {"9223372036854775807", "number:43e0000000000000"},
    {"-9223372036854775808", "number:c3e0000000000000"},
    {"D7fefffffffffffff", "number:7fefffffffffffff"},
    {"D0000000000000001", "number:0000000000000001"},
    {"D400921fb54442d18", "number:400921fb54442d18"},
    {"\"\"", "string:"},
    {"\"a\\x00b\"", "string:a\0b"},
    {"\"string:x\"", "string:string:x"},
    {"{\".value\":true,\".priority\":7}", "priority:number:401c000000000000:boolean:true"},
    {"{\".value\":7,\".priority\":\"\"}", "priority:string::number:401c000000000000"},
    {"{\".value\":\"v\",\".priority\":\":p:\"}", "priority:string::p::string:v"},
    {"{\".value\":\"v\",\".priority\":D8000000000000000}", "priority:number:8000000000000000:string:v"},
  };
  for (size_t i = 0U; i < RT2_COUNT(leaves); i++) {
    /* A new tree each time: a value equal to the stored one keeps the stored form, and so its hash. */
    rt3_expect(&t, "N", "ok");
    snprintf(text, sizeof(text), "W\tp:/leaf\t%s", leaves[i][0]);
    CHECK(strncmp(rt3_run(&t, text), "Ok\t", 3U) == 0);
    /* `string:a\0b` holds a NUL: its length is not strlen. */
    size_t len = i == 15U ? 10U : strlen(leaves[i][1]);
    rt3_text_hash((const uint8_t *)leaves[i][1], len, want);
    rt3_expect(&t, "%H\tp:/leaf", want);
  }
  /* The stored form decides: -0.0 written over 0 leaves 0, and 1.0 over 1 hashes alike anyway. */
  rt3_expect(&t, "N", "ok");
  rt3_expect(&t, "W\tp:/leaf\t0", "Ok\t0");
  rt3_expect(&t, "W\tp:/leaf\tD8000000000000000", "Ok\tD8000000000000000");
  rt3_cstr_hash("number:0000000000000000", want);
  rt3_expect(&t, "%H\tp:/leaf", want);
  /* A priority written to `.priority` keeps its integer form and hashes as its double. */
  rt3_expect(&t, "W\tp:/leaf\ttrue", "Ok\ttrue");
  rt3_expect(&t, "W\tp:/leaf/.priority\t7", "Ok\tnull");
  rt3_cstr_hash("priority:number:401c000000000000:boolean:true", want);
  rt3_expect(&t, "%H\tp:/leaf", want);

  /* A parent: its priority, then every child in priority order (no priority first, in key order). */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/n\t{\"b\":{\".value\":\"s\",\".priority\":2},\"a\":1,\"10\":true,\"9\":true,"
                            "\"c\":{\".value\":1,\".priority\":-1},\".priority\":\"pp\"}"),
                "Ok\t", 3U) == 0);
  rt3_cstr_hash("boolean:true", a);
  rt3_cstr_hash("number:3ff0000000000000", b);
  size_t at = (size_t)snprintf(text, sizeof(text), "priority:string:pp::9:%s:10:%s:a:%s", a, a, b);
  rt3_cstr_hash("priority:number:bff0000000000000:number:3ff0000000000000", a);
  rt3_cstr_hash("priority:number:4000000000000000:string:s", b);
  snprintf(text + at, sizeof(text) - at, ":c:%s:b:%s", a, b);
  rt3_cstr_hash(text, want);
  rt3_expect(&t, "%H\tp:/n", want);
  rt3_expect(&t, "%E\tp:/n", want);
  /* Without the priority of the parent the text starts at the first child. */
  rt3_expect(&t, "W\tp:/n/.priority\tnull", "Ok\tnull");
  rt3_cstr_hash(strstr(text, ":9:"), want);
  rt3_expect(&t, "%H\tp:/n", want);
  rt3_expect(&t, "%Q\tp:/n\tk\t-\t-\t-\t-\t-\tq", (snprintf(text, sizeof(text), "Ok\t[\"9\",\"10\",\"a\",\"b\",\"c\"]\t%s", want), text));

  /* Twenty children whose priorities reverse their key order: more than one growth of the list and a text longer
     than the inline buffer. Priorities compare by number (10 after 9), strings after numbers. */
  rt3_expect(&t, "N", "ok");
  for (int i = 0; i < 20; i++) {
    snprintf(text, sizeof(text), "W\tp:/n/k%02d\t{\".value\":%d,\".priority\":%d}", i, i, 20 - i);
    CHECK(strncmp(rt3_run(&t, text), "Ok\t", 3U) == 0);
  }
  rt3_expect(&t, "W\tp:/n/s\t{\".value\":true,\".priority\":\"1\"}", "Ok\t{\".priority\":\"1\",\".value\":true}");
  at = 0U;
  for (int i = 19; i >= 0; i--) {
    char child[128];
    double value = (double)i, priority = (double)(20 - i);
    uint64_t value_bits, priority_bits;
    memcpy(&value_bits, &value, sizeof(value_bits));
    memcpy(&priority_bits, &priority, sizeof(priority_bits));
    snprintf(child, sizeof(child), "priority:number:%016" PRIx64 ":number:%016" PRIx64, priority_bits, value_bits);
    rt3_cstr_hash(child, a);
    at += (size_t)snprintf(text + at, sizeof(text) - at, ":k%02d:%s", i, a);
  }
  rt3_cstr_hash("priority:string:1:boolean:true", a);
  snprintf(text + at, sizeof(text) - at, ":s:%s", a);
  CHECK(strlen(text) > 512U);
  rt3_cstr_hash(text, want);
  rt3_expect(&t, "%H\tp:/n", want);

  /* A read of `.priority` hashes the priority as a leaf; no priority and no node are the null ETag. */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"n\":{\".value\":1,\".priority\":2},\"s\":{\"x\":1,\".priority\":\"p\"},"
                            "\"plain\":1,\".priority\":D8000000000000000}"),
                "Ok\t", 3U) == 0);
  rt3_cstr_hash("number:4000000000000000", want);
  rt3_expect(&t, "%E\tp:/n/.priority", want);
  rt3_cstr_hash("string:p", want);
  rt3_expect(&t, "%E\tp:/s/.priority", want);
  rt3_cstr_hash("number:8000000000000000", want);
  rt3_expect(&t, "%E\tp:/.priority", want);
  rt3_expect(&t, "%E\tp:/plain/.priority", "null_etag");
  rt3_expect(&t, "%E\tp:/absent/.priority", "null_etag");
  rt3_expect(&t, "%H\tp:/n/.priority", "-");
  CHECK(femu_rtdb_priority_hash(NULL, a) == FEMU_RTDB_OK && a[0] == '\0');
  femu_rtdb_priority_t none;
  memset(&none, 0, sizeof(none));
  memset(a, 'x', sizeof(a));
  CHECK(femu_rtdb_priority_hash(&none, a) == FEMU_RTDB_OK && a[0] == '\0');
  rt2_close(&t);

  /* A chain as deep as a path can be (383 one-byte keys): one small frame per level. */
  rt2_open(&t);
  rt3_expect(&t, "N\t400\t768\t100", "ok");
  size_t n = (size_t)snprintf(text, sizeof(text), "W\tk:");
  for (int i = 0; i < 383; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, "%sa", i > 0 ? "/" : "");
  snprintf(text + n, sizeof(text) - n, "\ttrue");
  rt3_expect(&t, text, "Ok\ttrue");
  rt3_cstr_hash("boolean:true", want);
  for (int i = 0; i < 383; i++) {
    snprintf(text, sizeof(text), ":a:%s", want);
    rt3_cstr_hash(text, want);
  }
  rt3_expect(&t, "%H\tk:", want);
  rt2_close(&t);
}

/* --- O4: the reference's query tests (tests/query.rs) --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_query_reference_cases(void) {
  rt2_t t;
  rt2_open(&t);
  /* query.rs:24-49: missing and null first, then false, true, numbers, strings and objects; ties by key. */
  static const char mixed[] =
    "W\tp:/\t{\"obj2\":{\"v\":{\"z\":1}},\"obj1\":{\"v\":{\"a\":1}},\"str_b\":{\"v\":\"b\"},\"str_a\":{\"v\":\"a\"},"
    "\"num_10\":{\"v\":10},\"num_neg\":{\"v\":-1.5},\"num_2\":{\"v\":2},\"true\":{\"v\":true},\"false\":{\"v\":false},"
    "\"none\":{\"other\":1},\"leaf\":5}";
  CHECK(strncmp(rt3_run(&t, mixed), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tcp:v\t-\t-\t-\t-\t-",
                  "[\"leaf\",\"none\",\"false\",\"true\",\"num_neg\",\"num_2\",\"num_10\",\"str_a\",\"str_b\","
                  "\"obj1\",\"obj2\"]");
  /* :136-147: a null bound selects the children without the value. */
  rt3_expect_keys(&t, "p:/\tcp:v\te:null\t-\t-\t-\t-", "[\"leaf\",\"none\"]");
  /* The same order from a built path, and a path that never holds anything. */
  rt3_expect_keys(&t, "p:/\tck:v\t-\t-\t-\t-\tf3", "[\"leaf\",\"none\",\"false\"]");
  rt3_expect_keys(&t, "p:/\tck:.priority\t-\t-\t-\t-\tf3", "[\"false\",\"leaf\",\"none\"]");
  rt3_expect_keys(&t, "p:/\tck:v/.priority\t-\t-\t-\t-\tl2", "[\"str_b\",\"true\"]");

  /* :51-58 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"a\":\"x\",\"b\":3,\"c\":{\"n\":1},\"d\":false,\"e\":1}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\t-", "[\"d\",\"e\",\"b\",\"a\",\"c\"]");
  /* An order by the child itself (the empty path) is the order by value. */
  rt3_expect_keys(&t, "p:/\tck:\t-\t-\t-\t-\t-", "[\"d\",\"e\",\"b\",\"a\",\"c\"]");

  /* :60-67 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"b\":1,\"10\":1,\"a\":1,\"2\":1,\"-1\":1}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tk\t-\t-\t-\t-\t-", "[\"-1\",\"2\",\"10\",\"a\",\"b\"]");

  /* :69-82 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"s\":{\".value\":1,\".priority\":\"a\"},\"n2\":{\".value\":1,\".priority\":2},"
                            "\"n1\":{\".value\":1,\".priority\":1},\"none_b\":1,\"none_a\":1}"),
                "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tp\t-\t-\t-\t-\t-", "[\"none_a\",\"none_b\",\"n1\",\"n2\",\"s\"]");
  rt3_expect_keys(&t, "p:/\tp\ta:1\t-\tb:\"a\"\t-\t-", "[\"n1\",\"n2\"]");
  rt3_expect_keys(&t, "p:/\tp\te:null\t-\t-\t-\t-", "[\"none_a\",\"none_b\"]");
  rt3_expect_keys(&t, "p:/\tp\tx:null\t-\t-\t-\t-", "[\"n1\",\"n2\",\"s\"]");

  /* :84-108 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"a\":1,\"b\":2,\"c\":2,\"d\":3}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tv\ta:2\t-\t-\t-\t-", "[\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\tx:2\t-\t-\t-\t-", "[\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\ta:2\t-\t-", "[\"a\",\"b\",\"c\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\tb:2\t-\t-", "[\"a\"]");
  rt3_expect_keys(&t, "p:/\tv\te:2\t-\t-\t-\t-", "[\"b\",\"c\"]");
  /* A double bound equals the stored integers. */
  rt3_expect_keys(&t, "p:/\tv\te:D4000000000000000\t-\t-\t-\t-", "[\"b\",\"c\"]");
  rt3_expect_keys(&t, "p:/\tv\ta:2.5\t-\t-\t-\t-", "[\"d\"]");

  /* :110-134 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"a\":1,\"b\":2,\"c\":2,\"d\":2,\"e\":3}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tv\ta:2\t=c\t-\t-\t-", "[\"c\",\"d\",\"e\"]");
  rt3_expect_keys(&t, "p:/\tv\tx:2\t=c\t-\t-\t-", "[\"d\",\"e\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\ta:2\t=c\t-", "[\"a\",\"b\",\"c\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\tb:2\t=c\t-", "[\"a\",\"b\"]");
  rt3_expect_keys(&t, "p:/\tv\te:2\t=c\t-\t-\t-", "[\"c\"]");
  /* A key name no child has still splits the children of its value. */
  rt3_expect_keys(&t, "p:/\tv\ta:2\t=bb\t-\t-\t-", "[\"c\",\"d\",\"e\"]");
  rt3_expect_keys(&t, "p:/\tv\te:2\t=bb\t-\t-\t-", "[]");

  /* :149-165 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"1\":1,\"2\":1,\"10\":1,\"a\":1,\"b\":1}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tk\ta:\"2\"\t-\t-\t-\t-", "[\"2\",\"10\",\"a\",\"b\"]");
  rt3_expect_keys(&t, "p:/\tk\t-\t-\tb:\"a\"\t-\t-", "[\"1\",\"2\",\"10\"]");
  rt3_expect_keys(&t, "p:/\tk\tx:\"10\"\t-\t-\t-\t-", "[\"a\",\"b\"]");
  rt3_expect_keys(&t, "p:/\tk\t-\t-\ta:\"10\"\t-\t-", "[\"1\",\"2\",\"10\"]");
  rt3_expect_keys(&t, "p:/\tk\te:\"10\"\t-\t-\t-\t-", "[\"10\"]");

  /* :167-189 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"a\":1,\"b\":2,\"c\":3,\"d\":4}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf2", "[\"a\",\"b\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tl2", "[\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\ta:2\t-\t-\t-\tl1", "[\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf10", "[\"a\",\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf0", "[]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tl0", "[]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf4", "[\"a\",\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tl4", "[\"a\",\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf3", "[\"a\",\"b\",\"c\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tl3", "[\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\t-\t-\tf4294967295", "[\"a\",\"b\",\"c\",\"d\"]");
  rt3_expect_keys(&t, "p:/\tv\t-\t-\tb:4\t-\tl4294967295", "[\"a\",\"b\",\"c\"]");

  /* :191-202 */
  rt3_expect_keys(&t, "p:/a\tp\t-\t-\t-\t-\t-", "[]");
  rt3_expect_keys(&t, "p:/missing\tp\t-\t-\t-\t-\t-", "[]");

  /* :204-215 */
  rt3_expect(&t, "N", "ok");
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"x\":{\"m\":{\"n\":3}},\"y\":{\"m\":{\"n\":1}},\"z\":{\"m\":7}}"), "Ok\t", 3U) == 0);
  rt3_expect_keys(&t, "p:/\tcp:m/n\t-\t-\t-\t-\t-", "[\"z\",\"y\",\"x\"]");

  /* compare_children agrees with the order of a run, and is 0 on a child with itself. */
  rt3_expect(&t, "%X\tp:/\tcp:m/n\tz\ty", "-1");
  rt3_expect(&t, "%X\tp:/\tcp:m/n\tx\ty", "1");
  rt3_expect(&t, "%X\tp:/\tcp:m/n\tx\tx", "0");
  rt3_expect(&t, "%X\tp:/\tk\tz\ty", "1");
  rt3_expect(&t, "%X\tp:/\tk\tx\ty", "-1");
  rt3_expect(&t, "%X\tp:/\tk\ty\ty", "0");
  rt3_expect(&t, "%X\tp:/\tv\tx\tz", "-1");
  rt3_expect(&t, "%X\tp:/\tp\tz\tx", "1");
  rt3_expect(&t, "%X\tp:/\tp\tx\tmissing", "?");
  rt3_expect(&t, "%X\tp:/\tp\tmissing\tx", "?");
  rt2_close(&t);
}

/* --- O5: the bounds a query accepts --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_query_validation(void) {
  femu_rtdb_json_t one = rt3_int(1), null = rt3_null(), yes = rt3_bool(true), no = rt3_bool(false);
  femu_rtdb_json_t a = rt3_str("a"), array = rt3_container(FEMU_RTDB_JSON_ARRAY);
  femu_rtdb_json_t object = rt3_container(FEMU_RTDB_JSON_OBJECT);
  femu_rtdb_path_t v = rt3_path("v");
  static const uint8_t k[] = "k";
  femu_rtdb_query_t q;

  /* query.rs:217-239, refused: each on the start and on the end. */
  struct {
    femu_rtdb_order_t order;
    const femu_rtdb_json_t *value;
    const uint8_t *key;
  } bad[] = {
    {FEMU_RTDB_ORDER_KEY, &one, NULL},      {FEMU_RTDB_ORDER_KEY, &a, k},            {FEMU_RTDB_ORDER_KEY, &null, NULL},
    {FEMU_RTDB_ORDER_KEY, &yes, NULL},      {FEMU_RTDB_ORDER_KEY, &array, NULL},     {FEMU_RTDB_ORDER_KEY, &object, NULL},
    {FEMU_RTDB_ORDER_PRIORITY, &yes, NULL}, {FEMU_RTDB_ORDER_PRIORITY, &no, k},      {FEMU_RTDB_ORDER_PRIORITY, &array, NULL},
    {FEMU_RTDB_ORDER_PRIORITY, &object, k}, {FEMU_RTDB_ORDER_VALUE, &object, NULL},  {FEMU_RTDB_ORDER_VALUE, &array, NULL},
    {FEMU_RTDB_ORDER_VALUE, &array, k},     {FEMU_RTDB_ORDER_CHILD, &object, NULL},  {FEMU_RTDB_ORDER_CHILD, &array, k},
  };
  for (size_t i = 0U; i < RT2_COUNT(bad); i++) {
    size_t key_len = bad[i].key != NULL ? 1U : 0U;
    void (*const setters[])(femu_rtdb_query_t *, const femu_rtdb_json_t *, const uint8_t *, size_t) = {
      femu_rtdb_query_start_at, femu_rtdb_query_start_after, femu_rtdb_query_end_at, femu_rtdb_query_end_before,
      femu_rtdb_query_equal_to};
    for (size_t s = 0U; s < RT2_COUNT(setters); s++) {
      femu_rtdb_query_init(&q, bad[i].order, &v);
      setters[s](&q, bad[i].value, bad[i].key, key_len);
      CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_ERR_INVALID_QUERY);
      /* A good bound on the other side does not hide it. */
      femu_rtdb_query_init(&q, bad[i].order, &v);
      if (s < 2U) {
        setters[s](&q, bad[i].value, bad[i].key, key_len);
        femu_rtdb_query_end_at(&q, &a, NULL, 0U);
      } else {
        femu_rtdb_query_start_at(&q, &a, NULL, 0U);
        setters[s](&q, bad[i].value, bad[i].key, key_len);
      }
      CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_ERR_INVALID_QUERY);
    }
  }
  /* Accepted. */
  struct {
    femu_rtdb_order_t order;
    const femu_rtdb_json_t *value;
    const uint8_t *key;
  } good[] = {
    {FEMU_RTDB_ORDER_KEY, &a, NULL},       {FEMU_RTDB_ORDER_PRIORITY, &null, NULL}, {FEMU_RTDB_ORDER_PRIORITY, &one, k},
    {FEMU_RTDB_ORDER_PRIORITY, &a, k},     {FEMU_RTDB_ORDER_VALUE, &no, k},         {FEMU_RTDB_ORDER_VALUE, &null, NULL},
    {FEMU_RTDB_ORDER_VALUE, &one, NULL},   {FEMU_RTDB_ORDER_VALUE, &a, k},          {FEMU_RTDB_ORDER_CHILD, &yes, k},
    {FEMU_RTDB_ORDER_CHILD, &null, k},     {FEMU_RTDB_ORDER_CHILD, &one, NULL},     {FEMU_RTDB_ORDER_CHILD, &a, NULL},
  };
  for (size_t i = 0U; i < RT2_COUNT(good); i++) {
    femu_rtdb_query_init(&q, good[i].order, &v);
    CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_OK);
    femu_rtdb_query_start_at(&q, good[i].value, good[i].key, good[i].key != NULL ? 1U : 0U);
    CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_OK);
    femu_rtdb_query_end_before(&q, good[i].value, good[i].key, good[i].key != NULL ? 1U : 0U);
    femu_rtdb_query_limit_to_last(&q, UINT32_MAX);
    CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_OK);
  }
  /* A later bound replaces the earlier one on its side, the refused one included. */
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_at(&q, &array, NULL, 0U);
  femu_rtdb_query_start_after(&q, &one, NULL, 0U);
  CHECK(femu_rtdb_query_validate(&q) == FEMU_RTDB_OK && !q.start.inclusive && q.start.key_kind == FEMU_RTDB_BOUND_KEY_MAX);
  femu_rtdb_query_start_at(&q, &one, k, 1U);
  CHECK(q.start.inclusive && q.start.key_kind == FEMU_RTDB_BOUND_KEY_NAME && q.start.key_len == 1U && !q.end.present);
  femu_rtdb_query_end_before(&q, &one, NULL, 5U);
  CHECK(!q.end.inclusive && q.end.key_kind == FEMU_RTDB_BOUND_KEY_MIN && q.end.key_len == 0U);
  femu_rtdb_query_end_at(&q, &one, NULL, 0U);
  CHECK(q.end.inclusive && q.end.key_kind == FEMU_RTDB_BOUND_KEY_MAX);
  femu_rtdb_query_limit_to_first(&q, 3U);
  CHECK(q.limit_kind == FEMU_RTDB_LIMIT_FIRST && q.limit == 3U);
  femu_rtdb_query_limit_to_last(&q, 4U);
  CHECK(q.limit_kind == FEMU_RTDB_LIMIT_LAST && q.limit == 4U);
  /* The child path is kept only for the order by child. */
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, &v);
  CHECK(femu_rtdb_path_is_root(&q.child) && q.limit_kind == FEMU_RTDB_LIMIT_NONE && !q.start.present && !q.end.present);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_CHILD, &v);
  CHECK(femu_rtdb_path_equal(&q.child, &v));
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_CHILD, NULL);
  CHECK(femu_rtdb_path_is_root(&q.child));

  /* Strings are bytes with a length: a NUL or a control character inside a bound value does not end it. */
  rt2_t t;
  char got[512];
  rt2_open(&t);
  CHECK(strncmp(rt3_run(&t, "W\tp:/s\t{\"w\":\"a\",\"x\":\"a\\x00b\",\"y\":\"a\\x00c\",\"z\":\"a\\x01\",\"zz\":\"b\"}"),
                "Ok\t", 3U) == 0);
  femu_rtdb_json_t with_nul = rt3_text("a\0b", 3U), with_control = rt3_text("a\x01", 2U);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_at(&q, &with_nul, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/s", got, sizeof(got));
  CHECK(strcmp(got, "x,y,z,zz") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_equal_to(&q, &with_nul, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/s", got, sizeof(got));
  CHECK(strcmp(got, "x") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_end_before(&q, &with_control, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/s", got, sizeof(got));
  CHECK(strcmp(got, "w,x,y") == 0);
  /* A key name with a NUL or a control character names no child and still splits the children by its bytes. */
  CHECK(strncmp(rt3_run(&t, "W\tp:/k\t{\"a\":1,\"b\":1,\"c\":1}"), "Ok\t", 3U) == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_at(&q, &one, (const uint8_t *)"b\0", 2U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "c") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_end_at(&q, &one, (const uint8_t *)"b\x1f", 2U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "a,b") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_equal_to(&q, &one, (const uint8_t *)"b\0", 2U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(got[0] == '\0');
  /* The same in key order, where the bound value is the key. */
  femu_rtdb_json_t key_with_nul = rt3_text("b\0", 2U), key_with_slash = rt3_str("a/b"), empty = rt3_str("");
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_start_at(&q, &key_with_nul, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "c") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_end_at(&q, &key_with_slash, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "a") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_start_after(&q, &empty, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "a,b,c") == 0);
  /* A long bound: 100000 bytes compare without a copy. */
  size_t long_len = 100000U;
  char *long_text = (char *)malloc(long_len);
  CHECK(long_text != NULL);
  memset(long_text, 'a', long_len);
  femu_rtdb_json_t long_bound = rt3_text(long_text, long_len);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_at(&q, &long_bound, (const uint8_t *)long_text, long_len);
  rt3_joined(&q, &t.script.tree, "/s", got, sizeof(got));
  CHECK(strcmp(got, "zz") == 0);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_end_before(&q, &long_bound, NULL, 0U);
  rt3_joined(&q, &t.script.tree, "/s", got, sizeof(got));
  CHECK(got[0] == '\0');
  free(long_text);

  /* A limit of any size: nothing is reserved for it, and it keeps what the range holds. */
  femu_rtdb_query_debug_fail_at(0U);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_limit_to_first(&q, UINT32_MAX);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "a,b,c") == 0);
  CHECK(femu_rtdb_query_debug_max_held() == 3U && femu_rtdb_query_debug_steps() == 5U);
  femu_rtdb_query_limit_to_last(&q, UINT32_MAX);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(strcmp(got, "a,b,c") == 0);
  femu_rtdb_query_limit_to_last(&q, 0U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/k", got, sizeof(got));
  CHECK(got[0] == '\0' && femu_rtdb_query_debug_steps() == 0U);

  /* femu_rtdb_query_index and femu_rtdb_query_in_range, the pieces of a run. */
  femu_rtdb_index_t index;
  femu_rtdb_path_t s = rt3_path("/s"), root = rt3_path("/");
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_after(&q, &a, NULL, 0U);
  CHECK(femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"w", 1U, &index));
  CHECK(index.kind == FEMU_RTDB_INDEX_STRING && index.text_len == 1U && index.text[0] == 'a');
  CHECK(!femu_rtdb_query_in_range(&q, (const uint8_t *)"w", 1U, &index));
  CHECK(femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"x", 1U, &index) && index.text_len == 3U);
  CHECK(femu_rtdb_query_in_range(&q, (const uint8_t *)"x", 1U, &index));
  CHECK(!femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"nope", 4U, &index));
  CHECK(index.kind == FEMU_RTDB_INDEX_ABSENT);
  CHECK(!femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"", 0U, &index));
  CHECK(!femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"a/b", 3U, &index));
  CHECK(femu_rtdb_query_index(&q, &t.script.tree, &root, (const uint8_t *)"s", 1U, &index));
  CHECK(index.kind == FEMU_RTDB_INDEX_CHILDREN);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  CHECK(femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"w", 1U, &index));
  CHECK(index.kind == FEMU_RTDB_INDEX_ABSENT);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_PRIORITY, NULL);
  CHECK(femu_rtdb_query_index(&q, &t.script.tree, &s, (const uint8_t *)"w", 1U, &index));
  CHECK(index.kind == FEMU_RTDB_INDEX_ABSENT);
  rt2_close(&t);
}

/* --- O9: the bounded selection against the full sort (query.rs:428-592) --- */

static void rt3_key_limit_early_stop(void) {
  rt2_t t;
  rt2_open(&t);
  CHECK(strncmp(rt3_run(&t, "W\tp:/\t{\"a\":5,\"b\":4,\"c\":3,\"d\":2,\"e\":1}"), "Ok\t", 3U) == 0);
  FILE *rows = fopen("verification/pict/rtdb-key-limit-early-stop.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL);
  femu_rtdb_path_t root = rt3_path("/");
  size_t count = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char order[16], range[16], limit[16];
    CHECK(sscanf(line, "%15s %15s %15s", order, range, limit) == 3);
    bool by_key = strcmp(order, "key") == 0;
    bool interior = strcmp(range, "interior") == 0, excluded = strcmp(range, "excluded") == 0;
    bool empty = strcmp(range, "empty") == 0;
    bool first = strcmp(limit, "firstone") == 0, zero = strcmp(limit, "firstzero") == 0;
    bool wide = strcmp(limit, "firstwide") == 0, last = strcmp(limit, "lastone") == 0;
    CHECK(by_key || strcmp(order, "value") == 0);
    CHECK(interior || excluded || empty || strcmp(range, "all") == 0);
    CHECK(first || zero || wide || last || strcmp(limit, "none") == 0);
    femu_rtdb_query_t query;
    femu_rtdb_query_init(&query, by_key ? FEMU_RTDB_ORDER_KEY : FEMU_RTDB_ORDER_VALUE, NULL);
    femu_rtdb_json_t start = {.kind = FEMU_RTDB_JSON_STRING, .text = (const uint8_t *)"b", .text_len = 1U};
    femu_rtdb_json_t end = {.kind = FEMU_RTDB_JSON_STRING, .text = (const uint8_t *)"d", .text_len = 1U};
    if (empty) end.text = (const uint8_t *)"a";
    if (!by_key) {
      start.kind = end.kind = FEMU_RTDB_JSON_NUMBER;
      start.number = femu_rtdb_number_int(2);
      end.number = femu_rtdb_number_int(empty ? 1 : 4);
    }
    if (excluded) {
      femu_rtdb_query_start_after(&query, &start, NULL, 0U);
      femu_rtdb_query_end_before(&query, &end, NULL, 0U);
    } else if (interior || empty) {
      femu_rtdb_query_start_at(&query, &start, NULL, 0U);
      femu_rtdb_query_end_at(&query, &end, NULL, 0U);
    }
    femu_rtdb_query_result_t full, result;
    CHECK(femu_rtdb_query_run(&query, &t.script.tree, &root, &full) == FEMU_RTDB_OK);
    CHECK(full.count == (empty ? 0U : excluded ? 1U : interior ? 3U : 5U));
    if (first || zero || wide) femu_rtdb_query_limit_to_first(&query, zero ? 0U : wide ? UINT32_MAX : 1U);
    if (last) femu_rtdb_query_limit_to_last(&query, 1U);
    femu_rtdb_query_debug_fail_at(0U);
    CHECK(femu_rtdb_query_run(&query, &t.script.tree, &root, &result) == FEMU_RTDB_OK);
    size_t expected = zero ? 0U : (first || last) && full.count != 0U ? 1U : full.count;
    CHECK(result.count == expected);
    for (size_t i = 0U; i < expected; i++) {
      CHECK(femu_slice_eq(result.keys[i], full.keys[last ? full.count - 1U : i]));
    }
    size_t visited = zero ? 0U : by_key && first && !empty ? excluded ? 3U : interior ? 2U : 1U : 5U;
    CHECK(femu_rtdb_query_debug_visited() == visited);
    size_t allocations = femu_rtdb_query_debug_steps();
    femu_rtdb_query_result_destroy(&result);
    femu_rtdb_query_result_destroy(&full);
    if (by_key && first && !empty) {
      CHECK(allocations == 3U);
      for (size_t at = 1U; at <= allocations; at++) {
        femu_rtdb_query_debug_fail_at(at);
        CHECK(femu_rtdb_query_run(&query, &t.script.tree, &root, &result) == FEMU_RTDB_ERR_OOM);
        CHECK(result.count == 0U && result.keys == NULL);
      }
      femu_rtdb_query_debug_fail_at(0U);
    }
    count++;
  }
  CHECK(fclose(rows) == 0 && count >= 20U);
  femu_rtdb_query_t query;
  femu_rtdb_query_result_t result;
  femu_rtdb_path_t missing = rt3_path("/missing");
  femu_rtdb_query_init(&query, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_limit_to_first(&query, 1U);
  femu_rtdb_query_debug_fail_at(1U);
  CHECK(femu_rtdb_query_run(&query, &t.script.tree, &missing, &result) == FEMU_RTDB_OK);
  CHECK(result.count == 0U && result.keys == NULL && femu_rtdb_query_debug_steps() == 0U &&
        femu_rtdb_query_debug_visited() == 0U);
  femu_rtdb_query_debug_fail_at(0U);
  rt2_close(&t);
}

static FEMU_TEST_NOINLINE void test_rtdb_3_top_k_matches_full_sort(void) {
  rt3_key_limit_early_stop();
  static const char *const key_sets[3][8] = {
    {"-2147483648", "-1", "-0", "0", "00", "01", "1", "2147483647"},
    {"a", "aa", "b", "c", "d", "e", "f", "z"},
    {"a", "\xc3\xa9", "\xe4\xb8\xad", "\xee\x80\x80", "\xef\xbf\xbf", "\xf0\x9f\x98\x80", "\xf0\x9f\x98\x81",
     "\xf0\x90\x80\x80"},
  };
  static const char *const priorities[] = {"", "-1", "0", "D3fe0000000000000", "\"\"", "\"\xf0\x9f\x98\x80\""};
  static const char *const values[] = {"false", "1", "\"\xf0\x9f\x98\x80\"", NULL};
  static const uint32_t limits[] = {0U, 1U, 7U, 8U, 9U, UINT32_MAX};
  femu_rtdb_path_t v = rt3_path("v"), root = rt3_path("/");
  for (size_t ks = 0U; ks < 3U; ks++) {
    for (size_t p = 0U; p < RT2_COUNT(priorities); p++) {
      rt2_t t;
      rt2_open(&t);
      for (size_t i = 0U; i < 8U; i++) {
        char line[256], priority[64];
        priority[0] = '\0';
        if (priorities[p][0] != '\0') snprintf(priority, sizeof(priority), ",\".priority\":%s", priorities[p]);
        if (values[i % 4U] != NULL) {
          snprintf(line, sizeof(line), "W\tk:%s\t{\".value\":%s%s}", key_sets[ks][i], values[i % 4U], priority);
        } else {
          snprintf(line, sizeof(line), "W\tk:%s\t{\"v\":true%s}", key_sets[ks][i], priority);
        }
        CHECK(strncmp(rt3_run(&t, line), "Ok\t", 3U) == 0);
      }
      for (int order = FEMU_RTDB_ORDER_PRIORITY; order <= FEMU_RTDB_ORDER_CHILD; order++) {
        femu_rtdb_query_t q;
        femu_rtdb_query_result_t full, limited;
        femu_rtdb_index_t index[8];
        femu_rtdb_query_init(&q, (femu_rtdb_order_t)order, &v);
        CHECK(femu_rtdb_query_run(&q, &t.script.tree, &root, &full) == FEMU_RTDB_OK && full.count == 8U);
        /* The run is sorted by compare_children, which is 0 only on a child with itself. */
        for (size_t i = 0U; i < 8U; i++) {
          CHECK(femu_rtdb_query_index(&q, &t.script.tree, &root, full.keys[i].ptr, full.keys[i].len, &index[i]));
        }
        for (size_t i = 0U; i < 8U; i++) {
          for (size_t j = 0U; j < 8U; j++) {
            int cmp = femu_rtdb_query_compare_children(&q, full.keys[i].ptr, full.keys[i].len, &index[i],
                                                       full.keys[j].ptr, full.keys[j].len, &index[j]);
            CHECK(cmp == (i < j ? -1 : (i > j ? 1 : 0)));
          }
        }
        for (size_t l = 0U; l < RT2_COUNT(limits); l++) {
          for (int last = 0; last <= 1; last++) {
            size_t want = limits[l] < 8U ? (size_t)limits[l] : 8U;
            size_t from = last != 0 ? 8U - want : 0U;
            if (last != 0) {
              femu_rtdb_query_limit_to_last(&q, limits[l]);
            } else {
              femu_rtdb_query_limit_to_first(&q, limits[l]);
            }
            femu_rtdb_query_debug_fail_at(0U);
            CHECK(femu_rtdb_query_run(&q, &t.script.tree, &root, &limited) == FEMU_RTDB_OK);
            CHECK(limited.count == want && femu_rtdb_query_debug_max_held() == want);
            for (size_t i = 0U; i < want; i++) {
              CHECK(limited.keys[i].len == full.keys[from + i].len &&
                    memcmp(limited.keys[i].ptr, full.keys[from + i].ptr, limited.keys[i].len) == 0);
            }
            femu_rtdb_query_result_destroy(&limited);
          }
        }
        femu_rtdb_query_result_destroy(&full);
      }
      rt2_close(&t);
    }
  }

  /* 1024 children: a limit of 7 holds 7 candidates at a time, whatever order they arrive in. */
  rt2_t t;
  char line[128], got[16384], want[256];
  femu_rtdb_query_t q;
  rt2_open(&t);
  for (int i = 0; i < 1024; i++) {
    /* The values run against the key order in one half and with it in the other. */
    snprintf(line, sizeof(line), "W\tp:/n/k%04d\t%d", i, i < 512 ? 511 - i : i);
    CHECK(strncmp(rt3_run(&t, line), "Ok\t", 3U) == 0);
  }
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_limit_to_first(&q, 7U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strcmp(got, "k0511,k0510,k0509,k0508,k0507,k0506,k0505") == 0);
  CHECK(femu_rtdb_query_debug_max_held() == 7U);
  femu_rtdb_query_limit_to_last(&q, 7U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strcmp(got, "k1017,k1018,k1019,k1020,k1021,k1022,k1023") == 0);
  CHECK(femu_rtdb_query_debug_max_held() == 7U);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_KEY, NULL);
  femu_rtdb_query_limit_to_last(&q, 3U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strcmp(got, "k1021,k1022,k1023") == 0 && femu_rtdb_query_debug_max_held() == 3U);
  femu_rtdb_query_limit_to_first(&q, 3U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strcmp(got, "k0000,k0001,k0002") == 0 && femu_rtdb_query_debug_max_held() == 3U);
  /* The largest limit is capped by the children there are. */
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_limit_to_first(&q, UINT32_MAX);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strlen(got) == 1024U * 6U - 1U && strncmp(got, "k0511,k0510,", 12U) == 0);
  CHECK(strcmp(got + strlen(got) - 11U, "k1022,k1023") == 0 && femu_rtdb_query_debug_max_held() == 1024U);
  /* A sparse range under the largest limit holds only what matches. */
  femu_rtdb_json_t five_hundred = rt3_int(500);
  femu_rtdb_query_equal_to(&q, &five_hundred, NULL, 0U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  CHECK(strcmp(got, "k0011") == 0 && femu_rtdb_query_debug_max_held() == 1U);
  /* A window inside a range: the last two of the values 100..199, and the first two. */
  femu_rtdb_json_t low = rt3_int(100), high = rt3_int(200);
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_VALUE, NULL);
  femu_rtdb_query_start_at(&q, &low, NULL, 0U);
  femu_rtdb_query_end_before(&q, &high, NULL, 0U);
  femu_rtdb_query_limit_to_last(&q, 2U);
  femu_rtdb_query_debug_fail_at(0U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  snprintf(want, sizeof(want), "k%04d,k%04d", 511 - 198, 511 - 199);
  CHECK(strcmp(got, want) == 0 && femu_rtdb_query_debug_max_held() == 2U);
  femu_rtdb_query_limit_to_first(&q, 2U);
  rt3_joined(&q, &t.script.tree, "/n", got, sizeof(got));
  snprintf(want, sizeof(want), "k%04d,k%04d", 511 - 100, 511 - 101);
  CHECK(strcmp(got, want) == 0);
  rt2_close(&t);
}

/* --- O10: memory running out --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_oom(void) {
  rt2_t t;
  char line[512], baseline[FEMU_RTDB_HASH_CAP], got[FEMU_RTDB_HASH_CAP];
  femu_rtdb_path_t root = rt3_path("/"), wide = rt3_path("/wide");
  rt2_open(&t);
  /* Twenty children (the list grows twice), a nested node, a string longer than the inline text. */
  for (int i = 0; i < 20; i++) {
    snprintf(line, sizeof(line), "W\tp:/wide/k%02d\t{\".value\":%d,\".priority\":%d}", i, i, 20 - i);
    CHECK(strncmp(rt3_run(&t, line), "Ok\t", 3U) == 0);
  }
  size_t n = (size_t)snprintf(line, sizeof(line), "W\tp:/deep/er/text\t\"");
  memset(line + n, 'x', 300U);
  strcpy(line + n + 300U, "\"");
  CHECK(strncmp(rt3_run(&t, line), "Ok\t", 3U) == 0);
  size_t nodes = femu_btree_debug_live_nodes(), kvs = femu_btree_debug_live_kvs();

  femu_rtdb_hash_debug_fail_at(0U);
  CHECK(femu_rtdb_node_hash(&t.script.tree, &root, baseline) == FEMU_RTDB_OK && strlen(baseline) == FEMU_RTDB_HASH_LEN);
  size_t steps = femu_rtdb_hash_debug_steps();
  CHECK(steps >= 20U);
  for (size_t at = 1U; at <= steps + 1U; at++) {
    memset(got, 'x', sizeof(got));
    femu_rtdb_hash_debug_fail_at(at);
    femu_rtdb_err_t err = femu_rtdb_node_hash(&t.script.tree, &root, got);
    if (at <= steps) {
      CHECK(err == FEMU_RTDB_ERR_OOM && got[0] == '\0');
      memset(got, 'x', sizeof(got));
      femu_rtdb_hash_debug_fail_at(at);
      CHECK(femu_rtdb_etag(&t.script.tree, &root, got) == FEMU_RTDB_ERR_OOM && got[0] == '\0');
    } else {
      CHECK(err == FEMU_RTDB_OK && strcmp(got, baseline) == 0);
    }
  }
  femu_rtdb_hash_debug_fail_at(0U);

  /* A long string leaf alone: one allocation. */
  femu_rtdb_path_t text = rt3_path("/deep/er/text");
  CHECK(femu_rtdb_node_hash(&t.script.tree, &text, baseline) == FEMU_RTDB_OK && femu_rtdb_hash_debug_steps() == 1U);
  femu_rtdb_hash_debug_fail_at(1U);
  memset(got, 'x', sizeof(got));
  CHECK(femu_rtdb_node_hash(&t.script.tree, &text, got) == FEMU_RTDB_ERR_OOM && got[0] == '\0');
  femu_rtdb_hash_debug_fail_at(0U);

  /* A query: every allocation of the run, then of the hash of its selection. */
  femu_rtdb_query_t q;
  femu_rtdb_query_result_t result;
  femu_rtdb_query_init(&q, FEMU_RTDB_ORDER_PRIORITY, NULL);
  femu_rtdb_query_debug_fail_at(0U);
  CHECK(femu_rtdb_query_run(&q, &t.script.tree, &wide, &result) == FEMU_RTDB_OK && result.count == 20U);
  steps = femu_rtdb_query_debug_steps();
  CHECK(steps == 20U + 3U + 1U);
  CHECK(result.keys[0].len == 3U && memcmp(result.keys[0].ptr, "k19", 3U) == 0);
  for (size_t at = 1U; at <= steps; at++) {
    femu_rtdb_query_result_t failed;
    femu_rtdb_query_debug_fail_at(at);
    CHECK(femu_rtdb_query_run(&q, &t.script.tree, &wide, &failed) == FEMU_RTDB_ERR_OOM);
    CHECK(failed.keys == NULL && failed.count == 0U);
  }
  femu_rtdb_query_debug_fail_at(0U);
  /* With a limit the heap replaces candidates: the allocation of a replacement fails too. */
  femu_rtdb_query_limit_to_first(&q, 2U);
  for (size_t at = 1U; at <= 64U; at++) {
    femu_rtdb_query_result_t limited;
    femu_rtdb_query_debug_fail_at(at);
    femu_rtdb_err_t err = femu_rtdb_query_run(&q, &t.script.tree, &wide, &limited);
    if (femu_rtdb_query_debug_steps() >= at) {
      CHECK(err == FEMU_RTDB_ERR_OOM && limited.keys == NULL && limited.count == 0U);
    } else {
      CHECK(err == FEMU_RTDB_OK && limited.count == 2U && at == 20U + 1U + 1U + 1U);
      CHECK(memcmp(limited.keys[0].ptr, "k19", 3U) == 0 && memcmp(limited.keys[1].ptr, "k18", 3U) == 0);
      femu_rtdb_query_result_destroy(&limited);
      break;
    }
  }
  femu_rtdb_query_debug_fail_at(0U);

  femu_rtdb_hash_debug_fail_at(0U);
  CHECK(femu_rtdb_children_hash(&t.script.tree, &wide, result.keys, result.count, baseline) == FEMU_RTDB_OK);
  CHECK(femu_rtdb_node_hash(&t.script.tree, &wide, got) == FEMU_RTDB_OK && strcmp(got, baseline) == 0);
  femu_rtdb_hash_debug_fail_at(0U);
  CHECK(femu_rtdb_children_hash(&t.script.tree, &wide, result.keys, result.count, got) == FEMU_RTDB_OK);
  steps = femu_rtdb_hash_debug_steps();
  CHECK(steps == 20U + 3U + 2U);
  for (size_t at = 1U; at <= steps; at++) {
    memset(got, 'x', sizeof(got));
    femu_rtdb_hash_debug_fail_at(at);
    CHECK(femu_rtdb_children_hash(&t.script.tree, &wide, result.keys, result.count, got) == FEMU_RTDB_ERR_OOM);
    CHECK(got[0] == '\0');
  }
  femu_rtdb_hash_debug_fail_at(0U);
  femu_rtdb_query_result_destroy(&result);

  /* Reads only: the tree is what it was. */
  CHECK(femu_btree_debug_live_nodes() == nodes && femu_btree_debug_live_kvs() == kvs);
  rt2_close(&t);
}

/* --- O6: test/data/rtdb/query-scripts.golden: a script line and the reference's answer per row --- */

static FEMU_TEST_NOINLINE void test_rtdb_3_golden_scripts(void) {
  FILE *fp = rt1_open_corpus("query-scripts.golden");
  static char line[1 << 16];
  size_t rows = 0U, queries = 0U;
  rt2_t t;
  rt2_open(&t);
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    char *want = strstr(line, " => ");
    CHECK(want != NULL);
    *want = '\0';
    rt3_expect(&t, line, want + 4);
    rows++;
    if (line[0] == '%') queries++;
  }
  fclose(fp);
  rt2_close(&t);
  CHECK(rows >= 1000U && queries >= 500U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- O12: boundaries the first mutation run left open --- */

/* The hash of a string leaf of `len` bytes handed over directly, and the allocations it took. */
static size_t rt3_leaf_text_steps(size_t len) {
  char got[FEMU_RTDB_HASH_CAP], want[FEMU_RTDB_HASH_CAP];
  uint8_t *text = (uint8_t *)malloc(len + 8U);
  CHECK(text != NULL);
  memcpy(text, "string:", 7U);
  for (size_t i = 0U; i < len; i++) text[7U + i] = (uint8_t)('A' + i % 23U);
  femu_rtdb_leaf_t leaf;
  memset(&leaf, 0, sizeof(leaf));
  leaf.kind = FEMU_RTDB_LEAF_STRING;
  leaf.text = text + 7U;
  leaf.text_len = len;
  rt3_text_hash(text, 7U + len, want);
  femu_rtdb_hash_debug_fail_at(0U);
  CHECK(femu_rtdb_leaf_hash(&leaf, NULL, got) == FEMU_RTDB_OK && strcmp(got, want) == 0);
  free(text);
  return femu_rtdb_hash_debug_steps();
}

static FEMU_TEST_NOINLINE void test_rtdb_3_mutation_boundaries(void) {
  /* The inline text holds 256 bytes: `string:` and 249 bytes fill it exactly without an allocation, one byte more
     takes one. */
  CHECK(rt3_leaf_text_steps(0U) == 0U);
  CHECK(rt3_leaf_text_steps(248U) == 0U);
  CHECK(rt3_leaf_text_steps(249U) == 0U);
  CHECK(rt3_leaf_text_steps(250U) == 1U);
  /* The grown text doubles until the bytes fit: 505 bytes fill 512 exactly, 506 need the next size (a text one
     byte short of its buffer is what ASan sees). */
  CHECK(rt3_leaf_text_steps(505U) == 1U);
  CHECK(rt3_leaf_text_steps(506U) == 1U);
  CHECK(rt3_leaf_text_steps(1017U) == 1U);
  CHECK(rt3_leaf_text_steps(1018U) == 1U);
}
