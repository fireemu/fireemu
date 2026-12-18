/* Realtime Database: running time on MiB-scale input. Each check times an entry point on an input of `n` bytes and on
   one of `4n` bytes of the same shape (the least of three runs each) and requires the larger to take less than ten
   times as long: a linear reading takes about four times as long, a quadratic one sixteen. A contract proved in PAL
   says nothing about running time (a proved Firestore path check was quadratic), so these stand beside the proofs.
   test/test_main.c includes this file; each suite is listed in FEMU_TEST_SUITES_RTDB_SCALE and in
   test/suites/115-rtdb-scale.suite. */

#include <time.h>

#include "femu_arena.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_limits.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_rest.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_ws.h"

#define FEMU_TEST_SUITES_RTDB_SCALE(X) \
  X(test_rtdb_scale_path)              \
  X(test_rtdb_scale_query)             \
  X(test_rtdb_scale_json)              \
  X(test_rtdb_scale_body)              \
  X(test_rtdb_scale_rules_file)        \
  X(test_rtdb_scale_regex)              \
  X(test_rtdb_scale_ws)

/* --- Helpers --- */

/* The largest input the checks build: 4 MiB (the 1 MiB shape and four times it). */
#define RS_SMALL ((size_t)1U << 20)

/* Bytes of the input being timed: a buffer of `cap` bytes and how many are written. */
typedef struct {
  uint8_t *bytes;
  size_t len;
  size_t cap;
} rs_text_t;

static void rs_text_init(rs_text_t *text, size_t cap) {
  text->bytes = (uint8_t *)malloc(cap + 64U);
  CHECK(text->bytes != NULL);
  text->len = 0U;
  text->cap = cap;
}

static void rs_put(rs_text_t *text, const char *piece) {
  size_t len = strlen(piece);
  CHECK(text->len + len <= text->cap + 64U);
  memcpy(text->bytes + text->len, piece, len);
  text->len += len;
}

/* Whether another `piece_len` bytes and a closing tail of `tail` bytes still fit in `n`. */
static bool rs_room(const rs_text_t *text, size_t n, size_t piece_len, size_t tail) {
  return text->len + piece_len + tail <= n;
}

/* CPU time of this process, not wall time: on a loaded machine the wall time of one size can grow many times over while
   the work does not, and the suite then failed at random. */
static double rs_now(void) {
  struct timespec at;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &at);
  return (double)at.tv_sec + (double)at.tv_nsec / 1e9;
}

/* A shape: builds its input of about `n` bytes into `text` (already sized), runs the entry point on it. */
typedef void (*rs_build_t)(rs_text_t *text, size_t n);
typedef void (*rs_run_t)(const rs_text_t *text);

/* The least time of three runs of `run` on the shape built at `n` bytes. */
static double rs_time(rs_build_t build, rs_run_t run, size_t n) {
  rs_text_t text;
  rs_text_init(&text, n);
  build(&text, n);
  double best = 1e9;
  for (int round = 0; round < 3; round++) {
    double start = rs_now();
    run(&text);
    double took = rs_now() - start;
    if (took < best) best = took;
  }
  free(text.bytes);
  return best;
}

/* Checks that `run` grows no faster than linearly from 1 MiB to 4 MiB of the shape (2 ms of slack for the timer and
   the allocator). Up to three rounds, keeping each size's least time, so a slow moment of the machine (other jobs, or
   ASan mapping fresh memory) does not fail the suite; a quadratic reading is slow in every round. */
static void rs_linear_from(const char *what, rs_build_t build, rs_run_t run, size_t n) {
  /* FEMU_SCALE_SHIFT=k divides the sizes by 2^k (to watch a quadratic reading without waiting on it). */
  const char *shift = getenv("FEMU_SCALE_SHIFT");
  if (shift != NULL) n >>= atoi(shift);
  double small = 0.0, large = 0.0;
  for (int attempt = 0; attempt < 3; attempt++) {
    double s = rs_time(build, run, n), l = rs_time(build, run, 4U * n);
    if (attempt == 0 || s < small) small = s;
    if (attempt == 0 || l < large) large = l;
    if (large < 10.0 * small + 0.002) break;
  }
  if (getenv("FEMU_SCALE_VERBOSE") != NULL) {
    printf("  %-40s %5zu KiB %8.2f ms  %5zu KiB %8.2f ms  ratio %5.2f\n", what, n >> 10, small * 1e3, (4U * n) >> 10,
           large * 1e3,
           small > 0.0 ? large / small : 0.0);
  }
  if (!(large < 10.0 * small + 0.002)) {
    fprintf(stderr, "%s: %zu KiB took %.3f s, %zu KiB %.3f s (more than linear)\n", what, n >> 10, small,
            (4U * n) >> 10, large);
  }
  CHECK(large < 10.0 * small + 0.002);
}

static void rs_linear(const char *what, rs_build_t build, rs_run_t run) {
  rs_linear_from(what, build, run, RS_SMALL);
}

/* --- Paths --- */

static void rs_build_path_segments(rs_text_t *text, size_t n) {
  while (rs_room(text, n, 2U, 0U)) rs_put(text, "/a");
}

static void rs_build_path_one_key(rs_text_t *text, size_t n) {
  rs_put(text, "/");
  while (rs_room(text, n, 1U, 0U)) rs_put(text, "k");
}

static void rs_build_path_slashes(rs_text_t *text, size_t n) {
  while (rs_room(text, n, 1U, 0U)) rs_put(text, "/");
}

static void rs_run_path(const rs_text_t *text) {
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  (void)femu_rtdb_path_parse(text->bytes, text->len, &limits, &path);
}

static void test_rtdb_scale_path(void) {
  rs_linear("path of one-byte segments", rs_build_path_segments, rs_run_path);
  rs_linear("path of one long key", rs_build_path_one_key, rs_run_path);
  rs_linear("path of slashes", rs_build_path_slashes, rs_run_path);
}

/* --- Query parameters --- */

/* A target of distinct names `?a0&a1&…`. The request head bounds a target (32 KiB), so this measures 7 KiB and 28 KiB. */
static void rs_build_query_names(rs_text_t *text, size_t n) {
  char piece[32];
  rs_put(text, "/a.json?");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%sa%zu", k == 0U ? "" : "&", k);
    if (!rs_room(text, n, (size_t)len, 0U)) break;
    rs_put(text, piece);
  }
}

/* A long-poll target `?seg0=0&ts0=1&d0=x&seg1=…`: each segment is looked up by name. */
static void rs_build_query_segments(rs_text_t *text, size_t n) {
  char piece[64];
  rs_put(text, "/.lp?");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%sseg%zu=%zu&ts%zu=1&d%zu=x", k == 0U ? "" : "&", k, k, k, k);
    if (!rs_room(text, n, (size_t)len, 0U)) break;
    rs_put(text, piece);
  }
}

static void rs_run_query(const rs_text_t *text) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_slice_t target = femu_slice_from_bytes(text->bytes, text->len), path;
  femu_rtdb_refusal_t refusal = {0};
  CHECK(femu_rtdb_check_ambiguity(target, 0U, &arena, &refusal));
  femu_rtdb_params_t params;
  CHECK(femu_rtdb_split_target(target, &arena, &path, &params));
  for (size_t k = 0U; k < params.count; k++) {
    char name[32];
    snprintf(name, sizeof name, "seg%zu", k);
    (void)femu_rtdb_param(&params, name, NULL);
  }
  femu_arena_destroy(&arena);
}

static void test_rtdb_scale_query(void) {
  rs_linear_from("query of distinct names", rs_build_query_names, rs_run_query, 7U * 1024U);
  rs_linear_from("long-poll query of segments", rs_build_query_segments, rs_run_query, 7U * 1024U);
}

/* --- JSON --- */

static void rs_build_json_object(rs_text_t *text, size_t n) {
  char piece[48];
  rs_put(text, "{");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%s\"k%zu\":%zu", k == 0U ? "" : ",", k, k);
    if (!rs_room(text, n, (size_t)len, 1U)) break;
    rs_put(text, piece);
  }
  rs_put(text, "}");
}

/* The keys of one object repeated over and over: the last value of each key stands. */
static void rs_build_json_repeated(rs_text_t *text, size_t n) {
  char piece[48];
  rs_put(text, "{");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%s\"k%zu\":%zu", k == 0U ? "" : ",", k % 64U, k);
    if (!rs_room(text, n, (size_t)len, 1U)) break;
    rs_put(text, piece);
  }
  rs_put(text, "}");
}

static void rs_build_json_array(rs_text_t *text, size_t n) {
  rs_put(text, "[0");
  while (rs_room(text, n, 2U, 1U)) rs_put(text, ",1");
  rs_put(text, "]");
}

static void rs_build_json_escapes(rs_text_t *text, size_t n) {
  rs_put(text, "\"");
  while (rs_room(text, n, 6U, 1U)) rs_put(text, "\\u00e9");
  rs_put(text, "\"");
}

static void rs_build_json_plain_string(rs_text_t *text, size_t n) {
  rs_put(text, "\"");
  while (rs_room(text, n, 1U, 1U)) rs_put(text, "x");
  rs_put(text, "\"");
}

static void rs_build_json_multiline(rs_text_t *text, size_t n) {
  char piece[48];
  rs_put(text, "{");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%s\n\"k%zu\" :\n %zu", k == 0U ? "" : ",", k, k);
    if (!rs_room(text, n, (size_t)len, 1U)) break;
    rs_put(text, piece);
  }
  rs_put(text, "}");
}

/* Objects nested as deep as the text allows: the reader refuses them past its depth, the time stays linear. */
static void rs_build_json_deep(rs_text_t *text, size_t n) {
  while (rs_room(text, n, 6U, 0U)) rs_put(text, "{\"a\":");
}

static void rs_run_json_with(const rs_text_t *text, bool record_keys) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_rtdb_json_read_opts_t opts;
  memset(&opts, 0, sizeof opts);
  opts.record_keys = record_keys;
  femu_rtdb_json_read_t out;
  (void)femu_rtdb_json_read(text->bytes, text->len, &opts, &arena, &out);
  femu_arena_destroy(&arena);
}

static void rs_run_json(const rs_text_t *text) {
  rs_run_json_with(text, false);
}

static void rs_run_json_keys(const rs_text_t *text) {
  rs_run_json_with(text, true);
}

static void test_rtdb_scale_json(void) {
  rs_linear("json object of many keys", rs_build_json_object, rs_run_json);
  rs_linear("json object, keys recorded", rs_build_json_object, rs_run_json_keys);
  rs_linear("json object of repeated keys", rs_build_json_repeated, rs_run_json);
  rs_linear("json multiline object, keys recorded", rs_build_json_multiline, rs_run_json_keys);
  rs_linear("json array", rs_build_json_array, rs_run_json);
  rs_linear("json string of escapes", rs_build_json_escapes, rs_run_json);
  rs_linear("json plain string", rs_build_json_plain_string, rs_run_json);
  rs_linear("json nested objects", rs_build_json_deep, rs_run_json);
}

/* --- Write bodies --- */

static void rs_run_body(const rs_text_t *text, femu_rtdb_body_method_t method, bool strict) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_rtdb_body_t out;
  (void)femu_rtdb_body_read(text->bytes, text->len, method, strict, &arena, &out);
  femu_arena_destroy(&arena);
}

static void rs_run_body_put(const rs_text_t *text) {
  rs_run_body(text, FEMU_RTDB_BODY_PUT, false);
}

static void rs_run_body_post(const rs_text_t *text) {
  rs_run_body(text, FEMU_RTDB_BODY_POST, true);
}

static void rs_run_body_patch(const rs_text_t *text) {
  rs_run_body(text, FEMU_RTDB_BODY_PATCH, true);
}

/* A PATCH body of paths: `"/a/b/c<k>": k`. */
static void rs_build_body_patch_paths(rs_text_t *text, size_t n) {
  char piece[64];
  rs_put(text, "{");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%s\"a/b/c%zu\":%zu", k == 0U ? "" : ",", k, k);
    if (!rs_room(text, n, (size_t)len, 1U)) break;
    rs_put(text, piece);
  }
  rs_put(text, "}");
}

static void test_rtdb_scale_body(void) {
  rs_linear("PUT body object", rs_build_json_object, rs_run_body_put);
  rs_linear("PUT body repeated keys", rs_build_json_repeated, rs_run_body_put);
  rs_linear("POST body object (strict)", rs_build_json_object, rs_run_body_post);
  rs_linear("POST body repeated keys (strict)", rs_build_json_repeated, rs_run_body_post);
  rs_linear("PATCH body of paths (strict)", rs_build_body_patch_paths, rs_run_body_patch);
  rs_linear("PUT body string of escapes", rs_build_json_escapes, rs_run_body_put);
  rs_linear("PUT body multiline", rs_build_json_multiline, rs_run_body_put);
}

/* --- Rules files --- */

static void rs_run_rules(const rs_text_t *text) {
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text->bytes, text->len);
  CHECK(rules != NULL);
  femu_rtdb_rules_free(rules);
}

/* Many children of the root, each with a read rule. */
static void rs_build_rules_children(rs_text_t *text, size_t n) {
  char piece[64];
  rs_put(text, "{\"rules\":{");
  for (size_t k = 0U;; k++) {
    int len = snprintf(piece, sizeof piece, "%s\n\"c%zu\":{\".read\":\"auth != null\"}", k == 0U ? "" : ",", k);
    if (!rs_room(text, n, (size_t)len, 2U)) break;
    rs_put(text, piece);
  }
  rs_put(text, "}}");
}

/* One long rule: `true || true || ...`. */
static void rs_build_rules_long_expression(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\".read\":\"true");
  while (rs_room(text, n, 9U, 4U)) rs_put(text, " || true");
  rs_put(text, "\"}}");
}

/* One rule comparing with a long string literal. */
static void rs_build_rules_long_literal(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\".read\":\"auth.uid == 'x");
  while (rs_room(text, n, 1U, 5U)) rs_put(text, "x");
  rs_put(text, "'\"}}");
}

/* A file that is mostly comments. */
static void rs_build_rules_comments(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\".read\":true\n");
  while (rs_room(text, n, 14U, 2U)) rs_put(text, "// a comment\n");
  rs_put(text, "}}");
}

/* A file whose string escapes span the file (`\n` in a key). */
static void rs_build_rules_escaped_key(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\"");
  while (rs_room(text, n, 2U, 20U)) rs_put(text, "\\n");
  rs_put(text, "\":{\".read\":true}}}");
}

/* A syntax error at the very end of a large file: the place of the error is found once. */
static void rs_build_rules_late_error(rs_text_t *text, size_t n) {
  rs_build_rules_children(text, n - 8U);
  rs_put(text, " ,,");
}

/* A long regular expression literal in a rule. */
static void rs_build_rules_long_regex(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\".validate\":\"newData.val().matches(/^a");
  while (rs_room(text, n, 1U, 8U)) rs_put(text, "a");
  rs_put(text, "$/)\"}}");
}

/* A regular expression literal of a long run of letters and then many two-letter groups: `/aaaa…(bc)(bc)…/`. */
static void rs_build_rules_regex_groups(rs_text_t *text, size_t n) {
  rs_put(text, "{\"rules\":{\".validate\":\"newData.val().matches(/");
  size_t half = n / 2U;
  while (rs_room(text, half, 1U, 0U)) rs_put(text, "a");
  while (rs_room(text, n, 4U, 6U)) rs_put(text, "(bc)");
  rs_put(text, "/)\"}}");
}

static void test_rtdb_scale_rules_file(void) {
  rs_linear("rules file of many children", rs_build_rules_children, rs_run_rules);
  rs_linear("rules file of one long expression", rs_build_rules_long_expression, rs_run_rules);
  rs_linear("rules file of one long literal", rs_build_rules_long_literal, rs_run_rules);
  rs_linear("rules file of comments", rs_build_rules_comments, rs_run_rules);
  rs_linear("rules file of an escaped key", rs_build_rules_escaped_key, rs_run_rules);
  rs_linear("rules file with a late error", rs_build_rules_late_error, rs_run_rules);
  rs_linear("rules file of a long regex", rs_build_rules_long_regex, rs_run_rules);
  /* At 32 KiB: the copy of the whole pattern text at every group (quadratic) grew until a work guard stopped the
     regex at about 128 KiB, so from there on its time no longer grew (380 ms at 1 MiB and at 4 MiB) and only a size
     below the guard shows it (old code: 13 ms at 32 KiB, 241 ms at 128 KiB, ratio 18.6). */
  rs_linear_from("rules file of a regex of groups", rs_build_rules_regex_groups, rs_run_rules, (size_t)32U * 1024U);
}

/* --- Regular expressions --- */

/* The input is the subject (one byte a unit); the pattern is fixed per shape. */
static void rs_build_subject_a(rs_text_t *text, size_t n) {
  while (rs_room(text, n, 1U, 0U)) rs_put(text, "a");
}

static void rs_match(const char *pattern, const rs_text_t *subject) {
  size_t plen = strlen(pattern);
  uint32_t units[64];
  CHECK(plen <= 64U);
  for (size_t k = 0U; k < plen; k++) units[k] = (uint8_t)pattern[k];
  uint16_t *word = (uint16_t *)malloc((subject->len + 1U) * sizeof(uint16_t));
  CHECK(word != NULL);
  for (size_t k = 0U; k < subject->len; k++) word[k] = subject->bytes[k];
  bool result = false;
  uint64_t work = 0U;
  (void)femu_rtdb_rules_regex_match(units, plen, false, true, word, subject->len, &result, &work);
  free(word);
}

static void rs_run_regex_unanchored(const rs_text_t *subject) {
  rs_match("ab", subject);
}

static void rs_run_regex_anchored(const rs_text_t *subject) {
  rs_match("^a*$", subject);
}

static void rs_run_regex_star_end(const rs_text_t *subject) {
  rs_match("a*b", subject);
}

static void rs_run_regex_ignore_case(const rs_text_t *subject) {
  size_t plen = 3U;
  uint32_t units[3] = {'a', '+', 'b'};
  uint16_t *word = (uint16_t *)malloc((subject->len + 1U) * sizeof(uint16_t));
  CHECK(word != NULL);
  for (size_t k = 0U; k < subject->len; k++) word[k] = subject->bytes[k];
  bool result = false;
  uint64_t work = 0U;
  (void)femu_rtdb_rules_regex_match(units, plen, true, true, word, subject->len, &result, &work);
  free(word);
}

static void test_rtdb_scale_regex(void) {
  rs_linear("regex /ab/ over a's", rs_build_subject_a, rs_run_regex_unanchored);
  rs_linear("regex /^a*$/ over a's", rs_build_subject_a, rs_run_regex_anchored);
  rs_linear("regex /a*b/ over a's", rs_build_subject_a, rs_run_regex_star_end);
  rs_linear("regex /a+b/i over a's", rs_build_subject_a, rs_run_regex_ignore_case);
}

/* --- WebSocket listeners and onDisconnect --- */

/* The frames a connection sends, counted and dropped. */
static bool rs_ws_drop(void *ctx, femu_slice_t frame) {
  *(size_t *)ctx += frame.len;
  return true;
}

/* The input is an object of children `{"k0":0,...}`; the shapes put it below /a and act on it. */
static femu_rtdb_ws_t *rs_ws_open(femu_rtdb_db_t *db, size_t *sent) {
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-test"), femu_slice_from_cstr("localhost"), 42,
                                         rs_ws_drop, sent);
  CHECK(ws != NULL);
  return ws;
}

static void rs_ws_frame(femu_rtdb_ws_t *ws, const char *action, const uint8_t *body, size_t body_len) {
  static const char head[] = "{\"t\":\"d\",\"d\":{\"r\":1,\"a\":\"";
  size_t action_len = strlen(action);
  size_t cap = sizeof head + action_len + body_len + 16U;
  char *frame = (char *)malloc(cap);
  CHECK(frame != NULL);
  size_t len = (size_t)snprintf(frame, cap, "%s%s\",\"b\":", head, action);
  memcpy(frame + len, body, body_len);
  len += body_len;
  memcpy(frame + len, "}}", 2U);
  len += 2U;
  CHECK(femu_rtdb_ws_receive(ws, femu_slice_from_bytes((uint8_t *)frame, len), 1000, NULL) == 0);
  free(frame);
}

/* A windowed listener on /a (ordered by key, a limit above the count) and one more child written below it. */
static void rs_run_ws_window_write(const rs_text_t *text) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_send(db, false, "PUT", "/a.json?ns=demo-test", strlen("/a.json?ns=demo-test"), NULL,
                 (const char *)text->bytes, text->len) == 200U);
  size_t sent = 0U;
  femu_rtdb_ws_t *ws = rs_ws_open(db, &sent);
  static const char listen[] = "{\"p\":\"a\",\"t\":2,\"h\":\"\",\"q\":{\"i\":\".key\",\"l\":100000000,\"vf\":\"l\"}}";
  rs_ws_frame(ws, "q", (const uint8_t *)listen, sizeof listen - 1U);
  CHECK(rt5_do(db, "PUT", "/a/k0.json?ns=demo-test", NULL, "\"changed\"") == 200U);
  CHECK(rt5_do(db, "PUT", "/a/zz.json?ns=demo-test", NULL, "1") == 200U);
  femu_rtdb_ws_disconnect(ws, 2000, NULL);
  rt5_end(db);
}

/* The same listener and the children written again by one PATCH of /a. */
static void rs_run_ws_window_patch(const rs_text_t *text) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  size_t sent = 0U;
  femu_rtdb_ws_t *ws = rs_ws_open(db, &sent);
  static const char listen[] = "{\"p\":\"a\",\"t\":2,\"h\":\"\",\"q\":{\"i\":\".key\",\"l\":100000000,\"vf\":\"l\"}}";
  rs_ws_frame(ws, "q", (const uint8_t *)listen, sizeof listen - 1U);
  CHECK(rt5_send(db, false, "PATCH", "/a.json?ns=demo-test", strlen("/a.json?ns=demo-test"), NULL,
                 (const char *)text->bytes, text->len) == 200U);
  CHECK(rt5_send(db, false, "PATCH", "/a.json?ns=demo-test", strlen("/a.json?ns=demo-test"), NULL,
                 (const char *)text->bytes, text->len) == 200U);
  femu_rtdb_ws_disconnect(ws, 2000, NULL);
  rt5_end(db);
}

/* One onDisconnect merge (`om`) of every child, then the connection closes and it runs. */
static void rs_run_ws_on_disconnect_merge(const rs_text_t *text) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  size_t sent = 0U;
  femu_rtdb_ws_t *ws = rs_ws_open(db, &sent);
  size_t cap = text->len + 32U;
  uint8_t *body = (uint8_t *)malloc(cap);
  CHECK(body != NULL);
  size_t len = (size_t)snprintf((char *)body, cap, "{\"p\":\"a\",\"d\":");
  memcpy(body + len, text->bytes, text->len);
  len += text->len;
  body[len++] = '}';
  rs_ws_frame(ws, "om", body, len);
  free(body);
  femu_rtdb_ws_disconnect(ws, 2000, NULL);
  rt5_end(db);
}

/* One onDisconnect set (`o`) per child, each its own message, then the connection closes. */
static void rs_run_ws_on_disconnect_many(const rs_text_t *text) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  size_t sent = 0U;
  femu_rtdb_ws_t *ws = rs_ws_open(db, &sent);
  size_t children = text->len / 10U;
  for (size_t k = 0U; k < children; k++) {
    char body[64];
    int len = snprintf(body, sizeof body, "{\"p\":\"a/k%zu\",\"d\":%zu}", k, k);
    rs_ws_frame(ws, "o", (const uint8_t *)body, (size_t)len);
  }
  femu_rtdb_ws_disconnect(ws, 2000, NULL);
  rt5_end(db);
}

static void test_rtdb_scale_ws(void) {
  size_t n = (size_t)1U << 18;
  rs_linear_from("ws windowed listener, one write", rs_build_json_object, rs_run_ws_window_write, n);
  rs_linear_from("ws windowed listener, one PATCH", rs_build_json_object, rs_run_ws_window_patch, n);
  rs_linear_from("ws onDisconnect merge of children", rs_build_json_object, rs_run_ws_on_disconnect_merge, n);
  rs_linear_from("ws onDisconnect set per child", rs_build_json_object, rs_run_ws_on_disconnect_many, n / 16U);
}
