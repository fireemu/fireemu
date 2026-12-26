/* Coverage suites for native/rtdb/femu_rtdb_ws.inc (including
 * native/rtdb/femu_rtdb_ws_pending.inc) and native/functions/femu_eventarc.c.
 *
 * Included by test/test_main.c and registered via
 * FEMU_TEST_SUITES_COV_RTDB_WS_EA(X).
 */

#include "femu_eventarc.h"
#include "femu_rtdb_rest.h"
#include "femu_rtdb_ws.h"

/* --- Shared helpers (scoped with cov_rwe_ prefix) --- */

typedef struct {
  char text[65536];
  size_t len;
  size_t lengths[16];
  size_t count;
} cov_rwe_ws_log_t;

static bool cov_rwe_ws_capture(void *ctx, femu_slice_t frame) {
  cov_rwe_ws_log_t *log = (cov_rwe_ws_log_t *)ctx;
  if (log->count < 16U) log->lengths[log->count] = frame.len;
  log->count++;
  if (frame.len < sizeof(log->text) - log->len) {
    memcpy(log->text + log->len, frame.ptr, frame.len);
    log->len += frame.len;
    log->text[log->len] = '\0';
  }
  return true;
}

static void cov_rwe_ws_reset(cov_rwe_ws_log_t *log) {
  log->len = 0U;
  log->count = 0U;
  log->text[0] = '\0';
}

static int cov_rwe_ws_recv(femu_rtdb_ws_t *ws, const char *text, int64_t now,
                           const femu_rtdb_rest_observer_t *obs) {
  return femu_rtdb_ws_receive(ws, femu_slice_from_cstr(text), now, obs);
}

static void cov_rwe_ws_send_ok(femu_rtdb_ws_t *ws, cov_rwe_ws_log_t *log,
                               const char *action, const char *body,
                               const char *want, int64_t now,
                               const femu_rtdb_rest_observer_t *obs) {
  char msg[2048];
  int n = snprintf(msg, sizeof(msg),
                   "{\"t\":\"d\",\"d\":{\"a\":\"%s\",\"b\":%s}}",
                   action, body);
  CHECK(n > 0 && (size_t)n < sizeof(msg));
  cov_rwe_ws_reset(log);
  CHECK(cov_rwe_ws_recv(ws, msg, now, obs) == 0);
  if (want && !strstr(log->text, want)) {
    fprintf(stderr, "cov_rwe_ws(%s): expected '%s', got '%s'\n",
            action, want, log->text);
  }
  if (want) CHECK(strstr(log->text, want) != NULL);
}

static femu_rtdb_db_t *cov_rwe_db_create(bool strict, bool production_shapes) {
  femu_rtdb_rest_options_t opts;
  femu_rtdb_rest_options_init(&opts);
  opts.credentials_strict = strict;
  opts.core.production_shapes = production_shapes;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&opts, 11U);
  CHECK(db != NULL);
  return db;
}

static void cov_rwe_load_rules(femu_rtdb_db_t *db, const char *ns,
                               const char *rules_json) {
  char *detail = NULL;
  size_t detail_len = 0U;
  bool ok = femu_rtdb_db_load_rules(db, 0, femu_slice_from_cstr(ns),
                                    femu_slice_from_cstr(rules_json),
                                    &detail, &detail_len);
  free(detail);
  CHECK(ok);
}

static void cov_rwe_rest_get(femu_rtdb_db_t *db, const char *target,
                             const char *want_body) {
  femu_rtdb_request_t req = {0};
  req.method = femu_slice_from_cstr("GET");
  req.target = femu_slice_from_cstr(target);
  femu_rtdb_response_t resp = {0};
  femu_rtdb_rest_handle_observed(db, &req, 1000, false, NULL, &resp);
  CHECK(resp.status == 200U);
  if (want_body) {
    CHECK(resp.body.len == strlen(want_body) &&
          memcmp(resp.body.bytes, want_body, resp.body.len) == 0);
  }
  femu_rtdb_response_free(&resp);
}

static void cov_rwe_visit_count(void *ctx, femu_slice_t ns, uint64_t id,
                                size_t weight, bool removed) {
  (void)ns;
  (void)id;
  (void)removed;
  *(size_t *)ctx += weight;
}

typedef struct {
  size_t committed_sets;
  uint16_t admit_status;
} cov_rwe_obs_t;

static void cov_rwe_on_set(void *ctx, femu_slice_t ns,
                           const femu_rtdb_path_t *path,
                           const femu_rtdb_tree_t *before,
                           const femu_rtdb_tree_t *after, bool push) {
  (void)ns;
  (void)path;
  (void)before;
  (void)after;
  (void)push;
  ((cov_rwe_obs_t *)ctx)->committed_sets++;
}

static uint16_t cov_rwe_on_admit(void *ctx, femu_slice_t ns,
                                 const femu_rtdb_path_t *base,
                                 const femu_rtdb_tree_t *before,
                                 const femu_rtdb_tree_t *after,
                                 femu_rtdb_access_t access,
                                 const femu_rtdb_json_t *auth) {
  (void)ns;
  (void)base;
  (void)before;
  (void)after;
  (void)access;
  (void)auth;
  return ((cov_rwe_obs_t *)ctx)->admit_status;
}

static void cov_rwe_assert_eq(const char *got, const char *want) {
  if (!got || strcmp(got, want) != 0) {
    fprintf(stderr, "cov_rwe_assert_eq: got='%s' want='%s'\n",
            got ? got : "(null)", want);
    CHECK(0);
  }
}

static femu_rtdb_token_result_t cov_rwe_jwt_verifier(
    void *ctx, femu_slice_t token, femu_slice_t ns, int64_t now,
    femu_arena_t *arena, femu_slice_t *claims) {
  (void)ns;
  (void)now;
  (void)arena;
  size_t *calls = (size_t *)ctx;
  (*calls)++;
  if (token.len == 5U && memcmp(token.ptr, "valid", 5U) == 0) {
    *claims = femu_slice_from_cstr("{\"sub\":\"alice\",\"iat\":1700000000}");
    return FEMU_RTDB_TOKEN_VALID;
  }
  return FEMU_RTDB_TOKEN_INVALID;
}

/* --- Suite 1: WS queries, bounds, windows, cancel, and listener ordering --- */

static FEMU_TEST_NOINLINE void test_cov_rtdb_ws_ea_queries_and_windows(void) {
  femu_rtdb_db_t *db = cov_rwe_db_create(false, false);
  femu_slice_t ns = femu_slice_from_cstr("demo-ws");
  femu_slice_t host = femu_slice_from_cstr("localhost");
  cov_rwe_ws_log_t log = {0};

  CHECK(femu_rtdb_ws_namespace(NULL).len == 0U);
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, ns, host, 100, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);
  CHECK(!femu_rtdb_ws_failed(ws));
  femu_slice_t got_ns = femu_rtdb_ws_namespace(ws);
  CHECK(got_ns.len == ns.len && memcmp(got_ns.ptr, ns.ptr, ns.len) == 0);

  /* Invalid child index path in query. */
  cov_rwe_ws_send_ok(ws, &log, "g",
                     "{\"p\":\"items\",\"q\":{\"i\":\"bad$key\"}}",
                     "Invalid query index", 101, NULL);

  /* GET with unindexed filtered query returns no_index. */
  cov_rwe_load_rules(db, "demo-ws",
                     "{\"rules\":{\"items\":{\".read\":true,\".write\":true,"
                     "\"$id\":{\".read\":true,\".write\":true}},"
                     "\".read\":true,\".write\":true}}");
  cov_rwe_ws_send_ok(ws, &log, "g",
                     "{\"p\":\"items\",\"q\":{\"i\":\"score\"}}",
                     "no_index", 102, NULL);

  /* Tagged listen with unindexed query succeeds with a no_index warning. */
  cov_rwe_ws_send_ok(ws, &log, "q",
                     "{\"p\":\"items\",\"t\":10,\"q\":{\"i\":\"score\",\"l\":2,\"vf\":\"l\"}}",
                     "\"w\":[\"no_index\"]", 103, NULL);

  /* Second listen so unlisten walks past a non-matching entry. */
  cov_rwe_ws_send_ok(ws, &log, "q", "{\"p\":\"other\",\"t\":11}", "\"s\":\"ok\"", 104, NULL);
  size_t listens = 0U;
  femu_rtdb_visit_listens(db, cov_rwe_visit_count, &listens);
  CHECK(listens == 2U);
  cov_rwe_ws_send_ok(ws, &log, "n", "{\"p\":\"other\",\"t\":11}", "\"s\":\"ok\"", 105, NULL);
  cov_rwe_ws_send_ok(ws, &log, "n", "{\"p\":\"items\",\"t\":10}", "\"s\":\"ok\"", 106, NULL);

  /* Add index on score so child-index windows work cleanly. */
  cov_rwe_load_rules(db, "demo-ws",
                     "{\"rules\":{\".read\":true,\".write\":true,"
                     "\"items\":{\".indexOn\":[\"score\"]}}}");

  /* Seed initial data with out-of-order scores so ws_window_ends updates ends.first. */
  cov_rwe_ws_send_ok(ws, &log, "p",
                     "{\"p\":\"items\",\"d\":{\"a\":{\"score\":30},\"b\":{\"score\":10},\"c\":{\"score\":20}}}",
                     "\"s\":\"ok\"", 107, NULL);

  /* Windowed listen with child index and named start/end bounds (sn/en). */
  cov_rwe_ws_send_ok(ws, &log, "q",
                     "{\"p\":\"items\",\"t\":20,\"q\":{\"i\":\"score\","
                     "\"sp\":10,\"sn\":\"b\",\"sin\":true,"
                     "\"ep\":30,\"en\":\"a\",\"ein\":true,"
                     "\"l\":2,\"vf\":\"l\"}}",
                     "\"t\":20", 108, NULL);

  /* Second windowed listen with limitToLast so old window keys are ordered with
   * a larger score before a smaller score (updating ends.first in ws_window_ends). */
  cov_rwe_ws_send_ok(ws, &log, "q",
                     "{\"p\":\"items\",\"t\":22,\"q\":{\"i\":\"score\","
                     "\"l\":2,\"vf\":\"r\"}}",
                     "\"t\":22", 108, NULL);

  /* Limited top-level patch keeps an existing child and updates another so a
   * third unpatched child enters the limited window (complete == 2 fresh loop). */
  cov_rwe_ws_send_ok(ws, &log, "m",
                     "{\"p\":\"items\",\"d\":{\"b\":{\"score\":15},\"d\":{\"score\":25}}}",
                     "\"s\":\"ok\"", 109, NULL);

  /* Remove a child that was in the old window via merge to null (eviction path). */
  cov_rwe_ws_send_ok(ws, &log, "m",
                     "{\"p\":\"items\",\"d\":{\"d\":null,\"c\":{\"score\":99}}}",
                     "\"s\":\"ok\"", 110, NULL);

  /* Key-ordered window with range bounds, then delete an absent in-range key
   * while below the limit to exercise ws_window count==0 delete push. */
  cov_rwe_ws_send_ok(ws, &log, "q",
                     "{\"p\":\"kmap\",\"t\":21,\"q\":{\"i\":\".key\","
                     "\"sp\":\"b\",\"sin\":true,\"ep\":\"d\",\"ein\":true,\"l\":2,\"vf\":\"l\"}}",
                     "\"s\":\"ok\"", 111, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"kmap/c\",\"d\":1}", "\"p\":\"kmap/c\"", 112, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"kmap/z\",\"d\":2}", "\"s\":\"ok\"", 113, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"kmap/z\",\"d\":null}", "\"s\":\"ok\"", 114, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"kmap/d\",\"d\":null}", "\"p\":\"kmap/d\"", 115, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"kmap/c\",\"d\":null}", "\"s\":\"ok\"", 115, NULL);

  /* Multiple overlapping listeners receive a multi-path merge so qsort runs
   * ws_hearing_order and group == 2 computes item->rank. */
  cov_rwe_ws_send_ok(ws, &log, "q", "{\"p\":\"tree/a\"}", "\"s\":\"ok\"", 116, NULL);
  cov_rwe_ws_send_ok(ws, &log, "q", "{\"p\":\"tree/b\"}", "\"s\":\"ok\"", 117, NULL);
  cov_rwe_ws_send_ok(ws, &log, "q", "{\"p\":\"tree/c\"}", "\"s\":\"ok\"", 118, NULL);
  cov_rwe_ws_send_ok(ws, &log, "q", "{\"p\":\"tree/a/sub\"}", "\"s\":\"ok\"", 119, NULL);
  cov_rwe_ws_send_ok(ws, &log, "m",
                     "{\"p\":\"tree\",\"d\":{\"x\":1,\"b\":2,\"a/sub\":3}}",
                     "\"a\":\"m\"", 120, NULL);

  /* Revoke read permission so ws_cancel_query emits child index and sn/en bounds. */
  cov_rwe_ws_reset(&log);
  cov_rwe_load_rules(db, "demo-ws", "{\"rules\":{\".read\":false,\".write\":false}}");
  CHECK(strstr(log.text, "\"a\":\"c\"") != NULL);
  CHECK(strstr(log.text, "\"i\":\"score\"") != NULL);
  CHECK(strstr(log.text, "\"sn\":\"b\"") != NULL);
  CHECK(strstr(log.text, "\"en\":\"a\"") != NULL);

  femu_rtdb_ws_disconnect(ws, 130, NULL);
  femu_rtdb_db_destroy(db);
}

/* --- Suite 2: WS auth, appcheck, stats, dispatch errors, and long-poll mode --- */

static FEMU_TEST_NOINLINE void test_cov_rtdb_ws_ea_auth_appcheck_stats(void) {
  size_t verify_calls = 0U;
  femu_rtdb_rest_options_t opts;
  femu_rtdb_rest_options_init(&opts);
  opts.credentials_strict = false;
  opts.core.production_shapes = true;
  opts.id_tokens = cov_rwe_jwt_verifier;
  opts.id_tokens_ctx = &verify_calls;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&opts, 13U);
  CHECK(db != NULL);
  cov_rwe_load_rules(db, "demo-auth",
                     "{\"rules\":{\"secret\":{\".read\":\"auth != null && auth.uid == 'alice'\","
                     "\".write\":\"auth != null && auth.uid == 'alice'\"}}}");

  cov_rwe_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-auth"),
                                         femu_slice_from_cstr("localhost"),
                                         500, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);

  /* gauth with valid authvar object impersonates that user. */
  cov_rwe_ws_send_ok(ws, &log, "gauth",
                     "{\"cred\":\"owner\",\"authvar\":{\"uid\":\"alice\"}}",
                     "\"s\":\"ok\"", 501, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"secret\",\"d\":42}", "\"s\":\"ok\"", 502, NULL);

  /* gauth with invalid authvar type emits malformed control error. */
  cov_rwe_ws_send_ok(ws, &log, "gauth",
                     "{\"cred\":\"owner\",\"authvar\":123}",
                     "Error on incoming message", 503, NULL);

  /* gauth with null authvar clears override. */
  cov_rwe_ws_send_ok(ws, &log, "gauth",
                     "{\"cred\":\"owner\",\"authvar\":null}",
                     "\"s\":\"ok\"", 504, NULL);

  /* auth with valid token then invalid token in lenient profile. */
  cov_rwe_ws_send_ok(ws, &log, "auth", "{\"cred\":\"valid\"}", "\"uid\":\"alice\"", 505, NULL);
  cov_rwe_ws_send_ok(ws, &log, "auth", "{\"cred\":\"bad\"}", "invalid_token", 506, NULL);
  CHECK(verify_calls == 2U);

  /* appcheck: missing, non-string, wrong dots, bad base64 payload, non-object payload. */
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{}", "invalid_token", 507, NULL);
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{\"token\":123}", "invalid_token", 508, NULL);
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{\"token\":\"a.b\"}", "invalid_token", 509, NULL);
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{\"token\":\"a.!!!.c\"}", "invalid_token", 510, NULL);
  /* base64url("[]") = "W10" */
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{\"token\":\"e30.W10.sig\"}", "invalid_token", 511, NULL);
  /* base64url("{\"alg\":\"none\"}") = "eyJhbGciOiJub25lIn0", base64url("{}") = "e30" */
  cov_rwe_ws_send_ok(ws, &log, "appcheck",
                     "{\"token\":\"eyJhbGciOiJub25lIn0.e30.sig\"}",
                     "Unsupported jwt algorithm: none", 512, NULL);
  /* base64url("{\"alg\":\"RS256\"}") = "eyJhbGciOiJSUzI1NiJ9" */
  cov_rwe_ws_send_ok(ws, &log, "appcheck",
                     "{\"token\":\"eyJhbGciOiJSUzI1NiJ9.e30.sig\"}",
                     "\"s\":\"ok\"", 513, NULL);
  /* Invalid base64 header is best-effort and still accepted. */
  cov_rwe_ws_send_ok(ws, &log, "appcheck", "{\"token\":\"!!!.e30.sig\"}", "\"s\":\"ok\"", 514, NULL);

  /* stats: null entry accepted, non-integer entry silently ignored. */
  cov_rwe_ws_send_ok(ws, &log, "s", "{\"c\":{\"a\":1,\"b\":null}}", "\"s\":\"ok\"", 515, NULL);
  cov_rwe_ws_reset(&log);
  CHECK(cov_rwe_ws_recv(ws, "{\"t\":\"d\",\"d\":{\"a\":\"s\",\"b\":{\"c\":{\"a\":\"bad\"}}}}", 516, NULL) == 0);
  CHECK(log.count == 0U);
  cov_rwe_ws_send_ok(ws, &log, "s", "{\"c\":1}", "Error on incoming message", 517, NULL);

  /* dispatch: malformed envelope, negative request id, unknown action, strict lone surrogate. */
  cov_rwe_ws_reset(&log);
  CHECK(cov_rwe_ws_recv(ws, "{bad", 518, NULL) == 0);
  CHECK(strstr(log.text, "Error on incoming message") != NULL);
  cov_rwe_ws_reset(&log);
  CHECK(cov_rwe_ws_recv(ws, "{\"t\":\"d\",\"d\":{\"r\":-1,\"a\":\"g\",\"b\":{\"p\":\"x\"}}}", 519, NULL) == 0);
  CHECK(strstr(log.text, "Error on incoming message") != NULL);
  cov_rwe_ws_send_ok(ws, &log, "xyz", "{\"p\":\"x\"}", "Error on incoming message", 520, NULL);
  cov_rwe_ws_send_ok(ws, &log, "echo", "{\"d\":\"\\ud800\"}", "Error on incoming message", 521, NULL);

  /* dispatch: numeric path, invalid token, depth > 32, length > 768. */
  cov_rwe_ws_send_ok(ws, &log, "g", "{\"p\":123}", "permission_denied", 522, NULL);
  cov_rwe_ws_send_ok(ws, &log, "g", "{\"p\":\"bad$key\"}", "Invalid token in path", 523, NULL);
  cov_rwe_ws_send_ok(ws, &log, "p",
                     "{\"p\":\"a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/a/b/c/d/e/f/g\",\"d\":1}",
                     "maximum depth", 524, NULL);
  char long_path[800];
  memset(long_path, 'x', 775U);
  long_path[775] = '\0';
  char long_body[900];
  snprintf(long_body, sizeof(long_body), "{\"p\":\"%s\",\"d\":1}", long_path);
  cov_rwe_ws_send_ok(ws, &log, "p", long_body, "maximum length", 525, NULL);

  /* Missing path on deferred op (o) is silently ignored. */
  cov_rwe_ws_reset(&log);
  CHECK(cov_rwe_ws_recv(ws, "{\"t\":\"d\",\"d\":{\"a\":\"o\",\"b\":{\"d\":1}}}", 526, NULL) == 0);
  CHECK(log.count == 0U);

  /* Missing path on non-deferred op (p) closes the socket. */
  CHECK(cov_rwe_ws_recv(ws, "{\"t\":\"d\",\"d\":{\"a\":\"p\",\"b\":{\"d\":1}}}", 527, NULL) == -1);
  CHECK(femu_rtdb_ws_failed(ws));
  femu_rtdb_ws_disconnect(ws, 528, NULL);

  /* Missing stats c closes the socket. */
  ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-auth"),
                         femu_slice_from_cstr("localhost"),
                         600, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);
  CHECK(cov_rwe_ws_recv(ws, "{\"t\":\"d\",\"d\":{\"a\":\"s\",\"b\":{}}}", 601, NULL) == -1);
  femu_rtdb_ws_disconnect(ws, 602, NULL);

  /* Long-polling flush mode. */
  ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-auth"),
                         femu_slice_from_cstr("localhost"),
                         700, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);
  CHECK(femu_rtdb_ws_for_long_polling(ws) > 0U);
  cov_rwe_ws_send_ok(ws, &log, "echo", "{\"d\":\"hi\"}", "\"d\":\"hi\"", 701, NULL);
  femu_rtdb_ws_disconnect(ws, 702, NULL);

  /* Null disconnect is a safe no-op. */
  femu_rtdb_ws_disconnect(NULL, 703, NULL);
  femu_rtdb_db_destroy(db);
}

/* --- Suite 3: WS put/patch/onDisconnect validation and admission hooks --- */

static FEMU_TEST_NOINLINE void test_cov_rtdb_ws_ea_writes_and_admission(void) {
  femu_rtdb_db_t *db = cov_rwe_db_create(false, false);
  cov_rwe_load_rules(db, "demo-wr",
                     "{\"rules\":{\".read\":true,\".write\":true,"
                     "\"locked\":{\".read\":false,\".write\":false}}}");
  cov_rwe_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-wr"),
                                         femu_slice_from_cstr("localhost"),
                                         1000, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);

  cov_rwe_obs_t obs_ctx = {0};
  femu_rtdb_rest_observer_t obs = {
      .ctx = &obs_ctx,
      .committed_set = cov_rwe_on_set,
      .admit = cov_rwe_on_admit,
      .admit_ctx = &obs_ctx,
  };

  /* Committed put fires observer->committed_set. */
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"a\",\"d\":1}", "\"s\":\"ok\"", 1001, &obs);
  CHECK(obs_ctx.committed_sets == 1U);

  /* Admission refusal 400 and 503 on both put and patch. */
  obs_ctx.admit_status = 400U;
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"a\",\"d\":2}", "invalid_parameters", 1002, &obs);
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"a\",\"d\":{\"x\":2}}", "invalid_parameters", 1003, &obs);
  obs_ctx.admit_status = 503U;
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"a\",\"d\":2}", "unavailable", 1004, &obs);
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"a\",\"d\":{\"x\":2}}", "unavailable", 1005, &obs);
  obs_ctx.admit_status = 0U;

  /* Put priority on absent node. */
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"absent/.priority\",\"d\":1}",
                     "could not set priority on non-existent node", 1006, NULL);

  /* Put with invalid key inside value hits malformed branch. */
  cov_rwe_ws_send_ok(ws, &log, "p", "{\"p\":\"bad\",\"d\":{\"x$y\":1}}",
                     "Error on incoming message", 1007, NULL);

  /* Patch with non-object body, empty key, invalid token, overlong path, depth > 32. */
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"p\",\"d\":1}", "Error on incoming message", 1008, NULL);
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"p\",\"d\":{\"\":1}}",
                     "Empty strings are not valid keys", 1009, NULL);
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"p\",\"d\":{\"a$b\":1}}",
                     "Invalid token in path", 1010, NULL);
  cov_rwe_ws_send_ok(ws, &log, "m",
                     "{\"p\":\"p\",\"d\":{\"a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/a/b/c/d/e/f/g\":1}}",
                     "maximum depth", 1011, NULL);
  char long_key[780];
  memset(long_key, 'k', 775U);
  long_key[775] = '\0';
  char long_merge[860];
  snprintf(long_merge, sizeof(long_merge), "{\"p\":\"p\",\"d\":{\"%s\":1}}", long_key);
  cov_rwe_ws_send_ok(ws, &log, "m", long_merge, "maximum length", 1012, NULL);

  /* Patch with invalid child key inside nested value triggers ws_malformed. */
  cov_rwe_ws_send_ok(ws, &log, "m", "{\"p\":\"p\",\"d\":{\"sub\":{\"bad$k\":1}}}",
                     "Error on incoming message", 1013, NULL);

  /* onDisconnect validation errors: hash on o, non-object om, invalid token on om,
   * invalid value on o, permission denied on o, cancel on empty pending tree. */
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"nothing\"}", "\"s\":\"ok\"", 1014, NULL);
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"q\",\"d\":1,\"h\":\"\"}",
                     "Error on incoming message", 1015, NULL);
  cov_rwe_ws_send_ok(ws, &log, "om", "{\"p\":\"q\",\"d\":1}",
                     "Error on incoming message", 1016, NULL);
  cov_rwe_ws_send_ok(ws, &log, "om", "{\"p\":\"q\",\"d\":{\"a$b\":1}}",
                     "Error on incoming message", 1017, NULL);
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"q\",\"d\":{\"bad$k\":1}}",
                     "Error on incoming message", 1018, NULL);
  cov_rwe_load_rules(db, "demo-wr", "{\"rules\":{\".read\":true,\".write\":false}}");
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"locked\",\"d\":1}",
                     "permission_denied", 1019, NULL);

  femu_rtdb_ws_disconnect(ws, 1020, NULL);
  femu_rtdb_db_destroy(db);
}

/* --- Suite 4: Pending onDisconnect tree edits, spreads, cancels, and root put --- */

static FEMU_TEST_NOINLINE void test_cov_rtdb_ws_ea_pending_edits_and_cancels(void) {
  femu_rtdb_db_t *db = cov_rwe_db_create(false, false);
  cov_rwe_load_rules(db, "demo-pend", "{\"rules\":{\".read\":true,\".write\":true}}");
  cov_rwe_ws_log_t log = {0};
  femu_rtdb_ws_t *ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-pend"),
                                         femu_slice_from_cstr("localhost"),
                                         2000, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);

  /* Queue an object containing nested objects, scalar, and wrapped .value/.priority. */
  cov_rwe_ws_send_ok(ws, &log, "o",
                     "{\"p\":\"x\",\"d\":{\"a\":1,\"b\":{\".value\":2,\".priority\":5},"
                     "\"scalar\":1,\"d\":{\"sub\":1}}}",
                     "\"s\":\"ok\"", 2001, NULL);
  /* Edit existing member inside pending object. */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/a\",\"d\":3}", "\"s\":\"ok\"", 2002, NULL);
  /* Unwrap .value by removing .priority (ws_edit_plan == 1). */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/b/.priority\",\"d\":null}", "\"s\":\"ok\"", 2003, NULL);
  /* Wrap scalar with .priority (ws_edit_plan == 2). */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/scalar/.priority\",\"d\":9}", "\"s\":\"ok\"", 2004, NULL);
  /* Keep leaf when removing non-priority child under scalar (ws_edit_plan == 0). */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/scalar/sub\",\"d\":null}", "\"s\":\"ok\"", 2005, NULL);
  /* Replace wrapped leaf with nested child. */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/s2\",\"d\":{\".value\":\"hi\",\".priority\":7}}",
                     "\"s\":\"ok\"", 2006, NULL);
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/s2/child\",\"d\":8}", "\"s\":\"ok\"", 2007, NULL);
  /* Lone priority resolves to null via ws_edit_shape. */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/only/.priority\",\"d\":1}", "\"s\":\"ok\"", 2008, NULL);
  /* Removing the last child of a nested object collapses it to null. */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"x/d/sub\",\"d\":null}", "\"s\":\"ok\"", 2009, NULL);

  /* Test ws_pending_forget spreading an object, ws_member_name_cmp, and ws_vanishes. */
  cov_rwe_ws_send_ok(ws, &log, "o",
                     "{\"p\":\"obj\",\"d\":{\"z\":1,\"a\":{\"c\":2},\"e\":{\".value\":3},"
                     "\"m\":{\"x\":1,\"y\":2}}}",
                     "\"s\":\"ok\"", 2010, NULL);
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"obj/missing\"}", "\"s\":\"ok\"", 2011, NULL);
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"obj/a/c\"}", "\"s\":\"ok\"", 2012, NULL);
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"obj/m/x\"}", "\"s\":\"ok\"", 2013, NULL);
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"obj/e/sub\"}", "\"s\":\"ok\"", 2014, NULL);
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"obj/z\"}", "\"s\":\"ok\"", 2015, NULL);

  /* Hash-indexed pending children (>48 keys): cancel head (ws_unlink head)
   * and many others to trigger tombstone probing in ws_index_remove. */
  for (unsigned i = 0U; i < 48U; i++) {
    char b[96];
    snprintf(b, sizeof(b), "{\"p\":\"tbl/k%u\",\"d\":%u}", i, i);
    cov_rwe_ws_send_ok(ws, &log, "o", b, "\"s\":\"ok\"", 2020 + (int64_t)i, NULL);
  }
  cov_rwe_ws_send_ok(ws, &log, "oc", "{\"p\":\"tbl/k0\"}", "\"s\":\"ok\"", 2100, NULL);
  for (unsigned i = 2U; i < 40U; i += 2U) {
    char b[96];
    snprintf(b, sizeof(b), "{\"p\":\"tbl/k%u\"}", i);
    cov_rwe_ws_send_ok(ws, &log, "oc", b, "\"s\":\"ok\"", 2100 + (int64_t)i, NULL);
  }
  /* Lookup/replace an existing indexed key after cancellations. */
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"tbl/k1\",\"d\":99}", "\"s\":\"ok\"", 2150, NULL);

  femu_rtdb_ws_disconnect(ws, 2200, NULL);
  cov_rwe_rest_get(db, "/x/a.json?ns=demo-pend", "3");
  cov_rwe_rest_get(db, "/x/b.json?ns=demo-pend", "2");
  cov_rwe_rest_get(db, "/x/d.json?ns=demo-pend", "null");
  cov_rwe_rest_get(db, "/obj/a.json?ns=demo-pend", "null");
  cov_rwe_rest_get(db, "/obj/m.json?ns=demo-pend", "{\"y\":2}");
  cov_rwe_rest_get(db, "/obj/z.json?ns=demo-pend", "null");
  cov_rwe_rest_get(db, "/tbl/k0.json?ns=demo-pend", "null");
  cov_rwe_rest_get(db, "/tbl/k1.json?ns=demo-pend", "99");

  /* Pending root put applied on disconnect. */
  ws = femu_rtdb_ws_open(db, femu_slice_from_cstr("demo-pend"),
                         femu_slice_from_cstr("localhost"),
                         2300, cov_rwe_ws_capture, &log);
  CHECK(ws != NULL);
  cov_rwe_ws_send_ok(ws, &log, "o", "{\"p\":\"\",\"d\":{\"root_ok\":true}}", "\"s\":\"ok\"", 2301, NULL);
  femu_rtdb_ws_disconnect(ws, 2302, NULL);
  cov_rwe_rest_get(db, "/.json?ns=demo-pend", "{\"root_ok\":true}");

  femu_rtdb_db_destroy(db);
}

/* --- Suite 5: Eventarc buf formatting, routing, trigger parsing, and registry --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_buf_routes_and_triggers(void) {
  /* Buffer helpers with initial_cap=0, NULL puts, and all JSON value kinds. */
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 0U);
  CHECK(!b.oom && b.cap >= 128U);
  femu_ea_buf_puts(&b, NULL);
  femu_ea_buf_put_json_val(&b, NULL);
  CHECK(strcmp(b.buf, "null") == 0);
  femu_ea_buf_free(&b);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 2048U));
  femu_json_val_t v;
  CHECK(femu_json_parse_preserve_number_kinds(
            femu_slice_from_cstr("[null,true,false,-7,18446744073709551615,2.0,2.5,\"s\",{}]"),
            &arena, &v) == FEMU_JSON_OK);
  femu_ea_buf_init(&b, 16U);
  femu_ea_buf_put_json_val(&b, &v);
  CHECK(!b.oom);
  cov_rwe_assert_eq(b.buf, "[null,true,false,-7,18446744073709551615,2.0,2.5,\"s\",{}]");
  femu_ea_buf_free(&b);
  femu_arena_destroy(&arena);

  /* Whole-number double (e.g., 3.0) formatted via FEMU_JSON_DOUBLE gets ".0" suffix. */
  femu_json_val_t dv = {.kind = FEMU_JSON_DOUBLE, .u.double_val = 3.0};
  femu_ea_buf_init(&b, 16U);
  femu_ea_buf_put_json_val(&b, &dv);
  cov_rwe_assert_eq(b.buf, "3.0");
  femu_ea_buf_free(&b);

  /* Freeing NULL pointers is a safe no-op. */
  femu_ea_parsed_trigger_free(NULL);
  femu_ea_published_event_free(NULL);

  /* Route emulator invalid cases. */
  femu_ea_route_t route;
  CHECK(!femu_ea_route_emulator(NULL, &route));
  CHECK(!femu_ea_route_emulator("/emulator/v1/projects/p1/missing", &route));
  CHECK(!femu_ea_route_emulator("/emulator/v1/projects//triggers/t1", &route));
  CHECK(!femu_ea_route_emulator("/emulator/v1/projects/p1/triggers/", &route));

  /* parse_trigger validation failures and project-relative channel expansion. */
  femu_ea_parsed_trigger_t pt;
  char err[256];
  const char *valid_rel =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.rel\","
      "\"channel\":\"locations/us-central1/channels/rel\","
      "\"eventFilters\":{\"k\":\"v1\",\"k\":\"v2\"}}}";
  CHECK(femu_ea_parse_trigger("demo-p", "t-rel",
                              (const uint8_t *)valid_rel, strlen(valid_rel),
                              &pt, err, sizeof(err)));
  cov_rwe_assert_eq(pt.match_channel, "projects/demo-p/locations/us-central1/channels/rel");
  CHECK(pt.filter_count == 1U && strcmp(pt.filters[0].val, "v2") == 0);
  femu_ea_parsed_trigger_free(&pt);

  static const struct {
    const char *proj;
    const char *trig;
    const char *body;
    size_t body_len;
  } bad_triggers[] = {
      {"", "t", "{\"eventTrigger\":{\"eventType\":\"e\"}}", 0U},
      {"demo-p", "", "{\"eventTrigger\":{\"eventType\":\"e\"}}", 0U},
      {"demo-p", "t", "\xff\xfe", 2U},
      {"demo-p", "t", "{}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":[]}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":123}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"\"}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"channel\":42}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"channel\":\"\"}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"channel\":\"bad\"}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"eventFilters\":[]}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"eventFilters\":{\"a\":1}}}", 0U},
      {"demo-p", "t", "{\"eventTrigger\":{\"eventType\":\"e\",\"eventFilters\":{\"\":\"v\"}}}", 0U},
  };
  for (size_t i = 0U; i < sizeof(bad_triggers) / sizeof(bad_triggers[0]); i++) {
    size_t blen = bad_triggers[i].body_len ? bad_triggers[i].body_len : strlen(bad_triggers[i].body);
    CHECK(!femu_ea_parse_trigger(bad_triggers[i].proj, bad_triggers[i].trig,
                                 (const uint8_t *)bad_triggers[i].body, blen,
                                 &pt, err, sizeof(err)));
  }

  /* Trigger body exceeding FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES. */
  size_t big_len = FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES + 1U;
  uint8_t *big = (uint8_t *)malloc(big_len);
  CHECK(big != NULL);
  memset(big, ' ', big_len);
  CHECK(!femu_ea_parse_trigger("demo-p", "big", big, big_len, &pt, err, sizeof(err)));
  CHECK(strstr(err, "too large") != NULL);
  free(big);

  /* More than FEMU_EA_MAX_EVENT_FILTERS (129 filters). */
  femu_ea_buf_init(&b, 4096U);
  femu_ea_buf_puts(&b, "{\"eventTrigger\":{\"eventType\":\"e\",\"eventFilters\":{");
  for (size_t i = 0U; i <= FEMU_EA_MAX_EVENT_FILTERS; i++) {
    if (i > 0U) femu_ea_buf_putc(&b, ',');
    femu_ea_buf_printf(&b, "\"k%zu\":\"v\"", i);
  }
  femu_ea_buf_puts(&b, "}}}");
  CHECK(!b.oom);
  CHECK(!femu_ea_parse_trigger("demo-p", "many", (const uint8_t *)b.buf, b.len, &pt, err, sizeof(err)));
  femu_ea_buf_free(&b);

  /* Registry count and byte limits, plus match limit exceeded. */
  femu_ea_registry_t reg;
  femu_ea_registry_init(&reg, 2U, 4096U);
  const char *tdef = "{\"eventTrigger\":{\"eventType\":\"com.ex.lim\"}}";
  CHECK(femu_ea_parse_trigger("demo-p", "t1", (const uint8_t *)tdef, strlen(tdef), &pt, err, sizeof(err)));
  CHECK(femu_ea_registry_register_parsed(&reg, "demo-p", "t1", &pt, "fn1", err, sizeof(err)));
  CHECK(femu_ea_parse_trigger("demo-p", "t2", (const uint8_t *)tdef, strlen(tdef), &pt, err, sizeof(err)));
  CHECK(femu_ea_registry_register_parsed(&reg, "demo-p", "t2", &pt, "fn2", err, sizeof(err)));
  CHECK(femu_ea_parse_trigger("demo-p", "t3", (const uint8_t *)tdef, strlen(tdef), &pt, err, sizeof(err)));
  CHECK(!femu_ea_registry_register_parsed(&reg, "demo-p", "t3", &pt, "fn3", err, sizeof(err)));
  CHECK(strstr(err, "limit exceeded") != NULL);
  femu_ea_parsed_trigger_free(&pt);

  const char **fns = NULL;
  size_t fcount = 0U;
  bool exceeded = false;
  CHECK(!femu_ea_registry_match(&reg, FEMU_EA_GOOGLE_CHANNEL, "com.ex.lim", 10U,
                                NULL, 0U, 1U, &fns, NULL, &fcount, &exceeded));
  CHECK(exceeded && fns == NULL && fcount == 0U);
  femu_ea_registry_destroy(&reg);

  /* Overlong project id in declared_channels_in returns true with empty list. */
  femu_ea_registry_init(&reg, 4U, 4096U);
  char huge_proj[300];
  memset(huge_proj, 'p', 290U);
  huge_proj[290] = '\0';
  char **names = NULL;
  size_t ncount = 0U;
  CHECK(femu_ea_registry_declared_channels_in(&reg, huge_proj, "-", &names, &ncount));
  CHECK(names == NULL && ncount == 0U);
  femu_ea_registry_destroy(&reg);
}

/* --- Suite 6: Eventarc femu_ea_convert and femu_ea_accept_verbatim --- */

static FEMU_TEST_NOINLINE void test_cov_eventarc_convert_and_verbatim(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t v;
  femu_ea_published_event_t ev;
  bool oom = false;
  char err[256];

  CHECK(femu_ea_missing_type(NULL));
  CHECK(!femu_ea_convert(NULL, false, &ev, &oom, err, sizeof(err)) && !oom);
  CHECK(!femu_ea_accept_verbatim(NULL, &ev, &oom, err, sizeof(err)) && !oom);

  /* Missing required fields (id, type, specVersion, source). */
  static const char *const bad_protos[] = {
      "{}",
      "{\"id\":\"1\"}",
      "{\"id\":\"1\",\"type\":\"t\"}",
      "{\"id\":\"1\",\"type\":\"t\",\"specVersion\":\"1.0\"}",
      /* Non-strict missing datacontenttype */
      "{\"id\":\"1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"}}}",
      /* Invalid JSON textData with application/json */
      "{\"id\":\"1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"datacontenttype\":{\"ceString\":\"application/json\"}},\"textData\":\"{bad\"}",
      /* Unsupported content type */
      "{\"id\":\"1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"datacontenttype\":{\"ceString\":\"application/xml\"}},\"textData\":\"<x/>\"}",
      /* Non-strict mode rejects ceBoolean extra attribute */
      "{\"id\":\"1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"datacontenttype\":{\"ceString\":\"application/json\"},"
      "\"flag\":{\"ceBoolean\":true}},\"textData\":\"{}\"}",
  };
  for (size_t i = 0U; i < sizeof(bad_protos) / sizeof(bad_protos[0]); i++) {
    CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(bad_protos[i]),
                                                &arena, &v) == FEMU_JSON_OK);
    CHECK(!femu_ea_convert(&v, false, &ev, &oom, err, sizeof(err)) && !oom);
  }

  /* text/plain content type emits JSON-quoted string data. */
  const char *plain =
      "{\"id\":\"p1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"time\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"datacontenttype\":{\"ceString\":\"text/plain\"}},\"textData\":\"hello\\nworld\"}";
  CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(plain),
                                              &arena, &v) == FEMU_JSON_OK);
  CHECK(femu_ea_convert(&v, false, &ev, &oom, err, sizeof(err)) && !oom);
  CHECK(strstr(ev.event_json, "\"data\":\"hello\\nworld\"") != NULL);
  CHECK(ev.raw_data == NULL);
  femu_ea_published_event_free(&ev);

  /* Strict mode with extra attribute named "data" for boolean, integer, and string
   * clears raw_data in each branch. */
  static const char *const data_override[] = {
      "{\"id\":\"d1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"data\":{\"ceBoolean\":true}},\"textData\":\"{}\"}",
      "{\"id\":\"d2\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"data\":{\"ceInteger\":-42}},\"textData\":\"{}\"}",
      "{\"id\":\"d3\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"data\":{\"ceInteger\":18446744073709551615}},\"textData\":\"{}\"}",
      "{\"id\":\"d4\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{\"data\":{\"ceString\":\"override\"}},\"textData\":\"{}\"}",
  };
  for (size_t i = 0U; i < sizeof(data_override) / sizeof(data_override[0]); i++) {
    CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(data_override[i]),
                                                &arena, &v) == FEMU_JSON_OK);
    CHECK(femu_ea_convert(&v, true, &ev, &oom, err, sizeof(err)) && !oom);
    CHECK(ev.raw_data == NULL);
    femu_ea_published_event_free(&ev);
  }

  /* Strict mode with ceUri, ceUriRef, ceBytes, ceTimestamp extras. */
  const char *extras =
      "{\"id\":\"ex1\",\"type\":\"t\",\"specVersion\":\"1.0\",\"source\":\"s\","
      "\"attributes\":{"
      "\"u\":{\"ceUri\":\"https://example.test\"},"
      "\"ur\":{\"ceUriRef\":\"/rel\"},"
      "\"by\":{\"ceBytes\":\"AAE=\"},"
      "\"ts\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"}},"
      "\"textData\":\"{\\\"a\\\":1}\"}";
  CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(extras),
                                              &arena, &v) == FEMU_JSON_OK);
  CHECK(femu_ea_convert(&v, true, &ev, &oom, err, sizeof(err)) && !oom);
  CHECK(ev.raw_data != NULL && strcmp(ev.raw_data, "{\"a\":1}") == 0);
  femu_ea_published_event_free(&ev);

  /* Verbatim event exercising ceTimestamp, raw string, non-string attr skip,
   * and top-level attribute overwriting attributes entry (ea_kv_set overwrite). */
  const char *verb =
      "{\"type\":\"com.ex.v\",\"dup\":\"top\",\"extra\":\"raw\","
      "\"attributes\":{\"dup\":{\"ceString\":\"inner\"},"
      "\"ts\":{\"ceTimestamp\":\"2026-01-01T00:00:00Z\"},"
      "\"raw\":\"ok\",\"skip\":123}}";
  CHECK(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(verb),
                                              &arena, &v) == FEMU_JSON_OK);
  CHECK(femu_ea_accept_verbatim(&v, &ev, &oom, err, sizeof(err)) && !oom);
  bool saw_dup_top = false;
  for (size_t i = 0U; i < ev.attr_count; i++) {
    if (ev.attrs[i].key_len == 3U && memcmp(ev.attrs[i].key, "dup", 3U) == 0) {
      saw_dup_top = (ev.attrs[i].val_len == 3U && memcmp(ev.attrs[i].val, "top", 3U) == 0);
    }
  }
  CHECK(saw_dup_top);
  femu_ea_published_event_free(&ev);

  femu_arena_destroy(&arena);
}

#define FEMU_TEST_SUITES_COV_RTDB_WS_EA(X) \
  X(test_cov_rtdb_ws_ea_queries_and_windows) \
  X(test_cov_rtdb_ws_ea_auth_appcheck_stats) \
  X(test_cov_rtdb_ws_ea_writes_and_admission) \
  X(test_cov_rtdb_ws_ea_pending_edits_and_cancels) \
  X(test_cov_eventarc_buf_routes_and_triggers) \
  X(test_cov_eventarc_convert_and_verbatim)
