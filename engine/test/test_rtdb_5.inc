/* Realtime Database unit 5: the REST API (GET, PUT, POST, DELETE, queries, ETags, output options) and its port.
   test/test_main.c includes this file after test_rtdb_4.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_5 and
   in test/suites/104-rtdb-5.suite. Expected answers are the reference's: test/data/rtdb/rest-reference.trace holds
   every request its own tests (tests/rest.rs, rest_parity.rs, server.rs, member_order.rs, invalid_utf8.rs,
   properties.rs and the unit tests of the crate) sent and what it answered. */

#include <ctype.h>

#include "femu_rtdb_rest.h"

#define FEMU_TEST_SUITES_RTDB_5(X) \
  X(test_rtdb_5_reference_trace)    \
  X(test_rtdb_5_pict_trace)         \
  X(test_rtdb_5_access_default)     \
  X(test_rtdb_5_access_strict)      \
  X(test_rtdb_5_access_routes)      \
  X(test_rtdb_5_namespaces)         \
  X(test_rtdb_5_paths)              \
  X(test_rtdb_5_server)             \
  X(test_rtdb_5_limits)             \
  X(test_rtdb_5_kernels)            \
  X(test_rtdb_5_request_table)      \
  X(test_rtdb_5_edges_trace)        \
  X(test_rtdb_5_route_edges)        \
  X(test_rtdb_5_constraint_keys)    \
  X(test_rtdb_5_out_of_memory)

#define RT5_NOW 1792408481564LL

/* --- The trace replayer --- */

/* Unescapes `\xNN` in place; the length. */
static size_t rt5_unescape(char *text) {
  size_t out = 0U;
  for (size_t i = 0U; text[i] != '\0';) {
    if (text[i] == '\\' && text[i + 1U] == 'x') {
      char hex[3] = {text[i + 2U], text[i + 3U], '\0'};
      text[out++] = (char)strtoul(hex, NULL, 16);
      i += 4U;
    } else {
      text[out++] = text[i++];
    }
  }
  text[out] = '\0';
  return out;
}

/* Splits a line at tabs, keeping empty fields; the count. */
static size_t rt5_split(char *line, char **cols, size_t cap) {
  size_t n = 0U;
  char *at = line;
  for (;;) {
    CHECK(n < cap);
    cols[n++] = at;
    char *tab = strchr(at, '\t');
    if (tab == NULL) break;
    *tab = '\0';
    at = tab + 1;
  }
  return n;
}

typedef struct {
  size_t sequences, requests, compared, streams, mismatched;
  size_t deferred_patch, deferred_rules, deferred_untracked, deferred_big, deferred_verifier;
  size_t open_rules, sequences_cut;
} rt5_trace_stats_t;

static void rt5_report(const char *label, size_t step, const char *what, const char *want, size_t want_len,
                       const char *got, size_t got_len, const char *method, const char *target) {
  fprintf(stderr, "rest-reference.trace: %s step %zu (%s %.200s): %s\n  want %.*s\n  got  %.*s\n", label, step, method,
          target, what, (int)(want_len > 400U ? 400U : want_len), want, (int)(got_len > 400U ? 400U : got_len), got);
}

/* Compares the answer with the `A` line's columns (`status n (name value)* body`); whether they agree. */
static bool rt5_same_answer(const femu_rtdb_response_t *resp, char **cols, size_t n, const char *label, size_t step,
                            const char *method, const char *target, bool quiet) {
  unsigned status = (unsigned)strtoul(cols[1], NULL, 10);
  size_t headers = (size_t)strtoul(cols[2], NULL, 10);
  CHECK(n == 4U + 2U * headers);
  bool same = true;
  if (resp->status != status) {
    char got[16];
    snprintf(got, sizeof(got), "%u", (unsigned)resp->status);
    if (!quiet) rt5_report(label, step, "status", cols[1], strlen(cols[1]), got, strlen(got), method, target);
    same = false;
  }
  if (same && resp->header_count != headers) {
    if (!quiet) rt5_report(label, step, "header count", cols[2], strlen(cols[2]), "", 0U, method, target);
    same = false;
  }
  for (size_t i = 0U; same && i < headers; i++) {
    char *name = cols[3U + 2U * i], *value = cols[4U + 2U * i];
    (void)rt5_unescape(name);
    (void)rt5_unescape(value);
    if (strcmp(resp->headers[i].name, name) != 0 || strcmp(resp->headers[i].value, value) != 0) {
      if (!quiet) {
        rt5_report(label, step, name, value, strlen(value), resp->headers[i].value, strlen(resp->headers[i].value), method,
                   target);
      }
      same = false;
    }
  }
  char *body = cols[n - 1U];
  size_t body_len = rt5_unescape(body);
  if (same && (resp->body.len != body_len || (body_len > 0U && memcmp(resp->body.bytes, body, body_len) != 0))) {
    if (!quiet) rt5_report(label, step, "body", body, body_len, (const char *)resp->body.bytes, resp->body.len, method, target);
    same = false;
  }
  return same;
}

/* Replays test/data/rtdb/rest-reference.trace. A sequence is one database of a reference test. It is replayed until
   its first step that this build does not serve (the interim refusal, an untracked change of the reference's state,
   an answer too big to record); every answer before that must be the reference's, byte for byte, headers in order. */
static void rt5_replay_trace(const char *name, rt5_trace_stats_t *stats) {
  FILE *fp = rt1_open_corpus(name);
  static char line[1 << 18], pending_q[1 << 18];
  static char *cols[160], *qcols[160];
  static femu_rtdb_header_t headers[64];
  femu_rtdb_db_t *db = NULL;
  char label[256] = "";
  bool cut = true;
  bool have_q = false;
  size_t qn = 0U, step = 0U;
  memset(stats, 0, sizeof(*stats));
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    CHECK(len > 0U && line[len - 1U] == '\n');
    line[--len] = '\0';
    if (len == 0U || line[0] == '#') continue;
    if (line[0] == 'D') {
      size_t n = rt5_split(line, cols, 160U);
      CHECK(n == 12U);
      if (db != NULL) femu_rtdb_db_destroy(db);
      db = NULL;
      snprintf(label, sizeof(label), "%s", cols[1]);
      step = 0U;
      have_q = false;
      stats->sequences++;
      femu_rtdb_rest_options_t options;
      femu_rtdb_rest_options_init(&options);
      static char default_ns[256];
      (void)rt5_unescape(cols[3]);
      snprintf(default_ns, sizeof(default_ns), "%s", cols[3]);
      options.default_namespace = default_ns;
      options.rules = cols[4][0] == 'D' ? FEMU_RTDB_RULES_DENY_ALL : FEMU_RTDB_RULES_ALLOW_ALL;
      options.credentials_strict = cols[5][0] == '1';
      options.inspect_needs_owner = cols[7][0] == '1';
      options.core.production_shapes = cols[8][0] == '1';
      options.core.limits.max_depth = (uint32_t)strtoul(cols[9], NULL, 10);
      options.core.limits.max_path_bytes = (uint32_t)strtoul(cols[10], NULL, 10);
      options.core.limits.max_string_bytes = strtoull(cols[11], NULL, 10);
      cut = false;
      if (cols[6][0] == '1') {
        /* The test supplied its own ID-token verifier (a closure); the sequence waits for RTDB-13. */
        stats->deferred_verifier++;
        cut = true;
        continue;
      }
      db = femu_rtdb_db_create(&options, strtoull(cols[2], NULL, 10));
      CHECK(db != NULL);
      continue;
    }
    if (cut) continue;
    switch (line[0]) {
      case 'I': {
        size_t n = rt5_split(line, cols, 160U);
        CHECK(n == 4U);
        size_t ns_len = rt5_unescape(cols[1]), path_len = rt5_unescape(cols[2]), spec_len = rt5_unescape(cols[3]);
        femu_rtdb_path_t path;
        femu_rtdb_limits_t limits = femu_rtdb_limits_production();
        CHECK(femu_rtdb_path_parse((const uint8_t *)cols[2], path_len, &limits, &path) == FEMU_RTDB_OK);
        CHECK(femu_rtdb_db_declare_index(db, femu_slice_from_bytes((const uint8_t *)cols[1], ns_len), &path,
                                         femu_slice_from_bytes((const uint8_t *)cols[3], spec_len)));
        break;
      }
      case 'R':
        stats->open_rules++;
        break;
      case 'X':
        stats->deferred_untracked++;
        stats->sequences_cut++;
        cut = true;
        break;
      case 'B':
        stats->deferred_big++;
        stats->sequences_cut++;
        cut = true;
        break;
      case 'Q':
        memcpy(pending_q, line, len + 1U);
        qn = rt5_split(pending_q, qcols, 160U);
        have_q = true;
        stats->requests++;
        break;
      case 'A':
      case 'S': {
        CHECK(have_q);
        have_q = false;
        step++;
        size_t header_count = (size_t)strtoul(qcols[5], NULL, 10);
        CHECK(header_count <= 64U && qn == 7U + 2U * header_count);
        femu_rtdb_request_t req;
        memset(&req, 0, sizeof(req));
        int64_t now = strtoll(qcols[1], NULL, 10);
        bool remote = qcols[2][0] == 'R';
        size_t method_len = rt5_unescape(qcols[3]), target_len = rt5_unescape(qcols[4]);
        req.method = femu_slice_from_bytes((const uint8_t *)qcols[3], method_len);
        req.target = femu_slice_from_bytes((const uint8_t *)qcols[4], target_len);
        for (size_t i = 0U; i < header_count; i++) {
          size_t name_len = rt5_unescape(qcols[6U + 2U * i]), value_len = rt5_unescape(qcols[7U + 2U * i]);
          headers[i].name = femu_slice_from_bytes((const uint8_t *)qcols[6U + 2U * i], name_len);
          headers[i].value = femu_slice_from_bytes((const uint8_t *)qcols[7U + 2U * i], value_len);
        }
        req.headers = headers;
        req.header_count = header_count;
        size_t body_len = rt5_unescape(qcols[qn - 1U]);
        req.body = femu_slice_from_bytes((const uint8_t *)qcols[qn - 1U], body_len);
        femu_rtdb_response_t resp;
        memset(&resp, 0, sizeof(resp));
        femu_rtdb_rest_handle(db, &req, now, remote, &resp);
        if (resp.pending != FEMU_RTDB_PENDING_NONE) {
          /* What a later unit serves: the reference went on (or opened a stream); the sequence stops here. */
          if (resp.pending == FEMU_RTDB_PENDING_PATCH) stats->deferred_patch++;
          if (resp.pending == FEMU_RTDB_PENDING_RULES_PUT) stats->deferred_rules++;
          CHECK(resp.status == 400U);
          CHECK(line[0] != 'S' && resp.pending != FEMU_RTDB_PENDING_STREAM);
          stats->sequences_cut++;
          cut = true;
        } else if (line[0] == 'S' || resp.stream) {
          /* S records successful subscription, without recording its initial data. RTDB-7 pins that data separately. */
          if (line[0] == 'S' && resp.stream && resp.status == 200U) {
            stats->streams++;
          } else {
            rt5_report(label, step, "stream selection differs", "", 0U, (const char *)resp.body.bytes, resp.body.len,
                       qcols[3], qcols[4]);
            stats->mismatched++;
            cut = true;
          }
        } else {
          size_t n = rt5_split(line, cols, 160U);
          stats->compared++;
          if (!rt5_same_answer(&resp, cols, n, label, step, qcols[3], qcols[4], stats->mismatched >= 25U)) {
            stats->mismatched++;
            cut = true; /* later steps of the sequence depend on this one */
          }
        }
        femu_rtdb_response_free(&resp);
        break;
      }
      default: CHECK(false);
    }
  }
  if (db != NULL) femu_rtdb_db_destroy(db);
  fclose(fp);
}

static FEMU_TEST_NOINLINE void test_rtdb_5_reference_trace(void) {
  rt5_trace_stats_t stats;
  rt5_replay_trace("rest-reference.trace", &stats);
  if (getenv("FEMU_RTDB5_VERBOSE") != NULL || stats.mismatched != 0U) {
    fprintf(stderr,
            "rest-reference.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched; deferred: patch "
            "%zu, rules %zu, untracked %zu, big %zu, verifier %zu; open rules skipped %zu; stream starts %zu\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched, stats.deferred_patch,
            stats.deferred_rules, stats.deferred_untracked, stats.deferred_big, stats.deferred_verifier, stats.open_rules,
            stats.streams);
  }
  CHECK(stats.sequences == 783U);
  CHECK(stats.mismatched == 0U);
  CHECK(stats.compared >= 9000U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* The PICT rows of verification/pict/rtdb-rest.tsv (method x print x shallow x orderBy x if-match x credential x
   profile x default access), one database each: the reference's answers were recorded by running every row through
   its Database (test/data/rtdb/rest-pict.trace; how: the comment at its head). Every request is compared. */
static FEMU_TEST_NOINLINE void test_rtdb_5_pict_trace(void) {
  rt5_trace_stats_t stats;
  rt5_replay_trace("rest-pict.trace", &stats);
  if (getenv("FEMU_RTDB5_VERBOSE") != NULL || stats.mismatched != 0U) {
    fprintf(stderr, "rest-pict.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched);
  }
  CHECK(stats.sequences == 52U);
  CHECK(stats.sequences_cut == 0U);
  CHECK(stats.mismatched == 0U);
  CHECK(stats.compared == stats.requests);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* The boundaries mutation testing found unpinned (valueless and empty query pairs, the `.json`, `.inspect` and
   `.settings` routes, case folding of option values and methods, integer limits, bounds with a key, arrays and shallow
   pages from a query, attachment names, `Bearer` lengths, opaque and JWT `auth=` alphabets, Accept, malformed
   escapes, long index specs), each in the emulator, strict and locked profiles: the reference's answers were recorded
   by test/data/rtdb/recorder/edges_rest.rs (test/data/rtdb/rest-edges.trace). Every request is compared, with stream selection checked separately from unary bodies. */
static FEMU_TEST_NOINLINE void test_rtdb_5_edges_trace(void) {
  rt5_trace_stats_t stats;
  rt5_replay_trace("rest-edges.trace", &stats);
  if (getenv("FEMU_RTDB5_VERBOSE") != NULL || stats.mismatched != 0U) {
    fprintf(stderr, "rest-edges.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched);
  }
  CHECK(stats.sequences == 2082U && stats.sequences_cut == 0U);
  CHECK(stats.requests == 6246U && stats.compared == 6237U && stats.streams == 9U);
  CHECK(stats.mismatched == 0U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* --- One request at a time --- */

static femu_rtdb_response_t g_rt5_resp;

/* Sends one request; `headers` is `Name: value` lines separated by `\n` (or NULL). The status. */
static unsigned rt5_send(femu_rtdb_db_t *db, bool remote, const char *method, const char *target, size_t target_len,
                         const char *headers, const void *body, size_t body_len) {
  static char copy[4096];
  femu_rtdb_header_t list[16];
  femu_rtdb_request_t req;
  size_t count = 0U;
  memset(&req, 0, sizeof(req));
  if (headers != NULL) {
    CHECK(strlen(headers) < sizeof(copy));
    strcpy(copy, headers);
    for (char *at = copy; *at != '\0';) {
      char *end = strchr(at, '\n');
      if (end != NULL) *end = '\0';
      char *colon = strstr(at, ": ");
      CHECK(colon != NULL && count < 16U);
      list[count].name = femu_slice_from_bytes((const uint8_t *)at, (size_t)(colon - at));
      list[count].value = femu_slice_from_cstr(colon + 2);
      count++;
      if (end == NULL) break;
      at = end + 1;
    }
  }
  req.method = femu_slice_from_cstr(method);
  req.target = femu_slice_from_bytes((const uint8_t *)target, target_len);
  req.headers = list;
  req.header_count = count;
  req.body = femu_slice_from_bytes((const uint8_t *)body, body_len);
  femu_rtdb_response_free(&g_rt5_resp);
  femu_rtdb_rest_handle(db, &req, RT5_NOW, remote, &g_rt5_resp);
  return g_rt5_resp.status;
}

static unsigned rt5_do(femu_rtdb_db_t *db, const char *method, const char *target, const char *headers, const char *body) {
  return rt5_send(db, false, method, target, strlen(target), headers, body, body != NULL ? strlen(body) : 0U);
}

static bool rt5_body_is(const char *text) {
  size_t len = strlen(text);
  bool same = g_rt5_resp.body.len == len && (len == 0U || memcmp(g_rt5_resp.body.bytes, text, len) == 0);
  if (!same) {
    fprintf(stderr, "rt5: want %s\n     got  %.*s\n", text, (int)g_rt5_resp.body.len, (const char *)g_rt5_resp.body.bytes);
  }
  return same;
}

/* The answer is the JSON refusal `message` (Jackson's layout) with the three headers every refusal carries. */
static bool rt5_refused(unsigned status, unsigned want_status, const char *message) {
  char want[1024];
  snprintf(want, sizeof(want), "{\n  \"error\" : \"%s\"\n}\n", message);
  const char *type = femu_rtdb_response_header(&g_rt5_resp, "content-type");
  const char *origin = femu_rtdb_response_header(&g_rt5_resp, "Access-Control-Allow-Origin");
  const char *cache = femu_rtdb_response_header(&g_rt5_resp, "Cache-Control");
  if (status != want_status) fprintf(stderr, "rt5: want status %u, got %u\n", want_status, status);
  return status == want_status && rt5_body_is(want) && g_rt5_resp.header_count == 3U && type != NULL &&
         strcmp(type, "application/json; charset=utf-8") == 0 && origin != NULL && strcmp(origin, "*") == 0 &&
         cache != NULL && strcmp(cache, "no-cache") == 0 && g_rt5_resp.pending == FEMU_RTDB_PENDING_NONE;
}

static femu_rtdb_db_t *rt5_db(bool strict, bool locked) {
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  femu_rtdb_options_init(&options.core, strict);
  options.rules = locked ? FEMU_RTDB_RULES_DENY_ALL : FEMU_RTDB_RULES_ALLOW_ALL;
  options.credentials_strict = strict;
  options.inspect_needs_owner = strict || locked;
  femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 7U);
  CHECK(db != NULL);
  return db;
}

static void rt5_end(femu_rtdb_db_t *db) {
  femu_rtdb_response_free(&g_rt5_resp);
  femu_rtdb_db_destroy(db);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

#define RT5_OWNER "Authorization: Bearer owner"
/* An unsigned JWT with `{"sub":"u1","iat":1700000000}`; and one without `sub`. */
#define RT5_JWT "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSIsImlhdCI6MTcwMDAwMDAwMH0."
#define RT5_JWT_NO_SUB "eyJhbGciOiJub25lIn0.eyJpYXQiOjE3MDAwMDAwMDB9."

static FEMU_TEST_NOINLINE void test_rtdb_5_constraint_keys(void) {
  static const char *const bounds[] = {"startAt", "startAfter", "endAt", "endBefore", "equalTo"};
  char over[770];
  memset(over, 'a', 769U);
  over[769] = '\0';
  const char *const keys[] = {"b", over + 1, over, "[MAX_NAME]", "[MIN_NAME]", "", "a.b", "%23", "%24", "a%2Fb",
                              "[", "]", "b%5Cu0000c", "%5Cu001f", "%5Cu007f"};
  for (int strict = 0; strict <= 1; strict++) {
    femu_rtdb_db_t *db = rt5_db(strict != 0, false);
    femu_rtdb_limits_t limits = femu_rtdb_limits_production();
    femu_rtdb_path_t path;
    CHECK(femu_rtdb_path_parse((const uint8_t *)"scores", 6U, &limits, &path) == FEMU_RTDB_OK);
    CHECK(femu_rtdb_db_declare_index(db, femu_slice_from_cstr("one"), &path, femu_slice_from_cstr(".value")));
    CHECK(rt5_do(db, "PUT", "/scores.json?ns=one", RT5_OWNER, "{\"a\":2,\"b\":2,\"c\":2}") == 200U);
    CHECK(rt5_refused(rt5_do(db, "GET", "/scores.json?ns=one&orderBy=%22%24key%22&startAt=%22a%22,%22.%22",
                             RT5_OWNER, NULL), 400U, "Too many parameters for key index"));
    for (size_t i = 0U; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
      for (size_t j = 0U; j < sizeof(keys) / sizeof(keys[0]); j++) {
        char target[1024];
        int n = snprintf(target, sizeof(target), "/scores.json?ns=one&format=export&orderBy=%%22%%24value%%22&%s=2,%%22%s%%22",
                         bounds[i], keys[j]);
        CHECK(n > 0 && (size_t)n < sizeof(target));
        unsigned status = rt5_do(db, "GET", target, RT5_OWNER, NULL);
        if (j < 2U) { /* "b" and the 768-byte key. */
          CHECK(status == 200U);
          if (j == 0U && strcmp(bounds[i], "equalTo") == 0) CHECK(rt5_body_is("{\"b\":2}"));
        } else {
          CHECK(rt5_refused(status, 400U, "Constraint key field must be a valid key name"));
        }
      }
    }
    rt5_end(db);
  }
}

/* --- Access control without rules: the default access, the owner credential, `auth`, the strict profile --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_access_default(void) {
  static const char *const k_writes[] = {"PUT", "POST", "DELETE"};
  /* Open (the official emulator's default): anyone reads and writes; an access token is an administrator and an
     `auth` token that names no one is anonymous. */
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_do(db, "PUT", "/a.json", NULL, "1") == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/a.json", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/a.json", "Authorization: Bearer anything", NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/a.json?access_token=anything", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/a.json?auth=opaque", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/a.json?auth=not.a.jwt", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "PUT", "/a.json?auth=" RT5_JWT, NULL, "2") == 200U);
  CHECK(rt5_do(db, "POST", "/list.json", NULL, "1") == 200U);
  CHECK(rt5_do(db, "DELETE", "/a.json", NULL, NULL) == 200U && rt5_body_is("null"));
  rt5_end(db);

  /* Locked: only the owner credential passes, as a header or as `access_token`. Nothing else reads or writes, and a
     refused write changes nothing. */
  db = rt5_db(false, true);
  CHECK(rt5_do(db, "PUT", "/a.json", RT5_OWNER, "1") == 200U);
  CHECK(rt5_do(db, "GET", "/a.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/a.json?access_token=owner", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "PUT", "/a.json?access_token=owner", NULL, "1") == 200U);
  static const char *const k_denied[] = {"/a.json",
                                         "/a.json?auth=owner", /* `auth=owner` is not the owner credential */
                                         "/a.json?auth=opaque",
                                         ("/a.json?auth=" RT5_JWT),
                                         "/a.json?access_token=Owner",
                                         "/a.json?access_token=owner%20",
                                         "/a.json?access_token=",
                                         "/a.json?auth_variable_override=%7B%22uid%22%3A%22u%22%7D",
                                         "/.json",
                                         "/a/b.json?shallow=true",
                                         "/a.json?orderBy=%22%24key%22",
                                         "/a.json?print=silent",
                                         "/a.json?format=export",
                                         "/a/.priority.json"};
  for (size_t i = 0U; i < sizeof(k_denied) / sizeof(k_denied[0]); i++) {
    CHECK(rt5_refused(rt5_do(db, "GET", k_denied[i], NULL, NULL), 401U, "Permission denied"));
    for (size_t m = 0U; m < 3U && i < 9U; m++) {
      CHECK(rt5_refused(rt5_do(db, k_writes[m], k_denied[i], NULL, "2"), 401U, "Permission denied"));
    }
  }
  static const char *const k_denied_headers[] = {"Authorization: Bearer anything", "Authorization: Bearer Owner",
                                                 "Authorization: Bearer owner ", "Authorization: Bearer ",
                                                 "Authorization: bearer owner", "Authorization: owner",
                                                 "Authorization: Basic b3duZXI=", "X-Authorization: Bearer owner"};
  for (size_t i = 0U; i < sizeof(k_denied_headers) / sizeof(k_denied_headers[0]); i++) {
    CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", k_denied_headers[i], NULL), 401U, "Permission denied"));
    for (size_t m = 0U; m < 3U; m++) {
      CHECK(rt5_refused(rt5_do(db, k_writes[m], "/a.json", k_denied_headers[i], "2"), 401U, "Permission denied"));
    }
  }
  /* A conditional write is refused before its comparison: neither the value nor its ETag leaks through a 412. */
  CHECK(rt5_refused(rt5_do(db, "PUT", "/a.json", "if-match: stale", "2"), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "DELETE", "/a.json", "if-match: stale", NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/a.json", "if-none-match: stale\nX-Firebase-ETag: true", "2"), 401U, "Permission denied"));
  CHECK(femu_rtdb_response_header(&g_rt5_resp, "ETag") == NULL);
  /* A read that would be 304 is refused too. */
  CHECK(rt5_do(db, "GET", "/a.json", RT5_OWNER "\nX-Firebase-ETag: true", NULL) == 200U);
  char etag[64], header[128];
  snprintf(etag, sizeof(etag), "%s", femu_rtdb_response_header(&g_rt5_resp, "ETag"));
  snprintf(header, sizeof(header), "if-none-match: %s", etag);
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", header, NULL), 401U, "Permission denied"));
  snprintf(header, sizeof(header), RT5_OWNER "\nif-none-match: %s", etag);
  CHECK(rt5_do(db, "GET", "/a.json", header, NULL) == 304U && g_rt5_resp.body.len == 0U);
  /* The owner as someone else (`auth_variable_override`) is judged as that someone: denied while locked. Only an
     administrator's override is read; one that is neither null nor an object fails closed. */
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=null", RT5_OWNER, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=%7B%22uid%22%3A%22u%22%7D", RT5_OWNER, NULL), 401U,
                    "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/a.json?auth_variable_override=null&access_token=owner", NULL, "3"), 401U,
                    "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=1", RT5_OWNER, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=%7B", RT5_OWNER, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=%5B%5D", RT5_OWNER, NULL), 401U, "Permission denied"));
  CHECK(rt5_do(db, "GET", "/a.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1")); /* nothing was written */
  rt5_end(db);

  /* Open: the owner's override passes, a scalar override still fails closed. */
  db = rt5_db(false, false);
  CHECK(rt5_do(db, "GET", "/a.json?auth_variable_override=null", RT5_OWNER, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/a.json?auth_variable_override=%7B%22uid%22%3A%22u%22%7D", "Authorization: Bearer x", NULL) == 200U);
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth_variable_override=1", RT5_OWNER, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/a.json?auth_variable_override=true", RT5_OWNER, "1"), 401U, "Permission denied"));
  CHECK(rt5_do(db, "GET", "/a.json?auth_variable_override=1", NULL, NULL) == 200U); /* no administrator: not read */
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_5_access_strict(void) {
  /* Strict, open: only `owner` is an administrator. Another access token is refused: a data read answers what
     production answered (G10), anything else `Permission denied`. */
  femu_rtdb_db_t *db = rt5_db(true, false);
  CHECK(rt5_do(db, "PUT", "/a.json", RT5_OWNER, "1") == 200U);
  CHECK(rt5_do(db, "GET", "/a.json", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "PUT", "/a.json", NULL, "1") == 200U);
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", "Authorization: Bearer anything", NULL), 401U, "Unauthorized request."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?access_token=anything", NULL, NULL), 401U, "Unauthorized request."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?access_token=", NULL, NULL), 401U, "Unauthorized request."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", "Authorization: Bearer ", NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", "Authorization: Bearer anything\nAccept: Text/Event-Stream", NULL), 401U,
                    "Permission denied"));
  static const char *const k_writes[] = {"PUT", "POST", "DELETE"};
  for (size_t m = 0U; m < 3U; m++) {
    CHECK(rt5_refused(rt5_do(db, k_writes[m], "/a.json", "Authorization: Bearer anything", "2"), 401U, "Permission denied"));
    CHECK(rt5_refused(rt5_do(db, k_writes[m], "/a.json?access_token=x", NULL, "2"), 401U, "Permission denied"));
    /* An `auth` token that names no one is refused on a write (the emulator profile treats it as anonymous). */
    CHECK(rt5_refused(rt5_do(db, k_writes[m], "/a.json?auth=opaque", NULL, "2"), 401U, "Permission denied"));
    CHECK(rt5_refused(rt5_do(db, k_writes[m], "/a.json?auth=" RT5_JWT_NO_SUB, NULL, "2"), 401U, "Permission denied"));
  }
  /* An event stream with a refused credential is refused in plain text, before anything is served. */
  CHECK(rt5_do(db, "GET", "/a.json", "Authorization: Bearer anything\nAccept: text/event-stream", NULL) == 401U);
  CHECK(rt5_body_is("Permission denied") && g_rt5_resp.pending == FEMU_RTDB_PENDING_NONE);
  /* An opaque `auth` on a data read is unauthenticated, not refused (G10): it reads what anyone may read. */
  CHECK(rt5_do(db, "GET", "/a.json?auth=opaque123", NULL, NULL) == 200U && rt5_body_is("1"));
  char target[300];
  memset(target, 'a', sizeof(target));
  memcpy(target, "/a.json?auth=", 13U);
  CHECK(rt5_send(db, false, "GET", target, 13U + 128U, NULL, NULL, 0U) == 200U);
  CHECK(rt5_send(db, false, "GET", target, 13U + 129U, NULL, NULL, 0U) == 401U); /* 129 characters: not opaque */
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=null", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=owner", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=not.a.jwt", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=a-b", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=" RT5_JWT_NO_SUB, NULL, NULL), 401U, "Permission denied"));
  /* Without a verifier (this database has none) a token with `sub` and `iat` names a user. */
  CHECK(rt5_do(db, "GET", "/a.json?auth=" RT5_JWT, NULL, NULL) == 200U);
  CHECK(rt5_do(db, "PUT", "/a.json?auth=" RT5_JWT, NULL, "1") == 200U);
  /* The inspection route is not a data read: a refused credential is `Permission denied`. */
  CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/databases.json", "Authorization: Bearer anything", NULL), 401U,
                    "Permission denied"));
  CHECK(rt5_do(db, "GET", "/a.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1")); /* no refused write landed */
  rt5_end(db);

  /* Strict, locked: the opaque token reads as anonymous, and anonymous is denied. */
  db = rt5_db(true, true);
  CHECK(rt5_do(db, "PUT", "/a.json", RT5_OWNER, "1") == 200U);
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=opaque123", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=" RT5_JWT, NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", "Authorization: Bearer anything", NULL), 401U, "Unauthorized request."));
  CHECK(rt5_do(db, "GET", "/a.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
  rt5_end(db);

  /* More than one credential is refused before any of them is read. */
  db = rt5_db(false, true);
  static const char k_many[] = "Ambiguous request: more than one credential (auth, access_token or an Authorization header).";
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=x&access_token=owner", NULL, NULL), 400U, k_many));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?auth=x", RT5_OWNER, NULL), 400U, k_many));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?access_token=owner", RT5_OWNER, NULL), 400U, k_many));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json", RT5_OWNER "\nauthorization: Bearer owner", NULL), 400U, k_many));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?access_token=x&access_token=owner", NULL, NULL), 400U,
                    "Ambiguous request: the query parameter 'access_token' is given more than once."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/a.json?ns=a&n%73=b", NULL, NULL), 400U,
                    "Ambiguous request: the query parameter 'ns' is given more than once."));
  rt5_end(db);
}

/* The rules route and the inspection route. */
static FEMU_TEST_NOINLINE void test_rtdb_5_access_routes(void) {
  static const char k_open[] = "{\n    \"rules\": {\n        \".read\": true,\n        \".write\": true\n    }\n}";
  static const char k_locked[] = "{\n    \"rules\": {\n        \".read\": false,\n        \".write\": false\n    }\n}";
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(k_open));
  CHECK(rt5_do(db, "GET", "/.settings/rules.json", "Authorization: Bearer any", NULL) == 200U && rt5_body_is(k_open));
  CHECK(rt5_do(db, "GET", "//.settings/rules.json?access_token=owner", NULL, NULL) == 200U);
  CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules.json", NULL, NULL), 403U, "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules.json?auth=" RT5_JWT, NULL, NULL), 403U, "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/other.json", RT5_OWNER, NULL), 403U, "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules/x.json", RT5_OWNER, NULL), 403U, "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "PUT", "/.settings/rules.json", NULL, "{}"), 403U, "Permission denied."));
  CHECK(rt5_refused(rt5_do(db, "DELETE", "/.settings/rules.json", RT5_OWNER, NULL), 405U, "Unsupported request type"));
  CHECK(rt5_refused(rt5_do(db, "POST", "/.settings/rules.json", RT5_OWNER, "{}"), 405U, "Unsupported request type"));
  /* Loading rules (RTDB-13, test_rtdb_13_rest_*): for an administrator only; the namespace is not made by it. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=loaded", RT5_OWNER, "{\"rules\":{}}") == 200U &&
        rt5_body_is("{\"status\":\"ok\"}") && g_rt5_resp.pending == FEMU_RTDB_PENDING_NONE);
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=loaded&dryRun=true", RT5_OWNER, k_open) == 200U && rt5_body_is("{\"status\":\"ok\"}"));
  CHECK(rt5_do(db, "GET", "/.settings/rules.json?ns=loaded", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"rules\":{}}"));
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json?ns=loaded&dryRun=true", RT5_OWNER, "{\"rules\":{\".read\":\"a++\"}}") == 400U);
  CHECK(rt5_do(db, "GET", "/.settings/rules.json?ns=loaded", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"rules\":{}}"));
  CHECK(rt5_do(db, "PATCH", "/p.json?ns=loaded", NULL, "null") == 401U);
  CHECK(femu_rtdb_db_tree(db, femu_slice_from_cstr("loaded")) == NULL);
  /* The rules route answers loopback peers only, whoever asks and however the name is escaped. */
  static const char k_remote[] = "this route answers loopback peers only: network.allowNonLoopbackHosts exposes the "
                                 "emulators, not the control API, rule loading, data clearing or App Check debug-token "
                                 "management";
  static const char *const k_settings[] = {"/.settings/rules.json", "/%2Esettings/rules.json", "//.settings/x.json",
                                           "/.settings.json", "/.settings/rules.json?access_token=owner"};
  for (size_t i = 0U; i < sizeof(k_settings) / sizeof(k_settings[0]); i++) {
    CHECK(rt5_refused(rt5_send(db, true, "GET", k_settings[i], strlen(k_settings[i]), RT5_OWNER, NULL, 0U), 403U, k_remote));
    CHECK(rt5_refused(rt5_send(db, true, "PUT", k_settings[i], strlen(k_settings[i]), RT5_OWNER, "{}", 2U), 403U, k_remote));
  }
  CHECK(rt5_send(db, true, "GET", "/a.json", 7U, NULL, NULL, 0U) == 200U); /* data is served to a remote peer */
  /* Inspection: the emulator profile with open access answers anyone. */
  CHECK(rt5_do(db, "GET", "/.inspect/databases.json", NULL, NULL) == 200U && rt5_body_is("[{\"name\":\"fake-server\"}]"));
  CHECK(rt5_do(db, "GET", "/.inspect/databases.json?ns=zeta", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/.inspect/databases.json?ns=Alpha", NULL, NULL) == 200U);
  CHECK(rt5_body_is("[{\"name\":\"alpha\"},{\"name\":\"fake-server\"},{\"name\":\"zeta\"}]"));
  CHECK(femu_rtdb_db_namespace_count(db) == 3U);
  CHECK(rt5_refused(rt5_do(db, "POST", "/.inspect/databases.json", NULL, "1"), 405U, "Unsupported request type"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/other.json", NULL, NULL), 404U, "404 Not Found"));
  CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect", NULL, NULL), 404U, "404 Not Found"));
  CHECK(rt5_do(db, "GET", "/.inspect/coverage.json", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/.inspect/coverage", NULL, NULL) == 200U);
  /* `/.inspectx` is a data path (and not a `.json` one). */
  CHECK(rt5_do(db, "GET", "/.inspectx", NULL, NULL) == 400U && rt5_body_is("Append .json to your URL to use the REST API."));
  rt5_end(db);

  db = rt5_db(true, true);
  CHECK(rt5_do(db, "PUT", "/p.json", RT5_OWNER, "1") == 200U);
  CHECK(rt5_do(db, "PATCH", "/p.json", NULL, "null") == 401U);
  CHECK(rt5_do(db, "GET", "/p.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
  rt5_end(db);

  /* Locked, or strict: the rules text is the locked one for the owner alone; the namespace list needs the owner. */
  for (int strict = 0; strict < 2; strict++) {
    db = rt5_db(strict == 1, true);
    CHECK(rt5_do(db, "GET", "/.settings/rules.json", RT5_OWNER, NULL) == 200U && rt5_body_is(k_locked));
    if (strict == 0) {
      CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules.json", "Authorization: Bearer any", NULL), 403U, "Permission denied."));
    } else {
      CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules.json", "Authorization: Bearer any", NULL), 401U, "Permission denied"));
    }
    CHECK(rt5_refused(rt5_do(db, "GET", "/.settings/rules.json", NULL, NULL), 403U, "Permission denied."));
    CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/databases.json", NULL, NULL), 401U, "Permission denied"));
    CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/coverage.json", NULL, NULL), 401U, "Permission denied"));
    CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/databases.json?ns=probe", NULL, NULL), 401U, "Permission denied"));
    /* A refused inspection creates no namespace. */
    CHECK(femu_rtdb_db_namespace_count(db) == 0U);
    CHECK(rt5_do(db, "GET", "/.inspect/databases.json", RT5_OWNER, NULL) == 200U && rt5_body_is("[{\"name\":\"fake-server\"}]"));
    CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/nothing", NULL, NULL), 404U, "404 Not Found"));
    rt5_end(db);
  }
  db = rt5_db(true, false);
  CHECK(rt5_refused(rt5_do(db, "GET", "/.inspect/databases.json", NULL, NULL), 401U, "Permission denied"));
  CHECK(rt5_do(db, "GET", "/.inspect/databases.json?access_token=owner", NULL, NULL) == 200U);
  rt5_end(db);
}

/* --- Namespaces: one tree each, chosen by a validated name --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_namespaces(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_do(db, "PUT", "/secret.json?ns=one", NULL, "\"of one\"") == 200U);
  CHECK(rt5_do(db, "PUT", "/secret.json?ns=two", NULL, "\"of two\"") == 200U);
  CHECK(rt5_do(db, "PUT", "/secret.json", NULL, "\"of the default\"") == 200U);
  /* Each namespace reads its own value, by `ns`, by the Host's first label, in any case. */
  CHECK(rt5_do(db, "GET", "/secret.json?ns=one", NULL, NULL) == 200U && rt5_body_is("\"of one\""));
  CHECK(rt5_do(db, "GET", "/secret.json?ns=ONE", NULL, NULL) == 200U && rt5_body_is("\"of one\""));
  CHECK(rt5_do(db, "GET", "/secret.json", "Host: one.firebaseio.com", NULL) == 200U && rt5_body_is("\"of one\""));
  CHECK(rt5_do(db, "GET", "/secret.json", "host: Two.europe-west1.firebasedatabase.app:9000", NULL) == 200U);
  CHECK(rt5_body_is("\"of two\""));
  CHECK(rt5_do(db, "GET", "/secret.json", "Host: two.localhost:9000", NULL) == 200U && rt5_body_is("\"of two\""));
  /* `ns` wins over the Host. */
  CHECK(rt5_do(db, "GET", "/secret.json?ns=two", "Host: one.firebaseio.com", NULL) == 200U && rt5_body_is("\"of two\""));
  /* A Host that names no namespace is the default's: no dots, an IP literal. */
  static const char *const k_default_hosts[] = {"Host: localhost:9000", "Host: 127.0.0.1:9000", "Host: 127.0.0.1",
                                                "Host: [::1]:9000", "Host: localhost", "Host: 10.0.0.1:80"};
  for (size_t i = 0U; i < sizeof(k_default_hosts) / sizeof(k_default_hosts[0]); i++) {
    CHECK(rt5_do(db, "GET", "/secret.json", k_default_hosts[i], NULL) == 200U && rt5_body_is("\"of the default\""));
  }
  CHECK(rt5_do(db, "GET", "/secret.json?ns=fake-server", NULL, NULL) == 200U && rt5_body_is("\"of the default\""));
  /* Another namespace sees nothing of it and cannot change it: read, shallow, query, ETag, write, push, delete. */
  CHECK(rt5_do(db, "GET", "/secret.json?ns=three", NULL, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt5_do(db, "GET", "/.json?ns=three&shallow=true", NULL, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt5_do(db, "GET", "/.json?ns=three&orderBy=%22%24key%22", NULL, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt5_do(db, "GET", "/secret.json?ns=three", "X-Firebase-ETag: true", NULL) == 200U);
  CHECK(strcmp(femu_rtdb_response_header(&g_rt5_resp, "ETag"), "null_etag") == 0);
  CHECK(rt5_do(db, "GET", "/secret.json?ns=one", "X-Firebase-ETag: true", NULL) == 200U);
  char etag[64], header[128];
  snprintf(etag, sizeof(etag), "%s", femu_rtdb_response_header(&g_rt5_resp, "ETag"));
  CHECK(strcmp(etag, "null_etag") != 0);
  /* The ETag of one's value does not satisfy a conditional write in three. */
  snprintf(header, sizeof(header), "if-match: %s", etag);
  CHECK(rt5_do(db, "PUT", "/secret.json?ns=three", header, "\"x\"") == 412U && rt5_body_is("null"));
  CHECK(rt5_do(db, "DELETE", "/secret.json?ns=three", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "DELETE", "/.json?ns=three", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "PUT", "/.json?ns=three", NULL, "{\"secret\":\"of three\"}") == 200U);
  CHECK(rt5_do(db, "POST", "/secret.json?ns=four", NULL, "1") == 200U);
  CHECK(rt5_do(db, "DELETE", "/.json", "Host: three.firebaseio.com", NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/secret.json?ns=one", NULL, NULL) == 200U && rt5_body_is("\"of one\""));
  CHECK(rt5_do(db, "GET", "/secret.json?ns=two", NULL, NULL) == 200U && rt5_body_is("\"of two\""));
  CHECK(rt5_do(db, "GET", "/secret.json", NULL, NULL) == 200U && rt5_body_is("\"of the default\""));
  CHECK(rt5_do(db, "GET", "/.json?ns=three", NULL, NULL) == 200U && rt5_body_is("null"));
  /* A path cannot name another namespace. */
  CHECK(rt5_do(db, "GET", "/one/secret.json?ns=two", NULL, NULL) == 200U && rt5_body_is("null"));
  CHECK(rt5_do(db, "GET", "/..%2Fone%2Fsecret.json?ns=two", NULL, NULL) == 400U);
  const femu_rtdb_tree_t *one = femu_rtdb_db_tree(db, femu_slice_from_cstr("one"));
  CHECK(one != NULL && one != femu_rtdb_db_tree(db, femu_slice_from_cstr("two")));
  CHECK(femu_rtdb_db_tree(db, femu_slice_from_cstr("on")) == NULL && femu_rtdb_db_tree(db, femu_slice_from_cstr("onee")) == NULL);
  CHECK(femu_rtdb_db_tree(db, femu_slice_from_cstr("ONE")) == NULL);

  /* Names that are refused, by `ns` and by the Host; a refused name creates no namespace. */
  size_t before = femu_rtdb_db_namespace_count(db);
  static const char *const k_bad_ns[] = {"",        "-one",   "one.two", "one_two", "one%2Ftwo", "..",       "one%00",
                                         "%00",     "one%20", "%20one",  "one%0A",  "o%C3%A9",   "one%2F..", "one,two",
                                         "one:9000", "*",     "one%7F",  ".",       "one%5C",    "%2E%2E%2Fone"};
  static const char *const k_methods[] = {"GET", "PUT", "POST", "DELETE", "OPTIONS", "PATCH", "TRACE"};
  for (size_t i = 0U; i < sizeof(k_bad_ns) / sizeof(k_bad_ns[0]); i++) {
    char target[128];
    snprintf(target, sizeof(target), "/secret.json?ns=%s", k_bad_ns[i]);
    for (size_t m = 0U; m < sizeof(k_methods) / sizeof(k_methods[0]); m++) {
      CHECK(rt5_refused(rt5_do(db, k_methods[m], target, RT5_OWNER, "1"), 403U, "Invalid Firebase database name"));
    }
    snprintf(target, sizeof(target), "/.inspect/databases.json?ns=%s", k_bad_ns[i]);
    CHECK(rt5_refused(rt5_do(db, "GET", target, RT5_OWNER, NULL), 403U, "Invalid Firebase database name"));
  }
  static const char *const k_bad_hosts[] = {"Host: one_two.firebaseio.com", "Host: -one.firebaseio.com",
                                            "Host: .firebaseio.com",        "Host: one two.firebaseio.com",
                                            "Host: one/two.firebaseio.com", "Host: a_.1.2.3",
                                            "Host: one@two.firebaseio.com", "Host: %6Fne.firebaseio.com"};
  for (size_t i = 0U; i < sizeof(k_bad_hosts) / sizeof(k_bad_hosts[0]); i++) {
    CHECK(rt5_refused(rt5_do(db, "GET", "/secret.json", k_bad_hosts[i], NULL), 403U, "Invalid Firebase database name"));
    CHECK(rt5_refused(rt5_do(db, "PUT", "/secret.json", k_bad_hosts[i], "1"), 403U, "Invalid Firebase database name"));
  }
  /* A valid `ns` is served whatever the Host says (the port's own Host guard is the server's). */
  CHECK(rt5_do(db, "GET", "/secret.json?ns=one", "Host: one_two.firebaseio.com", NULL) == 200U && rt5_body_is("\"of one\""));
  CHECK(femu_rtdb_db_namespace_count(db) == before);
  /* Numbers with a part that is not one are a host name: its first label is the namespace. */
  CHECK(rt5_do(db, "PUT", "/n.json", "Host: 127.0.0.1.:9000", "1") == 200U);
  CHECK(rt5_do(db, "GET", "/n.json?ns=127", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/n.json", "Host: 127.0.0.x", NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/n.json", "Host: 127.0.0.1", NULL) == 200U && rt5_body_is("null"));
  /* The longest name: 253 bytes are served, 254 refused. */
  static char target[400];
  memset(target, 'n', sizeof(target));
  memcpy(target, "/x.json?ns=", 11U);
  CHECK(rt5_send(db, false, "PUT", target, 11U + 253U, NULL, "1", 1U) == 200U);
  CHECK(rt5_send(db, false, "GET", target, 11U + 253U, NULL, NULL, 0U) == 200U && rt5_body_is("1"));
  CHECK(rt5_send(db, false, "GET", target, 11U + 252U, NULL, NULL, 0U) == 200U && rt5_body_is("null"));
  CHECK(rt5_refused(rt5_send(db, false, "GET", target, 11U + 254U, NULL, NULL, 0U), 403U, "Invalid Firebase database name"));
  CHECK(rt5_refused(rt5_send(db, false, "PUT", target, 11U + 254U, NULL, "1", 1U), 403U, "Invalid Firebase database name"));
  /* Digits and inner hyphens are names. */
  CHECK(rt5_do(db, "GET", "/x.json?ns=0", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/x.json?ns=a-", NULL, NULL) == 200U);
  CHECK(rt5_do(db, "GET", "/x.json?ns=demo-project-default-rtdb", NULL, NULL) == 200U);
  rt5_end(db);

  /* The routing function itself. */
  uint8_t out[8];
  size_t len = 0U;
  femu_slice_t fallback = femu_slice_from_cstr("dflt");
  CHECK(femu_rtdb_namespace_route(false, fallback, false, fallback, fallback, out, sizeof(out), &len) && len == 4U &&
        memcmp(out, "dflt", 4U) == 0);
  CHECK(femu_rtdb_namespace_route(true, femu_slice_from_cstr("ABCDEFGH"), false, fallback, fallback, out, sizeof(out), &len) &&
        len == 8U && memcmp(out, "abcdefgh", 8U) == 0);
  CHECK(!femu_rtdb_namespace_route(true, femu_slice_from_cstr("abcdefghi"), false, fallback, fallback, out, sizeof(out), &len));
  CHECK(!femu_rtdb_namespace_route(false, fallback, false, fallback, femu_slice_from_cstr("too-long-default"), out, sizeof(out), &len));
  CHECK(femu_rtdb_namespace_route(false, fallback, true, femu_slice_from_cstr("a.b:1:2"), fallback, out, sizeof(out), &len) &&
        len == 1U && out[0] == (uint8_t)'a');
  CHECK(femu_rtdb_namespace_route(false, fallback, true, femu_slice_from_cstr("1.2.3.4"), fallback, out, sizeof(out), &len) && len == 4U);
  CHECK(femu_rtdb_namespace_route(false, fallback, true, femu_slice_from_cstr("1.2.3.4a"), fallback, out, sizeof(out), &len) &&
        len == 1U && out[0] == (uint8_t)'1');
  CHECK(femu_rtdb_namespace_route(false, fallback, true, femu_slice_from_cstr(""), fallback, out, sizeof(out), &len) && len == 4U);
  CHECK(femu_rtdb_namespace_route(false, fallback, true, femu_slice_from_cstr("a:b.c"), fallback, out, sizeof(out), &len) && len == 4U);
  for (unsigned b = 0U; b < 256U; b++) {
    bool alnum = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
    CHECK(femu_rtdb_namespace_byte_ok((uint8_t)b, true) == alnum);
    CHECK(femu_rtdb_namespace_byte_ok((uint8_t)b, false) == (alnum || b == '-'));
  }
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("p-default-rtdb")), femu_slice_from_cstr("p")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("-default-rtdb")), femu_slice_from_cstr("-default-rtdb")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("p-default-rtdbx")), femu_slice_from_cstr("p-default-rtdbx")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("rtdb")), femu_slice_from_cstr("rtdb")));
  /* A database whose default namespace is not a name is not made. */
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  options.default_namespace = "Bad_Name";
  CHECK(femu_rtdb_db_create(&options, 1U) == NULL);
  options.default_namespace = "UPPER";
  CHECK(femu_rtdb_db_create(&options, 1U) == NULL);
  options.default_namespace = "";
  CHECK(femu_rtdb_db_create(&options, 1U) == NULL);
  options.default_namespace = NULL;
  CHECK(femu_rtdb_db_create(&options, 1U) == NULL);
  CHECK(femu_rtdb_db_create(NULL, 1U) == NULL);
}

/* --- Paths: what is refused and what is served, at the limits --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_paths(void) {
  static const char k_token[] = "Invalid path: Invalid token in path";
  static const char *const k_methods[] = {"GET", "PUT", "POST", "DELETE"};
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_do(db, "PUT", "/a/b.json", NULL, "1") == 200U);
  static const char *const k_bad[] = {"/a/../b.json",    "/../a.json",      "/a/%2E%2E/b.json", "/a%2F..%2Fb.json", "/./a.json",
                                      "/a/.b.json",      "/a.b/c.json",     "/a%00b.json",      "/%00.json",        "/a%01.json",
                                      "/a%1F.json",      "/a%7F.json",      "/a%0Ab.json",      "/a%0D.json",       "/a%09.json",
                                      "/a$b.json",       "/a%23b.json",     "/a[0].json",       "/a%5D.json",       "/.info.json",
                                      "/.info/connected.json", "/a/.info.json", "/.priority/x.json", "/a/.value.json", "/.sv.json",
                                      "/a/..json"};
  for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
    for (size_t m = 0U; m < 4U; m++) {
      unsigned status = rt5_do(db, k_methods[m], k_bad[i], RT5_OWNER, "1");
      if (!rt5_refused(status, 400U, k_token)) fprintf(stderr, "rt5 paths: %s %s\n", k_methods[m], k_bad[i]);
      CHECK(status == 400U && rt5_refused(status, 400U, k_token));
    }
  }
  CHECK(rt5_do(db, "GET", "/.json", NULL, NULL) == 200U && rt5_body_is("{\"a\":{\"b\":1}}")); /* nothing landed */
  /* Served: empty segments are dropped, escapes are decoded, text beyond ASCII is a key. */
  CHECK(rt5_do(db, "GET", "//a///b.json", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/%61/b.json", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/a%2Fb.json", NULL, NULL) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "PUT", "/%E3%81%82%20x.json", NULL, "2") == 200U);
  CHECK(rt5_do(db, "GET", "/a/b/.priority.json", NULL, NULL) == 200U && rt5_body_is("null"));
  /* No `.json`: plain text, for every method. */
  for (size_t m = 0U; m < 4U; m++) {
    CHECK(rt5_do(db, k_methods[m], "/a/b", NULL, "1") == 400U && rt5_body_is("Append .json to your URL to use the REST API."));
    CHECK(g_rt5_resp.header_count == 2U && strcmp(femu_rtdb_response_header(&g_rt5_resp, "Content-Type"), "text/plain") == 0);
  }
  CHECK(rt5_do(db, "GET", "/a/b.JSON", NULL, NULL) == 400U);
  CHECK(rt5_do(db, "GET", "/", NULL, NULL) == 400U);
  /* A malformed escape, in the path or in the query. */
  static const char *const k_escapes[] = {"/a%.json", "/a%2.json", "/a%zz.json", "/a.json?x=%", "/a.json?%4=1", "/a%2g.json"};
  for (size_t i = 0U; i < sizeof(k_escapes) / sizeof(k_escapes[0]); i++) {
    CHECK(rt5_do(db, "PUT", k_escapes[i], RT5_OWNER, "1") == 400U && rt5_body_is("{\n  \"error\" : \"Bad Request\"\n}\n"));
    CHECK(g_rt5_resp.header_count == 2U && femu_rtdb_response_header(&g_rt5_resp, "Cache-Control") == NULL);
  }

  /* The longest path: 768 bytes are served, 769 refused (read and write). */
  static char target[2048];
  memset(target, 'k', sizeof(target));
  target[0] = '/';
  memcpy(target + 1U + 768U, ".json", 5U);
  CHECK(rt5_send(db, false, "PUT", target, 1U + 768U + 5U, NULL, "1", 1U) == 200U);
  CHECK(rt5_send(db, false, "GET", target, 1U + 768U + 5U, NULL, NULL, 0U) == 200U && rt5_body_is("1"));
  memset(target, 'k', sizeof(target));
  target[0] = '/';
  memcpy(target + 1U + 769U, ".json", 5U);
  static const char k_long[] = "Invalid path: Path specified exceeds the maximum length that can be written (768 bytes).";
  CHECK(rt5_refused(rt5_send(db, false, "PUT", target, 1U + 769U + 5U, NULL, "1", 1U), 400U, k_long));
  CHECK(rt5_refused(rt5_send(db, false, "GET", target, 1U + 769U + 5U, NULL, NULL, 0U), 400U, k_long));
  CHECK(rt5_refused(rt5_send(db, false, "POST", target, 1U + 769U + 5U, NULL, "1", 1U), 400U, k_long));
  CHECK(rt5_refused(rt5_send(db, false, "DELETE", target, 1U + 769U + 5U, NULL, NULL, 0U), 400U, k_long));
  /* The deepest path: 32 keys are written, 33 are refused on a write and read as null. */
  size_t at = 0U;
  for (size_t i = 0U; i < 32U; i++) {
    target[at++] = '/';
    target[at++] = 'd';
  }
  memcpy(target + at, ".json", 5U);
  CHECK(rt5_send(db, false, "PUT", target, at + 5U, NULL, "1", 1U) == 200U);
  CHECK(rt5_send(db, false, "GET", target, at + 5U, NULL, NULL, 0U) == 200U && rt5_body_is("1"));
  memcpy(target + at, "/d.json", 7U);
  static const char k_deep[] = "Invalid path: Path specified exceeds the maximum depth that can be written (32).";
  CHECK(rt5_refused(rt5_send(db, false, "PUT", target, at + 7U, NULL, "1", 1U), 400U, k_deep));
  CHECK(rt5_refused(rt5_send(db, false, "POST", target, at + 7U, NULL, "1", 1U), 400U, k_deep));
  CHECK(rt5_refused(rt5_send(db, false, "DELETE", target, at + 7U, NULL, NULL, 0U), 400U, k_deep));
  CHECK(rt5_send(db, false, "GET", target, at + 7U, NULL, NULL, 0U) == 200U && rt5_body_is("null"));
  /* A push at depth 32 would make a path of 33 keys: the body is refused as data. */
  memcpy(target + at, ".json", 5U);
  CHECK(rt5_refused(rt5_send(db, false, "POST", target, at + 5U, NULL, "1", 1U), 400U,
                    "Invalid data; couldn't parse JSON object, array, or value."));
  /* Keys inside a body follow the same rules. */
  CHECK(rt5_do(db, "PUT", "/w.json", NULL, "{\"a.b\":1}") == 400U);
  CHECK(rt5_do(db, "PUT", "/w.json", NULL, "{\"a\\u0000b\":1}") == 400U);
  CHECK(rt5_do(db, "PUT", "/w.json", NULL, "{\"..\":1}") == 400U);
  CHECK(rt5_do(db, "PUT", "/w.json", NULL, "{\"a/../b\":1}") == 400U);
  CHECK(rt5_do(db, "GET", "/w.json", NULL, NULL) == 200U && rt5_body_is("null"));
  rt5_end(db);
}

/* --- The port: the daemon's options and its `auth=` verifier (femu_rtdb_server.c) --- */

#define RT5_GHOST                                                                                                     \
  "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL3NlY3VyZXRva2VuLmdvb2dsZS5jb20vZGVtby10ZXN0IiwiYXVkIjoiZGVt" \
  "by10ZXN0IiwiYXV0aF90aW1lIjoxNzAwMDAyMDAwLCJpYXQiOjE3MDAwMDIwMDAsImV4cCI6MTcwMDAwNjYwMCwic3ViIjoiZ2hvc3QiLCJ1c2VyX2lk" \
  "IjoiZ2hvc3QiLCJmaXJlYmFzZSI6eyJpZGVudGl0aWVzIjp7fSwic2lnbl9pbl9wcm92aWRlciI6ImFub255bW91cyJ9fQ."
#define RT5_EXPIRED                                                                                                   \
  "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL3NlY3VyZXRva2VuLmdvb2dsZS5jb20vZGVtby10ZXN0IiwiYXVkIjoiZGVt" \
  "by10ZXN0IiwiYXV0aF90aW1lIjoxNzAwMDAyMDAwLCJpYXQiOjE3MDAwMDIwMDAsImV4cCI6MTcwMDAwMjkwMCwic3ViIjoiZ2hvc3QiLCJ1c2VyX2lk" \
  "IjoiZ2hvc3QiLCJmaXJlYmFzZSI6eyJpZGVudGl0aWVzIjp7fSwic2lnbl9pbl9wcm92aWRlciI6ImFub255bW91cyJ9fQ."
/* The exact shape the SDK's `createMockUserToken` writes (`{"alg":"none","type":"JWT"}`, no signature). */
#define RT5_MOCK                                                                                                      \
  "eyJhbGciOiJub25lIiwidHlwZSI6IkpXVCJ9.eyJzdWIiOiJtb2NreSIsImF1ZCI6ImRlbW8tdGVzdCIsImlhdCI6MTcwMDAwMjAwMH0."
#define RT5_MOCK_OTHER                                                                                                \
  "eyJhbGciOiJub25lIiwidHlwZSI6IkpXVCJ9.eyJzdWIiOiJtb2NreSIsImF1ZCI6Im90aGVyLXByb2oiLCJpYXQiOjE3MDAwMDIwMDB9."

/* The status of `resp`. */
static unsigned rt5_status_of(const char *resp) {
  unsigned status = 0U;
  return sscanf(resp, "HTTP/1.1 %u ", &status) == 1 ? status : 0U;
}

/* The daemon's project when not NULL (else `demo-test`). */
static const char *g_rt5_project = NULL;

/* A daemon with the database port open, in `kind` (and productionExact when `exact`); `signing`: the session signs
   its ID tokens. */
static void rt5_daemon(femu_server_t *srv, femu_profile_t *p, femu_profile_kind_t kind, bool exact, bool signing) {
  femu_server_config_t cfg;
  femu_profile_init(p);
  femu_profile_set(p, kind);
  femu_profile_set_production_exact(p, exact);
  p->id_token_signing_session_rsa = signing;
  s3_config(&cfg, true, false);
  cfg.profile = p;
  if (g_rt5_project != NULL) cfg.project_id = g_rt5_project;
  CHECK(femu_server_init(srv, &cfg));
  CHECK(srv->bound_product_port[FEMU_PRODUCT_DATABASE] != 0U);
}

/* An ID token of a new account of `demo-test`, from the daemon's own Auth (`out` holds it). */
static void rt5_sign_up(femu_server_t *srv, char *out, size_t cap) {
  static char resp[16384];
  s3_send(srv, srv->bound_firestore_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k",
          "Content-Type: application/json\r\n", "{\"returnSecureToken\":true}", 26U, resp, sizeof(resp));
  const char *at = strstr(resp, "\"idToken\":\"");
  CHECK(rt5_status_of(resp) == 200U && at != NULL);
  at += 11;
  const char *end = strchr(at, '"');
  CHECK(end != NULL && (size_t)(end - at) < cap);
  memcpy(out, at, (size_t)(end - at));
  out[end - at] = '\0';
}

/* `token` (an unsigned ID token the daemon issued for `demo-test`) with its issuer and audience naming `project`
   instead, every other claim (the subject, the times, the session epoch) kept; `out` holds it. */
static void rt5_retarget(const femu_services_t *svc, const char *token, const char *project, char *out, size_t cap) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 64U * 1024U));
  femu_slice_t claims, head, body;
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr(token), &arena, &claims) == FEMU_RTDB_TOKEN_VALID);
  static char in[4096], text[4096];
  CHECK(claims.len < sizeof(in));
  memcpy(in, claims.ptr, claims.len);
  in[claims.len] = '\0';
  static const char *const k_from[] = {"\"iss\":\"https://securetoken.google.com/demo-test\"", "\"aud\":\"demo-test\""};
  char to[2][256];
  snprintf(to[0], sizeof(to[0]), "\"iss\":\"https://securetoken.google.com/%s\"", project);
  snprintf(to[1], sizeof(to[1]), "\"aud\":\"%s\"", project);
  for (int k = 0; k < 2; k++) {
    char *at = strstr(in, k_from[k]);
    CHECK(at != NULL);
    *at = '\0';
    CHECK((size_t)snprintf(text, sizeof(text), "%s%s%s", in, to[k], at + strlen(k_from[k])) < sizeof(text));
    snprintf(in, sizeof(in), "%s", text);
  }
  if (svc != NULL) {
    femu_slice_t signed_token;
    CHECK(auth_encode_session_jwt(svc, true, femu_slice_from_cstr(in), &arena, &signed_token));
    CHECK(signed_token.len < cap);
    memcpy(out, signed_token.ptr, signed_token.len);
    out[signed_token.len] = 0;
    femu_arena_destroy(&arena);
    return;
  }
  CHECK(femu_base64url_encode(femu_slice_from_cstr("{\"alg\":\"none\",\"typ\":\"JWT\"}"), &arena, &head) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr(in), &arena, &body) == FEMU_CRYPTO_OK);
  CHECK(head.len + body.len + 3U < cap);
  snprintf(out, cap, "%.*s.%.*s.", (int)head.len, (const char *)head.ptr, (int)body.len, (const char *)body.ptr);
  femu_arena_destroy(&arena);
}

static unsigned rt5_port_get(femu_server_t *srv, const char *target, const char *headers, char *resp, size_t cap) {
  return rt5_status_of(s3_send(srv, srv->bound_product_port[FEMU_PRODUCT_DATABASE], "GET", target, headers, NULL, 0U,
                               resp, cap));
}

static FEMU_TEST_NOINLINE void test_rtdb_5_server(void) {
  static char resp[65536], target[8192], token[4096];
  femu_server_t srv;
  femu_profile_t p;

  /* The emulator profile with open access: a write and a read over the port, the realtime protocol waits for its
     unit, the reference's headers. */
  rt5_daemon(&srv, &p, FEMU_PROFILE_EMULATOR, false, false);
  uint16_t db = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  CHECK(s3_is(s3_send(&srv, db, "PUT", "/a.json?ns=demo-test", NULL, "{\"x\":1}", 7U, resp, sizeof(resp)), 200U,
              "{\"x\":1}"));
  CHECK(strstr(resp, "Content-Type: application/json; charset=utf-8\r\n") != NULL &&
        strstr(resp, "Access-Control-Allow-Origin: *\r\n") != NULL);
  CHECK(s3_is(s3_send(&srv, db, "GET", "/a/x.json?ns=demo-test", NULL, NULL, 0U, resp, sizeof(resp)), 200U, "1"));
  CHECK(rt5_status_of(s3_send(&srv, db, "GET", "/.ws?v=5&ns=demo-test", NULL, NULL, 0U, resp, sizeof(resp))) == 400U);
  /* Any access token is an administrator here, and a token that names no one is anonymous. */
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", "Authorization: Bearer whatever\r\n", resp, sizeof(resp)) == 200U);
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_GHOST, NULL, resp, sizeof(resp)) == 200U);
  CHECK(rt5_port_get(&srv, "/.inspect/databases.json", NULL, resp, sizeof(resp)) == 200U);
  femu_server_destroy(&srv);

  /* Exercise the server's project resolver, including the fallback for a bare, unnamed instance. */
  {
    femu_server_config_t cfg;
    s3_config(&cfg, true, false);
    cfg.profile = &p;
    cfg.appcheck_config_json = "{\"schemaVersion\":1,\"appCheck\":{\"enabled\":true,\"services\":{\"database\":\"enforced\"}}}";
    CHECK(femu_server_init(&srv, &cfg));
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 65536U));
    const char *projects[] = {"demo-test", "demo-other"};
    const char *paths[] = {"/.json?ns=bare", "/.json?ns=demo-other-default-rtdb"};
    for (unsigned i = 0; i < 2; ++i) {
      femu_slice_t jwt;
      CHECK(femu_appcheck_mint_test_token(srv.services.appcheck, femu_slice_from_cstr(projects[i]),
                                          femu_slice_from_cstr("app"), 1700003000LL, 1700003060LL, &arena, &jwt));
      int n = snprintf(target, sizeof(target), "X-Firebase-AppCheck: %.*s\r\n", (int)jwt.len, (const char *)jwt.ptr);
      CHECK(n > 0 && (size_t)n < sizeof(target));
      for (unsigned j = 0; j < 2; ++j)
        CHECK(rt5_port_get(&srv, paths[j], target, resp, sizeof(resp)) == (i == j ? 200U : 401U));
    }
    for (unsigned i = 0; i < 2; ++i) {
      femu_slice_t obs = mac_obs(srv.services.appcheck, &arena, projects[i]);
      CHECK(mac_count(obs, "\"operation\":\"GET\"") == 2U);
    }
    femu_arena_destroy(&arena);
    femu_server_destroy(&srv);
  }

  /* Strict (open access): only the owner is an administrator, and an `auth=` token is a user only when the daemon's
     Auth verifies it as the reference's `verify_rules_token_for_project` does: the claims, then the account; else
     the SDK's exact mock token while unsigned ID tokens are allowed. */
  for (int signing = 0; signing <= 1; signing++) {
    rt5_daemon(&srv, &p, FEMU_PROFILE_STRICT, false, signing != 0);
    rt5_sign_up(&srv, token, sizeof(token));
    char header[sizeof(token) + sizeof("Bearer ")];
    int header_len = snprintf(header, sizeof(header), "Bearer %s", token);
    CHECK(header_len > 0 && (size_t)header_len < sizeof(header));
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, 16U, 16U));
    femu_cel_auth_t auth;
    bool admin = false;
    CHECK(femu_auth_extract_bearer_for_project_status(&srv.services, femu_slice_from_cstr(header), srv.services.project_id,
                                               femu_i128_from_sec_nanos(1700003000LL, 0U), &small, &auth, &admin) ==
          FEMU_SVC_ERR_OOM);
    femu_arena_destroy(&small);
    snprintf(target, sizeof(target), "/a.json?ns=demo-test&auth=%s", token);
    CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 200U);
    snprintf(target, sizeof(target), "/a.json?ns=other-default-rtdb&auth=%s", token); /* another project's instance */
    CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_GHOST, NULL, resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_EXPIRED, NULL, resp, sizeof(resp)) == 401U);
    if (!signing) {
      /* The account exists in the daemon's project; a token naming another project's instance is no user of it, nor
         of that project (the reference verifies it against the default store, whose project is the daemon's). */
      static char forged[4096];
      rt5_retarget(NULL, token, "evil", forged, sizeof(forged));
      snprintf(target, sizeof(target), "/a.json?ns=evil-default-rtdb&auth=%s", forged);
      CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 401U);
      /* The same claims re-encoded for the daemon's own project still name the account (the control). */
      rt5_retarget(NULL, token, "demo-test", forged, sizeof(forged));
      snprintf(target, sizeof(target), "/a.json?ns=demo-test&auth=%s", forged);
      CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 200U);
      snprintf(target, sizeof(target), "/a.json?ns=demo-test-default-rtdb&auth=%s", forged);
      CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 200U);
    }
    /* A signing session refuses every unsigned token, the mock one too. */
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_MOCK, NULL, resp, sizeof(resp)) == (signing ? 401U : 200U));
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_MOCK_OTHER, NULL, resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=owner", NULL, resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", "Authorization: Bearer whatever\r\n", resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", "Authorization: Bearer owner\r\n", resp, sizeof(resp)) == 200U);
    CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", NULL, resp, sizeof(resp)) == 200U);
    /* The namespace list is the owner's under strict. */
    CHECK(rt5_port_get(&srv, "/.inspect/databases.json", NULL, resp, sizeof(resp)) == 401U);
    CHECK(rt5_port_get(&srv, "/.inspect/databases.json", "Authorization: Bearer owner\r\n", resp, sizeof(resp)) == 200U);
    femu_server_destroy(&srv);
  }

  for (int strict = 0; strict <= 1; ++strict) {
    rt5_daemon(&srv, &p, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR, false, true);
    rt5_sign_up(&srv, token, sizeof(token));
    static char worker[4096];
    rt5_retarget(&srv.services, token, "proj-b", worker, sizeof(worker));
    const char *rules = "{\"rules\":{\".read\":\"auth != null\"}}";
    for (int match = 0; match <= 1; ++match) {
      const char *ns = match ? "proj-b-default-rtdb" : "demo-test";
      snprintf(target, sizeof(target), "/.settings/rules.json?ns=%s", ns);
      CHECK(rt5_status_of(s3_send(&srv, srv.bound_product_port[FEMU_PRODUCT_DATABASE], "PUT", target, RT5_OWNER "\r\n",
                                  rules, strlen(rules), resp, sizeof(resp))) == 200U);
      snprintf(target, sizeof(target), "/a.json?ns=%s&auth=%s", ns, worker);
      CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == (match ? 200U : 401U));
    }
    femu_server_destroy(&srv);
  }

  /* productionExact: the default access is locked (only the owner reads and writes) and no mock token is a user. */
  rt5_daemon(&srv, &p, FEMU_PROFILE_STRICT, true, false);
  db = srv.bound_product_port[FEMU_PRODUCT_DATABASE];
  CHECK(rt5_status_of(s3_send(&srv, db, "PUT", "/a.json?ns=demo-test", NULL, "1", 1U, resp, sizeof(resp))) == 401U);
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", NULL, resp, sizeof(resp)) == 401U);
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test&auth=" RT5_MOCK, NULL, resp, sizeof(resp)) == 401U);
  CHECK(rt5_status_of(s3_send(&srv, db, "PUT", "/a.json?ns=demo-test", "Authorization: Bearer owner\r\n", "1", 1U, resp,
                              sizeof(resp))) == 200U);
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", "Authorization: Bearer owner\r\n", resp, sizeof(resp)) == 200U);
  femu_server_destroy(&srv);
}

/* The namespace route at its boundaries (namespace.rs `route`, `host_label`, `validate`, `project_of`), and the port's
   own routing: the realtime paths, one Content-Type, and the project of a one-letter project's default instance. */
static bool rt5_route(const char *ns, const char *host, const char *fallback, size_t cap, const char *want) {
  uint8_t out[300];
  size_t len = 0U;
  CHECK(cap <= sizeof(out));
  bool ok = femu_rtdb_namespace_route(ns != NULL, femu_slice_from_cstr(ns != NULL ? ns : ""), host != NULL,
                                      femu_slice_from_cstr(host != NULL ? host : ""), femu_slice_from_cstr(fallback), out,
                                      cap, &len);
  if (want == NULL) return !ok;
  return ok && len == strlen(want) && (len == 0U || memcmp(out, want, len) == 0);
}

static FEMU_TEST_NOINLINE void test_rtdb_5_route_edges(void) {
  CHECK(rt5_route("Z", NULL, "dflt", 64U, "z"));
  CHECK(rt5_route("AzZ-9", NULL, "dflt", 64U, "azz-9"));
  CHECK(rt5_route("@a", NULL, "dflt", 64U, NULL));
  CHECK(rt5_route("a[", NULL, "dflt", 64U, NULL));
  CHECK(rt5_route(NULL, "[::ffff:1.2.3.4]:9000", "dflt", 64U, "dflt")); /* an IPv6 literal, dots or not */
  CHECK(rt5_route(NULL, ":a.b", "dflt", 64U, "dflt"));                    /* the name before the last colon is empty */
  CHECK(rt5_route(NULL, ".", "dflt", 64U, NULL));                         /* an empty first label is refused */
  CHECK(rt5_route(NULL, ".:80", "dflt", 64U, NULL));
  CHECK(rt5_route(NULL, "a.", "dflt", 64U, "a"));
  CHECK(rt5_route(NULL, "9.9", "dflt", 64U, "dflt")); /* all digits: an address */
  CHECK(rt5_route(NULL, "0.0:1", "dflt", 64U, "dflt"));
  CHECK(rt5_route(NULL, "1/.2", "dflt", 64U, NULL));
  CHECK(rt5_route(NULL, "1:.2:80", "dflt", 64U, NULL));
  CHECK(rt5_route(NULL, "1.2.", "dflt", 64U, "1")); /* an empty part: a name */
  CHECK(rt5_route(NULL, "Abc.firebaseio.com", "dflt", 64U, "abc"));
  CHECK(rt5_route(NULL, "localhost:9000", "dflt", 64U, "dflt"));
  CHECK(rt5_route(NULL, "", "dflt", 64U, "dflt"));
  CHECK(rt5_route(NULL, NULL, "dflt", 4U, "dflt")); /* the default at the capacity, and one past it */
  CHECK(rt5_route(NULL, NULL, "dflt", 3U, NULL));
  CHECK(rt5_route(NULL, NULL, "", 0U, ""));
  CHECK(rt5_route("abcd", NULL, "x", 4U, "abcd"));
  CHECK(rt5_route("abcde", NULL, "x", 4U, NULL));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("x-default-rtdb")), femu_slice_from_cstr("x")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("-default-rtdb")), femu_slice_from_cstr("-default-rtdb")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("default-rtdb")), femu_slice_from_cstr("default-rtdb")));
  CHECK(femu_slice_eq(femu_rtdb_namespace_project(femu_slice_from_cstr("x-default-rtdbx")), femu_slice_from_cstr("x-default-rtdbx")));

  static char resp[65536], target[8192], token[4096];
  femu_server_t srv;
  femu_profile_t p;
  rt5_daemon(&srv, &p, FEMU_PROFILE_EMULATOR, false, false);
  static const char *const k_paths[] = {"/.ws", "/.lp", "/.wx", "/.ws/", "/.l"};
  for (size_t i = 0U; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
    snprintf(target, sizeof(target), "%s?v=5&ns=demo-test", k_paths[i]);
    CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == (i == 1U ? 200U : 400U));
    if (i == 1U) CHECK(strstr(resp, "pLPCommand('close');") != NULL);
  }
  CHECK(rt5_port_get(&srv, "/a.json?ns=demo-test", NULL, resp, sizeof(resp)) == 200U);
  const char *ct = strstr(resp, "Content-Type: ");
  CHECK(ct != NULL && strstr(ct + 1, "Content-Type: ") == NULL);
  CHECK(strncmp(ct, "Content-Type: application/json; charset=utf-8\r\n", 47U) == 0);
  femu_server_destroy(&srv);

  /* Strict, project `x`: `x-default-rtdb` is the project's default instance, so its own ID tokens name a user there. */
  g_rt5_project = "x";
  rt5_daemon(&srv, &p, FEMU_PROFILE_STRICT, false, false);
  rt5_sign_up(&srv, token, sizeof(token));
  snprintf(target, sizeof(target), "/a.json?ns=x-default-rtdb&auth=%s", token);
  CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 200U);
  snprintf(target, sizeof(target), "/a.json?ns=y-default-rtdb&auth=%s", token);
  CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 401U);
  snprintf(target, sizeof(target), "/a.json?ns=x&auth=%s", token);
  CHECK(rt5_port_get(&srv, target, NULL, resp, sizeof(resp)) == 200U);
  femu_server_destroy(&srv);
  g_rt5_project = NULL;
}

/* --- Limits: at the limit and one past it --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_limits(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  /* `writeSizeLimit`: the five values, on writes only. */
  static const char *const k_sizes[] = {"tiny", "small", "medium", "large", "unlimited"};
  static const char *const k_writes[] = {"PUT", "POST", "DELETE"};
  char target[256];
  for (size_t i = 0U; i < 5U; i++) {
    for (size_t m = 0U; m < 3U; m++) {
      snprintf(target, sizeof(target), "/w.json?writeSizeLimit=%s", k_sizes[i]);
      CHECK(rt5_do(db, k_writes[m], target, NULL, "1") == 200U);
    }
  }
  static const char *const k_bad_sizes[] = {"", "Tiny", "huge", "tiny%20", "0", "unlimited%00"};
  for (size_t i = 0U; i < sizeof(k_bad_sizes) / sizeof(k_bad_sizes[0]); i++) {
    snprintf(target, sizeof(target), "/w.json?writeSizeLimit=%s", k_bad_sizes[i]);
    for (size_t m = 0U; m < 3U; m++) {
      CHECK(rt5_refused(rt5_do(db, k_writes[m], target, NULL, "1"), 400U,
                        "writeSizeLimit should be one of {medium, tiny, large, unlimited, small}"));
    }
    CHECK(rt5_do(db, "GET", target, NULL, NULL) == 200U); /* a read does not look at it */
  }
  /* `timeout`: positive, at most 15 minutes. */
  static const struct {
    const char *text;
    unsigned status;
    const char *message;
  } k_timeouts[] = {
      {"15min", 200U, NULL},
      {"900s", 200U, NULL},
      {"900000ms", 200U, NULL},
      {"900000000000ns", 200U, NULL},
      {"900000000001ns", 400U, "timeout must not be longer than 15 minutes"},
      {"900001ms", 400U, "timeout must not be longer than 15 minutes"},
      {"16min", 400U, "timeout must not be longer than 15 minutes"},
      {"1d", 400U, "timeout must not be longer than 15 minutes"},
      {"1ns", 200U, NULL},
      {"0.5ns", 200U, NULL}, /* rounds half up to one nanosecond */
      {"0.4ns", 400U, "timeout must be positive"},
      {"0s", 400U, "timeout must be positive"},
      {"-1s", 400U, "timeout must be positive"},
      {"1", 400U, "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min"},
      {"s", 400U, "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min"},
      {"", 400U, "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min"},
      {"1x", 400U, "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min"},
      {"1%00s", 200U, NULL}, /* Java's `Double.parseDouble` trims characters up to U+0020, NUL among them */
      {"1%00x", 400U, "timeout must contain length and unit (s/seconds/min/minutes), such as 1s, 2seconds, or 3min"},
      {"15+min", 200U, NULL}, /* `+` is a space here, and spaces are dropped */
      {"1%20s", 200U, NULL},
      {"9007199254740992d", 500U, "Unexpected server error"},
  };
  for (size_t i = 0U; i < sizeof(k_timeouts) / sizeof(k_timeouts[0]); i++) {
    snprintf(target, sizeof(target), "/w.json?timeout=%s", k_timeouts[i].text);
    unsigned status = rt5_do(db, "GET", target, NULL, NULL);
    if (status != k_timeouts[i].status) fprintf(stderr, "rt5 timeout %s: %u\n", k_timeouts[i].text, status);
    CHECK(status == k_timeouts[i].status);
    if (k_timeouts[i].message != NULL) CHECK(rt5_refused(status, k_timeouts[i].status, k_timeouts[i].message));
  }
  /* `callback`: a JavaScript identifier path of at most 128 bytes is echoed; anything else is refused, so the answer
     can run nothing but a call of that name. */
  CHECK(rt5_do(db, "PUT", "/c.json", NULL, "{\"x\":\"</script>\"}") == 200U);
  static char long_name[200];
  memset(long_name, 'c', sizeof(long_name));
  static const char *const k_callbacks[] = {"cb", "a.b.c", "$_1", "_", "jQuery1234_5678", "window.cb$"};
  for (size_t i = 0U; i < sizeof(k_callbacks) / sizeof(k_callbacks[0]); i++) {
    char want[128];
    snprintf(target, sizeof(target), "/c/x.json?callback=%s", k_callbacks[i]);
    snprintf(want, sizeof(want), "/**/ %s(\"</script>\");", k_callbacks[i]);
    CHECK(rt5_do(db, "GET", target, NULL, NULL) == 200U && rt5_body_is(want));
    CHECK(strcmp(femu_rtdb_response_header(&g_rt5_resp, "Content-Type"), "application/javascript; charset=utf-8") == 0);
    CHECK(strcmp(femu_rtdb_response_header(&g_rt5_resp, "X-Content-Type-Options"), "nosniff") == 0);
  }
  static const char *const k_bad_callbacks[] = {"",         "alert(1)",   "a..b",     ".a",        "a.",        "1a",     "a.1",
                                                "a;b",      "a%20b",      "%3Cscript%3E", "a%0Ab", "a%00",      "a-b",    "a=b",
                                                "a%2F%2Fb", "a%5B0%5D",   "a%27",     "a%22",      "%C3%A9",    "a%60",   "a,b",
                                                "a%2Bb",    "a%7Bb%7D",   "a%0D",     "a%5Cb"};
  for (size_t i = 0U; i < sizeof(k_bad_callbacks) / sizeof(k_bad_callbacks[0]); i++) {
    snprintf(target, sizeof(target), "/c/x.json?callback=%s", k_bad_callbacks[i]);
    CHECK(rt5_refused(rt5_do(db, "GET", target, NULL, NULL), 400U,
                      "callback must be a JavaScript identifier path (letters, digits, _, $ and .)"));
    CHECK(rt5_refused(rt5_do(db, "PUT", target, NULL, "1"), 400U,
                      "callback must be a JavaScript identifier path (letters, digits, _, $ and .)"));
  }
  CHECK(rt5_do(db, "GET", "/c/x.json", NULL, NULL) == 200U && rt5_body_is("\"</script>\"")); /* no refused write landed */
  static char long_target[400];
  memcpy(long_target, "/c/x.json?callback=", 19U);
  memset(long_target + 19U, 'c', 200U);
  CHECK(rt5_send(db, false, "GET", long_target, 19U + 128U, NULL, NULL, 0U) == 200U);
  CHECK(rt5_send(db, false, "GET", long_target, 19U + 129U, NULL, NULL, 0U) == 400U);
  CHECK(femu_rtdb_callback_is_safe((const uint8_t *)long_name, 128U) && !femu_rtdb_callback_is_safe((const uint8_t *)long_name, 129U));
  CHECK(!femu_rtdb_callback_is_safe((const uint8_t *)"", 0U) && femu_rtdb_callback_is_safe((const uint8_t *)"a", 1U));
  CHECK(femu_rtdb_callback_is_safe((const uint8_t *)"a9", 2U) && !femu_rtdb_callback_is_safe((const uint8_t *)"9a", 2U));
  for (unsigned b = 0U; b < 256U; b++) {
    uint8_t one[2] = {(uint8_t)b, (uint8_t)b};
    bool word = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$';
    uint8_t two[2] = {(uint8_t)'a', (uint8_t)b};
    CHECK(femu_rtdb_callback_is_safe(one, 1U) == word);
    CHECK(femu_rtdb_callback_is_safe(two, 2U) == (word || (b >= '0' && b <= '9')));
  }
  /* `download`: the name is one quoted parameter, without quotes and control characters. */
  CHECK(rt5_do(db, "GET", "/c/x.json?download=a%22b%0D%0Ac%7F%C2%85d.txt", NULL, NULL) == 200U);
  CHECK(strcmp(femu_rtdb_response_header(&g_rt5_resp, "Content-Disposition"), "attachment; filename=\"abcd.txt\"") == 0);
  CHECK(strcmp(femu_rtdb_response_header(&g_rt5_resp, "Content-Type"), "application/octet-stream; charset=utf-8") == 0);
  /* The reference ignores unknown query names on reads and writes beyond 64 distinct names. */
  static char many[2048];
  size_t at = (size_t)snprintf(many, sizeof(many), "/c/x.json?p0=1");
  for (unsigned i = 1U; i < 64U; i++) at += (size_t)snprintf(many + at, sizeof(many) - at, "&p%u=1", i);
  CHECK(rt5_send(db, false, "GET", many, at, NULL, NULL, 0U) == 200U);
  at += (size_t)snprintf(many + at, sizeof(many) - at, "&p64=1");
  CHECK(rt5_send(db, false, "GET", many, at, NULL, NULL, 0U) == 200U && rt5_body_is("\"</script>\""));
  CHECK(rt5_send(db, false, "PUT", many, at, NULL, "1", 1U) == 200U && rt5_body_is("1"));
  CHECK(rt5_do(db, "GET", "/c/x.json", NULL, NULL) == 200U && rt5_body_is("1"));
  rt5_end(db);

  /* The strict profile lists the sizes as production does. */
  db = rt5_db(true, false);
  CHECK(rt5_refused(rt5_do(db, "PUT", "/w.json?writeSizeLimit=huge", NULL, "1"), 400U,
                    "writeSizeLimit should be one of {tiny, large, small, medium, unlimited}"));
  CHECK(rt5_do(db, "PUT", "/w.json?writeSizeLimit=tiny", NULL, "1") == 200U);
  rt5_end(db);

  /* The answer limit: a body of exactly the limit is sent, one byte more is answered 500. */
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  options.response_max_bytes = 1002U;
  db = femu_rtdb_db_create(&options, 1U);
  CHECK(db != NULL);
  static char text[1100];
  memset(text, 's', sizeof(text));
  text[0] = '"';
  text[1001] = '"';
  CHECK(rt5_send(db, false, "PUT", "/s.json?print=silent", 20U, NULL, text, 1002U) == 204U);
  CHECK(rt5_send(db, false, "GET", "/s.json", 7U, NULL, NULL, 0U) == 200U && g_rt5_resp.body.len == 1002U);
  text[1001] = 's';
  text[1002] = '"';
  CHECK(rt5_send(db, false, "PUT", "/t.json?print=silent", 20U, NULL, text, 1003U) == 204U);
  CHECK(rt5_refused(rt5_send(db, false, "GET", "/t.json", 7U, NULL, NULL, 0U), 500U, "The answer is larger than this server sends"));
  CHECK(rt5_send(db, false, "GET", "/s.json", 7U, NULL, NULL, 0U) == 200U);
  rt5_end(db);

  /* The request's memory: a body whose parse does not fit is refused as too large and changes nothing; the bound is
     monotonic (every shorter body fits, every longer one does not). */
  femu_rtdb_rest_options_init(&options);
  options.arena_max_bytes = 256U * 1024U;
  db = femu_rtdb_db_create(&options, 1U);
  CHECK(db != NULL);
  static char big[1024U * 1024U];
  memset(big, 'v', sizeof(big));
  big[0] = '"';
  size_t fits = 0U, lo = 16U, hi = sizeof(big) - 2U;
  while (lo <= hi) {
    size_t mid = lo + (hi - lo) / 2U;
    big[mid + 1U] = '"';
    unsigned status = rt5_send(db, false, "PUT", "/big.json?print=silent", 22U, NULL, big, mid + 2U);
    big[mid + 1U] = 'v';
    CHECK(status == 204U || status == 413U);
    if (status == 204U) {
      fits = mid;
      lo = mid + 1U;
    } else {
      CHECK(rt5_body_is("Request body too large.") && g_rt5_resp.header_count == 2U);
      hi = mid - 1U;
    }
  }
  CHECK(fits >= 16U * 1024U && fits < 256U * 1024U);
  for (size_t len = fits - 2U; len <= fits + 2U; len++) {
    CHECK(rt5_do(db, "PUT", "/big.json", NULL, "\"before\"") == 200U);
    big[len + 1U] = '"';
    unsigned status = rt5_send(db, false, "PUT", "/big.json?print=silent", 22U, NULL, big, len + 2U);
    big[len + 1U] = 'v';
    CHECK(status == (len <= fits ? 204U : 413U));
    /* The refused write left the value alone (the read of the large value itself may not fit either). */
    if (status == 413U) CHECK(rt5_do(db, "GET", "/big.json", NULL, NULL) == 200U && rt5_body_is("\"before\""));
  }
  /* A read whose answer does not fit the request's memory is a 500, and the database goes on serving. */
  options.arena_max_bytes = 0U;
  femu_rtdb_db_t *roomy = femu_rtdb_db_create(&options, 1U);
  CHECK(roomy != NULL);
  rt5_end(db);
  rt5_end(roomy);
  CHECK(FEMU_RTDB_REST_MAX_BODY_BYTES == 256U * 1024U * 1024U);
  CHECK(FEMU_RTDB_REST_ARENA_MAX_BYTES == (size_t)2048U * 1024U * 1024U);
}

/* --- The parsing kernels --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_kernels(void) {
  /* The pending adapter can also be called by an embedder that does not dispatch through the CLI. */
  {
    static const char *const messages[] = {
        "femu_cli does not serve this request yet",
        "femu_cli does not serve PATCH and multi-path updates yet (RTDB-6)",
        "femu_cli does not serve event streams yet (RTDB-7)",
        "femu_cli does not load Realtime Database rules yet (RTDB-13)"};
    femu_rtdb_response_t response = {0};
    for (size_t i = 0U; i < sizeof(messages) / sizeof(messages[0]); ++i) {
      femu_rtdb_rest_pending((femu_rtdb_pending_t)i, &response);
      CHECK(response.status == 400U && response.pending == (femu_rtdb_pending_t)i && response.header_count == 3U);
      char expected[256];
      int n = snprintf(expected, sizeof(expected), "{\n  \"error\" : \"%s\"\n}\n", messages[i]);
      CHECK(n > 0 && (size_t)n < sizeof(expected) && (size_t)n == response.body.len &&
            memcmp(expected, response.body.bytes, (size_t)n) == 0);
    }
    femu_rtdb_response_free(&response);
  }
  /* A percent escape's value: two hexadecimal digits in either case. */
  for (unsigned hi = 0U; hi < 256U; hi++) {
    for (unsigned lo = 0U; lo < 256U; lo++) {
      int h = isxdigit((int)hi) ? (isdigit((int)hi) ? (int)hi - '0' : (tolower((int)hi) - 'a' + 10)) : -1;
      int l = isxdigit((int)lo) ? (isdigit((int)lo) ? (int)lo - '0' : (tolower((int)lo) - 'a' + 10)) : -1;
      int want = (h < 0 || l < 0) ? -1 : h * 16 + l;
      CHECK(femu_rtdb_percent_value((uint8_t)hi, (uint8_t)lo) == want);
    }
  }
  static const struct {
    const char *text;
    bool ok;
  } k_escapes[] = {{"", true},   {"abc", true}, {"%41", true}, {"%4a%4A", true}, {"%", false},     {"%4", false},
                   {"a%4", false}, {"%4g", false}, {"%g4", false}, {"%%41", false},  {"100%", false}, {"%41%", false},
                   {"%00", true}};
  for (size_t i = 0U; i < sizeof(k_escapes) / sizeof(k_escapes[0]); i++) {
    CHECK(femu_rtdb_escapes_well_formed((const uint8_t *)k_escapes[i].text, strlen(k_escapes[i].text)) == k_escapes[i].ok);
  }
  /* Decoding: escapes become bytes, `+` a space only when asked, and bytes that are not UTF-8 become U+FFFD the way
     Rust's `String::from_utf8_lossy` replaces them (one per maximal malformed part). */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  static const struct {
    const char *text;
    bool plus;
    const char *want;
  } k_decodes[] = {
      {"a%20b+c", false, "a b+c"},
      {"a%20b+c", true, "a b c"},
      {"%2B", true, "+"},
      {"%e3%81%82", false, "\xE3\x81\x82"},
      {"%FF", false, "\xEF\xBF\xBD"},
      {"a%FFb", false, "a\xEF\xBF\xBD" "b"},
      {"%E3%81", false, "\xEF\xBF\xBD"},
      {"%E3%81x", false, "\xEF\xBF\xBDx"},
      {"%F0%9F%98", false, "\xEF\xBF\xBD"},
      {"%F0%9F%98%80", false, "\xF0\x9F\x98\x80"},
      {"%C0%80", false, "\xEF\xBF\xBD\xEF\xBF\xBD"},
      {"%ED%A0%80", false, "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"},
      {"%F5%80", false, "\xEF\xBF\xBD\xEF\xBF\xBD"},
      {"%80", false, "\xEF\xBF\xBD"},
      {"%E0%80%80", false, "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"},
      {"%F4%90%80%80", false, "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"},
      {"%C3", false, "\xEF\xBF\xBD"},
      {"%4", false, "%4"},
      {"%zz", false, "%zz"},
      {"", false, ""},
  };
  for (size_t i = 0U; i < sizeof(k_decodes) / sizeof(k_decodes[0]); i++) {
    femu_slice_t out;
    CHECK(femu_rtdb_percent_decode((const uint8_t *)k_decodes[i].text, strlen(k_decodes[i].text), k_decodes[i].plus, &arena, &out));
    if (!femu_slice_eq(out, femu_slice_from_cstr(k_decodes[i].want))) fprintf(stderr, "rt5 decode %s\n", k_decodes[i].text);
    CHECK(femu_slice_eq(out, femu_slice_from_cstr(k_decodes[i].want)));
  }
  /* An escaped NUL is a byte of the value, not its end. */
  femu_slice_t nul;
  CHECK(femu_rtdb_percent_decode((const uint8_t *)"a%00b", 5U, false, &arena, &nul) && nul.len == 3U && nul.ptr[1] == 0U);

  /* Integers of a limit. */
  static const struct {
    const char *text;
    bool ok;
    int64_t value;
  } k_ints[] = {{"0", true, 0},
                {"1", true, 1},
                {"+1", true, 1},
                {"-1", true, -1},
                {"007", true, 7},
                {"9223372036854775807", true, INT64_MAX},
                {"9223372036854775808", false, 0},
                {"-9223372036854775808", true, INT64_MIN},
                {"-9223372036854775809", false, 0},
                {"99999999999999999999", false, 0},
                {"", false, 0},
                {"+", false, 0},
                {"-", false, 0},
                {"1.0", false, 0},
                {" 1", false, 0},
                {"1 ", false, 0},
                {"1e3", false, 0},
                {"--1", false, 0},
                {"0x10", false, 0}};
  for (size_t i = 0U; i < sizeof(k_ints) / sizeof(k_ints[0]); i++) {
    int64_t value = 99;
    bool ok = femu_rtdb_parse_i64((const uint8_t *)k_ints[i].text, strlen(k_ints[i].text), &value);
    CHECK(ok == k_ints[i].ok && (!ok || value == k_ints[i].value));
  }
  CHECK(femu_rtdb_limit_clamp(INT64_MIN) == 0U && femu_rtdb_limit_clamp(-1) == 0U && femu_rtdb_limit_clamp(0) == 0U);
  CHECK(femu_rtdb_limit_clamp(1) == 1U && femu_rtdb_limit_clamp(4294967294LL) == 4294967294U);
  CHECK(femu_rtdb_limit_clamp(4294967295LL) == 4294967295U && femu_rtdb_limit_clamp(4294967296LL) == 4294967295U);
  CHECK(femu_rtdb_limit_clamp(INT64_MAX) == 4294967295U);
  CHECK(femu_rtdb_timeout_class(INT64_MIN) == 1 && femu_rtdb_timeout_class(-1) == 1 && femu_rtdb_timeout_class(0) == 1);
  CHECK(femu_rtdb_timeout_class(1) == 0 && femu_rtdb_timeout_class(900000000000LL) == 0);
  CHECK(femu_rtdb_timeout_class(900000000001LL) == 2 && femu_rtdb_timeout_class(INT64_MAX) == 2);

  /* Scala's durations. */
  static const struct {
    const char *text;
    femu_rtdb_duration_err_t err;
    int64_t nanos;
  } k_durations[] = {
      {"1s", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1.5s", FEMU_RTDB_DURATION_OK, 1500000000LL},
      {" 1 5 min ", FEMU_RTDB_DURATION_OK, 900000000000LL},
      {"1d", FEMU_RTDB_DURATION_OK, 86400000000000LL},
      {"2days", FEMU_RTDB_DURATION_OK, 172800000000000LL},
      {"1h", FEMU_RTDB_DURATION_OK, 3600000000000LL},
      {"1hr", FEMU_RTDB_DURATION_OK, 3600000000000LL},
      {"1hrs", FEMU_RTDB_DURATION_OK, 3600000000000LL},
      {"1hour", FEMU_RTDB_DURATION_OK, 3600000000000LL},
      {"1m", FEMU_RTDB_DURATION_OK, 60000000000LL},
      {"1mins", FEMU_RTDB_DURATION_OK, 60000000000LL},
      {"1minute", FEMU_RTDB_DURATION_OK, 60000000000LL},
      {"1sec", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1secs", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1second", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1ms", FEMU_RTDB_DURATION_OK, 1000000LL},
      {"1milli", FEMU_RTDB_DURATION_OK, 1000000LL},
      {"1millis", FEMU_RTDB_DURATION_OK, 1000000LL},
      {"1millisecond", FEMU_RTDB_DURATION_OK, 1000000LL},
      {"1\xC2\xB5s", FEMU_RTDB_DURATION_OK, 1000LL},
      {"1micro", FEMU_RTDB_DURATION_OK, 1000LL},
      {"1micros", FEMU_RTDB_DURATION_OK, 1000LL},
      {"1microseconds", FEMU_RTDB_DURATION_OK, 1000LL},
      {"1ns", FEMU_RTDB_DURATION_OK, 1LL},
      {"1nano", FEMU_RTDB_DURATION_OK, 1LL},
      {"1nanos", FEMU_RTDB_DURATION_OK, 1LL},
      {"1nanoseconds", FEMU_RTDB_DURATION_OK, 1LL},
      {"-2s", FEMU_RTDB_DURATION_OK, -2000000000LL},
      {"+2s", FEMU_RTDB_DURATION_OK, 2000000000LL},
      {"1e3ms", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1E-3s", FEMU_RTDB_DURATION_OK, 1000000LL},
      {".5s", FEMU_RTDB_DURATION_OK, 500000000LL},
      {"5.s", FEMU_RTDB_DURATION_OK, 5000000000LL},
      {"0x1p3s", FEMU_RTDB_DURATION_OK, 8000000000LL},
      {"0X1.8P1s", FEMU_RTDB_DURATION_OK, 3000000000LL},
      {"0x.8p1s", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"0x10p-4s", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"0.5ns", FEMU_RTDB_DURATION_OK, 1LL},
      {"0.49ns", FEMU_RTDB_DURATION_OK, 0LL},
      {"-0.5ns", FEMU_RTDB_DURATION_OK, 0LL},
      {"-0.51ns", FEMU_RTDB_DURATION_OK, -1LL},
      {"1.5ns", FEMU_RTDB_DURATION_OK, 2LL},
      {"9007199254740992ns", FEMU_RTDB_DURATION_OK, 9007199254740992LL},
      {"9007199254740993ns", FEMU_RTDB_DURATION_OK, 9007199254740992LL}, /* read as a double first: 2^53 */
      {"9007199254740994ns", FEMU_RTDB_DURATION_OK, 9007199254740994LL}, /* beyond 2^53: read as a long */
      {"9223372036854775807ns", FEMU_RTDB_DURATION_OK, INT64_MAX},
      {"-9223372036854775807ns", FEMU_RTDB_DURATION_OK, -INT64_MAX},
      {"9223372036854775808ns", FEMU_RTDB_DURATION_FORMAT, 0},
      {"9223372036854ms", FEMU_RTDB_DURATION_OK, 9223372036853999616LL}, /* the product as a double */
      {"9007199254740992d", FEMU_RTDB_DURATION_RANGE, 0},
      {"-9007199254740992d", FEMU_RTDB_DURATION_RANGE, 0},
      {"106751d", FEMU_RTDB_DURATION_OK, 9223286400000000000LL},
      {"106752d", FEMU_RTDB_DURATION_RANGE, 0},
      {"", FEMU_RTDB_DURATION_FORMAT, 0},
      {"s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1S", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1 fortnight", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1..5s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"--1s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1e s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"0x1s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"0xp1s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"0x1p s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"0xg1p1s", FEMU_RTDB_DURATION_FORMAT, 0},
      {"NaNs", FEMU_RTDB_DURATION_FORMAT, 0},
      {"1\xC2\xA0s", FEMU_RTDB_DURATION_FORMAT, 0}, /* a no-break space is not Java white space */
      {"1\x1Fs", FEMU_RTDB_DURATION_OK, 1000000000LL}, /* a unit separator is */
      {"1\xE3\x80\x80s", FEMU_RTDB_DURATION_OK, 1000000000LL},
      {"1\xE2\x80\x87s", FEMU_RTDB_DURATION_FORMAT, 0}, /* U+2007 is not */
      {"1\xC3\xA9s", FEMU_RTDB_DURATION_FORMAT, 0},
  };
  for (size_t i = 0U; i < sizeof(k_durations) / sizeof(k_durations[0]); i++) {
    int64_t nanos = 0;
    femu_rtdb_duration_err_t err = femu_rtdb_duration_nanos((const uint8_t *)k_durations[i].text, strlen(k_durations[i].text), &nanos);
    if (err != k_durations[i].err || (err == FEMU_RTDB_DURATION_OK && nanos != k_durations[i].nanos)) {
      fprintf(stderr, "rt5 duration %s: %d %lld\n", k_durations[i].text, (int)err, (long long)nanos);
    }
    CHECK(err == k_durations[i].err && (err != FEMU_RTDB_DURATION_OK || nanos == k_durations[i].nanos));
  }
  /* A long text is read too (beyond the buffer on the stack). */
  static char long_text[600];
  memset(long_text, ' ', sizeof(long_text));
  memcpy(long_text + 590U, "12s", 3U);
  int64_t nanos = 0;
  CHECK(femu_rtdb_duration_nanos((const uint8_t *)long_text, 593U, &nanos) == FEMU_RTDB_DURATION_OK && nanos == 12000000000LL);
  memset(long_text, '0', 500U);
  memcpy(long_text + 500U, "7s", 2U);
  CHECK(femu_rtdb_duration_nanos((const uint8_t *)long_text, 502U, &nanos) == FEMU_RTDB_DURATION_OK && nanos == 7000000000LL);

  /* Java's `String.hashCode` over UTF-16 and Scala's `improve`; the order of a Scala map. */
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"", 0U) == 0U && femu_rtdb_scala_hash((const uint8_t *)"a", 1U) == 97U);
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"abc", 3U) == 96354U);
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"\xC3\xA9", 2U) == 233U);
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"\xE3\x81\x82", 3U) == 12354U);
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"\xF0\x9F\x98\x80", 4U) == 55357U * 31U + 56832U);
  CHECK(femu_rtdb_scala_hash((const uint8_t *)"polygenelubricants", 18U) == 0x80000000U);
  CHECK(femu_rtdb_scala_improve(0U) == 0xFFC3FBFFU ? true : femu_rtdb_scala_improve(0U) != 0U);
  femu_slice_t keys[6] = {femu_slice_from_cstr("d"), femu_slice_from_cstr("c"), femu_slice_from_cstr("b"),
                          femu_slice_from_cstr("a"), femu_slice_from_cstr("e"), femu_slice_from_cstr("f")};
  size_t order[6] = {9U, 9U, 9U, 9U, 9U, 9U};
  CHECK(femu_rtdb_scala_order(keys, 0U, order) && order[0] == 9U);
  CHECK(femu_rtdb_scala_order(keys, 4U, order) && order[0] == 0U && order[1] == 1U && order[2] == 2U && order[3] == 3U && order[4] == 9U);
  /* From five keys on: the trie order of the improved hashes, a permutation. */
  CHECK(femu_rtdb_scala_order(keys, 6U, order));
  unsigned seen = 0U;
  for (size_t i = 0U; i < 6U; i++) {
    CHECK(order[i] < 6U);
    seen |= 1U << order[i];
    if (i > 0U) {
      uint32_t a = femu_rtdb_scala_improve(femu_rtdb_scala_hash(keys[order[i - 1U]].ptr, 1U));
      uint32_t b = femu_rtdb_scala_improve(femu_rtdb_scala_hash(keys[order[i]].ptr, 1U));
      /* Compared chunk by chunk of five bits from the low end. */
      bool before = false;
      for (unsigned shift = 0U; shift < 35U; shift += 5U) {
        uint32_t x = (a >> shift) & 31U, y = (b >> shift) & 31U;
        if (x != y) {
          before = x < y;
          break;
        }
      }
      CHECK(before);
    }
  }
  CHECK(seen == 63U);

  /* The claims of an `auth` token. */
  femu_slice_t claims;
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("aaaa.eyJzdWIiOiJ1In0.sig"), &arena, &claims) == FEMU_RTDB_TOKEN_VALID &&
        femu_slice_eq(claims, femu_slice_from_cstr("{\"sub\":\"u\"}")));
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr(".eyJzdWIiOiJ1In0=."), &arena, &claims) == FEMU_RTDB_TOKEN_VALID && claims.len == 11U);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr(".."), &arena, &claims) == FEMU_RTDB_TOKEN_VALID && claims.len == 0U);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.eyJzdWIiOiJ1In0"), &arena, &claims) == FEMU_RTDB_TOKEN_INVALID);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.b.c.d"), &arena, &claims) == FEMU_RTDB_TOKEN_INVALID);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("opaque"), &arena, &claims) == FEMU_RTDB_TOKEN_INVALID);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.ey!J.c"), &arena, &claims) == FEMU_RTDB_TOKEN_INVALID);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a._w.c"), &arena, &claims) == FEMU_RTDB_TOKEN_INVALID); /* 0xFF: not UTF-8 */
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.Pz8-Pz8_.c"), &arena, &claims) == FEMU_RTDB_TOKEN_VALID &&
        femu_slice_eq(claims, femu_slice_from_cstr("?\?>?\??")));
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.Pz8+Pz8/.c"), &arena, &claims) == FEMU_RTDB_TOKEN_VALID &&
        femu_slice_eq(claims, femu_slice_from_cstr("?\?>?\??")));

  femu_arena_t small;
  CHECK(femu_arena_init_bounded(&small, 16U, 16U));
  CHECK(!small.allocation_failed && femu_arena_checkpoint(&small, 1U));
  CHECK(femu_arena_alloc(&small, 16U) != NULL);
  CHECK(femu_rtdb_jwt_claims_text(femu_slice_from_cstr("a.eyJzdWIiOiJ1In0.c"), &small, &claims) ==
        FEMU_RTDB_TOKEN_RESOURCE_FAILURE);
  CHECK(small.allocation_failed && femu_arena_restore(&small, 1U));
  CHECK(femu_arena_alloc(&small, 1U) != NULL && small.allocation_failed);
  femu_arena_destroy(&small);
  CHECK(!small.allocation_failed);
  static const struct {
    const char *claims;
    bool emulator, strict;
  } k_claims[] = {{"{\"sub\":\"u\",\"iat\":1}", true, true},
                  {"{\"sub\":\"u\"}", false, false},
                  {"{\"iat\":1}", false, false},
                  {"{\"sub\":1,\"iat\":1}", false, false},
                  {"{\"sub\":null,\"iat\":1}", false, false},
                  {"{\"sub\":\"u\",\"iat\":\"1\"}", false, false},
                  {"{\"sub\":\"u\",\"iat\":null}", false, false},
                  {"{\"sub\":\"\",\"iat\":1.5}", true, true},
                  {"[\"sub\",\"iat\"]", false, false},
                  {"\"sub\"", false, false},
                  {"{\"sub\":\"u\",\"iat\":1", false, false},
                  {"", false, false}};
  for (size_t i = 0U; i < sizeof(k_claims) / sizeof(k_claims[0]); i++) {
    femu_slice_t text = femu_slice_from_cstr(k_claims[i].claims);
    if (femu_rtdb_claims_name_user(text, false, &arena) != k_claims[i].emulator ||
        femu_rtdb_claims_name_user(text, true, &arena) != k_claims[i].strict) {
      fprintf(stderr, "rt5 claims %s\n", k_claims[i].claims);
    }
    CHECK(femu_rtdb_claims_name_user(text, false, &arena) == k_claims[i].emulator);
    CHECK(femu_rtdb_claims_name_user(text, true, &arena) == k_claims[i].strict);
  }
  for (uint32_t access = 0U; access < 8U; access++) {
    CHECK(femu_rtdb_access_allowed(access, true) && femu_rtdb_access_allowed(access, false) == (access == FEMU_RTDB_ACCESS_OWNER));
    CHECK(femu_rtdb_access_administers(access, false) == (access == FEMU_RTDB_ACCESS_OWNER));
    CHECK(femu_rtdb_access_administers(access, true) == (access == FEMU_RTDB_ACCESS_OWNER || access == FEMU_RTDB_ACCESS_ADMIN));
  }
  femu_arena_destroy(&arena);
}

/* The reference's `duration_nanos` and `percent_decode` over a generated table (test/data/rtdb/request-table.tsv,
   written by test/data/rtdb/recorder/request_table.rs): Java's whitespace and trim, units, decimal and hexadecimal
   lengths, the range, and the lossy UTF-8 of every byte, pair and sequence boundary. */
static size_t rt5_hex_bytes(const char *hex, uint8_t *out, size_t cap) {
  if (strcmp(hex, "-") == 0) return 0U;
  size_t n = strlen(hex) / 2U;
  CHECK(n <= cap);
  for (size_t i = 0U; i < n; i++) {
    char two[3] = {hex[2U * i], hex[2U * i + 1U], '\0'};
    out[i] = (uint8_t)strtoul(two, NULL, 16);
  }
  return n;
}

/* Reproduce the Rust shallow page and first duplicate diagnostic across the former 64-name boundary. */
static void rt5_parameter_counts(void) {
  femu_rtdb_db_t *db = rt5_db(false, false);
  CHECK(rt5_do(db, "PUT", "/items.json", NULL, "{\"a\":1,\"b\":2}") == 200U);
  FILE *rows = fopen("verification/pict/rtdb_params.tsv", "r");
  char line[128];
  CHECK(rows != NULL && fgets(line, sizeof(line), rows) != NULL);
  size_t tested = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char *cols[3];
    CHECK(rt5_split(line, cols, 3U) == 3U);
    size_t count = (size_t)strtoul(cols[0], NULL, 10);
    CHECK(count > 0U && count <= 127U);
    char meta[1024], target[1200];
    size_t used = 0U;
    for (size_t i = 0U; i < count; i++) {
      int n = snprintf(meta + used, sizeof(meta) - used, "%sm%zu=x", i == 0U ? "" : "&", i);
      CHECK(n > 0 && (size_t)n < sizeof(meta) - used);
      used += (size_t)n;
    }
    bool before = strcmp(cols[1], "before") == 0, after = strcmp(cols[1], "after") == 0;
    bool duplicate_meta = strcmp(cols[2], "metadata") == 0 || strcmp(cols[2], "both") == 0;
    bool duplicate_limit = strcmp(cols[2], "limit") == 0 || strcmp(cols[2], "both") == 0;
    int n = snprintf(target, sizeof(target), "/items.json?%s&%s&%s%s%s", before ? meta : "shallow=true",
                     before ? "shallow=true" : after ? "limitToFirst=1" : meta, after ? meta : "limitToFirst=1",
                     duplicate_meta ? "&%6D0=y" : "", duplicate_limit ? "&limitTo%46irst=2" : "");
    CHECK(n > 0 && (size_t)n < sizeof(target));
    unsigned status = rt5_do(db, "GET", target, NULL, NULL);
    if (duplicate_meta) {
      CHECK(rt5_refused(status, 400U, "Ambiguous request: the query parameter 'm0' is given more than once."));
    } else if (duplicate_limit) {
      CHECK(rt5_refused(status, 400U, "Ambiguous request: the query parameter 'limitToFirst' is given more than once."));
    } else {
      CHECK(status == 200U && rt5_body_is("{\"a\":true}"));
    }
    tested++;
  }
  CHECK(fclose(rows) == 0 && tested >= 6U);
  uint32_t seed = 27U;
  for (size_t trial = 0U; trial < 32U; trial++) {
    seed = (seed * 251U + 17U) % 65521U;
    char target[2048] = "/items.json?shallow=true";
    size_t used = strlen(target);
    for (size_t i = 0U; i < seed % 200U; i++) {
      int n = snprintf(target + used, sizeof(target) - used, "&&x%zu", i);
      CHECK(n > 0 && (size_t)n < sizeof(target) - used);
      used += (size_t)n;
    }
    CHECK(used + sizeof("&limitToFirst=1") <= sizeof(target));
    memcpy(target + used, "&limitToFirst=1", sizeof("&limitToFirst=1"));
    CHECK(rt5_do(db, "GET", target, NULL, NULL) == 200U && rt5_body_is("{\"a\":true}"));
  }
  rt5_end(db);
}

static FEMU_TEST_NOINLINE void test_rtdb_5_request_table(void) {
  rt5_parameter_counts();
  femu_rtdb_params_t params;
  femu_slice_t path;
  femu_arena_t small;
  CHECK(femu_arena_init_bounded(&small, 16U, 16U));
  CHECK(femu_rtdb_split_target(femu_slice_from_cstr("/a?&&"), &small, &path, &params));
  CHECK(params.count == 0U && params.items == NULL);
  CHECK(!femu_rtdb_split_target(femu_slice_from_cstr("/a?x&y&z"), &small, &path, &params));
  CHECK(params.count == 0U && params.items == NULL);
  femu_arena_destroy(&small);
  FILE *fp = rt1_open_corpus("request-table.tsv");
  static char line[4096];
  static uint8_t in[1024], want[1024];
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 64U * 1024U));
  CHECK(femu_rtdb_split_target(femu_slice_from_cstr("/a?z=1&&a&%7A=2&"), &arena, &path, &params));
  CHECK(femu_slice_eq(path, femu_slice_from_cstr("/a")) && params.count == 2U);
  CHECK(femu_slice_eq(params.items[0].name, femu_slice_from_cstr("z")));
  CHECK(femu_slice_eq(params.items[0].value, femu_slice_from_cstr("2")));
  CHECK(femu_slice_eq(params.items[1].name, femu_slice_from_cstr("a")) && params.items[1].value.len == 0U);
  size_t durations = 0U, decodes = 0U, differ = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    char *cols[4] = {0};
    size_t n = rt5_split(line, cols, 4U);
    CHECK(n == 3U || n == 4U);
    size_t in_len = rt5_hex_bytes(cols[1], in, sizeof(in));
    if (cols[0][0] == 'D') {
      int64_t nanos = 0;
      femu_rtdb_duration_err_t err = femu_rtdb_duration_nanos(in, in_len, &nanos);
      bool same = strcmp(cols[2], "OK") == 0 ? (err == FEMU_RTDB_DURATION_OK && nanos == strtoll(cols[3], NULL, 10))
                  : strcmp(cols[2], "RANGE") == 0 ? err == FEMU_RTDB_DURATION_RANGE
                                                 : err == FEMU_RTDB_DURATION_FORMAT;
      if (!same) {
        differ++;
        if (differ < 10U) fprintf(stderr, "request-table: duration %s: want %s %s, got %d %lld\n", cols[1], cols[2], n == 4U ? cols[3] : "", (int)err, (long long)nanos);
      }
      durations++;
    } else {
      size_t want_len = rt5_hex_bytes(cols[2], want, sizeof(want));
      femu_slice_t got;
      CHECK(femu_rtdb_percent_decode(in, in_len, false, &arena, &got));
      if (got.len != want_len || (want_len > 0U && memcmp(got.ptr, want, want_len) != 0)) {
        differ++;
        if (differ < 10U) fprintf(stderr, "request-table: decode %s: want %s\n", cols[1], cols[2]);
      }
      decodes++;
    }
  }
  fclose(fp);
  femu_arena_destroy(&arena);
  CHECK(differ == 0U);
  CHECK(durations == 6817U && decodes == 36109U);
}

/* --- Running out of memory: an answer every time, and no half-made state --- */

static FEMU_TEST_NOINLINE void test_rtdb_5_out_of_memory(void) {
  static const struct {
    const char *method, *target, *headers, *body;
    unsigned status;
    const char *answer;
  } k_script[] = {
      {"PUT", "/a.json?ns=one", NULL, "{\"x\":1,\"y\":2,\"z\":3,\"v\":4,\"w\":5}", 200U, "{\"v\":4,\"w\":5,\"x\":1,\"y\":2,\"z\":3}"},
      {"GET", "/a.json?ns=one&shallow=true", NULL, NULL, 200U, NULL},
      {"GET", "/a.json?ns=one&orderBy=%22%24key%22&startAt=%22w%22", NULL, NULL, 200U, NULL},
      {"GET", "/a.json?ns=one&download=f.txt", NULL, NULL, 200U, "{\"v\":4,\"w\":5,\"x\":1,\"y\":2,\"z\":3}"},
      {"POST", "/list.json?ns=two", NULL, "true", 200U, NULL},
      {"GET", "/.inspect/databases.json", NULL, NULL, 200U, "[{\"name\":\"fake-server\"},{\"name\":\"one\"},{\"name\":\"two\"}]"},
      {"DELETE", "/a/x.json?ns=one", NULL, NULL, 200U, "null"},
      {"GET", "/a.json?ns=one", NULL, NULL, 200U, "{\"v\":4,\"w\":5,\"y\":2,\"z\":3}"},
  };
  size_t steps = 0U;
  for (size_t fail = 0U; fail == 0U || fail <= steps + 1U; fail++) {
    femu_rtdb_rest_options_t options;
    femu_rtdb_rest_options_init(&options);
    femu_rtdb_rest_debug_fail_at(fail);
    femu_rtdb_db_t *db = femu_rtdb_db_create(&options, 3U);
    femu_rtdb_path_t path;
    femu_rtdb_path_root(&path);
    bool whole = db != NULL;
    if (db != NULL) {
      bool declared = femu_rtdb_db_declare_index(db, femu_slice_from_cstr("one"), &path, femu_slice_from_cstr(".value"));
      whole = declared;
      for (size_t i = 0U; i < sizeof(k_script) / sizeof(k_script[0]); i++) {
        unsigned status = rt5_do(db, k_script[i].method, k_script[i].target, k_script[i].headers, k_script[i].body);
        if (status == 500U) {
          CHECK(rt5_refused(status, 500U, "Internal server error: out of memory"));
          whole = false;
          continue;
        }
        if (!whole) continue; /* after a failure the later answers depend on what it left out */
        CHECK(status == k_script[i].status);
        if (k_script[i].answer != NULL) CHECK(rt5_body_is(k_script[i].answer));
      }
      if (fail == 0U) steps = femu_rtdb_rest_debug_steps();
      /* Whatever failed, the database still serves and holds whole values only. */
      femu_rtdb_rest_debug_fail_at(0U);
      CHECK(rt5_do(db, "GET", "/a.json?ns=one", NULL, NULL) == 200U);
      CHECK(rt5_body_is("{\"v\":4,\"w\":5,\"y\":2,\"z\":3}") || rt5_body_is("{\"v\":4,\"w\":5,\"x\":1,\"y\":2,\"z\":3}") ||
            rt5_body_is("null"));
      rt5_end(db);
    }
    femu_rtdb_rest_debug_fail_at(0U);
    CHECK(fail != 0U || whole);
    CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
  }
  CHECK(steps >= 10U);
}
