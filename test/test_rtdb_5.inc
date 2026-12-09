/* Realtime Database unit 5: the REST API (GET, PUT, POST, DELETE, queries, ETags, output options) and its port.
   test/test_main.c includes this file after test_rtdb_4.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_5 and
   in test/suites/104-rtdb-5.suite. Expected answers are the reference's: test/data/rtdb/rest-reference.trace holds
   every request its own tests (tests/rest.rs, rest_parity.rs, server.rs, member_order.rs, invalid_utf8.rs,
   properties.rs and the unit tests of the crate) sent and what it answered. */

#include "femu_rtdb_rest.h"

#define FEMU_TEST_SUITES_RTDB_5(X) \
  X(test_rtdb_5_reference_trace)    \
  X(test_rtdb_5_access_default)     \
  X(test_rtdb_5_access_strict)      \
  X(test_rtdb_5_access_routes)      \
  X(test_rtdb_5_namespaces)         \
  X(test_rtdb_5_paths)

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
  size_t sequences, requests, compared, mismatched;
  size_t deferred_patch, deferred_stream, deferred_rules, deferred_untracked, deferred_big, deferred_verifier;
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
static void rt5_replay_trace(rt5_trace_stats_t *stats) {
  FILE *fp = rt1_open_corpus("rest-reference.trace");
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
          if (resp.pending == FEMU_RTDB_PENDING_STREAM) stats->deferred_stream++;
          if (resp.pending == FEMU_RTDB_PENDING_RULES_PUT || resp.pending == FEMU_RTDB_PENDING_COVERAGE) stats->deferred_rules++;
          CHECK(resp.status == 400U);
          CHECK(line[0] == 'S' ? resp.pending == FEMU_RTDB_PENDING_STREAM : resp.pending != FEMU_RTDB_PENDING_STREAM);
          stats->sequences_cut++;
          cut = true;
        } else if (line[0] == 'S') {
          rt5_report(label, step, "the reference opened a stream", "", 0U, (const char *)resp.body.bytes, resp.body.len,
                     qcols[3], qcols[4]);
          stats->mismatched++;
          cut = true;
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
  rt5_replay_trace(&stats);
  if (getenv("FEMU_RTDB5_VERBOSE") != NULL || stats.mismatched != 0U) {
    fprintf(stderr,
            "rest-reference.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched; deferred: patch "
            "%zu, stream %zu, rules %zu, untracked %zu, big %zu, verifier %zu; open rules skipped %zu\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched, stats.deferred_patch,
            stats.deferred_stream, stats.deferred_rules, stats.deferred_untracked, stats.deferred_big,
            stats.deferred_verifier, stats.open_rules);
  }
  CHECK(stats.sequences == 783U);
  CHECK(stats.mismatched == 0U);
  CHECK(stats.compared >= 9000U);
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
  /* Loading rules waits for the rules unit: the interim refusal, for an administrator only. */
  CHECK(rt5_do(db, "PUT", "/.settings/rules.json", RT5_OWNER, "{\"rules\":{}}") == 400U);
  CHECK(g_rt5_resp.pending == FEMU_RTDB_PENDING_RULES_PUT);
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
  CHECK(rt5_do(db, "GET", "/.inspect/coverage.json", NULL, NULL) == 400U && g_rt5_resp.pending == FEMU_RTDB_PENDING_COVERAGE);
  CHECK(rt5_do(db, "GET", "/.inspect/coverage", NULL, NULL) == 400U && g_rt5_resp.pending == FEMU_RTDB_PENDING_COVERAGE);
  /* `/.inspectx` is a data path (and not a `.json` one). */
  CHECK(rt5_do(db, "GET", "/.inspectx", NULL, NULL) == 400U && rt5_body_is("Append .json to your URL to use the REST API."));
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
