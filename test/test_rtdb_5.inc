/* Realtime Database unit 5: the REST API (GET, PUT, POST, DELETE, queries, ETags, output options) and its port.
   test/test_main.c includes this file after test_rtdb_4.inc; each suite here is listed in FEMU_TEST_SUITES_RTDB_5 and
   in test/suites/104-rtdb-5.suite. Expected answers are the reference's: test/data/rtdb/rest-reference.trace holds
   every request its own tests (tests/rest.rs, rest_parity.rs, server.rs, member_order.rs, invalid_utf8.rs,
   properties.rs and the unit tests of the crate) sent and what it answered. */

#include "femu_rtdb_rest.h"

#define FEMU_TEST_SUITES_RTDB_5(X) \
  X(test_rtdb_5_reference_trace)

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
