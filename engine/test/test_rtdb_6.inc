/* Realtime Database unit 6: PATCH and multi-path updates over REST.
   test/test_main.c includes this file after test_rtdb_5.inc (it reuses that file's trace replayer and request
   helpers); each suite here is listed in FEMU_TEST_SUITES_RTDB_6 and in test/suites/105-rtdb-6.suite. Expected answers
   are the reference's: rest-reference.trace (its own tests) and rest-patch.trace (test/data/rtdb/recorder/
   patch_rest.rs: hand-picked cases in three profiles and the rows of verification/pict/rtdb-patch.tsv). */

#include "femu_rtdb_update.h"
#include "femu_rtbdata_merge_sort.h"

#define FEMU_TEST_SUITES_RTDB_6(X) \
  X(test_rtdb_6_reference_trace)    \
  X(test_rtdb_6_patch_trace)        \
  X(test_rtdb_6_write_order)        \
  X(test_rtdb_6_atomicity)          \
  X(test_rtdb_6_access)             \
  X(test_rtdb_6_namespaces)         \
  X(test_rtdb_6_input_limits)       \
  X(test_rtdb_6_out_of_memory)

/* The reference's own tests, the PATCH steps included: nothing is deferred to this unit any more. */
static FEMU_TEST_NOINLINE void test_rtdb_6_reference_trace(void) {
  rt5_trace_stats_t stats;
  rt5_replay_trace("rest-reference.trace", &stats);
  if (getenv("FEMU_RTDB6_VERBOSE") != NULL || stats.mismatched != 0U || stats.deferred_patch != 0U) {
    fprintf(stderr,
            "rest-reference.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched; deferred: patch "
            "%zu, rules %zu, untracked %zu, big %zu, verifier %zu; stream starts %zu\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched, stats.deferred_patch,
            stats.deferred_rules, stats.deferred_untracked, stats.deferred_big, stats.deferred_verifier, stats.streams);
  }
  CHECK(stats.mismatched == 0U);
  CHECK(stats.deferred_patch == 0U);
  CHECK(stats.compared == 11836U && stats.sequences_cut == 35U && stats.streams == 3U);
}

/* Every PATCH case of rest-patch.trace, in the emulator, strict and locked profiles, and every PICT row: all compared,
   none cut. */
static FEMU_TEST_NOINLINE void test_rtdb_6_patch_trace(void) {
  rt5_trace_stats_t stats;
  rt5_replay_trace("rest-patch.trace", &stats);
  if (getenv("FEMU_RTDB6_VERBOSE") != NULL || stats.mismatched != 0U || stats.sequences_cut != 0U) {
    fprintf(stderr, "rest-patch.trace: %zu sequences (%zu cut), %zu requests, %zu compared, %zu mismatched\n",
            stats.sequences, stats.sequences_cut, stats.requests, stats.compared, stats.mismatched);
  }
  CHECK(stats.sequences == 871U);
  CHECK(stats.sequences_cut == 0U);
  CHECK(stats.mismatched == 0U);
  CHECK(stats.compared == stats.requests && stats.requests == 2646U);
  CHECK(femu_btree_debug_live_nodes() == 0U && femu_btree_debug_live_kvs() == 0U);
}

/* The order of the entries of one write, against every order the reference recorded from the official emulator and
   from scala-library 2.12.12 (test/data/rtdb/multi-path-order.tsv). */
static FEMU_TEST_NOINLINE void test_rtdb_6_write_order(void) {
  FILE *fp = rt1_open_corpus("multi-path-order.tsv");
  static char line[1 << 16];
  static char *cols[600];
  static femu_slice_t raw[300], keys[300][40];
  static const femu_slice_t *key_lists[300];
  static size_t depths[300], order[300];
  size_t rows = 0U, hashed = 0U, nested = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t len = strlen(line);
    CHECK(len > 0U && line[len - 1U] == '\n');
    line[--len] = '\0';
    if (line[0] == '#') continue;
    size_t n = rt5_split(line, cols, 600U);
    size_t count = (size_t)strtoul(cols[0], NULL, 10);
    CHECK(count <= 300U && n == 1U + 2U * count);
    for (size_t i = 0U; i < count; i++) {
      char *text = cols[1U + i];
      size_t text_len = rt5_unescape(text);
      raw[i] = femu_slice_from_bytes((const uint8_t *)text, text_len);
      depths[i] = 0U;
      for (size_t at = 0U; at < text_len;) {
        size_t end = at;
        while (end < text_len && text[end] != '/') end++;
        if (end > at) {
          CHECK(depths[i] < 40U);
          keys[i][depths[i]++] = femu_slice_from_bytes((const uint8_t *)text + at, end - at);
        }
        at = end + 1U;
      }
      key_lists[i] = keys[i];
      nested += depths[i] > 1U ? 1U : 0U;
    }
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 0U));
    femu_rtdb_write_node_t root;
    CHECK(femu_rtdb_write_tree(raw, key_lists, depths, count, &arena, &root));
    CHECK(femu_rtdb_write_order(&root, order, 300U) == count);
    for (size_t i = 0U; i < count; i++) {
      char *want = cols[1U + count + i];
      size_t want_len = rt5_unescape(want);
      char got[2048];
      size_t got_len = 0U;
      for (size_t k = 0U; k < depths[order[i]]; k++) {
        const femu_slice_t *key = &keys[order[i]][k];
        if (k > 0U) got[got_len++] = '/';
        CHECK(got_len + key->len < sizeof(got));
        memcpy(got + got_len, key->ptr, key->len);
        got_len += key->len;
      }
      if (got_len != want_len || memcmp(got, want, want_len) != 0) {
        fprintf(stderr, "multi-path-order.tsv row %zu, place %zu: want %.*s, got %.*s\n", rows + 1U, i, (int)want_len, want,
                (int)got_len, got);
        CHECK(false);
      }
    }
    femu_arena_destroy(&arena);
    rows++;
    hashed += count > 4U ? 1U : 0U;
  }
  fclose(fp);
  CHECK(rows == 405U && hashed >= 200U && nested >= 100U);

  /* An empty write is an empty node; a repeated path keeps the first entry in map order, and a path below another's
     end is still listed below it (the reference's tree refuses such a write, but the gathering does not). */
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 0U));
  femu_rtdb_write_node_t root;
  CHECK(femu_rtdb_write_tree(NULL, NULL, NULL, 0U, &arena, &root));
  CHECK(root.count == 0U && root.leaf == FEMU_RTDB_WRITE_NO_LEAF && femu_rtdb_write_order(&root, order, 300U) == 0U);
  femu_slice_t r3[3] = {femu_slice_from_cstr("/a"), femu_slice_from_cstr("a"), femu_slice_from_cstr("a/b")};
  femu_slice_t a[1] = {femu_slice_from_cstr("a")}, ab[2] = {femu_slice_from_cstr("a"), femu_slice_from_cstr("b")};
  const femu_slice_t *k3[3] = {a, a, ab};
  size_t d3[3] = {1U, 1U, 2U};
  CHECK(femu_rtdb_write_tree(r3, k3, d3, 3U, &arena, &root));
  CHECK(root.count == 1U && root.children[0].leaf == 0U && root.children[0].count == 1U);
  CHECK(femu_rtdb_write_order(&root, order, 300U) == 2U && order[0] == 0U && order[1] == 2U);
  CHECK(femu_rtdb_write_order(&root, order, 1U) == 1U); /* the capacity bounds what is written */

  /* Two texts of the same path among five entries (hashed order): the node keeps the one first in map order, whether
     or not that is the first sent. Both ways round are seen. */
  static const char *const k_same[4][2] = {{"/a", "a"}, {"a", "/a"}, {"a/", "//a"}, {"//a", "a/"}};
  bool later_first = false;
  for (size_t c = 0U; c < 4U; c++) {
    femu_slice_t r5[5] = {femu_slice_from_cstr(k_same[c][0]), femu_slice_from_cstr(k_same[c][1]), femu_slice_from_cstr("b"),
                          femu_slice_from_cstr("c"), femu_slice_from_cstr("d")};
    femu_slice_t b[1] = {femu_slice_from_cstr("b")}, cc[1] = {femu_slice_from_cstr("c")}, d[1] = {femu_slice_from_cstr("d")};
    const femu_slice_t *k5[5] = {a, a, b, cc, d};
    size_t d5[5] = {1U, 1U, 1U, 1U, 1U}, map[5], rank[5];
    CHECK(femu_rtdb_scala_order(r5, 5U, map));
    for (size_t k = 0U; k < 5U; k++) rank[map[k]] = k;
    size_t want = rank[0] < rank[1] ? 0U : 1U;
    later_first = later_first || want == 1U;
    CHECK(femu_rtdb_write_tree(r5, k5, d5, 5U, &arena, &root));
    CHECK(femu_rtdb_write_order(&root, order, 300U) == 4U);
    bool seen = false;
    for (size_t k = 0U; k < root.count; k++) {
      if (femu_slice_eq(root.children[k].key, a[0])) {
        CHECK(root.children[k].leaf == want);
        seen = true;
      }
    }
    CHECK(seen);
  }
  CHECK(later_first);

  /* Randomized differential check: proved `rtbdata_merge_sort_keys` matches an independent
     stable insertion sort across lengths 0..64 with heavy key ties, and `femu_rtdb_write_tree`
     (which calls `rtbdata_merge_sort_keys` for child-group ordering) preserves stability. */
  {
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (size_t trial = 0U; trial < 128U; trial++) {
      size_t n = trial < 16U ? trial : (size_t)((rng >> 16) % 65U);
      rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
      uint64_t keys[64], items[64], spare[64], ref[64];
      uint64_t modulus = (trial % 4U) == 0U ? 2U : ((trial % 4U) == 1U ? 5U : 17U);
      for (size_t k = 0U; k < n; k++) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        keys[k] = (rng >> 32) % modulus;
        items[k] = (uint64_t)k;
        ref[k] = (uint64_t)k;
      }
      /* Independent stable insertion sort on `ref`. */
      for (size_t a = 1U; a < n; a++) {
        uint64_t cur = ref[a];
        size_t b = a;
        while (b > 0U && keys[ref[b - 1U]] > keys[cur]) {
          ref[b] = ref[b - 1U];
          b--;
        }
        ref[b] = cur;
      }
      rtbdata_merge_sort_keys(items, spare, keys, n, n);
      for (size_t k = 0U; k < n; k++) {
        CHECK(items[k] == ref[k]);
        if (k + 1U < n) {
          CHECK(keys[items[k]] <= keys[items[k + 1U]]);
          if (keys[items[k]] == keys[items[k + 1U]]) CHECK(items[k] < items[k + 1U]);
        }
      }
    }
  }
  femu_arena_destroy(&arena);

  /* `femu_rtdb_json_resolve` refuses a placeholder with any sibling but `.priority`, wherever the sibling sorts. */
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_tree_t tree;
  CHECK(femu_arena_init(&arena, 0U) && femu_rtdb_tree_init(&tree, &limits));
  femu_rtdb_path_t at;
  CHECK(femu_rtdb_path_parse((const uint8_t *)"p", 1U, &limits, &at) == FEMU_RTDB_OK);
  static const struct {
    const char *json;
    femu_rtdb_err_t want;
  } k_sv[] = {
      {"{\".sv\":\"timestamp\"}", FEMU_RTDB_OK},
      {"{\".sv\":\"timestamp\",\".priority\":1}", FEMU_RTDB_OK},
      {"{\".sv\":\"timestamp\",\"y\":1}", FEMU_RTDB_ERR_INVALID_SERVER_VALUE},  /* the sibling sorts last */
      {"{\".sv\":\"timestamp\",\".a\":1}", FEMU_RTDB_ERR_INVALID_SERVER_VALUE}, /* first */
      {"{\"x\":{\".sv\":\"timestamp\",\"$\":1}}", FEMU_RTDB_ERR_INVALID_SERVER_VALUE},
  };
  for (size_t i = 0U; i < sizeof(k_sv) / sizeof(k_sv[0]); i++) {
    femu_rtdb_json_read_t read;
    CHECK(femu_rtdb_json_read((const uint8_t *)k_sv[i].json, strlen(k_sv[i].json), NULL, &arena, &read) ==
          FEMU_RTDB_JSON_READ_OK);
    const femu_rtdb_json_t *out = NULL;
    CHECK(femu_rtdb_json_resolve(&tree, &at, read.json, 42, &arena, &out) == k_sv[i].want);
  }
  femu_rtdb_tree_destroy(&tree);
  femu_arena_destroy(&arena);
}

/* The answer and ETag of a full read of the default namespace, to compare before and after a refused update. */
static void rt6_snapshot(femu_rtdb_db_t *db, char *out, size_t cap) {
  CHECK(rt5_do(db, "GET", "/.json?format=export", RT5_OWNER "\nX-Firebase-ETag: true", NULL) == 200U);
  const char *etag = femu_rtdb_response_header(&g_rt5_resp, "ETag");
  CHECK(etag != NULL);
  int n = snprintf(out, cap, "%s %.*s", etag, (int)g_rt5_resp.body.len, (const char *)g_rt5_resp.body.bytes);
  CHECK(n > 0 && (size_t)n < cap);
}

#define RT6_SEED "{\"a\":{\"x\":3,\"y\":\"two\",\".priority\":2},\"b\":{\"x\":1},\"d\":5}"
#define RT6_PATCH_ERROR "Invalid data; couldn't parse JSON object. Are you sending a JSON object with valid key names?"

/* All entries or none: an update one of whose entries the tree refuses (an overlap, a bad server value, a priority on
   an absent node, a path or a value too long or too deep, a bad key below an entry) changes nothing, whichever entry
   it is; an accepted one writes every entry, with server values resolved against the tree before it. */
static FEMU_TEST_NOINLINE void test_rtdb_6_atomicity(void) {
  static const struct {
    const char *body, *message;
  } k_refused[] = {
      {"{\"a/x\":100,\"a\":1}", RT6_PATCH_ERROR},
      {"{\"a\":1,\"a/x\":100}", RT6_PATCH_ERROR},
      {"{\"a/x\":100,\"/a/x/\":1}", RT6_PATCH_ERROR},
      {"{\"d\":100,\"b\":{\".sv\":\"bogus\"}}", RT6_PATCH_ERROR},
      {"{\"b\":{\".sv\":\"bogus\"},\"d\":100}", RT6_PATCH_ERROR},
      {"{\"d\":100,\"zz/.priority\":1}", "could not set priority on non-existent node"},
      {"{\"d\":100,\"b\":{\"$\":1}}", RT6_PATCH_ERROR},
      {"{\"d\":100,\"b\":{\"x\":{\".value\":{}}}}", RT6_PATCH_ERROR},
      {"{\"d\":100,\"q/w/e/r/t/y/u/i/o/p/a/s/d/f/g/h/j/k/l/z/x/c/v/b/n/m/q/w/e/r/t\":{\"y\":{\"u\":1}}}", RT6_PATCH_ERROR},
      {"{\"d\":100,\"x\":{\".priority\":true}}", RT6_PATCH_ERROR},
  };
  for (int strict = 0; strict < 2; strict++) {
    femu_rtdb_db_t *db = rt5_db(strict != 0, false);
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=put", RT5_OWNER, "{\"x\":1}") == 200U);
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=PATCH", RT5_OWNER, "{\"y\":2}") == 200U);
    CHECK(rt5_refused(rt5_do(db, "PATCH", "/p.json?access_token=owner", "X-Firebase-ETag: true", "{\"z\":3}"), 400U,
                      "The 'X-Firebase-ETag' header is not supported with PATCH requests"));
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=GET", RT5_OWNER, NULL) == 405U);
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=DELETE&access_token=owner", "X-HTTP-Method-Override: GET", NULL) == 200U && rt5_body_is("{\"x\":1,\"y\":2}"));
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=bogus", RT5_OWNER, "{}") == 405U);
    CHECK(rt5_do(db, "GET", "/p.json", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"x\":1,\"y\":2}"));
    CHECK(rt5_do(db, "POST", "/p.json?x-http-method-override=DELETE", RT5_OWNER, NULL) == 200U);
    CHECK(rt5_do(db, "GET", "/p.json", RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
    for (unsigned row = 0; row < 8; ++row) {
      if (row & 4U) CHECK(rt5_do(db, "PUT", "/p.json", RT5_OWNER, "1") == 200U);
      const char *target = row & 1U ? (row & 2U ? "/p.json?x-http-method-override=PATCH&print=silent" : "/p.json?x-http-method-override=PATCH")
                                   : (row & 2U ? "/p.json?print=silent" : "/p.json");
      CHECK(rt5_do(db, row & 1U ? "POST" : "PATCH", target, RT5_OWNER, "null") == (row & 2U ? 204U : 200U));
      CHECK(row & 2U ? g_rt5_resp.body.len == 0U : rt5_body_is("null"));
      CHECK(rt5_do(db, "GET", "/p.json", RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
    }
    CHECK(rt5_do(db, "PUT", "/.json", RT5_OWNER, RT6_SEED) == 200U);
    char before[2048], after[2048];
    rt6_snapshot(db, before, sizeof(before));
    CHECK(rt5_refused(rt5_do(db, "POST", "/.json", RT5_OWNER, "{\"a.b\":1}"), 400U,
                      "Invalid data; couldn't parse JSON object, array, or value."));
    CHECK(rt5_do(db, "PUT", "/.json", RT5_OWNER, "{\".value\":null}") == 400U);
    rt6_snapshot(db, after, sizeof(after));
    CHECK(strcmp(before, after) == 0);
    for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
      CHECK(rt5_refused(rt5_do(db, "PATCH", "/.json", RT5_OWNER, k_refused[i].body), 400U, k_refused[i].message));
      rt6_snapshot(db, after, sizeof(after));
      CHECK(strcmp(before, after) == 0);
    }
    /* Accepted: both increments read the stored values before the update, the deletion empties `b`. */
    CHECK(rt5_do(db, "PATCH", "/.json", RT5_OWNER,
                 "{\"d\":{\".sv\":{\"increment\":1}},\"a/x\":{\".sv\":{\"increment\":10}},\"b/x\":null,\"ts\":{\".sv\":\"timestamp\"}}") ==
          200U);
    CHECK(rt5_body_is("{\"d\":6,\"a\":{\"x\":13},\"b\":{\"x\":null},\"ts\":1792408481564}"));
    CHECK(rt5_do(db, "GET", "/.json?format=export", RT5_OWNER, NULL) == 200U);
    CHECK(rt5_body_is("{\"a\":{\".priority\":2.0,\"x\":13,\"y\":\"two\"},\"d\":6,\"ts\":1792408481564}"));
    /* An empty update and a silent one answer and write as the reference does. */
    CHECK(rt5_do(db, "PATCH", "/.json", RT5_OWNER, "{}") == 200U && rt5_body_is("{}"));
    CHECK(rt5_do(db, "PATCH", "/a.json?print=silent", RT5_OWNER, "{\"y\":null}") == 204U && g_rt5_resp.body.len == 0U);
    CHECK(rt5_do(db, "GET", "/a.json?format=export", RT5_OWNER, NULL) == 200U && rt5_body_is("{\".priority\":2.0,\"x\":13}"));
    /* Values go first and priorities last: a priority on a node the same update empties is dropped. */
    CHECK(rt5_do(db, "PATCH", "/.json", RT5_OWNER, "{\"a/.priority\":7,\"a/x\":null}") == 200U);
    CHECK(rt5_do(db, "GET", "/a.json?format=export", RT5_OWNER, NULL) == 200U && rt5_body_is("null"));
    rt5_end(db);
  }
}

/* Who may update: the default access and the credentials of both profiles, each allowed and refused; a refused update
   changes nothing. Without rules every path of an update is judged by the same answer. */
static FEMU_TEST_NOINLINE void test_rtdb_6_access(void) {
  static const struct {
    bool strict, locked;
    /* refused with the credential, before the body is read (a strict profile's credential that names no one) */
    bool early;
    const char *target, *headers;
    unsigned status;
    const char *message;
  } k_rows[] = {
      {false, false, false, "/.json", NULL, 200U, NULL},
      {false, false, false, "/.json?auth=opaque", NULL, 200U, NULL},
      {false, false, false, "/.json", "Authorization: Bearer anything", 200U, NULL},
      {false, true, false, "/.json", RT5_OWNER, 200U, NULL},
      {false, true, false, "/.json?access_token=owner", NULL, 200U, NULL},
      {false, true, false, "/.json", NULL, 401U, "Permission denied"},
      {false, true, false, "/.json", "Authorization: Bearer anything", 401U, "Permission denied"},
      {false, true, false, "/.json?auth=" RT5_JWT, NULL, 401U, "Permission denied"},
      {false, true, false, "/.json?auth_variable_override=%7B%22uid%22%3A%22u%22%7D", RT5_OWNER, 401U, "Permission denied"},
      {true, false, false, "/.json", RT5_OWNER, 200U, NULL},
      {true, false, false, "/.json", NULL, 200U, NULL},
      {true, false, true, "/.json", "Authorization: Bearer anything", 401U, "Permission denied"},
      {true, false, true, "/.json?access_token=x", NULL, 401U, "Permission denied"},
      {true, false, true, "/.json?auth=opaque", NULL, 401U, "Permission denied"},
      {true, false, true, "/.json?auth=" RT5_JWT_NO_SUB, NULL, 401U, "Permission denied"},
      {true, true, false, "/.json", RT5_OWNER, 200U, NULL},
      {true, true, false, "/.json", NULL, 401U, "Permission denied"},
      {true, true, false, "/.json?auth=" RT5_JWT, NULL, 401U, "Permission denied"}, /* a user: judged by the access */
  };
  for (size_t i = 0U; i < sizeof(k_rows) / sizeof(k_rows[0]); i++) {
    femu_rtdb_db_t *db = rt5_db(k_rows[i].strict, k_rows[i].locked);
    CHECK(rt5_do(db, "PUT", "/.json", RT5_OWNER, RT6_SEED) == 200U);
    char before[2048], after[2048];
    rt6_snapshot(db, before, sizeof(before));
    unsigned status = rt5_do(db, "PATCH", k_rows[i].target, k_rows[i].headers, "{\"a/x\":9,\"new/deep\":1}");
    if (k_rows[i].message != NULL) {
      CHECK(rt5_refused(status, k_rows[i].status, k_rows[i].message));
      rt6_snapshot(db, after, sizeof(after));
      CHECK(strcmp(before, after) == 0);
    } else {
      CHECK(status == k_rows[i].status && rt5_body_is("{\"a\":{\"x\":9},\"new\":{\"deep\":1}}"));
      CHECK(rt5_do(db, "GET", "/new/deep.json", RT5_OWNER, NULL) == 200U && rt5_body_is("1"));
    }
    /* A refused body is refused before the default access is judged (a strict credential that names no one is refused
       first, with the request); a refused access before the paths are joined. */
    unsigned bad_status = rt5_do(db, "PATCH", k_rows[i].target, k_rows[i].headers, "{\"$\":1}");
    CHECK(k_rows[i].early ? rt5_refused(bad_status, 401U, "Permission denied") : rt5_refused(bad_status, 400U, RT6_PATCH_ERROR));
    char below[256];
    snprintf(below, sizeof(below), "/a/x/.priority%s", k_rows[i].target + 1);
    unsigned below_status = rt5_do(db, "PATCH", below, k_rows[i].headers, "{\"y\":1}");
    if (k_rows[i].message != NULL) {
      CHECK(rt5_refused(below_status, k_rows[i].status, k_rows[i].message));
    } else {
      CHECK(rt5_refused(below_status, 400U, RT6_PATCH_ERROR));
    }
    rt5_end(db);
  }
}

/* An update writes in its own namespace only: another namespace's data is neither read for its server values nor
   changed, and a key cannot name another namespace or climb out of its base. */
static FEMU_TEST_NOINLINE void test_rtdb_6_namespaces(void) {
  femu_rtdb_db_t *db = rt5_db(true, false);
  CHECK(rt5_do(db, "PUT", "/.json?ns=one", RT5_OWNER, "{\"n\":5,\"k\":{\"x\":1}}") == 200U);
  CHECK(rt5_do(db, "PUT", "/.json?ns=two", RT5_OWNER, "{\"n\":100}") == 200U);
  CHECK(rt5_do(db, "PATCH", "/.json?ns=one", RT5_OWNER, "{\"n\":{\".sv\":{\"increment\":1}},\"k/y\":2}") == 200U);
  CHECK(rt5_body_is("{\"n\":6,\"k\":{\"y\":2}}"));
  CHECK(rt5_do(db, "GET", "/.json?ns=two", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"n\":100}"));
  CHECK(rt5_do(db, "PATCH", "/.json", "Host: two.firebaseio.com\n" RT5_OWNER, "{\"m\":1}") == 200U);
  CHECK(rt5_do(db, "GET", "/.json?ns=two", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"m\":1,\"n\":100}"));
  CHECK(rt5_do(db, "GET", "/.json?ns=one", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"k\":{\"x\":1,\"y\":2},\"n\":6}"));
  /* Keys that would leave the base or name another database are refused or stay keys of this one. */
  static const char *const k_refused[] = {
      "{\"../two/n\":1}", "{\"k/../../n\":1}", "{\".\":1}", "{\"..\":1}", "{\".info/x\":1}",
      "{\"/\":1}", "{\"\":1}", "{\"k/.priority/x\":1}",
  };
  for (size_t i = 0U; i < sizeof(k_refused) / sizeof(k_refused[0]); i++) {
    CHECK(rt5_refused(rt5_do(db, "PATCH", "/k.json?ns=one", RT5_OWNER, k_refused[i]), 400U, RT6_PATCH_ERROR));
  }
  CHECK(rt5_do(db, "PATCH", "/k.json?ns=one", RT5_OWNER, "{\"z?ns=two\":1,\"w&ns=two\":2,\"%2E%2E\":3}") == 200U);
  CHECK(rt5_do(db, "GET", "/.json?ns=two", RT5_OWNER, NULL) == 200U && rt5_body_is("{\"m\":1,\"n\":100}"));
  CHECK(rt5_do(db, "GET", "/k.json?ns=one", RT5_OWNER, NULL) == 200U);
  CHECK(rt5_body_is("{\"%2E%2E\":3,\"w&ns=two\":2,\"x\":1,\"y\":2,\"z?ns=two\":1}"));
  /* A bad namespace name is refused before the body is read. */
  CHECK(rt5_refused(rt5_do(db, "PATCH", "/.json?ns=Two!", RT5_OWNER, "{\"m\":2}"), 403U, "Invalid Firebase database name"));
  rt5_end(db);
}

/* Builds `{"<key>":1}` with a key of `key_len` bytes of `fill` after `prefix`. */
static size_t rt6_body_with_key(char *out, size_t cap, const char *prefix, size_t key_len, char fill) {
  size_t n = 0U, prefix_len = strlen(prefix);
  CHECK(prefix_len + key_len + 8U < cap);
  memcpy(out, "{\"", 2U);
  n = 2U;
  memcpy(out + n, prefix, prefix_len);
  n += prefix_len;
  memset(out + n, fill, key_len);
  n += key_len;
  memcpy(out + n, "\":1}", 5U);
  return n + 4U;
}

/* Keys with NUL, control characters, `$#[]` and dots; the path limit (768 bytes) and the depth limit (32 keys) at and
   one past the boundary, alone and joined with the base; long strings; many entries up to and past the request's
   memory, a refused one leaving everything as it was. */
static FEMU_TEST_NOINLINE void test_rtdb_6_input_limits(void) {
  femu_rtdb_db_t *db = rt5_db(true, false);
  CHECK(rt5_do(db, "PUT", "/.json", RT5_OWNER, RT6_SEED) == 200U);
  char before[2048], after[2048];
  rt6_snapshot(db, before, sizeof(before));
  static const char *const k_keys[] = {"{\"a\\u0000b\":1}", "{\"\\u0000\":1}", "{\"a\\u0001\":1}", "{\"a\\u001f\":1}",
                                       "{\"a\\u007f\":1}", "{\"a\\n\":1}", "{\"a$\":1}", "{\"a#\":1}", "{\"a[\":1}",
                                       "{\"a]\":1}", "{\"a.b\":1}", "{\"x\":1,\"a\\u0000\":2}"};
  for (size_t i = 0U; i < sizeof(k_keys) / sizeof(k_keys[0]); i++) {
    CHECK(rt5_refused(rt5_do(db, "PATCH", "/.json", RT5_OWNER, k_keys[i]), 400U, RT6_PATCH_ERROR));
  }
  /* A raw NUL or control byte in the body is no JSON. */
  static const char k_raw_nul[] = "{\"a\0\":1}";
  CHECK(rt5_refused(rt5_send(db, false, "PATCH", "/.json", 6U, RT5_OWNER, k_raw_nul, sizeof(k_raw_nul) - 1U), 400U,
                    RT6_PATCH_ERROR));
  rt6_snapshot(db, after, sizeof(after));
  CHECK(strcmp(before, after) == 0);
  /* The path limit: `b` (1 byte) + `/` + the key holds at most 768 bytes. */
  static char body[4096];
  size_t n = rt6_body_with_key(body, sizeof(body), "", 766U, 'k');
  CHECK(rt5_send(db, false, "PATCH", "/b.json", 7U, RT5_OWNER, body, n) == 200U);
  n = rt6_body_with_key(body, sizeof(body), "", 767U, 'k');
  CHECK(rt5_refused(rt5_send(db, false, "PATCH", "/b.json", 7U, RT5_OWNER, body, n), 400U, RT6_PATCH_ERROR));
  n = rt6_body_with_key(body, sizeof(body), "", 768U, 'k');
  CHECK(rt5_send(db, false, "PATCH", "/.json", 6U, RT5_OWNER, body, n) == 200U);
  n = rt6_body_with_key(body, sizeof(body), "", 769U, 'k');
  CHECK(rt5_refused(rt5_send(db, false, "PATCH", "/.json", 6U, RT5_OWNER, body, n), 400U, RT6_PATCH_ERROR));
  /* The depth limit: 32 keys with the value. */
  char deep[256] = "{\"", target[128];
  size_t at = 2U;
  for (int i = 0; i < 31; i++) at += (size_t)snprintf(deep + at, sizeof(deep) - at, "%s%c", i == 0 ? "" : "/", 'a' + i % 26);
  snprintf(deep + at, sizeof(deep) - at, "\":1}");
  CHECK(rt5_do(db, "PATCH", "/q.json", RT5_OWNER, deep) == 200U); /* q + 31 keys */
  CHECK(rt5_refused(rt5_do(db, "PATCH", "/q/r.json", RT5_OWNER, deep), 400U, RT6_PATCH_ERROR));
  snprintf(target, sizeof(target), "/q.json");
  CHECK(rt5_refused(rt5_do(db, "PATCH", target, RT5_OWNER, "{\"a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/a/b/c/d/e\":{\"z\":1}}"),
                    400U, RT6_PATCH_ERROR));
  /* A string at the limit and one past it (the profile's limit, 10 MiB). */
  size_t big = 10U * 1024U * 1024U;
  char *text = (char *)malloc(big + 64U);
  CHECK(text != NULL);
  memcpy(text, "{\"s\":\"", 6U);
  memset(text + 6U, 'x', big);
  memcpy(text + 6U + big, "\"}", 3U);
  CHECK(rt5_send(db, false, "PATCH", "/.json?print=silent", 19U, RT5_OWNER, text, big + 8U) == 204U);
  memcpy(text + 6U, "y", 1U);
  memset(text + 6U + big, 'x', 1U);
  memcpy(text + 7U + big, "\"}", 3U);
  CHECK(rt5_refused(rt5_send(db, false, "PATCH", "/.json", 6U, RT5_OWNER, text, big + 9U), 400U, RT6_PATCH_ERROR));
  free(text);
  CHECK(rt5_do(db, "GET", "/s.json", RT5_OWNER, NULL) == 200U && g_rt5_resp.body.len == big + 2U);
  CHECK(g_rt5_resp.body.bytes[1] == (uint8_t)'x'); /* the refused one left the accepted one */
  rt5_end(db);

  /* Many entries: the request's memory bounds an update; the largest that fits is written whole, one entry more is
     refused as too large and changes nothing. */
  femu_rtdb_rest_options_t options;
  femu_rtdb_rest_options_init(&options);
  options.arena_max_bytes = 4U * 1024U * 1024U;
  db = femu_rtdb_db_create(&options, 7U);
  CHECK(db != NULL);
  size_t cap = 64U * 1024U;
  char *many = (char *)malloc(cap * 16U);
  CHECK(many != NULL);
  size_t fits = 0U;
  for (size_t entries = 1U; entries < cap; entries++) {
    size_t len = 1U;
    many[0] = '{';
    for (size_t i = 0U; i < entries; i++) len += (size_t)snprintf(many + len, 32U, "%s\"e%zu\":1", i == 0U ? "" : ",", i);
    many[len++] = '}';
    char state[64];
    CHECK(rt5_do(db, "GET", "/.json?shallow=true", NULL, NULL) == 200U);
    snprintf(state, sizeof(state), "%zu", g_rt5_resp.body.len);
    unsigned status = rt5_send(db, false, "PATCH", "/m.json?print=silent", 20U, NULL, many, len);
    if (status == 413U) {
      CHECK(rt5_body_is("Request body too large.")); /* in plain text */
      CHECK(rt5_do(db, "GET", "/.json?shallow=true", NULL, NULL) == 200U);
      CHECK(g_rt5_resp.body.len == (size_t)strtoul(state, NULL, 10));
      break;
    }
    CHECK(status == 204U);
    fits = entries;
    if (entries < 64U) continue;
    entries += entries / 8U; /* grow faster far from the boundary, then step back to find it exactly */
    CHECK(rt5_do(db, "DELETE", "/m.json", NULL, NULL) == 200U);
  }
  CHECK(fits > 100U && fits < cap);
  /* Exactly at the boundary: `fits` and `fits + 1` found by stepping one at a time from below it. */
  size_t lo = fits;
  for (;;) {
    size_t len = 1U;
    many[0] = '{';
    for (size_t i = 0U; i < lo + 1U; i++) len += (size_t)snprintf(many + len, 32U, "%s\"e%zu\":1", i == 0U ? "" : ",", i);
    many[len++] = '}';
    CHECK(rt5_do(db, "DELETE", "/m.json", NULL, NULL) == 200U);
    unsigned status = rt5_send(db, false, "PATCH", "/m.json?print=silent", 20U, NULL, many, len);
    if (status == 413U) {
      CHECK(rt5_do(db, "GET", "/m.json", NULL, NULL) == 200U && rt5_body_is("null"));
      break;
    }
    CHECK(status == 204U);
    lo++;
  }
  CHECK(lo >= fits);
  free(many);
  rt5_end(db);
}

/* Memory running out anywhere in an update (the request's steps and the tree's) answers, and leaves the update
   written whole or not at all. */
static FEMU_TEST_NOINLINE void test_rtdb_6_out_of_memory(void) {
  static const char k_body[] =
      "{\"a/x\":{\".sv\":{\"increment\":1}},\"b\":null,\"k1\":1,\"k2\":2,\"k3\":{\"y\":[1,2]},\"a/.priority\":9}";
  static const char k_old[] = "{\"a\":{\".priority\":2.0,\"x\":3,\"y\":\"two\"},\"b\":{\"x\":1},\"d\":5}";
  static const char k_new[] =
      "{\"a\":{\".priority\":9,\"x\":4,\"y\":\"two\"},\"d\":5,\"k1\":1,\"k2\":2,\"k3\":{\"y\":[1,2]}}";
  for (int which = 0; which < 2; which++) {
    size_t steps = 0U;
    for (size_t fail = 0U; fail == 0U || fail <= steps + 1U; fail++) {
      femu_rtdb_db_t *db = rt5_db(false, false);
      CHECK(rt5_do(db, "PUT", "/.json", NULL, RT6_SEED) == 200U);
      /* Counting starts again here: `fail` is the step of this request that fails (0: none). */
      if (which == 0) femu_rtdb_rest_debug_fail_at(fail);
      else femu_rtdb_tree_debug_fail_at(fail);
      unsigned status = rt5_do(db, "PATCH", "/.json", NULL, k_body);
      size_t used = which == 0 ? femu_rtdb_rest_debug_steps() : femu_rtdb_tree_debug_steps();
      femu_rtdb_rest_debug_fail_at(0U);
      femu_rtdb_tree_debug_fail_at(0U);
      if (fail == 0U) {
        steps = used;
        CHECK(status == 200U && rt5_body_is("{\"k2\":2,\"a\":{\"x\":4,\".priority\":9},\"b\":null,\"k1\":1,\"k3\":{\"y\":[1,2]}}"));
      } else {
        CHECK(status == 200U || status == 413U || status == 500U);
      }
      CHECK(rt5_do(db, "GET", "/.json?format=export", NULL, NULL) == 200U);
      CHECK(status == 200U ? rt5_body_is(k_new) : rt5_body_is(k_old));
      rt5_end(db);
    }
    CHECK(steps >= 1U);
  }
}
