/* Compatibility regressions for the fifth strict Firestore unit.
   The first part ports the reference's PartitionQuery tests: `crates/fireemu-adapter-grpc/src/partition.rs` (unit
   tests), `tests/firestore_partition_query_lean_corpus.rs` and `tests/firestore_partition_request_lean_corpus.rs`
   (the corpora under test/data/firestore are copies of the reference's `tests/fixtures/lean-firestore-partition-*.corpus`),
   and checks that REST `:partitionQuery` and gRPC `PartitionQuery` (`service.rs` partition_query, both calling
   `local.rs` partition_query) answer the same input with the same cursors and refusals.
   The second part covers each named database's own Security Rules (`rules.rs` rules_for_database).
   test/test_main.c includes this file after test_mut_firestore.inc (it uses the `mf_` and `sf_` helpers); each suite here is
   listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_5 and in test/suites/48-strict-firestore-5.suite. */

#include "femu_rules_report.h"
#include "femu_report_policy.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_5(X) \
  X(test_strict_firestore_5_partition_unit) \
  X(test_strict_firestore_5_partition_query_corpus) \
  X(test_strict_firestore_5_partition_request_corpus) \
  X(test_strict_firestore_5_partition_grpc_matches_rest) \
  X(test_strict_firestore_5_partition_grpc_refusals) \
  X(test_strict_firestore_5_database_rules_selection) \
  X(test_strict_firestore_5_database_rules_bounds) \
  X(test_strict_firestore_5_project_coverage) \
  X(test_strict_firestore_5_database_rules_route) \
  X(test_strict_firestore_5_database_rules_forgotten_on_delete) \
  X(test_strict_firestore_5_database_rules_pict)

/* --- The sampler: `partition.rs` key_hash, is_sample, partition_cursors --- */

/* A document of the test: its project, database and relative path, and its resource name. */
typedef struct {
  char project[16];
  char database[16];
  char relative[64];
  char name[160];
} sf5_key_t;

static void sf5_key_set(sf5_key_t *k, const char *project, const char *database, const char *relative) {
  (void)snprintf(k->project, sizeof(k->project), "%s", project);
  (void)snprintf(k->database, sizeof(k->database), "%s", database);
  (void)snprintf(k->relative, sizeof(k->relative), "%s", relative);
  (void)snprintf(k->name, sizeof(k->name), "projects/%s/databases/%s/documents/%s", project, database, relative);
}

/* Compares relative paths segment by segment (the order of `DocumentPath`'s pairs). */
static int sf5_relative_cmp(const char *a, const char *b) {
  for (;;) {
    size_t la = strcspn(a, "/"), lb = strcspn(b, "/");
    size_t m = la < lb ? la : lb;
    int c = memcmp(a, b, m);
    if (c != 0) return c;
    if (la != lb) return la < lb ? -1 : 1;
    a += la;
    b += lb;
    if (*a == '\0' || *b == '\0') return *a == *b ? 0 : (*a == '\0' ? -1 : 1);
    a++;
    b++;
  }
}

/* `DocumentPath`'s derived order: project, database, then the pairs. */
static int sf5_key_cmp(const void *x, const void *y) {
  const sf5_key_t *a = (const sf5_key_t *)x;
  const sf5_key_t *b = (const sf5_key_t *)y;
  int c = strcmp(a->project, b->project);
  if (c != 0) return c;
  c = strcmp(a->database, b->database);
  if (c != 0) return c;
  return sf5_relative_cmp(a->relative, b->relative);
}

/* The cursors over `keys` (sorted here into key order) for `count`, joined as `project:database:relative`. */
static void sf5_cursors_text(sf5_key_t *keys, size_t n, size_t count, femu_arena_t *arena, char *out, size_t cap) {
  qsort(keys, n, sizeof(keys[0]), sf5_key_cmp);
  femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(arena, (n > 0U ? n : 1U) * sizeof(femu_slice_t));
  CHECK(names != NULL);
  for (size_t i = 0U; i < n; i++) names[i] = femu_slice_from_cstr(keys[i].name);
  size_t *idx = NULL;
  size_t m = 0U;
  CHECK(femu_fs_partition_cursors(names, n, count, arena, &idx, &m) == FEMU_SVC_OK);
  size_t w = 0U;
  out[0] = '\0';
  if (m == 0U) (void)snprintf(out, cap, "-");
  for (size_t i = 0U; i < m; i++) {
    const sf5_key_t *k = &keys[idx[i]];
    int c = snprintf(out + w, cap - w, "%s%s:%s:%s", i > 0U ? "," : "", k->project, k->database, k->relative);
    CHECK(c > 0 && (size_t)c < cap - w);
    if (c <= 0 || (size_t)c >= cap - w) return;
    w += (size_t)c;
  }
}

/* The sampled keys of `keys` (in key order), joined as `project:database:relative`. */
static void sf5_samples_text(sf5_key_t *keys, size_t n, char *out, size_t cap) {
  qsort(keys, n, sizeof(keys[0]), sf5_key_cmp);
  size_t w = 0U;
  bool any = false;
  out[0] = '\0';
  for (size_t i = 0U; i < n; i++) {
    if (!femu_fs_partition_is_sample(femu_slice_from_cstr(keys[i].relative))) continue;
    int c = snprintf(out + w, cap - w, "%s%s:%s:%s", any ? "," : "", keys[i].project, keys[i].database,
                     keys[i].relative);
    CHECK(c > 0 && (size_t)c < cap - w);
    if (c <= 0 || (size_t)c >= cap - w) return;
    w += (size_t)c;
    any = true;
  }
  if (!any) (void)snprintf(out, cap, "-");
}

/* `partition.rs` tests: `a_large_group_splits_at_about_one_key_in_141_and_counts_nest`,
 * `a_small_group_has_no_sample`, `only_a_query_over_all_descendants_is_split`. */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_partition_unit(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1048576U));
  static sf5_key_t group[2000];
  for (size_t i = 0U; i < 2000U; i++) {
    char rel[64];
    (void)snprintf(rel, sizeof(rel), "qroot/r%zu/qp/d%05zu", i % 3U, i);
    sf5_key_set(&group[i], "p", "(default)", rel);
  }
  qsort(group, 2000U, sizeof(group[0]), sf5_key_cmp);
  femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(&arena, 2000U * sizeof(femu_slice_t));
  CHECK(names != NULL);
  for (size_t i = 0U; i < 2000U; i++) names[i] = femu_slice_from_cstr(group[i].name);
  size_t *all = NULL;
  size_t all_n = 0U;
  CHECK(femu_fs_partition_cursors(names, 2000U, SIZE_MAX, &arena, &all, &all_n) == FEMU_SVC_OK);
  CHECK(all_n >= 8U && all_n <= 22U);
  size_t previous[64];
  size_t previous_n = 0U;
  static const size_t kCounts[] = {1U, 2U, 3U, 4U, 8U, 64U};
  for (size_t c = 0U; c < sizeof(kCounts) / sizeof(kCounts[0]); c++) {
    size_t *idx = NULL;
    size_t n = 0U;
    CHECK(femu_fs_partition_cursors(names, 2000U, kCounts[c], &arena, &idx, &n) == FEMU_SVC_OK);
    CHECK(n == (kCounts[c] < all_n ? kCounts[c] : all_n));
    for (size_t i = 1U; i < n; i++) CHECK(idx[i - 1U] < idx[i]); /* key order */
    for (size_t p = 0U; p < previous_n; p++) {                   /* nested */
      bool found = false;
      for (size_t i = 0U; i < n; i++) found = found || idx[i] == previous[p];
      CHECK(found);
    }
    CHECK(n <= 64U);
    for (size_t i = 0U; i < n && i < 64U; i++) previous[i] = idx[i];
    previous_n = n;
  }
  /* Deterministic. */
  size_t *again = NULL, *once = NULL;
  size_t again_n = 0U, once_n = 0U;
  CHECK(femu_fs_partition_cursors(names, 2000U, 8U, &arena, &once, &once_n) == FEMU_SVC_OK);
  CHECK(femu_fs_partition_cursors(names, 2000U, 8U, &arena, &again, &again_n) == FEMU_SVC_OK);
  CHECK(once_n == again_n && memcmp(once, again, once_n * sizeof(size_t)) == 0);

  /* A small group has no sample; an empty one has no cursor. */
  sf5_key_t small[5];
  for (size_t i = 0U; i < 5U; i++) {
    char rel[64];
    (void)snprintf(rel, sizeof(rel), "qroot/r%zu/qp/s%zu", i % 2U, i);
    sf5_key_set(&small[i], "p", "(default)", rel);
  }
  char text[256];
  sf5_cursors_text(small, 5U, 64U, &arena, text, sizeof(text));
  CHECK(strcmp(text, "-") == 0);
  sf5_cursors_text(small, 0U, 2U, &arena, text, sizeof(text));
  CHECK(strcmp(text, "-") == 0);

  /* Only a query over all descendants is split; a kindless one is answered with no partition. */
  femu_structured_query_t q;
  memset(&q, 0, sizeof(q));
  bool split = true;
  CHECK(strcmp(femu_fs_partition_check_query(&q, false, &split), "Query must select all descendant collections.") ==
        0);
  q.all_descendants = true;
  split = true;
  CHECK(femu_fs_partition_check_query(&q, false, &split) == NULL && !split);
  femu_arena_destroy(&arena);
}

/* `firestore_partition_query_lean_corpus.rs`: the samples and the cursors of each row. Keys are built as the
 * reference's `keys` builds them (prefix by `i % 4`, a nested shape under `roots/anchor<i % 3>`, and the namespaces
 * shape adding the same path in another project and another database). */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_partition_query_corpus(void) {
  FILE *fp = fopen("test/data/firestore/lean-firestore-partition-query.corpus", "r");
  CHECK(fp != NULL);
  if (fp == NULL) return;
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4U * 1048576U));
  static sf5_key_t keys[1600U * 4U];
  static char want_samples[65536], got[65536];
  char *line = NULL;
  size_t cap = 0U, rows = 0U, declared = 0U, failures = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (line[0] == '#') {
      CHECK(sscanf(line, "# %zu cases.", &declared) == 1);
      continue;
    }
    char *cols[8];
    size_t nc = 0U;
    for (char *tok = line; nc < 8U; nc++) {
      cols[nc] = tok;
      char *tab = strchr(tok, '\t');
      if (tab == NULL) {
        nc++;
        break;
      }
      *tab = '\0';
      tok = tab + 1;
    }
    CHECK(nc == 8U);
    if (nc != 8U) continue;
    rows++;
    size_t size = (size_t)strtoul(cols[4], NULL, 10);
    size_t requested = (size_t)strtoul(cols[5], NULL, 10);
    bool nested = strcmp(cols[1], "nested") == 0;
    bool namespaces = strcmp(cols[1], "namespaces") == 0;
    size_t n = 0U;
    for (size_t i = 0U; i < size; i++) {
      const char *prefix = i % 4U == 0U ? "é" : (i % 4U == 1U ? "item" : "🐦");
      char rel[64];
      if (nested) {
        (void)snprintf(rel, sizeof(rel), "roots/anchor%zu/items/%s%zu", i % 3U, prefix, i);
      } else {
        (void)snprintf(rel, sizeof(rel), "items/%s%zu", prefix, i);
      }
      if (namespaces) { /* as the reference's `keys`: the path itself is pushed twice */
        sf5_key_set(&keys[n++], "demo-b", "(default)", rel);
        sf5_key_set(&keys[n++], "demo-a", "(default)", rel);
        sf5_key_set(&keys[n++], "demo-a", "second", rel);
      }
      sf5_key_set(&keys[n++], "demo-a", "(default)", rel);
    }
    if (strcmp(cols[2], "reverse") == 0) {
      for (size_t i = 0U; i < n / 2U; i++) {
        sf5_key_t t = keys[i];
        keys[i] = keys[n - 1U - i];
        keys[n - 1U - i] = t;
      }
    }
    (void)snprintf(want_samples, sizeof(want_samples), "%s", cols[6]);
    sf5_samples_text(keys, n, got, sizeof(got));
    if (strcmp(got, want_samples) != 0) {
      failures++;
      fprintf(stderr, "  %s/%s/%s/%s samples\n    want %.200s\n    got  %.200s\n", cols[0], cols[1], cols[2], cols[3],
              want_samples, got);
    }
    sf5_cursors_text(keys, n, requested, &arena, got, sizeof(got));
    if (strcmp(got, cols[7]) != 0) {
      failures++;
      fprintf(stderr, "  %s/%s/%s/%s cursors\n    want %.300s\n    got  %.300s\n", cols[0], cols[1], cols[2], cols[3],
              cols[7], got);
    }
    femu_arena_reset_state(&arena);
  }
  free(line);
  fclose(fp);
  CHECK(declared == 72U && rows == declared);
  CHECK(failures == 0U);
  femu_arena_destroy(&arena);
}

/* `firestore_partition_request_lean_corpus.rs`: shape and refusal precedence of 512 canonical queries
 * (`scope|strict|limit|offset|projection|start|finish|ordered|result`). */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_partition_request_corpus(void) {
  FILE *fp = fopen("test/data/firestore/lean-firestore-partition-request.corpus", "r");
  CHECK(fp != NULL);
  if (fp == NULL) return;
  static const femu_query_order_t kByName = {{(const uint8_t *)"__name__", 8U}, false};
  char *line = NULL;
  size_t cap = 0U, rows = 0U, failures = 0U;
  bool header = false;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    if (line[0] == '#') {
      header = strcmp(line, "# scope|strict|limit|offset|projection|start|finish|ordered|result") == 0;
      continue;
    }
    char *cols[9];
    size_t nc = 0U;
    for (char *tok = line; nc < 9U; nc++) {
      cols[nc] = tok;
      char *bar = strchr(tok, '|');
      if (bar == NULL) {
        nc++;
        break;
      }
      *bar = '\0';
      tok = bar + 1;
    }
    CHECK(nc == 9U);
    if (nc != 9U) continue;
    rows++;
    femu_structured_query_t q;
    memset(&q, 0, sizeof(q));
    if (strcmp(cols[0], "collection") == 0) {
      q.collection_id = femu_slice_from_cstr("items");
    } else if (strcmp(cols[0], "group") == 0) {
      q.collection_id = femu_slice_from_cstr("items");
      q.all_descendants = true;
    } else if (strcmp(cols[0], "kindless") == 0) {
      q.all_descendants = true;
    } else {
      CHECK(strcmp(cols[0], "children") == 0);
    }
    bool strict = strcmp(cols[1], "on") == 0;
    q.has_limit = strcmp(cols[2], "on") == 0;
    q.limit = q.has_limit ? 1U : 0U;
    q.offset = strcmp(cols[3], "on") == 0 ? 1U : 0U;
    q.select_present = strcmp(cols[4], "on") == 0;
    q.start_at.present = strcmp(cols[5], "on") == 0;
    q.end_at.present = strcmp(cols[6], "on") == 0;
    if (strcmp(cols[7], "on") == 0) {
      q.order_by = &kByName;
      q.order_count = 1U;
    }
    bool split = false;
    const char *refusal = femu_fs_partition_check_query(&q, strict, &split);
    const char *got = refusal != NULL ? refusal : (split ? "split" : "no-split");
    if (strcmp(got, cols[8]) != 0) {
      failures++;
      fprintf(stderr, "  row %zu: want %s, got %s\n", rows, cols[8], got);
    }
  }
  free(line);
  fclose(fp);
  CHECK(header && rows == 512U);
  CHECK(failures == 0U);
}

/* --- One request over both transports --- */

/* The sampled keys of the reference's corpus (wide/root), as `test_mut_firestore_partition_pages` writes them, and
 * keys the sampler does not pick. */
static const char *const kSf5Samples[] = {"items/item1197", "items/item613", "items/é1300", "items/é248",
                                          "items/é900",     "items/🐦1046",  "items/🐦1370", "items/🐦1431",
                                          "items/🐦1595",   "items/🐦391",   "items/🐦470",  "items/🐦58"};
static const char *const kSf5Others[] = {"items/a", "items/b", "x/y/items/c", "items/d/items/e"};

/* `PartitionQueryRequest` (`1: parent, 2: structured_query, 3: partition_count, 4: page_token, 5: page_size`) over
 * the group `items` ordered by `__name__`. */
static size_t sf5_partition_pb(uint8_t *pb, const char *parent, int64_t count, const char *token, int64_t page_size) {
  /* `StructuredQuery { 2: from { 2: "items", 3: true }, 4: order_by { 1: { 2: "__name__" } } }` */
  static const uint8_t kSq[] = {0x12U, 0x09U, 0x12U, 0x05U, 'i',  't',  'e',  'm',  's',  0x18U, 0x01U, 0x22U, 0x0CU,
                                0x0AU, 0x0AU, 0x12U, 0x08U, '_',  '_',  'n',  'a',  'm',  'e',   '_',   '_'};
  size_t n = fsc_pb_str(pb, 0U, 1U, parent);
  n = fsc_pb_bytes(pb, n, 2U, kSq, sizeof(kSq));
  if (count != 0) n = fsc_pb_varint(pb, n, 3U, (uint64_t)count);
  if (token != NULL && token[0] != '\0') n = fsc_pb_str(pb, n, 4U, token);
  if (page_size != 0) n = fsc_pb_varint(pb, n, 5U, (uint64_t)page_size);
  return n;
}

/* The cursor names of a REST answer (`partitions[].values[0].referenceValue`), joined by ','. */
static void sf5_rest_cursors(femu_slice_t body, char *out, size_t cap) {
  static const char kKey[] = "\"referenceValue\":\"";
  size_t w = 0U;
  out[0] = '\0';
  for (size_t i = 0U; i + sizeof(kKey) - 1U <= body.len; i++) {
    if (memcmp(body.ptr + i, kKey, sizeof(kKey) - 1U) != 0) continue;
    size_t st = i + sizeof(kKey) - 1U, en = st;
    while (en < body.len && body.ptr[en] != '"') en++;
    int c = snprintf(out + w, cap - w, "%s%.*s", w > 0U ? "," : "", (int)(en - st), (const char *)body.ptr + st);
    if (c < 0 || (size_t)c >= cap - w) return;
    w += (size_t)c;
    i = en;
  }
}

/* The cursor names of a gRPC answer, joined by ','; each cursor has one value and no `before`. */
static void sf5_grpc_cursors(const uint8_t *msg, size_t len, char *out, size_t cap) {
  size_t w = 0U;
  out[0] = '\0';
  const uint8_t *cur = NULL;
  size_t cur_len = 0U;
  for (size_t i = 0U; fsc_pb_get(msg, len, 1U, i, &cur, &cur_len, NULL); i++) {
    const uint8_t *val = NULL, *ref = NULL;
    size_t val_len = 0U, ref_len = 0U;
    CHECK(fsc_pb_get(cur, cur_len, 1U, 0U, &val, &val_len, NULL));
    CHECK(!fsc_pb_get(cur, cur_len, 1U, 1U, NULL, NULL, NULL));
    CHECK(!fsc_pb_get(cur, cur_len, 2U, 0U, NULL, NULL, NULL));
    CHECK(fsc_pb_get(val, val_len, 5U, 0U, &ref, &ref_len, NULL));
    int c = snprintf(out + w, cap - w, "%s%.*s", w > 0U ? "," : "", (int)ref_len, (const char *)ref);
    if (c < 0 || (size_t)c >= cap - w) return;
    w += (size_t)c;
  }
}

/* The next page token of a gRPC answer (field 2), or "". */
static void sf5_grpc_token(const uint8_t *msg, size_t len, char *out, size_t cap) {
  const uint8_t *t = NULL;
  size_t tl = 0U;
  out[0] = '\0';
  if (fsc_pb_get(msg, len, 2U, 0U, &t, &tl, NULL) && tl < cap) {
    memcpy(out, t, tl);
    out[tl] = '\0';
  }
}

/* Every page of one request over gRPC, the cursors joined by ','; false when a page fails. */
static bool sf5_grpc_all_pages(mf_env_t *e, int64_t count, int64_t page_size, char *out, size_t cap) {
  char token[256] = "";
  size_t w = 0U;
  out[0] = '\0';
  for (int guard = 0; guard < 64; guard++) {
    uint8_t pb[512];
    size_t n = sf5_partition_pb(pb, FSC_NAME, count, token, page_size);
    const char *msg = NULL;
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    uint32_t st = fsc_grpc(&e->svc, &e->arena, e->now, "PartitionQuery", "Bearer owner", pb, n, &msg, &framed,
                           &framed_len, NULL);
    const uint8_t *body = NULL;
    size_t body_len = 0U;
    bool ok = st == FEMU_GRPC_OK && fsc_grpc_msg(framed, framed_len, &body, &body_len);
    char page[8192];
    if (ok) {
      sf5_grpc_cursors(body, body_len, page, sizeof(page));
      sf5_grpc_token(body, body_len, token, sizeof(token));
    }
    free(framed);
    if (!ok) {
      fprintf(stderr, "  gRPC PartitionQuery: %u %s\n", (unsigned)st, msg != NULL ? msg : "");
      return false;
    }
    if (page[0] != '\0') {
      int c = snprintf(out + w, cap - w, "%s%s", w > 0U ? "," : "", page);
      if (c < 0 || (size_t)c >= cap - w) return false;
      w += (size_t)c;
    }
    if (token[0] == '\0') return true;
  }
  return false;
}

/* Every page of one request over REST, the cursors joined by ','. */
static bool sf5_rest_all_pages(mf_env_t *e, int64_t count, int64_t page_size, char *out, size_t cap) {
  char token[256] = "";
  size_t w = 0U;
  out[0] = '\0';
  for (int guard = 0; guard < 64; guard++) {
    char body[1024];
    int bl = snprintf(body, sizeof(body), "{" MF_GROUP_QUERY ",\"partitionCount\":\"%lld\"", (long long)count);
    if (page_size != 0) bl += snprintf(body + bl, sizeof(body) - (size_t)bl, ",\"pageSize\":%lld", (long long)page_size);
    if (token[0] != '\0') bl += snprintf(body + bl, sizeof(body) - (size_t)bl, ",\"pageToken\":\"%s\"", token);
    (void)snprintf(body + bl, sizeof(body) - (size_t)bl, "}");
    if (mf_partition(e, body) != 200U) {
      fprintf(stderr, "  REST partitionQuery: %.*s\n", (int)e->rb.len, (const char *)e->rb.ptr);
      return false;
    }
    char page[8192];
    sf5_rest_cursors(e->rb, page, sizeof(page));
    if (!fsc_json_str(e->rb, "nextPageToken", token, sizeof(token))) token[0] = '\0';
    if (page[0] != '\0') {
      int c = snprintf(out + w, cap - w, "%s%s", w > 0U ? "," : "", page);
      if (c < 0 || (size_t)c >= cap - w) return false;
      w += (size_t)c;
    }
    if (token[0] == '\0') return true;
  }
  return false;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_5_partition_grpc_matches_rest(void) {
  mf_env_t e;
  mf_env_init(&e);
  /* An empty group: no cursor on either transport. */
  char rest[8192], grpc[8192];
  CHECK(sf5_rest_all_pages(&e, 7, 0, rest, sizeof(rest)) && strcmp(rest, "") == 0);
  CHECK(sf5_grpc_all_pages(&e, 7, 0, grpc, sizeof(grpc)) && strcmp(grpc, "") == 0);

  for (size_t i = 0U; i < sizeof(kSf5Samples) / sizeof(kSf5Samples[0]); i++) {
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/%s", kSf5Samples[i]);
    CHECK(mf_req(&e, "PATCH", path, "", "{\"fields\":{}}") == 200U);
  }
  for (size_t i = 0U; i < sizeof(kSf5Others) / sizeof(kSf5Others[0]); i++) {
    char path[128];
    (void)snprintf(path, sizeof(path), FSC_DOCS "/%s", kSf5Others[i]);
    CHECK(mf_req(&e, "PATCH", path, "", "{\"fields\":{}}") == 200U);
  }
  /* The same cursors for every count and page size, page after page. */
  static const int64_t kCounts[] = {1, 2, 7, 12, 100};
  static const int64_t kPages[] = {0, 1, 5};
  for (size_t c = 0U; c < sizeof(kCounts) / sizeof(kCounts[0]); c++) {
    for (size_t p = 0U; p < sizeof(kPages) / sizeof(kPages[0]); p++) {
      CHECK(sf5_rest_all_pages(&e, kCounts[c], kPages[p], rest, sizeof(rest)));
      CHECK(sf5_grpc_all_pages(&e, kCounts[c], kPages[p], grpc, sizeof(grpc)));
      if (strcmp(rest, grpc) != 0) fprintf(stderr, "  count %lld page %lld\n  rest %s\n  grpc %s\n",
                                           (long long)kCounts[c], (long long)kPages[p], rest, grpc);
      CHECK(strcmp(rest, grpc) == 0);
    }
  }
  /* Seven cursors (the corpus's wide/root/few row), in key order. */
  CHECK(sf5_grpc_all_pages(&e, 7, 0, grpc, sizeof(grpc)));
  CHECK(strcmp(grpc, FSC_NAME "/items/item1197," FSC_NAME "/items/item613," FSC_NAME "/items/é900," FSC_NAME
                     "/items/🐦1370," FSC_NAME "/items/🐦391," FSC_NAME "/items/🐦470," FSC_NAME "/items/🐦58") == 0);
  CHECK(sf5_grpc_all_pages(&e, 100, 0, grpc, sizeof(grpc)));
  CHECK(fsc_count(femu_slice_from_cstr(grpc), "/items/") == 12U);

  /* A token one transport issued is read by the other (the same request, the same binding). */
  uint8_t pb[512];
  size_t n = sf5_partition_pb(pb, FSC_NAME, 7, "", 2);
  const char *msg = NULL;
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "PartitionQuery", "Bearer owner", pb, n, &msg, &framed, &framed_len, NULL) ==
        FEMU_GRPC_OK);
  const uint8_t *body = NULL;
  size_t body_len = 0U;
  char token[256] = "";
  if (fsc_grpc_msg(framed, framed_len, &body, &body_len)) sf5_grpc_token(body, body_len, token, sizeof(token));
  free(framed);
  CHECK(token[0] != '\0');
  char rbody[1024];
  (void)snprintf(rbody, sizeof(rbody), "{" MF_GROUP_QUERY ",\"partitionCount\":\"7\",\"pageSize\":2,\"pageToken\":\"%s\"}",
                 token);
  CHECK(mf_partition(&e, rbody) == 200U);
  CHECK(mf_has(&e, "/items/é900\"") && mf_has(&e, "/items/🐦1370\"") && fsc_count(e.rb, "referenceValue") == 2U);

  /* Writes after the first page do not move the cuts of later pages (the token carries the version). */
  e.now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS + 1, 0U);
  CHECK(mf_req(&e, "DELETE", FSC_DOCS "/items/é900", "", "") == 200U);
  n = sf5_partition_pb(pb, FSC_NAME, 7, token, 2);
  CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "PartitionQuery", "Bearer owner", pb, n, &msg, &framed, &framed_len, NULL) ==
        FEMU_GRPC_OK);
  char cursors[1024] = "";
  if (fsc_grpc_msg(framed, framed_len, &body, &body_len)) sf5_grpc_cursors(body, body_len, cursors, sizeof(cursors));
  free(framed);
  CHECK(strcmp(cursors, FSC_NAME "/items/é900," FSC_NAME "/items/🐦1370") == 0);
  /* A fresh request does not see the deleted key. */
  CHECK(sf5_rest_all_pages(&e, 100, 0, rest, sizeof(rest)));
  CHECK(sf5_grpc_all_pages(&e, 100, 0, grpc, sizeof(grpc)));
  CHECK(strcmp(rest, grpc) == 0 && fsc_count(femu_slice_from_cstr(grpc), "/items/") == 11U);
  /* `6: read_time` from before the delete still sees it (`Timestamp { 1: seconds, 2: nanos }`). */
  {
    uint8_t ts[16];
    size_t tn = fsc_pb_varint(ts, 0U, 1U, (uint64_t)FEMU_DEFAULT_CLOCK_START_UNIX_SECS);
    tn = fsc_pb_varint(ts, tn, 2U, 500000000U); /* half a second before the delete */
    n = sf5_partition_pb(pb, FSC_NAME, 100, "", 0);
    n = fsc_pb_bytes(pb, n, 6U, ts, tn);
    CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "PartitionQuery", "Bearer owner", pb, n, &msg, &framed, &framed_len,
                   NULL) == FEMU_GRPC_OK);
    cursors[0] = '\0';
    if (fsc_grpc_msg(framed, framed_len, &body, &body_len)) sf5_grpc_cursors(body, body_len, cursors, sizeof(cursors));
    free(framed);
    CHECK(fsc_count(femu_slice_from_cstr(cursors), "/items/") == 12U && strstr(cursors, "/items/é900") != NULL);
    /* A malformed read time is a malformed request. */
    static const uint8_t kBadTs[] = {0x08U};
    n = sf5_partition_pb(pb, FSC_NAME, 100, "", 0);
    n = fsc_pb_bytes(pb, n, 6U, kBadTs, sizeof(kBadTs));
    CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "PartitionQuery", "Bearer owner", pb, n, &msg, &framed, &framed_len,
                   NULL) == FEMU_GRPC_INTERNAL);
    CHECK(msg && strcmp(msg, "failed to decode Protobuf message: Timestamp.seconds: PartitionQueryRequest.consistency_selector: invalid varint") == 0);
    free(framed);
  }
  mf_env_destroy(&e);
}

/* The status and message of one gRPC PartitionQuery. */
static uint32_t sf5_grpc_status(mf_env_t *e, const char *auth, const uint8_t *pb, size_t n, char *msg_out, size_t cap) {
  const char *msg = NULL;
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  uint32_t st = fsc_grpc(&e->svc, &e->arena, e->now, "PartitionQuery", auth, pb, n, &msg, &framed, &framed_len, NULL);
  free(framed);
  (void)snprintf(msg_out, cap, "%s", msg != NULL ? msg : "");
  return st;
}

/* The refusals of `local.rs` partition_query, the same text on both transports, and the owner-only rule
 * (`service.rs` partition_query: `require_owner` while rules are enforced). */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_partition_grpc_refusals(void) {
  mf_env_t e;
  mf_env_init(&e);
  CHECK(mf_req(&e, "PATCH", FSC_DOCS "/items/item1197", "", "{\"fields\":{}}") == 200U);
  char msg[512];
  uint8_t pb[1024];
  size_t n;

  /* Partition count, page size, ancestor: REST and gRPC give the same INVALID_ARGUMENT text. */
  n = sf5_partition_pb(pb, FSC_NAME, 0, "", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Partition count must be greater than zero.") == 0);
  CHECK(mf_partition(&e, "{" MF_GROUP_QUERY ",\"partitionCount\":\"0\"}") == 400U);
  CHECK(mf_message_is(&e, "Partition count must be greater than zero."));
  n = sf5_partition_pb(pb, FSC_NAME, -3, "", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Partition count must be greater than zero.") == 0);
  n = sf5_partition_pb(pb, FSC_NAME, 2, "", -1);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Page size must be nonnegative.") == 0);
  n = sf5_partition_pb(pb, FSC_NAME "/items/item1197", 2, "", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Ancestor queries are not supported.") == 0);
  /* The ancestor refusal comes before the count's. */
  n = sf5_partition_pb(pb, FSC_NAME "/items/item1197", 0, "", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Ancestor queries are not supported.") == 0);
  /* Tokens: unreadable, foreign (another count), past the end. */
  n = sf5_partition_pb(pb, FSC_NAME, 2, "x", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "invalid page token") == 0);
  n = sf5_partition_pb(pb, FSC_NAME, 2, "1:2:0", 0);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Invalid page token.") == 0);

  /* No query: "Query is required.", before the count is looked at. */
  n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
  CHECK(strcmp(msg, "Query is required.") == 0);

  /* A collection (not a group) is refused; a kindless group is answered with no partition. */
  {
    static const uint8_t kCollection[] = {0x12U, 0x07U, 0x12U, 0x05U, 'i', 't', 'e', 'm', 's'};
    n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(pb, n, 2U, kCollection, sizeof(kCollection));
    n = fsc_pb_varint(pb, n, 3U, 2U);
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
    CHECK(strcmp(msg, "Query must select all descendant collections.") == 0);
    static const uint8_t kKindless[] = {0x12U, 0x02U, 0x18U, 0x01U};
    n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(pb, n, 2U, kKindless, sizeof(kKindless));
    n = fsc_pb_varint(pb, n, 3U, 2U);
    const char *gm = NULL;
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    CHECK(fsc_grpc(&e.svc, &e.arena, e.now, "PartitionQuery", "Bearer owner", pb, n, &gm, &framed, &framed_len,
                   NULL) == FEMU_GRPC_OK);
    const uint8_t *body = NULL;
    size_t body_len = 0U;
    CHECK(fsc_grpc_msg(framed, framed_len, &body, &body_len) && body_len == 0U);
    free(framed);
  }
  /* A malformed request. */
  {
    static const uint8_t kBad[] = {0x0AU, 0x7FU, 'p'};
    CHECK(sf5_grpc_status(&e, "Bearer owner", kBad, sizeof(kBad), msg, sizeof(msg)) == FEMU_GRPC_INTERNAL);
    CHECK(strcmp(msg, "failed to decode Protobuf message: PartitionQueryRequest.parent: buffer underflow") == 0);
  }

  /* A projection: only the strict profile refuses it ("Property masks are not supported."). */
  {
    /* `StructuredQuery { 1: select {}, 2: from { 2: "items", 3: true }, 4: order_by __name__ }` */
    static const uint8_t kProjected[] = {0x0AU, 0x00U, 0x12U, 0x09U, 0x12U, 0x05U, 'i',  't',  'e',  'm',
                                         's',   0x18U, 0x01U, 0x22U, 0x0CU, 0x0AU, 0x0AU, 0x12U, 0x08U, '_',
                                         '_',   'n',   'a',   'm',   'e',   '_',   '_'};
    n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(pb, n, 2U, kProjected, sizeof(kProjected));
    n = fsc_pb_varint(pb, n, 3U, 2U);
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_OK);
    static const char kRestProjected[] =
        "{\"structuredQuery\":{\"select\":{},\"from\":[{\"collectionId\":\"items\",\"allDescendants\":true}],"
        "\"orderBy\":[{\"field\":{\"fieldPath\":\"__name__\"}}]},\"partitionCount\":\"2\"}";
    CHECK(mf_partition(&e, kRestProjected) == 200U);
    e.svc.profile.kind = FEMU_PROFILE_STRICT;
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
    CHECK(strcmp(msg, "Property masks are not supported.") == 0);
    CHECK(mf_partition(&e, kRestProjected) == 400U);
    CHECK(mf_message_is(&e, "Property masks are not supported."));
    CHECK(mf_partition(&e, "{\"structuredQuery\":{\"from\":[{\"allDescendants\":true}],"
                           "\"where\":{\"fieldFilter\":{\"field\":{\"fieldPath\":\"score\"},\"op\":\"EQUAL\","
                           "\"value\":{\"integerValue\":\"1\"}}}},\"partitionCount\":\"2\"}") == 400U);
    CHECK(mf_message_is(&e, "kind is required for filter: score"));
    /* z repeats first in request order, even though a sorts ahead of z. */
    CHECK(mf_partition(&e, "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\",\"allDescendants\":true}],"
                           "\"orderBy\":[{\"field\":{\"fieldPath\":\"z\"}},{\"field\":{\"fieldPath\":\"a\"}},"
                           "{\"field\":{\"fieldPath\":\"z\"}},{\"field\":{\"fieldPath\":\"a\"}}]},\"partitionCount\":\"2\"}") == 400U);
    CHECK(mf_message_is(&e, "order by clause cannot contain duplicate fields z"));
    e.svc.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* A top-level group query with an IS_NULL filter on n. Ordinary query planning precedes page tokens. */
  {
    static const uint8_t kNull[] = {
        0x12U, 0x09U, 0x12U, 0x05U, 'i', 't', 'e', 'm', 's', 0x18U, 0x01U,
        0x1AU, 0x09U, 0x1AU, 0x07U, 0x08U, 0x03U, 0x12U, 0x03U, 0x12U, 0x01U, 'n'};
    n = fsc_pb_str(pb, 0U, 1U, FSC_NAME);
    n = fsc_pb_bytes(pb, n, 2U, kNull, sizeof(kNull));
    n = fsc_pb_varint(pb, n, 3U, 2U);
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_OK);
    size_t bad = fsc_pb_str(pb, n, 4U, "bad");
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, bad, msg, sizeof(msg)) == FEMU_GRPC_INVALID_ARGUMENT);
    CHECK(strcmp(msg, "invalid page token") == 0);

    femu_missing_indexes_t previous = e.svc.profile.missing_indexes;
    e.svc.profile.kind = FEMU_PROFILE_STRICT;
    e.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REFUSE;
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_FAILED_PRECONDITION);
    CHECK(strstr(msg, "COLLECTION_GROUP_ASC index for collection items and field n.") != NULL);
    CHECK(strstr(msg, "?create_exemption=") != NULL);
    char detail[sizeof(msg)];
    (void)snprintf(detail, sizeof(detail), "%s", msg);
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, bad, msg, sizeof(msg)) == FEMU_GRPC_FAILED_PRECONDITION);
    CHECK(strcmp(msg, detail) == 0);
    e.svc.profile.missing_indexes = FEMU_MISSING_INDEXES_REPORT;
    CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_OK);
    e.svc.profile.missing_indexes = previous;
    e.svc.profile.kind = FEMU_PROFILE_EMULATOR;
  }

  /* With rules loaded only the owner may partition, on either transport. */
  CHECK(femu_services_set_rules(&e.svc, femu_slice_from_cstr(FSC_RULES_OPEN), NULL, NULL) == FEMU_CEL_OK);
  n = sf5_partition_pb(pb, FSC_NAME, 2, "", 0);
  CHECK(sf5_grpc_status(&e, NULL, pb, n, msg, sizeof(msg)) == FEMU_GRPC_PERMISSION_DENIED);
  CHECK(sf5_grpc_status(&e, "Bearer owner", pb, n, msg, sizeof(msg)) == FEMU_GRPC_OK);
  CHECK(fsc_req(&e.svc, &e.arena, e.now, "POST", FSC_DOCS ":partitionQuery", "", NULL,
                "{" MF_GROUP_QUERY ",\"partitionCount\":\"2\"}", &e.rb) == 403U);
  CHECK(mf_partition(&e, "{" MF_GROUP_QUERY ",\"partitionCount\":\"2\"}") == 200U);
  mf_env_destroy(&e);
}

/* --- Each database's own Security Rules (reference adapter-grpc `rules.rs` `rules_for_database`,
 * `replace_database_source`, `forget_database_rules`; `tests/rules_runtime_databases.rs`; `daemon.rs` 2441) --- */

#define SF5_OPEN \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if true; } }"
#define SF5_CLOSED \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, write: if false; } }"
#define SF5_SIGNED_IN                                                                                \
  "rules_version = '2'; service cloud.firestore { match /databases/{db}/documents/{p=**} { allow read, " \
  "write: if request.auth != null; } }"

/* The end-user operations of the matrix: every surface that asks a database's rules. */
typedef enum {
  SF5_OP_GET,
  SF5_OP_PATCH,
  SF5_OP_QUERY,
  SF5_OP_COMMIT,
  SF5_OP_BATCH_GET,
  SF5_OP_GRPC_GET,
  SF5_OP_GRPC_QUERY,
  SF5_OP_LISTEN,
  SF5_OP_COUNT
} sf5_op_t;

static const char *const kSf5OpNames[SF5_OP_COUNT] = {"get",      "patch",    "query",      "commit",
                                                      "batchGet", "grpc-get", "grpc-query", "listen"};

/* Writes `items/a` into `db` as the owner (the owner is never judged). */
static void sf5_seed(sf_ctx_t *c, const char *db) {
  char path[256];
  femu_slice_t rb;
  (void)snprintf(path, sizeof(path), "/v1/projects/p1/databases/%s/documents/items/a", db);
  CHECK(fsc_req(&c->svc, &c->arena, c->now, "PATCH", path, "", "owner", "{\"fields\":{\"n\":{\"stringValue\":\"x\"}}}",
                &rb) == 200U);
}

/* Whether `op` on `items/a` of `db` is allowed for `bearer` (NULL: no credential; otherwise a token, `owner` for the
 * owner). A refusal must be the rules' denial, never another error. */
static bool sf5_allowed(sf_ctx_t *c, const char *db, sf5_op_t op, const char *bearer) {
  char docs[160], path[256], body[512], name[256], authz[1200];
  (void)snprintf(docs, sizeof(docs), "/v1/projects/p1/databases/%s/documents", db);
  (void)snprintf(name, sizeof(name), "projects/p1/databases/%s/documents/items/a", db);
  (void)snprintf(authz, sizeof(authz), "%s%s", bearer != NULL ? "Bearer " : "", bearer != NULL ? bearer : "");
  femu_slice_t rb = femu_slice_from_bytes(NULL, 0U);
  uint16_t st = 0U;
  switch (op) {
    case SF5_OP_GET:
      (void)snprintf(path, sizeof(path), "%s/items/a", docs);
      st = fsc_req(&c->svc, &c->arena, c->now, "GET", path, "", bearer, NULL, &rb);
      break;
    case SF5_OP_PATCH:
      (void)snprintf(path, sizeof(path), "%s/items/a", docs);
      st = fsc_req(&c->svc, &c->arena, c->now, "PATCH", path, "", bearer, "{\"fields\":{\"n\":{\"stringValue\":\"x\"}}}",
                   &rb);
      break;
    case SF5_OP_QUERY:
      (void)snprintf(path, sizeof(path), "%s:runQuery", docs);
      st = fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", bearer,
                   "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]}}", &rb);
      break;
    case SF5_OP_COMMIT:
      (void)snprintf(path, sizeof(path), "%s:commit", docs);
      (void)snprintf(body, sizeof(body), "{\"writes\":[{\"update\":{\"name\":\"%s\",\"fields\":{}}}]}", name);
      st = fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", bearer, body, &rb);
      break;
    case SF5_OP_BATCH_GET:
      (void)snprintf(path, sizeof(path), "%s:batchGet", docs);
      (void)snprintf(body, sizeof(body), "{\"documents\":[\"%s\"]}", name);
      st = fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", bearer, body, &rb);
      break;
    case SF5_OP_GRPC_GET: {
      const char *msg = NULL;
      uint32_t g = sf_grpc_get(c, authz, name, &msg);
      CHECK(g == 0U || g == 7U);
      return g == 0U;
    }
    case SF5_OP_GRPC_QUERY: {
      uint8_t pb[512];
      char parent[160];
      (void)snprintf(parent, sizeof(parent), "projects/p1/databases/%s/documents", db);
      size_t n = fsc_pb_str(pb, 0U, 1U, parent);
      static const uint8_t kSq[] = {0x12U, 0x07U, 0x12U, 0x05U, 'i', 't', 'e', 'm', 's'}; /* from { "items" } */
      n = fsc_pb_bytes(pb, n, 2U, kSq, sizeof(kSq));
      const char *msg = NULL;
      uint32_t g = sf_grpc(c, "RunQuery", authz, pb, n, &msg);
      CHECK(g == 0U || g == 7U);
      return g == 0U;
    }
    case SF5_OP_LISTEN: {
      uint8_t req[512];
      char database[128];
      (void)snprintf(database, sizeof(database), "projects/p1/databases/%s", db);
      size_t rn = sf_listen_request_in(req, database, name);
      femu_grpc_listen_stream_t *ls = femu_services_listen_stream_create(&c->svc);
      CHECK(ls != NULL);
      if (ls == NULL) return false;
      uint32_t g = 99U;
      uint8_t *framed = NULL;
      size_t flen = 0U;
      const char *msg = NULL;
      CHECK(femu_services_listen_stream_step(&c->svc, ls, femu_slice_from_cstr(authz), femu_slice_from_bytes(req, rn), c->now,
                                             &c->arena, &g, &msg, &framed, &flen));
      bool denied = sf_bytes_have(framed, flen, "Missing or insufficient permissions.");
      bool seen = sf_bytes_have(framed, flen, name);
      free(framed);
      femu_services_listen_stream_destroy(ls);
      CHECK(g == 0U && denied != seen);
      return seen;
    }
    case SF5_OP_COUNT:
      break;
  }
  CHECK(st == 200U || st == 403U);
  if (st == 403U) CHECK(fsc_has(rb, "Missing or insufficient permissions."));
  return st == 200U;
}

/* Every operation of the matrix agrees with `want` on `db`. */
static void sf5_expect(sf_ctx_t *c, const char *db, const char *bearer, bool want) {
  for (int op = 0; op < SF5_OP_COUNT; op++) {
    bool got = sf5_allowed(c, db, (sf5_op_t)op, bearer);
    if (got != want) {
      fprintf(stderr, "  %s on %s (%s): want %s\n", kSf5OpNames[op], db, bearer == NULL ? "anonymous" : "credential",
              want ? "allowed" : "denied");
    }
    CHECK(got == want);
  }
}

/* `rules_runtime_databases.rs`, case by case, over every surface. */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_database_rules_selection(void) {
  /* strict_refuses_a_database_that_has_no_rules_of_its_own / the_emulator_profile_keeps_the_default_rules_for_every_database */
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("other")));
    sf5_seed(&c, "(default)");
    sf5_seed(&c, "other");
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(SF5_OPEN), NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "(default)", NULL, true);
    sf5_expect(&c, "other", NULL, strict == 0); /* the (default) rules do not govern another database under strict */
    sf5_expect(&c, "other", "owner", true);     /* the owner credential is not governed by rules */
    /* Under the emulator profile the fallback is the (default) rules, both ways. */
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(SF5_CLOSED), NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "other", NULL, false);
    sf_close(&c);
  }

  /* a_database_declared_with_its_own_rules_keeps_them: each declared database is decided by its own ruleset, whatever
   * the (default) one says, in both directions and under both profiles. A declared database without rules has no
   * ruleset: strict refuses, the emulator profile allows (it does not fall back to the default rules). */
  for (int strict = 0; strict <= 1; strict++) {
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    static const char *const kDbs[] = {"staging", "open-db", "bare"};
    for (size_t i = 0U; i < 3U; i++) CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr(kDbs[i])));
    CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr("staging"), femu_slice_from_cstr(SF5_CLOSED),
                                               NULL, NULL) == FEMU_CEL_OK);
    CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr("open-db"), femu_slice_from_cstr(SF5_OPEN),
                                               NULL, NULL) == FEMU_CEL_OK);
    CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr("bare"), femu_slice_from_cstr(""), NULL,
                                               NULL) == FEMU_CEL_OK);
    sf5_seed(&c, "(default)");
    for (size_t i = 0U; i < 3U; i++) sf5_seed(&c, kDbs[i]);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(SF5_OPEN), NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, false);
    sf5_expect(&c, "open-db", NULL, true);
    sf5_expect(&c, "(default)", NULL, true);
    sf5_expect(&c, "bare", NULL, strict == 0);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(SF5_CLOSED), NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, false);
    sf5_expect(&c, "open-db", NULL, true);
    sf5_expect(&c, "(default)", NULL, false);
    sf5_expect(&c, "bare", NULL, strict == 0);
    /* No ruleset at all for (default) leaves the declared ones as they were. */
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, false);
    sf5_expect(&c, "open-db", NULL, true);
    sf5_expect(&c, "(default)", NULL, strict == 0);
    /* A signed-in rule tells the principals apart within one database. */
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("staging"), femu_slice_from_cstr(SF5_SIGNED_IN),
                                           NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, false);
    sf5_expect(&c, "staging", sf_user(&c, "alice"), true);
    sf5_expect(&c, "open-db", sf_user(&c, "alice"), true);
    sf_close(&c);
  }

  /* rules_set_for_a_database_apply_to_it_alone, rules_set_for_a_declared_database_replace_its_own,
   * rules_set_for_the_default_database_replace_the_default_rules */
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    static const char *const kDbs[] = {"other", "third", "staging"};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr(kDbs[i])));
      sf5_seed(&c, kDbs[i]);
    }
    sf5_seed(&c, "(default)");
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(SF5_OPEN), NULL, NULL) == FEMU_CEL_OK);
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("other"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "other", NULL, true);
    sf5_expect(&c, "third", NULL, false); /* another database still has none */
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("other"), femu_slice_from_cstr(SF5_CLOSED), NULL,
                                           NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "other", NULL, false);
    sf5_expect(&c, "(default)", NULL, true); /* (default) is untouched */
    CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr("staging"), femu_slice_from_cstr(SF5_CLOSED),
                                               NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, false);
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("staging"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "staging", NULL, true);
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(SF5_CLOSED),
                                           NULL, NULL) == FEMU_CEL_OK);
    sf5_expect(&c, "(default)", NULL, false);
    sf5_expect(&c, "staging", NULL, true);
    CHECK(c.svc.active_rules != NULL && c.svc.active_rules_source != NULL &&
          strcmp(c.svc.active_rules_source, SF5_CLOSED) == 0);

    /* a_source_that_does_not_compile_leaves_the_previous_rules_in_force */
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("other"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) == FEMU_CEL_OK);
    uint32_t line = 0U, col = 0U;
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("other"),
                                           femu_slice_from_cstr("service cloud.firestore {"), &line, &col) != FEMU_CEL_OK);
    CHECK(line > 0U);
    sf5_expect(&c, "other", NULL, true);
    /* A failed first load does not give the database rules either. */
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("third"), femu_slice_from_cstr("not rules"), NULL,
                                           NULL) != FEMU_CEL_OK);
    sf5_expect(&c, "third", NULL, false);

    /* a_deleted_database_gives_up_the_rules_set_for_it: forgetting never touches the default rules or a declared
     * database. */
    femu_services_forget_database_rules(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("other"));
    sf5_expect(&c, "other", NULL, false);
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) == FEMU_CEL_OK);
    femu_services_forget_database_rules(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("(default)"));
    sf5_expect(&c, "(default)", NULL, true);
    femu_services_forget_database_rules(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("staging"));
    sf5_expect(&c, "staging", NULL, true);
    /* A database id that is not a database's is refused, and nothing is loaded for it. */
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("Bad_Id"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) != FEMU_CEL_OK);
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("ot\x01her"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) != FEMU_CEL_OK);
    sf_close(&c);
  }

  /* a_runtime_database_takes_the_lone_surrogate_meaning_of_the_profile: production denies `"é🔥x"[1] == "\ud83d"`,
   * the official emulator allows it. */
  static const char kLoneEscape[] =
      "service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read: if "
      "\"\xC3\xA9\xF0\x9F\x94\xA5x\"[1] == \"\\ud83d\"; } } }";
  for (int production = 0; production <= 1; production++) {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_EMULATOR);
    c.svc.profile.lone_surrogates = production ? FEMU_LONE_SURROGATES_PRODUCTION : FEMU_LONE_SURROGATES_OFFICIAL;
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("other")));
    sf5_seed(&c, "other");
    sf5_seed(&c, "(default)");
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("other"), femu_slice_from_cstr(kLoneEscape), NULL,
                                           NULL) == FEMU_CEL_OK);
    CHECK(sf5_allowed(&c, "other", SF5_OP_GET, NULL) == (production == 0));
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("(default)"), femu_slice_from_cstr(kLoneEscape),
                                           NULL, NULL) == FEMU_CEL_OK);
    CHECK(sf5_allowed(&c, "(default)", SF5_OP_GET, NULL) == (production == 0));
    sf_close(&c);
  }
}

/* The table of rulesets is bounded; one more database than it holds is refused, not silently governed by another
 * database's rules. */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_database_rules_bounds(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  size_t loaded = 0U;
  for (size_t i = 0U; i < FEMU_FS_MAX_DATABASE_RULESETS + 2U; i++) {
    char id[16];
    (void)snprintf(id, sizeof(id), "db-%zu", i);
    femu_cel_err_t e =
        femu_services_set_database_rules(&c.svc, femu_slice_from_cstr(id), femu_slice_from_cstr(SF5_OPEN), NULL, NULL);
    if (e == FEMU_CEL_OK) loaded++;
    CHECK((e == FEMU_CEL_OK) == (i < FEMU_FS_MAX_DATABASE_RULESETS));
  }
  CHECK(loaded == FEMU_FS_MAX_DATABASE_RULESETS);
  /* Replacing a held one still works when the table is full; forgetting one frees its place. */
  CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("db-0"), femu_slice_from_cstr(SF5_CLOSED), NULL,
                                         NULL) == FEMU_CEL_OK);
  femu_services_forget_database_rules(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("db-1"));
  char last[16];
  (void)snprintf(last, sizeof(last), "db-%u", (unsigned)FEMU_FS_MAX_DATABASE_RULESETS);
  CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr(last), femu_slice_from_cstr(SF5_OPEN), NULL, NULL) ==
        FEMU_CEL_OK);
  CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("db-0")));
  CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("db-1")));
  CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr(last)));
  sf5_seed(&c, "db-0");
  sf5_seed(&c, "db-1");
  sf5_seed(&c, last);
  sf5_expect(&c, "db-0", NULL, false);
  sf5_expect(&c, "db-1", NULL, false);
  sf5_expect(&c, last, NULL, true);
  sf_close(&c);
}

/* `PUT /emulator/v1/projects/{p}/databases/{d}:securityRules` loads `{d}`'s own rules (reference `rest/mod.rs`
 * 1025-1041); the `{p}` form and `(default)` load the default rules; neither leaks into the other database. */
static uint16_t sf5_http(femu_server_t *srv, const char *method, const char *path, const char *bearer, const char *body) {
  static char req[8192];
  static uint8_t resp[16384];
  char authz[256] = "";
  if (bearer != NULL) (void)snprintf(authz, sizeof(authz), "Authorization: Bearer %s\r\n", bearer);
  size_t blen = body != NULL ? strlen(body) : 0U;
  int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                   method, path, authz, blen, body != NULL ? body : "");
  CHECK(n > 0 && (size_t)n < sizeof(req));
  size_t rlen = loopback_exchange(srv, srv->bound_firestore_port, (const uint8_t *)req, (size_t)n, resp, sizeof(resp) - 1U);
  resp[rlen] = '\0';
  unsigned code = 0U;
  if (sscanf((const char *)resp, "HTTP/1.1 %u", &code) != 1) return 0U;
  return (uint16_t)code;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_5_project_coverage(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-dbr";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const char *tok = srv.control_token;
  static const char kOpen[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"" SF5_OPEN "\"}]}}";
  static const char kClosed[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"" SF5_CLOSED "\"}]}}";
  const char *dflt = "/v1/projects/demo-dbr/databases/(default)/documents/items/a";
  femu_http1_req_t req = {.method = femu_slice_from_cstr("GET"),
                          .path_raw = femu_slice_from_cstr("/v1/sessions/default/rules/requests")};
  femu_server_route_reply_t reply = {0};
  CHECK(femu_services_set_rules(&srv.services, femu_slice_from_cstr(SF5_OPEN), NULL, NULL) == FEMU_CEL_OK);
  CHECK(femu_report_coverage_action(true, true, true, 5U, true) == 400U);
  /* The database is identifiable at two segments. Storage paths use a different namespace. */
  femu_slice_t segments[] = {femu_slice_from_cstr("databases"), femu_slice_from_cstr("other")};
  femu_cel_eval_req_t eval = {.service = FEMU_CEL_SERVICE_FIRESTORE, .method = FEMU_CEL_METHOD_GET,
                              .path_segs = segments, .path_seg_count = 2U};
  femu_cel_eval_res_t result;
  CHECK(femu_rules_evaluate(&srv.services, srv.services.active_rules, srv.services.project_id, &eval,
                            &srv.scratch_arena, &result) == FEMU_CEL_OK);
  CHECK(!eval.coverage);
  /* A segment beyond the logical end must not select a different database. */
  eval.path_seg_count = 1U;
  CHECK(femu_rules_evaluate(&srv.services, srv.services.active_rules, srv.services.project_id, &eval,
                            &srv.scratch_arena, &result) == FEMU_CEL_OK);
  CHECK(eval.coverage);
  eval.coverage = NULL;
  eval.path_seg_count = 2U;
  eval.service = FEMU_CEL_SERVICE_STORAGE;
  CHECK(femu_rules_evaluate(&srv.services, srv.services.active_rules, srv.services.project_id, &eval,
                            &srv.scratch_arena, &result) == FEMU_CEL_OK);
  CHECK(eval.coverage);
  CHECK(femu_rules_report_control_route(&srv, &req, true, cfg.clock_start, &reply));
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-worker/databases/(default)/documents/items/foreign", NULL, NULL) == 404U);
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-dbr/databases/other/documents/items/foreign", NULL, NULL) == 404U);
  CHECK(sf5_http(&srv, "GET", dflt, NULL, NULL) == 404U);
  CHECK(femu_rules_report_control_route(&srv, &req, true, cfg.clock_start, &reply));
  CHECK(fsc_has(reply.body, "items/a") && !fsc_has(reply.body, "foreign"));
  req.path_raw = femu_slice_from_cstr("/emulator/v1/projects/demo-worker:ruleCoverage");
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  CHECK(fsc_is(reply.body, "{\"rules\":{\"files\":[]},\"report\":[]}"));
  req.path_raw = femu_slice_from_cstr("/emulator/v1/projects/demo-dbr:ruleCoverage");
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  CHECK(fsc_has(reply.body, "\"count\":1") && !fsc_has(reply.body, "\"count\":2"));
  req.method = femu_slice_from_cstr("POST");
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply) && reply.status == 400U);
  req.method = femu_slice_from_cstr("GET");
  req.path_raw = femu_slice_from_cstr("/emulator/v1/projects/demo-dbr/databases/other:ruleCoverage");
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  CHECK(fsc_is(reply.body, "{\"rules\":{\"files\":[]},\"report\":[]}"));
  CHECK(femu_services_set_database_rules(&srv.services, femu_slice_from_cstr("configured"), femu_slice_from_cstr(SF5_CLOSED), NULL, NULL) == FEMU_CEL_OK);
  req.path_raw = femu_slice_from_cstr("/v1/sessions/default/rules/requests");
  CHECK(femu_rules_report_control_route(&srv, &req, true, cfg.clock_start, &reply));
  CHECK(fsc_has(reply.body, "configured"));
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-dbr/databases/configured/documents/items/local", NULL, NULL) == 403U);
  req.path_raw = femu_slice_from_cstr("/emulator/v1/projects/demo-dbr/databases/configured:ruleCoverage");
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  CHECK(fsc_has(reply.body, "\"boolValue\":false"));
  CHECK(femu_services_set_rules(&srv.services, femu_slice_from_cstr(""), NULL, NULL) == FEMU_CEL_OK);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr:securityRules", tok, kClosed) == 200U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/other:securityRules", tok, kOpen) == 200U);
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-dbr/databases/other/documents/items/local", NULL, NULL) == 404U);
  /* The project default must not close an unrelated database in emulator mode. */
  CHECK(sf5_http(&srv, "POST", "/v1/projects/demo-dbr/databases/bare/documents:listCollectionIds", NULL, "{}") == 200U);
  CHECK(sf5_http(&srv, "POST", "/v1/projects/demo-dbr/databases/other/documents:listCollectionIds", NULL, "{}") == 403U);
  CHECK(sf5_http(&srv, "POST", "/v1/projects/demo-dbr/databases/(default)/documents:listCollectionIds", NULL, "{}") == 403U);
  srv.services.profile.refuse_without_ruleset = true;
  uint64_t denied = srv.services.unruled_denials.firestore;
  CHECK(sf5_http(&srv, "POST", "/v1/projects/demo-dbr/databases/other/documents:listCollectionIds", NULL, "{}") == 403U);
  CHECK(srv.services.unruled_denials.firestore == denied);
  CHECK(sf5_http(&srv, "POST", "/v1/projects/demo-dbr/databases/bare/documents:listCollectionIds", NULL, "{}") == 403U);
  CHECK(srv.services.unruled_denials.firestore == denied + 1U);
  srv.services.profile.refuse_without_ruleset = false;
  req.path_raw = femu_slice_from_cstr("/v1/sessions/default/rules/requests");
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-worker:securityRules", tok, kOpen) == 200U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-worker/databases/other:securityRules", tok, kClosed) == 200U);
  CHECK(femu_rules_report_control_route(&srv, &req, true, cfg.clock_start, &reply));
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-worker/databases/(default)/documents/items/foreign", NULL, NULL) == 404U);
  CHECK(sf5_http(&srv, "GET", "/v1/projects/demo-worker/databases/other/documents/items/foreign", NULL, NULL) == 403U);
  CHECK(sf5_http(&srv, "GET", dflt, NULL, NULL) == 403U);
  CHECK(femu_rules_report_control_route(&srv, &req, true, cfg.clock_start, &reply));
  CHECK(fsc_has(reply.body, "items/a") && !fsc_has(reply.body, "foreign"));
  for (unsigned worker = 0; worker < 2; ++worker) for (unsigned named = 0; named < 2; ++named)
    for (unsigned html = 0; html < 2; ++html) {
      char report[128];
      snprintf(report, sizeof(report), "/emulator/v1/projects/%s%s:ruleCoverage%s",
               worker ? "demo-worker" : "demo-dbr", named ? "/databases/other" : "", html ? ".html" : "");
      req.path_raw = femu_slice_from_cstr(report);
      femu_arena_reset_state(&srv.scratch_arena);
      CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply) && reply.status == 200U);
      bool allow = worker != named;
      CHECK(fsc_has(reply.body, allow ? "if true" : "if false"));
      CHECK(fsc_has(reply.body, allow ? "\"boolValue\":true" : "\"boolValue\":false"));
      CHECK(!fsc_has(reply.body, allow ? "\"boolValue\":false" : "\"boolValue\":true"));
    }
  const char *invalid[] = {"demo-worker/other", "demo-worker/databases/", "demo-worker/databases/Bad_Id",
                           "demo-worker/databases/other/extra", "demo-worker/wrong/other", "/databases/other",
                           "demo-worker/%GG", "demo-worker/databases/other/%GG"};
  for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); ++i) {
    char url[128];
    snprintf(url, sizeof(url), "/emulator/v1/projects/%s:ruleCoverage", invalid[i]);
    req.path_raw = femu_slice_from_cstr(url);
    CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply) && reply.status == 400U);
  }
  req.path_raw = femu_slice_from_cstr("/emulator/v1/projects/demo-worker:securityRules");
  CHECK(!femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  char oversized[1024];
  memset(oversized, 'x', sizeof(oversized) - 1U);
  oversized[sizeof(oversized) - 1U] = 0;
  char report[1152];
  snprintf(report, sizeof(report), "/emulator/v1/projects/%s:ruleCoverage", oversized);
  req.path_raw = femu_slice_from_cstr(report);
  femu_arena_destroy(&srv.scratch_arena);
  CHECK(femu_arena_init_bounded(&srv.scratch_arena, 512U, 512U));
  CHECK(femu_rules_report_data_route(&srv, &req, false, cfg.clock_start, &reply));
  CHECK(srv.scratch_arena.allocation_failed && reply.status == 500U);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_strict_firestore_5_database_rules_route(void) {
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-dbr";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
  cfg.require_control_auth = true;
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  const char *tok = srv.control_token;
  static const char kOpen[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"" SF5_OPEN "\"}]}}";
  static const char kClosed[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"" SF5_CLOSED "\"}]}}";
  static const char kDoc[] = "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}";
  const char *other = "/v1/projects/demo-dbr/databases/other/documents/items/a";
  const char *dflt = "/v1/projects/demo-dbr/databases/(default)/documents/items/a";

  /* The named database's rules alone close it; the default database stays open. */
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr:securityRules", tok, kOpen) == 200U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/other:securityRules", tok, kClosed) == 200U);
  CHECK(sf5_http(&srv, "PATCH", other, NULL, kDoc) == 403U);
  CHECK(sf5_http(&srv, "PATCH", dflt, NULL, kDoc) == 200U);
  /* The other way round: closing (default) leaves the named database's own (open) rules in force. */
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/other:securityRules", tok, kOpen) == 200U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/(default):securityRules", tok, kClosed) == 200U);
  CHECK(sf5_http(&srv, "PATCH", other, NULL, kDoc) == 200U);
  CHECK(sf5_http(&srv, "PATCH", dflt, NULL, kDoc) == 403U);
  /* PICTで生成した4通りを同時に保持し、最後の更新後に全件を照合する。 */
  for (unsigned i = 0; i < 513; ++i) {
    char path[96];
    snprintf(path, sizeof(path), "/emulator/v1/projects/demo-parallel-%u:securityRules", i);
    CHECK(sf5_http(&srv, "PUT", path, tok, kOpen) == 200U);
  }
  CHECK(srv.services.fs_db_ruleset_cap > 512U);
  CHECK(femu_services_firestore_ruleset(&srv.services, femu_slice_from_cstr("demo-parallel-0"),
                                        femu_slice_from_cstr("(default)")) != NULL);
  const char *worker = "/v1/projects/demo-worker/databases/(default)/documents/items/a";
  const char *worker_other = "/v1/projects/demo-worker/databases/other/documents/items/a";
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-worker:securityRules", tok, kOpen) == 200U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-worker/databases/other:securityRules", tok, kClosed) == 200U);
  CHECK(sf5_http(&srv, "PATCH", worker, NULL, kDoc) == 200U);
  CHECK(sf5_http(&srv, "PATCH", dflt, NULL, kDoc) == 403U);
  CHECK(sf5_http(&srv, "PATCH", worker_other, NULL, kDoc) == 403U);
  CHECK(sf5_http(&srv, "PATCH", other, NULL, kDoc) == 200U);
  /* コンパイル失敗時は直前の規則を保持する。 */
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/other:securityRules", tok,
                 "{\"rules\":{\"files\":[{\"content\":\"service cloud.firestore {\"}]}}") == 400U);
  CHECK(sf5_http(&srv, "PATCH", other, NULL, kDoc) == 200U);
  /* An id production would not create, and a load without the control token, are refused. */
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/Bad_Id:securityRules", tok, kOpen) == 400U);
  CHECK(sf5_http(&srv, "PUT", "/emulator/v1/projects/demo-dbr/databases/other:securityRules", NULL, kClosed) == 401U);
  CHECK(sf5_http(&srv, "PATCH", other, NULL, kDoc) == 200U);
  femu_server_destroy(&srv);
}

/* Deleting a database through the Admin API forgets the rules loaded for it at run time (reference `admin/rest.rs` 899,
 * `rules.rs` `forget_database_rules`); another database's rules are untouched. */
static FEMU_TEST_NOINLINE void test_strict_firestore_5_database_rules_forgotten_on_delete(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_slice_t rb;
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=gone", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=kept", "owner", SF2_NATIVE, &rb) == 200U);
  CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("gone"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                         NULL) == FEMU_CEL_OK);
  CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("kept"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                         NULL) == FEMU_CEL_OK);
  CHECK(femu_services_firestore_ruleset(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("gone")) != NULL);
  CHECK(sf2_admin(&c, "DELETE", SF2_DBS "/gone", NULL, "owner", NULL, &rb) == 200U);
  CHECK(femu_services_firestore_ruleset(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("gone")) == NULL);
  CHECK(femu_services_firestore_ruleset(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("kept")) != NULL);
  sf5_seed(&c, "kept");
  sf5_expect(&c, "kept", NULL, true);
  /* A refused delete (another project's id) forgets nothing. */
  CHECK(sf2_admin(&c, "DELETE", "/v1/projects/p2/databases/kept", NULL, "owner", NULL, &rb) == 404U);
  CHECK(femu_services_firestore_ruleset(&c.svc, femu_slice_from_cstr(""), femu_slice_from_cstr("kept")) != NULL);
  sf_close(&c);
}

/* Every row of the pairwise table `verification/pict/firestore-database-rules.tsv`: the verdict is the requested
 * database's own rules' (reference `rules.rs` `rules_for_database`), never another database's. */
static int sf5_pick(const char *value, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return (int)i;
  }
  CHECK(false);
  return 0;
}

static const char *sf5_rules_source(const char *rules) {
  if (strcmp(rules, "open") == 0) return SF5_OPEN;
  if (strcmp(rules, "closed") == 0) return SF5_CLOSED;
  if (strcmp(rules, "signed_in") == 0) return SF5_SIGNED_IN;
  return "";
}

static FEMU_TEST_NOINLINE void test_strict_firestore_5_database_rules_pict(void) {
  static const char *const kProfiles[] = {"strict", "emulator"};
  static const char *const kDatabases[] = {"default", "declared", "declared_bare", "runtime", "unruled"};
  static const char *const kRules[] = {"-", "none", "open", "closed", "signed_in"};
  static const char *const kPrincipals[] = {"anonymous", "signed_in", "owner"};
  static const char *const kSurfaces[] = {"get", "patch", "query", "commit", "batchGet", "grpc_get", "grpc_query", "listen"};
  FILE *fp = fopen("verification/pict/firestore-database-rules.tsv", "r");
  CHECK(fp != NULL);
  if (fp == NULL) return;
  char line[256];
  char *cols[8];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, allowed = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 8U) == 6U);
    bool strict = sf5_pick(cols[0], kProfiles, 2U) == 0;
    int database = sf5_pick(cols[1], kDatabases, 5U);
    (void)sf5_pick(cols[2], kRules, 5U);
    (void)sf5_pick(cols[3], kRules, 5U);
    int principal = sf5_pick(cols[4], kPrincipals, 3U);
    sf5_op_t surface = (sf5_op_t)sf5_pick(cols[5], kSurfaces, 8U);
    rows++;

    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    const char *db = database == 0 ? "(default)" : "target";
    if (database != 0) CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr(db)));
    /* Another database whose rules are open: it must never decide `target`. */
    CHECK(femu_services_declare_database(&c.svc, femu_slice_from_cstr("bystander")));
    CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr("bystander"), femu_slice_from_cstr(SF5_OPEN), NULL,
                                           NULL) == FEMU_CEL_OK);
    CHECK(femu_services_set_rules(&c.svc, femu_slice_from_cstr(sf5_rules_source(cols[2])), NULL, NULL) == FEMU_CEL_OK);
    const char *own = sf5_rules_source(cols[3]);
    switch (database) {
      case 1:
        CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr(db), femu_slice_from_cstr(own), NULL, NULL) ==
              FEMU_CEL_OK);
        break;
      case 2:
        CHECK(femu_services_declare_database_rules(&c.svc, femu_slice_from_cstr(db), femu_slice_from_cstr(""), NULL, NULL) ==
              FEMU_CEL_OK);
        break;
      case 3:
        CHECK(femu_services_set_database_rules(&c.svc, femu_slice_from_cstr(db), femu_slice_from_cstr(own), NULL, NULL) ==
              FEMU_CEL_OK);
        break;
      default:
        break;
    }
    sf5_seed(&c, db);

    /* The rules that should decide: (default)'s, the database's own, none, or (emulator only) the default ones. */
    const char *deciding = cols[3];
    if (database == 0) deciding = cols[2];
    if (database == 2) deciding = "none";
    if (database == 4) deciding = strict ? "none" : cols[2];
    bool want;
    if (principal == 2) {
      want = true;
    } else if (strcmp(deciding, "none") == 0) {
      want = !strict;
    } else if (strcmp(deciding, "signed_in") == 0) {
      want = principal == 1;
    } else {
      want = strcmp(deciding, "open") == 0;
    }
    const char *bearer = principal == 0 ? NULL : principal == 1 ? sf_user(&c, "alice") : "owner";
    bool got = sf5_allowed(&c, db, surface, bearer);
    if (got != want) {
      fprintf(stderr, "  row %zu: %s %s default=%s own=%s %s %s: want %s\n", rows, cols[0], cols[1], cols[2], cols[3], cols[4],
              cols[5], want ? "allowed" : "denied");
    }
    CHECK(got == want);
    if (got) allowed++;
    sf_close(&c);
  }
  fclose(fp);
  CHECK(rows >= 40U && allowed > 0U && allowed < rows);
}
