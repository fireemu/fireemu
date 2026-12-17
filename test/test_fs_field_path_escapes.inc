/* A quoted segment with escapes names one field: `a\`b`.c is the field c inside the field a`b, and `a\\b` the field
 * a\b. Masks, update masks, field transforms and query fields must decode the escapes before they look a field up. */

#include "femu_fs_field_path.h"

#define FS_ESC_PATH "%60a%5C%60b%60.c"

static void fs_esc_seed(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now) {
  static const char seed[] =
      "{\"fields\":{\"a`b\":{\"mapValue\":{\"fields\":{\"c\":{\"integerValue\":\"1\"},\"d\":{\"integerValue\":\"5\"}}}},"
      "\"a\\\\b\":{\"integerValue\":\"9\"},\"keep\":{\"integerValue\":\"2\"}}}";
  femu_slice_t body;
  CHECK(fsc_req(svc, arena, now, "PATCH", FSC_DOCS "/esc/doc", "", "owner", seed, &body) == 200U);
}

/* Runs `check` on both profiles against a seeded document. */
static void fs_esc_run(void (*check)(femu_services_t *, femu_arena_t *, femu_i128_t, bool)) {
  for (unsigned strict = 0U; strict < 2U; strict++) {
    femu_cow_btree_t tree;
    femu_btree_init(&tree);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &tree));
    femu_profile_set(&svc.profile, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 524288U));
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    fs_esc_seed(&svc, &arena, now);
    check(&svc, &arena, now, strict != 0U);
    femu_arena_destroy(&arena);
    femu_services_destroy(&svc);
    femu_btree_destroy(&tree);
  }
}

static void fs_esc_mask(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, bool strict) {
  (void)strict;
  femu_slice_t body;
  /* GetDocument with a mask on c inside a`b, and on a\b. */
  CHECK(fsc_req(svc, arena, now, "GET", FSC_DOCS "/esc/doc", "mask.fieldPaths=" FS_ESC_PATH, "owner", NULL, &body) ==
        200U);
  CHECK(fsc_has(body, "\"a`b\":{\"mapValue\":{\"fields\":{\"c\":{\"integerValue\":\"1\"}}}}"));
  CHECK(!fsc_has(body, "\"d\"") && !fsc_has(body, "\"keep\""));
  CHECK(fsc_req(svc, arena, now, "GET", FSC_DOCS "/esc/doc", "mask.fieldPaths=%60a%5C%5Cb%60", "owner", NULL, &body) ==
        200U);
  CHECK(fsc_has(body, "\"a\\\\b\":{\"integerValue\":\"9\"}") && !fsc_has(body, "\"keep\""));
}

static FEMU_TEST_NOINLINE void test_fs_field_path_escapes_mask(void) { fs_esc_run(fs_esc_mask); }

static void fs_esc_update_mask(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, bool strict) {
  (void)strict;
  femu_slice_t body;
  /* PatchDocument with an update mask on c inside a`b leaves d alone and adds no field a\. */
  static const char patch[] = "{\"fields\":{\"a`b\":{\"mapValue\":{\"fields\":{\"c\":{\"integerValue\":\"7\"}}}}}}";
  CHECK(fsc_req(svc, arena, now, "PATCH", FSC_DOCS "/esc/doc", "updateMask.fieldPaths=" FS_ESC_PATH, "owner", patch,
                &body) == 200U);
  CHECK(fsc_req(svc, arena, now, "GET", FSC_DOCS "/esc/doc", "", "owner", NULL, &body) == 200U);
  CHECK(fsc_has(body, "\"c\":{\"integerValue\":\"7\"}") && fsc_has(body, "\"d\":{\"integerValue\":\"5\"}"));
  CHECK(!fsc_has(body, "\"a\\\\\":") && !fsc_has(body, "\"b`\""));
}

static FEMU_TEST_NOINLINE void test_fs_field_path_escapes_update_mask(void) { fs_esc_run(fs_esc_update_mask); }

static void fs_esc_transform(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, bool strict) {
  (void)strict;
  femu_slice_t body;
  /* Commit with an increment on c inside a`b. */
  static const char commit[] =
      "{\"writes\":[{\"transform\":{\"document\":\"" FSC_NAME "/esc/doc\",\"fieldTransforms\":[{\"fieldPath\":"
      "\"`a\\\\`b`.c\",\"increment\":{\"integerValue\":\"3\"}}]}}]}";
  CHECK(fsc_req(svc, arena, now, "POST", FSC_DOCS ":commit", "", "owner", commit, &body) == 200U);
  CHECK(fsc_req(svc, arena, now, "GET", FSC_DOCS "/esc/doc", "", "owner", NULL, &body) == 200U);
  CHECK(fsc_has(body, "\"c\":{\"integerValue\":\"4\"}") && fsc_has(body, "\"d\":{\"integerValue\":\"5\"}"));
  CHECK(!fsc_has(body, "\"a\\\\\":") && !fsc_has(body, "\"b`\""));
}

static FEMU_TEST_NOINLINE void test_fs_field_path_escapes_transform(void) { fs_esc_run(fs_esc_transform); }

static void fs_esc_query(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, bool strict) {
  (void)strict;
  femu_slice_t body;
  /* RunQuery with eleven inequality fields: production sorts them by decoded segments (a_ before a`b) and writes them
   * back quoted in the refusal. */
  if (!strict) return;
  {
    char query[4096];
    int len = snprintf(query, sizeof(query),
                       "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"esc\"}],\"where\":{\"compositeFilter\":"
                       "{\"op\":\"AND\",\"filters\":[");
    static const char *const fields[] = {"`a\\\\`b`.c", "a_", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9"};
    for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]); i++) {
      len += snprintf(query + len, sizeof(query) - (size_t)len,
                      "%s{\"fieldFilter\":{\"field\":{\"fieldPath\":\"%s\"},\"op\":\"GREATER_THAN\",\"value\":"
                      "{\"integerValue\":\"0\"}}}",
                      i == 0U ? "" : ",", fields[i]);
    }
    (void)snprintf(query + len, sizeof(query) - (size_t)len, "]}}}}");
    CHECK(fsc_req(svc, arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", query, &body) == 400U);
    CHECK(fsc_has(body, "The query contains 11 distinct inequality fields: [a_, `a\\\\`b`.c, f1, f2"));
  }
}

static FEMU_TEST_NOINLINE void test_fs_field_path_escapes_query(void) { fs_esc_run(fs_esc_query); }

/* findNearest's distanceResultField never meets the field path checks on its own: three quoted segments of escaped
 * backticks decode to 1000, 1000 and 600 bytes, so the path is 2602 bytes long, beyond the 1500-byte limit. Production
 * refuses it; the emulator must not write the distance under a key spelled with the raw escapes. */
static void fs_esc_long_distance_field(femu_services_t *svc, femu_arena_t *arena, femu_i128_t now, bool strict) {
  (void)strict;
  static const char vector[] =
      "{\"fields\":{\"emb\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":\"__vector__\"},"
      "\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}}}}";
  femu_slice_t body;
  CHECK(fsc_req(svc, arena, now, "PATCH", FSC_DOCS "/esc/vec", "", "owner", vector, &body) == 200U);
  static const size_t counts[] = {1000U, 1000U, 600U};
  size_t cap = 16384U;
  char *query = malloc(cap);
  CHECK(query != NULL);
  int len = snprintf(query, cap,
                     "{\"structuredQuery\":{\"from\":[{\"collectionId\":\"esc\"}],\"findNearest\":{\"vectorField\":"
                     "{\"fieldPath\":\"emb\"},\"queryVector\":{\"mapValue\":{\"fields\":{\"__type__\":{\"stringValue\":"
                     "\"__vector__\"},\"value\":{\"arrayValue\":{\"values\":[{\"doubleValue\":1.0},{\"doubleValue\":0.0}]}}}}},"
                     "\"distanceMeasure\":\"EUCLIDEAN\",\"limit\":2,\"distanceResultField\":\"");
  for (size_t s = 0U; s < 3U; s++) {
    if (s) query[len++] = '.';
    query[len++] = '`';
    for (size_t k = 0U; k < counts[s]; k++) {
      memcpy(query + len, "\\\\`", 3U); /* a JSON-escaped backslash, then the backtick it escapes */
      len += 3;
    }
    query[len++] = '`';
  }
  (void)snprintf(query + len, cap - (size_t)len, "\"}}}");
  CHECK(fsc_req(svc, arena, now, "POST", FSC_DOCS ":runQuery", "", "owner", query, &body) == 400U);
  CHECK(fsc_has(body, "INVALID_ARGUMENT"));
  free(query);
}

static FEMU_TEST_NOINLINE void test_fs_field_path_escapes_long(void) { fs_esc_run(fs_esc_long_distance_field); }

/* Deciding whether a long unquoted path fits reads it once: a.a.a... of 4 MiB is refused in well under a second (the
 * check once rescanned the rest of the path at every segment, which took seconds here and about 13 s for a 16 MiB body). */
static FEMU_TEST_NOINLINE void test_fs_field_path_fits_linear(void) {
  size_t n = (size_t)4U << 20U;
  uint8_t *path = malloc(n);
  CHECK(path != NULL);
  for (size_t i = 0U; i < n; i++) path[i] = (i % 2U) ? (uint8_t)'.' : (uint8_t)'a';
  path[n - 1U] = (uint8_t)'a';
  clock_t start = clock();
  CHECK(!femu_fs_fp_fits(path, n, n - 1U));
  CHECK(femu_fs_fp_fits(path, n, n));
  CHECK(!femu_fs_fp_fits(path, n, 1500U));
  double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
  CHECK(seconds < 1.0);
  free(path);
}
