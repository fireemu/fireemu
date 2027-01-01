/* Compatibility regressions for the sixth strict Firestore unit: production's index accounting (reference
   `crates/fireemu-core-firestore/src/index_usage.rs` and its unit tests, `size.rs` `index_entry_size`,
   `tests/size.rs` and `tests/write_path_limits.rs`). The strict profile charges every index entry of a written
   document and refuses what production refuses (an entry over its kind's limit, more than 40,000 entries, a create
   charge over the transaction budget, a commit whose documents together are over it, a delete whose create charge
   is over its route's share of it); the emulator profile refuses none of these.
   test/test_main.c includes this file after test_strict_firestore_5.inc (it uses the `sf_`, `sf4_` and `fsc_`
   helpers); each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE_6 and in
   test/suites/49-strict-firestore-6.suite. */

#include "femu_fs_read_fast.h"

#define FEMU_TEST_SUITES_STRICT_FIRESTORE_6(X) \
  X(test_strict_firestore_6_charge_arithmetic) \
  X(test_strict_firestore_6_document_usage) \
  X(test_strict_firestore_6_overrides_and_composites) \
  X(test_strict_firestore_6_write_refusals) \
  X(test_strict_firestore_6_commit_sum) \
  X(test_strict_firestore_6_delete_routes) \
  X(test_strict_firestore_6_index_charge_pict) \
  X(test_strict_firestore_6_walk_details)

/* --- The arithmetic: `index_usage.rs` unit tests, `tests/size.rs` --- */

static FEMU_TEST_NOINLINE void test_strict_firestore_6_charge_arithmetic(void) {
  const uint64_t limit = FEMU_FS_SINGLE_FIELD_ENTRY_BYTES;
  /* every_index_budget_accepts_equality_and_rejects_one_more */
  femu_fs_index_usage_t u;
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, 1U, 40000U, limit) == FEMU_FS_CHARGE_OK);
  CHECK(femu_fs_usage_add(&u, 1U, 1U, limit) == FEMU_FS_CHARGE_TOO_MANY_ENTRIES);
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, limit, 1U, limit) == FEMU_FS_CHARGE_OK);
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, limit + 1U, 1U, limit) == FEMU_FS_CHARGE_ENTRY_TOO_LARGE);
  /* The count is judged before the entry's size. */
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, limit + 1U, 40001U, limit) == FEMU_FS_CHARGE_TOO_MANY_ENTRIES);
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, 4096U, 2048U, limit) == FEMU_FS_CHARGE_OK);
  CHECK(u.entries == 2048U && u.total_bytes == 8388608U && u.maximum_entry_bytes == 4096U);
  CHECK(femu_fs_usage_finish(&u, FEMU_FS_TRANSACTION_BYTES - 8388608U) == FEMU_FS_CHARGE_OK);
  CHECK(u.charged_bytes == FEMU_FS_TRANSACTION_BYTES);
  CHECK(femu_fs_usage_add(&u, 1U, 1U, limit) == FEMU_FS_CHARGE_OK);
  CHECK(femu_fs_usage_finish(&u, FEMU_FS_TRANSACTION_BYTES - 8388608U) == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG);
  CHECK(u.charged_bytes == FEMU_FS_TRANSACTION_BYTES + 1U);
  /* The largest entry is kept; a smaller one after it does not replace it. */
  memset(&u, 0, sizeof(u));
  (void)femu_fs_usage_add(&u, 7681U, 1U, UINT64_MAX);
  (void)femu_fs_usage_add(&u, 5U, 1U, UINT64_MAX);
  CHECK(u.maximum_entry_bytes == 7681U && u.entries == 2U && u.total_bytes == 7686U);
  /* Nothing wraps: counts, products and sums saturate. */
  memset(&u, 0, sizeof(u));
  u.entries = UINT64_MAX - 1U;
  u.total_bytes = UINT64_MAX - 1U;
  CHECK(femu_fs_usage_add(&u, 2U, 5U, limit) == FEMU_FS_CHARGE_TOO_MANY_ENTRIES);
  CHECK(u.entries == UINT64_MAX && u.total_bytes == UINT64_MAX);
  memset(&u, 0, sizeof(u));
  CHECK(femu_fs_usage_add(&u, UINT64_MAX / 2U + 1U, 2U, UINT64_MAX) == FEMU_FS_CHARGE_OK);
  CHECK(u.total_bytes == UINT64_MAX);
  CHECK(femu_fs_usage_finish(&u, 1U) == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG && u.charged_bytes == UINT64_MAX);
  CHECK(femu_fs_charge_mul(0U, UINT64_MAX) == 0U && femu_fs_charge_mul(UINT64_MAX, 0U) == 0U);
  CHECK(femu_fs_charge_mul(1U << 31, 1U << 31) == (1ULL << 62));
  CHECK(femu_fs_charge_add(UINT64_MAX, 0U) == UINT64_MAX && femu_fs_charge_add(UINT64_MAX - 1U, 1U) == UINT64_MAX);

  /* entry_limits_follow_the_recorded_refusals_of_each_kind */
  CHECK(femu_fs_entry_limit(FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION) == 5530U);
  CHECK(femu_fs_entry_limit(FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP) == 5999U);
  CHECK(femu_fs_entry_limit(FEMU_FS_ENTRY_COMPOSITE_COLLECTION) == 6499U);
  CHECK(femu_fs_entry_limit(FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP) == UINT64_MAX);

  /* a_commit_charge_over_the_budget_is_refused_and_one_at_it_is_not */
  CHECK(femu_fs_commit_charge(FEMU_FS_TRANSACTION_BYTES) == FEMU_FS_CHARGE_OK);
  CHECK(femu_fs_commit_charge(FEMU_FS_TRANSACTION_BYTES + 1U) == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG);

  /* only_a_managed_chunk_is_exempt_from_the_commit_sum */
  static const femu_fs_write_route_t kSumming[] = {FEMU_FS_ROUTE_COMMIT, FEMU_FS_ROUTE_WRITE_STREAM,
                                                   FEMU_FS_ROUTE_BATCH_WRITE, FEMU_FS_ROUTE_DELETE_DOCUMENT,
                                                   FEMU_FS_ROUTE_INTERNAL};
  for (size_t i = 0U; i < sizeof(kSumming) / sizeof(kSumming[0]); i++) CHECK(femu_fs_route_sums_commit_charges(kSumming[i]));
  CHECK(!femu_fs_route_sums_commit_charges(FEMU_FS_ROUTE_MANAGED));
  /* A managed operation prices a delete the way Commit does; the Write stream as REST DELETE and BatchWrite do. */
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_MANAGED) == femu_fs_delete_threshold(FEMU_FS_ROUTE_COMMIT));
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_MANAGED) != femu_fs_delete_threshold(FEMU_FS_ROUTE_WRITE_STREAM));
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_WRITE_STREAM) == femu_fs_delete_threshold(FEMU_FS_ROUTE_DELETE_DOCUMENT));
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_BATCH_WRITE) == femu_fs_delete_threshold(FEMU_FS_ROUTE_DELETE_DOCUMENT));
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_INTERNAL) == 0U);
  CHECK(femu_fs_delete_charge(FEMU_FS_ROUTE_INTERNAL, UINT64_MAX) == FEMU_FS_CHARGE_OK);
  /* The threshold is the reference's 128-bit `create * numerator / denominator > budget`, at and around it. */
  static const femu_fs_write_route_t kCharged[] = {FEMU_FS_ROUTE_DELETE_DOCUMENT, FEMU_FS_ROUTE_COMMIT};
  static const uint64_t kNumerators[] = {FEMU_FS_DELETE_REST_NUMERATOR, FEMU_FS_DELETE_COMMIT_NUMERATOR};
  for (size_t r = 0U; r < 2U; r++) {
    uint64_t t = femu_fs_delete_threshold(kCharged[r]);
    const uint64_t probes[] = {0U, 1U, t - 2U, t - 1U, t, t + 1U, FEMU_FS_TRANSACTION_BYTES, UINT64_MAX / 2U, UINT64_MAX};
    for (size_t i = 0U; i < sizeof(probes) / sizeof(probes[0]); i++) {
      unsigned __int128 charged = (unsigned __int128)probes[i] * kNumerators[r] / FEMU_FS_DELETE_DENOMINATOR;
      bool refused = charged > (unsigned __int128)FEMU_FS_TRANSACTION_BYTES;
      CHECK((femu_fs_delete_charge(kCharged[r], probes[i]) == FEMU_FS_CHARGE_TRANSACTION_TOO_BIG) == refused);
    }
  }
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_DELETE_DOCUMENT) == 25757329U);
  CHECK(femu_fs_delete_threshold(FEMU_FS_ROUTE_COMMIT) == 25755203U);

  /* size.rs index_entry_size: users/jeff/tasks/my_task_id (44), its parent users/jeff (27), field "done" (5), false
   * (1), and the integer 1 (8). */
  CHECK(femu_fs_entry_bytes(FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION, 44U, 27U, 5U, 1U) == 44U + 27U + 5U + 1U + 32U);
  CHECK(femu_fs_entry_bytes(FEMU_FS_ENTRY_SINGLE_FIELD_COLLECTION_GROUP, 44U, 27U, 5U, 1U) == 44U + 5U + 1U + 48U);
  CHECK(femu_fs_entry_bytes(FEMU_FS_ENTRY_COMPOSITE_COLLECTION, 44U, 27U, 5U, 9U) == 44U + 27U + 9U + 32U);
  CHECK(femu_fs_entry_bytes(FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP, 44U, 27U, 5U, 9U) == 44U + 9U + 32U);
  CHECK(femu_fs_entry_bytes(FEMU_FS_ENTRY_COMPOSITE_COLLECTION_GROUP, UINT64_MAX, 0U, 0U, 1U) == UINT64_MAX);
  /* indexed_values_over_1500_bytes_are_truncated_in_the_index_only; a reference keeps its whole name. */
  CHECK(femu_fs_indexed_value_bytes(1499U, false) == 1499U);
  CHECK(femu_fs_indexed_value_bytes(1500U, false) == 1500U);
  CHECK(femu_fs_indexed_value_bytes(1501U, false) == 1500U);
  CHECK(femu_fs_indexed_value_bytes(100001U, false) == 1500U);
  CHECK(femu_fs_indexed_value_bytes(100001U, true) == 100001U);
}

/* --- One document's charge: `index_usage.rs` tests, `tests/size.rs` --- */

/* `name_of` (write_path_limits.rs): a relative name of exactly `total` bytes, units `k/<id>` joined by `/`. */
static char *sf6_name_of(femu_arena_t *a, size_t total) {
  size_t units = (total + 1U + 1502U) / 1503U;
  size_t id_bytes = total + 1U - 3U * units;
  char *out = (char *)femu_arena_alloc(a, total + 1U);
  CHECK(out != NULL);
  size_t w = 0U;
  for (size_t i = 0U; i < units; i++) {
    size_t id = id_bytes / units + (i < id_bytes % units ? 1U : 0U);
    if (i > 0U) out[w++] = '/';
    out[w++] = 'k';
    out[w++] = '/';
    memset(out + w, 'i', id);
    w += id;
  }
  out[w] = '\0';
  CHECK(w == total);
  return out;
}

/* `<collection bytes of c>/<id bytes of d>`, with `tag` at the front of the collection id. */
static char *sf6_root_name(femu_arena_t *a, const char *tag, size_t collection_bytes, size_t id_bytes) {
  size_t tl = strlen(tag);
  char *out = (char *)femu_arena_alloc(a, collection_bytes + id_bytes + 2U);
  CHECK(out != NULL && tl <= collection_bytes);
  memcpy(out, tag, tl);
  memset(out + tl, 'c', collection_bytes - tl);
  out[collection_bytes] = '/';
  memset(out + collection_bytes + 1U, 'd', id_bytes);
  out[collection_bytes + 1U + id_bytes] = '\0';
  return out;
}

static femu_slice_t sf6_doc(femu_arena_t *a, const char *relative) {
  size_t n = strlen(relative) + 64U;
  char *out = (char *)femu_arena_alloc(a, n);
  CHECK(out != NULL);
  (void)snprintf(out, n, "projects/demo-app/databases/(default)/documents/%s", relative);
  return femu_slice_from_cstr(out);
}

static femu_value_t sf6_str(femu_arena_t *a, char fill, size_t n) {
  char *s = (char *)femu_arena_alloc(a, n + 1U);
  CHECK(s != NULL);
  memset(s, fill, n);
  s[n] = '\0';
  femu_value_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_VAL_STRING;
  v.u.slice_val = femu_slice_from_bytes((const uint8_t *)s, n);
  return v;
}

/* A map of `n` entries (`keys[i]` -> `values[i]`), in the order given. */
static femu_value_t sf6_map(femu_arena_t *a, size_t n, const char *const *keys, const femu_value_t *values) {
  femu_map_entry_t *e = (femu_map_entry_t *)femu_arena_alloc(a, (n > 0U ? n : 1U) * sizeof(*e));
  femu_value_t *vals = (femu_value_t *)femu_arena_alloc(a, (n > 0U ? n : 1U) * sizeof(*vals));
  CHECK(e != NULL && vals != NULL);
  for (size_t i = 0U; i < n; i++) {
    vals[i] = values[i];
    e[i].key = femu_slice_from_cstr(keys[i]);
    e[i].value = &vals[i];
  }
  femu_value_t m;
  memset(&m, 0, sizeof(m));
  m.kind = FEMU_VAL_MAP;
  m.u.map_val.entries = e;
  m.u.map_val.count = n;
  return m;
}

static femu_value_t sf6_one(femu_arena_t *a, const char *key, femu_value_t value) {
  const char *keys[1] = {key};
  return sf6_map(a, 1U, keys, &value);
}

/* The charge of `relative` holding `fields` under the index set `set_text` (sf4_set_parse; `-` builtin). */
static const char *sf6_usage(femu_arena_t *a, const char *set_text, const char *relative, femu_value_t fields,
                             femu_fs_index_usage_t *u) {
  sf4_set_t s;
  sf4_set_parse(a, &s, set_text);
  femu_fs_index_set_t set = sf4_set_view(&s);
  bool oom = true;
  femu_fs_index_usage_t local;
  const char *text = femu_fs_document_index_usage(&set, sf6_doc(a, relative), &fields, a, u != NULL ? u : &local, &oom);
  CHECK(!oom);
  return text;
}

static bool sf6_text_is(const char *got, const char *want) {
  if (want == NULL) return got == NULL;
  return got != NULL && strcmp(got, want) == 0;
}

static const char *sf6_delete(femu_arena_t *a, const char *relative, femu_value_t fields, femu_fs_write_route_t route) {
  femu_fs_index_set_t set = {NULL, 0U, NULL, 0U};
  bool oom = true;
  const char *text = femu_fs_delete_transaction_refusal(&set, sf6_doc(a, relative), &fields, route, a, &oom);
  CHECK(!oom);
  return text;
}

/* The details of the document walk (reference `index_usage.rs` `automatic_usage` over `FieldPath::canonical`):
 * - a field is charged the `string_size` of its canonical path, plain when `[A-Za-z_][A-Za-z0-9_]*`, else in
 *   backticks with each backtick and backslash escaped;
 * - an array's elements are counted once each in value order, wherever the duplicates stand;
 * - fields are visited in name order, so the first refusal is the first field's by name, not by position. */
static FEMU_TEST_NOINLINE void test_strict_firestore_6_walk_details(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 1U << 20));
  static const struct {
    const char *name;
    uint64_t canonical;
  } kNames[] = {
      {"a", 2U},   {"z", 2U},   {"A", 2U},   {"Z", 2U},   {"_", 2U},   {"a0", 3U},  {"a9", 3U},     {"ab0", 4U},
      {"a-", 5U},  {"`", 5U},   {"x`", 6U},  {"@", 4U},   {"[", 4U},   {"{", 4U},   {"0a", 5U},     {"9", 4U},
      {"a/", 5U},  {"a:", 5U},  {"a\\", 6U}, {"-a", 5U},
  };
  for (size_t i = 0U; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
    femu_fs_index_usage_t u;
    CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, kNames[i].name, sf4_int(1)), &u) == NULL);
    if (u.total_bytes != 2U * (20U + kNames[i].canonical + 8U + 32U)) {
      fprintf(stderr, "field %s: total %llu\n", kNames[i].name, (unsigned long long)u.total_bytes);
    }
    CHECK(u.entries == 2U && u.total_bytes == 2U * (20U + kNames[i].canonical + 8U + 32U));
  }

  /* [1.0, 2, 1]: two distinct elements (the equal ones are neither first nor adjacent). */
  {
    femu_value_t items[3] = {sf4_int(0), sf4_int(2), sf4_int(1)};
    items[0].kind = FEMU_VAL_DOUBLE;
    items[0].u.double_val = 1.0;
    femu_value_t arr;
    memset(&arr, 0, sizeof(arr));
    arr.kind = FEMU_VAL_ARRAY;
    arr.u.array_val.items = items;
    arr.u.array_val.count = 3U;
    femu_fs_index_usage_t u;
    CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, "a", arr), &u) == NULL);
    CHECK(u.entries == 2U + 2U * 2U);
    CHECK(u.total_bytes == 2U * (20U + 2U + 24U + 32U) + 4U * (20U + 2U + 8U + 32U));
  }

  /* Field `z` (stored first) would pass 40,000 entries; field `r` (a 5,600-byte reference, charged whole) is too
   * large. By name `r` comes first, so its refusal is the answer. */
  {
    char *target = (char *)femu_arena_alloc(&a, 5601U);
    CHECK(target != NULL);
    memset(target, 'x', 5600U);
    target[5600] = '\0';
    femu_value_t ref;
    memset(&ref, 0, sizeof(ref));
    ref.kind = FEMU_VAL_REFERENCE;
    ref.u.slice_val = femu_slice_from_bytes((const uint8_t *)target, 5600U);
    const char *keys[2] = {"z", "r"};
    femu_value_t values[2] = {sf4_ints(&a, 0, 20000U), ref};
    CHECK(sf6_text_is(sf6_usage(&a, "-", "c/d", sf6_map(&a, 2U, keys, values), NULL), FEMU_FS_ENTRY_TOO_LARGE_TEXT));
    const char *alone[1] = {"z"};
    CHECK(sf6_text_is(sf6_usage(&a, "-", "c/d", sf6_map(&a, 1U, alone, values), NULL),
                      "too many index entries for entity /c/d"));
  }
  femu_arena_destroy(&a);
}

static FEMU_TEST_NOINLINE void test_strict_firestore_6_document_usage(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 1U << 20));
  femu_fs_index_usage_t u;
  /* A scalar under the builtin modes: ascending and descending (array-contains skips a non-array). c/d is charged 20,
   * "v" 2, the integer 8; the stored document 20 + 32 + (1 + 1) + 8. */
  CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, "v", sf4_int(1)), &u) == NULL);
  CHECK(u.entries == 2U && u.total_bytes == 124U && u.maximum_entry_bytes == 62U && u.charged_bytes == 124U + 62U);
  /* A nested document is charged its parent's name too (c/d/e/f: 24, c/d: 20). */
  CHECK(sf6_usage(&a, "-", "c/d/e/f", sf6_one(&a, "v", sf4_int(1)), &u) == NULL);
  CHECK(u.entries == 2U && u.maximum_entry_bytes == 24U + 20U + 2U + 8U + 32U);
  /* An array: its value both ways (24 bytes), and two entries per distinct element (1 and 1.0 are one element). */
  {
    femu_value_t items[4] = {sf4_int(0), sf4_int(1), sf4_int(1), sf4_int(0)};
    items[3].kind = FEMU_VAL_DOUBLE;
    items[3].u.double_val = 1.0;
    femu_value_t arr;
    memset(&arr, 0, sizeof(arr));
    arr.kind = FEMU_VAL_ARRAY;
    arr.u.array_val.items = items;
    arr.u.array_val.count = 4U;
    CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, "a", arr), &u) == NULL);
    CHECK(u.entries == 2U + 4U);
    CHECK(u.total_bytes == 2U * (20U + 2U + 32U + 32U) + 4U * (20U + 2U + 8U + 32U));
  }
  /* An empty document has no entries; its charge is its stored bytes. */
  CHECK(sf6_usage(&a, "-", "c/d", sf6_map(&a, 0U, NULL, NULL), &u) == NULL);
  CHECK(u.entries == 0U && u.total_bytes == 0U && u.charged_bytes == 52U);

  /* create_transactions_match_every_recorded_create_point */
  char *l2000 = sf6_root_name(&a, "", 1400U, 599U);
  CHECK(strlen(l2000) == 2000U);
  CHECK(sf6_usage(&a, "-", l2000, sf6_one(&a, "a", sf4_ints(&a, 0, 7184U)), NULL) == NULL);
  CHECK(sf6_text_is(sf6_usage(&a, "-", l2000, sf6_one(&a, "a", sf4_ints(&a, 0, 7185U)), NULL),
                    FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
  char *l1000 = sf6_root_name(&a, "", 998U, 1U);
  CHECK(sf6_usage(&a, "-", l1000, sf6_one(&a, "a", sf4_ints(&a, 0, 12123U)), NULL) == NULL);
  CHECK(sf6_usage(&a, "-", l1000, sf6_one(&a, "a", sf4_ints(&a, 0, 12124U)), NULL) == NULL);
  char *l500 = sf6_root_name(&a, "", 498U, 1U);
  CHECK(sf6_usage(&a, "-", l500, sf6_one(&a, "a", sf4_ints(&a, 0, 19999U)), NULL) == NULL);

  /* the_entry_count_is_reported_before_the_byte_sum: 20,000 elements are 40,002 entries. */
  char *g500 = sf6_root_name(&a, "g500b", 498U, 1U);
  char want[600];
  (void)snprintf(want, sizeof(want), "too many index entries for entity /%s", g500);
  CHECK(sf6_text_is(sf6_usage(&a, "-", g500, sf6_one(&a, "a", sf4_ints(&a, 0, 20000U)), NULL), want));
  CHECK(sf6_usage(&a, "-", g500, sf6_one(&a, "a", sf4_ints(&a, 0, 19999U)), &u) == NULL);
  CHECK(u.entries == 40000U);

  /* The indexed string under a 2,641-byte name is charged 5,529 and accepted; 2,642 is charged 5,531
   * (writes/limits/index-entry-string-name/2641, /2642). */
  CHECK(sf6_usage(&a, "-", sf6_name_of(&a, 2641U), sf6_one(&a, "s", sf6_str(&a, 'x', 1500U)), &u) == NULL);
  CHECK(u.maximum_entry_bytes == 5529U);
  CHECK(sf6_text_is(sf6_usage(&a, "-", sf6_name_of(&a, 2642U), sf6_one(&a, "s", sf6_str(&a, 'x', 1500U)), NULL),
                    FEMU_FS_ENTRY_TOO_LARGE_TEXT));
  /* The string is truncated at 1,500 in the index: a longer one is charged the same. */
  CHECK(sf6_usage(&a, "-", sf6_name_of(&a, 2641U), sf6_one(&a, "s", sf6_str(&a, 'x', 9000U)), &u) == NULL);
  CHECK(u.maximum_entry_bytes == 5529U);
  /* The whole-name guard: a name charged 4,644 is written even empty; 4,645 is refused. */
  CHECK(sf6_usage(&a, "-", sf6_name_of(&a, 4627U), sf6_map(&a, 0U, NULL, NULL), NULL) == NULL);
  CHECK(sf6_text_is(sf6_usage(&a, "-", sf6_name_of(&a, 4628U), sf6_map(&a, 0U, NULL, NULL), NULL),
                    FEMU_FS_ENTRY_TOO_LARGE_TEXT));

  /* long_reference_index_value_rejects_the_saved_production_boundary: the reference is not truncated. */
  {
    char rel[3100];
    char p[1491];
    memset(p, 'p', 1490U);
    p[1490] = '\0';
    (void)snprintf(rel, sizeof(rel), "c/%s/c/%s/c/d", p, p);
    femu_slice_t own = sf6_doc(&a, rel);
    femu_value_t ref;
    memset(&ref, 0, sizeof(ref));
    ref.kind = FEMU_VAL_REFERENCE;
    ref.u.slice_val = own;
    CHECK(sf6_text_is(sf6_usage(&a, "-", rel, sf6_one(&a, "_sharedOwner", ref), NULL), FEMU_FS_ENTRY_TOO_LARGE_TEXT));
    /* Under c/d the reference is charged whole (its name: 3,006), the same bytes as a string only 1,500. */
    femu_fs_index_usage_t ru;
    CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, "_sharedOwner", ref), &ru) == NULL);
    CHECK(ru.maximum_entry_bytes == 20U + 13U + 3006U + 32U);
    CHECK(sf6_usage(&a, "-", "c/d", sf6_one(&a, "_sharedOwner", sf6_str(&a, 'q', own.len)), &ru) == NULL);
    CHECK(ru.maximum_entry_bytes == 20U + 13U + 1500U + 32U);
  }

  /* delete_transactions_refuse_from_each_route_s_deterministic_minimum (1,000-byte name). */
  static const femu_fs_write_route_t kRest[] = {FEMU_FS_ROUTE_DELETE_DOCUMENT, FEMU_FS_ROUTE_BATCH_WRITE,
                                                FEMU_FS_ROUTE_WRITE_STREAM};
  femu_value_t f12111 = sf6_one(&a, "a", sf4_ints(&a, 0, 12111U));
  femu_value_t f12112 = sf6_one(&a, "a", sf4_ints(&a, 0, 12112U));
  femu_value_t f12113 = sf6_one(&a, "a", sf4_ints(&a, 0, 12113U));
  for (size_t i = 0U; i < 3U; i++) {
    CHECK(sf6_delete(&a, l1000, f12112, kRest[i]) == NULL);
    CHECK(sf6_text_is(sf6_delete(&a, l1000, f12113, kRest[i]), FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
  }
  CHECK(sf6_delete(&a, l1000, f12111, FEMU_FS_ROUTE_COMMIT) == NULL);
  CHECK(sf6_text_is(sf6_delete(&a, l1000, f12112, FEMU_FS_ROUTE_COMMIT), FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
  CHECK(sf6_text_is(sf6_delete(&a, l1000, f12112, FEMU_FS_ROUTE_MANAGED), FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
  CHECK(sf6_delete(&a, l1000, f12113, FEMU_FS_ROUTE_INTERNAL) == NULL);
  /* A stored document past the entry limits is refused for those, as the reference's create charge is. */
  CHECK(sf6_text_is(sf6_delete(&a, sf6_name_of(&a, 4628U), sf6_map(&a, 0U, NULL, NULL), FEMU_FS_ROUTE_COMMIT),
                    FEMU_FS_ENTRY_TOO_LARGE_TEXT));
  femu_arena_destroy(&a);
}

/* --- Field overrides and composites: `index_usage.rs` composite_grouping_tests, `index.rs` single_field_modes --- */

static FEMU_TEST_NOINLINE void test_strict_firestore_6_overrides_and_composites(void) {
  CHECK(femu_fs_cache_slot(31U, 32U, true));
  CHECK(!femu_fs_cache_slot(32U, 32U, true));
  CHECK(!femu_fs_cache_slot(0U, 32U, false));
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 1U << 20));
  femu_fs_index_usage_t u;
  femu_value_t one = sf6_one(&a, "v", sf4_int(1));
  /* An exempt field has no entries. */
  CHECK(sf6_usage(&a, "override c v -", "c/d", one, &u) == NULL);
  CHECK(u.entries == 0U && u.charged_bytes == 62U);
  /* Another collection keeps the builtin modes. */
  CHECK(sf6_usage(&a, "override c v -", "e/d", one, &u) == NULL);
  CHECK(u.entries == 2U);
  /* A collection-group mode: name + field + value + 48, without the parent. */
  CHECK(sf6_usage(&a, "override c v G:asc", "p/1/c/d", one, &u) == NULL);
  CHECK(u.entries == 1U && u.total_bytes == 24U + 2U + 8U + 48U);
  /* The collection-group limit is 5,999 (a 4,432-byte name, "s" and a truncated string: 5,999), and the same
   * document in collection scope is refused at 5,530. */
  char *n4432 = sf6_name_of(&a, 4432U);
  char *n4433 = sf6_name_of(&a, 4433U);
  femu_value_t s = sf6_one(&a, "s", sf6_str(&a, 'x', 3000U));
  CHECK(sf6_usage(&a, "override k s G:asc", n4432, s, &u) == NULL);
  CHECK(u.maximum_entry_bytes == 5999U);
  CHECK(sf6_text_is(sf6_usage(&a, "override k s G:asc", n4433, s, NULL), FEMU_FS_ENTRY_TOO_LARGE_TEXT));
  CHECK(sf6_text_is(sf6_usage(&a, "-", n4432, s, NULL), FEMU_FS_ENTRY_TOO_LARGE_TEXT));
  /* A map is indexed whole and each field inside it; the collection default applies to both. */
  femu_value_t nested = sf6_one(&a, "m", sf6_one(&a, "x", sf4_int(1)));
  CHECK(sf6_usage(&a, "default c C:asc", "c/d", nested, &u) == NULL);
  CHECK(u.entries == 2U && u.total_bytes == (20U + 2U + 10U + 32U) + (20U + 4U + 8U + 32U));
  /* An override of a map holds for its descendants that declare none of their own. */
  CHECK(sf6_usage(&a, "override c m -", "c/d", nested, &u) == NULL);
  CHECK(u.entries == 0U);
  CHECK(sf6_usage(&a, "override c m -;override c m.x C:desc", "c/d", nested, &u) == NULL);
  CHECK(u.entries == 1U && u.total_bytes == 20U + 4U + 8U + 32U);
  /* A field name that needs quoting is charged its canonical path ("`a-b`": 5 + 1). */
  CHECK(sf6_usage(&a, "default c C:asc", "c/d", sf6_one(&a, "a-b", sf4_int(1)), &u) == NULL);
  CHECK(u.total_bytes == 20U + 6U + 8U + 32U);
  /* So is a backtick or backslash inside it ("`a\`b\\c`": 9 + 1). */
  CHECK(sf6_usage(&a, "default c C:asc", "c/d", sf6_one(&a, "a`b\\c", sf4_int(1)), &u) == NULL);
  CHECK(u.total_bytes == 20U + 10U + 8U + 32U);

  /* the_required_cases_match_the_full_scan: a = 1, b = [2]. Automatically: a both ways, b's array both ways and its
   * one element twice, each 21 + 2 + 8 + 32 = 63 (g0/d is charged 21). */
  const char *keys[2] = {"a", "b"};
  femu_value_t vals[2] = {sf4_int(1), sf4_ints(&a, 2, 1U)};
  femu_value_t ab = sf6_map(&a, 2U, keys, vals);
  CHECK(sf6_usage(&a, "-", "g4/d", ab, &u) == NULL);
  CHECK(u.entries == 6U && u.total_bytes == 6U * 63U);
  static const char kCatalog[] = "composite g0 C a:asc,b:desc;composite g1 C a:asc,b:contains;"
                                 "composite g2 C a:asc,__name__:desc;composite g3 G a:asc,b:asc";
  /* A group without composites only has automatic entries. */
  CHECK(sf6_usage(&a, kCatalog, "g4/d", ab, &u) == NULL);
  CHECK(u.entries == 6U);
  /* A composite of the document's group: name + parent + its values + 32. */
  CHECK(sf6_usage(&a, kCatalog, "g0/d", ab, &u) == NULL);
  CHECK(u.entries == 7U && u.total_bytes == 6U * 63U + (21U + 8U + 8U + 32U));
  {
    sf4_set_t catalog, alternate;
    sf4_set_parse(&a, &catalog, kCatalog);
    sf4_set_parse(&a, &alternate, "composite g0 C a:asc,missing:desc");
    femu_fs_charge_cache_t cache = {0};
    CHECK(femu_fs_charge_cache == NULL);
    femu_fs_charge_cache = &cache;
    CHECK(femu_arena_init_bounded(&cache.arena, 4096U, 1048576U));
    const femu_arena_chunk_t *head = cache.arena.head;
    size_t first = 0U;
    for (int pass = 0; pass < 3; pass++) {
      femu_arena_t scratch;
      CHECK(femu_arena_init(&scratch, 4096U));
      femu_fs_index_set_t view = sf4_set_view(pass == 2 ? &alternate : &catalog);
      bool oom = false;
      CHECK(!femu_fs_document_index_usage(&view, sf6_doc(&a, "g0/d"), &ab, &scratch, &u, &oom));
      CHECK(!oom && u.entries == (pass == 2 ? 6U : 7U));
      femu_arena_destroy(&scratch);
      if (!pass) first = cache.arena.total_used;
      CHECK(first > 0U && first == cache.arena.total_used && head == cache.arena.head);
    }
    femu_arena_destroy(&cache.arena);
    memset(&cache, 0, sizeof(cache));
    CHECK(femu_arena_init_bounded(&cache.arena, 4096U, 4096U));
    CHECK(!femu_arena_alloc(&cache.arena, 4097U));
    femu_fs_index_set_t view = sf4_set_view(&catalog);
    femu_slice_t name = sf6_doc(&a, "g0/d");
    bool oom = false;
    CHECK(!femu_fs_document_index_usage(&view, name, &ab, &a, &u, &oom));
    CHECK(!oom && u.entries == 7U && cache.arena.total_used == 0U);
    femu_fs_charge_cache = NULL;
    femu_arena_destroy(&cache.arena);

    /* Sorted fields and empty catalogs must work without any scratch allocation. */
    const char *ordered[] = {"a", "b"}, *reversed[] = {"b", "a"};
    femu_value_t integers[] = {sf4_int(1), sf4_int(2)};
    femu_value_t sorted = sf6_map(&a, 2U, ordered, integers);
    femu_value_t unsorted = sf6_map(&a, 2U, reversed, integers);
    femu_fs_index_set_t empty = {0};
    femu_arena_t small;
    CHECK(femu_arena_init_bounded(&small, 1U, 1U));
    CHECK(!femu_fs_document_index_usage(NULL, name, &sorted, &small, &u, &oom));
    CHECK(!oom && u.entries == 4U);
    CHECK(!femu_fs_document_index_usage(&empty, name, &sorted, &small, &u, &oom));
    CHECK(!oom && u.entries == 4U && !small.total_used);
    CHECK(!femu_fs_document_index_usage(&empty, name, &unsorted, &small, &u, &oom));
    CHECK(oom);
    CHECK(!femu_fs_document_index_usage(&view, name, &sorted, &small, &u, &oom));
    CHECK(oom);
    femu_arena_destroy(&small);
    CHECK(femu_arena_init(&small, 4096U));
    CHECK(!femu_fs_document_index_usage(&empty, name, &unsorted, &small, &u, &oom));
    CHECK(!oom && u.entries == 4U && small.total_used >= 2U * sizeof(femu_map_entry_t *));
    femu_arena_destroy(&small);
  }
  /* An array-contains field: one entry per distinct element. */
  femu_value_t vals3[2] = {sf4_int(1), sf4_ints(&a, 2, 3U)};
  vals3[1].u.array_val.count = 3U;
  ((femu_value_t *)vals3[1].u.array_val.items)[2] = sf4_int(3);
  CHECK(sf6_usage(&a, kCatalog, "g1/d", sf6_map(&a, 2U, keys, vals3), &u) == NULL);
  CHECK(u.entries == 2U + 2U + 2U * 2U + 2U);
  /* A missing field, or a non-array for array-contains, leaves the composite without an entry. */
  CHECK(sf6_usage(&a, kCatalog, "g1/d", sf6_one(&a, "a", sf4_int(1)), &u) == NULL);
  CHECK(u.entries == 2U);
  CHECK(sf6_usage(&a, kCatalog, "g1/d", sf6_map(&a, 2U, keys, (femu_value_t[]){sf4_int(1), sf4_int(2)}), &u) == NULL);
  CHECK(u.entries == 4U);
  /* The document name is already charged: `__name__` adds nothing. */
  CHECK(sf6_usage(&a, kCatalog, "g2/d", ab, &u) == NULL);
  CHECK(u.entries == 7U && u.total_bytes == 6U * 63U + (21U + 8U + 32U));
  /* A collection-group composite has no parent charge and no limit. */
  CHECK(sf6_usage(&a, kCatalog, "p/1/g3/d", ab, &u) == NULL);
  CHECK(u.entries == 7U && u.total_bytes == 6U * (25U + 20U + 2U + 8U + 32U) + (25U + 8U + 8U + 32U));
  /* A composite in collection scope is refused over 6,499: two 1,500-byte values under a long name. */
  {
    const char *k2[2] = {"a", "b"};
    femu_value_t big[2] = {sf6_str(&a, 'x', 2000U), sf6_str(&a, 'y', 2000U)};
    static const char kWide[] = "default k -;composite k C a:asc,b:asc";
    /* name_of(2289) is charged 2,306 and its parent (k/<1,142 bytes>) 1,161: 2,306 + 1,161 + 3,000 + 32 = 6,499.
     * name_of(2290) is charged 6,501. */
    femu_value_t f = sf6_map(&a, 2U, k2, big);
    CHECK(sf6_usage(&a, kWide, sf6_name_of(&a, 2289U), f, &u) == NULL);
    CHECK(u.entries == 1U && u.maximum_entry_bytes == 6499U);
    CHECK(sf6_text_is(sf6_usage(&a, kWide, sf6_name_of(&a, 2290U), f, NULL), FEMU_FS_ENTRY_TOO_LARGE_TEXT));
    /* In collection-group scope the same entry has no limit (and no parent charge). */
    CHECK(sf6_usage(&a, "default k -;composite k G a:asc,b:asc", sf6_name_of(&a, 2290U), f, &u) == NULL);
    CHECK(u.maximum_entry_bytes == 2307U + 3032U);
  }
  femu_arena_destroy(&a);
}

/* --- The write path (REST), strict against emulator: `tests/write_path_limits.rs` --- */

typedef struct {
  char *p;
  size_t len, cap;
} sf6_buf_t;

static void sf6_put(sf6_buf_t *b, const char *s) {
  size_t n = strlen(s);
  if (b->len + n + 1U > b->cap) {
    size_t cap = (b->cap == 0U ? 4096U : b->cap);
    while (cap < b->len + n + 1U) cap *= 2U;
    char *g = (char *)realloc(b->p, cap);
    CHECK(g != NULL);
    b->p = g;
    b->cap = cap;
  }
  memcpy(b->p + b->len, s, n + 1U);
  b->len += n;
}

/* `{"arrayValue":{"values":[0..count)}}` */
static void sf6_put_ints(sf6_buf_t *b, size_t count) {
  sf6_put(b, "{\"arrayValue\":{\"values\":[");
  char item[48];
  for (size_t i = 0U; i < count; i++) {
    (void)snprintf(item, sizeof(item), "%s{\"integerValue\":\"%zu\"}", i > 0U ? "," : "", i);
    sf6_put(b, item);
  }
  sf6_put(b, "]}}");
}

/* One write of a commit: `set <relative> <field> <value JSON>` or `delete <relative>`. */
typedef struct {
  const char *relative;
  const char *field;  /* NULL: a delete */
  const char *value;  /* the value's JSON, or NULL with `ints` */
  size_t ints;
} sf6_write_t;

static void sf6_put_write(sf6_buf_t *b, const sf6_write_t *w) {
  sf6_put(b, w->field == NULL ? "{\"delete\":\"" : "{\"update\":{\"name\":\"");
  sf6_put(b, FSC_NAME "/");
  sf6_put(b, w->relative);
  if (w->field == NULL) {
    sf6_put(b, "\"}");
    return;
  }
  sf6_put(b, "\",\"fields\":{\"");
  sf6_put(b, w->field);
  sf6_put(b, "\":");
  if (w->value != NULL) {
    sf6_put(b, w->value);
  } else {
    sf6_put_ints(b, w->ints);
  }
  sf6_put(b, "}}}");
}

/* POSTs `writes` to `:commit` (or `:batchWrite`) as the owner. */
static uint16_t sf6_commit(sf_ctx_t *c, const char *rpc, const sf6_write_t *writes, size_t n, femu_slice_t *rb) {
  sf6_buf_t b = {NULL, 0U, 0U};
  sf6_put(&b, "{\"writes\":[");
  for (size_t i = 0U; i < n; i++) {
    if (i > 0U) sf6_put(&b, ",");
    sf6_put_write(&b, &writes[i]);
  }
  sf6_put(&b, "]}");
  char path[96];
  (void)snprintf(path, sizeof(path), FSC_DOCS "%s", rpc);
  uint16_t st = fsc_req(&c->svc, &c->arena, c->now, "POST", path, "", "owner", b.p, rb);
  free(b.p);
  return st;
}

static uint16_t sf6_set(sf_ctx_t *c, const char *relative, const char *field, const char *value, size_t ints) {
  sf6_write_t w = {relative, field, value, ints};
  femu_slice_t rb;
  return sf6_commit(c, ":commit", &w, 1U, &rb);
}

static bool sf6_exists(sf_ctx_t *c, const char *relative) {
  sf6_buf_t b = {NULL, 0U, 0U};
  sf6_put(&b, FSC_DOCS "/");
  sf6_put(&b, relative);
  femu_slice_t rb;
  uint16_t st = fsc_req(&c->svc, &c->arena, c->now, "GET", b.p, "", "owner", NULL, &rb);
  free(b.p);
  CHECK(st == 200U || st == 404U);
  return st == 200U;
}

static uint16_t sf6_rest_delete(sf_ctx_t *c, const char *relative, femu_slice_t *rb) {
  sf6_buf_t b = {NULL, 0U, 0U};
  sf6_put(&b, FSC_DOCS "/");
  sf6_put(&b, relative);
  uint16_t st = fsc_req(&c->svc, &c->arena, c->now, "DELETE", b.p, "", "owner", NULL, rb);
  free(b.p);
  return st;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_6_write_refusals(void) {
  /* index_accounting_refusals_are_strict_profile_only */
  femu_arena_t names;
  CHECK(femu_arena_init(&names, 65536U));
  char bytes_json[2100];
  {
    /* 1,500 bytes of 7: base64 of "\a\a\a" is "BwcH". */
    size_t w = (size_t)snprintf(bytes_json, sizeof(bytes_json), "{\"bytesValue\":\"");
    for (size_t i = 0U; i < 500U; i++, w += 4U) memcpy(bytes_json + w, "BwcH", 4U);
    (void)snprintf(bytes_json + w, sizeof(bytes_json) - w, "\"}");
  }
  char string_json[1600];
  {
    size_t w = (size_t)snprintf(string_json, sizeof(string_json), "{\"stringValue\":\"");
    memset(string_json + w, 'x', 1500U);
    (void)snprintf(string_json + w + 1500U, sizeof(string_json) - w - 1500U, "\"}");
  }
  const struct {
    const char *relative;
    const char *field;
    const char *value;
    size_t ints;
    const char *message;
  } kCases[] = {
      {sf6_name_of(&names, 2000U), "a", NULL, 7300U, FEMU_FS_TRANSACTION_TOO_BIG_TEXT},
      {"ie3/arr20000", "a", NULL, 20000U, "too many index entries for entity /ie3/arr20000"},
      {sf6_name_of(&names, 2642U), "s", string_json, 0U, FEMU_FS_ENTRY_TOO_LARGE_TEXT},
      {sf6_name_of(&names, 3668U), "b", bytes_json, 0U, FEMU_FS_ENTRY_TOO_LARGE_TEXT},
      {sf6_name_of(&names, 5000U), "v", "{\"integerValue\":\"1\"}", 0U, FEMU_FS_ENTRY_TOO_LARGE_TEXT},
  };
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    for (int strict = 0; strict <= 1; strict++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      sf6_write_t w = {kCases[i].relative, kCases[i].field, kCases[i].value, kCases[i].ints};
      femu_slice_t rb;
      uint16_t st = sf6_commit(&c, ":commit", &w, 1U, &rb);
      if (strict) {
        CHECK(st == 400U && fsc_has(rb, "INVALID_ARGUMENT") && fsc_has(rb, kCases[i].message));
      } else {
        CHECK(st == 200U);
      }
      CHECK(sf6_exists(&c, kCases[i].relative) == (strict == 0));
      /* PATCH and createDocument are charged the same way. */
      sf6_buf_t b = {NULL, 0U, 0U};
      sf6_put(&b, "{\"fields\":{\"");
      sf6_put(&b, kCases[i].field);
      sf6_put(&b, "\":");
      if (kCases[i].value != NULL) {
        sf6_put(&b, kCases[i].value);
      } else {
        sf6_put_ints(&b, kCases[i].ints);
      }
      sf6_put(&b, "}}");
      sf6_buf_t p = {NULL, 0U, 0U};
      sf6_put(&p, FSC_DOCS "/");
      sf6_put(&p, kCases[i].relative);
      st = fsc_req(&c.svc, &c.arena, c.now, "PATCH", p.p, "", "owner", b.p, &rb);
      if (strict) CHECK(st == 400U && fsc_has(rb, kCases[i].message));
      if (strict) CHECK(!sf6_exists(&c, kCases[i].relative));
      if (strict) {
        /* createDocument: `<parent>/<collection>?documentId=<id>`. */
        const char *rel = kCases[i].relative;
        const char *slash = strrchr(rel, '/');
        sf6_buf_t q = {NULL, 0U, 0U};
        sf6_put(&q, FSC_DOCS "/");
        sf6_put(&q, rel);
        q.p[strlen(FSC_DOCS "/") + (size_t)(slash - rel)] = '\0';
        char query[2000];
        (void)snprintf(query, sizeof(query), "documentId=%s", slash + 1);
        st = fsc_req(&c.svc, &c.arena, c.now, "POST", q.p, query, "owner", b.p, &rb);
        CHECK(st == 400U && fsc_has(rb, kCases[i].message));
        CHECK(!sf6_exists(&c, rel));
        free(q.p);
      }
      free(p.p);
      free(b.p);
      sf_close(&c);
    }
  }
  femu_arena_destroy(&names);

  /* an_index_entry_count_refusal_preserves_the_whole_commit_state */
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    CHECK(sf6_set(&c, "ie2/control", "v", "{\"integerValue\":\"1\"}", 0U) == 200U);
    sf6_write_t w[2] = {{"ie2/arr20000", "a", NULL, 20000U}, {"ie2/control", "v", "{\"integerValue\":\"2\"}", 0U}};
    femu_slice_t rb;
    CHECK(sf6_commit(&c, ":commit", w, 2U, &rb) == 400U);
    CHECK(fsc_has(rb, "too many index entries for entity /ie2/arr20000"));
    CHECK(!sf6_exists(&c, "ie2/arr20000"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/ie2/control", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"integerValue\": \"1\"") || fsc_has(rb, "\"integerValue\":\"1\""));
    /* In a batch write the refused write alone fails. */
    CHECK(sf6_commit(&c, ":batchWrite", w, 2U, &rb) == 200U);
    CHECK(fsc_has(rb, "too many index entries for entity /ie2/arr20000"));
    CHECK(!sf6_exists(&c, "ie2/arr20000"));
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "GET", FSC_DOCS "/ie2/control", "", "owner", NULL, &rb) == 200U);
    CHECK(fsc_has(rb, "\"integerValue\": \"2\"") || fsc_has(rb, "\"integerValue\":\"2\""));
    sf_close(&c);
  }
}

/* a_commit_is_charged_the_sum_of_its_documents_in_production_only, the_commit_sum_follows_the_final_contents: names of
 * 2,000 bytes (4,126 charged bytes per distinct integer). */
static char *sf6_sum_name(femu_arena_t *a, const char *tag) { return sf6_root_name(a, tag, 1400U, 599U); }

static FEMU_TEST_NOINLINE void test_strict_firestore_6_commit_sum(void) {
  sf_ctx_t c;
  sf_open(&c, FEMU_PROFILE_STRICT);
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  femu_slice_t rb;
  {
    sf6_write_t w[2] = {{sf6_sum_name(&a, "a0"), "a", NULL, 2872U}, {sf6_sum_name(&a, "a1"), "a", NULL, 2872U}};
    CHECK(sf6_commit(&c, ":commit", w, 2U, &rb) == 200U); /* 0.40 + 0.40 */
    CHECK(sf6_set(&c, sf6_sum_name(&a, "b0"), "a", NULL, 4310U) == 200U); /* a single 0.60 */
  }
  {
    const sf6_write_t refused[3][3] = {
        {{sf6_sum_name(&a, "c0"), "a", NULL, 3950U}, {sf6_sum_name(&a, "c1"), "a", NULL, 3950U}, {NULL, NULL, NULL, 0U}},
        {{sf6_sum_name(&a, "d0"), "a", NULL, 4310U}, {sf6_sum_name(&a, "d1"), "a", NULL, 4310U}, {NULL, NULL, NULL, 0U}},
        {{sf6_sum_name(&a, "e0"), "a", NULL, 2872U},
         {sf6_sum_name(&a, "e1"), "a", NULL, 2872U},
         {sf6_sum_name(&a, "e2"), "a", NULL, 2872U}},
    };
    const size_t counts[3] = {2U, 2U, 3U};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(sf6_commit(&c, ":commit", refused[i], counts[i], &rb) == 400U);
      CHECK(fsc_has(rb, FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
      for (size_t k = 0U; k < counts[i]; k++) CHECK(!sf6_exists(&c, refused[i][k].relative));
      /* Each alone is accepted: the budget is per commit. A batch write applies each on its own. */
      CHECK(sf6_commit(&c, ":batchWrite", refused[i], counts[i], &rb) == 200U);
      CHECK(!fsc_has(rb, FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
      for (size_t k = 0U; k < counts[i]; k++) CHECK(sf6_exists(&c, refused[i][k].relative));
    }
  }
  /* The final contents determine the size charge only after write ordering passes validation. */
  char *A = sf6_sum_name(&a, "fa");
  char *B = sf6_sum_name(&a, "fb");
  const sf6_write_t setA = {A, "a", NULL, 4310U}, setB = {B, "a", NULL, 4310U}, delA = {A, NULL, NULL, 0U},
                    delB = {B, NULL, NULL, 0U};
  const struct {
    sf6_write_t w[4];
    size_t n;
    const char *error;
  } kCases[] = {
      {{setA, setB}, 2U, FEMU_FS_TRANSACTION_TOO_BIG_TEXT},
      {{setA, setB, delA}, 3U, NULL},
      {{setA, delA, setB}, 3U, NULL},
      {{setA, setB, delB}, 3U, NULL},
      {{setA, setA}, 2U, NULL},
      {{setA, delA, setA, setB}, 4U, "Cannot delete then update an entity in the same request."},
      {{{A, "a", NULL, 7000U}, {A, "a", NULL, 100U}, setB}, 3U, NULL},
  };
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    femu_slice_t del_rb;
    (void)sf6_rest_delete(&c, A, &del_rb);
    (void)sf6_rest_delete(&c, B, &del_rb);
    uint16_t st = sf6_commit(&c, ":commit", kCases[i].w, kCases[i].n, &rb);
    if (kCases[i].error == NULL) {
      CHECK(st == 200U);
    } else {
      CHECK(st == 400U && fsc_has(rb, kCases[i].error));
      CHECK(!sf6_exists(&c, A) && !sf6_exists(&c, B));
    }
  }
  /* A document alone over the budget is refused even when a later write in the commit would shrink it: each write is
   * charged when it is staged. */
  {
    sf6_write_t w[2] = {{A, "a", NULL, 7185U}, {A, "a", NULL, 100U}};
    CHECK(sf6_commit(&c, ":commit", w, 2U, &rb) == 400U && fsc_has(rb, FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
  }
  /* A verify and a transform are charged as the document they leave. */
  {
    char body[8192];
    (void)snprintf(body, sizeof(body),
                   "{\"writes\":[{\"verify\":\"" FSC_NAME "/%s\"},{\"transform\":{\"document\":\"" FSC_NAME
                   "/%s\",\"fieldTransforms\":[{\"fieldPath\":\"n\",\"increment\":{\"integerValue\":\"1\"}}]}}]}",
                   A, A);
    CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 200U);
  }
  sf_close(&c);

  /* The emulator profile adds no refusal. */
  sf_open(&c, FEMU_PROFILE_EMULATOR);
  {
    sf6_write_t w[2] = {{sf6_sum_name(&a, "d0"), "a", NULL, 4310U}, {sf6_sum_name(&a, "d1"), "a", NULL, 4310U}};
    CHECK(sf6_commit(&c, ":commit", w, 2U, &rb) == 200U);
    CHECK(sf6_set(&c, sf6_sum_name(&a, "x"), "a", NULL, 20000U) == 200U);
  }
  sf_close(&c);
  femu_arena_destroy(&a);
}

/* a_write_stream_delete_is_refused_from_the_rest_delete_minimum, delete_transactions_refuse_from_each_route...: a
 * 1,000-byte name, the smallest refused size per route (REST DELETE and BatchWrite 12,113, Commit 12,112). */
static FEMU_TEST_NOINLINE void test_strict_firestore_6_delete_routes(void) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 65536U));
  char *n0 = sf6_root_name(&a, "a", 998U, 1U);
  char *n1 = sf6_root_name(&a, "b", 998U, 1U);
  static const char *const kRoutes[] = {"rest", ":batchWrite", ":commit"};
  static const size_t kMinimum[] = {12113U, 12113U, 12112U};
  for (size_t r = 0U; r < 3U; r++) {
    for (int strict = 0; strict <= 1; strict++) {
      sf_ctx_t c;
      sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
      CHECK(sf6_set(&c, n0, "a", NULL, kMinimum[r] - 1U) == 200U);
      CHECK(sf6_set(&c, n1, "a", NULL, kMinimum[r]) == 200U);
      femu_slice_t rb;
      for (int k = 0; k <= 1; k++) {
        const char *name = k == 0 ? n0 : n1;
        bool refused = strict && k == 1;
        if (r == 0U) {
          uint16_t st = sf6_rest_delete(&c, name, &rb);
          CHECK(st == (refused ? 400U : 200U));
        } else {
          sf6_write_t w = {name, NULL, NULL, 0U};
          uint16_t st = sf6_commit(&c, kRoutes[r], &w, 1U, &rb);
          CHECK(st == ((refused && r == 2U) ? 400U : 200U));
          if (r == 1U) CHECK(fsc_has(rb, "\"code\": 3") == refused || fsc_has(rb, "\"code\":3") == refused);
        }
        if (refused) CHECK(fsc_has(rb, FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
        CHECK(sf6_exists(&c, name) == refused);
      }
      /* A precondition that fails is answered before the charge (the delete is not applied either way). */
      if (strict) {
        char body[2200];
        (void)snprintf(body, sizeof(body),
                       "{\"writes\":[{\"delete\":\"" FSC_NAME "/%s\",\"currentDocument\":{\"exists\":false}}]}", n1);
        CHECK(fsc_req(&c.svc, &c.arena, c.now, "POST", FSC_DOCS ":commit", "", "owner", body, &rb) == 409U);
        CHECK(!fsc_has(rb, FEMU_FS_TRANSACTION_TOO_BIG_TEXT));
        /* Deleting what does not exist is never charged. */
        CHECK(sf6_rest_delete(&c, n0, &rb) == 200U);
      }
      sf_close(&c);
    }
  }
  femu_arena_destroy(&a);
}

/* Every row of the pairwise table `verification/pict/firestore-index-charge.tsv`: a prepared document written or
 * deleted through one surface is refused with production's text under strict only, and a refused change leaves the
 * store as it was. */
static int sf6_pick(const char *value, const char *const *names, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(value, names[i]) == 0) return (int)i;
  }
  CHECK(false);
  return 0;
}

enum { SF6_COMMIT, SF6_BATCH_WRITE, SF6_PATCH, SF6_CREATE, SF6_REST_DELETE };
enum { SF6_FITS, SF6_ENTRY, SF6_ENTRIES, SF6_BUDGET, SF6_NAME, SF6_SUM, SF6_DEL_MIN, SF6_DEL_BELOW };

/* Sets `w` (one write) through `surface`; the status, with the body in `rb`. */
static uint16_t sf6_write_through(sf_ctx_t *c, int surface, const sf6_write_t *w, femu_slice_t *rb) {
  if (surface == SF6_COMMIT || surface == SF6_BATCH_WRITE) {
    return sf6_commit(c, surface == SF6_COMMIT ? ":commit" : ":batchWrite", w, 1U, rb);
  }
  sf6_buf_t body = {NULL, 0U, 0U};
  sf6_put(&body, "{\"fields\":{\"");
  sf6_put(&body, w->field);
  sf6_put(&body, "\":");
  if (w->value != NULL) {
    sf6_put(&body, w->value);
  } else {
    sf6_put_ints(&body, w->ints);
  }
  sf6_put(&body, "}}");
  sf6_buf_t path = {NULL, 0U, 0U};
  sf6_put(&path, FSC_DOCS "/");
  sf6_put(&path, w->relative);
  char query[2000] = "";
  if (surface == SF6_CREATE) {
    char *slash = strrchr(path.p, '/');
    (void)snprintf(query, sizeof(query), "documentId=%s", slash + 1);
    *slash = '\0';
  }
  uint16_t st = fsc_req(&c->svc, &c->arena, c->now, surface == SF6_CREATE ? "POST" : "PATCH", path.p, query, "owner",
                        body.p, rb);
  free(path.p);
  free(body.p);
  return st;
}

static FEMU_TEST_NOINLINE void test_strict_firestore_6_index_charge_pict(void) {
  static const char *const kProfiles[] = {"strict", "emulator"};
  static const char *const kSurfaces[] = {"commit", "batch_write", "patch", "create", "rest_delete"};
  static const char *const kCharges[] = {"fits",     "entry_too_large", "too_many_entries", "create_budget",
                                         "name_guard", "commit_sum",    "delete_minimum",   "delete_below"};
  FILE *fp = fopen("verification/pict/firestore-index-charge.tsv", "r");
  CHECK(fp != NULL);
  if (fp == NULL) return;
  femu_arena_t names;
  CHECK(femu_arena_init(&names, 65536U));
  char string_json[1600];
  {
    size_t w = (size_t)snprintf(string_json, sizeof(string_json), "{\"stringValue\":\"");
    memset(string_json + w, 'x', 1500U);
    (void)snprintf(string_json + w + 1500U, sizeof(string_json) - w - 1500U, "\"}");
  }
  char line[256];
  char *cols[4];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  size_t rows = 0U, refusals = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (line[0] == '\n' || line[0] == '\0') continue;
    CHECK(split_tsv_cols(line, cols, 4U) == 3U);
    bool strict = sf6_pick(cols[0], kProfiles, 2U) == 0;
    int surface = sf6_pick(cols[1], kSurfaces, 5U);
    int charge = sf6_pick(cols[2], kCharges, 8U);
    rows++;
    sf_ctx_t c;
    sf_open(&c, strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    femu_slice_t rb;
    uint16_t st = 0U;
    const char *text = NULL;
    const char *watched = NULL; /* the document whose presence tells the outcome */
    bool deletes = charge == SF6_DEL_MIN || charge == SF6_DEL_BELOW;
    bool refused = false;
    if (deletes) {
      /* REST DELETE and BatchWrite refuse from 12,113 under a 1,000-byte name, Commit from 12,112. */
      size_t minimum = surface == SF6_COMMIT ? 12112U : 12113U;
      watched = sf6_root_name(&names, "del", 998U, 1U);
      CHECK(sf6_set(&c, watched, "a", NULL, charge == SF6_DEL_MIN ? minimum : minimum - 1U) == 200U);
      refused = strict && charge == SF6_DEL_MIN;
      text = FEMU_FS_TRANSACTION_TOO_BIG_TEXT;
      if (surface == SF6_REST_DELETE) {
        st = sf6_rest_delete(&c, watched, &rb);
      } else {
        sf6_write_t w = {watched, NULL, NULL, 0U};
        st = sf6_commit(&c, surface == SF6_COMMIT ? ":commit" : ":batchWrite", &w, 1U, &rb);
      }
    } else if (charge == SF6_SUM) {
      /* 0.60 + 0.60 of the budget: one commit is refused, a batch write applies each alone. */
      sf6_write_t w[2] = {{sf6_root_name(&names, "s0", 1400U, 599U), "a", NULL, 4310U},
                          {sf6_root_name(&names, "s1", 1400U, 599U), "a", NULL, 4310U}};
      watched = w[1].relative;
      refused = strict && surface == SF6_COMMIT;
      text = FEMU_FS_TRANSACTION_TOO_BIG_TEXT;
      st = sf6_commit(&c, surface == SF6_COMMIT ? ":commit" : ":batchWrite", w, 2U, &rb);
    } else {
      sf6_write_t w = {"c/d", "a", NULL, 10U};
      switch (charge) {
        case SF6_ENTRY:
          w = (sf6_write_t){sf6_name_of(&names, 2642U), "s", string_json, 0U};
          text = FEMU_FS_ENTRY_TOO_LARGE_TEXT;
          break;
        case SF6_ENTRIES:
          w = (sf6_write_t){"ie/arr", "a", NULL, 20000U};
          text = "too many index entries for entity /ie/arr";
          break;
        case SF6_BUDGET:
          w = (sf6_write_t){sf6_root_name(&names, "", 1400U, 599U), "a", NULL, 7185U};
          text = FEMU_FS_TRANSACTION_TOO_BIG_TEXT;
          break;
        case SF6_NAME:
          w = (sf6_write_t){sf6_name_of(&names, 4628U), "v", "{\"integerValue\":\"1\"}", 0U};
          text = FEMU_FS_ENTRY_TOO_LARGE_TEXT;
          break;
        default:
          break;
      }
      watched = w.relative;
      refused = strict && charge != SF6_FITS;
      st = sf6_write_through(&c, surface, &w, &rb);
    }
    if (refused) refusals++;
    if (!refused) {
      CHECK(st == 200U);
      if (surface == SF6_BATCH_WRITE) CHECK(!fsc_has(rb, "\"code\": 3") && !fsc_has(rb, "\"code\":3"));
    } else if (surface == SF6_BATCH_WRITE) {
      CHECK(st == 200U && (fsc_has(rb, "\"code\": 3") || fsc_has(rb, "\"code\":3")) && fsc_has(rb, text));
    } else {
      CHECK(st == 400U && fsc_has(rb, "INVALID_ARGUMENT") && fsc_has(rb, text));
    }
    /* A refused delete keeps the document; a refused write leaves none. */
    CHECK(sf6_exists(&c, watched) == (deletes ? refused : !refused));
    sf_close(&c);
  }
  (void)fclose(fp);
  femu_arena_destroy(&names);
  CHECK(rows == 29U && refusals > 0U);
}
