/* The B+tree against a sorted array, over keys that share a prefix of any length. */

#include "femu_btree_prefix.h"

#define BPM_KEYS 192U
#define BPM_KEY_MAX 96U

typedef struct {
  uint8_t key[BPM_KEY_MAX];
  size_t len;
  uint8_t val;
} bpm_entry_t;

typedef struct {
  bpm_entry_t items[BPM_KEYS];
  size_t count;
} bpm_model_t;

typedef struct {
  const bpm_model_t *model;
  size_t next;
  bool descending;
  size_t left; /* Visits before the visitor stops the scan; 0 = never */
} bpm_scan_t;

static uint32_t bpm_random(uint64_t *state) {
  *state ^= *state << 13U;
  *state ^= *state >> 7U;
  *state ^= *state << 17U;
  return (uint32_t)(*state >> 24U);
}

/* A plain comparison that owes nothing to the code under test. */
static int bpm_cmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  for (size_t i = 0U; i < a_len && i < b_len; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
}

static size_t bpm_lower(const bpm_model_t *m, const uint8_t *key, size_t len) {
  size_t i = 0U;
  while (i < m->count && bpm_cmp(m->items[i].key, m->items[i].len, key, len) < 0) i++;
  return i;
}

static bool bpm_holds(const bpm_model_t *m, size_t at, const uint8_t *key, size_t len) {
  return at < m->count && bpm_cmp(m->items[at].key, m->items[at].len, key, len) == 0;
}

/* Most keys carry the whole shared prefix; some stop inside it or leave it, which shortens what a node shares. */
static size_t bpm_key(uint64_t *rng, size_t shared, const uint8_t alphabet[4], size_t suffix_max, uint8_t out[BPM_KEY_MAX]) {
  memset(out, 'p', shared);
  size_t len = shared;
  uint32_t shape = bpm_random(rng) % 32U;
  if (shared > 0U && shape < 2U) {
    len = bpm_random(rng) % shared;
    if (shape == 0U) return len;
    out[len] = alphabet[bpm_random(rng) % 4U];
    len += 1U;
  }
  size_t suffix = bpm_random(rng) % (suffix_max + 1U);
  for (size_t i = 0U; i < suffix; i++) out[len++] = alphabet[bpm_random(rng) % 4U];
  return len;
}

static bool bpm_visit(femu_slice_t key, femu_slice_t val, void *ctx) {
  bpm_scan_t *scan = (bpm_scan_t *)ctx;
  const bpm_entry_t *want = &scan->model->items[scan->next];
  CHECK(bpm_cmp(key.ptr, key.len, want->key, want->len) == 0);
  CHECK(val.len == 1U && val.ptr[0] == want->val);
  scan->next = scan->descending ? scan->next - 1U : scan->next + 1U;
  if (scan->left > 0U && --scan->left == 0U) return false;
  return true;
}

static void bpm_check_scan(const femu_cow_btree_t *tree, const bpm_model_t *m, femu_range_bound_t start,
                           femu_range_bound_t end, bool descending, size_t offset, size_t limit, size_t stop_after) {
  size_t lo = 0U, hi = m->count;
  if (start.kind != FEMU_BOUND_UNBOUNDED) {
    lo = bpm_lower(m, start.key.ptr, start.key.len);
    if (start.kind == FEMU_BOUND_EXCLUDED && bpm_holds(m, lo, start.key.ptr, start.key.len)) lo++;
  }
  if (end.kind != FEMU_BOUND_UNBOUNDED) {
    hi = bpm_lower(m, end.key.ptr, end.key.len);
    if (end.kind == FEMU_BOUND_INCLUDED && bpm_holds(m, hi, end.key.ptr, end.key.len)) hi++;
  }
  size_t want = lo < hi ? hi - lo : 0U;
  want = want > offset ? want - offset : 0U;
  if (limit > 0U && want > limit) want = limit;
  if (stop_after > 0U && want > stop_after) want = stop_after;
  bpm_scan_t scan = {.model = m, .descending = descending, .left = stop_after,
                     .next = descending ? hi - 1U - offset : lo + offset};
  CHECK(femu_btree_range_scan(tree, start, end, descending, offset, limit, bpm_visit, &scan) == want);
  CHECK(scan.next == (descending ? hi - 1U - offset - want : lo + offset + want));
}

static void bpm_check_all(const femu_cow_btree_t *tree, const bpm_model_t *m) {
  femu_range_bound_t open_bound = {FEMU_BOUND_UNBOUNDED, {NULL, 0U}};
  CHECK(tree->entry_count == m->count);
  CHECK(femu_btree_debug_check_invariants(tree));
  bpm_check_scan(tree, m, open_bound, open_bound, false, 0U, 0U, 0U);
  for (size_t i = 0U; i < m->count; i++) {
    femu_slice_t got;
    CHECK(femu_btree_get(tree, femu_slice_from_bytes(m->items[i].key, m->items[i].len), &got));
    CHECK(got.len == 1U && got.ptr[0] == m->items[i].val);
  }
}

static void bpm_run(size_t shared, const uint8_t alphabet[4], size_t suffix_max, bool forked) {
  static bpm_model_t model, frozen;
  uint64_t rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)shared << 32U) ^ ((uint64_t)suffix_max << 8U) ^ alphabet[1];
  femu_cow_btree_t tree, view;
  femu_btree_init(&tree);
  femu_btree_init(&view);
  model.count = 0U;
  for (uint32_t step = 0U; step < 260U; step++) {
    uint8_t key[BPM_KEY_MAX], other[BPM_KEY_MAX];
    size_t len = bpm_key(&rng, shared, alphabet, suffix_max, key);
    femu_slice_t k = femu_slice_from_bytes(key, len);
    if (forked && step % 20U == 0U) {
      femu_btree_destroy(&view);
      femu_btree_fork_view(&tree, &view);
      frozen = model;
    }
    size_t at = bpm_lower(&model, key, len);
    bool there = bpm_holds(&model, at, key, len);
    femu_slice_t got;
    CHECK(femu_btree_get(&tree, k, &got) == there);
    /* Grow first, then shrink, so that leaves split, lend and merge under every key shape. */
    bool grow = bpm_random(&rng) % 100U < (step < 140U ? 85U : 25U);
    bool changed = false;
    if (grow && (there || model.count < BPM_KEYS)) {
      uint8_t val = (uint8_t)step;
      CHECK(femu_btree_upsert(&tree, k, femu_slice_from_bytes(&val, 1U), &changed) == FEMU_STORE_OK);
      CHECK(changed == (!there || model.items[at].val != val));
      if (!there) {
        memmove(&model.items[at + 1U], &model.items[at], (model.count - at) * sizeof(model.items[0]));
        memcpy(model.items[at].key, key, len);
        model.items[at].len = len;
        model.count++;
      }
      model.items[at].val = val;
    } else {
      if (!there && model.count > 0U && step % 4U != 0U) {
        at = bpm_random(&rng) % model.count;
        there = true;
        k = femu_slice_from_bytes(memcpy(key, model.items[at].key, model.items[at].len), model.items[at].len);
      }
      CHECK(femu_btree_remove(&tree, k, &changed) == FEMU_STORE_OK && changed == there);
      if (there) {
        memmove(&model.items[at], &model.items[at + 1U], (model.count - at - 1U) * sizeof(model.items[0]));
        model.count--;
      }
    }
    CHECK(femu_btree_debug_check_invariants(&tree) && tree.entry_count == model.count);
    if (step % 13U == 0U) {
      size_t other_len = bpm_key(&rng, shared, alphabet, suffix_max, other);
      for (uint32_t kinds = 0U; kinds < 18U; kinds++) {
        femu_range_bound_t start = {(femu_range_bound_kind_t)(kinds % 3U), k};
        femu_range_bound_t end = {(femu_range_bound_kind_t)(kinds / 3U % 3U), femu_slice_from_bytes(other, other_len)};
        uint32_t cut = bpm_random(&rng);
        bpm_check_scan(&tree, &model, start, end, kinds >= 9U, cut % 4U == 0U ? cut / 4U % 40U : 0U,
                       cut % 3U == 0U ? 1U + cut / 3U % 30U : 0U, cut % 5U == 0U ? 1U + cut / 5U % 5U : 0U);
      }
    }
    if (forked && step % 20U == 19U) bpm_check_all(&view, &frozen);
  }
  bpm_check_all(&tree, &model);
  femu_btree_destroy(&view);
  while (model.count > 0U) {
    bpm_entry_t *e = &model.items[model.count / 2U];
    bool removed = false;
    CHECK(femu_btree_remove(&tree, femu_slice_from_bytes(e->key, e->len), &removed) == FEMU_STORE_OK && removed);
    memmove(e, e + 1, (size_t)(&model.items[model.count] - (e + 1)) * sizeof(*e));
    model.count--;
    CHECK(femu_btree_debug_check_invariants(&tree));
  }
  CHECK(tree.root == NULL && tree.entry_count == 0U);
  femu_btree_destroy(&tree);
}

static FEMU_TEST_NOINLINE void test_btree_prefix_kernels(void) {
  static const uint8_t bytes[4] = {0U, 1U, 127U, 255U};
  uint64_t rng = 0xD1B54A32D192ED03ULL;
  for (uint32_t round = 0U; round < 20000U; round++) {
    uint8_t a[40], b[40];
    size_t a_len = bpm_random(&rng) % 33U, b_len = bpm_random(&rng) % 33U;
    size_t same = bpm_random(&rng) % 33U;
    for (size_t i = 0U; i < sizeof(a); i++) {
      a[i] = bytes[bpm_random(&rng) % 4U];
      b[i] = i < same ? a[i] : bytes[bpm_random(&rng) % 4U];
    }
    size_t shared = 0U;
    while (shared < a_len && shared < b_len && a[shared] == b[shared]) shared++;
    CHECK(femu_btree_common_prefix_len(a, a_len, b, b_len) == shared);
    int order = bpm_cmp(a, a_len, b, b_len);
    for (size_t off = 0U; off <= a_len; off++) {
      uint64_t want = 0U;
      for (size_t i = off; i < off + 8U; i++) want = want << 8U | (i < a_len ? a[i] : 0U);
      CHECK(femu_btree_key_prefix_at_be64(a, a_len, off) == want && femu_btree_key_word(a, a_len, off) == want);
      if (off == 0U) CHECK(femu_btree_key_prefix_be64(a, a_len) == want);
      if (off <= shared) CHECK(femu_btree_key_order(a, a_len, b, b_len, off) == order);
      if (off >= 8U && off <= a_len) {
        /* `a` is known to share `known` bytes with a key whose shared bytes end at `off` in the word `tail`. */
        uint64_t tail = femu_btree_key_word(a, a_len, off - 8U);
        CHECK(femu_btree_tail_matches(a, a_len, off - 8U, off, tail) && femu_btree_tail_matches(a, a_len, off, off, tail));
        CHECK(!femu_btree_tail_matches(a, a_len, off, off, tail ^ 1U));
        CHECK(off == 8U || !femu_btree_tail_matches(a, a_len, off - 9U, off, tail));
        CHECK(!femu_btree_tail_matches(a, off - 1U, off - 8U, off, tail));
      }
    }
    if (shared < b_len) CHECK(femu_btree_target_before(a, a_len, b, b_len, shared) == (order < 0));
  }
}

/* A key under an outer child shares with that child's keys only what it shared above the node, not what the separators
 * share. Here the first leaf holds only "aaaa/xxxx50.." and the last only "cccc/xxxx59..", and the separators share
 * "bbbb/xxxx5", so the missing keys "bbbb/xxxx50.." and "bbbb/xxxx59.." differ from their leaf only in bytes that a
 * search trusting the separators would skip. */
static FEMU_TEST_NOINLINE void test_btree_prefix_outer_children(void) {
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  char key[16];
  for (int i = 0; i < 33; i++) {
    if (i < 8) {
      snprintf(key, sizeof(key), "aaaa/xxxx50%02d", i);
    } else if (i < 25) {
      snprintf(key, sizeof(key), "bbbb/xxxx5%02d", i + 2);
    } else {
      snprintf(key, sizeof(key), "cccc/xxxx59%02d", i - 25);
    }
    CHECK(femu_btree_upsert(&tree, femu_slice_from_cstr(key), femu_slice_from_cstr(key), NULL) == FEMU_STORE_OK);
  }
  bool removed = false;
  CHECK(femu_btree_remove(&tree, femu_slice_from_cstr("bbbb/xxxx526"), &removed) == FEMU_STORE_OK && removed);
  /* A split and the merge that undoes it measure the last leaf again, now without the separator's key. */
  for (int i = 8; i < 17; i++) {
    snprintf(key, sizeof(key), "cccc/xxxx59%02d", i);
    CHECK(femu_btree_upsert(&tree, femu_slice_from_cstr(key), femu_slice_from_cstr(key), NULL) == FEMU_STORE_OK);
  }
  for (int i = 16; i > 14; i--) {
    snprintf(key, sizeof(key), "cccc/xxxx59%02d", i);
    CHECK(femu_btree_remove(&tree, femu_slice_from_cstr(key), &removed) == FEMU_STORE_OK && removed);
  }
  /* A borrow between the two middle leaves measures the root again, whose separators all start with "bbbb" now. */
  femu_slice_t extra = femu_slice_from_cstr("bbbb/xxxx519+");
  CHECK(femu_btree_upsert(&tree, extra, extra, NULL) == FEMU_STORE_OK);
  CHECK(femu_btree_remove(&tree, femu_slice_from_cstr("bbbb/xxxx510"), &removed) == FEMU_STORE_OK && removed);
  CHECK(femu_btree_debug_check_invariants(&tree));
  for (int i = 0; i < 8; i++) {
    femu_slice_t val;
    snprintf(key, sizeof(key), "bbbb/xxxx50%02d", i);
    CHECK(!femu_btree_get(&tree, femu_slice_from_cstr(key), &val));
    snprintf(key, sizeof(key), "bbbb/xxxx59%02d", i);
    CHECK(!femu_btree_get(&tree, femu_slice_from_cstr(key), &val));
    snprintf(key, sizeof(key), "aaaa/xxxx50%02d", i);
    CHECK(femu_btree_get(&tree, femu_slice_from_cstr(key), &val) && femu_slice_eq(val, femu_slice_from_cstr(key)));
    snprintf(key, sizeof(key), "cccc/xxxx59%02d", i);
    CHECK(femu_btree_get(&tree, femu_slice_from_cstr(key), &val) && femu_slice_eq(val, femu_slice_from_cstr(key)));
  }
  femu_btree_destroy(&tree);
}

static FEMU_TEST_NOINLINE void test_btree_prefix_model(void) {
  static const size_t shared[] = {0U, 1U, 7U, 8U, 9U, 15U, 16U, 31U, 58U, 64U};
  static const uint8_t alphabets[3][4] = {{0U, 1U, 0U, 2U}, {0U, 255U, 'p', 128U}, {'0', '1', '2', '3'}};
  static const size_t suffixes[] = {4U, 9U, 20U};
  size_t nodes = femu_btree_debug_live_nodes(), kvs = femu_btree_debug_live_kvs();
  for (size_t s = 0U; s < sizeof(shared) / sizeof(shared[0]); s++) {
    for (size_t a = 0U; a < 3U; a++) {
      for (size_t x = 0U; x < 3U; x++) {
        bpm_run(shared[s], alphabets[a], suffixes[x], false);
        bpm_run(shared[s], alphabets[a], suffixes[x], true);
      }
    }
  }
  CHECK(femu_btree_debug_live_nodes() == nodes && femu_btree_debug_live_kvs() == kvs);
}
