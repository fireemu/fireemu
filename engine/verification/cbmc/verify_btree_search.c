#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 1U
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 4U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/store/femu_cow_btree.c"

uint8_t nondet_u8(void);
bool nondet_bool(void);

/* The node search against a plain scan of a sorted array. The keys share `BTREE_SHARED` fixed bytes (0, 8, 9 or 64,
 * one harness each) followed by up to two symbolic ones, so the prefix array, the tail word, and the byte comparison
 * all decide some of the paths. The target may also stop inside the shared bytes or leave them. */
#define TAIL_MAX 2U
#define KEY_MAX (64U + TAIL_MAX)
#define KEYS 2U

/* Separate objects: CBMC tells their bytes apart without reasoning about offsets into one large struct. */
typedef struct {
  femu_btree_kv_t *kv[KEYS];
  uint8_t *bytes[KEYS];
  femu_btree_node_t *node;
  uint8_t *target;
  uint32_t target_len;
} search_case_t;

static int plain_cmp(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len, uint32_t from) {
  for (uint32_t i = from; i < from + TAIL_MAX; i++) {
    if (i >= a_len || i >= b_len) return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a_len == b_len ? 0 : (a_len < b_len ? -1 : 1);
}

static search_case_t build_case(uint32_t shared, bool leaf) {
  static femu_btree_kv_t kv0, kv1;
  static uint8_t bytes0[KEY_MAX], bytes1[KEY_MAX], target[KEY_MAX];
  static femu_btree_node_t node;
  search_case_t c = {.kv = {&kv0, &kv1}, .bytes = {bytes0, bytes1}, .node = &node, .target = target};
  for (uint32_t k = 0U; k < KEYS; k++) {
    for (uint32_t i = 0U; i < shared; i++) c.bytes[k][i] = 'p';
    uint8_t tail = nondet_u8();
    __CPROVER_assume(tail <= TAIL_MAX);
    for (uint32_t i = 0U; i < TAIL_MAX; i++) c.bytes[k][shared + i] = nondet_u8();
    femu_ref_init(&c.kv[k]->refs, 1U);
    c.kv[k]->key_len = shared + tail;
    c.kv[k]->bytes = c.bytes[k];
    c.kv[k]->key_prefix_be = femu_btree_key_prefix_be64(c.bytes[k], shared + tail);
    node.keys[k] = c.kv[k];
  }
  __CPROVER_assume(plain_cmp(bytes0, kv0.key_len, bytes1, kv1.key_len, shared) < 0);
  femu_ref_init(&node.refs, 1U);
  node.count = KEYS;
  node.is_leaf = leaf ? 1U : 0U;
  node.height = leaf ? 1U : 2U;
  node_measure_prefix(&node);
  assert(node.prefix_len >= shared && node.prefix_len <= kv0.key_len);
  return c;
}

/* A target with the shared bytes: `known` is anything from none of them to all of them. */
static void check_search(uint32_t shared) {
  search_case_t c = build_case(shared, nondet_bool());
  for (uint32_t i = 0U; i < shared; i++) c.target[i] = 'p';
  uint8_t tail = nondet_u8();
  __CPROVER_assume(tail <= TAIL_MAX);
  for (uint32_t i = 0U; i < TAIL_MAX; i++) c.target[shared + i] = nondet_u8();
  c.target_len = shared + tail;

  uint32_t before = 0U;
  bool there = false;
  for (uint32_t k = 0U; k < KEYS; k++) {
    int order = plain_cmp(c.bytes[k], c.kv[k]->key_len, c.target, c.target_len, shared);
    if (order < 0) before++;
    if (order == 0) there = true;
  }
  uint32_t known = nondet_bool() ? shared : 0U;
  uint32_t given = known;
  node_hit_t hit = node_search(c.node, femu_slice_from_bytes(c.target, c.target_len), &known);
  assert(hit.slot == before && hit.exact == there);
  assert(hit.child == before + (there ? 1U : 0U));
  assert(hit.shared <= c.node->prefix_len);
  assert(known == given || (hit.child > 0U && hit.child < KEYS && known == c.node->prefix_len));
}

void proof_btree_node_search_0(void) { check_search(0U); }
void proof_btree_node_search_8(void) { check_search(8U); }
void proof_btree_node_search_9(void) { check_search(9U); }
void proof_btree_node_search_64(void) { check_search(64U); }

/* A target that stops inside the shared bytes or leaves them lies on one side of the whole node. */
void proof_btree_node_search_outside(void) {
  const uint32_t shared = 9U;
  search_case_t c = build_case(shared, true);
  for (uint32_t i = 0U; i < shared + TAIL_MAX; i++) c.target[i] = 'p';
  uint8_t at = nondet_u8();
  __CPROVER_assume(at < shared);
  bool ends = nondet_bool();
  uint8_t byte = nondet_u8();
  __CPROVER_assume(byte != 'p');
  c.target[at] = byte;
  c.target_len = ends ? at : shared + 1U;
  uint32_t known = 0U;
  node_hit_t hit = node_search(c.node, femu_slice_from_bytes(c.target, c.target_len), &known);
  assert(!hit.exact && known == 0U);
  assert(hit.shared == at);
  assert(hit.slot == (ends || byte < 'p' ? 0U : KEYS) && hit.child == hit.slot);
}
