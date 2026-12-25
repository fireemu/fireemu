/* The harnesses of verify_cow_btree.c, whose keys are one byte, with the byte kernels of femu_btree_prefix.h replaced by
 * what their contracts say for such keys. CBMC does not see that the keys are short, so it would otherwise encode every
 * eight-byte load of the kernels at every node. proof_btree_short_key_kernels shows that the replacements are exact, and
 * PAL proves the kernels for keys of any length. The macros repeat those of verify_cow_btree.c; a difference is an error. */
#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 4U

#include "../../native/store/femu_btree_prefix.h"

static uint64_t short_key_word(const uint8_t *key, size_t len, size_t off) {
  __CPROVER_assert(len <= 1U && off <= len, "the key is short and holds the offset");
  return off < len ? (uint64_t)key[0] << 56 : 0ULL;
}

static size_t short_common_prefix_len(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  __CPROVER_assert(a_len <= 1U && b_len <= 1U, "the keys are short");
  return a_len != 0U && b_len != 0U && a[0] == b[0] ? 1U : 0U;
}

static bool short_tail_matches(const uint8_t *target, size_t target_len, size_t known, size_t shared, uint64_t tail) {
  (void)target;
  (void)tail;
  __CPROVER_assert(target_len <= 1U && known <= shared && shared <= 1U, "the keys are short");
  return false;
}

/* The replacements equal the kernels on every short key. */
void proof_btree_short_key_kernels(void) {
  uint8_t a[1], b[1];
  size_t a_len, b_len, off, known, shared;
  uint64_t tail;
  __CPROVER_assume(a_len <= 1U && b_len <= 1U && off <= a_len && known <= shared && shared <= 1U);
  __CPROVER_assert(short_key_word(a, a_len, off) == femu_btree_key_word(a, a_len, off), "word");
  __CPROVER_assert(short_common_prefix_len(a, a_len, b, b_len) == femu_btree_common_prefix_len(a, a_len, b, b_len),
                   "common prefix");
  __CPROVER_assert(short_tail_matches(a, a_len, known, shared, tail) ==
                       femu_btree_tail_matches(a, a_len, known, shared, tail),
                   "tail");
}

#define femu_btree_key_word short_key_word
#define femu_btree_common_prefix_len short_common_prefix_len
#define femu_btree_tail_matches short_tail_matches

#include "verify_cow_btree.c"
