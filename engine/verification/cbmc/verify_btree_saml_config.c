/* The harness of verify_auth_saml_config.c with the byte kernels of femu_btree_prefix.h written as their contracts, one
 * read per byte. The kernels load eight bytes at a time and pick the load by the length, which CBMC encodes for every
 * case. proof_btree_saml_key_kernels shows that both agree on keys as long as those of the harness ("saml/saml.a").
 * The harness stores two rows, which fit one leaf, so it also asserts that no node splits and leaves out what would
 * follow. The macros repeat those of verify_auth_saml_config.c; a difference is an error. */
#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U
#define FEMU_BTREE_MAX_SNAP_NAME_LEN 4U

#include "../../native/store/femu_btree_prefix.h"
#include "../../native/store/femu_btree_slots.h"

#define SAML_KEY_MAX 11U

static uint64_t spec_key_word(const uint8_t *key, size_t len, size_t off) {
  __CPROVER_assert(len <= SAML_KEY_MAX && off <= len, "the key is short and holds the offset");
  uint64_t word = 0U;
  for (size_t i = 0U; i < 8U; i++) word = word << 8 | (i < len - off ? key[off + i] : 0U);
  return word;
}

static size_t spec_common_prefix_len(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  __CPROVER_assert(a_len <= SAML_KEY_MAX && b_len <= SAML_KEY_MAX, "the keys are short");
  size_t i = 0U;
  while (i < a_len && i < b_len && a[i] == b[i]) i++;
  return i;
}

static uint32_t unsplit_right_count(bool leaf, uint32_t total, uint32_t mid) {
  (void)leaf;
  __CPROVER_assert(false, "two rows never split a leaf");
  __CPROVER_assume(false);
  return total - mid;
}

/* The kernels equal their contracts on every key of the harness's length. */
void proof_btree_saml_key_kernels(void) {
  uint8_t a[SAML_KEY_MAX], b[SAML_KEY_MAX];
  size_t a_len, b_len, off;
  __CPROVER_assume(a_len <= SAML_KEY_MAX && b_len <= SAML_KEY_MAX && off <= a_len);
  __CPROVER_assert(spec_key_word(a, a_len, off) == femu_btree_key_word(a, a_len, off), "word");
  __CPROVER_assert(spec_common_prefix_len(a, a_len, b, b_len) == femu_btree_common_prefix_len(a, a_len, b, b_len),
                   "common prefix");
}

#define femu_btree_key_word spec_key_word
#define femu_btree_common_prefix_len spec_common_prefix_len
#define femu_btree_split_right_count unsplit_right_count

#include "verify_auth_saml_config.c"
