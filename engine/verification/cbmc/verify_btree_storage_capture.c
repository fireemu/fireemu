/* The harnesses of verify_storage_default_capture.c. Their live tree is one leaf that strips no prefix, so no path may
 * measure or strip one. The replacements below assert exactly that, and CBMC then need not encode those kernels on the
 * paths of the B-tree that a single leaf cannot take. A path that did reach one would fail the harness. The macros repeat
 * those of verify_storage_default_capture.c; a difference is an error. */
#define FEMU_SCALAR_SCANS 1
#define FEMU_BTREE_MAX_KEYS 2U
#define FEMU_BTREE_MAX_HEIGHT 2U
#define FEMU_BTREE_MAX_SNAPSHOTS 2U

#include "../../native/store/femu_btree_prefix.h"

static uint64_t unstripped_key_word(const uint8_t *key, size_t len, size_t off) {
  __CPROVER_assert(off == 0U, "no key is read behind a stripped prefix");
  __CPROVER_assume(off == 0U);
  return femu_btree_key_prefix_be64(key, len);
}

static size_t unmeasured_common_prefix_len(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  (void)a;
  (void)a_len;
  (void)b;
  (void)b_len;
  __CPROVER_assert(false, "no node is measured again");
  __CPROVER_assume(false);
  return 0U;
}

static bool unstripped_tail_matches(const uint8_t *target, size_t target_len, size_t known, size_t shared,
                                    uint64_t tail) {
  (void)target;
  (void)target_len;
  (void)known;
  (void)shared;
  (void)tail;
  __CPROVER_assert(false, "no node has a prefix to match");
  __CPROVER_assume(false);
  return false;
}

#define femu_btree_key_word unstripped_key_word
#define femu_btree_common_prefix_len unmeasured_common_prefix_len
#define femu_btree_tail_matches unstripped_tail_matches

#include "verify_storage_default_capture.c"
