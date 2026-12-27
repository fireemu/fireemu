#ifndef FEMU_REF_RULES_H
#define FEMU_REF_RULES_H

/* Pure PAL-verified decisions for shared reference counts and cached subtree weights
 * (femu_ref.h, femu_cow_btree.c). Every function here is proved by scripts/verify-pal.sh. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Whether a decrement from `old_count` released the final owner. */
static inline bool femu_ref_is_last(size_t old_count)
  _requires(old_count >= 1U)
  _ensures(return == (old_count == 1U))
{
  return old_count == 1U;
}

/* Encodes a subtree weight for atomic single-word storage: 0 means uncached, so `UINT64_MAX` is
 * intentionally left uncached (returns 0) and any smaller sum is stored as `sum + 1`. */
static inline uint64_t femu_weight_encode(uint64_t sum)
  _ensures(sum == UINT64_MAX ==> return == 0U)
  _ensures(sum < UINT64_MAX ==> return == sum + 1U)
{
  if (sum == UINT64_MAX) return 0U;
  return sum + 1U;
}

/* Decodes a cached subtree weight. Returns false when uncached (`encoded == 0`), writing 0 to `*out_sum`. */
static inline bool femu_weight_decode(uint64_t encoded, _out uint64_t *out_sum)
  _ensures(return == (encoded != 0U))
  _ensures(return ==> *out_sum == encoded - 1U)
  _ensures(!return ==> *out_sum == 0U)
{
  if (encoded == 0U) {
    *out_sum = 0U;
    return false;
  }
  *out_sum = encoded - 1U;
  return true;
}

#endif
