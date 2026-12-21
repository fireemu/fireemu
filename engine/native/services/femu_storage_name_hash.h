#ifndef FEMU_STORAGE_NAME_HASH_H
#define FEMU_STORAGE_NAME_HASH_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A polynomial hash of a name modulo the prime 2^31 - 1, with a base chosen at random for each request, so that a
 * client cannot pick names that all land in one slot of a table (two different names of at most n bytes collide for
 * at most n of the 2^31 - 1 bases). Storage's `fields` mask uses it to find a name in constant time. */

#define FEMU_STORAGE_NAME_HASH_PRIME 2147483647U

_include_pulse(FemuStorageNameHash,
  let prime : nat = 2147483647

  let rec hash (b: nat) (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else (hash b s (i - 1) * b + FStar.UInt8.v (Seq.index s (i - 1)) + 1) % prime

  let hash_bound (b: nat) (s: Seq.seq FStar.UInt8.t) (i: nat) : Lemma (ensures hash b s i < prime) = ()
)

#define FEMU_STORAGE_NAME_HASH(b, s, i) \
  ((_specint)_inline_pulse(FemuStorageNameHash.hash $((_specint)(b)) (reveal val_##s) $((_specint)(i))))

/* The hash of the `len` bytes of `name` under `base`: below the prime, and the same for the same bytes and base. */
static inline uint64_t femu_storage_name_hash(uint64_t base, _array const uint8_t *name, size_t len)
  _requires(len <= name._length && base < 2147483647)
  _ensures(return < 2147483647)
  _ensures((_specint)return == FEMU_STORAGE_NAME_HASH(base, name, len))
{
  uint64_t h = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && h < 2147483647)
    _invariant((_specint)h == FEMU_STORAGE_NAME_HASH(base, name, i))
    _decreases(len - i)
  {
    h = (h * base + (uint64_t)name[i] + 1U) % FEMU_STORAGE_NAME_HASH_PRIME;
    i++;
  }
  return h;
}

#endif
