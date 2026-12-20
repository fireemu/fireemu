#ifndef FEMU_KEY_INDEX_H
#define FEMU_KEY_INDEX_H
/* Hash indexes that keep lookups by key from walking every earlier entry (n entries would otherwise take n^2 steps):
 * the TOML parser's (table, key) index and the CEL compiler's function and string-constant indexes. The hash, the
 * slot and the growth decisions are proved with C-with-PAL (scripts/verify-pal.sh); the slots are in the callers. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The most slots an index takes; past it the caller walks its entries instead. */
#define FEMU_KEY_INDEX_MAX_SLOTS 1099511627776ULL
#define FEMU_KEY_INDEX_MIN_SLOTS 16ULL

/* `fnv s i e h`: FNV-1a over `s[i..e)` from the running hash `h`. */
_include_pulse(KeyIndex,
  module S = FStar.Seq
  module U64 = FStar.UInt64
  let rec fnv (s: S.seq FStar.UInt8.t) (i e: nat) (h: U64.t) : Tot U64.t (decreases (if i < e then e - i else 0)) =
    if i >= e || i >= S.length s then h
    else fnv s (i + 1) e (U64.mul_mod (U64.logxor h (FStar.Int.Cast.uint8_to_uint64 (S.index s i))) 1099511628211uL)
)

/* FNV-1a (64 bits) of `key[0..n)`, started from `seed`. */
static inline uint64_t femu_key_index_hash(uint64_t seed, _array const uint8_t *key, size_t n)
  _requires(n <= key._length)
  _ensures((_Bool)_inline_pulse($(return) == KeyIndex.fnv (reveal val_key) 0 (SizeT.v $(n)) $(seed)))
{
  uint64_t h = seed;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= key._length)
    _invariant((_Bool)_inline_pulse(KeyIndex.fnv (reveal val_key) 0 (SizeT.v $(n)) $(seed) ==
                                    KeyIndex.fnv (reveal val_key) (SizeT.v $(i)) (SizeT.v $(n)) $(h)))
  {
    h = (h ^ (uint64_t)key[i]) * 1099511628211ULL;
  }
  return h;
}

/* Room for one more entry among `count` in `cap` slots, kept at most half full: 0 it fits, 1 the index grows to
 * `*new_cap` (16 at first, then twice the slots), 2 the index would pass FEMU_KEY_INDEX_MAX_SLOTS and is given up. */
static inline uint32_t femu_key_index_room(uint64_t count, uint64_t cap, _out uint64_t *new_cap)
  _requires(cap <= FEMU_KEY_INDEX_MAX_SLOTS && 2 * count <= cap)
  _ensures(return == (2 * ((_specint)count + 1) <= cap ? 0 :
                      (cap == 0 ? 1 : (2 * (_specint)cap > FEMU_KEY_INDEX_MAX_SLOTS ? 2 : 1))))
  _ensures(return == 1 ==> *new_cap == (cap == 0 ? FEMU_KEY_INDEX_MIN_SLOTS : 2 * (_specint)cap))
  _ensures(return == 1 ==> 2 * ((_specint)count + 1) <= *new_cap && *new_cap <= FEMU_KEY_INDEX_MAX_SLOTS)
  _ensures(return != 1 ==> *new_cap == cap)
{
  *new_cap = cap;
  if (count + 1U <= cap / 2U) return 0U;
  if (cap == 0U) {
    *new_cap = FEMU_KEY_INDEX_MIN_SLOTS;
    return 1U;
  }
  if (cap > FEMU_KEY_INDEX_MAX_SLOTS / 2U) return 2U;
  *new_cap = cap + cap;
  return 1U;
}

/* The slot a probe for `hash` looks at after `step` steps among `cap` slots. */
static inline uint64_t femu_key_index_slot(uint64_t hash, uint64_t step, uint64_t cap)
  _requires(0 < cap && cap <= FEMU_KEY_INDEX_MAX_SLOTS && step < cap)
  _ensures(return < cap && return == ((_specint)hash % cap + step) % cap)
{
  uint64_t base = hash % cap;
  uint64_t at = base + step;
  return at >= cap ? at - cap : at;
}

#endif
