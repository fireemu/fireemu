#ifndef FEMU_STORAGE_VERSIONS_SCAN_H
#define FEMU_STORAGE_VERSIONS_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* The byte-level decisions of Storage's versions listing and `fields` mask (femu_storage_versions.c). */

/* The parenthesis depth before `i` of the bytes from `lo`: `(` opens, `)` closes one when one is open. */
_include_pulse(FemuStorageFields,
  let rec depth (s: Seq.seq FStar.UInt8.t) (lo: nat) (i: nat) : Tot nat (decreases i) =
    if i <= lo || i > Seq.length s then 0
    else
      let d = depth s lo (i - 1) in
      let c = FStar.UInt8.v (Seq.index s (i - 1)) in
      if c = 40 then d + 1 else if c = 41 then (if d > 0 then d - 1 else 0) else d

  let rec depth_bound (s: Seq.seq FStar.UInt8.t) (lo: nat) (i: nat)
    : Lemma (ensures depth s lo i <= (if i > lo then i - lo else 0)) (decreases i) =
    if i <= lo || i > Seq.length s then () else depth_bound s lo (i - 1)
)

#define FEMU_STORAGE_FIELDS_DEPTH(s, lo, i) \
  ((_specint)_inline_pulse(FemuStorageFields.depth (reveal val_##s) $((_specint)(lo)) $((_specint)(i))))
#define FEMU_STORAGE_VS_BLANK(c) (c == 32 || c == 9 || c == 10 || c == 13)

/* The depth after `c`, from `depth` (below `room`, so one more fits). */
static inline size_t femu_storage_fields_next_depth(size_t depth, size_t room, uint8_t c)
  _requires(depth < room)
  _ensures(return == (c == 40 ? depth + 1 : c == 41 ? (depth > 0 ? depth - 1 : 0) : depth))
{
  (void)room; /* only the contract reads it */
  if (c == 40U) return depth + 1U;
  if (c == 41U && depth > 0U) return depth - 1U;
  return depth;
}

/* The first comma from `lo` outside parentheses (`split_top_level`), or `hi`. */
static inline size_t femu_storage_fields_comma(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] == 44 && FEMU_STORAGE_FIELDS_DEPTH(s, lo, return) == 0))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> !(s[k] == 44 && FEMU_STORAGE_FIELDS_DEPTH(s, lo, k) == 0)))
{
  size_t depth = 0U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant((_specint)depth == FEMU_STORAGE_FIELDS_DEPTH(s, lo, i) && depth <= i - lo)
    _invariant(_forall(size_t k, (lo <= k && k < i) ==> !(s[k] == 44 && FEMU_STORAGE_FIELDS_DEPTH(s, lo, k) == 0)))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c == 44U && depth == 0U) return i;
    depth = femu_storage_fields_next_depth(depth, hi, c);
    i++;
  }
  return hi;
}

/* Past the spaces, tabs, line feeds and carriage returns that start the bytes from `lo` to `hi`. */
static inline size_t femu_storage_vs_blank_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_STORAGE_VS_BLANK(s[return]))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> FEMU_STORAGE_VS_BLANK(s[k])))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < i) ==> FEMU_STORAGE_VS_BLANK(s[k])))
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c != 32U && c != 9U && c != 10U && c != 13U) return i;
    i++;
  }
  return hi;
}

/* Where the spaces, tabs, line feeds and carriage returns that end the bytes from `lo` to `hi` begin. */
static inline size_t femu_storage_vs_blank_start(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return > lo ==> !FEMU_STORAGE_VS_BLANK(s[return - 1]))
  _ensures(_forall(size_t k, (return <= k && k < hi) ==> FEMU_STORAGE_VS_BLANK(s[k])))
{
  size_t i = hi;
  while (i > lo)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (i <= k && k < hi) ==> FEMU_STORAGE_VS_BLANK(s[k])))
    _decreases(i)
  {
    uint8_t c = s[i - 1U];
    if (c != 32U && c != 9U && c != 10U && c != 13U) return i;
    i--;
  }
  return lo;
}

/* A noncurrent-generation key of `bucket`: `ver/`, the bucket, `/`, at least one byte of name, a zero byte and twenty
 * decimal digits that fit 64 bits. `*generation` is their number (0 when the answer is false). */
static inline bool femu_storage_version_key_shape(_array const uint8_t *key, size_t len, _array const uint8_t *bucket,
                                                  size_t blen, _out uint64_t *generation)
  _requires(len <= key._length && blen <= bucket._length && blen <= len)
  _ensures(return == (len - blen >= 26 && key[0] == 118 && key[1] == 101 && key[2] == 114 && key[3] == 47 &&
                      _forall(size_t j, j < blen ==> key[4 + j] == bucket[j]) && key[4 + blen] == 47 &&
                      key[len - 21] == 0 && _forall(size_t j, (len - 20 <= j && j < len) ==> FEMU_SVC_DIGIT(key[j])) &&
                      FEMU_SVC_DECIMAL(key, len >= 20 ? len - 20 : 0, len) <= 18446744073709551615))
  _ensures((_specint)*generation == (return ? FEMU_SVC_DECIMAL(key, len >= 20 ? len - 20 : 0, len) : 0))
{
  *generation = 0U;
  if (len - blen < 26U) return false;
  if (key[0] != 118U || key[1] != 101U || key[2] != 114U || key[3] != 47U) return false;
  size_t i = 0U;
  while (i < blen)
    _invariant(i <= blen && blen <= len && len - blen >= 26 && len <= key._length && blen <= bucket._length)
    _invariant(*generation == 0)
    _invariant(_forall(size_t j, j < i ==> key[4 + j] == bucket[j]))
    _decreases(blen - i)
  {
    if (key[4U + i] != bucket[i]) return false;
    i++;
  }
  if (key[4U + blen] != 47U || key[len - 21U] != 0U) return false;
  return femu_svc_decimal_bounded(key, len - 20U, len, 18446744073709551615ULL, generation);
}

#endif
