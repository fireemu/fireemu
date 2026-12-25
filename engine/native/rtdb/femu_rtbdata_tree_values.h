#ifndef FEMU_RTBDATA_TREE_VALUES_H
#define FEMU_RTBDATA_TREE_VALUES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The decimal digits of a key from `from` to `to`, as a function for the contract of array_index. */
_include_pulse(RtdbTreeDigits,
  module S = FStar.Seq
  let rec tree_value (s: S.seq FStar.UInt8.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length s then 0
    else tree_value s from (to - 1) * 10 + (FStar.UInt8.v (S.index s (to - 1)) - 48)
  let rec pow10 (n: nat) : pos = if n = 0 then 1 else 10 * pow10 (n - 1)
  let rec pow10_mono (a b: nat) : Lemma (requires a <= b) (ensures pow10 a <= pow10 b) (decreases b) =
    if a = b then () else pow10_mono a (b - 1)
  let pow10_18 () : Lemma (pow10 18 == 1000000000000000000) = assert_norm (pow10 18 == 1000000000000000000)
  let pow10_succ (n: nat) : Lemma (pow10 (n + 1) == pow10 n * 10) = ()
  let div_step (x: nat) (n: nat) : Lemma ((x / pow10 n) / 10 == x / pow10 (n + 1)) =
    pow10_succ n;
    FStar.Math.Lemmas.division_multiplication_lemma x (pow10 n) 10
  let below_20 (x: nat) (n: nat) : Lemma (requires x < 18446744073709551616 /\ n >= 1 /\ x / pow10 n > 0)
                                          (ensures n < 20 /\ pow10 n <= x) =
    assert_norm (pow10 20 == 100000000000000000000);
    if n >= 20 then (pow10_mono 20 n; FStar.Math.Lemmas.small_div x (pow10 n)) else ();
    if x < pow10 n then FStar.Math.Lemmas.small_div x (pow10 n) else ()
  let zero_div (x: nat) (n: nat) : Lemma (requires x / pow10 n == 0) (ensures x < pow10 n) =
    FStar.Math.Lemmas.euclidean_division_definition x (pow10 n)
  let digit (x: nat) (n: nat) (j: nat) : nat = if j < n then (x / pow10 (n - j - 1)) % 10 else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The number of decimal digits of `index`: the least n with index < 10^n (1 for 0). */
static inline size_t tree_index_digits(uint64_t index)
  _ensures(return >= 1 && return <= 20)
  _ensures((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_Bool)_inline_pulse(SizeT.v $(return) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(return) - 1) <= UInt64.v $(index)))
{
  size_t n = 1U;
  uint64_t rest = index / 10U;
  _ghost_stmt(RtdbTreeDigits.div_step (UInt64.v $(index)) 0);
  while (rest > 0U)
    _invariant(n >= 1 && n <= 20)
    _invariant((_Bool)_inline_pulse(UInt64.v $(rest) == UInt64.v $(index) / RtdbTreeDigits.pow10 (SizeT.v $(n))))
    _invariant(n == 1 || (_Bool)_inline_pulse(SizeT.v $(n) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(n) - 1) <= UInt64.v $(index)))
    _decreases(rest)
  {
    _ghost_stmt(RtdbTreeDigits.below_20 (UInt64.v $(index)) (SizeT.v $(n));
                RtdbTreeDigits.div_step (UInt64.v $(index)) (SizeT.v $(n)));
    rest = rest / 10U;
    n = n + 1U;
  }
  _ghost_stmt(RtdbTreeDigits.zero_div (UInt64.v $(index)) (SizeT.v $(n)));
  return n;
}

/* The decimal digits of `index` in `out` (at least 20 bytes), without leading zeros; the count. Digit j of an n-digit
 * index is (index / 10^(n-1-j)) % 10 (RtdbTreeDigits.digit). */
static inline size_t tree_index_key(uint64_t index, _array uint8_t *out)
  _requires(out._length >= 20)
  _ensures(out._length == _old(out._length))
  _ensures(return >= 1 && return <= 20)
  _ensures((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_Bool)_inline_pulse(SizeT.v $(return) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(return) - 1) <= UInt64.v $(index)))
  _ensures(_forall(size_t j, j < return ==>
                   (_specint)out[j] == 48 + (_specint)_inline_pulse(RtdbTreeDigits.digit (UInt64.v $(index)) (SizeT.v $(return)) (SizeT.v $(j)))))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t n = tree_index_digits(index);
  uint64_t rest = index;
  size_t i = n;
  while (i > 0U)
    _invariant(i <= n && n >= 1 && n <= 20 && out._length == _old(out._length))
    _invariant((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(n))))
    _invariant(n == 1 || (_Bool)_inline_pulse(SizeT.v $(n) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(n) - 1) <= UInt64.v $(index)))
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) <= SizeT.v $(n) &&
                                    UInt64.v $(rest) == UInt64.v $(index) / RtdbTreeDigits.pow10 (SizeT.v $(n) - SizeT.v $(i))))
    _invariant(_forall(size_t j, (j >= i && j < n) ==>
                       (_specint)out[j] == 48 + (_specint)_inline_pulse(RtdbTreeDigits.digit (UInt64.v $(index)) (SizeT.v $(n)) (SizeT.v $(j)))))
    _invariant(_forall(size_t j, ((j < i || j >= n) && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(i)
  {
    _ghost_stmt(RtdbTreeDigits.div_step (UInt64.v $(index)) (SizeT.v $(n) - SizeT.v $(i)));
    out[i - 1U] = (uint8_t)(48U + rest % 10U);
    rest = rest / 10U;
    i = i - 1U;
  }
  return n;
}

/* Which stored number a server value increments: 0 none, 1 the node's priority, 2 its leaf. `of_priority` when the
 * value is a priority; the rest describe the record found (`found` false when there is none). */
static inline uint32_t tree_existing_number(bool found, bool of_priority, bool prio_number, bool has_children, bool leaf_number)
  _ensures(return == (!found ? 0 : (of_priority ? (prio_number ? 1 : 0) : ((!has_children && leaf_number) ? 2 : 0))))
{
  if (!found) return 0U;
  if (of_priority) return prio_number ? 1U : 0U;
  return !has_children && leaf_number ? 2U : 0U;
}

#endif
