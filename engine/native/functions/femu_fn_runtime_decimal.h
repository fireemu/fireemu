#ifndef FEMU_FN_RUNTIME_DECIMAL_H
#define FEMU_FN_RUNTIME_DECIMAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Removing the last k decimal digits is repeated division by ten. Every two-word magnitude fits in 39 digits. */
_include_pulse(FemuFnRtDecimal,
  let rec places (k: nat) : pos = if k = 0 then 1 else 10 * places (k - 1)

  let rec after_digits (x: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then x else after_digits (x / 10) (k - 1)

  let rec step (x k: nat)
    : Lemma (ensures after_digits x (k + 1) == after_digits x k / 10) (decreases k) =
    if k = 0 then () else step (x / 10) (k - 1)

  let rec bound (x k: nat)
    : Lemma (requires x < places k) (ensures after_digits x k == 0) (decreases k) =
    if k = 0 then () else bound (x / 10) (k - 1)

  let limit (x: nat)
    : Lemma (requires x < 340282366920938463463374607431768211456) (ensures after_digits x 39 == 0) =
    assert_norm (places 39 == 1000000000000000000000000000000000000000);
    bound x 39

  let quotient (x k: int) : nat = if x < 0 || k < 0 then 0 else after_digits x k
);

#define FEMU_FN_RT_U128(hi, lo) ((_specint)hi * 18446744073709551616 + (_specint)lo)
#define FEMU_FN_RT_QUOT(x, k) ((_specint)_inline_pulse(FemuFnRtDecimal.quotient $((_specint)(x)) $((_specint)(k))))
#define FEMU_FN_RT_DIGIT(x, k) (48 + FEMU_FN_RT_QUOT(x, k) % 10)

/* One long division in base 2^32. The remainder before bringing down a word is at most nine. */
static inline uint8_t femu_fn_rt_decimal_step(uint64_t hi, uint64_t lo, _out uint64_t *qhi, _out uint64_t *qlo)
  _ensures(FEMU_FN_RT_U128(*qhi, *qlo) == FEMU_FN_RT_U128(hi, lo) / 10)
  _ensures((_specint)return == 48 + FEMU_FN_RT_U128(hi, lo) % 10)
  _ensures(48 <= return && return <= 57)
{
  *qhi = hi / 10U;
  uint64_t upper = (hi % 10U) * 4294967296U + lo / 4294967296U;
  uint64_t lower = (upper % 10U) * 4294967296U + lo % 4294967296U;
  *qlo = (upper / 10U) * 4294967296U + lower / 10U;
  return (uint8_t)(48U + lower % 10U);
}

/* Store each digit in reverse order, then copy once. The sign is part of the returned length. */
static inline size_t rt_format_u128_decimal(uint64_t hi, uint64_t lo, bool negative, _array uint8_t *out)
  _requires(out._length >= 41)
  _ensures(out._length == _old(out._length))
  _ensures((negative ? 2 : 1) <= return && return <= (negative ? 40 : 39) && out[return] == 0)
  _ensures(negative ==> out[0] == 45)
  _ensures(FEMU_FN_RT_QUOT(FEMU_FN_RT_U128(hi, lo), (_specint)return - (negative ? 1 : 0)) == 0)
  _ensures(FEMU_FN_RT_U128(hi, lo) != 0 ==> out[negative ? 1 : 0] != 48)
  _ensures(_forall(size_t j, ((negative ? 1 : 0) <= j && j < return) ==>
                        (_specint)out[j] == FEMU_FN_RT_DIGIT(FEMU_FN_RT_U128(hi, lo), (_specint)return - (_specint)j - 1)))
{
  uint8_t digits[39] = {0};
  uint64_t a = hi, b = lo;
  size_t n = 0U;
  _ghost_stmt(FemuFnRtDecimal.limit (UInt64.v $(hi) * 18446744073709551616 + UInt64.v $(lo)));
  while (n == 0U || a != 0U || b != 0U)
    _invariant(n <= 39 && out._length == _old(out._length) && out._length >= 41)
    _invariant(FEMU_FN_RT_U128(a, b) == FEMU_FN_RT_QUOT(FEMU_FN_RT_U128(hi, lo), n))
    _invariant(FEMU_FN_RT_QUOT(FEMU_FN_RT_U128(hi, lo), 39) == 0)
    _invariant(_forall(size_t j, j < n ==> (_specint)digits[j] == FEMU_FN_RT_DIGIT(FEMU_FN_RT_U128(hi, lo), j)))
    _invariant(n > 0 && a == 0 && b == 0 && FEMU_FN_RT_U128(hi, lo) != 0 ==> digits[n - 1] != 48)
    _decreases(39 - n)
  {
    _ghost_stmt(FemuFnRtDecimal.step (UInt64.v $(hi) * 18446744073709551616 + UInt64.v $(lo)) (SizeT.v $(n)));
    uint64_t qa, qb;
    digits[n] = femu_fn_rt_decimal_step(a, b, &qa, &qb);
    a = qa;
    b = qb;
    n++;
  }
  size_t start = negative ? 1U : 0U;
  if (negative) out[0] = 45U;
  size_t end = start + n;
  size_t i = start;
  while (i < end)
    _invariant(out._length == _old(out._length) && out._length >= 41)
    _invariant(1 <= n && n <= 39 && start == (negative ? 1 : 0) && end == start + n && start <= i && i <= end)
    _invariant(negative ==> out[0] == 45)
    _invariant(FEMU_FN_RT_QUOT(FEMU_FN_RT_U128(hi, lo), n) == 0)
    _invariant(FEMU_FN_RT_U128(hi, lo) != 0 ==> digits[n - 1] != 48)
    _invariant(_forall(size_t j, j < n ==> (_specint)digits[j] == FEMU_FN_RT_DIGIT(FEMU_FN_RT_U128(hi, lo), j)))
    _invariant(i > start && FEMU_FN_RT_U128(hi, lo) != 0 ==> out[start] != 48)
    _invariant(_forall(size_t j, (start <= j && j < i) ==>
                       (_specint)out[j] == FEMU_FN_RT_DIGIT(FEMU_FN_RT_U128(hi, lo), (_specint)end - (_specint)j - 1)))
    _decreases(end - i)
  {
    out[i] = digits[end - i - 1U];
    i++;
  }
  out[end] = 0U;
  return end;
}

/* Negate the two words without signed overflow, including -2^127. */
static inline size_t rt_format_i128_decimal(int64_t hi, uint64_t lo, _array uint8_t *out)
  _requires(out._length >= 41)
  _ensures(out._length == _old(out._length))
  _ensures((hi < 0 ? 2 : 1) <= return && return <= (hi < 0 ? 40 : 39) && out[return] == 0)
  _ensures(hi < 0 ==> out[0] == 45)
  _ensures(FEMU_FN_RT_QUOT((hi < 0 ? -FEMU_FN_RT_U128(hi, lo) : FEMU_FN_RT_U128(hi, lo)), (_specint)return - (hi < 0 ? 1 : 0)) == 0)
  _ensures(FEMU_FN_RT_U128(hi, lo) != 0 ==> out[hi < 0 ? 1 : 0] != 48)
  _ensures(_forall(size_t j, ((hi < 0 ? 1 : 0) <= j && j < return) ==>
                   (_specint)out[j] == FEMU_FN_RT_DIGIT((hi < 0 ? -FEMU_FN_RT_U128(hi, lo) : FEMU_FN_RT_U128(hi, lo)),
                                                        (_specint)return - (_specint)j - 1)))
{
  if (hi >= 0) return rt_format_u128_decimal((uint64_t)hi, lo, false, out);
  uint64_t high = (uint64_t)(-(hi + 1));
  if (lo == 0U) return rt_format_u128_decimal(high + 1U, 0U, true, out);
  return rt_format_u128_decimal(high, UINT64_MAX - lo + 1U, true, out);
}

#endif
