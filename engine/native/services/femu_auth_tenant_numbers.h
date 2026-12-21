#ifndef FEMU_AUTH_TENANT_NUMBERS_H
#define FEMU_AUTH_TENANT_NUMBERS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Dropping k low decimal digits. The wire format reserves 20 places, enough even for UINT64_MAX. */
_include_pulse(FemuTenantDecimal,
  let rec drop (v: int) (k: nat) : Tot int (decreases k) =
    if k = 0 then v else drop v (k - 1) / 10

  let step (v: int) (k: nat) : Lemma (drop v (k + 1) == drop v k / 10) = ()
)
#define FEMU_TN_DROP(v, k) ((_specint)_inline_pulse(FemuTenantDecimal.drop $((_specint)(v)) $((_specint)(k))))
#define FEMU_TN_DIGITS(v, dst, n) _forall(size_t k, k < n ==> dst[19 - k] == 48 + FEMU_TN_DROP(v, k) % 10)

/* The fallback ID uses the whole field. Sequence, incarnation and project numbers omit leading zeros, retaining the final zero for value zero. */
static inline size_t femu_tn_decimal(uint64_t value, bool padded, _array uint8_t *dst)
  _requires(dst._length >= 20)
  _ensures(dst._length == _old(dst._length) && FEMU_TN_DIGITS(value, dst, 20))
  _ensures(return <= 19 && (padded ==> return == 0))
  _ensures(_forall(size_t j, j < return ==> dst[j] == 48))
  _ensures(!padded && return < 19 ==> dst[return] != 48)
  _ensures(_forall(size_t j, (20 <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
{
  uint64_t left = value;
  size_t i = 0U;
  while (i < 20U)
    _invariant(i <= 20 && dst._length == _old(dst._length) && dst._length >= 20)
    _invariant((_specint)left == FEMU_TN_DROP(value, i) && FEMU_TN_DIGITS(value, dst, i))
    _invariant(_forall(size_t j, (20 <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(20 - i)
  {
    dst[19U - i] = (uint8_t)(48U + left % 10U);
    _ghost_stmt(FemuTenantDecimal.step (FStar.UInt64.v $(value)) (SizeT.v $(i)));
    left /= 10U;
    i++;
  }
  if (padded) return 0U;
  size_t start = 0U;
  while (start < 19U && dst[start] == 48U)
    _invariant(start <= 19 && dst._length == _old(dst._length) && dst._length >= 20)
    _invariant(FEMU_TN_DIGITS(value, dst, 20) && _forall(size_t j, j < start ==> dst[j] == 48))
    _invariant(_forall(size_t j, (20 <= j && j < dst._length) ==> dst[j] == _old(dst[j])))
    _decreases(19 - start)
  {
    start++;
  }
  return start;
}

/* The documented display-name suffix uses the least significant base-36 digit first, with letters before digits. */
#define FEMU_TN_SUFFIX_BYTE(q) (((q) % 36 < 26) ? 97 + (q) % 36 : 22 + (q) % 36)
static inline uint8_t femu_tn_suffix_digit(uint64_t quotient)
  _ensures(return == FEMU_TN_SUFFIX_BYTE(quotient))
  _ensures((return >= 97 && return <= 122) || (return >= 48 && return <= 57))
{
  uint8_t r = (uint8_t)(quotient % 36U);
  return r < 26U ? (uint8_t)(97U + r) : (uint8_t)(22U + r);
}

static inline size_t femu_tn_named_id(_array const uint8_t *name, size_t len, uint64_t word, _array uint8_t *dst)
  _requires(len <= name._length && len <= 20 && dst._length == 28)
  _ensures(return == len + 6 && return <= 26 && dst._length == 28)
  _ensures(_forall(size_t k, k < len ==> dst[k] == name[k]))
  _ensures(dst[len] == 45 && dst[len + 1] == FEMU_TN_SUFFIX_BYTE(word))
  _ensures(dst[len + 2] == FEMU_TN_SUFFIX_BYTE(word / 36) && dst[len + 3] == FEMU_TN_SUFFIX_BYTE(word / 1296))
  _ensures(dst[len + 4] == FEMU_TN_SUFFIX_BYTE(word / 46656) && dst[len + 5] == FEMU_TN_SUFFIX_BYTE(word / 1679616))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && len <= 20 && dst._length == 28)
    _invariant(_forall(size_t k, k < i ==> dst[k] == name[k]))
    _decreases(len - i)
  {
    dst[i] = name[i];
    i++;
  }
  dst[len] = 45U;
  dst[len + 1U] = femu_tn_suffix_digit(word);
  dst[len + 2U] = femu_tn_suffix_digit(word / 36U);
  dst[len + 3U] = femu_tn_suffix_digit(word / 1296U);
  dst[len + 4U] = femu_tn_suffix_digit(word / 46656U);
  dst[len + 5U] = femu_tn_suffix_digit(word / 1679616U);
  return len + 6U;
}

#endif
