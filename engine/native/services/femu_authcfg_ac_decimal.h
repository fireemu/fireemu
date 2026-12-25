#ifndef FEMU_AUTHCFG_AC_DECIMAL_H
#define FEMU_AUTHCFG_AC_DECIMAL_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The quotient after discarding the least significant k decimal digits. */
_include_pulse(FemuAuthcfgDecimal,
  let rec trim (n: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then n else trim n (k - 1) / 10

  let step (n k: nat)
    : Lemma (trim n (k + 1) == trim n k / 10) = ()

  let five (n k: nat)
    : Lemma (trim n (k + 5) == trim n k / 100000) =
    step n k; step n (k + 1); step n (k + 2); step n (k + 3); step n (k + 4)

  let bound (n: nat)
    : Lemma (requires n < 18446744073709551616) (ensures trim n 20 == 0) =
    five n 0; five n 5; five n 10; five n 15
)

#define FEMU_AUTHCFG_AC_TRIM(v, k) \
  ((_specint)_inline_pulse(FemuAuthcfgDecimal.trim (UInt64.v $(v)) $((_specint)(k))))

/* Return the start of the minimal unsigned decimal spelling in dst[start..20). */
static inline size_t ac_put_u64(_array uint8_t *dst, uint64_t v)
  _requires(dst._length >= 20)
  _ensures(dst._length == _old(dst._length) && return < 20)
  _ensures(v == 0 ? (return == 19 && dst[19] == 48) : dst[return] != 48)
  _ensures(FEMU_AUTHCFG_AC_TRIM(v, return < 20 ? 20 - return : 0) == 0)
  _ensures(_forall(size_t k, (return <= k && k < 20) ==> dst[k] == 48 + FEMU_AUTHCFG_AC_TRIM(v, k < 20 ? 19 - k : 0) % 10))
  _ensures(_forall(size_t k, (k < return || (20 <= k && k < dst._length)) ==> dst[k] == _old(dst[k])))
{
  size_t start = 20U;
  uint64_t q = v;
  _ghost_stmt(FemuAuthcfgDecimal.bound (UInt64.v $(v)));
  while (start == 20U || q != 0U)
    _invariant(start <= 20 && 20 <= dst._length && dst._length == _old(dst._length))
    _invariant((_specint)q == FEMU_AUTHCFG_AC_TRIM(v, 20 - start))
    _invariant(FEMU_AUTHCFG_AC_TRIM(v, 20) == 0)
    _invariant(start == 20 ==> q == v)
    _invariant((v == 0 && start < 20) ==> (start == 19 && q == 0 && dst[19] == 48))
    _invariant((start < 20 && q == 0 && v != 0) ==> dst[start] != 48)
    _invariant(_forall(size_t k, (start <= k && k < 20) ==> dst[k] == 48 + FEMU_AUTHCFG_AC_TRIM(v, 19 - k) % 10))
    _invariant(_forall(size_t k, (k < start || (20 <= k && k < dst._length)) ==> dst[k] == _old(dst[k])))
    _decreases(start)
  {
    _ghost_stmt(FemuAuthcfgDecimal.step (UInt64.v $(v)) (20 - SizeT.v $(start)));
    start--;
    dst[start] = (uint8_t)(48U + q % 10U);
    q /= 10U;
  }
  return start;
}

#endif
