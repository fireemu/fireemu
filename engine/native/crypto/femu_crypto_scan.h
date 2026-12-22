#ifndef FEMU_CRYPTO_SCAN_H
#define FEMU_CRYPTO_SCAN_H

/* Constant-time limb kernels of the RSA code, proved with PAL. They keep the branch-free shape of the
 * code they replace: every limb is read and written whatever the mask or the values are. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuCryptoCt,
  module U = FStar.UInt
  module U64 = FStar.UInt64
  (* Selecting with an all-ones mask keeps `x`; with a zero mask keeps `y`. PAL spells `~m` as `ones - m`. *)
  let select_mask (x y m: U64.t) : Lemma
    (requires U64.v m = 0 \/ U64.v m = 18446744073709551615)
    (ensures U64.v (U64.logor (U64.logand x m) (U64.logand y (U64.sub 18446744073709551615UL m))) =
             (if U64.v m = 0 then U64.v y else U64.v x))
    [SMTPat (U64.logor (U64.logand x m) (U64.logand y (U64.sub 18446744073709551615UL m)))] =
    if U64.v m = 0 then (
      U.logand_commutative #64 (U64.v x) 0;
      U.logand_lemma_1 #64 (U64.v x);
      U.logand_lemma_2 #64 (U64.v y);
      U.logor_commutative #64 0 (U64.v y);
      U.logor_lemma_1 #64 (U64.v y))
    else (
      U.logand_lemma_2 #64 (U64.v x);
      U.logand_commutative #64 (U64.v y) 0;
      U.logand_lemma_1 #64 (U64.v y);
      U.logor_lemma_1 #64 (U64.v x))
  (* The accumulated difference stays zero exactly while every pair seen so far is equal. *)
  let diff_step (d x y: U64.t) : Lemma
    (ensures (U64.v (U64.logor d (U64.logxor x y)) = 0 <==> (U64.v d = 0 /\ U64.v x = U64.v y)))
    [SMTPat (U64.logor d (U64.logxor x y))] =
    U.logor_ge #64 (U64.v d) (U64.v (U64.logxor x y));
    U.logor_commutative #64 (U64.v d) (U64.v (U64.logxor x y));
    U.logor_ge #64 (U64.v (U64.logxor x y)) (U64.v d);
    if U64.v x = U64.v y then (U.logxor_self #64 (U64.v x); U.logor_lemma_1 #64 (U64.v d))
    else U.logxor_neq_nonzero #64 (U64.v x) (U64.v y)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* dst = mask ? src : dst, limb by limb, for a mask of all ones or zero, without a branch on the mask. */
static void rsa_select_into(_array uint64_t *dst, _array const uint64_t *src, uint64_t mask, size_t k)
  _requires(dst._length >= k && src._length >= k)
  _requires(mask == 0 || mask == 18446744073709551615ULL)
  _ensures(_forall(size_t j, j < k ==> dst[j] == (mask == 0 ? _old(dst[j]) : src[j])))
  _ensures(_forall(size_t j, (j >= k && j < dst._length) ==> dst[j] == _old(dst[j])))
{
  for (size_t i = 0U; i < k; i++)
    _invariant(i <= k && dst._length >= k && src._length >= k)
    _invariant(_forall(size_t j, j < i ==> dst[j] == (mask == 0 ? _old(dst[j]) : src[j])))
    _invariant(_forall(size_t j, (j >= i && j < dst._length) ==> dst[j] == _old(dst[j])))
  {
    uint64_t taken = src[i];
    uint64_t kept = dst[i];
    _ghost_stmt(FemuCryptoCt.select_mask $(taken) $(kept) $(mask));
    dst[i] = (taken & mask) | (kept & ~mask);
  }
}

/* Whether the first `k` limbs of `a` and `b` are equal, reading every limb whatever they hold. */
static bool rsa_limbs_equal(_array const uint64_t *a, _array const uint64_t *b, size_t k)
  _requires(a._length >= k && b._length >= k)
  _ensures(return == _forall(size_t j, j < k ==> a[j] == b[j]))
{
  uint64_t diff = 0ULL;
  for (size_t i = 0U; i < k; i++)
    _invariant(i <= k && a._length >= k && b._length >= k)
    _invariant((diff == 0) == _forall(size_t j, j < i ==> a[j] == b[j]))
  {
    uint64_t x = a[i];
    uint64_t y = b[i];
    _ghost_stmt(FemuCryptoCt.diff_step $(diff) $(x) $(y));
    diff |= x ^ y;
  }
  return diff == 0ULL;
}

#endif
