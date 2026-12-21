#ifndef FEMU_FS_SCALAR_H
#define FEMU_FS_SCALAR_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Scalar helpers of the Firestore services: the SplitMix64 generator (admin ids, pipeline sampling and `rand`), decimal
 * widths (WebChannel frame lengths), and a saturating raise of a byte budget (pipeline memory). */

_include_pulse(FemuFsScalar,
  (* SplitMix64 (Steele, Lea and Flood): the finalizer of a state that has already been advanced. *)
  let mix (z: FStar.UInt64.t) : FStar.UInt64.t =
    let z1 = FStar.UInt64.mul_mod (FStar.UInt64.logxor z (FStar.UInt64.shift_right z 30ul)) 13787848793156543929uL in
    let z2 = FStar.UInt64.mul_mod (FStar.UInt64.logxor z1 (FStar.UInt64.shift_right z1 27ul)) 10723151780598845931uL in
    FStar.UInt64.logxor z2 (FStar.UInt64.shift_right z2 31ul)

  let rec pow10 (k: int) : Tot pos (decreases (if k > 0 then k else 0)) = if k <= 0 then 1 else 10 * pow10 (k - 1)

  let rec pow10_mono (a b: int) : Lemma (requires a <= b) (ensures pow10 a <= pow10 b) (decreases (if b > 0 then b else 0)) =
    if b <= 0 || a = b then () else pow10_mono a (b - 1)

  (* One more digit: `rest` is `value` without its last `d - 1` digits. *)
  let digits_step (rest v: nat) (d: pos)
    : Lemma (requires rest >= 10 /\ v < 18446744073709551616 /\ rest * pow10 (d - 1) <= v /\ v < (rest + 1) * pow10 (d - 1))
            (ensures d < 20 /\ (rest / 10) * pow10 d <= v /\ v < (rest / 10 + 1) * pow10 d) =
    let p = pow10 (d - 1) in
    let q = rest / 10 in
    FStar.Math.Lemmas.lemma_div_mod rest 10;
    FStar.Math.Lemmas.lemma_mult_le_right p (10 * q) rest;
    FStar.Math.Lemmas.lemma_mult_le_right p (rest + 1) (10 * q + 10);
    FStar.Math.Lemmas.lemma_mult_le_right p 10 rest;
    assert_norm (pow10 20 == 100000000000000000000);
    if d >= 20 then pow10_mono 20 d else ()
)

#define FEMU_FS_SPLITMIX_GAMMA 11400714819323198485ULL

/* Advances `*state` by the golden gamma and returns the mixed value: the reference's `splitmix64`. */
static inline uint64_t femu_fs_splitmix64(uint64_t *state)
  _ensures((_specint)*state == ((_specint)_old(*state) + 11400714819323198485) % 18446744073709551616)
  _ensures((_specint)return == (_specint)_inline_pulse(FStar.UInt64.v (FemuFsScalar.mix $(*state))))
{
  uint64_t z = *state + FEMU_FS_SPLITMIX_GAMMA;
  *state = z;
  z = (z ^ (z >> 30)) * 13787848793156543929ULL;
  z = (z ^ (z >> 27)) * 10723151780598845931ULL;
  return z ^ (z >> 31);
}

/* The number of decimal digits of `value` (1 for 0). */
static inline size_t femu_fs_decimal_digits(uint64_t value)
  _ensures(return >= 1 && return <= 20)
  _ensures((_specint)value < (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(return) - 1)) <= (_specint)value)
{
  size_t digits = 1U;
  uint64_t rest = value;
  while (rest >= 10U)
    _invariant(digits >= 1 && digits <= 20 && rest <= value && (digits == 1 || rest >= 1))
    _invariant((_specint)rest * (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(digits) - 1)) <= (_specint)value)
    _invariant((_specint)value < ((_specint)rest + 1) * (_specint)_inline_pulse(FemuFsScalar.pow10 (SizeT.v $(digits) - 1)))
    _decreases(rest)
  {
    _ghost_stmt(FemuFsScalar.digits_step (UInt64.v $(rest)) (UInt64.v $(value)) (SizeT.v $(digits)));
    rest /= 10U;
    digits++;
  }
  return digits;
}

/* `limit` raised by `more`, at most `ceiling`. */
static inline size_t femu_fs_budget_raise(size_t limit, size_t more, size_t ceiling)
  _ensures((_specint)return == ((_specint)limit + (_specint)more > (_specint)ceiling ? (_specint)ceiling
                                                                                     : (_specint)limit + (_specint)more))
{
  return more > ceiling || limit > ceiling - more ? ceiling : limit + more;
}

#endif
