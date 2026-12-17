#ifndef FEMU_SVC_DECIMAL_H
#define FEMU_SVC_DECIMAL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The number that the bytes from `lo` to `hi` spell as decimal digits, and the fact that a longer run of digits spells
 * no smaller number. The contracts below name it through FEMU_SVC_DECIMAL. */
_include_pulse(FemuSvcDecimal,
  let digit (c: FStar.UInt8.t) : prop = 48 <= FStar.UInt8.v c /\ FStar.UInt8.v c <= 57

  let rec value (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat) : Tot int (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else value s lo (hi - 1) * 10 + (FStar.UInt8.v (Seq.index s (hi - 1)) - 48)

  let value_step (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat)
    : Lemma (requires lo <= k /\ k < Seq.length s)
            (ensures value s lo (k + 1) == value s lo k * 10 + (FStar.UInt8.v (Seq.index s k) - 48)) = ()

  let rec value_nonnegative (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat)
    : Lemma (requires hi <= Seq.length s /\ (forall (j: nat). lo <= j /\ j < hi ==> digit (Seq.index s j)))
            (ensures value s lo hi >= 0) (decreases hi) =
    if hi <= lo then () else value_nonnegative s lo (hi - 1)

  let rec value_grows (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat) (hi: nat)
    : Lemma (requires lo <= k /\ k <= hi /\ hi <= Seq.length s /\ (forall (j: nat). lo <= j /\ j < hi ==> digit (Seq.index s j)))
            (ensures value s lo hi >= value s lo k) (decreases hi - k) =
    if k = hi then () else (value_nonnegative s lo (hi - 1); value_grows s lo k (hi - 1))

  let value_grows_over_digits (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat) (hi: nat)
    : Lemma (requires lo <= k /\ k <= hi /\ hi <= Seq.length s /\ SizeT.fits hi)
            (ensures (forall (j: SizeT.t). lo <= SizeT.v j /\ SizeT.v j < hi ==> digit (Seq.index s (SizeT.v j))) ==>
                     value s lo hi >= value s lo k) =
    let all_digits () : Lemma (requires forall (j: SizeT.t). lo <= SizeT.v j /\ SizeT.v j < hi ==> digit (Seq.index s (SizeT.v j)))
                              (ensures value s lo hi >= value s lo k) =
      let step (j: nat) : Lemma (lo <= j /\ j < hi ==> digit (Seq.index s j)) =
        if lo <= j && j < hi then (SizeT.fits_lte j hi; let at = SizeT.uint_to_t j in ignore at) else ()
      in
      FStar.Classical.forall_intro step;
      value_grows s lo k hi
    in
    FStar.Classical.move_requires all_digits ()
)

/* The value of the digits of the array `s` from `lo` to `hi`. The macro names the array's contents as PAL emits them
 * (`val_<parameter>`), so `s` must be a parameter of the function whose contract uses it. */
#define FEMU_SVC_DECIMAL(s, lo, hi) \
  ((_specint)_inline_pulse(FemuSvcDecimal.value (reveal val_##s) $((_specint)(lo)) $((_specint)(hi))))
#define FEMU_SVC_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* The digits from `lo` to `hi` read as a number of at most `limit`: false for no digit, any other byte, or a larger
 * number. `*value` is the number when the answer is true, and 0 otherwise. */
static inline bool femu_svc_decimal_bounded(_array const uint8_t *s, size_t lo, size_t hi, uint64_t limit,
                                        _out uint64_t *value)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == (lo < hi && _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&
                      FEMU_SVC_DECIMAL(s, lo, hi) <= (_specint)limit))
  _ensures((_specint)*value == (return ? FEMU_SVC_DECIMAL(s, lo, hi) : 0))
{
  *value = 0U;
  if (lo == hi) return false;
  uint64_t number = 0U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && *value == 0U)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_SVC_DIGIT(s[j])))
    _invariant((_specint)number == FEMU_SVC_DECIMAL(s, lo, i) && number <= limit)
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (c < 48U || c > 57U) return false;
    uint64_t digit = (uint64_t)c - 48U;
    if (digit > limit || number > (limit - digit) / 10U) {
      _ghost_stmt(FemuSvcDecimal.value_grows_over_digits (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i) + 1) (SizeT.v $(hi)));
      return false;
    }
    _ghost_stmt(FemuSvcDecimal.value_step (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i)));
    number = number * 10U + digit;
    i++;
  }
  *value = number;
  return true;
}

/* Rust's `i64::from_str` on the bytes from `lo` to `hi`: an optional sign, then decimal digits, within range. */
static inline bool femu_svc_decimal_i64(_array const uint8_t *s, size_t lo, size_t hi, _out int64_t *value)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == ((lo < hi && (s[lo] == 43 || s[lo] == 45) && lo + 1 < hi &&
                       _forall(size_t j, (lo + 1 <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&
                       FEMU_SVC_DECIMAL(s, lo + 1, hi) <= 9223372036854775807 + (s[lo] == 45 ? 1 : 0)) ||
                      (lo < hi && s[lo] != 43 && s[lo] != 45 &&
                       _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&
                       FEMU_SVC_DECIMAL(s, lo, hi) <= 9223372036854775807)))
  _ensures(!return ==> *value == 0)
  _ensures((return && s[lo] == 45) ==> (_specint)*value == 0 - FEMU_SVC_DECIMAL(s, lo + 1, hi))
  _ensures((return && s[lo] != 45) ==> (_specint)*value ==
           ((s[lo] == 43) ? FEMU_SVC_DECIMAL(s, lo + 1, hi) : FEMU_SVC_DECIMAL(s, lo, hi)))
{
  *value = 0;
  size_t first = lo;
  bool negative = false;
  if (lo < hi && (s[lo] == 43U || s[lo] == 45U)) {
    negative = s[lo] == 45U;
    first = lo + 1U;
  }
  uint64_t limit = negative ? 9223372036854775808ULL : 9223372036854775807ULL;
  uint64_t magnitude = 0U;
  if (!femu_svc_decimal_bounded(s, first, hi, limit, &magnitude)) return false;
  if (!negative) {
    *value = (int64_t)magnitude;
  } else if (magnitude == 9223372036854775808ULL) {
    *value = INT64_MIN;
  } else {
    *value = -(int64_t)magnitude;
  }
  return true;
}

#endif
