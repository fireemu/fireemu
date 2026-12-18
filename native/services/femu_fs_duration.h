#ifndef FEMU_FS_DURATION_H
#define FEMU_FS_DURATION_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"
#include "femu_fs_scalar.h"

/* A protobuf JSON Duration as the admin API reads it: `[-]<seconds>[.<fraction>]s`, 1 to 12 digits of seconds and 1 to
 * 9 of fraction (nanoseconds, padded with zeros on the right). The sign applies to both parts. */

/* Digits from `lo` to `hi`. */
#define FEMU_FS_DURATION_DIGITS(s, lo, hi) _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j]))
/* Where the number starts: after a leading `-`. */
#define FEMU_FS_DURATION_START(s, len) (len > 0 && s[0] == 45 ? (_specint)1 : (_specint)0)
/* No fraction: the bytes before the final `s` are 1 to 12 digits. */
#define FEMU_FS_DURATION_WHOLE(s, len)                                                                         \
  ((_specint)len >= FEMU_FS_DURATION_START(s, len) + 2 && s[len - 1] == 115 &&                         \
   (_specint)len - 1 - FEMU_FS_DURATION_START(s, len) <= 12 &&                                              \
   _forall(size_t j, (FEMU_FS_DURATION_START(s, len) <= (_specint)j && j < len - 1) ==> FEMU_SVC_DIGIT(s[j])))
/* A fraction after the `.` at `d`. */
#define FEMU_FS_DURATION_SPLIT(s, len, d)                                                                      \
  (len >= 1 && s[len - 1] == 115 && FEMU_FS_DURATION_START(s, len) < (_specint)d && d + 1 < len - 1 && \
   (_specint)d - FEMU_FS_DURATION_START(s, len) <= 12 && (_specint)len - 2 - (_specint)d <= 9 && s[d] == 46 && \
   _forall(size_t j, (FEMU_FS_DURATION_START(s, len) <= (_specint)j && j < d) ==> FEMU_SVC_DIGIT(s[j])) &&       \
   FEMU_FS_DURATION_DIGITS(s, d + 1, len - 1))
_include_pulse(FemuFsDuration,
  let step_if (s: Seq.seq FStar.UInt8.t) (lo: nat) (k: nat)
    : Lemma (ensures (lo <= k /\ k < Seq.length s) ==>
                     FemuSvcDecimal.value s lo (k + 1) == FemuSvcDecimal.value s lo k * 10 + (FStar.UInt8.v (Seq.index s k) - 48)) =
    if lo <= k && k < Seq.length s then FemuSvcDecimal.value_step s lo k else ()

  let pad_step (dv: int) (k: nat) (f: nat)
    : Lemma (ensures f <= k ==> (dv * FemuFsScalar.pow10 (k - f)) * 10 == dv * FemuFsScalar.pow10 (k + 1 - f)) = ()

  let pow10_le9 (k: nat) : Lemma (ensures k <= 9 ==> FemuFsScalar.pow10 k <= 1000000000) =
    assert_norm (FemuFsScalar.pow10 9 == 1000000000);
    if k <= 9 then FemuFsScalar.pow10_mono k 9 else ()

  let rec value_below (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat)
    : Lemma (requires lo <= hi /\ hi <= Seq.length s /\ (forall (j: nat). lo <= j /\ j < hi ==> FemuSvcDecimal.digit (Seq.index s j)))
            (ensures 0 <= FemuSvcDecimal.value s lo hi /\ FemuSvcDecimal.value s lo hi < FemuFsScalar.pow10 (hi - lo))
            (decreases hi) =
    if hi = lo then () else value_below s lo (hi - 1)

  (* Digits from `lo` to `hi` (as the contracts quantify them, over size_t) spell less than 10 to the count. *)
  let value_below_sz (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat)
    : Lemma (requires lo <= hi /\ hi <= Seq.length s /\ SizeT.fits hi)
            (ensures (forall (j: SizeT.t). lo <= SizeT.v j /\ SizeT.v j < hi ==> FemuSvcDecimal.digit (Seq.index s (SizeT.v j))) ==>
                     (0 <= FemuSvcDecimal.value s lo hi /\ FemuSvcDecimal.value s lo hi < FemuFsScalar.pow10 (hi - lo)
                      /\ (hi - lo <= 12 ==> FemuSvcDecimal.value s lo hi <= 999999999999)
                      /\ (hi - lo <= 9 ==> FemuSvcDecimal.value s lo hi <= 999999999))) =
    let all_digits () : Lemma (requires forall (j: SizeT.t). lo <= SizeT.v j /\ SizeT.v j < hi ==> FemuSvcDecimal.digit (Seq.index s (SizeT.v j)))
                              (ensures 0 <= FemuSvcDecimal.value s lo hi /\ FemuSvcDecimal.value s lo hi < FemuFsScalar.pow10 (hi - lo)
                                       /\ (hi - lo <= 12 ==> FemuSvcDecimal.value s lo hi <= 999999999999)
                                       /\ (hi - lo <= 9 ==> FemuSvcDecimal.value s lo hi <= 999999999)) =
      let step (j: nat) : Lemma (lo <= j /\ j < hi ==> FemuSvcDecimal.digit (Seq.index s j)) =
        if lo <= j && j < hi then (SizeT.fits_lte j hi; let at = SizeT.uint_to_t j in ignore at) else ()
      in
      FStar.Classical.forall_intro step;
      value_below s lo hi;
      assert_norm (FemuFsScalar.pow10 12 == 1000000000000);
      assert_norm (FemuFsScalar.pow10 9 == 1000000000);
      if hi - lo <= 12 then FemuFsScalar.pow10_mono (hi - lo) 12 else ();
      if hi - lo <= 9 then FemuFsScalar.pow10_mono (hi - lo) 9 else ()
    in
    FStar.Classical.move_requires all_digits ()
)

#define FEMU_FS_POW10(k) ((_specint)_inline_pulse(FemuFsScalar.pow10 $((_specint)(k))))

/* Reads `s`: false when it is not such a duration (and both outputs are 0). `*dot` is where the fraction starts, `len`
 * without one. */
static inline bool femu_fs_duration_parse(_array const uint8_t *s, size_t len, _out int64_t *seconds, _out int32_t *nanos,
                                          _out size_t *dot)
  _requires(len <= s._length)
  _ensures(return == (FEMU_FS_DURATION_WHOLE(s, len) || _exists(size_t d, d < len && FEMU_FS_DURATION_SPLIT(s, len, d))))
  _ensures(!return ==> (*seconds == 0 && *nanos == 0))
  _ensures((return && FEMU_FS_DURATION_WHOLE(s, len)) ==>
           ((_specint)*seconds == (FEMU_FS_DURATION_START(s, len) == 1 ? 0 - FEMU_SVC_DECIMAL(s, 1, len - 1)
                                                                        : FEMU_SVC_DECIMAL(s, 0, len - 1)) &&
            *nanos == 0))
  _ensures((return && !FEMU_FS_DURATION_WHOLE(s, len)) ==>
           (*dot < len && FEMU_FS_DURATION_SPLIT(s, len, *dot) &&
            (_specint)*seconds == (FEMU_FS_DURATION_START(s, len) == 1 ? 0 - FEMU_SVC_DECIMAL(s, 1, *dot)
                                                                        : FEMU_SVC_DECIMAL(s, 0, *dot)) &&
            (_specint)*nanos == (FEMU_FS_DURATION_START(s, len) == 1
                                     ? 0 - FEMU_SVC_DECIMAL(s, *dot + 1, len - 1) * FEMU_FS_POW10(9 - ((_specint)len - 2 - (_specint)*dot))
                                     : FEMU_SVC_DECIMAL(s, *dot + 1, len - 1) * FEMU_FS_POW10(9 - ((_specint)len - 2 - (_specint)*dot)))))
{
  *seconds = 0;
  *nanos = 0;
  *dot = len;
  size_t start = 0U;
  if (len > 0U) {
    uint8_t c0 = s[0];
    start = c0 == 45U ? 1U : 0U;
  }
  _assert((_specint)start == FEMU_FS_DURATION_START(s, len));
  if (len < start + 2U) return false;
  uint8_t last = s[len - 1U];
  if (last != 115U) return false;
  size_t end = len - 1U;
  size_t d = femu_svc_find(s, start, end, 46U);
  /* The first `.` is the only place a fraction can start, and with one there is no whole number. */
  _assert(_forall(size_t e, (e < len && FEMU_FS_DURATION_SPLIT(s, len, e)) ==> e == d));
  _assert(d < end ==> !FEMU_FS_DURATION_WHOLE(s, len));
  _assert(d == end ==> !_exists(size_t e, e < len && FEMU_FS_DURATION_SPLIT(s, len, e)));
  if (d - start > 12U) return false;
  uint64_t whole = 0U;
  _ghost_stmt(FemuFsDuration.value_below_sz (reveal val_s) (SizeT.v $(start)) (SizeT.v $(d)));
  if (!femu_svc_decimal_bounded(s, start, d, 999999999999U, &whole)) return false;
  bool negative = start == 1U;
  if (d == end) {
    _assert(FEMU_FS_DURATION_WHOLE(s, len));
    *seconds = negative ? -(int64_t)whole : (int64_t)whole;
    *nanos = 0;
    return true;
  }
  size_t f = end - d - 1U;
  if (f > 9U) return false;
  uint64_t check = 0U;
  _ghost_stmt(FemuFsDuration.value_below_sz (reveal val_s) (SizeT.v $(d) + 1) (SizeT.v $(end)));
  if (!femu_svc_decimal_bounded(s, d + 1U, end, 999999999U, &check)) return false;
  _assert(d < len && FEMU_FS_DURATION_SPLIT(s, len, d));
  /* Nine digits of nanoseconds: the fraction's, then zeros. */
  uint64_t frac = 0U;
  size_t k = 0U;
  while (k < 9U)
    _invariant(k <= 9 && f <= 9 && f == end - d - 1 && end == len - 1 && d < end && len <= s._length)
    _invariant(FEMU_FS_DURATION_DIGITS(s, d + 1, end))
    _invariant(d < len && FEMU_FS_DURATION_SPLIT(s, len, d))
    _invariant((_specint)start == FEMU_FS_DURATION_START(s, len) && negative == (start == 1))
    _invariant((_specint)whole == FEMU_SVC_DECIMAL(s, start, d) && whole <= 999999999999)
    _invariant((_specint)frac == FEMU_SVC_DECIMAL(s, d + 1, d + 1 + (k < f ? k : f)) * FEMU_FS_POW10(k - (k < f ? k : f)))
    _invariant((_specint)frac < FEMU_FS_POW10(k))
    _decreases(9 - k)
  {
    _ghost_stmt(FemuFsDuration.step_if (reveal val_s) (SizeT.v $(d) + 1) (SizeT.v $(d) + 1 + SizeT.v $(k)));
    _ghost_stmt(FemuFsDuration.pad_step (FemuSvcDecimal.value (reveal val_s) (SizeT.v $(d) + 1) (SizeT.v $(end))) (SizeT.v $(k)) (SizeT.v $(f)));
    _ghost_stmt(FemuFsDuration.pow10_le9 (SizeT.v $(k)));
    size_t at = k < f ? d + 1U + k : d + 1U;
    uint8_t c = s[at];
    uint64_t digit = k < f ? (uint64_t)c - 48U : 0U;
    frac = frac * 10U + digit;
    k++;
  }
  _ghost_stmt(FemuFsDuration.pow10_le9 9);
  _assert(frac <= 999999999);
  *seconds = negative ? -(int64_t)whole : (int64_t)whole;
  *nanos = negative ? -(int32_t)frac : (int32_t)frac;
  *dot = d;
  return true;
}

#endif
