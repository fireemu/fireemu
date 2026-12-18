#ifndef FEMU_RTDB_RULES_JAVA_INT_SCAN_H
#define FEMU_RTDB_RULES_JAVA_INT_SCAN_H
/* Java's `Integer.parseInt(text)` as the rules read an array index (femu_rtdb_rules_java_int in
 * femu_rtdb_rules_eval.c), proved with C-with-PAL over a table of decimal digits passed in (the evaluator passes its
 * generated kFemuRtdbRulesDecimalDigit). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_eval_scan.h"
#include "pal.h"

/* The reading as a function on the text `s` and the digit table `b` (`cnt` ranges `b[2j]..b[2j+1]`):
 * `cp`/`next` decode one code point as femu_rtdb_eval_utf8_next does, `digit` is `Character.digit(c, 10)` over the
 * table (the first range holding `c`), `value` accumulates the digits and is -1 when a character is no digit or the
 * value passes 2^63 - 1, `magnitude` is -1 also for a text that is empty or a sign alone, and `result` is the signed
 * value. `accepted` is 1 when the text spells an int32. */
_include_pulse(RtdbJavaInt,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else 0
  let cp (s: S.seq FStar.UInt8.t) (len: nat) (i: nat) : int =
    let c = byte s i in
    if c < 128 then c
    else if c < 224 && i + 1 < len then (c % 32) * 64 + byte s (i + 1) % 64
    else if c < 240 && i + 2 < len then (c % 16) * 4096 + (byte s (i + 1) % 64) * 64 + byte s (i + 2) % 64
    else if i + 3 < len then
      (c % 8) * 262144 + (byte s (i + 1) % 64) * 4096 + (byte s (i + 2) % 64) * 64 + byte s (i + 3) % 64
    else 65533
  let next (s: S.seq FStar.UInt8.t) (len: nat) (i: nat) : r: nat{i < len ==> i < r} =
    let c = byte s i in
    if c < 128 then i + 1
    else if c < 224 && i + 1 < len then i + 2
    else if c < 240 && i + 2 < len then i + 3
    else if i + 3 < len then i + 4
    else if i < len then len
    else i + 1
  let lo (b: S.seq FStar.UInt32.t) (j: nat) : int = if 2 * j < S.length b then FStar.UInt32.v (S.index b (2 * j)) else 0
  let hi (b: S.seq FStar.UInt32.t) (j: nat) : int =
    if 2 * j + 1 < S.length b then FStar.UInt32.v (S.index b (2 * j + 1)) else 0
  let rec digit_from (b: S.seq FStar.UInt32.t) (cnt: nat) (j: nat) (c: int)
    : Tot int (decreases (if j < cnt then cnt - j else 0)) =
    if j >= cnt then (-1)
    else if lo b j <= c && c <= hi b j then (c - lo b j) % 10
    else digit_from b cnt (j + 1) c
  let digit (b: S.seq FStar.UInt32.t) (cnt: nat) (c: int) : int = digit_from b cnt 0 c
  let rec value (s: S.seq FStar.UInt8.t) (len: nat) (i: nat) (b: S.seq FStar.UInt32.t) (cnt: nat) (acc: int)
    : Tot int (decreases (if i < len then len - i else 0)) =
    if i >= len then acc
    else
      let d = digit b cnt (cp s len i) in
      if d < 0 || acc > (9223372036854775807 - d) / 10 then (-1)
      else value s len (next s len i) b cnt (acc * 10 + d)
  let start (s: S.seq FStar.UInt8.t) (len: nat) : nat =
    if len > 0 && (byte s 0 = 45 || byte s 0 = 43) then 1 else 0
  let magnitude (s: S.seq FStar.UInt8.t) (len: nat) (b: S.seq FStar.UInt32.t) (cnt: nat) : int =
    if start s len >= len then (-1) else value s len (start s len) b cnt 0
  let result (s: S.seq FStar.UInt8.t) (len: nat) (b: S.seq FStar.UInt32.t) (cnt: nat) : int =
    if len > 0 && byte s 0 = 45 then 0 - magnitude s len b cnt else magnitude s len b cnt
  let accepted (s: S.seq FStar.UInt8.t) (len: nat) (b: S.seq FStar.UInt32.t) (cnt: nat) : int =
    if magnitude s len b cnt >= 0 && -2147483648 <= result s len b cnt && result s len b cnt <= 2147483647 then 1
    else 0
  (* The ranges are ordered and apart. *)
  let sorted (b: S.seq FStar.UInt32.t) (cnt: nat) : prop =
    forall (i: nat) (j: nat). i < j /\ j < cnt ==> hi b i < lo b j
  let rec digit_none (b: S.seq FStar.UInt32.t) (cnt: nat) (j: nat) (c: int)
    : Lemma (requires forall (i: nat). j <= i /\ i < cnt ==> (c < lo b i \/ hi b i < c))
            (ensures digit_from b cnt j c = (-1)) (decreases (if j < cnt then cnt - j else 0)) =
    if j >= cnt then () else digit_none b cnt (j + 1) c
  let rec digit_at (b: S.seq FStar.UInt32.t) (cnt: nat) (j: nat) (c: int) (i: nat)
    : Lemma (requires sorted b cnt /\ j <= i /\ i < cnt /\ lo b i <= c /\ c <= hi b i)
            (ensures digit_from b cnt j c = (c - lo b i) % 10) (decreases (i - j)) =
    if j = i then () else digit_at b cnt (j + 1) c i
  (* What femu_rtdb_eval_decimal_digit says of its answer `d` is `digit`. *)
  let digit_is (b: S.seq FStar.UInt32.t) (cnt: FStar.SizeT.t) (c: FStar.UInt32.t) (d: int)
    : Lemma (requires S.length b = 2 * FStar.SizeT.v cnt /\ sorted b (FStar.SizeT.v cnt)
                      /\ (d = (-1) \/ (0 <= d /\ d <= 9))
                      /\ (d = (-1) ==> (forall (i: FStar.SizeT.t). FStar.SizeT.v i < FStar.SizeT.v cnt ==>
                                          (FStar.UInt32.v c < lo b (FStar.SizeT.v i) \/ hi b (FStar.SizeT.v i) < FStar.UInt32.v c)))
                      /\ (d >= 0 ==> (exists (i: FStar.SizeT.t). FStar.SizeT.v i < FStar.SizeT.v cnt
                                          /\ lo b (FStar.SizeT.v i) <= FStar.UInt32.v c /\ FStar.UInt32.v c <= hi b (FStar.SizeT.v i)
                                          /\ d = (FStar.UInt32.v c - lo b (FStar.SizeT.v i)) % 10)))
            (ensures d = digit b (FStar.SizeT.v cnt) (FStar.UInt32.v c)) =
    let n = FStar.SizeT.v cnt in
    let x = FStar.UInt32.v c in
    if d = (-1) then begin
      let none (i: nat) : Lemma (requires i < n) (ensures x < lo b i \/ hi b i < x) =
        FStar.SizeT.fits_lte i n;
        FStar.SizeT.size_uint_to_t_inj i in
      FStar.Classical.forall_intro (FStar.Classical.move_requires none);
      digit_none b n 0 x
    end else begin
      let found (i: FStar.SizeT.t)
        : Lemma (requires FStar.SizeT.v i < n /\ lo b (FStar.SizeT.v i) <= x /\ x <= hi b (FStar.SizeT.v i)
                          /\ d = (x - lo b (FStar.SizeT.v i)) % 10)
                (ensures d = digit b n x) =
        digit_at b n 0 x (FStar.SizeT.v i) in
      FStar.Classical.forall_intro (FStar.Classical.move_requires found)
    end
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define JAVA_INT_SPEC(f, text, len, bounds, count)                                                                    \
  ((_specint)_inline_pulse(RtdbJavaInt.f (reveal val_##text) (SizeT.v $(len)) (reveal val_##bounds) (SizeT.v $(count))))

/* The digit table's shape, as femu_rtdb_eval_decimal_digit needs it: ranges ordered, each low end at most its high end,
 * ranges apart. */
#define JAVA_INT_TABLE(bounds, count)                                                                                 \
  (bounds._length == 2 * count && count < 1000 &&                                                                     \
   _forall(size_t k, k < count ==> bounds[2 * k] <= bounds[2 * k + 1]) &&                                             \
   _forall(size_t k, _forall(size_t m, (k < m && m < count) ==> bounds[2 * k + 1] < bounds[2 * m])) &&                 \
   (_Bool)_inline_pulse(RtdbJavaInt.sorted (reveal val_##bounds) (SizeT.v $(count))))

/* `Integer.parseInt(text)`: an optional `-` or `+`, then one or more decimal digits (any of Java's, read from UTF-8)
 * whose value fits an int32. True with the value in `*out`; false (and `*out` 0) for an empty text, a sign alone, a
 * character that is no digit, or a value outside the int32 range. */
static inline bool femu_rtdb_rules_java_int_digits(_array const uint32_t *bounds, size_t count,
                                                   _array const uint8_t *text, size_t len, _out int32_t *out)
  _requires(JAVA_INT_TABLE(bounds, count))
  _requires(text._length == len)
  _ensures(return == (JAVA_INT_SPEC(accepted, text, len, bounds, count) == 1))
  _ensures(return ==> (_specint)*out == JAVA_INT_SPEC(result, text, len, bounds, count))
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  bool negative = len > 0U && text[0] == '-';
  size_t at = (negative || (len > 0U && text[0] == '+')) ? 1U : 0U;
  if (at == len) return false;
  uint64_t value = 0U;
  while (at < len)
    _invariant(at <= len && text._length == len && value <= 9223372036854775807 && *out == 0)
    _invariant(JAVA_INT_TABLE(bounds, count))
    _invariant(negative == (len > 0 && text[0] == 45))
    _invariant(JAVA_INT_SPEC(magnitude, text, len, bounds, count) ==
               (_specint)_inline_pulse(RtdbJavaInt.value (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))
                                                         (reveal val_bounds) (SizeT.v $(count)) (UInt64.v $(value))))
    _decreases(len - at)
  {
    size_t from = at;
    (void)from; /* read by the assertions only */
    uint32_t c = femu_rtdb_eval_utf8_next(text, len, &at);
    _assert((_Bool)_inline_pulse(UInt32.v $(c) = RtdbJavaInt.cp (reveal val_text) (SizeT.v $(len)) (SizeT.v $(from))));
    _assert((_Bool)_inline_pulse(SizeT.v $(at) = RtdbJavaInt.next (reveal val_text) (SizeT.v $(len)) (SizeT.v $(from))));
    int digit = femu_rtdb_eval_decimal_digit(bounds, count, c);
    _ghost_stmt(RtdbJavaInt.digit_is (reveal val_bounds) $(count) $(c) (Int32.v $(digit)));
    if (digit < 0) return false;
    if (value > (9223372036854775807U - (uint64_t)digit) / 10U) return false;
    value = value * 10U + (uint64_t)digit;
  }
  int64_t v = negative ? -(int64_t)value : (int64_t)value;
  if (v < -2147483648LL || v > 2147483647LL) return false;
  *out = (int32_t)v;
  return true;
}

#endif
