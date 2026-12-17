#ifndef FEMU_FS_NUMBER_H
#define FEMU_FS_NUMBER_H
/* Integers written as text in Firestore requests, by the grammar of Rust's `str::parse::<i64>` (an optional sign, then
 * decimal digits) with the bounds of the field's type. Proved against the decimal value of the digits. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FsDecimal,
  (* The value of the decimal digits from lo up to hi *)
  let rec value (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat) : Tot int (decreases (if hi > lo then hi - lo else 0)) =
    if hi <= lo || hi > Seq.length s then 0
    else 10 * value s lo (hi - 1) + (FStar.UInt8.v (Seq.index s (hi - 1)) - 48)

  let digits (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat) : prop =
    hi <= Seq.length s /\ (forall (j: nat). lo <= j /\ j < hi ==> 48 <= FStar.UInt8.v (Seq.index s j) /\ FStar.UInt8.v (Seq.index s j) <= 57)

  let rec value_nonneg (s: Seq.seq FStar.UInt8.t) (lo: nat) (hi: nat)
    : Lemma (requires digits s lo hi) (ensures value s lo hi >= 0) (decreases (if hi > lo then hi - lo else 0)) =
    if hi <= lo then () else value_nonneg s lo (hi - 1)

  (* Every prefix of a run of digits is worth at most the whole run, so refusing a prefix beyond the bound
     refuses the whole number beyond the bound *)
  let rec value_grows (s: Seq.seq FStar.UInt8.t) (lo: nat) (mid: nat) (hi: nat)
    : Lemma (requires lo <= mid /\ mid <= hi /\ digits s lo hi) (ensures value s lo mid <= value s lo hi)
            (decreases (hi - mid)) =
    if mid = hi then ()
    else begin value_nonneg s lo (hi - 1); value_grows s lo mid (hi - 1) end
);

#define FEMU_FS_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_FS_VALUE(lo, hi) (_specint)_inline_pulse(FsDecimal.value (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(hi)))
/* The same from the byte after `at`. */
#define FEMU_FS_VALUE_AFTER(at, hi) (_specint)_inline_pulse(FsDecimal.value (reveal val_s) (SizeT.v $(at) + 1) (SizeT.v $(hi)))
/* The same with a constant start. */
#define FEMU_FS_VALUE_FROM(lo, hi) (_specint)_inline_pulse(FsDecimal.value (reveal val_s) lo (SizeT.v $(hi)))

static inline bool femu_fs_is_digit(uint8_t c)
  _ensures(return == FEMU_FS_DIGIT(c))
{
  return c >= 48U && c <= 57U;
}

/* The value of a decimal digit. */
static inline uint64_t femu_fs_digit_value(uint8_t c)
  _requires(c >= 48 && c <= 57)
  _ensures((_specint)return == (_specint)c - 48)
{
  return (uint64_t)c - 48U;
}

/* Whether one more digit keeps the number within `limit`: `10 * acc + d <= limit`, without overflow. */
static inline bool femu_fs_decimal_fits(uint64_t acc, uint64_t d, uint64_t tens, uint64_t units)
  _requires(d <= 9 && units <= 9)
  _ensures(return == ((_specint)acc * 10 + d <= (_specint)tens * 10 + units))
{
  return acc < tens || (acc == tens && d <= units);
}

/* The number after one more digit, when it fits. */
static inline uint64_t femu_fs_decimal_next(uint64_t acc, uint64_t d, uint64_t tens, uint64_t units)
  _requires(d <= 9 && units <= 9 && (_specint)tens * 10 + units <= 18446744073709551615)
  _ensures((_specint)acc * 10 + d <= (_specint)tens * 10 + units ==> (_specint)return == (_specint)acc * 10 + d)
  _ensures((_specint)acc * 10 + d > (_specint)tens * 10 + units ==> return == acc)
{
  if (acc < tens || (acc == tens && d <= units)) return acc * 10U + d;
  return acc;
}

/* The digits of `s[lo..n)` as a number of at most `limit`, refused at the first prefix beyond it. */
static inline bool femu_fs_decimal_value(_array const uint8_t *s, size_t n, size_t lo, uint64_t limit, _out uint64_t *out)
  _requires(lo <= n && n <= s._length && limit >= 9)
  _ensures(return ==> (lo < n && _forall(size_t j, (lo <= j && j < n) ==> FEMU_FS_DIGIT(s[j]))))
  _ensures(return ==> (_specint)*out == FEMU_FS_VALUE(lo, n))
  _ensures(return ==> _forall(size_t k, (lo < k && k <= n) ==> FEMU_FS_VALUE(lo, k) <= (_specint)limit))
  _ensures((lo < n && _forall(size_t j, (lo <= j && j < n) ==> FEMU_FS_DIGIT(s[j])) &&
            _forall(size_t k, (lo < k && k <= n) ==> FEMU_FS_VALUE(lo, k) <= (_specint)limit)) ==> return)
{
  *out = 0U;
  if (lo == n) return false;
  uint64_t tens = limit / 10U;
  uint64_t units = limit % 10U;
  uint64_t acc = 0U;
  bool fits = true;
  size_t i = lo;
  while (i < n)
    _invariant(lo <= i && i <= n && n <= s._length && limit >= 9 && units <= 9 && (_specint)tens * 10 + units == (_specint)limit)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> FEMU_FS_DIGIT(s[j])))
    _invariant(fits ==> (_specint)acc == FEMU_FS_VALUE(lo, i))
    _invariant(fits ==> _forall(size_t k, (lo < k && k <= i) ==> FEMU_FS_VALUE(lo, k) <= (_specint)limit))
    _invariant(!fits ==> (lo < i && FEMU_FS_VALUE(lo, i) > (_specint)limit))
    _decreases(n - i)
  {
    /* A prefix beyond the bound refuses the number. */
    if (!fits) return false;
    uint8_t c = s[i];
    if (!femu_fs_is_digit(c)) return false;
    uint64_t d = femu_fs_digit_value(c);
    fits = femu_fs_decimal_fits(acc, d, tens, units);
    acc = femu_fs_decimal_next(acc, d, tens, units);
    i++;
  }
  if (!fits) return false;
  *out = acc;
  return true;
}

/* The number with a magnitude of at most 2^63 when negative, at most 2^63 - 1 otherwise. */
static inline int64_t femu_fs_signed(uint64_t mag, bool negative)
  _requires(mag <= 9223372036854775808 && (!negative ==> mag <= 9223372036854775807))
  _ensures(negative ==> (_specint)return == -(_specint)mag)
  _ensures(!negative ==> (_specint)return == (_specint)mag)
{
  if (!negative) return (int64_t)mag;
  if (mag == 0U) return 0;
  return -(int64_t)(mag - 1U) - 1;
}

#define FEMU_FS_SIGNED(s, n) (n > 0 && ((s)[0] == 43 || (s)[0] == 45))
#define FEMU_FS_NEGATIVE(s, n) (n > 0 && (s)[0] == 45)
#define FEMU_FS_ALL_DIGITS(s, lo, n) (lo < n && _forall(size_t j, (lo <= j && j < n) ==> FEMU_FS_DIGIT((s)[j])))
#define FEMU_FS_PREFIXES_WITHIN(lo, n, limit) _forall(size_t k, (lo < k && k <= n) ==> FEMU_FS_VALUE_FROM(lo, k) <= (_specint)(limit))

/* An integer by the grammar of Rust's `i64::from_str`: an optional `+` or `-`, then decimal digits, at least one, with
 * no other byte. A negative number may reach `-neg_limit`, any other `pos_limit`; one beyond is refused. Each prefix of
 * the digits is within the bound exactly when the whole number is (`FsDecimal.value_grows`). */
static inline bool femu_fs_parse_int(_array const uint8_t *s, size_t n, uint64_t neg_limit, uint64_t pos_limit, _out int64_t *out)
  _requires(n <= s._length && neg_limit >= 9 && neg_limit <= 9223372036854775808 && pos_limit >= 9 && pos_limit <= 9223372036854775807)
  _ensures(!FEMU_FS_SIGNED(s, n) ==> (return == (FEMU_FS_ALL_DIGITS(s, 0, n) && FEMU_FS_PREFIXES_WITHIN(0, n, pos_limit))))
  _ensures((FEMU_FS_SIGNED(s, n) && !FEMU_FS_NEGATIVE(s, n)) ==> (return == (FEMU_FS_ALL_DIGITS(s, 1, n) && FEMU_FS_PREFIXES_WITHIN(1, n, pos_limit))))
  _ensures(FEMU_FS_NEGATIVE(s, n) ==> (return == (FEMU_FS_ALL_DIGITS(s, 1, n) && FEMU_FS_PREFIXES_WITHIN(1, n, neg_limit))))
  _ensures((return && !FEMU_FS_SIGNED(s, n)) ==> (_specint)*out == FEMU_FS_VALUE_FROM(0, n))
  _ensures((return && FEMU_FS_SIGNED(s, n) && !FEMU_FS_NEGATIVE(s, n)) ==> (_specint)*out == FEMU_FS_VALUE_FROM(1, n))
  _ensures((return && FEMU_FS_NEGATIVE(s, n)) ==> (_specint)*out == -FEMU_FS_VALUE_FROM(1, n))
{
  *out = 0;
  bool sign = n > 0U && (s[0] == 43U || s[0] == 45U);
  bool negative = n > 0U && s[0] == 45U;
  size_t lo = sign ? 1U : 0U;
  uint64_t limit = negative ? neg_limit : pos_limit;
  uint64_t magnitude;
  if (!femu_fs_decimal_value(s, n, lo, limit, &magnitude)) return false;
  *out = femu_fs_signed(magnitude, negative);
  return true;
}

#endif
