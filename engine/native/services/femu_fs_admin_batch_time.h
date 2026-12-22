#ifndef FEMU_FS_ADMIN_BATCH_TIME_H
#define FEMU_FS_ADMIN_BATCH_TIME_H
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_batch_time */

_include_pulse(FemuFsAdminBatchTime,
  let mod60_shift (a b k: int) : Lemma
    (requires a == k * 60000000000 + b)
    (ensures a % 60000000000 == b % 60000000000) = ()

  let horner_step (a d: int) : Lemma
    (ensures ((a % 60000000000) * 65536 + d) % 60000000000 == (a * 65536 + d) % 60000000000) =
    let q = a / 60000000000 in
    mod60_shift (a * 65536 + d) ((a % 60000000000) * 65536 + d) (q * 65536)

  let div_step (a: nat) : Lemma
    (ensures (a / 65536) / 65536 == a / 4294967296 /\ (a / 4294967296) / 65536 == a / 281474976710656) =
    let q1 = a / 65536 in
    let r1 = a % 65536 in
    let q2 = q1 / 65536 in
    let r2 = q1 % 65536 in
    let _ : squash (a == q2 * 4294967296 + (r2 * 65536 + r1) /\ 0 <= r2 * 65536 + r1 /\ r2 * 65536 + r1 < 4294967296) = () in
    let q3 = q2 / 65536 in
    let r3 = q2 % 65536 in
    let _ : squash (a == q3 * 281474976710656 + (r3 * 4294967296 + r2 * 65536 + r1) /\ 0 <= r3 * 4294967296 + r2 * 65536 + r1 /\ r3 * 4294967296 + r2 * 65536 + r1 < 281474976710656) = () in
    ()

  let snapshot_finish (h: int) (l r0 r1 r2 r3 r4: nat) : Lemma
    (requires
      r0 == (if h < 0 then 59999999999 - (-(h + 1)) % 60000000000 else h % 60000000000)
      /\ r1 == (r0 * 65536 + l / 281474976710656) % 60000000000
      /\ r2 == (r1 * 65536 + (l / 4294967296) % 65536) % 60000000000
      /\ r3 == (r2 * 65536 + (l / 65536) % 65536) % 60000000000
      /\ r4 == (r3 * 65536 + l % 65536) % 60000000000)
    (ensures r4 == (h * 18446744073709551616 + l) % 60000000000) =
    (if h < 0 then (
      let u = -(h + 1) in
      let q = u / 60000000000 in
      let r = u % 60000000000 in
      mod60_shift h (59999999999 - r) (-q - 1)
    ));
    div_step l;
    let d3 = l / 281474976710656 in
    let d2 = (l / 4294967296) % 65536 in
    let d1 = (l / 65536) % 65536 in
    let d0 = l % 65536 in
    let _ : squash (l == ((d3 * 65536 + d2) * 65536 + d1) * 65536 + d0) = () in
    horner_step h d3;
    horner_step (h * 65536 + d3) d2;
    horner_step ((h * 65536 + d3) * 65536 + d2) d1;
    horner_step (((h * 65536 + d3) * 65536 + d2) * 65536 + d1) d0

  let cast_u64_nonneg (x: FStar.Int64.t) : Lemma
    (requires FStar.Int64.v x >= 0)
    (ensures FStar.UInt64.v (FStar.Int.Cast.int64_to_uint64 x) == FStar.Int64.v x) = ()

  let cast_i64_small (x: FStar.UInt64.t) : Lemma
    (requires FStar.UInt64.v x < 60000000000)
    (ensures FStar.Int64.v (FStar.Int.Cast.uint64_to_int64 x) == FStar.UInt64.v x) = ()

  let modw_shift (a b k: int) : Lemma
    (requires a == k * 18446744073709551616 + b)
    (ensures a % 18446744073709551616 == b % 18446744073709551616) = ()

  let export_micros_mod (h l: nat) : Lemma
    (ensures (
      let w = 18446744073709551616 in
      let top = h % 1000 in
      let carry = (top * 616 + l % 1000) / 1000 in
      ((((top * 18446744073709551) % w + l / 1000) % w + carry) % w) ==
      ((h * w + l) / 1000) % w)) =
    let w = 18446744073709551616 in
    let q = h / 1000 in
    let top = h % 1000 in
    let carry = (top * 616 + l % 1000) / 1000 in
    let p = top * 18446744073709551 in
    let _ : squash ((h * w + l) / 1000 == q * w + p + l / 1000 + carry) = () in
    modw_shift ((h * w + l) / 1000) (p + l / 1000 + carry) q;
    modw_shift (p + l / 1000) (p % w + l / 1000) (p / w);
    modw_shift (p + l / 1000 + carry) ((p % w + l / 1000) % w + carry) ((p + l / 1000) / w)
)

#define FEMU_FS_BATCH_TIME(h, l) ((_specint)h * 18446744073709551616 + (_specint)l)

/* Append one base-65536 digit to a nanosecond count modulo one minute. The intermediate product fits in 52 bits. */
static inline uint64_t femu_fs_batch_minute_digit(uint64_t remainder, uint64_t digit)
  _requires(remainder < 60000000000 && digit < 65536)
  _ensures(return < 60000000000)
  _ensures((_specint)return == ((_specint)remainder * 65536 + (_specint)digit) % 60000000000)
{
  return (remainder * 65536U + digit) % 60000000000ULL;
}

/* Reproduce (time / minute + 1) * minute for C division toward zero, even before the Unix epoch. The caller adds the delay with saturation. */
static inline int64_t femu_fs_batch_snapshot_delay(int64_t high, uint64_t low)
  _ensures(return > 0 && return < 120000000000)
  _ensures((_specint)return == 60000000000 - FEMU_FS_BATCH_TIME(high, low) % 60000000000 +
           ((high < 0 && FEMU_FS_BATCH_TIME(high, low) % 60000000000 != 0) ? 60000000000 : 0))
{
  int64_t nonneg = high < 0 ? -(high + 1) : high;
  _ghost_stmt(FemuFsAdminBatchTime.cast_u64_nonneg $(nonneg));
  uint64_t r0 = high < 0 ? 59999999999ULL - (uint64_t)nonneg % 60000000000ULL
                         : (uint64_t)nonneg % 60000000000ULL;
  uint64_t r1 = femu_fs_batch_minute_digit(r0, low / 281474976710656ULL);
  uint64_t r2 = femu_fs_batch_minute_digit(r1, low / 4294967296ULL % 65536U);
  uint64_t r3 = femu_fs_batch_minute_digit(r2, low / 65536U % 65536U);
  uint64_t rem = femu_fs_batch_minute_digit(r3, low % 65536U);
  _ghost_stmt(FemuFsAdminBatchTime.snapshot_finish (Int64.v $(high)) (UInt64.v $(low)) (UInt64.v $(r0)) (UInt64.v $(r1)) (UInt64.v $(r2)) (UInt64.v $(r3)) (UInt64.v $(rem)));
  _ghost_stmt(FemuFsAdminBatchTime.cast_i64_small $(rem));
  if (high < 0 && rem != 0U) return 120000000000LL - (int64_t)rem;
  return 60000000000LL - (int64_t)rem;
}

/* The metadata format uses the low 64 bits of the nonnegative microsecond count. The high limb contributes 2^64 = 1000 * 18446744073709551 + 616. */
static inline uint64_t femu_fs_batch_export_micros(int64_t high, uint64_t low)
  _ensures(high < 0 ==> return == 0)
  _ensures(high >= 0 ==> (_specint)return == (FEMU_FS_BATCH_TIME(high, low) / 1000) % 18446744073709551616)
{
  if (high < 0) return 0U;
  _ghost_stmt(FemuFsAdminBatchTime.cast_u64_nonneg $(high));
  _ghost_stmt(FemuFsAdminBatchTime.export_micros_mod (Int64.v $(high)) (UInt64.v $(low)));
  uint64_t top = (uint64_t)high % 1000U;
  uint64_t carry = (top * 616U + low % 1000U) / 1000U;
  return top * 18446744073709551ULL + low / 1000U + carry;
}

#endif
