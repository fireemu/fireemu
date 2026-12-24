#ifndef FEMU_CLOCK_H
#define FEMU_CLOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_slice.h"
#include "pal.h"

/* Default static clock start matching Fireemu (`2026-08-29T12:01:00Z` = 1,788,004,860 s) */
#define FEMU_DEFAULT_CLOCK_START_UNIX_SECS 1788004860LL

/* Maximum formatted RFC 3339 length (`YYYY-MM-DDTHH:MM:SS.999999999Z` = 30 bytes + NUL) */
#define FEMU_RFC3339_MAX_BYTES 32U

/* Timer queue capacity & run_due step budget bounds (`control.rs`: `1..=10000`, default `256`) */
#ifndef FEMU_TIMER_QUEUE_MAX_ITEMS
#define FEMU_TIMER_QUEUE_MAX_ITEMS 256U
#endif
#define FEMU_TIMER_DEFAULT_BUDGET  256U
#define FEMU_TIMER_MAX_BUDGET      10000U

/* Exact two's-complement 128-bit signed nanosecond instant/duration (`hi * 2^64 + lo`) */
typedef struct {
  int64_t hi;
  uint64_t lo;
} femu_i128_t;

/* Exact 128-bit unsigned nanosecond accumulator (`hi * 2^64 + lo`) */
typedef struct {
  uint64_t hi;
  uint64_t lo;
} femu_u128_t;

typedef enum {
  FEMU_CLOCK_OK = 0,
  FEMU_CLOCK_ERR_INVALID_INPUT,
  FEMU_CLOCK_ERR_NEGATIVE_DURATION,
  FEMU_CLOCK_ERR_WOULD_MOVE_BACKWARDS,
  FEMU_CLOCK_ERR_OVERFLOW,
  FEMU_CLOCK_ERR_NO_TIME_SOURCE,
  FEMU_CLOCK_ERR_PARSE_RFC3339,
  FEMU_CLOCK_ERR_FORMAT_RANGE,
  FEMU_CLOCK_ERR_TIMER_FULL
} femu_clock_err_t;

/* Snapshot of `VirtualClock` session time captured by `TestWorld` checkpoints (`SnapshotHook`) */
typedef struct {
  femu_i128_t instant;
  bool following;
} femu_vclock_checkpoint_t;

/* Deterministic `VirtualClock` (`INV-TIME-001`, `clock.rs` parity) */
typedef struct {
  femu_i128_t now;
  bool following;
  bool has_time_source;
  bool has_range;
  femu_i128_t range_min;
  femu_i128_t range_max;
  femu_i128_t anchor_reading;
  femu_i128_t peak_drift;
  uint32_t backwards_sets;
  femu_u128_t elapsed_nanos;
  uint64_t revision;
} femu_vclock_t;

typedef struct {
  femu_i128_t deadline;
  uint64_t seq;
  uint64_t timer_id;
  uint64_t user_tag;
} femu_timer_entry_t;

typedef void (*femu_timer_fire_fn)(const femu_timer_entry_t *entry, void *user_ctx);

typedef struct {
  uint32_t count;
  uint64_t next_seq;
  femu_timer_entry_t heap[FEMU_TIMER_QUEUE_MAX_ITEMS];
} femu_timer_queue_t;

/* Whether timer `x` is due before timer `y`: by deadline, then by sequence number. For contracts. */
#define FEMU_TIMER_LT(x, y) \
  ((x).deadline.hi < (y).deadline.hi || \
   ((x).deadline.hi == (y).deadline.hi && \
    ((x).deadline.lo < (y).deadline.lo || ((x).deadline.lo == (y).deadline.lo && (x).seq < (y).seq))))
/* No timer among the first `n` is due before its parent. For contracts. */
#define FEMU_TIMER_ORDERED(q, n) \
  _forall(uint32_t k, (0 < k && k < (n)) ==> !FEMU_TIMER_LT((q)->heap[k], (q)->heap[(k - 1) / 2]))

/* --- C-with-PAL & Z3-verified 128-bit limb and Proleptic Gregorian kernels --- */

static inline int32_t femu_i128_cmp_limbs(int64_t hi_a, uint64_t lo_a, int64_t hi_b, uint64_t lo_b)
  _ensures(return >= -1 && return <= 1)
  _ensures((hi_a == hi_b && lo_a == lo_b) ==> return == 0)
  _ensures(hi_a < hi_b ==> return == -1)
  _ensures(hi_a > hi_b ==> return == 1)
  _ensures((hi_a == hi_b && lo_a < lo_b) ==> return == -1)
  _ensures((hi_a == hi_b && lo_a > lo_b) ==> return == 1)
{
  if (hi_a < hi_b) {
    return -1;
  }
  if (hi_a > hi_b) {
    return 1;
  }
  if (lo_a < lo_b) {
    return -1;
  }
  if (lo_a > lo_b) {
    return 1;
  }
  return 0;
}

static inline bool femu_u128_checked_add_limbs(uint64_t hi_a,
                                               uint64_t lo_a,
                                               uint64_t hi_b,
                                               uint64_t lo_b,
                                               _out uint64_t *out_hi,
                                               _out uint64_t *out_lo)
  _ensures(!return ==> (*out_hi == 0ULL && *out_lo == 0ULL))
{
  uint64_t sum_lo = lo_a + lo_b;
  uint64_t carry = sum_lo < lo_a ? 1ULL : 0ULL;
  if (hi_b > 18446744073709551615ULL - hi_a) {
    *out_hi = 0ULL;
    *out_lo = 0ULL;
    return false;
  }
  uint64_t hi_ab = hi_a + hi_b;
  if (carry > 18446744073709551615ULL - hi_ab) {
    *out_hi = 0ULL;
    *out_lo = 0ULL;
    return false;
  }
  *out_hi = hi_ab + carry;
  *out_lo = sum_lo;
  return true;
}

static inline bool femu_is_leap_year_u32(uint32_t year)
  _requires(year <= 9999U)
  _ensures(return == (((year % 4U == 0U) && (year % 100U != 0U)) || (year % 400U == 0U)))
{
  return ((year % 4U == 0U) && (year % 100U != 0U)) || (year % 400U == 0U);
}

uint32_t femu_days_in_month_u32(uint32_t year, uint32_t month)
  _requires(year <= 9999U && month >= 1U && month <= 12U)
  _ensures(return == (month == 2U ? (((year % 4U == 0U && year % 100U != 0U) || year % 400U == 0U) ? 29U : 28U)
                      : ((month == 4U || month == 6U || month == 9U || month == 11U) ? 30U : 31U)));

bool femu_valid_rfc3339_fields(uint32_t year,
                               uint32_t month,
                               uint32_t day,
                               uint32_t hour,
                               uint32_t minute,
                               uint32_t second,
                               uint32_t nanos,
                               uint32_t off_hour,
                               uint32_t off_min)
  _ensures(return ==> (year <= 9999U && month >= 1U && month <= 12U &&
                       day >= 1U && day <= 31U && hour <= 23U &&
                       minute <= 59U && second <= 59U && nanos <= 999999999U &&
                       off_hour <= 23U && off_min <= 59U));

/* --- Public 128-bit `LogicalInstant` / `LogicalDuration` Helpers --- */

static inline femu_i128_t femu_i128_zero(void)
  _ensures(return.hi == 0 && return.lo == 0)
{
  femu_i128_t z = {0LL, 0ULL};
  return z;
}

static inline femu_i128_t femu_i128_from_i64(int64_t v)
  _ensures(return.hi == (v < 0 ? -1 : 0))
  _ensures(return.lo == (v < 0 ? v + 18446744073709551616 : v))
{
  femu_i128_t r;
  r.hi = v < 0LL ? -1LL : 0LL;
  r.lo = (uint64_t)v;
  return r;
}

static inline int32_t femu_i128_cmp(femu_i128_t a, femu_i128_t b)
  _ensures(return >= -1 && return <= 1)
  _ensures(return == 0 == (a.hi == b.hi && a.lo == b.lo))
  _ensures(return == -1 == (a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo)))
{
  return femu_i128_cmp_limbs(a.hi, a.lo, b.hi, b.lo);
}

static inline bool femu_i128_eq(femu_i128_t a, femu_i128_t b)
  _ensures(return == (a.hi == b.hi && a.lo == b.lo))
{
  return a.hi == b.hi && a.lo == b.lo;
}

#ifndef C2PULSE
static inline __int128 femu_i128_to_native(femu_i128_t v) {
  unsigned __int128 u = ((unsigned __int128)(uint64_t)v.hi << 64) | (unsigned __int128)v.lo;
  __int128 out;
  __builtin_memcpy(&out, &u, sizeof(out));
  return out;
}
#endif

/* Exact 128-bit arithmetic over two 64-bit limbs, `hi * 2^64 + lo`, and the decimal digits the formatter writes. */
_include_pulse(FemuClockLimbs,
  let v128 (hi lo: int) : int = hi * 18446744073709551616 + lo
  let min128 : int = -170141183460469231731687303715884105728
  let max128 : int = 170141183460469231731687303715884105727
  let rec pow10 (n: nat) : pos = if n = 0 then 1 else 10 * pow10 (n - 1)
  let digit (v: nat) (k: nat) : nat = (v / pow10 k) % 10
  let digit_step (v: nat) (j: nat) : Lemma ((v / pow10 j) / 10 == v / pow10 (j + 1) /\ (v / pow10 j) % 10 == digit v j) =
    FStar.Math.Lemmas.division_multiplication_lemma v (pow10 j) 10
  (* The sum of two limb pairs, regrouped: the carry out of the low limbs moves into the high limb. *)
  let carry_of (alo blo: int) : int = if alo + blo >= 18446744073709551616 then 1 else 0
  let borrow_of (alo blo: int) : int = if alo < blo then 1 else 0
  let limb_range (h l: int) : Lemma (requires 0 <= l /\ l < 18446744073709551616)
      (ensures ((min128 <= v128 h l /\ v128 h l <= max128) <==> (-9223372036854775808 <= h /\ h <= 9223372036854775807))) = ()
  let add_split (ahi alo bhi blo: int) : Lemma (requires 0 <= alo /\ alo < 18446744073709551616 /\ 0 <= blo /\ blo < 18446744073709551616)
      (ensures v128 ahi alo + v128 bhi blo == v128 (ahi + bhi + carry_of alo blo) ((alo + blo) % 18446744073709551616)
               /\ 0 <= (alo + blo) % 18446744073709551616 /\ (alo + blo) % 18446744073709551616 < 18446744073709551616) = ()
  let sub_split (ahi alo bhi blo: int) : Lemma (requires 0 <= alo /\ alo < 18446744073709551616 /\ 0 <= blo /\ blo < 18446744073709551616)
      (ensures v128 ahi alo - v128 bhi blo == v128 (ahi - bhi - borrow_of alo blo) ((alo - blo) % 18446744073709551616)
               /\ 0 <= (alo - blo) % 18446744073709551616 /\ (alo - blo) % 18446744073709551616 < 18446744073709551616) = ()
  (* The negation of a limb pair whose high limb is below 2^63, as the twos-complement code writes it. *)
  let neg_limbs (h l: int) : Lemma (requires 0 <= l /\ l < 18446744073709551616 /\ 0 <= h /\ h < 9223372036854775808)
      (ensures - (v128 h l) == v128 ((if l = 0 then 0 else -1) - h) ((18446744073709551616 - l) % 18446744073709551616)) = ()
  (* A 63-bit magnitude times at most 10^9 stays far below 2^127. *)
  let scale_bound (x k: int) : Lemma (requires 0 <= x /\ x <= 9223372036854775808 /\ 0 <= k /\ k <= 1000000000)
      (ensures 0 <= x * k /\ x * k <= 9223372036854775808000000000) =
    FStar.Math.Lemmas.lemma_mult_le_right k x 9223372036854775808;
    FStar.Math.Lemmas.lemma_mult_le_left 9223372036854775808 k 1000000000
  (* A 64-bit by 32-bit product from two 32-bit halves of the 64-bit factor. *)
  let mul_split (ah al b: nat) : Lemma (requires ah < 4294967296 /\ al < 4294967296 /\ b < 4294967296)
      (ensures (ah * 4294967296 + al) * b == (ah * b) * 4294967296 + al * b /\ ah * b < 18446744073709551616 /\ al * b < 18446744073709551616) =
    FStar.Math.Lemmas.distributivity_add_left (ah * 4294967296) al b;
    FStar.Math.Lemmas.paren_mul_left ah 4294967296 b;
    FStar.Math.Lemmas.swap_mul 4294967296 b;
    FStar.Math.Lemmas.paren_mul_right ah b 4294967296;
    FStar.Math.Lemmas.lemma_mult_lt_sqr ah b 4294967296;
    FStar.Math.Lemmas.lemma_mult_lt_sqr al b 4294967296
  let mul_join (p1 p0: nat) : Lemma (requires p1 < 18446744073709551616 /\ p0 < 18446744073709551616)
      (ensures p1 * 4294967296 + p0 == v128 (p1 / 4294967296 + carry_of p0 ((p1 % 4294967296) * 4294967296)) ((p0 + (p1 % 4294967296) * 4294967296) % 18446744073709551616)) =
    FStar.Math.Lemmas.euclidean_division_definition p1 4294967296;
    FStar.Math.Lemmas.lemma_mod_lt p1 4294967296
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* unix_secs * 10^9 + subsec_nanos, exactly. */
femu_i128_t femu_i128_from_sec_nanos(int64_t unix_secs, uint32_t subsec_nanos)
  _ensures((_Bool)_inline_pulse(FemuClockLimbs.v128 (Int64.v $(return.hi)) (UInt64.v $(return.lo)) == Int64.v $(unix_secs) * 1000000000 + UInt32.v $(subsec_nanos)));
/* Checked signed 128-bit sum and difference. `out` must not be NULL; on overflow it is zero and the result false. */
bool femu_i128_checked_add(femu_i128_t a, femu_i128_t b, femu_i128_t *out)
  _ensures(return == (_Bool)_inline_pulse(FemuClockLimbs.min128 <= (FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) + FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))) && (FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) + FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))) <= FemuClockLimbs.max128))
  _ensures(return ==> (_Bool)_inline_pulse(FemuClockLimbs.v128 (Int64.v $(out->hi)) (UInt64.v $(out->lo)) == FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) + FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))))
  _ensures(!return ==> (out->hi == 0 && out->lo == 0));
bool femu_i128_checked_sub(femu_i128_t a, femu_i128_t b, femu_i128_t *out)
  _ensures(return == (_Bool)_inline_pulse(FemuClockLimbs.min128 <= (FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) - FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))) && (FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) - FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))) <= FemuClockLimbs.max128))
  _ensures(return ==> (_Bool)_inline_pulse(FemuClockLimbs.v128 (Int64.v $(out->hi)) (UInt64.v $(out->lo)) == FemuClockLimbs.v128 (Int64.v $(a.hi)) (UInt64.v $(a.lo)) - FemuClockLimbs.v128 (Int64.v $(b.hi)) (UInt64.v $(b.lo))))
  _ensures(!return ==> (out->hi == 0 && out->lo == 0));
/* millis * 10^6, exactly; it always fits, so the result is always true. `out` must not be NULL. */
bool femu_i128_from_millis_checked(int64_t millis, femu_i128_t *out)
  _ensures(return)
  _ensures((_Bool)_inline_pulse(FemuClockLimbs.v128 (Int64.v $(out->hi)) (UInt64.v $(out->lo)) == Int64.v $(millis) * 1000000));

/* Proleptic Gregorian civil date conversion (`1970-01-01` == day 0).
 * Domain: `year` in `[-1000000000, 1000000000]` (clamped on out-of-domain input so signed
 * 64-bit arithmetic never overflows) and `days` in `[-365242500000, 365242500000]`. */
#define FEMU_CIVIL_MIN_YEAR (-1000000000LL)
#define FEMU_CIVIL_MAX_YEAR (1000000000LL)
#define FEMU_CIVIL_MIN_DAYS (-365242500000LL)
#define FEMU_CIVIL_MAX_DAYS (365242500000LL)

/* The day number of a civil date and back (Howard Hinnant's algorithms), after clamping into the domain above. F*
 * `/` and `%` round toward minus infinity, as the C code does through div_euclid_i64 and rem_euclid_i64. */
_include_pulse(FemuCivil,
  let clampi (x lo hi: int) : int = if x < lo then lo else if x > hi then hi else x
  let days_of (year month day: int) : int =
    let year = clampi year (-1000000000) 1000000000 in
    let month = clampi month 1 12 in
    let day = clampi day 1 31 in
    let y = if month <= 2 then year - 1 else year in
    let era = y / 400 in
    let yoe = y % 400 in
    let mp = (month + 9) % 12 in
    let doy = (153 * mp + 2) / 5 + day - 1 in
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy in
    era * 146097 + doe - 719468
  let clamp_days (days: int) : int = clampi days (-365242500000) 365242500000
  let doe_of (days: int) : int = (clamp_days days + 719468) % 146097
  let era_of (days: int) : int = (clamp_days days + 719468) / 146097
  (* Within an era: the year of the era and the day of that year (from March 1). *)
  let yoe_d (doe: int) : int = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  let doy_d (doe: int) : int = let yoe = yoe_d doe in doe - (365 * yoe + yoe / 4 - yoe / 100)
  let mp_d (doy: int) : int = (5 * doy + 2) / 153
  let month_d (doy: int) : int = let mp = mp_d doy in if mp < 10 then mp + 3 else mp - 9
  let day_d (doy: int) : int = doy - (153 * mp_d doy + 2) / 5 + 1
  let month_of (days: int) : int = month_d (doy_d (doe_of days))
  let day_of (days: int) : int = day_d (doy_d (doe_of days))
  let year_of (days: int) : int =
    let y = yoe_d (doe_of days) + era_of days * 400 in
    if month_of days <= 2 then y + 1 else y
  let doe_bounds (doe: int) : Lemma (requires 0 <= doe /\ doe < 146097)
    (ensures 0 <= yoe_d doe /\ yoe_d doe <= 399 /\ 0 <= doy_d doe /\ doy_d doe <= 365) = ()
  let doy_bounds (doy: int) : Lemma (requires 0 <= doy /\ doy <= 365)
    (ensures 0 <= mp_d doy /\ mp_d doy <= 11 /\ 1 <= day_d doy /\ day_d doy <= 31
             /\ 1 <= month_d doy /\ month_d doy <= 12) = ()
  let era_bounds (days: int) : Lemma (-2600000 <= era_of days /\ era_of days <= 2600000
                                      /\ 0 <= doe_of days /\ doe_of days < 146097) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

int64_t femu_days_from_civil(int64_t year, uint32_t month, uint32_t day)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuCivil.days_of (Int64.v $(year)) (UInt32.v $(month)) (UInt32.v $(day))));
/* The civil date of a day number; NULL outputs are skipped. femu_civil_parts (proved) computes all three. */
void femu_civil_from_days(int64_t days, int64_t *out_year, uint32_t *out_month, uint32_t *out_day);

/* RFC 3339 parsing and formatting (`fireemu_core_types::time::LogicalInstant` exact parity) */
/* Describes the expected token at an error offset returned by femu_parse_rfc3339. */
const char *femu_rfc3339_expected(femu_slice_t input, size_t error_offset);

femu_clock_err_t femu_parse_rfc3339(femu_slice_t input,
                                    femu_i128_t *out_instant,
                                    size_t *out_err_offset);

femu_clock_err_t femu_format_rfc3339(femu_i128_t instant,
                                     bool protobuf_shortest_fraction,
                                     char out_buf[FEMU_RFC3339_MAX_BYTES],
                                     size_t *out_len);

/* Control responses may use "nanos=" beyond the RFC 3339 range, up to the final signed millisecond. */
femu_clock_err_t femu_format_control_instant(femu_i128_t instant, char out[FEMU_RFC3339_MAX_BYTES]);

static inline bool femu_clock_extended_target(uint64_t seconds, uint32_t nanos)
  _ensures(return == (seconds > 253402300799ULL && (seconds < 9223372036854775ULL ||
                       (seconds == 9223372036854775ULL && nanos <= 807999999U))))
{
  return seconds > 253402300799ULL && (seconds < 9223372036854775ULL ||
         (seconds == 9223372036854775ULL && nanos <= 807999999U));
}

/* --- Deterministic `VirtualClock` Operations (`INV-TIME-001`) --- */

/* Start a clock at `start`, frozen or following the time source; `vc` must not be NULL. */
void femu_vclock_init_frozen(femu_vclock_t *vc, femu_i128_t start, bool has_time_source);
void femu_vclock_init_following(femu_vclock_t *vc, femu_i128_t start, femu_i128_t initial_reading);

/* Sample current clock instant; when `following`, clamps backwards `source_reading` jumps via `peak_drift` */
femu_i128_t femu_vclock_sample(femu_vclock_t *vc, femu_i128_t source_reading);

/* Live forward-only `elapsed_nanos` including unfolded drift (`VirtualClock::snapshot().elapsed_nanos`) */
femu_u128_t femu_vclock_elapsed_nanos(femu_vclock_t *vc, femu_i128_t source_reading);

femu_clock_err_t femu_vclock_advance(femu_vclock_t *vc,
                                     femu_i128_t delta_ns,
                                     femu_i128_t source_reading);

femu_clock_err_t femu_vclock_advance_to(femu_vclock_t *vc,
                                        femu_i128_t target,
                                        femu_i128_t source_reading);

femu_clock_err_t femu_vclock_set(femu_vclock_t *vc,
                                 femu_i128_t target,
                                 bool allow_backwards,
                                 femu_i128_t source_reading);

femu_clock_err_t femu_vclock_freeze(femu_vclock_t *vc, femu_i128_t source_reading);

femu_clock_err_t femu_vclock_resume_ex(femu_vclock_t *vc,
                                       bool sync_to_wall,
                                       bool allow_backwards,
                                       femu_i128_t wall_instant,
                                       femu_i128_t source_reading);

femu_clock_err_t femu_vclock_resume(femu_vclock_t *vc,
                                    bool sync_to_wall,
                                    femu_i128_t wall_instant,
                                    femu_i128_t source_reading);

/* Restrict writers AND clamp following samples within `[min_inst, max_inst]` (`clock.rs:640`) */
femu_clock_err_t femu_vclock_restrict_range(femu_vclock_t *vc,
                                            femu_i128_t min_inst,
                                            femu_i128_t max_inst,
                                            femu_i128_t source_reading);

/* Restrict to RFC 3339 `[0000-01-01T00:00:00Z, 9999-12-31T23:59:59.999999999Z]` */
femu_clock_err_t femu_vclock_restrict_rfc3339_range(femu_vclock_t *vc, femu_i128_t source_reading);

/* `SnapshotHook` capture & restore: preserves monotonic `elapsed_nanos` and `revision` */
femu_vclock_checkpoint_t femu_vclock_capture(femu_vclock_t *vc, femu_i128_t source_reading);
femu_clock_err_t femu_vclock_restore_session_time(femu_vclock_t *vc,
                                                  femu_vclock_checkpoint_t snap,
                                                  femu_i128_t source_reading);

/* --- Deterministic `(deadline, seq)` Min-Heap Virtual Timer Queue --- */

/* Empties the queue; `q` must not be NULL. */
void femu_timer_queue_init(femu_timer_queue_t *q)
  _ensures(q->count == 0 && q->next_seq == 0);
/* Adds a timer with the next sequence number and keeps the heap order, or refuses with FEMU_CLOCK_ERR_TIMER_FULL and
 * changes nothing. The pointers must not be NULL. */
femu_clock_err_t femu_timer_queue_schedule(femu_timer_queue_t *q,
                                           femu_i128_t deadline,
                                           uint64_t timer_id,
                                           uint64_t user_tag)
  _requires(q->count <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _requires(FEMU_TIMER_ORDERED(q, q->count))
  _ensures(FEMU_TIMER_ORDERED(q, q->count))
  _ensures(return == FEMU_CLOCK_OK ==> _exists(uint32_t at, at < q->count && q->heap[at].deadline.hi == deadline.hi &&
                                               q->heap[at].deadline.lo == deadline.lo &&
                                               q->heap[at].seq == _old(q->next_seq) &&
                                               q->heap[at].timer_id == timer_id && q->heap[at].user_tag == user_tag))
  _ensures(return == FEMU_CLOCK_OK || return == FEMU_CLOCK_ERR_TIMER_FULL)
  _ensures((return == FEMU_CLOCK_OK) == (_old(q->count) < FEMU_TIMER_QUEUE_MAX_ITEMS && _old(q->next_seq) != 18446744073709551615ULL))
  _ensures(return == FEMU_CLOCK_OK ==> ((_specint)q->count == (_specint)_old(q->count) + 1 && (_specint)q->next_seq == (_specint)_old(q->next_seq) + 1))
  _ensures(return != FEMU_CLOCK_OK ==> (q->count == _old(q->count) && q->next_seq == _old(q->next_seq)))
  _ensures(q->count <= FEMU_TIMER_QUEUE_MAX_ITEMS);
/* The earliest deadline, when the queue is not empty. The pointers must not be NULL. */
bool femu_timer_queue_peek_deadline(const femu_timer_queue_t *q, femu_i128_t *out_deadline)
  _requires(q->count <= FEMU_TIMER_QUEUE_MAX_ITEMS)
  _ensures(return == (q->count > 0))
  _ensures(return ==> (out_deadline->hi == q->heap[0].deadline.hi && out_deadline->lo == q->heap[0].deadline.lo))
  _ensures(!return ==> (out_deadline->hi == _old(out_deadline->hi) && out_deadline->lo == _old(out_deadline->lo)));
/* Removes the root timer into `out_entry` (when not NULL) if its deadline is at or before `now`. */
bool femu_timer_queue_pop_due(femu_timer_queue_t *q,
                              femu_i128_t now,
                              femu_timer_entry_t *out_entry);
uint32_t femu_timer_queue_run_due(femu_timer_queue_t *q,
                                  femu_i128_t now,
                                  uint32_t step_budget,
                                  femu_timer_fire_fn on_fire,
                                  void *user_ctx,
                                  bool *out_budget_exhausted);

#endif
