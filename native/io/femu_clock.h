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
  _ensures(return >= 28U && return <= 31U);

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

femu_i128_t femu_i128_from_sec_nanos(int64_t unix_secs, uint32_t subsec_nanos);
bool femu_i128_checked_add(femu_i128_t a, femu_i128_t b, femu_i128_t *out);
bool femu_i128_checked_sub(femu_i128_t a, femu_i128_t b, femu_i128_t *out);
bool femu_i128_from_millis_checked(int64_t millis, femu_i128_t *out);

/* Proleptic Gregorian civil date conversion (`1970-01-01` == day 0).
 * Domain: `year` in `[-1000000000, 1000000000]` (clamped on out-of-domain input so signed
 * 64-bit arithmetic never overflows) and `days` in `[-365242500000, 365242500000]`. */
#define FEMU_CIVIL_MIN_YEAR (-1000000000LL)
#define FEMU_CIVIL_MAX_YEAR (1000000000LL)
#define FEMU_CIVIL_MIN_DAYS (-365242500000LL)
#define FEMU_CIVIL_MAX_DAYS (365242500000LL)

int64_t femu_days_from_civil(int64_t year, uint32_t month, uint32_t day);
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

void femu_timer_queue_init(femu_timer_queue_t *q);
femu_clock_err_t femu_timer_queue_schedule(femu_timer_queue_t *q,
                                           femu_i128_t deadline,
                                           uint64_t timer_id,
                                           uint64_t user_tag);
bool femu_timer_queue_peek_deadline(const femu_timer_queue_t *q, femu_i128_t *out_deadline);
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
