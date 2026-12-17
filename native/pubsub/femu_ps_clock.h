#ifndef FEMU_PS_CLOCK_H
#define FEMU_PS_CLOCK_H

/* The time delivery state is kept in (reference: `fireemu_adapter_pubsub::delivery_clock`, delivery_clock.rs, and the
 * `DeliveryTimes`, `LeaseClock` and `Stamp` of `fireemu_core_pubsub::subscription`, subscription.rs:266-349).
 *
 * Ack deadlines and retry backoff exist to pass. On a logical clock that stands still (a frozen or pinned clock, every
 * test world) a deadline measured on the logical clock alone never arrives. The delivery clock is the logical clock
 * plus the wall time that passed while the logical clock stood still. A pull subscription writes its retry times and
 * lease deadlines on the delivery clock, a push subscription on the logical clock; every stamp remembers which, and
 * is judged on that clock whatever the subscription's mode is by then.
 *
 * Instants and durations are nanoseconds in an `int64_t` (instants since the Unix epoch). The reference keeps an
 * `i128`; here every sum saturates at the ends of `int64_t` instead, which the reference only does at the ends of
 * `i128`. An instant within 292 years of 1970 and a duration the API admits (at most 31 days) never reach either end.
 *
 * The state machine never reads a clock itself: the caller passes one reading of both clocks (`femu_ps_times_t`). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_PS_TIME_MAX INT64_MAX
#define FEMU_PS_TIME_MIN INT64_MIN
#define FEMU_PS_NANOS_PER_SECOND 1000000000LL

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* `at + delta`, saturating at both ends (`saturating_add`; a stamp's `checked_add(..).unwrap_or(MAX)`). */
/* `seconds * 10^9`, saturating (femu_ps_seconds_to_nanos). */
#define FEMU_PS_SECONDS_NANOS(s) (s > 9223372036 ? 9223372036854775807 : (s < -9223372036 ? -9223372036854775807 - 1 : (_specint)s * 1000000000))
/* `femu_ps_retention_lapsed`: a positive window that has run out between publishing and now. */
#define FEMU_PS_LAPSED(now, published, retention) (retention > 0 && now >= published && (_specint)now - (_specint)published >= retention)
#define FEMU_PS_SAT64(x) ((x) > 9223372036854775807 ? 9223372036854775807 : ((x) < -9223372036854775807 - 1 ? -9223372036854775807 - 1 : (x)))
/* The offset after a reading: the wall time since the last one added, saturating at 2^64 - 1. */
#define FEMU_PS_OFFSET_ADD(o, before, now) (now <= before ? o : (now - before > 18446744073709551615ULL - o ? 18446744073709551615ULL : o + (now - before)))
/* The delivery instant: the logical one plus the offset, saturating at INT64_MAX. */
#define FEMU_PS_DELIVERY_AT(l, off) ((_specint)(l) + (_specint)(off) > 9223372036854775807 ? 9223372036854775807 : (_specint)(l) + (_specint)(off))
int64_t femu_ps_time_add(int64_t at, int64_t delta)
  _ensures((_specint)return == FEMU_PS_SAT64((_specint)at + (_specint)delta))
  _ensures(delta >= 0 ==> return >= at)
  _ensures(delta <= 0 ==> return <= at)
  _ensures((delta >= 0 && at <= 9223372036854775807LL - delta) ==> return == at + delta)
  _ensures((delta < 0 && at >= (-9223372036854775807LL - 1) - delta) ==> return == at + delta);
/* `a - b`, saturating at both ends (`saturating_sub`). */
int64_t femu_ps_time_sub(int64_t a, int64_t b)
  _ensures((_specint)return == FEMU_PS_SAT64((_specint)a - (_specint)b))
  _ensures(b >= 0 ==> return <= a)
  _ensures(b <= 0 ==> return >= a)
  _ensures((b >= 0 && a >= (-9223372036854775807LL - 1) + b) ==> return == a - b)
  _ensures((b < 0 && a <= 9223372036854775807LL + b) ==> return == a - b);
/* Whole seconds as nanoseconds, saturating. */
int64_t femu_ps_seconds_to_nanos(int64_t seconds)
  _ensures((seconds >= -9223372036LL && seconds <= 9223372036LL) ==> return == seconds * 1000000000LL)
  _ensures(seconds > 9223372036LL ==> return == 9223372036854775807LL)
  _ensures(seconds < -9223372036LL ==> return == (-9223372036854775807LL - 1));
/* One step of the retry backoff (subscription.rs:246): twice `backoff`, at most `maximum`. */
int64_t femu_ps_backoff_double(int64_t backoff, int64_t maximum)
  _requires(backoff >= 0 && maximum >= 0)
  _ensures(return >= 0 && return <= maximum)
  _ensures(backoff <= maximum / 2 ==> return == backoff * 2)
  _ensures(backoff > maximum / 2 ==> return == maximum);
/* How many doublings the `delivery_attempt`th delivery has behind it: `attempt - 1`, at least 0, at most 127. */
uint32_t femu_ps_backoff_steps(uint32_t delivery_attempt)
  _ensures(return <= 127)
  _ensures(delivery_attempt == 0 ==> return == 0)
  _ensures((delivery_attempt >= 1 && delivery_attempt <= 128) ==> return == delivery_attempt - 1)
  _ensures(delivery_attempt > 128 ==> return == 127);
/* `is_retention_expired` (subscription.rs:786): a positive retention window has passed since publication. */
bool femu_ps_retention_lapsed(int64_t now, int64_t published, int64_t retention)
  _ensures(retention <= 0 ==> !return)
  _ensures((retention > 0 && now >= published && now - published >= retention) ==> return)
  _ensures((retention > 0 && now >= published && now - published < retention) ==> !return)
  _ensures((retention > 0 && now < published) ==> !return);
/* The delivery clock's offset after the wall clock went from `wall_before` to `wall_now` while the logical clock
 * stood still (delivery_clock.rs:64): saturating, and unchanged when the wall clock went back. */
uint64_t femu_ps_clock_offset_add(uint64_t offset, uint64_t wall_before, uint64_t wall_now)
  _ensures(return == FEMU_PS_OFFSET_ADD(offset, wall_before, wall_now))
  _ensures(return >= offset)
  _ensures(wall_now <= wall_before ==> return == offset)
  _ensures((wall_now > wall_before && wall_now - wall_before <= 18446744073709551615ULL - offset) ==>
           return == offset + (wall_now - wall_before));
/* The delivery time `offset` ahead of `logical` (delivery_clock.rs:74), saturating: never behind `logical`. */
int64_t femu_ps_clock_delivery_at(int64_t logical, uint64_t offset)
  _ensures((_specint)return == FEMU_PS_DELIVERY_AT(logical, offset))
  _ensures(return >= logical)
  _ensures((offset <= 9223372036854775807ULL && logical <= 9223372036854775807LL - (int64_t)offset) ==>
           return == logical + (int64_t)offset);

/* --- Readings and stamps --- */

typedef enum {
  FEMU_PS_CLOCK_LOGICAL = 0, /* the emulator's logical clock */
  FEMU_PS_CLOCK_DELIVERY = 1 /* the delivery clock (never behind the logical clock) */
} femu_ps_lease_clock_t;

_include_pulse(PsClock,
  let steps (a: int) : nat = if a <= 0 then 0 else if a > 128 then 127 else a - 1
  let rec backoff (b m: int) (k: nat) : Tot int (decreases k) =
    if k = 0 || b >= m then b else backoff (if b > m / 2 then m else b * 2) m (k - 1)
  let sat (x: int) : int = if x > 9223372036854775807 then 9223372036854775807 else if x < -9223372036854775808 then -9223372036854775808 else x
  let seconds_nanos (s: int) : int = if s > 9223372036 then 9223372036854775807 else if s < -9223372036 then -9223372036854775808 else s * 1000000000
  let duration_nanos (s n: int) : int = sat (seconds_nanos s + n)
  let retry (a b: int) (attempt: int) : int = if a <= 0 || b <= 0 then 0 else backoff a b (steps attempt)
);

#define FEMU_PS_AT(times, clock) ((clock) == 1 ? (times).delivery : (times).logical)

/* The clock after a reading: started again at a logical clock that went back; otherwise the wall time since the last
 * reading added to the offset when the clock stood still then, the mode and instant taken, the wall time never going
 * back. */
#define FEMU_PS_OBSERVED(clock, logical, wall, still_now) \
  ((logical < _old(clock->logical)) ? \
     (clock->logical == logical && clock->wall_nanos == wall && clock->offset_nanos == 0 && clock->still == still_now) : \
     (clock->logical == logical && clock->still == still_now && \
      clock->wall_nanos == (wall > _old(clock->wall_nanos) ? wall : _old(clock->wall_nanos)) && \
      clock->offset_nanos == (_old(clock->still) ? FEMU_PS_OFFSET_ADD(_old(clock->offset_nanos), _old(clock->wall_nanos), wall) : _old(clock->offset_nanos))))

/* One reading of both clocks (`DeliveryTimes`). Build it with `femu_ps_times`, which keeps `delivery >= logical`. */
typedef struct {
  int64_t logical;
  int64_t delivery;
} femu_ps_times_t;

/* A retry time or lease deadline with the clock it was written in (`Stamp`). */
typedef struct {
  int64_t at;
  uint8_t clock; /* femu_ps_lease_clock_t */
} femu_ps_stamp_t;

/* `DeliveryTimes::new`: `delivery` is raised to `logical` when it is behind. */
femu_ps_times_t femu_ps_times(int64_t logical, int64_t delivery)
  _ensures(return.logical == logical && return.delivery == (delivery < logical ? logical : delivery));
/* A logical-only caller: both clocks agree. */
femu_ps_times_t femu_ps_times_logical(int64_t now)
  _ensures(return.logical == now && return.delivery == now);
/* The reading of `clock`. */
int64_t femu_ps_times_at(femu_ps_times_t times, uint8_t clock)
  _ensures(return == FEMU_PS_AT(times, clock));
/* `Stamp::now`: available at once (the logical instant, which neither clock is ever behind). */
femu_ps_stamp_t femu_ps_stamp_now(femu_ps_times_t times)
  _ensures(return.at == times.logical && return.clock == 0);
/* A stamp `after` nanoseconds from now on `clock`. */
femu_ps_stamp_t femu_ps_stamp_after(femu_ps_times_t times, uint8_t clock, int64_t after)
  _ensures(return.clock == clock && (_specint)return.at == FEMU_PS_SAT64((_specint)FEMU_PS_AT(times, clock) + (_specint)after));
/* `Stamp::due`: the stamp's own clock has reached it. */
bool femu_ps_stamp_due(femu_ps_stamp_t stamp, femu_ps_times_t times)
  _ensures(return == (stamp.at <= FEMU_PS_AT(times, stamp.clock)));
/* `Stamp::on`: the instant on `clock` that is as far from now as the stamp is on its own clock. */
int64_t femu_ps_stamp_on(femu_ps_stamp_t stamp, femu_ps_times_t times, uint8_t clock)
  _ensures(stamp.clock == clock ==> return == stamp.at)
  _ensures(stamp.clock != clock ==> (_specint)return == FEMU_PS_SAT64((_specint)stamp.at +
    FEMU_PS_SAT64((_specint)FEMU_PS_AT(times, clock) - (_specint)FEMU_PS_AT(times, stamp.clock))));
bool femu_ps_stamp_eq(femu_ps_stamp_t a, femu_ps_stamp_t b)
  _ensures(return == (a.at == b.at && a.clock == b.clock));

/* `redelivery_backoff` under a retry policy (subscription.rs:234-249): zero when either bound is zero, otherwise the
 * minimum doubled once per earlier delivery up to the maximum. Both bounds are validated to 0..=600 s. */
int64_t femu_ps_retry_backoff(int64_t minimum, int64_t maximum, uint32_t delivery_attempt)
  _ensures((minimum <= 0 || maximum <= 0) ==> return == 0)
  _ensures((minimum > 0 && maximum > 0) ==> (_Bool)_inline_pulse(Int64.v $(return) ==
    PsClock.backoff (Int64.v $(minimum)) (Int64.v $(maximum)) (PsClock.steps (UInt32.v $(delivery_attempt)))));

/* --- The delivery clock (`DeliveryClock`) --- */

typedef struct {
  int64_t logical;       /* the logical instant at the last reading */
  uint64_t wall_nanos;   /* monotonic wall time at the last reading */
  uint64_t offset_nanos; /* wall time that passed while the logical clock stood still */
  bool still;            /* whether the logical clock stood still at the last reading */
} femu_ps_delivery_clock_t;

/* A delivery clock that starts at `logical`, read at `wall_nanos`, while the logical clock stands still or not. */
void femu_ps_delivery_clock_init(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                 bool stands_still)
  _ensures(clock->logical == logical && clock->wall_nanos == wall_nanos && clock->offset_nanos == 0 &&
           clock->still == stands_still);
/* `observe`: the delivery time for a new reading of the logical clock, the wall clock and the mode. The wall time
 * since the last reading counts when the clock stood still at that reading. A logical clock that went back starts the
 * delivery clock again at the rewound instant. Readings must come in the order they were taken. */
int64_t femu_ps_delivery_clock_observe(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                       bool stands_still)
  _ensures(FEMU_PS_OBSERVED(clock, logical, wall_nanos, stands_still))
  _ensures(logical < _old(clock->logical) ==> return == logical)
  _ensures(logical >= _old(clock->logical) ==> (_specint)return == FEMU_PS_DELIVERY_AT(logical, clock->offset_nanos));
/* How far the delivery clock is ahead of the logical clock, in nanoseconds (at most INT64_MAX). */
int64_t femu_ps_delivery_clock_offset(const femu_ps_delivery_clock_t *clock)
  _ensures((_specint)return == (clock->offset_nanos > 9223372036854775807ULL ? 9223372036854775807 : (_specint)clock->offset_nanos));
/* One reading of both clocks. */
femu_ps_times_t femu_ps_delivery_clock_times(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                             bool stands_still)
  _ensures(FEMU_PS_OBSERVED(clock, logical, wall_nanos, stands_still))
  _ensures(return.logical == logical)
  _ensures(logical < _old(clock->logical) ==> return.delivery == logical)
  _ensures(logical >= _old(clock->logical) ==> (_specint)return.delivery == FEMU_PS_DELIVERY_AT(logical, clock->offset_nanos));

#endif
