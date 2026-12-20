#include "femu_ps_clock.h"

/* --- C-with-PAL kernels --- */

int64_t femu_ps_time_add(int64_t at, int64_t delta)
  _ensures((_specint)return == FEMU_PS_SAT64((_specint)at + (_specint)delta))
  _ensures(delta >= 0 ==> return >= at)
  _ensures(delta <= 0 ==> return <= at)
  _ensures((delta >= 0 && at <= 9223372036854775807LL - delta) ==> return == at + delta)
  _ensures((delta < 0 && at >= (-9223372036854775807LL - 1) - delta) ==> return == at + delta)
{
  if (delta >= 0) {
    if (at > 9223372036854775807LL - delta) {
      return 9223372036854775807LL;
    }
    return at + delta;
  }
  if (at < (-9223372036854775807LL - 1) - delta) {
    return (-9223372036854775807LL - 1);
  }
  return at + delta;
}

int64_t femu_ps_time_sub(int64_t a, int64_t b)
  _ensures((_specint)return == FEMU_PS_SAT64((_specint)a - (_specint)b))
  _ensures(b >= 0 ==> return <= a)
  _ensures(b <= 0 ==> return >= a)
  _ensures((b >= 0 && a >= (-9223372036854775807LL - 1) + b) ==> return == a - b)
  _ensures((b < 0 && a <= 9223372036854775807LL + b) ==> return == a - b)
{
  if (b >= 0) {
    if (a < (-9223372036854775807LL - 1) + b) {
      return (-9223372036854775807LL - 1);
    }
    return a - b;
  }
  if (a > 9223372036854775807LL + b) {
    return 9223372036854775807LL;
  }
  return a - b;
}

int64_t femu_ps_seconds_to_nanos(int64_t seconds)
  _ensures((seconds >= -9223372036LL && seconds <= 9223372036LL) ==> return == seconds * 1000000000LL)
  _ensures(seconds > 9223372036LL ==> return == 9223372036854775807LL)
  _ensures(seconds < -9223372036LL ==> return == (-9223372036854775807LL - 1))
{
  if (seconds > 9223372036LL) {
    return 9223372036854775807LL;
  }
  if (seconds < -9223372036LL) {
    return (-9223372036854775807LL - 1);
  }
  return seconds * 1000000000LL;
}

int64_t femu_ps_backoff_double(int64_t backoff, int64_t maximum)
  _requires(backoff >= 0 && maximum >= 0)
  _ensures(return >= 0 && return <= maximum)
  _ensures(backoff <= maximum / 2 ==> return == backoff * 2)
  _ensures(backoff > maximum / 2 ==> return == maximum)
{
  if (backoff > maximum / 2) {
    return maximum;
  }
  return backoff * 2;
}

uint32_t femu_ps_backoff_steps(uint32_t delivery_attempt)
  _ensures(return <= 127)
  _ensures(delivery_attempt == 0 ==> return == 0)
  _ensures((delivery_attempt >= 1 && delivery_attempt <= 128) ==> return == delivery_attempt - 1)
  _ensures(delivery_attempt > 128 ==> return == 127)
{
  if (delivery_attempt == 0U) {
    return 0U;
  }
  if (delivery_attempt > 128U) {
    return 127U;
  }
  return delivery_attempt - 1U;
}

bool femu_ps_retention_lapsed(int64_t now, int64_t published, int64_t retention)
  _ensures(retention <= 0 ==> !return)
  _ensures((retention > 0 && now >= published && now - published >= retention) ==> return)
  _ensures((retention > 0 && now >= published && now - published < retention) ==> !return)
  _ensures((retention > 0 && now < published) ==> !return)
{
  if (retention <= 0) {
    return false;
  }
  if (now < published) {
    return false;
  }
  /* `now - published` beyond the end of the type is longer than any window. */
  if (published < 0 && now > 9223372036854775807LL + published) {
    return true;
  }
  return now - published >= retention;
}

uint64_t femu_ps_clock_offset_add(uint64_t offset, uint64_t wall_before, uint64_t wall_now)
  _ensures(return == FEMU_PS_OFFSET_ADD(offset, wall_before, wall_now))
  _ensures(return >= offset)
  _ensures(wall_now <= wall_before ==> return == offset)
  _ensures((wall_now > wall_before && wall_now - wall_before <= 18446744073709551615ULL - offset) ==>
           return == offset + (wall_now - wall_before))
{
  if (wall_now <= wall_before) {
    return offset;
  }
  uint64_t passed = wall_now - wall_before;
  if (passed > 18446744073709551615ULL - offset) {
    return 18446744073709551615ULL;
  }
  return offset + passed;
}

int64_t femu_ps_clock_delivery_at(int64_t logical, uint64_t offset)
  _ensures((_specint)return == FEMU_PS_DELIVERY_AT(logical, offset))
  _ensures(return >= logical)
  _ensures((offset <= 9223372036854775807ULL && logical <= 9223372036854775807LL - (int64_t)offset) ==>
           return == logical + (int64_t)offset)
{
  if (offset > 9223372036854775807ULL) {
    /* More than the whole positive range: only a negative instant can absorb part of it. */
    if (logical >= 0) {
      return 9223372036854775807LL;
    }
    uint64_t rest = offset - 9223372036854775808ULL;
    /* `logical + 2^63` is in 0..2^63 - 1; the sum is within range while `rest` fits what is left above it. */
    int64_t lifted = logical + 9223372036854775807LL + 1;
    if (rest > (uint64_t)(9223372036854775807LL - lifted)) {
      return 9223372036854775807LL;
    }
    return lifted + (int64_t)rest;
  }
  int64_t ahead = (int64_t)offset;
  if (logical > 9223372036854775807LL - ahead) {
    return 9223372036854775807LL;
  }
  return logical + ahead;
}

/* --- Readings and stamps --- */

femu_ps_times_t femu_ps_times(int64_t logical, int64_t delivery) {
  femu_ps_times_t times = {logical, delivery < logical ? logical : delivery};
  return times;
}

femu_ps_times_t femu_ps_times_logical(int64_t now) {
  return femu_ps_times(now, now);
}

int64_t femu_ps_times_at(femu_ps_times_t times, uint8_t clock) {
  return clock == FEMU_PS_CLOCK_DELIVERY ? times.delivery : times.logical;
}

femu_ps_stamp_t femu_ps_stamp_now(femu_ps_times_t times) {
  femu_ps_stamp_t stamp = {times.logical, FEMU_PS_CLOCK_LOGICAL};
  return stamp;
}

femu_ps_stamp_t femu_ps_stamp_after(femu_ps_times_t times, uint8_t clock, int64_t after) {
  femu_ps_stamp_t stamp = {femu_ps_time_add(femu_ps_times_at(times, clock), after), clock};
  return stamp;
}

bool femu_ps_stamp_due(femu_ps_stamp_t stamp, femu_ps_times_t times) {
  return stamp.at <= femu_ps_times_at(times, stamp.clock);
}

int64_t femu_ps_stamp_on(femu_ps_stamp_t stamp, femu_ps_times_t times, uint8_t clock) {
  if (stamp.clock == clock) return stamp.at;
  /* `DeliveryTimes::convert`: the same distance from now on the other clock. */
  int64_t delta = femu_ps_time_sub(femu_ps_times_at(times, clock), femu_ps_times_at(times, stamp.clock));
  return femu_ps_time_add(stamp.at, delta);
}

bool femu_ps_stamp_eq(femu_ps_stamp_t a, femu_ps_stamp_t b) {
  return a.at == b.at && a.clock == b.clock;
}

int64_t femu_ps_retry_backoff(int64_t minimum, int64_t maximum, uint32_t delivery_attempt) {
  if (minimum <= 0 || maximum <= 0) return 0;
  int64_t backoff = minimum;
  uint32_t steps = femu_ps_backoff_steps(delivery_attempt);
  uint32_t i = 0U;
  while (i < steps && backoff < maximum)
    _invariant(i <= steps && backoff > 0 && maximum > 0 && minimum > 0 && steps <= 127)
    _invariant((_Bool)_inline_pulse(UInt32.v $(steps) == PsClock.steps (UInt32.v $(delivery_attempt))))
    _invariant((_Bool)_inline_pulse(PsClock.backoff (Int64.v $(backoff)) (Int64.v $(maximum)) (UInt32.v $(steps) - UInt32.v $(i)) ==
      PsClock.backoff (Int64.v $(minimum)) (Int64.v $(maximum)) (PsClock.steps (UInt32.v $(delivery_attempt)))))
    _decreases(steps - i)
  {
    backoff = femu_ps_backoff_double(backoff, maximum);
    i++;
  }
  return backoff;
}

/* --- The delivery clock --- */

void femu_ps_delivery_clock_init(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                 bool stands_still) {
  clock->logical = logical;
  clock->wall_nanos = wall_nanos;
  clock->offset_nanos = 0U;
  clock->still = stands_still;
}

int64_t femu_ps_delivery_clock_observe(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                       bool stands_still) {
  if (logical < clock->logical) {
    femu_ps_delivery_clock_init(clock, logical, wall_nanos, stands_still);
    return logical;
  }
  /* The interval since the last reading ran in the mode of that reading. */
  if (clock->still) clock->offset_nanos = femu_ps_clock_offset_add(clock->offset_nanos, clock->wall_nanos, wall_nanos);
  clock->still = stands_still;
  clock->logical = logical;
  if (wall_nanos > clock->wall_nanos) clock->wall_nanos = wall_nanos;
  return femu_ps_clock_delivery_at(clock->logical, clock->offset_nanos);
}

int64_t femu_ps_delivery_clock_offset(const femu_ps_delivery_clock_t *clock) {
  return clock->offset_nanos > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)clock->offset_nanos;
}

femu_ps_times_t femu_ps_delivery_clock_times(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                             bool stands_still) {
  int64_t delivery = femu_ps_delivery_clock_observe(clock, logical, wall_nanos, stands_still);
  return femu_ps_times(logical, delivery);
}
