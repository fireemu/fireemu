#ifndef FEMU_FN_CLOCK_H
#define FEMU_FN_CLOCK_H

#include <stdint.h>
#include "pal.h"

/* Only the outbox deadline uses unsigned epoch milliseconds. */
static inline uint64_t femu_fn_clock_outbox_ms(int64_t ms)
  _ensures(ms < 0 ==> return == 0)
  _ensures(ms >= 0 ==> return == (uint64_t)ms)
{
  return ms < 0 ? 0ULL : (uint64_t)ms;
}

#include "femu_clock.h"

/* Reducing the upper limb modulo one million subtracts an integral multiple of 2^64 milliseconds. The final signed conversion therefore agrees with narrowing the floored 128-bit quotient. */
_include_pulse(FnCoreClock,
  let millis (hi lo: int) : int =
    let low = ((hi % 1000000) * 18446744073709551616 + lo) / 1000000 in
    if low >= 9223372036854775808 then low - 18446744073709551616 else low
)

static inline int64_t rt_i128_to_epoch_ms(femu_i128_t inst)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCoreClock.millis (Int64.v $(inst.hi)) (UInt64.v $(inst.lo))))
{
  int64_t rem = inst.hi % 1000000LL;
  if (rem < 0) rem += 1000000LL;
  uint64_t high = (uint64_t)rem;
  /* 2^64 = 18446744073709 * 1000000 + 551616. */
  uint64_t carry = (high * 551616ULL + inst.lo % 1000000ULL) / 1000000ULL;
  uint64_t ms = high * 18446744073709ULL + inst.lo / 1000000ULL + carry;
  if (ms < 9223372036854775808ULL) return (int64_t)ms;
  return (int64_t)(ms - 9223372036854775808ULL) - 9223372036854775807LL - 1LL;
}

typedef struct {
  femu_i128_t at;
  uint64_t now_ms;
  bool manual;
} femu_fn_schedule_time_t;

static inline femu_fn_schedule_time_t femu_fn_clock_manual(femu_i128_t now)
  _ensures(return.manual && return.at.hi == now.hi && return.at.lo == now.lo)
  _ensures((_Bool)_inline_pulse(let ms = FnCoreClock.millis (Int64.v $(now.hi)) (UInt64.v $(now.lo)) in
                                 UInt64.v $(return.now_ms) == (if ms < 0 then 0 else ms)))
{
  return (femu_fn_schedule_time_t){now, femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(now)), true};
}

/* Catch-up delivery can occur later than the scheduled occurrence. */
static inline femu_fn_schedule_time_t femu_fn_clock_due(int64_t occurrence_ms, uint64_t now_ms)
  _ensures(!return.manual && return.now_ms == now_ms)
  _ensures((_Bool)_inline_pulse(Int64.v $(return.at.hi) * 18446744073709551616 + UInt64.v $(return.at.lo) == Int64.v $(occurrence_ms) * 1000000))
{
  femu_fn_schedule_time_t scheduled = {.now_ms = now_ms, .manual = false};
  (void)femu_i128_from_millis_checked(occurrence_ms, &scheduled.at);
  return scheduled;
}

#endif
