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

#ifndef C2PULSE
#include "femu_clock.h"

static inline int64_t rt_i128_to_epoch_ms(femu_i128_t inst) {
  __int128 v = femu_i128_to_native(inst);
  __int128 q = v / 1000000;
  __int128 r = v % 1000000;
  if (r < 0) q -= 1;
  return (int64_t)q;
}

typedef struct {
  femu_i128_t at;
  uint64_t now_ms;
  bool manual;
} femu_fn_schedule_time_t;

static inline femu_fn_schedule_time_t femu_fn_clock_manual(femu_i128_t now) {
  return (femu_fn_schedule_time_t){now, femu_fn_clock_outbox_ms(rt_i128_to_epoch_ms(now)), true};
}

/* Catch-up delivery can occur later than the scheduled occurrence. */
static inline femu_fn_schedule_time_t femu_fn_clock_due(int64_t occurrence_ms, uint64_t now_ms) {
  femu_fn_schedule_time_t scheduled = {.now_ms = now_ms, .manual = false};
  (void)femu_i128_from_millis_checked(occurrence_ms, &scheduled.at);
  return scheduled;
}
#endif

#endif
