#include "femu_ps_clock.h"

/* Stub: the tests of PS-4 are written first. */
int64_t femu_ps_time_add(int64_t at, int64_t delta) { (void)at; (void)delta; return 0; }
int64_t femu_ps_time_sub(int64_t a, int64_t b) { (void)a; (void)b; return 0; }
int64_t femu_ps_seconds_to_nanos(int64_t seconds) { (void)seconds; return 0; }
int64_t femu_ps_backoff_double(int64_t backoff, int64_t maximum) { (void)backoff; (void)maximum; return 0; }
uint32_t femu_ps_backoff_steps(uint32_t delivery_attempt) { (void)delivery_attempt; return 0U; }
bool femu_ps_retention_lapsed(int64_t now, int64_t published, int64_t retention) {
  (void)now; (void)published; (void)retention; return false;
}
uint64_t femu_ps_clock_offset_add(uint64_t offset, uint64_t wall_before, uint64_t wall_now) {
  (void)wall_before; (void)wall_now; return offset;
}
int64_t femu_ps_clock_delivery_at(int64_t logical, uint64_t offset) { (void)offset; return logical; }
#ifndef C2PULSE
femu_ps_times_t femu_ps_times(int64_t logical, int64_t delivery) { femu_ps_times_t t = {logical, delivery}; return t; }
femu_ps_times_t femu_ps_times_logical(int64_t now) { return femu_ps_times(now, now); }
int64_t femu_ps_times_at(femu_ps_times_t times, uint8_t clock) { (void)clock; return times.logical; }
femu_ps_stamp_t femu_ps_stamp_now(femu_ps_times_t times) { femu_ps_stamp_t s = {times.logical, 0U}; return s; }
femu_ps_stamp_t femu_ps_stamp_after(femu_ps_times_t times, uint8_t clock, int64_t after) {
  (void)clock; (void)after; return femu_ps_stamp_now(times);
}
bool femu_ps_stamp_due(femu_ps_stamp_t stamp, femu_ps_times_t times) { (void)stamp; (void)times; return false; }
int64_t femu_ps_stamp_on(femu_ps_stamp_t stamp, femu_ps_times_t times, uint8_t clock) {
  (void)times; (void)clock; return stamp.at;
}
bool femu_ps_stamp_eq(femu_ps_stamp_t a, femu_ps_stamp_t b) { (void)a; (void)b; return false; }
int64_t femu_ps_retry_backoff(int64_t minimum, int64_t maximum, uint32_t delivery_attempt) {
  (void)minimum; (void)maximum; (void)delivery_attempt; return 0;
}
void femu_ps_delivery_clock_init(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                 bool stands_still) {
  clock->logical = logical; clock->wall_nanos = wall_nanos; clock->offset_nanos = 0U; clock->still = stands_still;
}
int64_t femu_ps_delivery_clock_observe(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                       bool stands_still) {
  (void)clock; (void)wall_nanos; (void)stands_still; return logical;
}
int64_t femu_ps_delivery_clock_offset(const femu_ps_delivery_clock_t *clock) { (void)clock; return 0; }
femu_ps_times_t femu_ps_delivery_clock_times(femu_ps_delivery_clock_t *clock, int64_t logical, uint64_t wall_nanos,
                                             bool stands_still) {
  (void)clock; (void)wall_nanos; (void)stands_still; return femu_ps_times(logical, logical);
}
#endif
