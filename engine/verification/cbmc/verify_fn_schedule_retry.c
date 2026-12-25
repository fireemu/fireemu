#include <assert.h>
#include "../../native/functions/femu_fn_schedule_retry.h"

void proof_fn_schedule_retry(bool first, uint32_t retries, uint64_t seconds, uint64_t elapsed, uint64_t delay, uint64_t raw_window) {
  unsigned __int128 ms = (unsigned __int128)seconds * 1000U;
  uint64_t window = femu_fn_schedule_millis(seconds);
  assert(window == (ms > UINT64_MAX ? UINT64_MAX : (uint64_t)ms));
  uint64_t attempts = (uint64_t)retries + 1U;
  assert(femu_fn_schedule_attempts(first, retries) == (first ? 1U : attempts > UINT32_MAX ? UINT32_MAX : attempts));
  assert(femu_fn_schedule_extend(retries, elapsed, delay, raw_window) ==
         (retries != UINT32_MAX && raw_window != 0 && (unsigned __int128)elapsed + delay <= raw_window));
  assert(femu_fn_schedule_extend(retries, elapsed, delay, window) ==
         (retries != UINT32_MAX && seconds != 0 && (unsigned __int128)elapsed + delay <= window));
}
