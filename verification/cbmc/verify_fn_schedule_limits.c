#include <assert.h>
#include "../../native/functions/femu_fn_schedule_limits.h"

void proof_fn_schedule_limits(bool strict, uint32_t count, bool fractional, uint64_t minimum, uint64_t maximum) {
  uint8_t expected = maximum < minimum ? 3U : 0U;
  if (fractional) expected = 2U;
  if (count >= 6U) expected = 1U;
  assert(femu_fn_schedule_refusal(strict, count, fractional, minimum, maximum) == (strict ? expected : 0U));
}
