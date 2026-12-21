#include <assert.h>
#include "../../native/services/femu_pipeline_pal.h"

void proof_pipeline_week(uint32_t weekday, uint32_t start) {
  __CPROVER_assume(weekday >= 1U && weekday <= 7U);
  __CPROVER_assume(start >= 1U && start <= 7U);
  uint32_t offset = femu_pipeline_week_offset(weekday, start);
  assert(offset < 7U);
  assert(offset == (weekday + 7U - start) % 7U);
}
