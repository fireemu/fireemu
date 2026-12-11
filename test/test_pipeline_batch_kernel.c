#include <assert.h>
#include <stdint.h>
#include "../native/services/femu_pipeline_pal.h"

int main(void) {
  assert(!femu_pipeline_batch_cut(0U, UINT64_MAX, false));
  assert(!femu_pipeline_batch_cut(0U, 1048560U, true));
  assert(femu_pipeline_batch_cut(0U, 1048561U, true));
  assert(!femu_pipeline_batch_cut(524280U, 524280U, true));
  assert(femu_pipeline_batch_cut(524280U, 524281U, true));
  assert(!femu_pipeline_batch_cut(1048560U, 0U, true));
  assert(femu_pipeline_batch_cut(1048561U, 0U, true));
  assert(femu_pipeline_sat_add(2U, 3U) == 5U);
  assert(femu_pipeline_sat_add(UINT64_MAX - 1U, 1U) == UINT64_MAX);
  assert(femu_pipeline_sat_add(UINT64_MAX - 1U, 2U) == UINT64_MAX);
  return 0;
}
