#include <assert.h>
#include <stdint.h>
#include "../../native/services/femu_pipeline_pal.h"
uint64_t nondet_uint64(void);
_Bool nondet_bool(void);
void proof_pipeline_batch(void) {
  uint64_t bytes = nondet_uint64(), weight = nondet_uint64();
  _Bool held = nondet_bool();
  _Bool cut = femu_pipeline_batch_cut(bytes, weight, held);
  if (!held) assert(!cut);
  if (held && bytes > 1048560U) assert(cut);
  if (held && bytes <= 1048560U) assert(cut == (weight > 1048560U - bytes));
  assert(!femu_pipeline_batch_cut(524280U, 524280U, 1));
  assert(femu_pipeline_batch_cut(524280U, 524281U, 1));
}
