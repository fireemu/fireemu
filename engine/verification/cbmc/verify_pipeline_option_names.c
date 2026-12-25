#include <assert.h>
#include "../../native/services/femu_pipeline_option_names.h"

void proof_pipeline_option_names(bool index_mode, bool text, bool strict, bool unsupported) {
  assert(femu_pipeline_index_mode(index_mode, text) == (index_mode && text));
  uint32_t refusal = femu_pipeline_stage_option_refusal(strict, unsupported);
  assert((refusal == 0U) == (!strict && !unsupported));
  assert((refusal == 1U) == (!strict && unsupported));
  assert((refusal == 2U) == strict);
}
