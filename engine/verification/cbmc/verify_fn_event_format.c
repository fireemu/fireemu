#include <assert.h>
#include "../../native/functions/femu_fn_event_format.h"

void proof_fn_event_format(uint8_t generation, bool strict, bool standalone, bool runner_binary) {
  bool binary = femu_fn_event_binary(generation, strict, standalone, runner_binary);
  if (generation != 2U) assert(!binary);
  else if (!standalone) assert(binary == strict);
  else assert(binary == runner_binary);
}
