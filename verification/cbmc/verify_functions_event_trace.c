#include <assert.h>
#include "femu_functions_event_trace.h"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
size_t nondet_size(void);

void proof_functions_event_trace(void) {
  bool strict = nondet_bool(), remote_config = nondet_bool();
  uint8_t generation = nondet_byte();
  bool enabled = femu_fn_event_trace_enabled(strict, generation, remote_config);
  if (!strict || remote_config) assert(!enabled);
  else assert(enabled == (generation == 2U));

  uint8_t digits[32];
  size_t len = nondet_byte();
  __CPROVER_assume(len <= sizeof(digits));
  bool all_zero = true;
  for (size_t i = 0U; i < len; i++) {
    digits[i] = nondet_byte();
    if (digits[i] != '0') all_zero = false;
  }
  assert(femu_fn_event_trace_nonzero(digits, len) == !all_zero);
  size_t prefix = femu_fn_event_trace_prefix(digits, len);
  if (len < 2U || digits[0] != '{' || digits[len - 1U] != '}') assert(prefix == 0U);
  else assert(prefix + 1U == len && prefix != 0U);
  assert(femu_fn_event_trace_prefix(NULL, 0U) == 0U);

  size_t size = nondet_size();
  uint8_t first = nondet_byte(), last = nondet_byte();
  size_t closing = femu_fn_event_trace_object(size, first, last);
  if (size >= 2U && first == '{' && last == '}') assert(closing > 0U && closing == size - 1U);
  else assert(closing == 0U);
}
