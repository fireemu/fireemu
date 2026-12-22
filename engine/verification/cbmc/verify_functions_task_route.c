#include <assert.h>
#include <stdbool.h>
#include "femu_functions_task_route.h"

uint8_t nondet_byte(void);

void proof_functions_task_route(void) {
  uint8_t path[8];
  for (size_t i = 0U; i < sizeof(path); i++) path[i] = nondet_byte();
  size_t length = nondet_byte();
  __CPROVER_assume(length <= sizeof(path));
  const uint8_t suffix[] = {':', 'r', 'u', 'n'};
  size_t expected = 0U;
  for (size_t i = 1U; i + sizeof(suffix) <= length; i++) {
    if (i + sizeof(suffix) != length) continue;
    bool equal = true;
    for (size_t j = 0U; j < sizeof(suffix); j++) {
      if (path[i + j] != suffix[j]) equal = false;
    }
    if (equal) expected = i;
  }
  size_t result = femu_fn_task_run_name_size(path, length);
  assert(result == expected);
  assert(result == 0U || (result < length && length - result == sizeof(suffix)));
}
