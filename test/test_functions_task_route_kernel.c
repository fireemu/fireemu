#include <string.h>
#include "test_check.h"
#include "femu_functions_task_route.h"

int main(void) {
  static const uint8_t suffix[] = {':', 'r', 'u', 'n'};
  uint8_t name[260];
  for (size_t length = 0U; length + sizeof(suffix) <= sizeof(name); length++) {
    memset(name, 'x', length);
    memcpy(name + length, suffix, sizeof(suffix));
    CHECK(femu_fn_task_run_name_size(name, length) == 0U);
    for (size_t i = 0U; i < sizeof(suffix); i++) {
      for (unsigned b = 0U; b < 256U; b++) {
        name[length + i] = (uint8_t)b;
        CHECK(femu_fn_task_run_name_size(name, length + sizeof(suffix)) == (b == suffix[i] ? length : 0U));
      }
      name[length + i] = suffix[i];
    }
  }
  return 0;
}
