#include "../tools/femu_cli_init.h"
#include <assert.h>

int main(void) {
  for (unsigned mask = 0; mask < 32; mask++) {
    bool only = femu_init_reference_only(mask & 1, mask & 2, mask & 4, mask & 8, mask & 16);
    assert(only == (mask == 9 || mask == 17 || mask == 25));
  }
  return 0;
}
