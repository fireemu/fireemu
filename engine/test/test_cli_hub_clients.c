#include <assert.h>
#include "../tools/femu_cli_hub_clients.h"

int main(void) {
  assert(femu_hub_response_fits(0, 0));
  assert(femu_hub_response_fits(0, 1048576));
  assert(femu_hub_response_fits(1048576, 0));
  assert(femu_hub_response_fits(1048575, 1));
  assert(!femu_hub_response_fits(1048575, 2));
  assert(!femu_hub_response_fits(1048577, 0));
  assert(!femu_hub_response_fits(UINT64_MAX, 1));
  assert(!femu_hub_response_fits(1, UINT64_MAX));
  return 0;
}
