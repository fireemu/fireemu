#include <assert.h>
#include "../../tools/femu_cli_hub_clients.h"

void proof_cli_hub_clients(uint64_t used, uint64_t incoming) {
  bool fits = femu_hub_response_fits(used, incoming);
  assert(fits == (incoming <= 1048576 && used <= 1048576 - incoming));
  if (fits) assert(used + incoming <= 1048576);
}
