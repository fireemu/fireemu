#include <assert.h>
#include <stddef.h>
#include "../../native/services/femu_auth.c"

size_t nondet_size_t(void);

/* Every slot selects the route of its public file. All other size_t indices must be safe and return NULL. */
void proof_auth_extra_routes(void) {
  size_t index = nondet_size_t();
  assert(femu_auth_extra_route_count() == 4U);
  femu_auth_route_fn_t route = femu_auth_extra_route_at(index);
  if (index == 0U) assert(route == femu_auth_public_route);
  else if (index == 1U) assert(route == femu_auth_providers_route);
  else if (index == 2U) assert(route == femu_auth_config_route);
  else if (index == 3U) assert(route == femu_auth_tenant_route);
  else assert(route == NULL);
}
