#include <assert.h>
#include "femu_ps_provision.h"

void proof_ps_provision(bool topic, bool subscription, bool matches) {
  uint8_t action = femu_ps_provision_action(topic, subscription, matches);
  assert((action == FEMU_PS_PROVISION_CONFLICT) == (subscription && !matches));
  assert((action == FEMU_PS_PROVISION_REUSE) == (subscription && matches));
  assert((action == FEMU_PS_PROVISION_SUB) == (topic && !subscription));
  assert((action == FEMU_PS_PROVISION_BOTH) == (!topic && !subscription));
}

#ifdef FEMU_PROVISION_TEST
int main(void) {
  for (unsigned i = 0U; i < 8U; ++i) proof_ps_provision(i & 1U, i & 2U, i & 4U);
  return 0;
}
#endif
