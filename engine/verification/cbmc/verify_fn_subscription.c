#include <assert.h>
#include "femu_fn_subscription.h"

void proof_fn_subscription(bool strict, uint8_t generation) {
  uint8_t naming = femu_fn_subscription_generation(strict, generation);
  if (!strict || generation != 2U) {
    assert(naming == 1U);
  } else {
    assert(naming == 2U);
  }
}

#ifdef FEMU_SUBSCRIPTION_TEST
int main(void) {
  for (unsigned generation = 0; generation <= UINT8_MAX; ++generation) {
    proof_fn_subscription(false, (uint8_t)generation);
    proof_fn_subscription(true, (uint8_t)generation);
  }
  return 0;
}
#endif
