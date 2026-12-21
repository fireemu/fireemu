#include <assert.h>
#include "femu_auth_factor_year.h"

void proof_auth_factor_year(int64_t seconds) {
  uint32_t edge = femu_auth_factor_edge(seconds);
  assert(edge <= 2);
  assert((edge == 1) == (seconds >= -62167219200LL - 86400LL && seconds < -62167219200LL));
  assert((edge == 2) == (seconds >= 253402300800LL && seconds < 253402300800LL + 86400LL));
}
