#include <assert.h>
#include "../../native/io/femu_auth_totp.h"

uint64_t nondet_u64(void);

void proof_auth_totp(void) {
  uint64_t digits = nondet_u64();
  bool d_ok = femu_auth_totp_digits_ok(digits);
  assert(d_ok == (digits >= 6ULL && digits <= 8ULL));

  uint64_t window = nondet_u64();
  bool w_ok = femu_auth_totp_window_ok(window);
  assert(w_ok == (window <= 10ULL));
}
