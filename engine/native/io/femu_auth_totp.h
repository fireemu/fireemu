#ifndef FEMU_AUTH_TOTP_H
#define FEMU_AUTH_TOTP_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* `auth.totp.digits` (reference `config.rs` 7123): 6..=8. */
static inline bool femu_auth_totp_digits_ok(uint64_t digits)
  _ensures(return == (digits >= 6 && digits <= 8))
{
  return digits >= 6ULL && digits <= 8ULL;
}

/* `auth.totp.windowSteps` (reference `config.rs` 7125): 0..=10. */
static inline bool femu_auth_totp_window_ok(uint64_t window_steps)
  _ensures(return == (window_steps <= 10))
{
  return window_steps <= 10ULL;
}

#endif
