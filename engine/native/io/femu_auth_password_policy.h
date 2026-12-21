#ifndef FEMU_AUTH_PASSWORD_POLICY_H
#define FEMU_AUTH_PASSWORD_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* `parse_password_constraints` (config.rs 483-505): minimum password length is 6..=30, and an explicit
 * maximum password length must lie in min_len..=4096. */

static inline bool femu_auth_password_min_len_ok(uint32_t min_len)
  _ensures(return == (min_len >= 6 && min_len <= 30))
{
  return min_len >= 6U && min_len <= 30U;
}

static inline bool femu_auth_password_max_len_ok(uint32_t min_len, uint32_t max_len)
  _requires(min_len >= 6 && min_len <= 30)
  _ensures(return == (max_len >= min_len && max_len <= 4096))
{
  return max_len >= min_len && max_len <= 4096U;
}

#endif /* FEMU_AUTH_PASSWORD_POLICY_H */
