#ifndef FEMU_AUTH_ARTIFACT_DIAGNOSTIC_H
#define FEMU_AUTH_ARTIFACT_DIAGNOSTIC_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Check the enrollment time before requiring a factor type. */
static inline uint32_t femu_auth_artifact_diagnostic(bool valid_time, bool phone, bool totp)
  _ensures(!valid_time ==> return == 1)
  _ensures(valid_time && !phone && !totp ==> return == 2)
  _ensures(valid_time && (phone || totp) ==> return == 0)
{
  if (!valid_time) return 1U;
  if (!phone && !totp) return 2U;
  return 0U;
}

#endif
