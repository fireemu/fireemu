#ifndef FEMU_AUTH_MFA_BATCH_H
#define FEMU_AUTH_MFA_BATCH_H

#include "femu_slice.h"

/* The store checks every enrollment ID before checking any display name. */
static inline uint32_t femu_auth_mfa_batch_error(bool duplicate_id, bool control_name)
  _ensures(return <= 2)
  _ensures((return == 1) == duplicate_id)
  _ensures((return == 2) == (!duplicate_id && control_name))
  _ensures((return == 0) == (!duplicate_id && !control_name))
{
  if (duplicate_id) return 1U;
  if (control_name) return 2U;
  return 0U;
}

#endif
