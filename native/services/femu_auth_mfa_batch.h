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

/* Shape errors are field-specific and precede validation of the account itself. */
static inline uint32_t femu_auth_batch_shape_error(bool provider, bool array, bool objects)
  _ensures(return <= 4)
  _ensures((return == 0) == (array && objects))
  _ensures((return == 1) == (!provider && !array))
  _ensures((return == 2) == (!provider && array && !objects))
  _ensures((return == 3) == (provider && !array))
  _ensures((return == 4) == (provider && array && !objects))
{
  if (!array) return provider ? 3U : 1U;
  if (!objects) return provider ? 4U : 2U;
  return 0U;
}

/* Both profiles decode timestamps. Only strict decodes the two byte fields that follow. */
static inline uint32_t femu_auth_batch_byte_count(bool strict)
  _ensures((return == 2) == strict)
  _ensures((return == 0) == !strict)
{
  return strict ? 2U : 0U;
}

/* Batch import and emulator queries read fields on any valid JSON value. Other account routes expect an object. */
static inline uint32_t femu_auth_account_json_issue(bool any_json, bool parsed, bool object)
  _ensures(return <= 2)
  _ensures((return == 0) == (parsed && (any_json || object)))
  _ensures((return == 1) == (!any_json && (!parsed || !object)))
  _ensures((return == 2) == (any_json && !parsed))
{
  if (any_json) return parsed ? 0U : 2U;
  return parsed && object ? 0U : 1U;
}

#endif
