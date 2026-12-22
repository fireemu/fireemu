#ifndef FEMU_AUTH_MFA_IMPORT_DISPLAY_H
#define FEMU_AUTH_MFA_IMPORT_DISPLAY_H

#include "femu_slice.h"

/* Rust reads the four optional strings in this order before checking the factor kind. */
static inline uint32_t femu_auth_mfa_import_error(bool id_ok, bool name_ok, bool time_ok, bool phone_ok)
  _ensures(return <= 4)
  _ensures((return == 1) == !id_ok)
  _ensures((return == 2) == (id_ok && !name_ok))
  _ensures((return == 3) == (id_ok && name_ok && !time_ok))
  _ensures((return == 4) == (id_ok && name_ok && time_ok && !phone_ok))
  _ensures((return == 0) == (id_ok && name_ok && time_ok && phone_ok))
{
  if (!id_ok) return 1U;
  if (!name_ok) return 2U;
  if (!time_ok) return 3U;
  if (!phone_ok) return 4U;
  return 0U;
}

#endif
