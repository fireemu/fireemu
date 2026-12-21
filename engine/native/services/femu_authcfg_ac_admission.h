#ifndef FEMU_AUTHCFG_AC_ADMISSION_H
#define FEMU_AUTHCFG_AC_ADMISSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  FEMU_AUTHCFG_AC_DISABLED,
  FEMU_AUTHCFG_AC_PRIVILEGED,
  FEMU_AUTHCFG_AC_MISSING,
  FEMU_AUTHCFG_AC_MALFORMED,
  FEMU_AUTHCFG_AC_VERIFY
} femu_authcfg_ac_check_t;

/* The header is read only on a single-value request to an active service without a verified privileged credential. */
static inline femu_authcfg_ac_check_t femu_authcfg_ac_header_check(bool active, bool privileged, size_t count)
  _ensures(return == (!active ? FEMU_AUTHCFG_AC_DISABLED : (privileged ? FEMU_AUTHCFG_AC_PRIVILEGED :
                      (count == 0 ? FEMU_AUTHCFG_AC_MISSING : (count == 1 ? FEMU_AUTHCFG_AC_VERIFY : FEMU_AUTHCFG_AC_MALFORMED)))))
  _ensures(return == FEMU_AUTHCFG_AC_VERIFY ==> active && !privileged && count == 1)
{
  if (!active) return FEMU_AUTHCFG_AC_DISABLED;
  if (privileged) return FEMU_AUTHCFG_AC_PRIVILEGED;
  if (count == 0U) return FEMU_AUTHCFG_AC_MISSING;
  return count == 1U ? FEMU_AUTHCFG_AC_VERIFY : FEMU_AUTHCFG_AC_MALFORMED;
}

typedef struct {
  uint8_t category;
  uint32_t failure;
  bool allowed;
  bool identity;
} femu_authcfg_ac_result_t;

/* A request carries an identity only after successful verification. Only enforced requests can be denied. */
static inline femu_authcfg_ac_result_t femu_authcfg_ac_admission(bool enforced, femu_authcfg_ac_check_t check, uint32_t failure)
  _ensures(return.identity == (check == FEMU_AUTHCFG_AC_VERIFY && failure == 0))
  _ensures(return.category == (check == FEMU_AUTHCFG_AC_PRIVILEGED ? 0 :
            ((check == FEMU_AUTHCFG_AC_DISABLED || check == FEMU_AUTHCFG_AC_MISSING) ? 1 : (return.identity ? 2 : 3))))
  _ensures(return.failure == (check == FEMU_AUTHCFG_AC_VERIFY ? failure : (return.category == 3 ? 1 : 0)))
  _ensures(return.allowed == (!enforced || check == FEMU_AUTHCFG_AC_DISABLED || return.category == 0 || return.identity))
{
  femu_authcfg_ac_result_t result = {1U, 0U, true, false};
  if (check == FEMU_AUTHCFG_AC_DISABLED) return result;
  if (check == FEMU_AUTHCFG_AC_PRIVILEGED) {
    result.category = 0U;
    return result;
  }
  if (check == FEMU_AUTHCFG_AC_VERIFY && failure == 0U) {
    result.category = 2U;
    result.identity = true;
    return result;
  }
  if (check != FEMU_AUTHCFG_AC_MISSING) {
    result.category = 3U;
    result.failure = check == FEMU_AUTHCFG_AC_VERIFY ? failure : 1U;
  }
  result.allowed = !enforced;
  return result;
}

#endif
