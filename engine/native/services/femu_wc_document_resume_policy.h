#ifndef FEMU_WC_DOCUMENT_RESUME_POLICY_H
#define FEMU_WC_DOCUMENT_RESUME_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_WC_RESUME_RESET 0U
#define FEMU_WC_RESUME_ACCEPT 1U
#define FEMU_WC_RESUME_REFUSE 2U

/* A decoded token may suppress the initial document only at the authenticated current version. */
static inline uint32_t femu_wc_resume_action(bool valid, bool refuse_invalid, bool signed_format,
                                             uint64_t version,
                                             uint64_t current_version)
  _ensures((!valid && (refuse_invalid || signed_format)) ==> return == 2)
  _ensures((valid && version == current_version) ==> return == 1)
  _ensures(((!valid && !refuse_invalid && !signed_format) || (valid && version != current_version)) ==> return == 0)
{
  if (!valid && (refuse_invalid || signed_format)) return FEMU_WC_RESUME_REFUSE;
  if (valid && version == current_version) return FEMU_WC_RESUME_ACCEPT;
  return FEMU_WC_RESUME_RESET;
}

#endif
