#ifndef FEMU_FS_REFERENCE_DIAGNOSTIC_H
#define FEMU_FS_REFERENCE_DIAGNOSTIC_H

#include "femu_slice.h"

/* The backend distinguishes an incomplete resource from a malformed descendant
 * path only after the reference reaches the minimum number of segments. */
static inline uint32_t femu_fs_reference_error_kind(bool missing_resource_parts, bool improper_descendant,
                                                   bool has_doc_separator)
  _ensures(((return == 0) == (!missing_resource_parts && !improper_descendant)))
  _ensures(((return == 1) == (missing_resource_parts || (improper_descendant && !has_doc_separator))))
  _ensures(((return == 2) == (!missing_resource_parts && improper_descendant && has_doc_separator)))
  _ensures(return <= 2)
{
  if (missing_resource_parts) return 1U;
  if (!improper_descendant) return 0U;
  return has_doc_separator ? 2U : 1U;
}

#endif
