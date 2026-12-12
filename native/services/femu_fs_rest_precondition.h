#ifndef FEMU_FS_REST_PRECONDITION_H
#define FEMU_FS_REST_PRECONDITION_H

#include "femu_slice.h"

/* Select only the message for a write precondition that already failed. */
static inline uint32_t femu_fs_rest_precondition_kind(bool exists_conflict, bool missing_document,
                                                      bool update_time_mismatch, bool document_route)
  _ensures(return <= 4)
  _ensures(((return == 1) == exists_conflict))
  _ensures(((return == 2) == (!exists_conflict && missing_document && !document_route)))
  _ensures(((return == 3) == (!exists_conflict && missing_document && document_route)))
  _ensures(((return == 4) == (!exists_conflict && !missing_document && update_time_mismatch)))
  _ensures(((return == 0) == (!exists_conflict && !missing_document && !update_time_mismatch)))
{
  if (exists_conflict) return 1U;
  if (missing_document) return document_route ? 3U : 2U;
  if (update_time_mismatch) return 4U;
  return 0U;
}

#endif
