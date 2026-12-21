#ifndef FEMU_FS_DOCUMENT_NAME_H
#define FEMU_FS_DOCUMENT_NAME_H

#include "femu_slice.h"

/* A collection path and a dot collection ID are quoted only within the full resource name budget. */
static inline bool femu_fs_document_name_quotable(uint64_t bytes)
  _ensures(return == (bytes <= 8192))
{
  return bytes <= 8192U;
}

static inline bool femu_fs_document_segment_is_collection(uint64_t index)
  _ensures(return == (index % 2 == 0))
{
  return index % 2U == 0U;
}

/* Only the slash immediately after the documents root is optional. */
static inline bool femu_fs_document_root_slash(uint64_t segments, bool empty_tail)
  _ensures(return ==> segments == 7 && empty_tail)
  _ensures(segments == 7 && empty_tail ==> return)
{
  return segments == 7U && empty_tail;
}

#endif
