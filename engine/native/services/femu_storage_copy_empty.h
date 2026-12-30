#ifndef FEMU_STORAGE_COPY_EMPTY_H
#define FEMU_STORAGE_COPY_EMPTY_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* Copies retain explicit empty strings for both optional headers. Other operations retain their own field policy. */
static inline bool femu_storage_empty_header(bool copy, bool preserve, bool text, size_t length)
  _ensures(return == ((copy || preserve) && text && length == 0))
{
  return (copy || preserve) && text && length == 0U;
}

/* A partial metadata update leaves the empty marker of an omitted header unchanged. */
static inline bool femu_storage_patch_empty(bool previous, bool present, bool replace, bool copy, bool preserve,
                                            bool text, size_t length)
  _ensures(return == (!present && !replace ? previous : (copy || preserve) && text && length == 0))
{
  if (!present && !replace) return previous;
  return femu_storage_empty_header(copy, preserve, text, length);
}

#endif
