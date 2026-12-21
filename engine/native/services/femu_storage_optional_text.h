#ifndef FEMU_STORAGE_OPTIONAL_TEXT_H
#define FEMU_STORAGE_OPTIONAL_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* Uploads and GCS updates retain explicit empty strings. A missing PATCH member inherits the stored presence. */
static inline bool femu_storage_optional_text(bool previous, bool supplied, bool text, bool replace, bool preserve_empty, size_t length)
  _ensures(return == ((supplied && text && (replace || preserve_empty || length > 0)) || (!supplied && !replace && previous)))
{
  if (!supplied) return !replace && previous;
  return text && (replace || preserve_empty || length > 0U);
}

#endif
