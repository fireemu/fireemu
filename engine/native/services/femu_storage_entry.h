#ifndef FEMU_STORAGE_ENTRY_H
#define FEMU_STORAGE_ENTRY_H
#include <stddef.h>
#include <stdbool.h>
#include "pal.h"

static inline size_t femu_storage_entry_length(size_t length, bool prefix, bool slash)
  _ensures(return <= length)
  _ensures(prefix && slash && length > 0 ==> return == length - 1)
  _ensures(!prefix || !slash || length == 0 ==> return == length)
{
  if (length > 0U && prefix && slash) return length - 1U;
  return length;
}
#endif
