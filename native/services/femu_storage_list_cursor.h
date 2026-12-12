#ifndef FEMU_STORAGE_LIST_CURSOR_H
#define FEMU_STORAGE_LIST_CURSOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline uint64_t femu_storage_page_limit(bool parsed, uint64_t value)
  _ensures(return <= 1000)
  _ensures(parsed && value <= 1000 ==> return == value)
  _ensures(!parsed || value > 1000 ==> return == 1000)
{
  return parsed && value < 1000U ? value : 1000U;
}

/* An empty page can resume at a visible object. A missing or folded name restarts at the first object. */
static inline size_t femu_storage_empty_cursor(size_t first, size_t candidate, bool exact, bool prefix)
  _ensures(return == (exact && !prefix ? candidate : first))
{
  return exact && !prefix ? candidate : first;
}

#endif
