#ifndef FEMU_RTDB_ROOT_H
#define FEMU_RTDB_ROOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reserve one byte for the slash without adding to a potentially maximal length. */
static inline bool femu_rtdb_root_key_fits(size_t length, uint32_t limit)
  _ensures(return == (length < limit))
{
  return length < limit;
}

#endif
