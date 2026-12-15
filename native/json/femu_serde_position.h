#ifndef FEMU_SERDE_POSITION_H
#define FEMU_SERDE_POSITION_H

#include <stddef.h>
#include "pal.h"

/* A peek includes the offending byte, except at EOF. */
static inline size_t femu_serde_peek_position(size_t cursor, size_t length)
  _ensures(return <= length)
  _ensures(cursor < length ==> return == cursor + 1)
  _ensures(cursor >= length ==> return == length)
{
  return cursor < length ? cursor + 1U : length;
}

#endif
