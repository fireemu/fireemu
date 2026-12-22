#ifndef FEMU_RTDB_RULES_DATUM_SCAN_H
#define FEMU_RTDB_RULES_DATUM_SCAN_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Read a node's text at its exact byte offset, including the empty suffix of the pool. */
static inline const uint8_t *node_text(_array const uint8_t *pool, size_t index)
  _requires(index <= pool._length)
  _ensures(return == pool + index)
{
  return pool + index;
}

#endif
