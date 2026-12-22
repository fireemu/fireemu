#ifndef FEMU_STORAGE_GLOB_CURSOR_H
#define FEMU_STORAGE_GLOB_CURSOR_H

#include "pal.h"
#include <stdbool.h>

/* Version cursors use a separate order. A glob applies its lower bound even outside the requested prefix. */
static inline bool femu_storage_glob_cursor(bool versions, bool token, bool glob, bool in_prefix, _out bool *by_name)
  _ensures(*by_name == (!versions && token && glob))
  _ensures(return == (!versions && token && (glob || in_prefix)))
{
  *by_name = !versions && token && glob;
  return *by_name || (!versions && token && in_prefix);
}

#endif
