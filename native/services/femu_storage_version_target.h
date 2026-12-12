#ifndef FEMU_STORAGE_VERSION_TARGET_H
#define FEMU_STORAGE_VERSION_TARGET_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_storage_retry_live(bool strict, bool selected, bool found)
  _ensures(return == (!strict && selected && !found))
{
  return selected && !found && !strict;
}
#endif
