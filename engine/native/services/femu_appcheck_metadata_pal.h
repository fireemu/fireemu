#ifndef FEMU_APPCHECK_METADATA_PAL_H
#define FEMU_APPCHECK_METADATA_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* The configuration view counts encoded bytes, including any embedded zero bytes. */
static inline bool femu_appcheck_metadata_size(size_t bytes, bool project)
  _ensures(return == (bytes > 0U && bytes <= (project ? 63U : 256U)))
{
  return bytes != 0U && bytes <= (project ? 63U : 256U);
}

#endif
