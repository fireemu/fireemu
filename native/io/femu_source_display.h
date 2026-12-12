#ifndef FEMU_SOURCE_DISPLAY_H
#define FEMU_SOURCE_DISPLAY_H

#include <stdbool.h>
#include "pal.h"

/* The display command reads the original string from the retained document. */
static inline bool femu_source_from_document(bool inspection, bool string_value)
  _ensures(return == (inspection && string_value))
{
  return inspection && string_value;
}

#endif
