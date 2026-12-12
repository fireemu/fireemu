#ifndef FEMU_TOML_TABLES_H
#define FEMU_TOML_TABLES_H

#include <stdbool.h>
#include "pal.h"

/* A child header belongs to the last row. A bare header cannot reopen the array itself. */
static inline bool femu_toml_visit_row(bool array, bool child, bool has_row)
  _ensures(return == (array && child && has_row))
{
  return array && child && has_row;
}

#endif
