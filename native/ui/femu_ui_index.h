#ifndef FEMU_UI_INDEX_H
#define FEMU_UI_INDEX_H

#include <stdbool.h>
#include "pal.h"

/* Only a file on the default database overrides firestore.indexFile. */
static inline bool femu_ui_use_config_index(bool configured, bool has_default_file)
  _ensures(return == (configured && !has_default_file))
{
  return configured && !has_default_file;
}

#endif
