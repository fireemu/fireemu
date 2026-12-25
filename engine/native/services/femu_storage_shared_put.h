#ifndef FEMU_STORAGE_SHARED_PUT_H
#define FEMU_STORAGE_SHARED_PUT_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* A named GCS JSON PUT replaces metadata regardless of how the object's bytes are stored. */
static inline bool femu_storage_shared_put(bool gcs_object, size_t name_length, bool put)
  _ensures(return == (gcs_object && name_length > 0 && put))
{
  return put && gcs_object && name_length != 0U;
}

#endif
