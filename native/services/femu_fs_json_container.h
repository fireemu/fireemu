#ifndef FEMU_FS_JSON_CONTAINER_H
#define FEMU_FS_JSON_CONTAINER_H

#include "femu_slice.h"

/* A parsed map or array wrapper may contain only its one optional member. */
static inline bool femu_fs_json_container_keys(size_t count, bool present)
  _ensures(return <==> ((present && count == 1) || (!present && count == 0)))
{
  return present ? count == 1U : count == 0U;
}

#endif
