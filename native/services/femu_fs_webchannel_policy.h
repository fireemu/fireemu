#ifndef FEMU_FS_WEBCHANNEL_POLICY_H
#define FEMU_FS_WEBCHANNEL_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* A refused replacement cannot acknowledge an array from the session. */
static inline uint64_t femu_wc_backchannel_cursor(bool admitted, uint64_t requested)
  _ensures(admitted ==> return == requested)
  _ensures(!admitted ==> return == 0)
{
  return admitted ? requested : 0U;
}

#endif
