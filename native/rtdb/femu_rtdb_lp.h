#ifndef FEMU_RTDB_LP_H
#define FEMU_RTDB_LP_H

#include "femu_slice.h"

/* Four base64 characters per three bytes, rounding up the 16 MiB message limit. */
static inline bool femu_rtdb_lp_fits(uint32_t waiting, uint32_t incoming, uint32_t count)
  _ensures(return == (count < 65536 && waiting <= 22369624 && incoming <= 22369624 - waiting))
{
  return count < 65536U && waiting <= 22369624U && incoming <= 22369624U - waiting;
}
#endif
