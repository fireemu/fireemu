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

static inline bool femu_wc_continue(bool streaming, bool ended, uint64_t acknowledged, uint64_t terminal)
  _ensures(return == (streaming && (!ended || acknowledged < terminal)))
{
  return streaming && (!ended || acknowledged < terminal);
}

/* Close a streaming response periodically so the next GET can acknowledge its cursor. */
static inline bool femu_wc_window_open(uint64_t cursor, uint64_t acknowledged, uint64_t retained)
  _ensures(return == (retained < 8388608 && (_specint)cursor < (_specint)acknowledged + 1024))
{
  return retained < 8388608U && (cursor <= acknowledged || cursor - acknowledged < 1024U);
}

#endif
