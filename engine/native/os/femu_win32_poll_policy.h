#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Local events use the reactor's READ, WRITE and EOF bits. Winsock supplies socket events separately. */
static inline uint32_t femu_win_pipe_events(bool pipe, bool rd, bool wr, bool data, bool closed)
  _ensures(return == (!pipe ? 0 : wr ? 2 : !rd ? 0 : closed ? 4 : data ? 1 : 0))
{
  if (!pipe) return 0;
  if (wr) return 2;
  if (!rd) return 0;
  if (closed) return 4;
  return data ? 1 : 0;
}
