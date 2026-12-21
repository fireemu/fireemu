#ifndef FEMU_CLI_DIAGNOSTIC_H
#define FEMU_CLI_DIAGNOSTIC_H

#include <stdbool.h>
#include "pal.h"

static inline bool femu_capture_stream(bool fifo, bool socket_sink)
  _ensures(return == (fifo || socket_sink))
{
  return fifo || socket_sink;
}

static inline bool femu_forward_ready(bool ready, bool writable, bool failed)
  _ensures(return == (ready && writable && !failed))
{
  return ready && writable && !failed;
}

#endif
