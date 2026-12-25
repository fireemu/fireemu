#ifndef FEMU_RTDB_SERVER_DISPATCH_H
#define FEMU_RTDB_SERVER_DISPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Mark a failed socket before invoking the finish callback, so recursive drains cannot finish it again. */
static inline bool port_begin_finish(bool *finishing, bool failed)
  _ensures(return == (!_old(*finishing) && failed))
  _ensures(*finishing == (_old(*finishing) || failed))
{
  if (*finishing || !failed) return false;
  *finishing = true;
  return true;
}

/* A closed socket is disconnected immediately. After reaping alone the poll list needs another pass. */
static inline int port_drain_action(bool closed, bool reaped)
  _ensures(return == (closed ? 2 : (reaped ? 1 : 0)))
{
  if (closed) return 2;
  return reaped ? 1 : 0;
}

/* The receiver uses a negative result for an internal failure and a positive close code for a protocol failure. */
static inline int port_message_action(int code, _out uint16_t *close)
  _requires(code <= 65535)
  _ensures(return == (code < 0 ? -1 : (code == 0 ? 0 : 1)))
  _ensures((_specint)*close == (code > 0 ? (_specint)code : 0))
{
  *close = 0U;
  if (code <= 0) return code < 0 ? -1 : 0;
  *close = (uint16_t)code;
  return 1;
}

/* A routing error declines the upgrade. A protocol version error is reported only after a successful handshake. */
static inline int port_upgrade(bool valid, bool accepted, bool v5)
  _ensures(return == (!valid ? -1 : (!accepted ? 0 : (v5 ? 2 : 1))))
{
  if (!valid) return -1;
  if (!accepted) return 0;
  return v5 ? 2 : 1;
}

/* Classify the raw path, before the REST router interprets percent escapes. */
static inline int port_route(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return == (len == 4 && path[0] == 47 && path[1] == 46 ?
                     (path[2] == 119 && path[3] == 115 ? 1 : (path[2] == 108 && path[3] == 112 ? 2 : 0)) : 0))
{
  if (len != 4U || path[0] != '/' || path[1] != '.') return 0;
  if (path[2] == 'w' && path[3] == 's') return 1;
  return path[2] == 'l' && path[3] == 'p' ? 2 : 0;
}

/* Only the first Content-Type is moved out of the ordinary response header list. */
static inline bool port_take_header(bool taken, bool content, size_t used, size_t at, size_t total, _out size_t *next)
  _requires(used <= at && at < total)
  _ensures(return == (!taken && content))
  _ensures(*next == (return ? used : used + 1) && *next <= at + 1 && *next <= total)
{
  (void)at;
  (void)total;
  if (!taken && content) {
    *next = used;
    return true;
  }
  *next = used + 1U;
  return false;
}

/* The unsigned serial is shared by all namespaces and wraps after the last 64-bit id. */
static inline uint64_t port_subscription_serial(uint64_t prior)
  _ensures(return == (prior == 18446744073709551615 ? 0 : prior + 1))
{
  if (prior == UINT64_MAX) return 0U;
  return prior + 1U;
}

/* On a queue limit remove the provisional subscription and answer with HTTP 500. On a write failure close instead. */
static inline int port_initial(uint32_t result)
  _ensures(return == (result == 2 ? 1 : (result == 1 ? -1 : 0)))
{
  if (result == 2U) return 1;
  return result == 1U ? -1 : 0;
}

#endif
