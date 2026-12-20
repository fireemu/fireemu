#ifndef FEMU_RTDB_WS_LISTEN_H
#define FEMU_RTDB_WS_LISTEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A null tag emits an error before closing, with a reset frame only for WebSockets. Other invalid tags close silently. */
static inline int ws_listen_tag(bool tagged, bool integer, int64_t value, bool null_tag, bool poll)
  _ensures(return == (!tagged || (integer && value >= -2147483648 && value <= 2147483647) ? 0 :
                     (!null_tag ? -1 : (poll ? 1 : 2))))
{
  if (!tagged || (integer && value >= INT32_MIN && value <= INT32_MAX)) return 0;
  if (!null_tag) return -1;
  return poll ? 1 : 2;
}

/* A remove has no query or permission check. Otherwise only a nonempty object is parsed and retained. */
static inline int ws_listen_query(bool remove, bool object, size_t fields)
  _ensures(return == (remove ? -1 : (object && fields > 0 ? 1 : 0)))
{
  if (remove) return -1;
  return object && fields > 0U ? 1 : 0;
}

/* An index miss rejects a GET. A tagged listen falls back to an unfiltered window and receives a warning. */
static inline int ws_listen_index(bool filtered, bool get, bool tagged, bool missing, _out bool *warning)
  _ensures(return == (!filtered || (!get && !tagged) ? 0 : (missing ? (get ? -1 : 0) : 1)))
  _ensures(*warning == (filtered && !get && tagged && missing))
{
  *warning = false;
  if (!filtered || (!get && !tagged)) return 0;
  if (!missing) return 1;
  if (get) return -1;
  *warning = true;
  return 0;
}

/* A supplied hash takes precedence, including an explicit empty string. */
static inline bool ws_listen_initial(bool supplied, bool matches, bool nonempty)
  _ensures(return == (supplied ? !matches : nonempty))
{
  if (supplied) return !matches;
  return nonempty;
}

#endif
