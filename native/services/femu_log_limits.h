#ifndef FEMU_LOG_LIMITS_H
#define FEMU_LOG_LIMITS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only an Origin has a scheme and may have a trailing slash. */
static inline bool femu_log_authority(size_t len, bool origin, bool http, bool https, bool slash, _out size_t *lo, _out size_t *hi)
  _ensures(return == (!origin || (http ? len >= 7 : https && len >= 8)))
  _ensures(!return ==> (*lo == 0 && *hi == 0))
  _ensures(return ==> (*lo == (origin ? (http ? 7 : 8) : 0) && *lo <= *hi && *hi <= len))
  _ensures(return ==> *hi == (origin && slash && len > *lo ? len - 1 : len))
{
  size_t start = origin ? (http ? 7U : 8U) : 0U;
  if ((origin && !http && !https) || start > len) {
    *lo = 0U;
    *hi = 0U;
    return false;
  }
  *lo = start;
  *hi = origin && slash && len > start ? len - 1U : len;
  return true;
}

/* A colon belongs to the host inside brackets. Otherwise it starts the port. */
static inline size_t femu_log_host_end(_array const uint8_t *host, size_t len, bool bracket)
  _requires(len <= host._length)
  _ensures(return <= len)
  _ensures(return < len ==> host[return] == (bracket ? 93 : 58))
  _ensures(_forall(size_t j, j < return ==> host[j] != (bracket ? 93 : 58)))
{
  uint8_t delimiter = bracket ? 93U : 58U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= host._length && delimiter == (bracket ? 93 : 58))
    _invariant(_forall(size_t j, j < i ==> host[j] != delimiter))
    _decreases(len - i)
  {
    if (host[i] == delimiter) return i;
    i++;
  }
  return len;
}

/* A port may be absent. An empty but present port must still go through the decimal parser. */
static inline bool femu_log_port(size_t len, size_t end, bool bracket, bool colon, _out bool *present, _out size_t *start)
  _requires(end <= len)
  _ensures(return == (!bracket || (end < len && (len - end == 1 || colon))))
  _ensures(*present == (return && len - end > (bracket ? 1 : 0)))
  _ensures(*start <= len)
  _ensures(*start == (*present ? end + (bracket ? 2 : 1) : 0))
{
  *present = false;
  *start = 0U;
  if (bracket && end == len) return false;
  size_t suffix = bracket ? end + 1U : end;
  if (suffix == len) return true;
  if (bracket && !colon) return false;
  *present = true;
  *start = suffix + 1U;
  return true;
}

/* Consume or release one owned slot at a time, including any left at shutdown. */
static inline bool femu_log_take_slot(size_t pos, size_t count, _out size_t *slot, _out size_t *next)
  _ensures(return == (pos < count))
  _ensures(*slot == (return ? pos : 0))
  _ensures(*next == (return ? pos + 1 : pos))
  _ensures(return ==> (*slot < count && *next <= count))
{
  if (pos < count) {
    *slot = pos;
    *next = pos + 1U;
    return true;
  }
  *slot = 0U;
  *next = pos;
  return false;
}

/* -1 skips polling altogether while replay is still queued. */
static inline int femu_log_poll(bool pending, size_t pos, size_t count)
  _ensures(return == (!pending ? 20 : pos < count ? -1 : 0))
{
  if (!pending) return 20;
  return pos < count ? -1 : 0;
}

/* The optional metadata fields precede a possible preexisting user field in the four-slot array. */
static inline size_t femu_log_meta_layout(bool emulator, bool function, bool user, _out size_t *fn_at, _out size_t *type_at)
  _ensures(*fn_at == (emulator ? 1 : 0))
  _ensures(*type_at == *fn_at + (function ? 1 : 0))
  _ensures(return == *type_at + (user ? 1 : 0))
  _ensures(*fn_at <= *type_at && *type_at <= return && return <= 3)
{
  size_t fn = emulator ? 1U : 0U;
  size_t type = function ? fn + 1U : fn;
  *fn_at = fn;
  *type_at = type;
  return user ? type + 1U : type;
}

/* CLOCK_MONOTONIC is nonnegative. Saturate if a very large value cannot be expressed in milliseconds. */
static inline int64_t femu_log_millis(int64_t seconds, uint32_t nanos)
  _ensures(seconds < 0 ==> return == 0)
  _ensures(seconds >= 0 ==> (_specint)return == ((_specint)seconds * 1000 + (_specint)nanos / 1000000 > 9223372036854775807 ?
           9223372036854775807 : (_specint)seconds * 1000 + (_specint)nanos / 1000000))
{
  if (seconds < 0) return 0;
  int64_t part = (int64_t)(nanos / 1000000U);
  if (seconds > (INT64_MAX - part) / 1000) return INT64_MAX;
  return seconds * 1000 + part;
}

static inline int64_t femu_log_deadline(int64_t now, uint32_t timeout)
  _ensures((_specint)return == ((_specint)now + timeout > 9223372036854775807 ? 9223372036854775807 : (_specint)now + timeout))
{
  if (now > INT64_MAX - (int64_t)timeout) return INT64_MAX;
  return now + (int64_t)timeout;
}

#endif
