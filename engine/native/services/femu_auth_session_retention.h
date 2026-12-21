#ifndef FEMU_AUTH_SESSION_RETENTION_H
#define FEMU_AUTH_SESSION_RETENTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Reserve live sign-ins, a request in flight and the optional new enrollment before retaining old sessions. */
static inline size_t femu_auth_enrollment_room(size_t live, size_t reserved, bool add, size_t limit)
  _ensures((_specint)return == ((_specint)live + (_specint)reserved + (add ? 1 : 0) >= (_specint)limit ? 0 :
                                (_specint)limit - (_specint)live - (_specint)reserved - (add ? 1 : 0)))
{
  if (live >= limit || reserved >= limit - live) return 0U;
  size_t room = limit - live - reserved;
  return add ? room - 1U : room;
}

/* Empty input needs no allocation. Both index and expiry arrays must fit before allocating either. */
static inline uint32_t femu_auth_enrollment_arrays(size_t count, size_t index_limit, size_t expiry_limit)
  _ensures(return == (count == 0 ? 0 : (count > index_limit || count > expiry_limit ? 1 : 2)))
  _ensures((return == 2) == (count > 0 && count <= index_limit && count <= expiry_limit))
{
  if (count == 0U) return 0U;
  return count > index_limit || count > expiry_limit ? 1U : 2U;
}

/* Prefer expired entries to live entries. Within each class use the earliest timestamp and session id. */
static inline bool femu_auth_enrollment_victim(bool old_expired, bool expired, bool earlier)
  _ensures(return == (expired != old_expired ? expired : earlier))
{
  if (expired != old_expired) return expired;
  return earlier;
}

/* Deleting an index shifts exactly the suffix that follows it, preserving all remaining pairs. */
static inline bool femu_auth_enrollment_tail(size_t victim, size_t count, _out size_t *from, _out size_t *tail)
  _ensures(return == (victim < count))
  _ensures((_specint)*from == (return ? (_specint)victim + 1 : 0))
  _ensures((_specint)*tail == (return ? (_specint)count - (_specint)victim - 1 : 0))
  _ensures(return ==> ((_specint)*from + (_specint)*tail == (_specint)count && *tail < count))
{
  *from = 0U;
  *tail = 0U;
  if (victim >= count) return false;
  *from = victim + 1U;
  *tail = count - (victim + 1U);
  return true;
}

/* A wide next-period timestamp can need a borrow when subtracting elapsed seconds. Saturate only after subtraction. */
static inline uint64_t femu_auth_enrollment_delay(uint64_t high, uint64_t low, uint64_t elapsed)
  _ensures((_specint)return == ((_specint)high * 18446744073709551616 + low <= elapsed ? 0 :
      ((_specint)high * 18446744073709551616 + low - elapsed > 18446744073709551615 ? 18446744073709551615 :
       (_specint)high * 18446744073709551616 + low - elapsed)))
{
  if (high == 0U) return low > elapsed ? low - elapsed : 0U;
  if (high > 1U || low >= elapsed) return UINT64_MAX;
  return UINT64_MAX - (elapsed - low - 1U);
}

/* The interval is whole at the epoch, at a period boundary and before the epoch. */
static inline int64_t femu_auth_enrollment_remaining(int64_t seconds, int64_t period)
  _ensures((_specint)return == (period <= 0 ? 0 : (seconds < 0 ? (_specint)period : (_specint)period - (_specint)seconds % (_specint)period)))
  _ensures(period > 0 ==> (return > 0 && return <= period))
{
  if (period <= 0) return 0;
  if (seconds < 0) return period;
  return period - seconds % period;
}

/* Only an enrolled TOTP factor with a nonempty secret contributes a code to the emulator listing. */
static inline bool femu_auth_enrollment_display(bool object, bool phone, size_t secret_length)
  _ensures(return == (object && !phone && secret_length > 0))
{
  return object && !phone && secret_length != 0U;
}

#endif
