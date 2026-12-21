#ifndef FEMU_RC_LIFECYCLE_H
#define FEMU_RC_LIFECYCLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Each published version has one owner in addition to its counted extra owners. */
enum { RC_LAST_OWNER, RC_STILL_OWNED, RC_TOO_MANY_OWNERS };
static inline uint32_t femu_rc_ownership(uint32_t extra, bool retain, _out uint32_t *next)
  _ensures(return == (retain ? (extra == 4294967295 ? 2 : 1) : (extra == 0 ? 0 : 1)))
  _ensures(return != 1 ==> *next == extra)
  _ensures(return == 1 ==> (_specint)*next == (retain ? (_specint)extra + 1 : (_specint)extra - 1))
{
  *next = extra;
  if (retain) {
    if (extra == UINT32_MAX) return 2U;
    *next = extra + 1U;
  } else {
    if (extra == 0U) return 0U;
    *next = extra - 1U;
  }
  return 1U;
}

/* Version zero is unpublished. Only the latest 300 positive numbers can own a ring slot. */
static inline bool femu_rc_visible(uint64_t head, uint64_t number)
  _ensures(return == (number > 0 && number <= head && (_specint)head < (_specint)number + 300))
  _ensures(return == ((head < 300 ? 1 : head - 299) <= number && number <= head))
{
  return number != 0ULL && number <= head && head - number < 300ULL;
}

/* Page size zero requests the maximum. A positive request beyond the signed wire range is invalid. */
static inline bool femu_rc_page_limit(bool present, bool parsed, uint64_t value, _out uint32_t *limit)
  _ensures(return == (!present || (parsed && value <= 2147483647)))
  _ensures(!return ==> *limit == 0)
  _ensures(return ==> (*limit > 0 && *limit <= 300))
  _ensures(return ==> *limit == (!present || value == 0 || value > 300 ? 300 : value))
{
  if (present && (!parsed || value > 2147483647ULL)) {
    *limit = 0U;
    return false;
  }
  *limit = !present || value == 0ULL || value > 300ULL ? 300U : (uint32_t)value;
  return true;
}

/* The first matching item after a full page is the next page token. Start is inclusive and end is exclusive. */
enum { RC_HISTORY_SKIP, RC_HISTORY_EMIT, RC_HISTORY_NEXT };
static inline uint32_t femu_rc_history_action(uint64_t number, uint64_t from, uint64_t last, bool early, bool late, uint32_t count, uint32_t limit)
  _ensures(return == (number > from || (last != 0 && number > last) || early || late ? 0 : count == limit ? 2 : 1))
{
  if (number > from || (last != 0ULL && number > last) || early || late) return 0U;
  return count == limit ? 2U : 1U;
}

#endif
