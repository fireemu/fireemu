#ifndef FEMU_RTDB_WS_PARAMS_H
#define FEMU_RTDB_WS_PARAMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The sentinel 6 denotes a missing JSON member. Check the flag and name even if there is no bound value. */
static inline int ws_param_bound(uint32_t value, uint32_t name, uint32_t flag)
  _ensures(return == ((flag != 6 && flag != 1) || (name != 6 && name != 0 && name != 3) ? -1 :
                     (value == 6 ? 0 : (value == 4 || value == 5 ? -1 : 1))))
{
  if (flag != 6U && flag != 1U) return -1;
  if (name != 6U && name != 0U && name != 3U) return -1;
  if (value == 6U) return 0;
  return value == 4U || value == 5U ? -1 : 1;
}

/* With no explicit key, an inclusive lower bound and an exclusive upper bound use the minimum key. */
static inline uint32_t ws_param_key(bool start, bool explicit_key, bool minimum, bool maximum,
                                    bool has_flag, bool flag, _out bool *inclusive)
  _ensures(*inclusive == (!has_flag || flag))
  _ensures(return == (!explicit_key ? (start == *inclusive ? 0 : 1) : (minimum ? 0 : (maximum ? 1 : 2))))
{
  *inclusive = !has_flag || flag;
  if (!explicit_key) return start == *inclusive ? 0U : 1U;
  if (minimum) return 0U;
  return maximum ? 1U : 2U;
}

/* Reject unknown fields and malformed index or direction values before parsing child paths. */
static inline int ws_param_order(size_t known, size_t fields, uint32_t index, uint32_t side,
                                 bool key, bool value, bool priority)
  _ensures(return == (known != fields || (index != 6 && index != 3) || (side != 6 && side != 3) ? -1 :
                     (key ? 1 : (value ? 2 : (index != 6 && !priority ? 3 : 0)))))
{
  if (known != fields || (index != 6U && index != 3U) || (side != 6U && side != 3U)) return -1;
  if (key) return 1;
  if (value) return 2;
  return index != 6U && !priority ? 3 : 0;
}

/* A double is malformed. An integer outside the unsigned positive range returns an invalid-parameters reply. */
static inline int ws_param_limit(bool number, bool floating, int64_t value, bool right, bool left,
                                 _out uint32_t *limit)
  _ensures(return == (number && floating ? -1 : (!number || value < 1 || value > 4294967295 ? -2 :
                     (right ? 2 : (left ? 1 : -1)))))
  _ensures(return < 0 ==> *limit == 0)
  _ensures(return > 0 ==> ((_specint)*limit == (_specint)value && *limit > 0))
{
  *limit = 0U;
  if (number && floating) return -1;
  if (!number || value < 1 || value > 4294967295LL) return -2;
  if (!right && !left) return -1;
  *limit = (uint32_t)value;
  return right ? 2 : 1;
}

/* A direct priority GET uses its scalar view even if the request also supplied a query. */
static inline int ws_param_view(bool filtered, bool get, bool priority)
  _ensures(return == (filtered && (!get || !priority) ? 2 : (priority ? 1 : 0)))
{
  if (filtered && (!get || !priority)) return 2;
  return priority ? 1 : 0;
}

/* Distinguish null, an empty object and an object assembled from the selected children. */
static inline int ws_param_result(size_t count, bool get, bool limited)
  _ensures(return == (count > 0 ? 2 : (get || !limited ? 1 : 0)))
{
  if (count) return 2;
  return get || !limited ? 1 : 0;
}

/* A cancellation includes an explicit name only for a named bound and emits true for an absent bound. */
static inline int ws_param_cancel(bool present, uint32_t key, bool inclusive, _out bool *include)
  _ensures(return == (!present ? 0 : (key == 2 ? 2 : 1)))
  _ensures(*include == (!present || inclusive))
{
  *include = !present || inclusive;
  if (!present) return 0;
  return key == 2U ? 2 : 1;
}

#endif
