#ifndef FEMU_AUTHCFG_AC_COMPACT_H
#define FEMU_AUTHCFG_AC_COMPACT_H

#include "femu_authcfg_ac_storage.h"

typedef struct {
  bool valid;
  size_t count;
  size_t move;
} femu_authcfg_ac_removal_t;

/* Removing element i shifts exactly the following elements and frees the former last slot. */
static inline femu_authcfg_ac_removal_t femu_authcfg_ac_removal(size_t i, size_t count, size_t width, size_t limit)
  _ensures(return.valid == (i < count && width > 0 && (_specint)count * (_specint)width <= (_specint)limit))
  _ensures(!return.valid ==> (return.count == count && return.move == 0))
  _ensures(return.valid ==> (return.count == count - 1 && i <= return.count && return.move <= limit))
  _ensures(return.valid ==> (_specint)return.move == ((_specint)count - 1 - (_specint)i) * (_specint)width)
{
  femu_authcfg_ac_removal_t result = {false, count, 0U};
  if (i >= count || femu_authcfg_ac_extent(count, width, limit) == 0U) return result;
  result.valid = true;
  result.count = count - 1U;
  result.move = (result.count - i) * width;
  return result;
}

/* After a removal the next project occupies the old slot. With no removal the cursor advances once. */
static inline size_t femu_authcfg_ac_reset_next(size_t i, size_t before, size_t after)
  _ensures(return == (i >= after ? after : (after < before ? i : i + 1)))
  _ensures(return <= after)
  _ensures((i < before && after <= before) ==> after - return < before - i)
{
  if (i >= after) return after;
  if (after < before) return i;
  return i + 1U;
}

typedef enum {
  FEMU_AUTHCFG_AC_EXCLUDED,
  FEMU_AUTHCFG_AC_NO_ROOM,
  FEMU_AUTHCFG_AC_RESERVE,
  FEMU_AUTHCFG_AC_FILL
} femu_authcfg_ac_reset_task_t;

/* Draw no entropy and reserve no space for excluded projects. The first included one reserves the whole stage. */
static inline femu_authcfg_ac_reset_task_t femu_authcfg_ac_reset_task(bool included, bool allocated, size_t count, size_t width, size_t limit)
  _ensures(return == (!included ? FEMU_AUTHCFG_AC_EXCLUDED : (allocated ? FEMU_AUTHCFG_AC_FILL :
            ((count == 0 || width == 0 || (_specint)count * (_specint)width > (_specint)limit) ?
              FEMU_AUTHCFG_AC_NO_ROOM : FEMU_AUTHCFG_AC_RESERVE))))
{
  if (!included) return FEMU_AUTHCFG_AC_EXCLUDED;
  if (allocated) return FEMU_AUTHCFG_AC_FILL;
  if (femu_authcfg_ac_extent(count, width, limit) == 0U) return FEMU_AUTHCFG_AC_NO_ROOM;
  return FEMU_AUTHCFG_AC_RESERVE;
}

#endif
