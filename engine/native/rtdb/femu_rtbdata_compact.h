#ifndef FEMU_RTBDATA_COMPACT_H
#define FEMU_RTBDATA_COMPACT_H

#include "femu_rtbdata_members.h"

/* Compact the last member of each sorted run in place. A write never overtakes the item being read. */
static inline bool rtbdata_compact_last(size_t count, size_t index, bool equal_next, size_t *kept, _out size_t *slot)
  _requires(index < count && *kept <= index)
  _ensures(return == (index + 1 == count || !equal_next))
  _ensures(*slot == _old(*kept) && *slot <= index)
  _ensures(*kept == (_specint)_old(*kept) + (return ? 1 : 0) && *kept <= index + 1 && *kept <= count)
{
  *slot = *kept;
  if (index + 1U < count && equal_next) return false;
  *kept = *kept + 1U;
  return true;
}

/* Record the surviving reserved names, including whether the surviving .value is null. */
static inline void rtbdata_compact_name(rtbdata_member_t name, bool is_null, bool *value, bool *null_value,
                                        bool *server, bool *priority)
  _ensures(*value == (_old(*value) || name == RTB_MEMBER_VALUE))
  _ensures(*server == (_old(*server) || name == RTB_MEMBER_SERVER))
  _ensures(*priority == (_old(*priority) || name == RTB_MEMBER_PRIORITY))
  _ensures(*null_value == (name == RTB_MEMBER_VALUE ? is_null : _old(*null_value)))
{
  if (name == RTB_MEMBER_VALUE) {
    *value = true;
    *null_value = is_null;
  } else if (name == RTB_MEMBER_SERVER) {
    *server = true;
  } else if (name == RTB_MEMBER_PRIORITY) {
    *priority = true;
  }
}

/* Under allocation pressure, shift only strictly greater predecessors. A tie terminates the shift. */
static inline bool rtbdata_insert_shift(size_t index, int order, size_t *cursor, _out size_t *dest)
  _requires(*cursor <= index)
  _ensures(return == (_old(*cursor) > 0 && order > 0))
  _ensures(*dest == _old(*cursor) && *dest <= index)
  _ensures(return ==> (*cursor + 1 == *dest && *cursor < index))
  _ensures(!return ==> *cursor == _old(*cursor))
{
  (void)index;
  *dest = *cursor;
  if (*cursor == 0U || order <= 0) return false;
  *cursor = *cursor - 1U;
  return true;
}

#endif
