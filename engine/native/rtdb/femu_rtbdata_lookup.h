#ifndef FEMU_RTBDATA_LOOKUP_H
#define FEMU_RTBDATA_LOOKUP_H

#include "femu_rtdb_query.h"

typedef enum {
  RTB_LOOKUP_MISSING,
  RTB_LOOKUP_KEY,
  RTB_LOOKUP_PRIORITY,
  RTB_LOOKUP_VALUE,
  RTB_LOOKUP_DESCENDANT
} rtbdata_lookup_t;

/* A missing child fails the lookup. A key-ordered child is present but carries no index payload. */
static inline rtbdata_lookup_t rtbdata_lookup_source(bool exists, femu_rtdb_order_t order)
  _ensures(return == (!exists ? RTB_LOOKUP_MISSING :
                      (order == FEMU_RTDB_ORDER_PRIORITY ? RTB_LOOKUP_PRIORITY :
                       (order == FEMU_RTDB_ORDER_VALUE ? RTB_LOOKUP_VALUE :
                        (order == FEMU_RTDB_ORDER_CHILD ? RTB_LOOKUP_DESCENDANT : RTB_LOOKUP_KEY)))))
{
  if (!exists) return RTB_LOOKUP_MISSING;
  if (order == FEMU_RTDB_ORDER_PRIORITY) return RTB_LOOKUP_PRIORITY;
  if (order == FEMU_RTDB_ORDER_VALUE) return RTB_LOOKUP_VALUE;
  if (order == FEMU_RTDB_ORDER_CHILD) return RTB_LOOKUP_DESCENDANT;
  return RTB_LOOKUP_KEY;
}

/* Hash ordering and priority queries must agree on exactly which payload to compare. */
static inline femu_rtdb_index_kind_t rtbdata_priority_tag(femu_rtdb_priority_kind_t kind)
  _ensures(return == (kind == FEMU_RTDB_PRIORITY_NUMBER ? FEMU_RTDB_INDEX_NUMBER :
                      (kind == FEMU_RTDB_PRIORITY_STRING ? FEMU_RTDB_INDEX_STRING : FEMU_RTDB_INDEX_ABSENT)))
{
  if (kind == FEMU_RTDB_PRIORITY_NUMBER) return FEMU_RTDB_INDEX_NUMBER;
  if (kind == FEMU_RTDB_PRIORITY_STRING) return FEMU_RTDB_INDEX_STRING;
  return FEMU_RTDB_INDEX_ABSENT;
}

#endif
