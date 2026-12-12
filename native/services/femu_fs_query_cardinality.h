#ifndef FEMU_FS_QUERY_CARDINALITY_H
#define FEMU_FS_QUERY_CARDINALITY_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A structured query accepts at most one collection selector. An aggregation requires at least one operator. */
static inline bool femu_fs_query_cardinality_error(bool aggregation, uint64_t count)
  _ensures(aggregation ==> (return == (count == 0)))
  _ensures(!aggregation ==> (return == (count > 1)))
{
  return aggregation ? count == 0U : count > 1U;
}

#endif
