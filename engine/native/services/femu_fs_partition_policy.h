#ifndef FEMU_FS_PARTITION_POLICY_H
#define FEMU_FS_PARTITION_POLICY_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_PARTITION_READY 0U
#define FEMU_PARTITION_ANCESTOR 1U
#define FEMU_PARTITION_NO_QUERY 2U
#define FEMU_PARTITION_BAD_COUNT 3U
#define FEMU_PARTITION_BAD_SIZE 4U

/* The request must pass these ordered checks before query validation and index planning. */
static inline uint32_t femu_fs_partition_precheck(bool ancestor, bool query, int64_t count, int64_t size)
  _ensures(ancestor ==> return == 1)
  _ensures((!ancestor && !query) ==> return == 2)
  _ensures((!ancestor && query && count <= 0) ==> return == 3)
  _ensures((!ancestor && query && count > 0 && size < 0) ==> return == 4)
  _ensures((!ancestor && query && count > 0 && size >= 0) ==> return == 0)
{
  if (ancestor) return FEMU_PARTITION_ANCESTOR;
  if (!query) return FEMU_PARTITION_NO_QUERY;
  if (count <= 0LL) return FEMU_PARTITION_BAD_COUNT;
  if (size < 0LL) return FEMU_PARTITION_BAD_SIZE;
  return FEMU_PARTITION_READY;
}

#endif
