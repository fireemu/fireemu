#ifndef FEMU_PARTITION_GRPC_H
#define FEMU_PARTITION_GRPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A missing selector means every descendant collection. An explicit empty one means direct children. */
#define FEMU_PARTITION_DIRECT 0U
#define FEMU_PARTITION_DESCENDANTS 1U
#define FEMU_PARTITION_MULTIPLE 2U

static inline uint32_t femu_partition_grpc_scope(size_t selectors, bool descendants)
  _ensures(selectors > 1 ==> return == 2)
  _ensures(selectors == 0 ==> return == 1)
  _ensures(selectors == 1 && descendants ==> return == 1)
  _ensures(selectors == 1 && !descendants ==> return == 0)
{
  if (selectors > 1U) return FEMU_PARTITION_MULTIPLE;
  if (selectors == 0U || descendants) return FEMU_PARTITION_DESCENDANTS;
  return FEMU_PARTITION_DIRECT;
}

#define FEMU_PARTITION_ASC 0U
#define FEMU_PARTITION_DESC 1U
#define FEMU_PARTITION_BAD_DIRECTION 2U
#define FEMU_PARTITION_EMPTY_FIELD 3U

/* The direction enum is checked before reading the property path. Unspecified means ascending. */
static inline uint32_t femu_partition_grpc_order(int32_t direction, bool field)
  _ensures((direction < 0 || direction > 2) ==> return == 2)
  _ensures(direction >= 0 && direction <= 2 && !field ==> return == 3)
  _ensures(direction == 2 && field ==> return == 1)
  _ensures(direction >= 0 && direction < 2 && field ==> return == 0)
{
  if (direction < 0 || direction > 2) return FEMU_PARTITION_BAD_DIRECTION;
  if (!field) return FEMU_PARTITION_EMPTY_FIELD;
  if (direction == 2) return FEMU_PARTITION_DESC;
  return FEMU_PARTITION_ASC;
}

static inline bool femu_partition_unary_key(bool unary, bool document_name)
  _ensures(return == (unary && document_name))
{
  return unary && document_name;
}

#endif
