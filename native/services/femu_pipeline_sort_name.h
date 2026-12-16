#ifndef FEMU_PIPELINE_SORT_NAME_H
#define FEMU_PIPELINE_SORT_NAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Once variadic removal is handled, only sort can consume several arguments. */
static inline bool femu_pipeline_stage_arity(bool sorting, size_t count)
  _ensures(return == (count == 1 || (sorting && count > 1)))
{
  return sorting ? count > 0U : count == 1U;
}

/* Stage zero denotes absence. Even a singleton can fail during key evaluation. */
static inline bool femu_pipeline_project_before_sort(size_t selection, size_t sort, size_t count)
  _ensures(return == (selection > 0 && selection < sort && count > 0))
{
  return selection != 0U && selection < sort && count > 0U;
}

/* Descending order reverses the key comparison, never the input ordinal. */
static inline int32_t femu_pipeline_stable_order(int32_t key, bool descending, size_t left, size_t right)
  _ensures(key < 0 ==> return == (descending ? 1 : -1))
  _ensures(key > 0 ==> return == (descending ? -1 : 1))
  _ensures(key == 0 ==> return == (left < right ? -1 : left > right ? 1 : 0))
{
  if (key < 0) return descending ? 1 : -1;
  if (key > 0) return descending ? -1 : 1;
  return left < right ? -1 : left > right ? 1 : 0;
}

#endif
