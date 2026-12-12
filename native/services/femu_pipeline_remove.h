#ifndef FEMU_PIPELINE_REMOVE_H
#define FEMU_PIPELINE_REMOVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* split_field_path stops at 32 segments. Reject that ambiguous result before mutating a row. */
static inline uint32_t femu_pipeline_remove_target(size_t depth, bool name)
  _ensures((depth == 0 || depth >= 32) ==> return == 0)
  _ensures((depth == 1 && name) ==> return == 2)
  _ensures((depth > 0 && depth < 32 && (depth != 1 || !name)) ==> return == 1)
{
  if (depth == 0U || depth >= 32U) return 0U;
  return depth == 1U && name ? 2U : 1U;
}

/* Stage zero is the collection. A zero sort position defers all removals to output. */
static inline bool femu_pipeline_remove_due(size_t stage, size_t sort, bool before)
  _ensures(before ==> (return == (stage < sort)))
  _ensures(!before ==> (return == (stage > sort)))
{
  return before ? stage < sort : stage > sort;
}

#endif
