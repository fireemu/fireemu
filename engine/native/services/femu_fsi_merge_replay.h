#ifndef FEMU_FSI_MERGE_REPLAY_H
#define FEMU_FSI_MERGE_REPLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FSI_ARRAY_DESCENDING 1U
#define FEMU_FSI_ARRAY_SHARED 2U
#define FEMU_FSI_ARRAY_REVERSE 3U
#define FEMU_FSI_ARRAY_GROUP 4U

/* Select the catalog evidence to seek before moving an array field to the front of a suggestion. */
static inline uint32_t femu_fsi_array_probe(uint32_t shape, size_t equalities, bool missing)
  _ensures(return == (shape == 2 && equalities == 1 ? 1 : shape == 6 ? 2 : shape == 9 && equalities == 1 && missing ? 3 :
                      (shape == 3 || shape == 4) && missing ? 4 : 0))
{
  if (shape == 2U && equalities == 1U) return FEMU_FSI_ARRAY_DESCENDING;
  if (shape == 6U) return FEMU_FSI_ARRAY_SHARED;
  if (!missing) return 0U;
  if (shape == 9U && equalities == 1U) return FEMU_FSI_ARRAY_REVERSE;
  return shape == 3U || shape == 4U ? FEMU_FSI_ARRAY_GROUP : 0U;
}

/* Only a two-field collection index that ends with the array field may serve without contradicting the recorded order:
 * its implied document name ascends, while the recorded query wants it descending. */
static inline bool femu_fsi_blocks_array_first(bool serves, bool group, size_t fields, bool array_last)
  _ensures(return == (serves && (group || fields != 2 || !array_last)))
{
  return serves && !(!group && fields == 2U && array_last);
}

/* Collection-group modes are excluded from the count by the caller. */
static inline bool femu_fsi_shared_mode(size_t count, bool array, uint32_t mode)
  _ensures(return == (count == 1 && (array ? mode == 3 : (mode == 1 || mode == 2))))
{
  if (count != 1U) return false;
  return array ? mode == 3U : mode == 1U || mode == 2U;
}

static inline bool femu_fsi_array_member(bool scope, bool query_scope, bool same_path, uint32_t mode, size_t fields, size_t equalities)
  _ensures(return == (scope == query_scope && same_path && mode == 3 && fields == equalities))
{
  return scope == query_scope && same_path && mode == 3U && fields == equalities;
}

/* Every prefix field must be an exempt ascending equality of the requested scope. */
static inline bool femu_fsi_array_prefix(uint32_t mode, bool equality, bool exempt)
  _ensures(return == (mode == 1 && equality && exempt))
{
  return mode == 1U && equality && exempt;
}

#define FEMU_FSI_RECORDED_MERGE 1U
#define FEMU_FSI_RECORDED_PLAN 2U

/* An assumed index can use the recorded fallback just like a missing one. Only collection merges can be reordered. */
static inline uint32_t femu_fsi_merge_source(uint32_t decision, bool group)
  _ensures(return == (decision == 2 || decision == 3 ? 1 : decision == 1 && !group ? 2 : 0))
{
  if (decision == 2U || decision == 3U) return FEMU_FSI_RECORDED_MERGE;
  if (decision == 1U && !group) return FEMU_FSI_RECORDED_PLAN;
  return 0U;
}

/* The symmetric slot of a member, or count beyond the list. The first half has a distinct partner. */
static inline size_t femu_fsi_reversed_slot(size_t count, size_t index)
  _ensures(index >= count ==> return == count)
  _ensures(index < count ==> (return < count && (_specint)index + return + 1 == (_specint)count))
  _ensures(index < count / 2 ==> index < return)
{
  if (index >= count) return count;
  return count - 1U - index;
}

#endif
