#ifndef FEMU_PIPELINE_TRANSFORM_DECISIONS_H
#define FEMU_PIPELINE_TRANSFORM_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An empty branch needs no copy. An empty destination can take ownership of the second array. Only a join allocates storage. */
static inline uint32_t femu_transform_append(size_t held, size_t count, size_t capacity, _out size_t *total)
  _ensures(return == (!count ? 0 : !held ? 1 : (_specint)held + (_specint)count <= (_specint)capacity ? 2 : 3))
  _ensures(return == 3 ==> *total == held)
  _ensures(return != 3 ==> (_specint)*total == (_specint)held + (_specint)count)
  _ensures(return == 2 ==> held < *total && count < *total && *total <= capacity)
{
  *total = held;
  if (!count) return 0U;
  if (!held) {
    *total = count;
    return 1U;
  }
  if (held > capacity || count > capacity - held) return 3U;
  *total = held + count;
  return 2U;
}

/* The return value advances the row pointer. An offset partitions the input, while a limit keeps a prefix. */
static inline size_t femu_transform_window(size_t rows, size_t cut, bool limit, _out size_t *kept)
  _requires(cut <= rows)
  _ensures(return == (limit ? 0 : cut))
  _ensures(*kept == (limit ? cut : rows - cut))
  _ensures(return + *kept <= rows)
  _ensures(!limit ==> return + *kept == rows)
{
  if (limit) {
    *kept = cut;
    return 0;
  }
  *kept = rows - cut;
  return cut;
}

/* Search is valid only as the first transform in the outer pipeline. This check precedes positional argument errors. */
static inline uint32_t femu_transform_start(size_t options, bool unnest, bool nearest, bool search, size_t stage, uint32_t depth, size_t arguments)
  _ensures(return == (options && !unnest && !nearest && !search ? 1 : search && (stage != 1 || depth) ? 1 : search && arguments ? 2 : 0))
  _ensures(search && !return ==> stage == 1 && depth == 0 && arguments == 0)
{
  if (options && !unnest && !nearest && !search) return 1U;
  if (!search) return 0U;
  if (stage != 1U || depth) return 1U;
  return arguments ? 2U : 0U;
}

/* Missing query, non-call, disjunction, unsupported call shape and non-string operand have distinct diagnostics. */
static inline uint32_t femu_transform_query(bool query, bool call, bool either, bool matches, bool options, size_t arguments, bool string)
  _ensures(return == (!query ? 1 : !call ? 2 : either ? 3 : !matches || options || arguments != 1 ? 4 : !string ? 5 : 0))
  _ensures(!return ==> query && call && !either && matches && !options && arguments == 1 && string)
{
  if (!query) return 1U;
  if (!call) return 2U;
  if (either) return 3U;
  if (!matches || options || arguments != 1U) return 4U;
  return string ? 0U : 5U;
}

/* In strict mode these four operators retain their own type diagnostic. */
static inline bool femu_transform_where(bool invalid, bool strict, bool wrong, bool conjunction, bool disjunction, bool negate, bool root)
  _ensures(return == (invalid && strict && wrong && !conjunction && !disjunction && !negate && !root))
{
  if (!invalid || !strict || !wrong) return false;
  return !conjunction && !disjunction && !negate && !root;
}

/* In-place filtering may only write to an already visited position, including the current row. */
static inline bool femu_transform_keep(size_t row, size_t rows, size_t *kept, bool boolean, bool truth)
  _ensures(return == (row < rows && _old(*kept) <= row && boolean && truth))
  _ensures(return ==> _old(*kept) <= row && *kept == _old(*kept) + 1 && *kept <= rows)
  _ensures(!return ==> *kept == _old(*kept))
{
  if (!boolean || !truth || row >= rows || *kept > row) return false;
  ++*kept;
  return true;
}

/* One argument implies full replacement. In merge mode only keep-existing skips keys that are already present. */
static inline uint32_t femu_transform_replace(size_t arguments, bool full, bool keep, bool overwrite)
  _ensures(return == (arguments > 2 ? 0 : arguments == 1 || full ? 1 : keep ? 2 : overwrite ? 3 : 0))
{
  if (arguments > 2U) return 0U;
  if (arguments == 1U || full) return 1U;
  if (keep) return 2U;
  return overwrite ? 3U : 0U;
}

#endif
