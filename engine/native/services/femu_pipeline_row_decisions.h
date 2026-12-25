#ifndef FEMU_PIPELINE_ROW_DECISIONS_H
#define FEMU_PIPELINE_ROW_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Length before the last slash that precedes the document's collection separator. */
static inline size_t fs_source_parent(_array const uint8_t *name, size_t id)
  _requires(id <= name._length)
  _ensures(return <= id && (return != 0 ==> return + 1 < id && name[return] == 47))
  _ensures(_forall(size_t j, (return < j && j + 1 < id) ==> name[j] != 47))
{
  size_t i = id ? id - 1U : 0U;
  while (i)
    _invariant(i <= id && id <= name._length && (id > 0 ==> i < id))
    _invariant(_forall(size_t j, (i <= j && j + 1 < id) ==> name[j] != 47))
    _decreases(i)
  {
    i--;
    if (name[i] == '/') return i;
  }
  return 0U;
}

/* Equal hashes require one final comparison of the full document names. */
static inline int32_t femu_row_scan_order(int32_t tie, uint32_t left, uint32_t right)
  _ensures(return == (left < right ? -1 : left > right ? 1 : tie))
{
  if (left == right) return tie;
  return left < right ? -1 : 1;
}

static inline size_t fs_value_children(bool array, bool map, size_t items, size_t entries)
  _ensures(return == (array ? items : map ? entries : 0))
{
  if (array) return items;
  return map ? entries : 0U;
}

/* Charge one node, its enclosing map key, a byte payload and any inline vector elements. Do not debit on failure. */
static inline bool femu_row_take(uint64_t key, uint64_t bytes, uint64_t elements, uint64_t *left)
  _ensures(return == (16 + (_specint)key + (_specint)bytes + 16 * (_specint)elements <= (_specint)_old(*left)))
  _ensures(return ==> (_specint)*left + 16 + (_specint)key + (_specint)bytes + 16 * (_specint)elements == (_specint)_old(*left))
  _ensures(!return ==> *left == _old(*left))
{
  if (*left < 16U) return false;
  uint64_t rest = *left - 16U;
  if (key > rest) return false;
  rest -= key;
  if (bytes > rest) return false;
  rest -= bytes;
  if (elements > rest / 16U) return false;
  *left = rest - elements * 16U;
  return true;
}

/* A projected row has no name pointer. A removed name can still have timestamps. */
static inline bool femu_row_timestamps(bool encoded, bool named, bool omit)
  _ensures(return == (encoded && named && !omit))
{
  return encoded && named && !omit;
}

/* An explicit empty options map contributes one extra member. */
static inline bool femu_row_options(size_t required, size_t fields, bool present, bool empty)
  _ensures(return == (present ? empty && (_specint)fields == (_specint)required + 1 : fields == required))
{
  if (!present) return fields == required;
  return empty && fields != 0U && fields - 1U == required;
}

static inline bool femu_row_width(size_t fields, size_t stages)
  _ensures(return == (fields == 65 && stages == 2))
{
  return fields == 65U && stages == 2U;
}

/* Only a nonempty result advances the borrowed document pointer. */
static inline uint64_t fs_pipeline_apply_window(uint64_t start, uint64_t end, uint64_t count)
  _ensures(return <= count)
  _ensures(return == (start >= count || start >= end ? 0 : end < count ? end - start : count - start))
  _ensures(return != 0 ==> start < count && start + return <= count)
{
  if (end < count) count = end;
  if (start >= count) return 0U;
  return count - start;
}

static inline bool femu_row_removal(bool object, bool field, bool string, bool valid)
  _ensures(return == (object && field && string && valid))
{
  return object && field && string && valid;
}

/* Reject an overlong path, use the normal map editor or rebuild the path iteratively. */
static inline uint32_t femu_row_path_mode(size_t count, size_t capacity)
  _ensures(return == (count <= 32 ? 1 : count <= capacity ? 2 : 0))
{
  if (count <= 32U) return 1U;
  return count <= capacity ? 2U : 0U;
}

/* Stop a deletion, descend through a map, or create a new parent. */
static inline uint32_t femu_row_parent(bool found, bool map, bool deleting)
  _ensures(return == (found && map ? 1 : deleting ? 0 : 2))
{
  if (found && map) return 1U;
  return deleting ? 0U : 2U;
}

/* Invalid, absent leaf, create its parents, or propagate the splitter's allocation failure. */
static inline uint32_t femu_row_missing(bool split, size_t count)
  _ensures(return == (!split ? 3 : count == 0 ? 0 : count == 1 ? 1 : 2))
{
  if (!split) return 3U;
  if (!count) return 0U;
  return count == 1U ? 1U : 2U;
}

#endif
