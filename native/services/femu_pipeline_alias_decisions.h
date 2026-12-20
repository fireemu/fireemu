#ifndef FEMU_PIPELINE_ALIAS_DECISIONS_H
#define FEMU_PIPELINE_ALIAS_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Replacing a database name cannot overrun the original message or the space for its terminator. */
static inline bool femu_alias_rewrite_fits(size_t used, size_t prefix, size_t replacement, size_t capacity)
  _ensures(return == ((_specint)used + (_specint)prefix + (_specint)replacement <= (_specint)capacity))
{
  return used <= capacity && prefix <= capacity - used && replacement <= capacity - used - prefix;
}

/* A trailing zero is a match too: the original test used strchr. */
static inline bool femu_alias_db_terminator(uint8_t byte)
  _ensures(return == (byte == 47 || byte == 34 || byte == 32 || byte == 0))
{
  return byte == '/' || byte == '"' || byte == ' ' || byte == 0U;
}

static inline bool femu_alias_argument(bool present, bool array, size_t count, size_t index)
  _ensures(return == (present && array && index < count))
{
  return present && array && index < count;
}

/* No identity, count a name among several fields, accept a singleton or reject two quoted spellings. */
static inline uint32_t femu_alias_identity(uint32_t key, uint32_t value, size_t count)
  _ensures(return == (key == 0 || value == 0 ? 0 : count != 1 ? 1 : key == 1 || value == 1 ? 2 : 3))
{
  if (!key || !value) return 0U;
  if (count != 1U) return 1U;
  return key == 1U || value == 1U ? 2U : 3U;
}

static inline bool femu_alias_recorded(size_t identities, bool plain)
  _ensures(return == (identities == 0 || (identities == 1 && plain)))
{
  return !identities || (identities == 1U && plain);
}

/* A select uses a decoded first segment. An assignment checks both raw spellings. */
static inline bool femu_alias_name_assignment(bool select, size_t depth, uint32_t key, uint32_t value)
  _ensures(return == (select ? depth == 1 && key == 1 && value != 0 : key == 1 && value == 1))
{
  if (key != 1U) return false;
  return select ? depth == 1U && value != 0U : value == 1U;
}

/* Empty paths have their own message. Reservation and both length failures are handled after grammar. */
static inline uint32_t femu_alias_fault(bool valid, bool empty, bool reserved, bool too_long, bool segment_too_long)
  _ensures(return == (empty ? 1 : !valid && !reserved && !too_long && !segment_too_long ? 2 : 0))
{
  if (empty) return 1U;
  return valid || reserved || too_long || segment_too_long ? 0U : 2U;
}

/* Combine the accumulator and group maps before allocating either sorted view. */
static inline size_t femu_alias_combined(size_t first, size_t second, size_t capacity)
  _ensures(return <= capacity)
  _ensures((_specint)first + (_specint)second <= (_specint)capacity ==> return == first + second)
  _ensures((_specint)first + (_specint)second > (_specint)capacity ==> return == 0)
{
  if (first > capacity || second > capacity - first) return 0U;
  return first + second;
}

/* A common prefix may be a duplicate or a parent and child. */
static inline uint32_t femu_alias_overlap(bool prefix, size_t left, size_t right)
  _ensures(return == (!prefix ? 0 : left == right ? 1 : 2))
{
  if (!prefix) return 0U;
  return left == right ? 1U : 2U;
}

static inline bool femu_alias_quote_conflict(bool strict, size_t depth, bool left_quoted, bool right_quoted)
  _ensures(return == (strict && depth == 1 && left_quoted != right_quoted))
{
  return strict && depth == 1U && left_quoted != right_quoted;
}

/* Unsupported wrapper, empty selection, over-wide selection, or a map eligible for name checks. */
static inline uint32_t femu_alias_select_shape(bool object, size_t members, bool fields_object, size_t fields)
  _ensures(return == (!object || members > 1 || (members != 0 && !fields_object) ? 0 :
                      members == 0 || fields == 0 ? 1 : fields > 64 ? 2 : 3))
{
  if (!object || members > 1U || (members && !fields_object)) return 0U;
  if (!members || !fields) return 1U;
  return fields > 64U ? 2U : 3U;
}

/* Adjacent equal names in sorted order form the list of shared aggregate keys. */
static inline uint32_t femu_alias_shared(bool equal, bool previous)
  _ensures(return == (!equal ? 0 : previous ? 2 : 1))
{
  if (!equal) return 0U;
  return previous ? 2U : 1U;
}

/* Preserve the first deferred diagnostic and distinguish an empty accumulator from an empty projection. */
static inline uint32_t femu_alias_empty(bool pending, bool empty, bool add, bool aggregate)
  _ensures(return == (pending || !empty ? 0 : add ? 1 : aggregate ? 2 : 3))
{
  if (pending || !empty) return 0U;
  if (add) return 1U;
  return aggregate ? 2U : 3U;
}

/* An unsupported index path takes precedence over a collision with the unnest alias. */
static inline uint32_t femu_alias_index_problem(bool reserved, size_t depth, bool overlaps)
  _ensures(return == (reserved || depth != 1 ? 1 : overlaps ? 2 : 0))
{
  if (reserved || depth != 1U) return 1U;
  return overlaps ? 2U : 0U;
}

/* A distinct stage checks nested paths in key order. An aggregate also checks shared keys. */
static inline uint32_t femu_alias_add_action(bool add, bool aggregate, size_t count)
  _ensures(return == (add || count == 0 ? 0 : aggregate ? 2 : 1))
{
  if (add || !count) return 0U;
  return aggregate ? 2U : 1U;
}

/* Use the same prefix bound for ordering and overlap checks. */
static inline size_t femu_alias_shared_count(size_t left, size_t right)
  _ensures(return == (left < right ? left : right))
  _ensures(return <= left && return <= right)
{
  return left < right ? left : right;
}

/* The alias itself has distinct reserved and nested diagnostics. */
static inline uint32_t femu_alias_unnest_problem(bool reserved, size_t depth)
  _ensures(return == (reserved ? 1 : depth != 1 ? 2 : 0))
{
  if (reserved) return 1U;
  return depth != 1U ? 2U : 0U;
}

#endif
