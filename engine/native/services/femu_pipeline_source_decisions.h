#ifndef FEMU_PIPELINE_SOURCE_DECISIONS_H
#define FEMU_PIPELINE_SOURCE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A document reports a trailing slash before a missing leading slash. Collections defer trailing slashes. */
static inline uint32_t femu_src_path_start(_array const uint8_t *path, size_t n, bool collection)
  _requires(n <= path._length)
  _ensures(return == (!collection && n > 0 && path[n - 1] == 47 ? 1 : n == 0 || path[0] != 47 ? 2 : 0))
  _ensures(return == 0 ==> n > 0 && path[0] == 47)
{
  if (!collection && n && path[n - 1U] == '/') return 1U;
  return !n || path[0] != '/' ? 2U : 0U;
}

/* Empty id, dot name, then reserved name. Four underscores are checked only when opening the source. */
static inline uint32_t femu_src_segment(bool collection, bool empty, bool dot, bool reserved, size_t bytes)
  _ensures(return == (!collection ? 0 : empty ? 1 : dot ? 2 : bytes > 4 && reserved ? 3 : 0))
{
  if (!collection) return 0U;
  if (empty) return 1U;
  if (dot) return 2U;
  return bytes > 4U && reserved ? 3U : 0U;
}

/* A missing id or the wrong parity takes precedence over depth and byte limits. */
static inline uint32_t femu_src_path_end(bool collection, bool trailing, bool empty, size_t segments, bool large)
  _ensures(return == (trailing ? 1 : empty || (segments % 2 != 0) != collection ? 2 :
                      collection && segments / 2 > 100 ? 3 : collection && large ? 4 : 0))
{
  if (trailing) return 1U;
  if (empty || (segments % 2U != 0U) != collection) return 2U;
  if (collection && segments / 2U > 100U) return 3U;
  return collection && large ? 4U : 0U;
}

/* The early group id checks run before planning, which handles the dot names and the length limit. */
static inline uint32_t femu_src_group_error(size_t bytes, bool slash, bool reserved)
  _ensures(return == (bytes == 0 ? 1 : slash ? 2 : reserved ? 3 : 0))
{
  if (!bytes) return 1U;
  if (slash) return 2U;
  return reserved ? 3U : 0U;
}

/* The strict nested reference diagnostic distinguishes relative paths, missing projects and missing slash. */
static inline uint32_t femu_src_nested_problem(bool leading_slash, bool projects, bool separator)
  _ensures(return == (leading_slash ? 1 : !projects ? 2 : !separator ? 3 : 0))
{
  if (leading_slash) return 1U;
  if (!projects) return 2U;
  return separator ? 0U : 3U;
}

static inline bool femu_src_nested_supported(bool inside, size_t segments)
  _ensures(return == (inside && segments / 2 <= 100))
{
  return inside && segments / 2U <= 100U;
}

/* Only the first argument of a nested collection can omit local database qualification. */
static inline bool femu_src_check_literal(bool nested, bool strict, bool reference, bool collection, size_t index)
  _ensures(return == (nested && strict && reference && (!collection || index != 0)))
{
  return nested && strict && reference && !(collection && index == 0U);
}

/* Sorted equal paths are in input order. Keep the earliest repeated input, regardless of sorting order. */
static inline size_t femu_src_duplicate(bool equal, size_t index, size_t earliest)
  _ensures(return == (equal && index < earliest ? index : earliest))
  _ensures(return <= earliest)
{
  return equal && index < earliest ? index : earliest;
}

/* A numbered path, collection name, collection id, or ancestor, respectively. Only the id is a string. */
static inline uint32_t femu_src_argument(bool group, bool collection, size_t index)
  _ensures(return == (collection ? 1 : group && index == 1 ? 2 : group ? 3 : 0))
{
  if (collection) return 1U;
  if (group && index == 1U) return 2U;
  return group ? 3U : 0U;
}

/* The second group argument is an id. A group with an empty ancestor needs no path check. */
static inline uint32_t femu_src_path_action(uint32_t argument, size_t bytes)
  _ensures(return == (argument == 2 ? 2 : argument == 3 && bytes == 0 ? 0 : 1))
{
  if (argument == 2U) return 2U;
  return argument != 3U || bytes ? 1U : 0U;
}

/* Group and document arity errors precede checks of later signatures. */
static inline uint32_t femu_src_early_arity(bool group, bool documents, size_t count)
  _ensures(return == (group && count != 2 ? 1 : documents && count == 0 ? 2 : 0))
{
  if (group && count != 2U) return 1U;
  return documents && !count ? 2U : 0U;
}

/* Registry arity runs after later signatures. A malformed database stage is unsupported in the emulator. */
static inline uint32_t femu_src_registry_arity(bool collection, bool database, bool strict, size_t count)
  _ensures(return == ((collection && count != 1) || (database && count != 0) ? (database && !strict ? 2 : 1) : 0))
{
  if ((collection && count != 1U) || (database && count)) return database && !strict ? 2U : 1U;
  return 0U;
}

static inline bool femu_src_check_ids(bool collection, size_t count, bool nested)
  _ensures(return == (collection && count == 1 && !nested))
{
  return collection && count == 1U && !nested;
}

/* Open deferred paths only once all stages have been checked. Strict document inputs also require shallow names. */
static inline uint32_t femu_src_read_refs(bool documents, bool group, bool strict)
  _ensures(return == (documents && strict ? 2 : documents || group ? 1 : 0))
{
  if (!documents && !group) return 0U;
  return documents && strict ? 2U : 1U;
}

/* Preserve the order of unsupported source combinations before checking a collection group's id. */
static inline uint32_t femu_src_plan(bool database, bool documents, bool group, bool nested, bool search, bool unions, bool selector)
  _ensures(return == (database && (search || unions) ? 1 : nested && (documents || search) ? 2 : nested && group ? 3 :
                      !nested && selector && (database || unions || search) ? 4 : unions && (documents || search) ? 5 : 0))
{
  if (database && (search || unions)) return 1U;
  if (nested && (documents || search)) return 2U;
  if (nested && group) return 3U;
  if (!nested && selector && (database || unions || search)) return 4U;
  return unions && (documents || search) ? 5U : 0U;
}

#endif
