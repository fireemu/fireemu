#ifndef FEMU_FS_ADMIN_OPERATIONS_H
#define FEMU_FS_ADMIN_OPERATIONS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_operations */

/* Action suffixes change the route. A bare operation collection accepts only GET. */
static inline uint32_t femu_fs_admin_op_route(size_t rest, bool get, bool remove, bool post, bool bare, bool cancel)
  _ensures(return == ((rest == 0 && get && bare) ? 1 : rest != 1 ? 0 :
                      (get && bare) ? 2 : (remove && bare) ? 3 : (post && cancel) ? 4 : 0))
{
  if (rest == 0U && get && bare) return 1U;
  if (rest != 1U) return 0U;
  if (get && bare) return 2U;
  if (remove && bare) return 3U;
  return post && cancel ? 4U : 0U;
}

/* Only the maintenance operations appear in the collection. When a filter is present, the caller must check completion before emitting the entry. */
static inline uint32_t femu_fs_admin_op_visibility(bool deleted, bool project, bool database, uint32_t kind, int32_t filter)
  _ensures(return == ((deleted || !project || !database || kind < 3 || kind > 7) ? 0 : filter < 0 ? 1 : 2))
{
  if (deleted || !project || !database || kind < 3U || kind > 7U) return 0U;
  return filter < 0 ? 1U : 2U;
}

/* The first equals sign splits the comparator. A missing sign leaves the caller with no value to trim. */
static inline bool femu_fs_admin_op_split(size_t len, size_t equals, _out size_t *start, _out size_t *value_len)
  _ensures(return == (equals < len))
  _ensures(return ==> ((_specint)*start == (_specint)equals + 1 && *start <= len &&
                       (_specint)*start + (_specint)*value_len == (_specint)len))
  _ensures(!return ==> (*start == 0 && *value_len == 0))
{
  if (equals >= len) {
    *start = 0U;
    *value_len = 0U;
    return false;
  }
  *start = equals + 1U;
  *value_len = len - *start;
  return true;
}

/* A nonempty comparator is valid only for the boolean done property. */
static inline int32_t femu_fs_admin_op_filter(bool done, bool yes, bool no)
  _ensures(return == (!done ? -1 : yes ? 1 : no ? 0 : -1))
{
  if (!done) return -1;
  if (yes) return 1;
  return no ? 0 : -1;
}

/* Field and index operations need a fresh view. The other kinds use a stored response or the empty object. */
static inline uint32_t femu_fs_admin_op_source(uint32_t kind, bool stored)
  _ensures(return == (kind == 7 ? 1 : kind == 3 ? 2 : stored ? 3 : 0))
{
  if (kind == 7U) return 1U;
  if (kind == 3U) return 2U;
  return stored ? 3U : 0U;
}

/* A GET can distinguish a hidden operation from a missing one. Only a completed operation may be deleted. Cancelling an index has a specific refusal. */
static inline uint32_t femu_fs_admin_op_result(uint32_t route, bool exists, bool hidden, bool done, bool index)
  _requires(2 <= route && route <= 4)
  _ensures(return == (!exists ? ((route == 2 && hidden) ? 2 : 1) :
                      route == 2 ? 0 : route == 3 ? (done ? 0 : 3) : index ? 4 : 3))
  _ensures(return == 0 ==> (exists && (route == 2 || (route == 3 && done))))
{
  if (!exists) return route == 2U && hidden ? 2U : 1U;
  if (route == 2U) return 0U;
  if (route == 3U) return done ? 0U : 3U;
  return index ? 4U : 3U;
}

/* A nonempty progress update is inserted at the stored JSON offset. Return zero if the response or the offset is invalid. */
static inline uint32_t femu_fs_admin_op_progress(bool stored, size_t len, size_t at, size_t documents)
  _ensures(return == (!stored ? 0 : documents == 0 ? 1 : at <= len ? 2 : 0))
  _ensures(return == 2 ==> (at <= len && documents > 0))
{
  if (!stored) return 0U;
  if (documents == 0U) return 1U;
  return at <= len ? 2U : 0U;
}

#endif
