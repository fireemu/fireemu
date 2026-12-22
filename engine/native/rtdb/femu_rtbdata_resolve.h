#ifndef FEMU_RTBDATA_RESOLVE_H
#define FEMU_RTBDATA_RESOLVE_H

#include "femu_rtdb_node.h"
#include "femu_rtbdata_storage.h"

typedef enum {
  RTB_RESOLVE_TOO_DEEP,
  RTB_RESOLVE_SCALAR,
  RTB_RESOLVE_ARRAY,
  RTB_RESOLVE_OBJECT
} rtbdata_resolve_kind_t;

/* Reject an over-deep value before following any of its pointers. Arrays and objects both consume one level. */
static inline rtbdata_resolve_kind_t rtbdata_resolve_kind(femu_rtdb_json_kind_t kind, size_t depth, size_t maximum,
                                                          _out size_t *below)
  _requires(maximum < 65535)
  _ensures(return == (depth > maximum ? RTB_RESOLVE_TOO_DEEP :
                      (kind == FEMU_RTDB_JSON_ARRAY ? RTB_RESOLVE_ARRAY :
                       (kind == FEMU_RTDB_JSON_OBJECT ? RTB_RESOLVE_OBJECT : RTB_RESOLVE_SCALAR))))
  _ensures(*below == (depth <= maximum ? (_specint)depth + 1 : 0))
{
  if (depth > maximum) {
    *below = 0U;
    return RTB_RESOLVE_TOO_DEEP;
  }
  *below = depth + 1U;
  if (kind == FEMU_RTDB_JSON_ARRAY) return RTB_RESOLVE_ARRAY;
  if (kind == FEMU_RTDB_JSON_OBJECT) return RTB_RESOLVE_OBJECT;
  return RTB_RESOLVE_SCALAR;
}

typedef enum {
  RTB_BORROW_SOURCE,
  RTB_COPY_SOURCE,
  RTB_UPDATE_COPY,
  RTB_COPY_TOO_LARGE
} rtbdata_copy_action_t;

/* Take a full copy at the first changed element. Every later element goes into that same copy. */
static inline rtbdata_copy_action_t rtbdata_resolve_copy(bool copied, bool changed, size_t count, size_t width,
                                                         size_t maximum, _out size_t *bytes)
  _requires(count > 0 && width > 0)
  _ensures(return == (copied ? RTB_UPDATE_COPY :
                      (!changed ? RTB_BORROW_SOURCE : ((_specint)count * width > maximum ?
                                                      RTB_COPY_TOO_LARGE : RTB_COPY_SOURCE))))
  _ensures((_specint)*bytes == (return == RTB_COPY_SOURCE ? (_specint)count * width : 0))
  _ensures(*bytes <= maximum)
{
  *bytes = 0U;
  if (copied) return RTB_UPDATE_COPY;
  if (!changed) return RTB_BORROW_SOURCE;
  size_t n = rtbdata_array_bytes(count, width, maximum);
  *bytes = n;
  return n == 0U ? RTB_COPY_TOO_LARGE : RTB_COPY_SOURCE;
}

typedef enum {
  RTB_ECHO_VALUE,
  RTB_ECHO_EMPTY,
  RTB_ECHO_CHILDREN,
  RTB_ECHO_TOO_LARGE
} rtbdata_echo_kind_t;

/* A leaf suppresses descendants in an echo. Otherwise both parallel member arrays must be representable. */
static inline rtbdata_echo_kind_t rtbdata_echo_kind(size_t leaf, size_t none, size_t count, size_t max_members,
                                                    size_t max_children)
  _ensures(return == (leaf != none ? RTB_ECHO_VALUE :
                      (count == 0 ? RTB_ECHO_EMPTY :
                       (count > max_members || count > max_children ? RTB_ECHO_TOO_LARGE : RTB_ECHO_CHILDREN))))
  _ensures(return == RTB_ECHO_CHILDREN ==> (count > 0 && count <= max_members && count <= max_children))
{
  if (leaf != none) return RTB_ECHO_VALUE;
  if (count == 0U) return RTB_ECHO_EMPTY;
  if (count > max_members || count > max_children) return RTB_ECHO_TOO_LARGE;
  return RTB_ECHO_CHILDREN;
}

#endif
