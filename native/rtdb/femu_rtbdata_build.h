#ifndef FEMU_RTBDATA_BUILD_H
#define FEMU_RTBDATA_BUILD_H

#include "femu_rtdb_error.h"
#include "femu_rtdb_node.h"

/* A child at the root has no leading slash. Do not form either sum until it fits the allowed byte count. */
static inline bool rtbdata_child_bytes(size_t depth, size_t bytes, size_t key_len, size_t limit, _out size_t *child)
  _ensures(return == ((_specint)bytes + (depth > 0 ? 1 : 0) + (_specint)key_len <= (_specint)limit))
  _ensures(return ==> ((*child == (_specint)bytes + (depth > 0 ? 1 : 0) + (_specint)key_len) && *child <= limit))
  _ensures(!return ==> *child == 0)
{
  *child = 0U;
  if (bytes > limit || key_len > limit - bytes) return false;
  size_t n = bytes + key_len;
  if (depth > 0U) {
    if (n == limit) return false;
    n++;
  }
  *child = n;
  return true;
}

/* Return to the parent after a recursive child build. Only a nonempty child contributes to its child count. */
static inline void rtbdata_child_done(size_t rel, size_t abs, bool present, size_t count,
                                      _out size_t *rel_len, _out size_t *abs_len, size_t *children)
  _requires(*children < count)
  _ensures(*rel_len == rel && *abs_len == abs)
  _ensures(*children == (_specint)_old(*children) + (present ? 1 : 0))
  _ensures(*children <= count)
{
  (void)count;
  *rel_len = rel;
  *abs_len = abs;
  if (present) *children = *children + 1U;
}

typedef enum {
  RTB_BUILD_TOO_DEEP,
  RTB_BUILD_EMPTY,
  RTB_BUILD_OBJECT,
  RTB_BUILD_ARRAY,
  RTB_BUILD_LEAF
} rtbdata_build_kind_t;

/* Even null is subject to the depth check. Containers decide their presence after building their children. */
static inline rtbdata_build_kind_t rtbdata_build_kind(femu_rtdb_json_kind_t kind, size_t depth, uint32_t maximum,
                                                      _out bool *present)
  _ensures(return == (depth > maximum ? RTB_BUILD_TOO_DEEP :
                      (kind == FEMU_RTDB_JSON_NULL ? RTB_BUILD_EMPTY :
                       (kind == FEMU_RTDB_JSON_OBJECT ? RTB_BUILD_OBJECT :
                        (kind == FEMU_RTDB_JSON_ARRAY ? RTB_BUILD_ARRAY : RTB_BUILD_LEAF)))))
  _ensures(*present == (return == RTB_BUILD_LEAF))
{
  *present = false;
  if (depth > maximum) return RTB_BUILD_TOO_DEEP;
  if (kind == FEMU_RTDB_JSON_NULL) return RTB_BUILD_EMPTY;
  if (kind == FEMU_RTDB_JSON_OBJECT) return RTB_BUILD_OBJECT;
  if (kind == FEMU_RTDB_JSON_ARRAY) return RTB_BUILD_ARRAY;
  *present = true;
  return RTB_BUILD_LEAF;
}

typedef enum {
  RTB_PRIO_EMPTY,
  RTB_PRIO_NUMBER,
  RTB_PRIO_STRING,
  RTB_PRIO_RESOLVED,
  RTB_PRIO_INVALID
} rtbdata_priority_input_t;

/* Only a priority supplied as an object member widens an integer, including the result of a placeholder. */
static inline rtbdata_priority_input_t member_priority(femu_rtdb_json_kind_t kind, bool resolving, size_t count,
                                                      bool placeholder, bool member, _out bool *widen)
  _ensures(return == (kind == FEMU_RTDB_JSON_NULL ? RTB_PRIO_EMPTY :
                      (kind == FEMU_RTDB_JSON_NUMBER ? RTB_PRIO_NUMBER :
                       (kind == FEMU_RTDB_JSON_STRING ? RTB_PRIO_STRING :
                        (resolving && kind == FEMU_RTDB_JSON_OBJECT && count == 1 && placeholder ?
                         RTB_PRIO_RESOLVED : RTB_PRIO_INVALID)))))
  _ensures(*widen == (member && (return == RTB_PRIO_NUMBER || return == RTB_PRIO_RESOLVED)))
{
  *widen = false;
  if (kind == FEMU_RTDB_JSON_NULL) return RTB_PRIO_EMPTY;
  if (kind == FEMU_RTDB_JSON_STRING) return RTB_PRIO_STRING;
  if (kind == FEMU_RTDB_JSON_NUMBER) {
    *widen = member;
    return RTB_PRIO_NUMBER;
  }
  if (resolving && kind == FEMU_RTDB_JSON_OBJECT && count == 1U && placeholder) {
    *widen = member;
    return RTB_PRIO_RESOLVED;
  }
  return RTB_PRIO_INVALID;
}

/* A resolved server value always emits a numeric leaf. Only actual string leaves consume the string budget. */
static inline femu_rtdb_err_t rtbdata_leaf_type(femu_rtdb_json_kind_t kind, bool resolved, size_t len,
                                                 uint64_t limit, _out femu_rtdb_leaf_kind_t *leaf)
  _ensures(*leaf == (resolved || kind == FEMU_RTDB_JSON_NUMBER ? FEMU_RTDB_LEAF_NUMBER :
                     (kind == FEMU_RTDB_JSON_BOOL ? FEMU_RTDB_LEAF_BOOL : FEMU_RTDB_LEAF_STRING)))
  _ensures(return == (*leaf == FEMU_RTDB_LEAF_STRING && (_specint)len > (_specint)limit ?
                      FEMU_RTDB_ERR_STRING_TOO_LONG : FEMU_RTDB_OK))
{
  if (resolved || kind == FEMU_RTDB_JSON_NUMBER) {
    *leaf = FEMU_RTDB_LEAF_NUMBER;
  } else if (kind == FEMU_RTDB_JSON_BOOL) {
    *leaf = FEMU_RTDB_LEAF_BOOL;
  } else {
    *leaf = FEMU_RTDB_LEAF_STRING;
    uint64_t len64 = (uint64_t)len;
    if (len64 > limit) return FEMU_RTDB_ERR_STRING_TOO_LONG;
  }
  return FEMU_RTDB_OK;
}

typedef enum {
  RTB_VALUE_REFUSED,
  RTB_VALUE_EMPTY,
  RTB_VALUE_RESOLVED,
  RTB_VALUE_LEAF
} rtbdata_value_action_t;

/* A .value wrapper may also have .priority. A null cannot carry a nonempty priority. */
static inline rtbdata_value_action_t rtbdata_value_action(femu_rtdb_json_kind_t kind, size_t members,
                                                           bool priority_key, bool priority_set, bool lone,
                                                           _out bool *present)
  _ensures(return == (members != (priority_key ? 2 : 1) ||
                      ((kind == FEMU_RTDB_JSON_OBJECT || kind == FEMU_RTDB_JSON_ARRAY) && !lone) ||
                      (kind == FEMU_RTDB_JSON_NULL && priority_set) ? RTB_VALUE_REFUSED :
                      (kind == FEMU_RTDB_JSON_NULL ? RTB_VALUE_EMPTY : (lone ? RTB_VALUE_RESOLVED : RTB_VALUE_LEAF))))
  _ensures(*present == (return == RTB_VALUE_RESOLVED || return == RTB_VALUE_LEAF))
{
  *present = false;
  if (members != (priority_key ? 2U : 1U)) return RTB_VALUE_REFUSED;
  if ((kind == FEMU_RTDB_JSON_OBJECT || kind == FEMU_RTDB_JSON_ARRAY) && !lone) return RTB_VALUE_REFUSED;
  if (kind == FEMU_RTDB_JSON_NULL) return priority_set ? RTB_VALUE_REFUSED : RTB_VALUE_EMPTY;
  *present = true;
  return lone ? RTB_VALUE_RESOLVED : RTB_VALUE_LEAF;
}

#endif
