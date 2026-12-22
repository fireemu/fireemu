#ifndef FEMU_RTDB_RULES_VALUES_SCAN_H
#define FEMU_RTDB_RULES_VALUES_SCAN_H

#include "femu_rtdb_rules_eval.h"

typedef enum {
  V_NULL = 0,
  V_BOOL,
  V_NUM,
  V_STR,        /* UTF-8 text */
  V_UNITS,      /* UTF-16 units holding a lone surrogate */
  V_JSON,       /* an object or array inside `auth`: a new value each time it is read */
  V_AUTH,       /* `auth` itself, one object */
  V_AUTH_EMPTY, /* `auth` without a user, an absent member of `auth`: equals null, its members are itself */
  V_SENTINEL,   /* `val()` of a location with children: equals nothing */
  V_ORDERING,   /* an ordering by the child at the keys joined in `text` */
  V_LONG,       /* an integer query bound or priority: equal to its number, no number to arithmetic */
  V_SNAP,       /* a snapshot: `version` 0 reads the tree before, 1 the tree after; the location in `text` */
  V_QUERY,
  V_HTTP,
  V_METHOD,     /* a method read without a call: `inner` the receiver, `method` the name */
  V_REGEX,
  V_ARRAY,      /* `inner` the items, `len` their count */
} vkind_t;

/* A bound keeps an integer distinct from a double. Other uses convert both to a number for the evaluator. */
static inline uint8_t femu_rtdb_value_json(uint32_t kind, bool bound, bool is_double)
  _ensures(return == (kind == 0 ? 0 : kind == 1 ? 1 : kind == 2 ? (bound && !is_double ? 10 : 2) :
                      kind == 3 ? 3 : 5))
{
  if (kind == FEMU_RTDB_JSON_NULL) return V_NULL;
  if (kind == FEMU_RTDB_JSON_BOOL) return V_BOOL;
  if (kind == FEMU_RTDB_JSON_NUMBER) return bound && !is_double ? V_LONG : V_NUM;
  return kind == FEMU_RTDB_JSON_STRING ? V_STR : V_JSON;
}

/* A missing or null auth has null-like members. Only an array or object reuses the requester's copy charge. */
static inline uint8_t femu_rtdb_value_auth(uint32_t kind)
  _ensures(return == (kind == 0 ? 7 : kind == 4 || kind == 5 ? 6 : 5))
{
  if (kind == FEMU_RTDB_JSON_NULL) return V_AUTH_EMPTY;
  if (kind == FEMU_RTDB_JSON_OBJECT || kind == FEMU_RTDB_JSON_ARRAY) return V_AUTH;
  return V_JSON;
}

/* A leaf is scalar. Its optional priority is read through the same representation. */
static inline uint8_t femu_rtdb_value_leaf(uint32_t kind)
  _ensures(return == (kind == 1 ? 1 : kind == 2 ? 2 : 3))
{
  if (kind == FEMU_RTDB_LEAF_BOOL) return V_BOOL;
  return kind == FEMU_RTDB_LEAF_NUMBER ? V_NUM : V_STR;
}

/* The explicit JSON stack pushes children only for containers. */
static inline size_t femu_rtdb_value_children(uint32_t kind, size_t count)
  _ensures(return == (kind == 4 || kind == 5 ? count : 0))
{
  return kind == FEMU_RTDB_JSON_ARRAY || kind == FEMU_RTDB_JSON_OBJECT ? count : 0U;
}

/* The old capacity is retained when it fits. Otherwise double the pending length including the new siblings. */
static inline size_t femu_rtdb_value_stack(size_t pending, size_t more, size_t cap, size_t limit)
  _requires(pending <= cap && cap > 0 && cap <= limit)
  _ensures(return == ((_specint)pending + (_specint)more <= cap ? cap :
                      2 * ((_specint)pending + (_specint)more) > limit ? 0 : 2 * ((_specint)pending + (_specint)more)))
  _ensures(return == 0 || (return <= limit && (_specint)return >= (_specint)pending + (_specint)more))
{
  if (more <= cap - pending) return cap;
  if (pending > limit / 2U || more > limit / 2U - pending) return 0U;
  size_t used = pending + more;
  return used + used;
}

/* Overflow, like failure to allocate the stack, exhausts the work budget. It cannot make a large value cheap. */
static inline uint64_t femu_rtdb_value_cost(uint64_t cost, uint64_t extra)
  _ensures((_specint)return == ((_specint)cost + (_specint)extra > 18446744073709551615 ? 18446744073709551615 : (_specint)cost + (_specint)extra))
  _ensures(return >= cost && return >= extra)
{
  if (extra > UINT64_MAX - cost) return UINT64_MAX;
  return cost + extra;
}

/* A signed array key must index an existing item after the Java integer conversion. */
static inline bool femu_rtdb_value_item(int32_t index, size_t count)
  _ensures(return == (index >= 0 && (_specint)index < (_specint)count))
{
  return index >= 0 && (uint32_t)index < count;
}

#define FEMU_RTDB_VALUE_INVALID 0U
#define FEMU_RTDB_VALUE_NUMBER 1U
#define FEMU_RTDB_VALUE_BYTES 2U
#define FEMU_RTDB_VALUE_UNITS 3U

/* Prefer a byte string when both operands are valid UTF-8. Mixed strings and lone surrogates need a UTF-16 comparison. */
static inline uint8_t femu_rtdb_value_order(uint8_t l, uint8_t r)
  _ensures(return == (l == 2 && r == 2 ? 1 : l == 3 && r == 3 ? 2 :
                      (l == 3 || l == 4) && (r == 3 || r == 4) ? 3 : 0))
{
  if (l == V_NUM && r == V_NUM) return FEMU_RTDB_VALUE_NUMBER;
  if (l == V_STR && r == V_STR) return FEMU_RTDB_VALUE_BYTES;
  if ((l == V_STR || l == V_UNITS) && (r == V_STR || r == V_UNITS)) return FEMU_RTDB_VALUE_UNITS;
  return FEMU_RTDB_VALUE_INVALID;
}

/* A comparison with NaN is always false and bypasses the three-way comparison. */
static inline bool femu_rtdb_value_relation(uint32_t op, int order)
  _ensures(return == (op == 7 ? order < 0 : op == 8 ? order <= 0 : op == 9 ? order > 0 : order >= 0))
{
  if (op == FEMU_RTDB_RULES_OP_LT) return order < 0;
  if (op == FEMU_RTDB_RULES_OP_LE) return order <= 0;
  if (op == FEMU_RTDB_RULES_OP_GT) return order > 0;
  return order >= 0;
}

/* Concatenation converts a number on either side to text. A lone-surrogate operand chooses UTF-16 even when the other conversion will fail. */
static inline uint8_t femu_rtdb_value_add(uint8_t l, uint8_t r)
  _ensures(return == (l == 2 && r == 2 ? 1 : l == 4 || r == 4 ? 3 : l == 3 || r == 3 ? 2 : 0))
{
  if (l == V_NUM && r == V_NUM) return FEMU_RTDB_VALUE_NUMBER;
  if (l == V_UNITS || r == V_UNITS) return FEMU_RTDB_VALUE_UNITS;
  if (l == V_STR || r == V_STR) return FEMU_RTDB_VALUE_BYTES;
  return FEMU_RTDB_VALUE_INVALID;
}

/* Indexing an object has three accepted key forms. A lone surrogate denotes an unmatchable key. */
static inline uint8_t femu_rtdb_value_key(uint8_t kind)
  _ensures(return == (kind == 2 ? 1 : kind == 3 ? 2 : kind == 4 ? 3 : 0))
{
  if (kind == V_NUM) return FEMU_RTDB_VALUE_NUMBER;
  if (kind == V_STR) return FEMU_RTDB_VALUE_BYTES;
  return kind == V_UNITS ? FEMU_RTDB_VALUE_UNITS : FEMU_RTDB_VALUE_INVALID;
}

/* String replacement must split surrogate pairs when inserting at every UTF-16 boundary. */
static inline bool femu_rtdb_value_split(uint32_t method, uint8_t target, uint8_t replacement, size_t len)
  _ensures(return == (method == FEMU_RTDB_RULES_M_REPLACE && target == 3 && replacement == 3 && len == 0))
{
  return method == FEMU_RTDB_RULES_M_REPLACE && target == V_STR && replacement == V_STR && len == 0U;
}

#endif
