#ifndef FEMU_RTDB_RULES_ACCESS_SCAN_H
#define FEMU_RTDB_RULES_ACCESS_SCAN_H

#include "femu_rtdb_rules_eval.h"
#include "femu_rtdb_rules_eval_scan.h"

/* The tree builder and type checker both refer to nodes by their index in the same immutable array. */
static inline const femu_rtdb_rules_expr_t *node_at_index(_array const femu_rtdb_rules_expr_t *nodes, size_t index)
  _requires(index < nodes._length)
  _ensures(return == &nodes[index])
{
  return &nodes[index];
}

typedef enum { LOC_ABSENT = 0, LOC_NODE, LOC_PRIORITY } loc_kind_t;

/* A temporary lookup path may hold extra keys. Check the actual path buffer and narrowing of its depth before copying. */
static inline bool femu_rtdb_access_path(size_t len, uint32_t depth)
  _ensures(return == (len <= 1537 && depth <= 65535))
{
  return len <= FEMU_RTDB_PATH_CAP_BYTES && depth <= UINT16_MAX;
}

/* Leave out the final key and its preceding slash. With one key, the parent is the root. */
static inline size_t femu_rtdb_access_parent(_array const uint8_t *s, size_t n)
  _requires(s._length == n)
  _ensures(return <= n && (n > 0 ==> return < n))
  _ensures(return > 0 ==> s[return] == 47)
  _ensures(_forall(size_t j, return < j && j < n ==> s[j] != 47))
{
  size_t i = n;
  while (i > 0U && s[i - 1U] != '/')
    _invariant(i <= n && s._length == n)
    _invariant(_forall(size_t j, i <= j && j < n ==> s[j] != 47))
    _decreases(i)
  {
    i--;
  }
  return i == 0U ? 0U : i - 1U;
}

/* Empty components do not count. When the first nonempty name is .info the ordering is invalid, even with leading slashes. */
static inline bool femu_rtdb_access_info(_array const uint8_t *s, size_t n, uint32_t keys)
  _requires(s._length == n)
  _ensures(return == (keys == 0 && n == 5 && s[0] == 46 && s[1] == 105 && s[2] == 110 && s[3] == 102 && s[4] == 111))
{
  return keys == 0U && n == 5U && s[0] == '.' && s[1] == 'i' && s[2] == 'n' && s[3] == 'f' && s[4] == 'o';
}

/* Before copying a nonempty component, reserve the separator only when a preceding component exists. Return the new end or zero. */
static inline size_t femu_rtdb_access_join(size_t w, uint32_t keys, size_t bytes, size_t cap)
  _requires(bytes > 0)
  _ensures((return == 0) == (keys == 4294967295 || (_specint)w + (_specint)bytes + (keys > 0 ? 1 : 0) > cap))
  _ensures(return != 0 ==> (return <= cap && (_specint)return == (_specint)w + (_specint)bytes + (keys > 0 ? 1 : 0)))
{
  if (keys == UINT32_MAX || w >= cap || bytes > cap - w) return 0U;
  size_t end = w + bytes;
  if (keys == 0U) return end;
  return end == cap ? 0U : end + 1U;
}

/* The part of a location ending just before its .priority key. The key must be the last one. */
static inline bool femu_rtdb_access_priority(uint32_t key, uint32_t depth, size_t start, _out size_t *prefix)
  _ensures(return == ((_specint)key + 1 == (_specint)depth))
  _ensures(*prefix == (start > 0 ? start - 1 : 0))
{
  *prefix = start > 0U ? start - 1U : 0U;
  return depth > 0U && key == depth - 1U;
}

#define FEMU_RTDB_ACCESS_EMPTY 0U
#define FEMU_RTDB_ACCESS_PRIORITY 1U
#define FEMU_RTDB_ACCESS_LEAF 2U
#define FEMU_RTDB_ACCESS_CHILDREN 3U

/* A priority has the value of a leaf. An internal node has a non-null sentinel, which cannot equal a scalar. */
static inline uint8_t femu_rtdb_access_value(uint32_t kind, bool children)
  _ensures(return == (kind == 0 ? 0 : kind == 2 ? 1 : children ? 3 : 2))
{
  if (kind == LOC_ABSENT) return FEMU_RTDB_ACCESS_EMPTY;
  if (kind == LOC_PRIORITY) return FEMU_RTDB_ACCESS_PRIORITY;
  return children ? FEMU_RTDB_ACCESS_CHILDREN : FEMU_RTDB_ACCESS_LEAF;
}

/* Snapshot type predicates only test the leaf representation of a value. */
static inline bool femu_rtdb_access_type(uint32_t method, uint32_t kind)
  _ensures(return == (method == FEMU_RTDB_RULES_M_IS_NUMBER ? kind == FEMU_RTDB_LEAF_NUMBER :
                      method == FEMU_RTDB_RULES_M_IS_STRING ? kind == FEMU_RTDB_LEAF_STRING : kind == FEMU_RTDB_LEAF_BOOL))
{
  if (method == FEMU_RTDB_RULES_M_IS_NUMBER) return kind == FEMU_RTDB_LEAF_NUMBER;
  if (method == FEMU_RTDB_RULES_M_IS_STRING) return kind == FEMU_RTDB_LEAF_STRING;
  return kind == FEMU_RTDB_LEAF_BOOL;
}

/* At most five bytes per UTF-16 unit for a dollar-prefixed surrogate and one extra slot for the terminator. */
static inline size_t femu_rtdb_access_key_capacity(size_t n, size_t limit)
  _ensures((return == 0) == (5 * (_specint)n + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == 5 * (_specint)n + 1))
{
  if (limit == 0U || n > (limit - 1U) / 5U) return 0U;
  return 5U * n + 1U;
}

/* A lone surrogate becomes an impossible key, '$' and exactly four upper-case hexadecimal digits. */
static inline void femu_rtdb_access_surrogate(uint16_t unit, _array uint8_t *out)
  _requires(out._length == 5)
  _ensures(out._length == 5 && out[0] == 36)
  _ensures(out[1] == (unit / 4096 < 10 ? 48 : 55) + unit / 4096)
  _ensures(out[2] == ((unit / 256) % 16 < 10 ? 48 : 55) + (unit / 256) % 16)
  _ensures(out[3] == ((unit / 16) % 16 < 10 ? 48 : 55) + (unit / 16) % 16)
  _ensures(out[4] == (unit % 16 < 10 ? 48 : 55) + unit % 16)
{
  out[0] = '$';
  out[1] = femu_rtdb_eval_hex_upper(unit / 4096U);
  out[2] = femu_rtdb_eval_hex_upper(unit / 256U % 16U);
  out[3] = femu_rtdb_eval_hex_upper(unit / 16U % 16U);
  out[4] = femu_rtdb_eval_hex_upper(unit % 16U);
}

#endif
