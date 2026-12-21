#ifndef FEMU_FS_QUERY_DECISIONS_H
#define FEMU_FS_QUERY_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: comparisons */

/* Integer and double share a query type. Unrecognized kinds use rank zero. */
static inline uint8_t fs_val_type_rank(uint32_t kind)
  _ensures(return == (kind > 11 ? 0 : kind <= 2 ? kind + 1 : kind))
{
  if (kind > 11U) return 0U;
  return (uint8_t)(kind <= 2U ? kind + 1U : kind);
}

/* A missing field satisfies no unary operator, including either negation. */
static inline bool femu_fs_query_unary(uint32_t op, bool present, bool null_value, bool nan_value)
  _ensures(return == (present && ((op == 2 && nan_value) || (op == 3 && null_value) ||
                                (op == 4 && !null_value && !nan_value) || (op == 5 && !null_value))))
{
  if (!present) return false;
  if (op == 2U) return nan_value;
  if (op == 3U) return null_value;
  if (op == 4U) return !nan_value && !null_value;
  return op == 5U && !null_value;
}

/* Reject (0), accept (1), or compare the encoded keys (2). Only NOT_EQUAL accepts mismatched non-null ranks or NaNs. */
static inline uint32_t femu_fs_query_comparison(uint32_t op, uint8_t left, uint8_t right, bool nan_value)
  _ensures(return == (left == 1 || right == 1 ? 0 : !nan_value && left == right ? 2 : op == 6 ? 1 : 0))
{
  if (left == 1U || right == 1U) return 0U;
  if (nan_value || left != right) return op == 6U ? 1U : 0U;
  return 2U;
}

/* A failed allocation must not make the order-key comparison's sentinel zero look like equality. */
static inline bool femu_fs_query_match(uint32_t op, int32_t cmp, bool oom)
  _ensures(return == (!oom && ((op == 1 && cmp < 0) || (op == 2 && cmp <= 0) || (op == 3 && cmp > 0) ||
                               (op == 4 && cmp >= 0) || (op == 5 && cmp == 0) || (op == 6 && cmp != 0))))
{
  if (oom) return false;
  if (op == 1U) return cmp < 0;
  if (op == 2U) return cmp <= 0;
  if (op == 3U) return cmp > 0;
  if (op == 4U) return cmp >= 0;
  if (op == 5U) return cmp == 0;
  return op == 6U && cmp != 0;
}

/* Which array operands each membership operator needs. NOT_IN also excludes a null field. */
static inline bool femu_fs_query_membership(uint32_t op, uint32_t field, uint32_t operand)
  _ensures(return == ((op == 7 && field == 9) || (op == 8 && operand == 9) ||
                      (op == 9 && field == 9 && operand == 9) || (op == 10 && operand == 9 && field != 0)))
{
  if (op == 7U) return field == 9U;
  if (operand != 9U) return false;
  if (op == 8U) return true;
  if (op == 9U) return field == 9U;
  return op == 10U && field != 0U;
}

/* Proof group: buffers */

/* Include the component terminator when deciding whether to append to the stack buffer. */
static inline bool femu_fs_query_key_room(bool heap, size_t used, size_t length)
  _ensures(return == (!heap && (_specint)used + (_specint)length + 1 <= 256))
{
  return !heap && used < 256U && length < 256U - used;
}

/* The first heap buffer includes all earlier components, the pending key, and spare space. Zero refuses overflow. */
static inline size_t femu_fs_query_key_reserve(size_t used, size_t length, size_t limit)
  _ensures((return == 0) == ((_specint)used + (_specint)length + 64 > (_specint)limit))
  _ensures(return != 0 ==> ((_specint)return == (_specint)used + (_specint)length + 64 && return <= limit))
{
  if (used > limit || length > limit - used || 64U > limit - used - length) return 0U;
  return used + length + 64U;
}

/* The caller passes the largest number of candidates whose byte count is representable. */
static inline size_t femu_fs_query_grow(size_t cap, size_t max_count)
  _ensures(cap == 0 ==> return == (max_count < 32 ? 0 : 32))
  _ensures(cap != 0 && 2 * (_specint)cap <= (_specint)max_count ==> (_specint)return == 2 * (_specint)cap)
  _ensures(cap != 0 && 2 * (_specint)cap > (_specint)max_count ==> return == 0)
  _ensures(return <= max_count && (return == 0 || return > cap))
{
  if (cap == 0U) return max_count < 32U ? 0U : 32U;
  if (cap > max_count / 2U) return 0U;
  return cap * 2U;
}

/* A cursor may supply fewer ordered columns, so only the common prefix is compared. */
static inline size_t femu_fs_query_cursor_prefix(size_t document, size_t cursor)
  _ensures(return == (document < cursor ? document : cursor))
  _ensures(return <= document && return <= cursor)
{
  return cursor <= document ? cursor : document;
}

/* Equal prefixes are included at startAt and endAt and excluded at startAfter and endBefore. */
static inline bool femu_fs_query_cursor_allows(int32_t cmp, bool start, bool before)
  _ensures(return == (cmp == 0 ? start == before : cmp > 0 ? start : !start))
{
  if (start) return before ? cmp >= 0 : cmp > 0;
  return before ? cmp < 0 : cmp <= 0;
}

/* Bits 0 and 1 select the lower endpoint and inclusion respectively. */
static inline uint32_t femu_fs_query_endpoint(bool start, bool before, bool descending)
  _ensures(return == ((start != descending ? 1 : 0) + (start == before ? 2 : 0)))
{
  return (start != descending ? 1U : 0U) + (start == before ? 2U : 0U);
}

/* Proof group: scope */

/* The start of the last segment in s[0,n), or zero when there is no slash. */
static inline size_t femu_fs_query_last_start(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> s[return - 1] == 47)
  _ensures(_forall(size_t j, return <= j && j < n ==> s[j] != 47))
{
  size_t i = n;
  while (i > 0U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, i <= j && j < n ==> s[j] != 47))
    _decreases(i)
  {
    if (s[i - 1U] == 47U) return i;
    i--;
  }
  return 0U;
}

/* An ancestor must leave a slash and at least one byte of relative path. */
static inline bool femu_fs_query_has_child(_array const uint8_t *s, size_t n, size_t parent)
  _requires(n <= s._length)
  _ensures(return == ((_specint)parent + 1 < (_specint)n && s[parent] == 47))
{
  return parent < n && n - parent > 1U && s[parent] == 47U;
}

/* An empty selector includes any collection. A direct selector excludes nested collections. */
static inline bool femu_fs_query_scope(bool descendants, size_t collection_start, size_t selector_len, bool same)
  _ensures(return == ((descendants || collection_start == 0) && (selector_len == 0 || same)))
{
  if (collection_start != 0U && !descendants) return false;
  return selector_len == 0U || same;
}

/* The magic unquoted key field. Quoted spellings remain ordinary field paths here. */
static inline bool femu_fs_query_name(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n == 8 && s[0] == 95 && s[1] == 95 && s[2] == 110 && s[3] == 97 &&
                      s[4] == 109 && s[5] == 101 && s[6] == 95 && s[7] == 95))
{
  return n == 8U && s[0] == '_' && s[1] == '_' && s[2] == 'n' && s[3] == 'a' &&
         s[4] == 'm' && s[5] == 'e' && s[6] == '_' && s[7] == '_';
}

/* Canonical segment order falls back to the only path that still has a suffix. */
static inline int32_t femu_fs_query_path_tail(size_t left, size_t left_len, size_t right, size_t right_len)
  _ensures(return == (left < left_len ? 1 : right < right_len ? -1 : 0))
{
  if (left < left_len) return 1;
  if (right < right_len) return -1;
  return 0;
}

/* Proof group: rules */

/* Numeric twin eligibility after encoding. Return 0 for no twin, 1 for a twin, 2 for allocation failure. */
static inline uint32_t femu_fs_query_twin(uint32_t first, uint32_t second, bool same)
  _ensures(return == (first == 1 || second == 1 ? 2 : first == 0 && second == 0 && same ? 1 : 0))
{
  if (first == 1U || second == 1U) return 2U;
  if (first != 0U || second != 0U) return 0U;
  return same ? 1U : 0U;
}

/* Inspect the numeric value (1), array elements (2), map entries (3), or no value (0). */
static inline uint32_t femu_fs_query_number_walk(uint32_t kind)
  _ensures(return == (kind == 2 || kind == 3 ? 1 : kind == 9 ? 2 : kind == 11 ? 3 : 0))
{
  if (kind == 2U || kind == 3U) return 1U;
  if (kind == 9U) return 2U;
  if (kind == 11U) return 3U;
  return 0U;
}

/* Decompose AND (1), normalize IS_NULL (2), check unanimous IN (3), bind equality (4), or leave unconstrained (0). */
static inline uint32_t femu_fs_query_constraint(uint32_t kind, uint32_t op)
  _ensures(return == (kind == 2 ? 1 : kind == 1 && op == 3 ? 2 : kind == 0 && op == 8 ? 3 : kind == 0 && op == 5 ? 4 : 0))
{
  if (kind == 2U) return 1U;
  if (kind == 1U && op == 3U) return 2U;
  if (kind != 0U) return 0U;
  if (op == 8U) return 3U;
  return op == 5U ? 4U : 0U;
}

/* A nonempty top-level OR authorizes every branch. Zero rejects a branch list that would exceed the local array. */
static inline size_t femu_fs_query_branches(bool is_or, size_t children)
  _ensures(return == (!is_or || children == 0 ? 1 : children > 32 ? 0 : children))
  _ensures(return <= 32)
{
  if (!is_or || children == 0U) return 1U;
  return children > 32U ? 0U : children;
}

/* A numeric ambiguity doubles the number of CEL evaluations. Refuse an invalid slot count instead of shifting by it. */
static inline uint32_t femu_fs_query_combinations(size_t slots)
  _ensures(return == (slots == 0 ? 1 : slots == 1 ? 2 : slots == 2 ? 4 : slots == 3 ? 8 : slots == 4 ? 16 : 0))
{
  if (slots > 4U) return 0U;
  uint32_t total = 1U;
  size_t i = 0U;
  while (i < slots)
    _invariant(i <= slots && slots <= 4)
    _invariant(total == (i == 0 ? 1 : i == 1 ? 2 : i == 2 ? 4 : i == 3 ? 8 : 16))
    _decreases(slots - i)
  {
    total *= 2U;
    i++;
  }
  return total;
}

/* Proof group: order */

/* Unary negations and explicit field inequalities produce implicit order clauses. */
static inline bool femu_fs_query_inequality(uint32_t kind, uint32_t op, size_t bytes)
  _ensures(return == (bytes > 0 && ((kind == 0 && ((1 <= op && op <= 4) || op == 6 || op == 10)) ||
                                  (kind == 1 && (op == 4 || op == 5)))))
{
  if (bytes == 0U) return false;
  if (kind == 1U) return op == 4U || op == 5U;
  if (kind != 0U) return false;
  return (op >= 1U && op <= 4U) || op == 6U || op == 10U;
}

/* Eagerly report whether to recurse through children, count the leaf, or ignore the absent filter. */
static inline uint32_t femu_fs_query_leaf_action(bool present, uint32_t kind)
  _ensures(return == (!present ? 0 : kind == 2 || kind == 3 ? 2 : 1))
{
  if (!present) return 0U;
  return kind == 2U || kind == 3U ? 2U : 1U;
}

/* Dot product ranks larger scores first. Ties, including unordered comparisons, fall through to the name key. */
static inline int32_t femu_fs_query_distance(bool less, bool greater, bool descending)
  _ensures(return == (descending ? (greater ? -1 : less ? 1 : 0) : (less ? -1 : greater ? 1 : 0)))
{
  if (descending ? greater : less) return -1;
  if (descending ? less : greater) return 1;
  return 0;
}

/* A missing path takes priority over zero length (2) and malformed dimension storage (3). Check dimensions only on 4. */
static inline uint32_t femu_fs_query_vector(bool present, size_t collection, size_t field, size_t count, bool storage)
  _ensures(return == (!present ? 0 : collection == 0 || field == 0 ? 1 : count == 0 ? 2 : !storage || count > 2048 ? 3 : 4))
  _ensures(return == 4 ==> storage && count > 0 && count <= 2048)
{
  if (!present) return 0U;
  if (collection == 0U || field == 0U) return 1U;
  if (count == 0U) return 2U;
  if (!storage || count > 2048U) return 3U;
  return 4U;
}

/* An invalid distance measure or limit (1) precedes the dedicated non-finite threshold refusal (2). */
static inline uint32_t femu_fs_query_threshold(uint32_t measure, bool valid_limit, bool invalid_threshold)
  _ensures(return == (measure < 1 || measure > 3 || !valid_limit ? 1 : invalid_threshold ? 2 : 0))
{
  if (measure < 1U || measure > 3U || !valid_limit) return 1U;
  return invalid_threshold ? 2U : 0U;
}

/* Proof group: allocation */

/* An encoding failure compares as zero. Only an allocation error propagates through the separate error flag. */
static inline uint32_t femu_fs_query_key_status(uint32_t first, uint32_t second)
  _ensures(return == (first == 1 || second == 1 ? 2 : first == 0 && second == 0 ? 1 : 0))
{
  if (first == 1U || second == 1U) return 2U;
  return first == 0U && second == 0U ? 1U : 0U;
}

/* A contiguous array must leave room for every extra slot before its element count is scaled to bytes. */
static inline bool femu_fs_query_array_fits(size_t count, size_t extra, size_t max_count)
  _ensures(return == ((_specint)count + (_specint)extra <= (_specint)max_count))
{
  return count <= max_count && extra <= max_count - count;
}

/* An equality constraint on the document name applies only to a nonempty string or reference. */
static inline uint32_t femu_fs_query_exact_name(uint32_t kind, size_t bytes, bool previous, bool same)
  _ensures(return == ((kind != 5 && kind != 7) || bytes == 0 ? 0 : previous && !same ? 2 : 1))
{
  if (kind != 5U && kind != 7U) return 0U;
  if (bytes == 0U) return 0U;
  return previous && !same ? 2U : 1U;
}

/* An exhausted lookup budget wins over a matching allow rule, including in the recorded denial reason. */
static inline uint32_t femu_fs_query_rule_result(bool exceeded, bool allowed)
  _ensures(return == (exceeded ? 2 : allowed ? 0 : 1))
{
  if (exceeded) return 2U;
  return allowed ? 0U : 1U;
}

#endif
