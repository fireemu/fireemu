#ifndef FEMU_RTDB_PAYLOAD_PLAN_H
#define FEMU_RTDB_PAYLOAD_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* An explicit namespace wins even when it is empty. A host label is a name only if it ended before the host. */
static inline int namespace_source(bool explicit_name, size_t label, size_t host_len, size_t fallback, size_t cap)
  _requires(label <= host_len)
  _ensures(return == (explicit_name ? 1 : (label < host_len ? 2 : (fallback <= cap ? 0 : -1))))
{
  if (explicit_name) return 1;
  if (label != host_len) return 2;
  return fallback > cap ? -1 : 0;
}

/* The configured default is already canonical. Copy just its bytes, with no case folding or terminator. */
static inline void namespace_fallback(_array const uint8_t *name, size_t len, _array uint8_t *out, size_t cap)
  _requires(name._length >= len && len <= cap && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < len ==> out[j] == name[j]))
  _ensures(_forall(size_t j, (len <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  (void)cap;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && len <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> out[j] == name[j]))
    _invariant(_forall(size_t j, (i <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    out[i] = name[i];
    i++;
  }
}

static inline bool sv_timestamp(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len == 9 && text[0] == 116 && text[1] == 105 && text[2] == 109 && text[3] == 101 &&
                      text[4] == 115 && text[5] == 116 && text[6] == 97 && text[7] == 109 && text[8] == 112))
{
  return len == 9U && text[0] == 't' && text[1] == 'i' && text[2] == 'm' && text[3] == 'e' &&
         text[4] == 's' && text[5] == 't' && text[6] == 'a' && text[7] == 'm' && text[8] == 'p';
}

/* Only an object with exactly one numeric increment is a server value. */
static inline bool sv_increment(uint32_t kind, size_t members, bool has_increment, uint32_t value_kind)
  _ensures(return == (kind == 5 && members == 1 && has_increment && value_kind == 2))
{
  if (kind != 5U || members != 1U) return false;
  return has_increment && value_kind == 2U;
}

/* The only dot-prefixed keys exempt from the ordinary key validator. */
static inline bool body_special_key(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == ((len == 3 && key[0] == 46 && key[1] == 115 && key[2] == 118) ||
                      (len == 6 && key[0] == 46 && key[1] == 118 && key[2] == 97 && key[3] == 108 && key[4] == 117 && key[5] == 101) ||
                      (len == 9 && key[0] == 46 && key[1] == 112 && key[2] == 114 && key[3] == 105 && key[4] == 111 && key[5] == 114 &&
                       key[6] == 105 && key[7] == 116 && key[8] == 121)))
{
  if (len == 0U || key[0] != '.') return false;
  if (len == 3U) return key[1] == 's' && key[2] == 'v';
  if (len == 6U) return key[1] == 'v' && key[2] == 'a' && key[3] == 'l' && key[4] == 'u' && key[5] == 'e';
  return len == 9U && key[1] == 'p' && key[2] == 'r' && key[3] == 'i' && key[4] == 'o' && key[5] == 'r' &&
         key[6] == 'i' && key[7] == 't' && key[8] == 'y';
}

/* Empty input takes precedence over allocation failure, which in turn precedes checking strict UTF-8. */
static inline uint32_t body_decode_status(size_t len, bool decoded, bool strict, bool utf8)
  _ensures(return == (len == 0 ? 1 : (!decoded ? 3 : (strict && !utf8 ? 2 : 0))))
{
  if (len == 0U) return 1U;
  if (!decoded) return 3U;
  return strict && !utf8 ? 2U : 0U;
}

/* Reject a strict lone surrogate (-1), keep the initial read (0), read in official order (1), or also measure the union (2). */
static inline int body_reread(bool strict, bool replaced, bool irregular, uint32_t method)
  _ensures(return == (strict && replaced ? -1 : (!irregular ? 0 : (method == 1 ? 2 : 1))))
{
  if (strict && replaced) return -1;
  if (!irregular) return 0;
  return method == 1U ? 2 : 1;
}

/* Ensure the key-order array has room for every key and one spare slot even for an empty input. */
static inline bool body_order_fits(uint64_t count, uint64_t width, uint64_t limit)
  _requires(width > 0)
  _ensures(return == (count < limit / (width == 0 ? 1 : width)))
{
  return count < limit / width;
}

/* A null writes nothing. An object with a server value or .value is a leaf. Otherwise descend into the indicated container. */
static inline int body_walk(uint32_t kind, bool special)
  _ensures(return == (kind == 0 ? -1 : (kind == 4 ? 1 : (kind == 5 && !special ? 2 : 0))))
{
  if (kind == 0U) return -1;
  if (kind == 4U) return 1;
  if (kind == 5U && !special) return 2;
  return 0;
}

/* The longest key and the deepest path may come from different children. A priority contributes a key but never a path. */
static inline bool body_member_widths(bool writes, bool priority, bool child, size_t longest, size_t deepest,
                                      size_t key, size_t below, _out size_t *next_longest, _out size_t *next_deepest)
  _ensures(return == (writes || (!priority && child)))
  _ensures(*next_longest == ((priority || child) && key > longest ? key : longest))
  _ensures(*next_deepest == (!priority && child && below > deepest ? below : deepest))
{
  *next_longest = (priority || child) && key > longest ? key : longest;
  *next_deepest = !priority && child && below > deepest ? below : deepest;
  return writes || (!priority && child);
}

/* The budget counts keys only, not path separators. Compute the sum in mathematical integers even at the size limit. */
static inline bool body_push_budget(uint64_t parent, uint64_t depth, uint64_t child, uint64_t extra, uint64_t limit)
  _ensures(return == ((_specint)parent >= (depth == 0 ? 0 : (_specint)depth - 1) &&
                      (_specint)parent - (depth == 0 ? 0 : (_specint)depth - 1) + child + extra <= limit))
{
  uint64_t separators = depth == 0U ? 0U : depth - 1U;
  if (parent < separators || child > limit || extra > limit - child) return false;
  return parent - separators <= limit - child - extra;
}

/* Each bound field is capped separately. Both must also fit, together, after the already reserved bytes. */
static inline bool sse_bound_fits(uint64_t size, uint64_t limit, uint64_t text, uint64_t key, uint64_t capacity)
  _ensures(return == (text <= limit && key <= limit && (_specint)size + text + key <= capacity))
{
  if (text > limit || key > limit || size > capacity) return false;
  return text <= capacity - size && key <= capacity - size - text;
}

/* A type mismatch, unequal booleans and different container sizes are terminal. Number equality depends on whether this is a filtered view. */
#define FEMU_SSE_DIFFERENT (-1)
#define FEMU_SSE_EQUAL 0
#define FEMU_SSE_NUMBER 1
#define FEMU_SSE_FORM 2
#define FEMU_SSE_TEXT 3
#define FEMU_SSE_ITEMS 4
#define FEMU_SSE_MEMBERS 5
static inline int sse_compare_plan(uint32_t left, uint32_t right, bool same_form, bool booleans_equal, bool counts_equal)
  _ensures(return == (left != right || left > 5 ? -1 : (left == 0 ? 0 : (left == 1 ? (booleans_equal ? 0 : -1) :
                      (left == 2 ? (same_form ? 2 : 1) : (left == 3 ? 3 : (!counts_equal ? -1 : (left == 4 ? 4 : 5))))))))
{
  if (left != right) return FEMU_SSE_DIFFERENT;
  if (left == 0U) return FEMU_SSE_EQUAL;
  if (left == 1U) return booleans_equal ? FEMU_SSE_EQUAL : FEMU_SSE_DIFFERENT;
  if (left == 2U) return same_form ? FEMU_SSE_FORM : FEMU_SSE_NUMBER;
  if (left == 3U) return FEMU_SSE_TEXT;
  if (!counts_equal) return FEMU_SSE_DIFFERENT;
  if (left == 4U) return FEMU_SSE_ITEMS;
  return left == 5U ? FEMU_SSE_MEMBERS : FEMU_SSE_DIFFERENT;
}

#endif
