#ifndef FEMU_RTBDATA_UNION_H
#define FEMU_RTBDATA_UNION_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

typedef enum {
  RTB_UNION_EARLIER,
  RTB_UNION_LATER,
  RTB_UNION_ARRAYS,
  RTB_UNION_OBJECTS,
  RTB_UNION_INDEX_EARLIER,
  RTB_UNION_INDEX_LATER
} rtbdata_union_t;

/* Containers take precedence over leaves. Mixed containers first turn the array into an object of its indices. */
static inline rtbdata_union_t rtbdata_union_plan(bool first_container, bool second_container, bool first_array, bool second_array)
  _ensures(return == (!second_container ? (first_container ? RTB_UNION_EARLIER : RTB_UNION_LATER) :
                      (!first_container ? RTB_UNION_LATER :
                       (first_array && second_array ? RTB_UNION_ARRAYS :
                        (first_array ? RTB_UNION_INDEX_EARLIER :
                         (second_array ? RTB_UNION_INDEX_LATER : RTB_UNION_OBJECTS))))))
{
  if (!second_container) return first_container ? RTB_UNION_EARLIER : RTB_UNION_LATER;
  if (!first_container) return RTB_UNION_LATER;
  if (first_array && second_array) return RTB_UNION_ARRAYS;
  if (first_array) return RTB_UNION_INDEX_EARLIER;
  if (second_array) return RTB_UNION_INDEX_LATER;
  return RTB_UNION_OBJECTS;
}

/* The object union can use at most the sum of the counts. Leave one slot for parser_alloc. */
static inline bool rtbdata_union_capacity(size_t a, size_t b, size_t maximum, _out size_t *total)
  _ensures(return == ((_specint)a + (_specint)b < (_specint)maximum))
  _ensures(*total == (return ? (_specint)a + (_specint)b : 0))
{
  if (a >= maximum || b >= maximum - a) {
    *total = 0U;
    return false;
  }
  *total = a + b;
  return true;
}

typedef enum {
  RTB_TAKE_FIRST,
  RTB_TAKE_SECOND,
  RTB_TAKE_BOTH
} rtbdata_take_t;

/* A sorted merge of object members consumes both cursors on an equal key and only the earlier key otherwise. */
static inline rtbdata_take_t rtbdata_union_next(size_t first, size_t second, int cmp, size_t *a, size_t *b)
  _requires(*a <= first && *b <= second && (*a < first || *b < second))
  _ensures(return == (_old(*a) == first ? RTB_TAKE_SECOND : (_old(*b) == second ? RTB_TAKE_FIRST :
                      (cmp < 0 ? RTB_TAKE_FIRST : (cmp > 0 ? RTB_TAKE_SECOND : RTB_TAKE_BOTH)))))
  _ensures(*a == (return == RTB_TAKE_SECOND ? _old(*a) : (_specint)_old(*a) + 1) && *a <= first)
  _ensures(*b == (return == RTB_TAKE_FIRST ? _old(*b) : (_specint)_old(*b) + 1) && *b <= second)
  _ensures((*a > _old(*a) || *b > _old(*b)) && (*a == _old(*a) || _old(*a) < first) &&
           (*b == _old(*b) || _old(*b) < second))
{
  size_t i = *a, j = *b;
  if (j == second || (i < first && cmp < 0)) {
    *a = i + 1U;
    return RTB_TAKE_FIRST;
  }
  if (i == first || cmp > 0) {
    *b = j + 1U;
    return RTB_TAKE_SECOND;
  }
  *a = i + 1U;
  *b = j + 1U;
  return RTB_TAKE_BOTH;
}

/* The array union merges the common prefix and preserves the tail of the longer input. */
static inline size_t rtbdata_union_span(size_t a, size_t b, _out size_t *common, _out bool *tail_first)
  _ensures(*common == (a < b ? a : b))
  _ensures(return == (a > b ? a : b) && *tail_first == (a > b))
  _ensures((_specint)return + (_specint)*common == (_specint)a + (_specint)b)
{
  *tail_first = a > b;
  *common = a < b ? a : b;
  return a > b ? a : b;
}

/* A pair in a duplicate-key run. The odd final member is carried alone, with right == width as the sentinel. */
static inline bool rtbdata_union_pair(size_t width, size_t at, _out size_t *left, _out size_t *right)
  _requires(width > 1 && at < width / 2 + width % 2)
  _ensures(*left == 2 * (_specint)at && *right == 2 * (_specint)at + 1)
  _ensures(at <= *left && *left < width && *right <= width && return == (*right < width))
{
  size_t index = at + at;
  *left = index;
  *right = index + 1U;
  return index + 1U < width;
}

#endif
