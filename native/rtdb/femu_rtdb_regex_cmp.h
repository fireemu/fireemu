#ifndef FEMU_RTDB_REGEX_CMP_H
#define FEMU_RTDB_REGEX_CMP_H
/* Proved comparison, range, and edge-joining decisions for femu_rtdb_rules_regex.c. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Transition edge over an inclusive UTF-16 unit range. Fixed-width fields only, so PAL --portable proves arrays. */
typedef struct {
  uint16_t lo;
  uint16_t hi;
  uint32_t to;
} femu_rtdb_regex_edge_t;

static inline int femu_rtdb_regex_cmp_u32(uint32_t x, uint32_t y)
  _ensures(return == (x < y ? -1 : x > y ? 1 : 0))
{
  return x < y ? -1 : x > y ? 1 : 0;
}

static inline int femu_rtdb_regex_cmp_pair(uint32_t x0, uint32_t x1, uint32_t y0, uint32_t y1)
  _ensures(return == (x0 < y0 ? -1 : x0 > y0 ? 1 : x1 < y1 ? -1 : x1 > y1 ? 1 : 0))
{
  if (x0 != y0) return x0 < y0 ? -1 : 1;
  return x1 < y1 ? -1 : x1 > y1 ? 1 : 0;
}

/* Lexicographic comparison of (uint32_t, uint16_t, uint16_t): used for compare_edge_by_target and compare_incoming. */
static inline int femu_rtdb_regex_cmp_u32_range(uint32_t x0, uint16_t x1, uint16_t x2, uint32_t y0, uint16_t y1,
                                                uint16_t y2)
  _ensures(return == (x0 < y0 ? -1 : x0 > y0 ? 1 : x1 < y1 ? -1 : x1 > y1 ? 1 : x2 < y2 ? -1 : x2 > y2 ? 1 : 0))
{
  if (x0 != y0) return x0 < y0 ? -1 : 1;
  if (x1 != y1) return x1 < y1 ? -1 : 1;
  return x2 < y2 ? -1 : x2 > y2 ? 1 : 0;
}

/* Lexicographic comparison of (lo, hi, to): used for compare_edge_by_unit. */
static inline int femu_rtdb_regex_cmp_edge_by_unit(uint16_t x_lo, uint16_t x_hi, uint32_t x_to, uint16_t y_lo,
                                                   uint16_t y_hi, uint32_t y_to)
  _ensures(return ==
           (x_lo < y_lo ? -1 : x_lo > y_lo ? 1 : x_hi < y_hi ? -1 : x_hi > y_hi ? 1 : x_to < y_to ? -1 : x_to > y_to ? 1 : 0))
{
  if (x_lo != y_lo) return x_lo < y_lo ? -1 : 1;
  if (x_hi != y_hi) return x_hi < y_hi ? -1 : 1;
  return x_to < y_to ? -1 : x_to > y_to ? 1 : 0;
}

/* Lexicographic comparison of three uint32_t keys: used for compare_split. */
static inline int femu_rtdb_regex_cmp_triple(uint32_t x0, uint32_t x1, uint32_t x2, uint32_t y0, uint32_t y1,
                                             uint32_t y2)
  _ensures(return == (x0 < y0 ? -1 : x0 > y0 ? 1 : x1 < y1 ? -1 : x1 > y1 ? 1 : x2 < y2 ? -1 : x2 > y2 ? 1 : 0))
{
  if (x0 != y0) return x0 < y0 ? -1 : 1;
  if (x1 != y1) return x1 < y1 ? -1 : 1;
  return x2 < y2 ? -1 : x2 > y2 ? 1 : 0;
}

/* Intersection of two inclusive UTF-16 ranges; writes the overlap into *lo..*hi when non-empty. */
static inline bool femu_rtdb_regex_range_intersect(uint16_t lo1, uint16_t hi1, uint16_t lo2, uint16_t hi2,
                                                   _out uint16_t *lo, _out uint16_t *hi)
  _ensures(*lo == (lo1 > lo2 ? lo1 : lo2))
  _ensures(*hi == (hi1 < hi2 ? hi1 : hi2))
  _ensures(return == (*lo <= *hi))
{
  uint16_t a = lo1 > lo2 ? lo1 : lo2;
  uint16_t b = hi1 < hi2 ? hi1 : hi2;
  *lo = a;
  *hi = b;
  return a <= b;
}

/* Automaton representation for range [lo, hi]: 0 = empty, 1 = singleton word, 2 = two-state range graph. */
static inline uint8_t femu_rtdb_regex_range_mode(uint16_t lo, uint16_t hi)
  _ensures(return == (lo > hi ? 0 : lo == hi ? 1 : 2))
{
  if (lo > hi) return 0U;
  if (lo == hi) return 1U;
  return 2U;
}

/* Whether a new edge [lo, hi] -> to immediately continues the previous edge [*, prev_hi] -> prev_to (walk_edge). */
static inline bool femu_rtdb_regex_edge_can_join(uint32_t prev_to, uint16_t prev_hi, uint32_t to, uint32_t lo)
  _ensures(return == (prev_to == to && (_specint)prev_hi + 1 == (_specint)lo))
{
  return prev_to == to && (uint32_t)prev_hi + 1U == lo;
}

/* Whether a sorted edge [edge_lo, *] -> edge_to overlaps or adjoins [*, last_hi] -> last_to (graph_reduce_edges). */
static inline bool femu_rtdb_regex_edge_merges(uint32_t last_to, uint16_t last_hi, uint32_t edge_to, uint16_t edge_lo)
  _ensures(return == (last_to == edge_to && (_specint)edge_lo <= (_specint)last_hi + 1))
{
  return last_to == edge_to && (uint32_t)edge_lo <= (uint32_t)last_hi + 1U;
}

static inline uint16_t femu_rtdb_regex_edge_max_hi(uint16_t a, uint16_t b)
  _ensures(return == (a > b ? a : b))
{
  return a > b ? a : b;
}

#endif
