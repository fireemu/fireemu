#ifndef FEMU_RTDB_REGEX_EDGES_H
#define FEMU_RTDB_REGEX_EDGES_H
/* Proved edge-array scans, slice equalities, and pair deduplication for femu_rtdb_rules_regex.c. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_regex_cmp.h"
#include "pal.h"

/* Target of the first edge containing `unit`, or UINT32_MAX when none does (graph_target, accepts). */
static inline uint32_t femu_rtdb_regex_edges_target(_array const femu_rtdb_regex_edge_t *edges, uint32_t count,
                                                    uint32_t unit)
  _requires(edges._length == count)
  _requires(_forall(size_t i, i < count ==> edges[i].to < 4294967295))
  _ensures((return == 4294967295) == _forall(size_t i, i < count ==> !(edges[i].lo <= unit && unit <= edges[i].hi)))
  _ensures(return != 4294967295 ==>
           _exists(size_t i, i < count && edges[i].lo <= unit && unit <= edges[i].hi && return == edges[i].to &&
                             _forall(size_t j, j < i ==> !(edges[j].lo <= unit && unit <= edges[j].hi))))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && edges._length == count)
    _invariant(_forall(size_t k, k < count ==> edges[k].to < 4294967295))
    _invariant(_forall(size_t j, j < i ==> !(edges[j].lo <= unit && unit <= edges[j].hi)))
    _decreases(count - i)
  {
    if (edges[i].lo <= unit && unit <= edges[i].hi) return edges[i].to;
    i = i + 1U;
  }
  return 4294967295U;
}

/* Whether any edge in `edges[0..count)` covers `unit` (automaton_complement). */
static inline bool femu_rtdb_regex_edges_covered(_array const femu_rtdb_regex_edge_t *edges, uint32_t count,
                                                 uint32_t unit)
  _requires(edges._length == count)
  _ensures(return == _exists(size_t i, i < count && edges[i].lo <= unit && unit <= edges[i].hi))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && edges._length == count)
    _invariant(_forall(size_t j, j < i ==> !(edges[j].lo <= unit && unit <= edges[j].hi)))
    _decreases(count - i)
  {
    if (edges[i].lo <= unit && unit <= edges[i].hi) return true;
    i = i + 1U;
  }
  return false;
}

/* Whether every edge has lo <= hi and consecutive edges are strictly disjoint and ordered (graph_run_labels_disjoint). */
static inline bool femu_rtdb_regex_edges_disjoint(_array const femu_rtdb_regex_edge_t *edges, uint32_t count)
  _requires(edges._length == count)
  _ensures(return == (_forall(size_t i, i < count ==> edges[i].lo <= edges[i].hi) &&
                      _forall(size_t i, (i > 0 && i < count) ==> edges[i - 1].hi < edges[i].lo)))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && edges._length == count)
    _invariant(_forall(size_t j, j < i ==> edges[j].lo <= edges[j].hi))
    _invariant(_forall(size_t j, (j > 0 && j < i) ==> edges[j - 1].hi < edges[j].lo))
    _decreases(count - i)
  {
    if (edges[i].lo > edges[i].hi) return false;
    if (i > 0U && edges[i - 1U].hi >= edges[i].lo) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether all edges of a row are non-empty and lead to `next_state` (graph_chain_width). */
static inline bool femu_rtdb_regex_edges_chain_ok(_array const femu_rtdb_regex_edge_t *edges, uint32_t count,
                                                  uint32_t next_state)
  _requires(edges._length == count)
  _ensures(return == (count > 0 && _forall(size_t i, i < count ==> (edges[i].to == next_state && edges[i].lo <= edges[i].hi))))
{
  if (count == 0U) return false;
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count > 0 && edges._length == count)
    _invariant(_forall(size_t j, j < i ==> (edges[j].to == next_state && edges[j].lo <= edges[j].hi)))
    _decreases(count - i)
  {
    if (edges[i].to != next_state || edges[i].lo > edges[i].hi) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether two rows' edge arrays have identical labels and aligned targets at `row` (graph_rows_aligned). */
static inline bool femu_rtdb_regex_edges_aligned(_array const femu_rtdb_regex_edge_t *a,
                                                 _array const femu_rtdb_regex_edge_t *b, uint32_t count, uint32_t row)
  _requires(a._length == count && b._length == count && row < 250000)
  _ensures(return == _forall(size_t i, i < count ==>
                             (a[i].lo == b[i].lo && a[i].hi == b[i].hi &&
                              ((a[i].to == row && b[i].to == row + 1) ||
                               (a[i].to != row && b[i].to != row + 1 && a[i].to == b[i].to)))))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && a._length == count && b._length == count && row < 250000)
    _invariant(_forall(size_t j, j < i ==>
                       (a[j].lo == b[j].lo && a[j].hi == b[j].hi &&
                        ((a[j].to == row && b[j].to == row + 1) ||
                         (a[j].to != row && b[j].to != row + 1 && a[j].to == b[j].to)))))
    _decreases(count - i)
  {
    uint32_t prev = a[i].to;
    uint32_t curr = b[i].to;
    bool aligned = prev == row ? curr == row + 1U : (curr != row + 1U && curr == prev);
    if (a[i].lo != b[i].lo || a[i].hi != b[i].hi || !aligned) return false;
    i = i + 1U;
  }
  return true;
}

/* Exact equality of two UTF-16 unit slices (automaton_intersection, accepts). */
static inline bool femu_rtdb_regex_u16_eq(_array const uint16_t *a, size_t a_len, _array const uint16_t *b,
                                          size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < b_len)
    _invariant(i <= b_len && a_len == b_len && a._length == a_len && b._length == b_len)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(b_len - i)
  {
    if (a[i] != b[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* Exact equality of two uint32_t key slices (interner_find). */
static inline bool femu_rtdb_regex_u32_eq(_array const uint32_t *a, size_t a_len, _array const uint32_t *b,
                                          size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < b_len)
    _invariant(i <= b_len && a_len == b_len && a._length == a_len && b._length == b_len)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(b_len - i)
  {
    if (a[i] != b[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* In-place merge of sorted edges (by target, then lo): merges consecutive edges with the same target
 * whose ranges overlap or adjoin (edge.lo <= last.hi + 1). Returns the number of merged edges (graph_reduce_edges). */
static inline uint32_t femu_rtdb_regex_edges_merge_sorted(_array femu_rtdb_regex_edge_t *edges, uint32_t count)
  _requires(edges._length == count)
  _ensures(edges._length == count)
  _ensures(count == 0 ==> return == 0)
  _ensures(count > 0 ==>
           (return >= 1 && return <= count && edges[0].to == _old(edges[0].to) && edges[0].lo == _old(edges[0].lo) &&
            edges[0].hi >= _old(edges[0].hi) && edges[return - 1].to == _old(edges[count - 1].to) &&
            edges[return - 1].hi >= _old(edges[count - 1].hi)))
  _ensures(_forall(size_t k, (k > 0 && k < return) ==>
                   (edges[k - 1].to != edges[k].to || (_specint)edges[k].lo > (_specint)edges[k - 1].hi + 1)))
{
  if (count <= 1U) return count;
  uint32_t kept = 1U;
  uint32_t e = 1U;
  while (e < count)
    _invariant(1 <= kept && kept <= e && e <= count && edges._length == count)
    _invariant(edges[0].to == _old(edges[0].to) && edges[0].lo == _old(edges[0].lo) && edges[0].hi >= _old(edges[0].hi))
    _invariant(edges[kept - 1].to == _old(edges[e - 1].to) && edges[kept - 1].hi >= _old(edges[e - 1].hi))
    _invariant(_forall(size_t i, (i >= e && i < count) ==>
                       (edges[i].lo == _old(edges[i].lo) && edges[i].hi == _old(edges[i].hi) &&
                        edges[i].to == _old(edges[i].to))))
    _invariant(_forall(size_t k, (k > 0 && k < kept) ==>
                       (edges[k - 1].to != edges[k].to || (_specint)edges[k].lo > (_specint)edges[k - 1].hi + 1)))
    _decreases(count - e)
  {
    femu_rtdb_regex_edge_t last = edges[kept - 1U];
    femu_rtdb_regex_edge_t edge = edges[e];
    if (last.to == edge.to && (uint32_t)edge.lo <= (uint32_t)last.hi + 1U) {
      if (edge.hi > last.hi) {
        last.hi = edge.hi;
        edges[kept - 1U] = last;
      }
    } else {
      edges[kept] = edge;
      kept = kept + 1U;
    }
    e = e + 1U;
  }
  return kept;
}

/* Compacts `edges[0..count)` in place, dropping edges whose target maps to UINT32_MAX and rewriting live targets
 * via `map` (graph_remove_dead). Returns the kept edge count. */
static inline uint32_t femu_rtdb_regex_remap_edges(_array femu_rtdb_regex_edge_t *edges, uint32_t count,
                                                   _array const uint32_t *map, size_t n)
  _requires(edges._length == count && map._length == n)
  _requires(_forall(size_t i, i < count ==> edges[i].to < n))
  _ensures(edges._length == count && map._length == n)
  _ensures(return <= count)
  _ensures(_forall(size_t k, k < return ==> edges[k].to < 4294967295))
  _ensures(_forall(size_t k, k < return ==>
                   _exists(size_t j, j < count && edges[k].lo == _old(edges[j].lo) && edges[k].hi == _old(edges[j].hi) &&
                                     map[_old(edges[j].to)] != 4294967295 && edges[k].to == map[_old(edges[j].to)])))
  _ensures(_forall(size_t j, (j < count && map[_old(edges[j].to)] != 4294967295) ==>
                   _exists(size_t k, k < return && edges[k].lo == _old(edges[j].lo) && edges[k].hi == _old(edges[j].hi) &&
                                     edges[k].to == map[_old(edges[j].to)])))
{
  (void)n;
  uint32_t kept = 0U;
  uint32_t e = 0U;
  while (e < count)
    _invariant(kept <= e && e <= count && edges._length == count && map._length == n)
    _invariant(_forall(size_t i, i < count ==> _old(edges[i].to) < n))
    _invariant(_forall(size_t i, (i >= e && i < count) ==>
                       (edges[i].lo == _old(edges[i].lo) && edges[i].hi == _old(edges[i].hi) &&
                        edges[i].to == _old(edges[i].to))))
    _invariant(_forall(size_t k, k < kept ==> edges[k].to < 4294967295))
    _invariant(_forall(size_t k, k < kept ==>
                       _exists(size_t j, j < e && edges[k].lo == _old(edges[j].lo) && edges[k].hi == _old(edges[j].hi) &&
                                         map[_old(edges[j].to)] != 4294967295 && edges[k].to == map[_old(edges[j].to)])))
    _invariant(_forall(size_t j, (j < e && map[_old(edges[j].to)] != 4294967295) ==>
                       _exists(size_t k, k < kept && edges[k].lo == _old(edges[j].lo) && edges[k].hi == _old(edges[j].hi) &&
                                         edges[k].to == map[_old(edges[j].to)])))
    _decreases(count - e)
  {
    femu_rtdb_regex_edge_t edge = edges[e];
    uint32_t mapped = map[edge.to];
    if (mapped != 4294967295U) {
      edge.to = mapped;
      edges[kept] = edge;
      kept = kept + 1U;
    }
    e = e + 1U;
  }
  return kept;
}

/* Finds the first index `idx >= from` in `points[0..point_count)` not covered by `edges[0..edge_count)` and
 * writes its gap interval [*out_lo, *out_hi]. Returns `point_count` when all remaining points are covered
 * (automaton_complement). */
static inline size_t femu_rtdb_regex_next_gap(_array const femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                              _array const uint32_t *points, size_t point_count, size_t from,
                                              _out uint16_t *out_lo, _out uint16_t *out_hi)
  _requires(edges._length == edge_count && points._length == point_count && from <= point_count)
  _requires(_forall(size_t i, i < point_count ==> points[i] <= 65535))
  _requires(_forall(size_t i, (i + 1 < point_count) ==> (points[i + 1] >= 1 && points[i + 1] <= 65536)))
  _ensures(from <= return && return <= point_count)
  _ensures(_forall(size_t k, (from <= k && k < return) ==>
                   _exists(size_t e, e < edge_count && edges[e].lo <= points[k] && points[k] <= edges[e].hi)))
  _ensures(return < point_count ==>
           (_forall(size_t e, e < edge_count ==> !(edges[e].lo <= points[return] && points[return] <= edges[e].hi)) &&
            (_specint)*out_lo == (_specint)points[return] &&
            (_specint)*out_hi == (return + 1 < point_count ? (_specint)points[return + 1] - 1 : 65535)))
  _ensures(return == point_count ==> (*out_lo == 0 && *out_hi == 0))
{
  *out_lo = 0U;
  *out_hi = 0U;
  size_t i = from;
  while (i < point_count)
    _invariant(from <= i && i <= point_count && edges._length == edge_count && points._length == point_count)
    _invariant(_forall(size_t p, p < point_count ==> points[p] <= 65535))
    _invariant(_forall(size_t p, (p + 1 < point_count) ==> (points[p + 1] >= 1 && points[p + 1] <= 65536)))
    _invariant(_forall(size_t k, (from <= k && k < i) ==>
                       _exists(size_t e, e < edge_count && edges[e].lo <= points[k] && points[k] <= edges[e].hi)))
    _decreases(point_count - i)
  {
    uint32_t lo = points[i];
    if (!femu_rtdb_regex_edges_covered(edges, edge_count, lo)) {
      uint32_t hi = i + 1U < point_count ? points[i + 1U] - 1U : 65535U;
      *out_lo = (uint16_t)lo;
      *out_hi = (uint16_t)hi;
      return i;
    }
    i = i + 1U;
  }
  *out_lo = 0U;
  *out_hi = 0U;
  return point_count;
}

/* Finds the lexicographically first overlapping pair (x, y) >= (start_x, start_y) of edges from `x_edges` and
 * `y_edges`, writing the pair indices, overlap range [*out_lo, *out_hi], and target states (*out_to_x, *out_to_y)
 * (automaton_intersection). */
static inline bool femu_rtdb_regex_product_next_overlap(_array const femu_rtdb_regex_edge_t *x_edges, uint32_t x_count,
                                                        _array const femu_rtdb_regex_edge_t *y_edges, uint32_t y_count,
                                                        uint32_t start_x, uint32_t start_y, _out uint32_t *out_x,
                                                        _out uint32_t *out_y, _out uint16_t *out_lo,
                                                        _out uint16_t *out_hi, _out uint32_t *out_to_x,
                                                        _out uint32_t *out_to_y)
  _requires(x_edges._length == x_count && y_edges._length == y_count)
  _requires(start_x <= x_count && start_y <= y_count)
  _ensures(return ==>
           (*out_x < x_count && *out_y < y_count &&
            (*out_x > start_x || (*out_x == start_x && *out_y >= start_y)) &&
            *out_lo == (x_edges[*out_x].lo > y_edges[*out_y].lo ? x_edges[*out_x].lo : y_edges[*out_y].lo) &&
            *out_hi == (x_edges[*out_x].hi < y_edges[*out_y].hi ? x_edges[*out_x].hi : y_edges[*out_y].hi) &&
            *out_lo <= *out_hi && *out_to_x == x_edges[*out_x].to && *out_to_y == y_edges[*out_y].to))
  _ensures(!return ==>
           (*out_x == x_count && *out_y == 0 && *out_lo == 0 && *out_hi == 0 && *out_to_x == 0 && *out_to_y == 0 &&
            _forall(size_t i, (i >= start_x && i < x_count) ==>
                    _forall(size_t j, (j < y_count && (i > start_x || j >= start_y)) ==>
                            ((x_edges[i].lo > y_edges[j].lo ? x_edges[i].lo : y_edges[j].lo) >
                             (x_edges[i].hi < y_edges[j].hi ? x_edges[i].hi : y_edges[j].hi))))))
{
  *out_x = x_count;
  *out_y = 0U;
  *out_lo = 0U;
  *out_hi = 0U;
  *out_to_x = 0U;
  *out_to_y = 0U;
  uint32_t x = start_x;
  uint32_t y = start_y;
  while (x < x_count)
    _invariant(start_x <= x && x <= x_count && y <= y_count && x_edges._length == x_count && y_edges._length == y_count)
    _invariant(x == start_x ==> y >= start_y)
    _invariant(_forall(size_t i, (i >= start_x && i < x) ==>
                       _forall(size_t j, (j < y_count && (i > start_x || j >= start_y)) ==>
                               ((x_edges[i].lo > y_edges[j].lo ? x_edges[i].lo : y_edges[j].lo) >
                                (x_edges[i].hi < y_edges[j].hi ? x_edges[i].hi : y_edges[j].hi)))))
    _invariant(_forall(size_t j, (j < y && (x > start_x || j >= start_y)) ==>
                       ((x_edges[x].lo > y_edges[j].lo ? x_edges[x].lo : y_edges[j].lo) >
                        (x_edges[x].hi < y_edges[j].hi ? x_edges[x].hi : y_edges[j].hi))))
    _decreases(x_count - x)
  {
    while (y < y_count)
      _invariant(start_x <= x && x < x_count && y <= y_count && x_edges._length == x_count && y_edges._length == y_count)
      _invariant(x == start_x ==> y >= start_y)
      _invariant(_forall(size_t i, (i >= start_x && i < x) ==>
                         _forall(size_t j, (j < y_count && (i > start_x || j >= start_y)) ==>
                                 ((x_edges[i].lo > y_edges[j].lo ? x_edges[i].lo : y_edges[j].lo) >
                                  (x_edges[i].hi < y_edges[j].hi ? x_edges[i].hi : y_edges[j].hi)))))
      _invariant(_forall(size_t j, (j < y && (x > start_x || j >= start_y)) ==>
                         ((x_edges[x].lo > y_edges[j].lo ? x_edges[x].lo : y_edges[j].lo) >
                          (x_edges[x].hi < y_edges[j].hi ? x_edges[x].hi : y_edges[j].hi))))
      _decreases(y_count - y)
    {
      uint16_t lo = 0U;
      uint16_t hi = 0U;
      if (femu_rtdb_regex_range_intersect(x_edges[x].lo, x_edges[x].hi, y_edges[y].lo, y_edges[y].hi, &lo, &hi)) {
        *out_x = x;
        *out_y = y;
        *out_lo = lo;
        *out_hi = hi;
        *out_to_x = x_edges[x].to;
        *out_to_y = y_edges[y].to;
        return true;
      }
      y = y + 1U;
    }
    x = x + 1U;
    y = 0U;
  }
  *out_x = x_count;
  *out_y = 0U;
  *out_lo = 0U;
  *out_hi = 0U;
  *out_to_x = 0U;
  *out_to_y = 0U;
  return false;
}

#endif
