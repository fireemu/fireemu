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

#endif
