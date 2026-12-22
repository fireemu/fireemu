#ifndef FEMU_RTDB_REGEX_OPS_H
#define FEMU_RTDB_REGEX_OPS_H
/* Proved graph, partition, automaton-construction, reader, and AST operations for femu_rtdb_rules_regex.c.
 * Fixed-width structs only, so PAL --portable proves arrays. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_regex_cmp.h"
#include "pal.h"

typedef struct {
  uint8_t kind;
  uint16_t lo;
  uint16_t hi;
  uint32_t min;
  uint32_t max;
  uint32_t a;
  uint32_t b;
} femu_rtdb_regex_ast_t;

typedef struct {
  uint32_t node;
  uint32_t count;
} femu_rtdb_regex_task_t;

/* --- Group 1: Graph, partition, interner, and slice array operations --- */

/* Initializes BFS `seen[0..n)` to 0 except `seen[initial] = 1` (graph_reachable). */
static inline void femu_rtdb_regex_init_seen(_array uint8_t *seen, size_t n, uint32_t initial)
  _requires(n >= 1 && seen._length == n && initial < n)
  _ensures(seen._length == n)
  _ensures(_forall(size_t i, i < n ==> seen[i] == (i == initial ? 1 : 0)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && seen._length == n)
    _invariant(_forall(size_t k, k < i ==> seen[k] == 0))
    _decreases(n - i)
  {
    seen[i] = 0U;
    i = i + 1U;
  }
  seen[initial] = 1U;
}

/* Finds the first edge index `e >= from` whose target `to` has `seen[to] == 0`, marks `seen[to] = 1`,
 * writes `*out_to = to`, and returns `e` (or `edge_count` when all remaining targets are already seen)
 * (graph_reachable). */
static inline uint32_t femu_rtdb_regex_next_unseen_edge(_array const femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                                        uint32_t from, _array uint8_t *seen, size_t state_count,
                                                        _out uint32_t *out_to)
  _requires(edges._length == edge_count && seen._length == state_count && from <= edge_count)
  _requires(_forall(size_t e, e < edge_count ==> edges[e].to < state_count))
  _ensures(seen._length == state_count && from <= return && return <= edge_count)
  _ensures(_forall(size_t e, (from <= e && e < return) ==> _old(seen[edges[e].to]) != 0))
  _ensures(return < edge_count ==>
           (_old(seen[edges[return].to]) == 0 && *out_to == edges[return].to && seen[*out_to] == 1 &&
            _forall(size_t s, (s < state_count && s != *out_to) ==> seen[s] == _old(seen[s]))))
  _ensures(return == edge_count ==> (*out_to == 0 && _forall(size_t s, s < state_count ==> seen[s] == _old(seen[s]))))
{
  (void)state_count;
  *out_to = 0U;
  uint32_t e = from;
  while (e < edge_count)
    _invariant(from <= e && e <= edge_count && edges._length == edge_count && seen._length == state_count)
    _invariant(_forall(size_t i, i < edge_count ==> edges[i].to < state_count))
    _invariant(_forall(size_t s, s < state_count ==> seen[s] == _old(seen[s])))
    _invariant(_forall(size_t i, (from <= i && i < e) ==> _old(seen[edges[i].to]) != 0))
    _decreases(edge_count - e)
  {
    uint32_t to = edges[e].to;
    if (seen[to] == 0U) {
      seen[to] = 1U;
      *out_to = to;
      return e;
    }
    e = e + 1U;
  }
  *out_to = 0U;
  return edge_count;
}

/* Constant-time swap-remove of `q` from block array `items[0..count)`, updating `position` of the moved
 * last element and returning `count - 1` (partition_remove). */
static inline size_t femu_rtdb_regex_swap_remove(_array uint32_t *items, size_t count, _array uint32_t *position,
                                                 size_t pos_len, uint32_t q)
  _requires(count >= 1 && items._length == count && position._length == pos_len && q < pos_len)
  _requires(position[q] < count && items[count - 1] < pos_len)
  _ensures(items._length == count && position._length == pos_len && return == count - 1)
  _ensures(items[_old(position[q])] == _old(items[count - 1]))
  _ensures(_forall(size_t k, (k < count - 1 && k != _old(position[q])) ==> items[k] == _old(items[k])))
  _ensures(position[_old(items[count - 1])] == _old(position[q]))
  _ensures(_forall(size_t s, (s < pos_len && s != _old(items[count - 1])) ==> position[s] == _old(position[s])))
{
  (void)pos_len;
  uint32_t pos = position[q];
  uint32_t last = items[count - 1U];
  items[pos] = last;
  position[last] = pos;
  return count - 1U;
}

/* Shifts every state ID in `items[0..count)` by `offset` in place (automaton_concat). */
static inline void femu_rtdb_regex_shift_u32s(_array uint32_t *items, size_t count, uint32_t offset)
  _requires(items._length == count)
  _requires(_forall(size_t i, i < count ==> (_specint)items[i] + (_specint)offset <= 4294967295))
  _ensures(items._length == count)
  _ensures(_forall(size_t i, i < count ==> (_specint)items[i] == (_specint)_old(items[i]) + (_specint)offset))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && items._length == count)
    _invariant(_forall(size_t j, j < count ==> (_specint)_old(items[j]) + (_specint)offset <= 4294967295))
    _invariant(_forall(size_t j, (i <= j && j < count) ==> items[j] == _old(items[j])))
    _invariant(_forall(size_t j, j < i ==> (_specint)items[j] == (_specint)_old(items[j]) + (_specint)offset))
    _decreases(count - i)
  {
    items[i] = items[i] + offset;
    i = i + 1U;
  }
}

/* Checked shift of a state target by `offset` (graph_append). */
static inline bool femu_rtdb_regex_shift_edge_target(uint32_t target, uint32_t offset, _out uint32_t *out_target)
  _ensures(return == ((_specint)target + (_specint)offset <= 4294967295))
  _ensures(return ==> (_specint)*out_target == (_specint)target + (_specint)offset)
  _ensures(!return ==> *out_target == 0)
{
  if (offset > 4294967295U - target) {
    *out_target = 0U;
    return false;
  }
  *out_target = target + offset;
  return true;
}

/* Zeroes `slots[0..count)` in place (interner_clear). */
static inline void femu_rtdb_regex_zero_u32s(_array uint32_t *slots, size_t count)
  _requires(slots._length == count)
  _ensures(slots._length == count)
  _ensures(_forall(size_t i, i < count ==> slots[i] == 0))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && slots._length == count)
    _invariant(_forall(size_t k, k < i ==> slots[k] == 0))
    _decreases(count - i)
  {
    slots[i] = 0U;
    i = i + 1U;
  }
}

/* Computes the pool span `[*out_start, *out_start + *out_len)` for interner entry `number` (interner_key). */
static inline void femu_rtdb_regex_interner_span(_array const size_t *starts, size_t starts_len, size_t number,
                                                 _out size_t *out_start, _out size_t *out_len)
  _requires(starts._length == starts_len && starts_len >= 2 && number + 1 < starts_len)
  _requires(starts[number] <= starts[number + 1] && starts[number + 1] <= 1073741824)
  _ensures(*out_start == starts[number] && *out_len == starts[number + 1] - starts[number])
{
  (void)starts_len;
  size_t s = starts[number];
  size_t e = starts[number + 1U];
  *out_start = s;
  *out_len = e - s;
}

/* Copies `src[0..src_len)` into `dst[dst_at..dst_at + src_len)` and returns `dst_at + src_len` (automaton_concat). */
static inline size_t femu_rtdb_regex_copy_units(_array uint16_t *dst, size_t dst_cap, size_t dst_at,
                                                _array const uint16_t *src, size_t src_len)
  _requires(dst._length == dst_cap && src._length == src_len && dst_at <= dst_cap && src_len <= dst_cap - dst_at)
  _ensures(dst._length == dst_cap && return == dst_at + src_len)
  _ensures(_forall(size_t k, k < dst_at ==> dst[k] == _old(dst[k])))
  _ensures(_forall(size_t k, k < src_len ==> dst[dst_at + k] == src[k]))
  _ensures(_forall(size_t k, (dst_at + src_len <= k && k < dst_cap) ==> dst[k] == _old(dst[k])))
{
  (void)dst_cap;
  size_t i = 0U;
  while (i < src_len)
    _invariant(i <= src_len && dst._length == dst_cap && src._length == src_len)
    _invariant(_forall(size_t k, k < dst_at ==> dst[k] == _old(dst[k])))
    _invariant(_forall(size_t k, k < i ==> dst[dst_at + k] == src[k]))
    _invariant(_forall(size_t k, (dst_at + i <= k && k < dst_cap) ==> dst[k] == _old(dst[k])))
    _decreases(src_len - i)
  {
    dst[dst_at + i] = src[i];
    i = i + 1U;
  }
  return dst_at + src_len;
}

/* --- Group 2: Automaton construction, graph counting/scattering, and compile task operations --- */

/* Accumulates singleton-word flag and total UTF-16 length across `automaton_concat` operands. */
static inline void femu_rtdb_regex_concat_words_step(bool words, uint64_t length, bool item_singleton,
                                                     uint64_t item_unit_count, _out bool *out_words,
                                                     _out uint64_t *out_length)
  _requires(item_singleton ==> (_specint)length + (_specint)item_unit_count <= 18446744073709551615)
  _ensures(*out_words == (words && item_singleton))
  _ensures(*out_length == (item_singleton ? length + item_unit_count : length))
{
  *out_words = words && item_singleton;
  *out_length = item_singleton ? length + item_unit_count : length;
}

/* Whether operand `i` preserves `automaton_concat`'s identical-optional-range fast path. */
static inline bool femu_rtdb_regex_concat_optional_match(bool has_range, uint16_t range_lo, uint16_t range_hi,
                                                         bool has_edge, uint16_t edge_lo, uint16_t edge_hi)
  _ensures(return == (has_range && has_edge && edge_lo == range_lo && edge_hi == range_hi))
{
  return has_range && has_edge && edge_lo == range_lo && edge_hi == range_hi;
}

/* Whether a graph's initial state accepts only the empty word (automaton_concat). */
static inline bool femu_rtdb_regex_is_empty_word_state(bool accept, uint32_t edge_count)
  _ensures(return == (accept && edge_count == 0))
{
  return accept && edge_count == 0U;
}

/* Loop dispatch for `automaton_union`: 0 = stop on error, 1 = skip empty operand, 2 = append operand. */
static inline uint8_t femu_rtdb_regex_union_step_action(bool ok, bool empty)
  _ensures(return == (!ok ? 0 : empty ? 1 : 2))
{
  if (!ok) return 0U;
  if (empty) return 1U;
  return 2U;
}

/* Construction plan for `automaton_optional` (`?` vs `*`): whether to collect existing accepting states
 * before adding the new initial state, and the initial accept flag passed to `graph_add_state`. */
static inline void femu_rtdb_regex_optional_plan(bool ok, bool star, _out bool *collect_accepting,
                                                 _out bool *init_accept)
  _ensures(*collect_accepting == (ok && star) && *init_accept == star)
{
  *collect_accepting = ok && star;
  *init_accept = star;
}

/* First-failure-wins transition for `fail`: keeps existing non-zero failure code, otherwise records `next_failure`. */
static inline uint8_t femu_rtdb_regex_fail_transition(uint8_t cur_failure, uint8_t next_failure)
  _ensures(return == (cur_failure == 0 ? next_failure : cur_failure))
{
  return cur_failure == 0U ? next_failure : cur_failure;
}

/* Increments `heads[edges[e].to + 2]` for each edge of one state (graph_remove_dead). */
static inline void femu_rtdb_regex_count_in_edges(_array const femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                                  _array uint32_t *heads, size_t heads_len)
  _requires(edges._length == edge_count && heads._length == heads_len && heads_len >= 2 && edge_count <= 1000000)
  _requires(_forall(size_t e, e < edge_count ==> (_specint)edges[e].to + 2 < (_specint)heads_len))
  _requires(_forall(size_t h, h < heads_len ==> heads[h] <= 10000000))
  _ensures(heads._length == heads_len)
  _ensures(heads[0] == _old(heads[0]) && heads[1] == _old(heads[1]))
  _ensures(_forall(size_t h, h < heads_len ==>
                   (_old(heads[h]) <= heads[h] && (_specint)heads[h] <= (_specint)_old(heads[h]) + (_specint)edge_count)))
  _ensures(_forall(size_t e, e < edge_count ==> heads[edges[e].to + 2] > _old(heads[edges[e].to + 2])))
  _ensures(_forall(size_t h, (h < heads_len && heads[h] != _old(heads[h])) ==>
                   _exists(size_t e, e < edge_count && (_specint)edges[e].to + 2 == (_specint)h)))
{
  (void)heads_len;
  uint32_t e = 0U;
  while (e < edge_count)
    _invariant(e <= edge_count && edges._length == edge_count && heads._length == heads_len && heads_len >= 2)
    _invariant(_forall(size_t i, i < edge_count ==> (_specint)edges[i].to + 2 < (_specint)heads_len))
    _invariant(_forall(size_t h, h < heads_len ==> _old(heads[h]) <= 10000000))
    _invariant(heads[0] == _old(heads[0]) && heads[1] == _old(heads[1]))
    _invariant(_forall(size_t h, h < heads_len ==>
                       (_old(heads[h]) <= heads[h] && (_specint)heads[h] <= (_specint)_old(heads[h]) + (_specint)e)))
    _invariant(_forall(size_t i, i < e ==> heads[edges[i].to + 2] > _old(heads[edges[i].to + 2])))
    _invariant(_forall(size_t h, (h < heads_len && heads[h] != _old(heads[h])) ==>
                       _exists(size_t i, i < e && (_specint)edges[i].to + 2 == (_specint)h)))
    _decreases(edge_count - e)
  {
    size_t idx = (size_t)edges[e].to + 2U;
    heads[idx] = heads[idx] + 1U;
    e = e + 1U;
  }
}

/* Scatters `src` into `sources[heads[edges[e].to + 1]++]` for each edge of `src` (graph_remove_dead).
 * Returns false if any bucket cursor would step past `sources_len`. */
static inline bool femu_rtdb_regex_scatter_sources(_array const femu_rtdb_regex_edge_t *edges, uint32_t edge_count,
                                                   uint32_t src, _array uint32_t *heads, size_t heads_len,
                                                   _array uint32_t *sources, size_t sources_len)
  _requires(edges._length == edge_count && heads._length == heads_len && sources._length == sources_len &&
            heads_len >= 1 && sources_len <= 4294967295)
  _requires(_forall(size_t e, e < edge_count ==> (_specint)edges[e].to + 1 < (_specint)heads_len))
  _ensures(heads._length == heads_len && sources._length == sources_len)
  _ensures(heads[0] == _old(heads[0]))
  _ensures(_forall(size_t s, s < sources_len ==> (sources[s] == _old(sources[s]) || sources[s] == src)))
  _ensures(return ==> _forall(size_t e, e < edge_count ==>
                              (_old(heads[edges[e].to + 1]) < heads[edges[e].to + 1] &&
                               heads[edges[e].to + 1] <= sources_len)))
{
  (void)heads_len;
  uint32_t e = 0U;
  while (e < edge_count)
    _invariant(e <= edge_count && edges._length == edge_count && heads._length == heads_len &&
               sources._length == sources_len && heads_len >= 1)
    _invariant(_forall(size_t i, i < edge_count ==> (_specint)edges[i].to + 1 < (_specint)heads_len))
    _invariant(heads[0] == _old(heads[0]))
    _invariant(_forall(size_t h, h < heads_len ==> heads[h] >= _old(heads[h])))
    _invariant(_forall(size_t s, s < sources_len ==> (sources[s] == _old(sources[s]) || sources[s] == src)))
    _invariant(_forall(size_t i, i < e ==> (_old(heads[edges[i].to + 1]) < heads[edges[i].to + 1] &&
                                            heads[edges[i].to + 1] <= sources_len)))
    _decreases(edge_count - e)
  {
    size_t idx = (size_t)edges[e].to + 1U;
    uint32_t pos = heads[idx];
    if ((size_t)pos >= sources_len) return false;
    sources[pos] = src;
    heads[idx] = pos + 1U;
    e = e + 1U;
  }
  return true;
}

/* Pushes the post-order apply task `(node, leaf_count)` and reversed child visit tasks `(leaves[k], UINT32_MAX)`
 * onto `tasks[task_count..]` and returns the new task count (compile). */
static inline size_t femu_rtdb_regex_push_compile_tasks(_array femu_rtdb_regex_task_t *tasks, size_t task_cap,
                                                        size_t task_count, uint32_t node,
                                                        _array const uint32_t *leaves, size_t leaf_count)
  _requires(tasks._length == task_cap && leaves._length == leaf_count && leaf_count <= 4294967295)
  _requires(task_count < task_cap && leaf_count <= task_cap - task_count - 1)
  _ensures(tasks._length == task_cap && return == task_count + leaf_count + 1)
  _ensures(_forall(size_t k, k < task_count ==>
                   (tasks[k].node == _old(tasks[k].node) && tasks[k].count == _old(tasks[k].count))))
  _ensures(tasks[task_count].node == node && (_specint)tasks[task_count].count == (_specint)leaf_count)
  _ensures(_forall(size_t k, k < leaf_count ==>
                   (tasks[task_count + 1 + k].node == leaves[leaf_count - 1 - k] &&
                    tasks[task_count + 1 + k].count == 4294967295)))
{
  (void)task_cap;
  tasks[task_count].node = node;
  tasks[task_count].count = (uint32_t)leaf_count;
  size_t out = task_count + 1U;
  size_t k = 0U;
  while (k < leaf_count)
    _invariant(k <= leaf_count && out == task_count + 1 + k && tasks._length == task_cap && leaves._length == leaf_count)
    _invariant(_forall(size_t j, j < task_count ==>
                       (tasks[j].node == _old(tasks[j].node) && tasks[j].count == _old(tasks[j].count))))
    _invariant(tasks[task_count].node == node && (_specint)tasks[task_count].count == (_specint)leaf_count)
    _invariant(_forall(size_t j, j < k ==>
                       (tasks[task_count + 1 + j].node == leaves[leaf_count - 1 - j] &&
                        tasks[task_count + 1 + j].count == 4294967295)))
    _decreases(leaf_count - k)
  {
    tasks[out].node = leaves[leaf_count - 1U - k];
    tasks[out].count = 4294967295U;
    out = out + 1U;
    k = k + 1U;
  }
  return out;
}

/* --- Group 3: AST, frame stack, and reader operations --- */

/* Sets `nodes[idx].lo = unit` for an A_LITERAL node, preserving all other fields and nodes (ast_literal). */
static inline void femu_rtdb_regex_ast_init_literal(_array femu_rtdb_regex_ast_t *nodes, size_t count, uint32_t idx,
                                                    uint16_t unit)
  _requires(nodes._length == count && idx < count)
  _ensures(nodes._length == count && nodes[idx].lo == unit && nodes[idx].kind == _old(nodes[idx].kind) &&
           nodes[idx].hi == _old(nodes[idx].hi) && nodes[idx].a == _old(nodes[idx].a) &&
           nodes[idx].b == _old(nodes[idx].b))
  _ensures(_forall(size_t k, (k < count && k != idx) ==>
                   (nodes[k].kind == _old(nodes[k].kind) && nodes[k].lo == _old(nodes[k].lo) &&
                    nodes[k].hi == _old(nodes[k].hi) && nodes[k].a == _old(nodes[k].a) &&
                    nodes[k].b == _old(nodes[k].b))))
{
  (void)count;
  nodes[idx].lo = unit;
}

/* Sets `nodes[idx].lo = lo` and `nodes[idx].hi = hi` for an A_RANGE node, preserving all other nodes (ast_range). */
static inline void femu_rtdb_regex_ast_init_range(_array femu_rtdb_regex_ast_t *nodes, size_t count, uint32_t idx,
                                                  uint16_t lo, uint16_t hi)
  _requires(nodes._length == count && idx < count)
  _ensures(nodes._length == count && nodes[idx].lo == lo && nodes[idx].hi == hi &&
           nodes[idx].kind == _old(nodes[idx].kind) && nodes[idx].a == _old(nodes[idx].a) &&
           nodes[idx].b == _old(nodes[idx].b))
  _ensures(_forall(size_t k, (k < count && k != idx) ==>
                   (nodes[k].kind == _old(nodes[k].kind) && nodes[k].lo == _old(nodes[k].lo) &&
                    nodes[k].hi == _old(nodes[k].hi) && nodes[k].a == _old(nodes[k].a) &&
                    nodes[k].b == _old(nodes[k].b))))
{
  (void)count;
  nodes[idx].lo = lo;
  nodes[idx].hi = hi;
}

/* One expansion step of `ast_leaves`: returns true when `nodes[at].kind == kind` (writing right child `b` into
 * `*out_first` and left child `a` into `*out_second` for stack push), or false when `at` is a leaf. */
static inline bool femu_rtdb_regex_ast_leaf_step(_array const femu_rtdb_regex_ast_t *nodes, size_t count, uint32_t at,
                                                 uint8_t kind, _out uint32_t *out_first, _out uint32_t *out_second)
  _requires(nodes._length == count && at < count)
  _ensures(return == (nodes[at].kind == kind))
  _ensures(return ==> (*out_first == nodes[at].b && *out_second == nodes[at].a))
  _ensures(!return ==> (*out_first == at && *out_second == 0))
{
  (void)count;
  if (nodes[at].kind == kind) {
    *out_first = nodes[at].b;
    *out_second = nodes[at].a;
    return true;
  }
  *out_first = at;
  *out_second = 0U;
  return false;
}

/* Pops the top element of `items[0..count)` when `count > floor` (frame_branch, frame_finish, ast_leaves). */
static inline bool femu_rtdb_regex_stack_pop(_array const uint32_t *items, size_t count, size_t floor,
                                             _out uint32_t *out_val, _out size_t *out_count)
  _requires(items._length == count)
  _ensures(return == (count > floor))
  _ensures(return ==> (*out_val == items[count - 1] && *out_count == count - 1))
  _ensures(!return ==> (*out_val == 0 && *out_count == count))
{
  if (count > floor) {
    *out_val = items[count - 1U];
    *out_count = count - 1U;
    return true;
  }
  *out_val = 0U;
  *out_count = count;
  return false;
}

/* Whether `frame_push` joins `tree_node` with `top_node` on the current branch stack (both A_LITERAL=2 or A_STRING=3). */
static inline bool femu_rtdb_regex_frame_can_join(size_t stack_count, uint32_t concat_start,
                                                  _array const femu_rtdb_regex_ast_t *nodes, size_t node_count,
                                                  uint32_t top_node, uint32_t tree_node)
  _requires(nodes._length == node_count && top_node < node_count && tree_node < node_count)
  _ensures(return == (stack_count > concat_start &&
                      (nodes[top_node].kind == 2 || nodes[top_node].kind == 3) &&
                      (nodes[tree_node].kind == 2 || nodes[tree_node].kind == 3)))
{
  (void)node_count;
  uint8_t tk = nodes[top_node].kind;
  uint8_t rk = nodes[tree_node].kind;
  return stack_count > concat_start && (tk == 2U || tk == 3U) && (rk == 2U || rk == 3U);
}

/* Reads the next UTF-16 code unit at `units[at]` and advances `*out_at = at + 1` (next_unit). */
static inline bool femu_rtdb_regex_next_unit(_array const uint16_t *units, size_t count, size_t at,
                                             _out uint16_t *out_unit, _out size_t *out_at)
  _requires(units._length == count && at <= count)
  _ensures(return == (at < count))
  _ensures(return ==> (*out_unit == units[at] && *out_at == at + 1))
  _ensures(!return ==> (*out_unit == 0 && *out_at == at))
{
  if (at >= count) {
    *out_unit = 0U;
    *out_at = at;
    return false;
  }
  *out_unit = units[at];
  *out_at = at + 1U;
  return true;
}

/* Classifies the reader position inside `[...]` (read_class): 0 = EOF, 1 = closing ']', 2 = next member. */
static inline uint8_t femu_rtdb_regex_class_step(_array const uint16_t *units, size_t count, size_t at)
  _requires(units._length == count && at <= count)
  _ensures(return == (at >= count ? 0 : units[at] == 93 ? 1 : 2))
{
  if (at >= count) return 0U;
  if (units[at] == 93U) return 1U;
  return 2U;
}

/* Consumes `expected` at `units[at]` if present and advances `*out_at = at + 1` (take, read_class). */
static inline bool femu_rtdb_regex_take_unit(_array const uint16_t *units, size_t count, size_t at, uint16_t expected,
                                             _out size_t *out_at)
  _requires(units._length == count && at <= count)
  _ensures(return == (at < count && units[at] == expected))
  _ensures(*out_at == (return ? at + 1 : at))
{
  if (at < count && units[at] == expected) {
    *out_at = at + 1U;
    return true;
  }
  *out_at = at;
  return false;
}

#endif
