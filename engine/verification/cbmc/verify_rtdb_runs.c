/* Concrete row grouping and subset interval operations used by the RTDB Rules determinizer. */
#include <assert.h>

#include "../../native/rtdb/femu_rtdb_rules_regex.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);

void proof_rtdb_runs_alignment(void) {
  uint32_t row = nondet_u32(), previous = nondet_u32(), current = nondet_u32();
  __CPROVER_assume(row > 0U && row < MAX_GRAPH_STATES);
  bool advances = previous == row;
  bool aligned = femu_rtdb_rules_regex_run_aligned(row, previous, current);
  assert(aligned == (advances == (current == row + 1U) && (advances || current == previous)));
  assert(!aligned || femu_rtdb_rules_regex_run_target(row - 1U, previous, row) == current);
}

void proof_rtdb_runs_shape(void) {
  edge_t a = {nondet_u16(), nondet_u16(), nondet_u32()};
  edge_t b = {nondet_u16(), nondet_u16(), nondet_u32()};
  state_t states[] = {
      {.edges = &a, .count = nondet_bool(), .accept = nondet_bool()},
      {.edges = &b, .count = nondet_bool(), .accept = nondet_bool()},
      {.accept = true},
  };
  graph_t graph = {.states = states, .count = 3U};
  uint32_t starts[RUN_ROWS + 1U];
  size_t n = graph_run_starts(&graph, starts);
  bool labels = a.lo == b.lo && a.hi == b.hi;
  bool same = a.to == b.to && a.to != 1U && b.to != 2U;
  bool next = a.to == 1U && b.to == 2U;
  bool first = states[0].count == states[1].count && states[0].accept == states[1].accept &&
               (!states[0].count || (labels && (same || next)));
  bool second = states[1].accept && states[1].count == 0U;
  assert(n == 3U - first - second);
  assert(starts[0] == 0U && starts[n] == 3U);
  if (!first) assert(starts[1] == 1U);
  if (!second) assert(starts[n - 1U] == 2U);
}

void proof_rtdb_runs_merge(void) {
  uint32_t x = nondet_u32(), pairs[6];
  bool expected = false;
  for (size_t i = 0U; i < 6U; i += 2U) {
    uint32_t lo = nondet_u32(), hi = nondet_u32();
    __CPROVER_assume(lo <= hi && hi < MAX_GRAPH_STATES);
    if (i != 0U) __CPROVER_assume(pairs[i - 2U] <= lo);
    pairs[i] = lo;
    pairs[i + 1U] = hi;
    expected = expected || (lo <= x && x <= hi);
  }
  size_t n = graph_merge_runs(pairs, 6U);
  assert(n == 2U || n == 4U || n == 6U);
  bool found = false;
  for (size_t i = 0U; i < n; i += 2U) {
    assert(pairs[i] <= pairs[i + 1U]);
    if (i != 0U) assert(pairs[i - 1U] + 1U < pairs[i]);
    found = found || (pairs[i] <= x && x <= pairs[i + 1U]);
  }
  assert(found == expected);
}

/* Two possibly overlapping edge labels fit the caller's first output buffer. */
void *femu_rtdb_rules_realloc(void *ptr, size_t size) {
  (void)ptr;
  (void)size;
  assert(false);
  return NULL;
}

void proof_rtdb_runs_targets(void) {
  edge_t a[] = {{1U, 3U, 1U}, {2U, 4U, 0U}};
  edge_t b[] = {{1U, 3U, 2U}, {2U, 4U, 0U}};
  state_t states[] = {{.edges = a, .count = 2U}, {.edges = b, .count = 2U}, {.accept = true}};
  graph_t graph = {.states = states, .count = 3U};
  uint32_t starts[] = {0U, 2U, 3U};
  uint32_t lo = nondet_bool(), hi = nondet_u32(), unit = nondet_u16();
  __CPROVER_assume(lo <= hi && hi <= 2U);
  uint32_t key[] = {lo, hi}, buffer[8];
  u32s_t next = {.items = buffer, .cap = 8U};
  ctx_t ctx = {0};
  bool accept = false;
  assert(graph_run_targets(&ctx, &graph, starts, sizeof(starts) / sizeof(starts[0]), key, 2U, unit, &next, &accept));
  assert(accept == (hi == 2U));
  bool shifted = unit >= 1U && unit <= 3U;
  bool fixed = unit >= 2U && unit <= 4U;
  assert(next.count == 2U * (shifted + fixed));
  if (shifted) assert(buffer[0] == lo + 1U && buffer[1] == (hi == 0U ? 1U : 2U));
  if (fixed) assert(buffer[next.count - 2U] == 0U && buffer[next.count - 1U] == 0U);
}
