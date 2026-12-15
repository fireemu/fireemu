/* The production recognizer and compact construction for repeated identical optional ranges. */
#include <assert.h>
#include <stdlib.h>

#include "../../native/rtdb/femu_rtdb_rules_regex.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);

/* The bounded chain fits in each initial allocation. Preserve allocation failure while modeling these calls as malloc. */
void *femu_rtdb_rules_realloc(void *ptr, size_t size) {
  assert(ptr == NULL);
  return malloc(size);
}

void proof_rtdb_regex_optional_range_shape(void) {
  edge_t edges[2] = {
      {nondet_u16(), nondet_u16(), nondet_u32()},
      {nondet_u16(), nondet_u16(), nondet_u32()},
  };
  state_t states[2] = {
      {.edges = &edges[0], .accept = nondet_bool(), .count = nondet_u32()},
      {.edges = &edges[1], .accept = nondet_bool(), .count = nondet_u32()},
  };
  automaton_t a = {
      .singleton = nondet_bool(),
      .graph = {.states = states, .count = nondet_u32(), .initial = nondet_u32(), .deterministic = nondet_bool()},
  };
  const edge_t *range = optional_range(&a);
  bool is_optional = false;
  for (uint32_t i = 0U; i < 2U; i++) {
    uint32_t j = i ^ 1U;
    if (a.graph.initial == i && states[i].count == 1U && states[j].count == 0U && edges[i].to == j &&
        edges[i].hi >= edges[i].lo) {
      is_optional = true;
      if (range != NULL) assert(range == &edges[i]);
    }
  }
  assert((range != NULL) == (is_optional && states[0].accept && states[1].accept && a.graph.count == 2U &&
                             a.graph.deterministic && !a.singleton));
}

void proof_rtdb_regex_optional_range_chain(void) {
  const uint32_t count = 2U;
  edge_t range = {nondet_u16(), nondet_u16(), 1U};
  __CPROVER_assume(range.lo <= range.hi);
  ctx_t ctx = {0};
  graph_t graph = {0};
  if (concat_optional_range(&ctx, count, &range, &graph)) {
    assert(ctx.failure == F_OK);
    assert(graph.initial == 0U && graph.deterministic);
    assert(graph.count == (size_t)count + 1U && graph.edge_count == (size_t)count);
    for (uint32_t i = 0U; i < count; i++) {
      assert(graph.states[i].accept && graph.states[i].count == 1U);
      edge_t edge = graph.states[i].edges[0];
      assert(edge.lo == range.lo && edge.hi == range.hi && edge.to == i + 1U);
    }
    assert(graph.states[count].accept && graph.states[count].count == 0U);
  } else {
    assert(ctx.failure == F_ALLOCATION);
  }
  ctx_release(&ctx);
}

void proof_rtdb_regex_optional_range_guard(void) {
  uint32_t count = nondet_u32();
  ctx_t ctx = {0};
  bool ok = guard(&ctx, femu_rtdb_rules_regex_optional_subsets(count));
  assert(ok == (count <= 4999U));
  assert(ctx.failure == (ok ? F_OK : F_RESOURCE));
}

/* A two-state DFA with a missing transition, plus the singleton fast path. */
void proof_rtdb_regex_accepts(void) {
  uint16_t word[2] = {nondet_u16(), nondet_u16()};
  uint16_t single[2] = {nondet_u16(), nondet_u16()};
  edge_t edge = {nondet_u16(), nondet_u16(), 1U};
  state_t states[2] = {{.edges = &edge, .count = 1U}, {.accept = true}};
  automaton_t a = {.singleton = nondet_bool(), .units = single, .unit_count = 2U,
                   .graph = {.states = states, .count = 2U, .deterministic = true}};
  size_t n = nondet_u32();
  __CPROVER_assume(n <= 2U);
  bool result;
  ctx_t ctx = {0};
  bool expected = a.singleton ? n == 2U && word[0] == single[0] && word[1] == single[1]
                              : n == 1U && edge.lo <= word[0] && word[0] <= edge.hi;
  assert(accepts(&ctx, &a, word, n, &result));
  assert(result == expected);
  ctx.work = g_max_work;
  if (n) assert(!accepts(&ctx, &a, word, n, &result));
}

/* The anchored empty pattern bypasses compilation and still owns temporary storage. */
void proof_rtdb_regex_empty_match(void) {
  const uint32_t pattern[] = {'^', '$'};
  uint16_t unit = nondet_u16();
  size_t n = nondet_bool() ? 1U : 0U;
  bool result = nondet_bool();
  uint64_t work = 0U;
  t_load_work = 42U;
  bool ok = femu_rtdb_rules_regex_match(pattern, 2U, false, nondet_bool(), &unit, n, &result, &work);
  assert(t_load_work == 42U);
  assert(!ok || result == (n == 0U));
  assert(work == 0U);
}
