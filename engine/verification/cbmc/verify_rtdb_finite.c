/* Graph shape and lower bounds before the reference's counted subset walk. */
#include <assert.h>

#include "../../native/rtdb/femu_rtdb_rules_regex.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);

static bool row_to(const state_t *state, uint32_t target) {
  edge_t first = state->edges[0], second = state->edges[1];
  bool first_valid = first.lo <= first.hi && first.to == target;
  bool second_valid = second.lo <= second.hi && second.to == target;
  return first_valid && (state->count == 1U || (state->count == 2U && second_valid));
}

void proof_rtdb_finite_shape(void) {
  /* Reachability order need not match the state numbers. Include unused states, empty rows, malformed ranges and back edges. */
  edge_t a[2] = {{nondet_u16(), nondet_u16(), nondet_u32()}, {nondet_u16(), nondet_u16(), nondet_u32()}};
  edge_t b[2] = {{nondet_u16(), nondet_u16(), nondet_u32()}, {nondet_u16(), nondet_u16(), nondet_u32()}};
  state_t states[3] = {
      {.edges = b, .accept = nondet_bool(), .count = nondet_u32()},
      {.accept = nondet_bool(), .count = nondet_u32()},
      {.edges = a, .accept = nondet_bool(), .count = nondet_u32()},
  };
  __CPROVER_assume(states[0].count <= 2U && states[2].count <= 2U);
  uint32_t order[] = {2U, 0U, 1U};
  uint32_t n = nondet_u32();
  __CPROVER_assume(n >= 1U && n <= 3U);
  graph_t child = {.states = states, .count = 3U, .initial = 2U, .deterministic = true};
  u32s_t reachable = {.items = order, .count = n};
  bool nonempty = states[2].accept || (n > 1U && states[0].accept) || (n == 3U && states[1].accept);
  assert(graph_has_word(&child, &reachable) == nonempty);
  bool one = n == 2U && row_to(&states[2], 0U) && states[0].accept && states[0].count == 0U;
  bool two = n == 3U && row_to(&states[2], 0U) && row_to(&states[0], 1U) && states[1].accept && states[1].count == 0U;
  assert(graph_chain_width(&child, &reachable) == (two ? 2U : one ? 1U : 0U));
}

void proof_rtdb_finite_guard(void) {
  uint32_t width = nondet_u32(), min = nondet_u32(), max = nondet_u32();
  bool no_word = nondet_bool(), nullable = nondet_bool(), unbounded = nondet_bool();
  ctx_t ctx = {0};
  uint32_t copies = max;
  if (unbounded) copies = nullable ? 0U : min;
  uint64_t length = (uint64_t)width * copies;
  assert(femu_rtdb_rules_regex_finite_subsets(width, min, max, unbounded, nullable) == length + 2U);
  bool ok = counted_guard(&ctx, no_word, nullable, unbounded, width, min, max);
  assert(ok == ((no_word || nullable || min <= 5000U) && length <= 4999U));
  assert(ctx.failure == (ok ? F_OK : F_RESOURCE));
}

/* With two reachable states, every list fits its first allocation. Model failures of those allocations. */
void *femu_rtdb_rules_realloc(void *ptr, size_t size) {
  assert(ptr == NULL);
  return malloc(size);
}

void proof_rtdb_finite_reachable(void) {
  edge_t edge = {1U, 2U, 0U};
  state_t states[2] = {
      {.accept = nondet_bool()},
      {.edges = &edge, .count = 1U, .accept = nondet_bool()},
  };
  graph_t child = {.states = states, .count = 2U, .initial = 1U, .deterministic = true};
  ctx_t ctx = {0};
  bool no_word;
  uint32_t width;
  if (graph_counted_shape(&ctx, &child, &no_word, &width)) {
    assert(ctx.failure == F_OK);
    assert(no_word == (!states[0].accept && !states[1].accept));
    assert(width == (states[0].accept ? 1U : 0U));
    assert(ctx.free_count == ctx.block_count);
  } else {
    assert(ctx.failure == F_ALLOCATION);
  }
  ctx_release(&ctx);
}
