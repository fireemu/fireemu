/* One mandatory copy and an unbounded tail in the RTDB Rules regex checker. */
#include <assert.h>

#include "../../native/rtdb/femu_rtdb_rules_regex.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);

void proof_rtdb_tail_source(void) {
  uint32_t n = nondet_u32(), initial = nondet_u32(), prefix = nondet_u32();
  __CPROVER_assume(initial < n && n <= MAX_GRAPH_STATES);
  __CPROVER_assume(prefix <= n || prefix == UINT32_MAX);
  uint32_t q = femu_rtdb_rules_regex_tail_source(prefix, n, initial);
  assert(q < n || q == UINT32_MAX);
  if (prefix == UINT32_MAX) assert(q == UINT32_MAX);
  else if (prefix < n) assert(q == prefix);
  else assert(q == initial);
}

void proof_rtdb_tail_labels(void) {
  edge_t a[] = {{nondet_u16(), nondet_u16(), 0U}, {nondet_u16(), nondet_u16(), 1U}};
  edge_t b = {nondet_u16(), nondet_u16(), 0U};
  state_t states[] = {{.edges = a, .count = 2U}, {.edges = &b, .count = nondet_bool()}};
  graph_t g = {.states = states, .count = 2U};
  uint32_t starts[] = {0U, 1U, 2U};
  bool first = a[0].lo <= a[0].hi && a[0].hi < a[1].lo && a[1].lo <= a[1].hi;
  bool second = !states[1].count || b.lo <= b.hi;
  assert(graph_run_labels_disjoint(&g, starts, 2U) == (first && second));
}

/* In these cases next either has spare capacity or starts empty and needs only its first allocation. */
void *femu_rtdb_rules_realloc(void *ptr, size_t size) {
  assert(ptr == NULL);
  return malloc(size);
}

void proof_rtdb_tail_step(void) {
  edge_t first = {0U, 3U, 1U}, last = {2U, 5U, 0U};
  state_t states[] = {
      {.edges = &first, .count = 1U, .accept = nondet_bool()},
      {.edges = &last, .count = 1U, .accept = nondet_bool()},
  };
  graph_t g = {.states = states, .count = 2U};
  uint32_t prefix = nondet_u32(), unit = nondet_u16(), to;
  __CPROVER_assume(prefix <= 2U || prefix == UINT32_MAX);
  __CPROVER_assume(prefix != 2U || states[0].accept);
  bool tail = nondet_bool(), accept = tail;
  uint32_t buffer[4] = {0U, 0U};
  u32s_t next = {.items = buffer, .count = 2U, .cap = 4U};
  ctx_t ctx = {0};
  assert(graph_tail_step(&ctx, &g, prefix, unit, &next, &accept, &to));
  bool at_first = prefix == 0U || prefix == 2U;
  bool restart = tail || (at_first && states[0].accept) || (prefix == 1U && states[1].accept);
  assert(accept == restart);
  if (at_first && unit <= 3U) assert(to == 1U);
  else if (prefix == 1U && unit >= 2U && unit <= 5U) assert(to == 0U);
  else assert(to == UINT32_MAX);
  assert(buffer[0] == 0U && buffer[1] == 0U);
  if (restart && unit <= 3U) assert(next.count == 4U && buffer[2] == 1U && buffer[3] == 1U);
  else assert(next.count == 2U);
}

void proof_rtdb_tail_failure(void) {
  edge_t edge = {0U, UINT16_MAX, 0U};
  state_t state = {.edges = &edge, .count = 1U, .accept = true};
  graph_t g = {.states = &state, .count = 1U};
  ctx_t ctx = {0};
  u32s_t next = {0};
  uint32_t left = nondet_u32(), to;
  __CPROVER_assume(left <= 4U);
  ctx.work = MAX_WORK - left;
  bool accept = false;
  bool ok = graph_tail_step(&ctx, &g, 1U, UINT16_MAX, &next, &accept, &to);
  if (left < 4U) assert(!ok && ctx.failure == F_UNDECIDED);
  else if (!ok) assert(ctx.failure == F_ALLOCATION);
  else assert(ctx.failure == F_OK && accept && to == 0U && next.count == 2U && !next.items[0] && !next.items[1]);
  ctx_release(&ctx);
}
