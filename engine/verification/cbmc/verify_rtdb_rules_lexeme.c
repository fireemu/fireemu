/* A failed scratch-pool append must never deliver a partial numeric token. Use the allocator and lexer from their original translation units. */
#include <assert.h>
#include "rules_atomic.h"

#include "../../native/rtdb/femu_rtdb_rules_parse.c"
#define fail_at cbmc_reader_fail_at
#define fail_oom cbmc_reader_fail_oom
#define skip_space cbmc_reader_skip_space
#include "../../native/rtdb/femu_rtdb_rules_file.c"
#undef skip_space
#undef fail_oom
#undef fail_at

bool nondet_bool(void);
uint32_t nondet_u32(void);

void proof_rtdb_rules_failed_lexeme(void) {
  const uint32_t decimal[] = {'1', '.', '5'};
  const uint32_t exponent[] = {'1', 'e', '+', '2'};
  bool fraction = nondet_bool();
  parser_t p = {0};
  token_t result = {.number = 42.0};
  p.chars = fraction ? decimal : exponent;
  p.n = fraction ? 3U : 4U;
  uint32_t prefix = nondet_u32();
  __CPROVER_assume(prefix < p.n);
  p.pool_cap = prefix;
  if (prefix != 0U) {
    p.pool = malloc(prefix);
    if (p.pool == NULL) return;
  }
  femu_rtdb_rules_debug_fail_at(1U);
  bool ok = lex_number(&p, 0U, &result);
  assert(!ok && p.failed && p.oom);
  assert(result.number == 42.0);
  assert(femu_rtdb_rules_debug_allocs() == 1U);
  assert(p.pool_len == prefix && p.pool_cap == prefix);
  free(p.pool);
}

/* A new object and the list that owns it are separate allocations. Failure may occur at either one. */
void proof_rtdb_rules_owned_block(void) {
  uint32_t size = nondet_u32(), fail = nondet_u32();
  __CPROVER_assume(size >= 1U && size <= 4U && fail <= 2U);
  owner_t owner = {0};
  femu_rtdb_rules_debug_fail_at(fail);
  uint8_t *block = own_zeroed(&owner, size);
  if (block == NULL) {
    assert(owner.count == 0U && owner.cap == 0U && owner.blocks == NULL);
    return;
  }
  assert(fail == 0U && femu_rtdb_rules_debug_allocs() == 2U);
  assert(owner.count == 1U && owner.cap == 64U && owner.blocks[0] == block);
  for (uint32_t i = 0U; i < size; ++i) assert(block[i] == 0U);
  free(owner.blocks[0]);
  free(owner.blocks);
}

/* An interrupted resize must leave the caller's pointer, capacity and previous contents intact. */
void proof_rtdb_rules_array_growth(void) {
  bool occupied = nondet_bool(), inject = nondet_bool();
  size_t capacity = occupied ? 1U : 0U;
  void *items = NULL;
  if (occupied) {
    items = malloc(1U);
    if (items == NULL) return;
    *(uint8_t *)items = 91U;
  }
  void *original = items;
  reader_t reader = {0};
  femu_rtdb_rules_debug_fail_at(inject ? 1U : 0U);
  bool ok = grow(&reader, &items, &capacity, capacity, 1U);
  assert(femu_rtdb_rules_debug_allocs() == 1U);
  if (ok) {
    assert(!inject && !reader.failed && !reader.oom);
    assert(items != NULL && capacity == (occupied ? 2U : 16U));
    ((uint8_t *)items)[capacity - 1U] = 7U;
  } else {
    assert(reader.failed && reader.oom);
    assert(items == original && capacity == (occupied ? 1U : 0U));
  }
  if (occupied) assert(*(uint8_t *)items == 91U);
  free(items);
}

/* With one available slot a supplementary character must grow before storing its second unit. */
void proof_rtdb_rules_units_growth(void) {
  uint32_t cp = nondet_u32();
  __CPROVER_assume(cp <= 0x10FFFFU);
  bool inject = nondet_bool();
  parser_t p = {0};
  p.units = malloc(sizeof(*p.units));
  if (p.units == NULL) return;
  p.unit_cap = 1U;
  size_t n = 0U;
  femu_rtdb_rules_debug_fail_at(inject ? 1U : 0U);
  bool ok = units_push_cp(&p, &n, cp);
  assert(n <= p.unit_cap && p.failed == !ok && p.oom == !ok);
  if (cp <= 0xFFFFU) {
    assert(ok && n == 1U && p.unit_cap == 1U && p.units[0] == cp);
    assert(femu_rtdb_rules_debug_allocs() == 0U);
  } else {
    assert(femu_rtdb_rules_debug_allocs() == 1U);
    assert(p.units[0] == 0xD800U + ((cp - 0x10000U) >> 10));
    if (ok) {
      assert(!inject && n == 2U && p.unit_cap == 2U && p.units[1] == 0xDC00U + (cp & 1023U));
    } else {
      assert(n == 1U && p.unit_cap == 1U);
    }
  }
  free(p.units);
}
