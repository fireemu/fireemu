/* The entry points requiring erased callback types or mutable file-local state. Keep the two independent sets of injection counters distinct. */
#include <assert.h>
#include "rules_atomic.h"
#include <stdint.h>

#include "../../native/rtdb/femu_rtdb_rules_eval.c"
#include "../../native/rtdb/femu_rtdb_key.c"
#undef bytes_equal
#define locate cbmc_reader_locate
#define make_rule cbmc_reader_make_rule
#define utf8_put cbmc_reader_utf8_put
#define g_allocs cbmc_reader_allocs
#define g_fail_at cbmc_reader_fail_at
#include "../../native/rtdb/femu_rtdb_rules_file.c"
#undef g_fail_at
#undef g_allocs
#undef utf8_put
#undef make_rule
#undef locate
#undef bytes_equal

uint64_t nondet_u64(void);
size_t nondet_size(void);
uint8_t nondet_u8(void);
bool nondet_bool(void);

/* Digit keys sort by unsigned byte sequence in a file but by numeric value then length in a coverage report. */
void proof_rtdb_rules_callbacks(void) {
  uint8_t x[2] = {nondet_u8(), nondet_u8()}, y[2] = {nondet_u8(), nondet_u8()};
  for (size_t i = 0U; i < 2U; ++i) {
    __CPROVER_assume(x[i] >= '0' && x[i] <= '9' && y[i] >= '0' && y[i] <= '9');
  }
  size_t n = nondet_bool() ? 1U : 2U, m = nondet_bool() ? 1U : 2U;
  femu_rtdb_rules_child_t a = {.key = x, .key_len = n}, b = {.key = y, .key_len = m};
  cov_level_item_t c = {.key = x, .key_len = n}, d = {.key = y, .key_len = m};
  int first = x[0] - y[0];
  int lex = first != 0 ? first : n != m ? (int)n - (int)m : n == 1U ? 0 : x[1] - y[1];
  int u = n == 1U ? x[0] - '0' : 10 * (x[0] - '0') + x[1] - '0';
  int v = m == 1U ? y[0] - '0' : 10 * (y[0] - '0') + y[1] - '0';
  int numeric = u != v ? u - v : (int)n - (int)m;
  int file = compare_children(&a, &b), report = cov_level_item_cmp(&c, &d);
  assert((file < 0) == (lex < 0) && (file > 0) == (lex > 0));
  assert((report < 0) == (numeric < 0) && (report > 0) == (numeric > 0));
}

/* Enabling either injector resets just its own counter. An arbitrary high-water mark survives both changes. */
void proof_rtdb_rules_counters(void) {
  size_t file = nondet_size(), eval = nondet_size(), prior = nondet_size();
  uint64_t high = nondet_u64();
  cbmc_reader_allocs = prior;
  g_allocs = nondet_size();
  g_high_water = high;
  assert(femu_rtdb_rules_debug_allocs() == prior);
  femu_rtdb_rules_eval_debug_fail_at(eval);
  assert(g_allocs == 0U && g_fail_at == eval && femu_rtdb_rules_debug_allocs() == prior);
  assert(alloc_allowed(&g_allocs, g_fail_at) == (eval != 1U));
  femu_rtdb_rules_debug_fail_at(file);
  assert(femu_rtdb_rules_debug_allocs() == 0U && cbmc_reader_fail_at == file);
  assert(alloc_allowed(&cbmc_reader_allocs, cbmc_reader_fail_at) == (file != 1U));
  assert(femu_rtdb_rules_debug_work_high_water() == high);
  femu_rtdb_rules_debug_reset_work_high_water();
  assert(femu_rtdb_rules_debug_work_high_water() == 0U);
  assert(g_allocs == 1U && g_fail_at == eval && femu_rtdb_rules_debug_allocs() == 1U);
}
