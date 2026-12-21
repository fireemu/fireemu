#define FEMU_UNICODE_SAMPLE 1
#include <assert.h>
#include "../../native/base/femu_unicode.h"

/* Model the two fresh arena allocations for this witness. Each can fail.
 * The production arena has its own harness. */
static femu_arena_t arena;
static unsigned calls;
static bool failed;
extern bool nondet_bool(void);

void *femu_arena_calloc(femu_arena_t *a, size_t count, size_t size) {
  static uint32_t first[2], second[1];
  assert(a == &arena && size == sizeof(uint32_t));
  assert(calls < 2 && count == 2 - calls);
  ++calls;
  failed = nondet_bool();
  if (failed) return NULL;
  return calls == 1 ? first : second;
}

void proof_unicode_utf8(uint32_t cp) {
  __CPROVER_assume(cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff));
  uint8_t bytes[4];
  int32_t i = 0;
  size_t n = fu_encode(cp, bytes);
  assert(n >= 1 && n <= 4);
  assert(fu_next(bytes, &i, (int32_t)n) == (int32_t)cp);
  assert((size_t)i == n);
}

void proof_unicode_tables(void) {
  uint32_t input[] = {0x41, 0x30a};
  fu_text t = {input, 2};
  fu_break_state state = {0};
  assert(fu_break(&state, t, 0));
  assert(!fu_break(&state, t, 1));
  assert(fu_cased(t, 2, false));
  bool ok = fu_map(&arena, &t, FU_NFKC);
  assert(calls == 1 && ok == !failed);
  if (!ok) return;
  assert(t.n == 1 && t.s[0] == 0xc5);
  ok = fu_map(&arena, &t, FU_FOLD);
  assert(calls == 2 && ok == !failed);
  if (ok) assert(t.n == 1 && t.s[0] == 0xe5);
}
