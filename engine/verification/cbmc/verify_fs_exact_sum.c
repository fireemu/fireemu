#include "femu_fs_sum_pal.h"

#include <assert.h>

int64_t nondet_i64(void);
uint64_t nondet_u64(void);

void proof_fs_exact_sum(void) {
  int64_t hi = nondet_i64();
  uint64_t lo = nondet_u64();
  int64_t value = nondet_i64();
  __CPROVER_assume(hi > INT64_MIN && hi < INT64_MAX);

  int64_t next_hi;
  uint64_t next_lo;
  femu_fs_sum_add(hi, lo, value, &next_hi, &next_lo);

  const __int128 scale = (__int128)1 << 64;
  __int128 exact = (__int128)hi * scale + lo + value;
  assert((__int128)next_hi * scale + next_lo == exact);
  assert(femu_fs_sum_fits_i64(next_hi, next_lo) == (exact >= INT64_MIN && exact <= INT64_MAX));
}
