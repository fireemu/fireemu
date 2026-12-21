#include <assert.h>
#include "femu_fs_ttl.h"

int64_t nondet_i64(void);
uint32_t nondet_u32(void);

void proof_fs_ttl(void) {
  int64_t seconds = nondet_i64(), now = nondet_i64();
  uint32_t nanos = nondet_u32(), fraction = nondet_u32(), offset = nondet_u32();
  __CPROVER_assume(seconds >= -62135596800LL && seconds <= 253402300799LL);
  __CPROVER_assume(now >= -62135596800LL && now <= 253402300799LL);
  __CPROVER_assume(nanos < 1000000000 && fraction < 1000000000 && offset <= 2147483647);
  int64_t delta = now - seconds - (int64_t)offset;
  assert(femu_fs_ttl_before(seconds, nanos, offset, now, fraction) == (delta > 0 || (delta == 0 && fraction > nanos)));
}
