#include <assert.h>
#include <stdint.h>

#include "femu_storage_http_budget.h"
#include "femu_wire.c"

uint64_t nondet_u64(void);

void proof_storage_http_budget_target(void) {
  uint64_t limit = nondet_u64();
  uint64_t wanted = nondet_u64();
  __CPROVER_assume(wanted <= limit);
  uint64_t target = femu_storage_http_budget_target(wanted, limit);
  assert(wanted <= target && target <= limit);
  assert(wanted != 0U || target == 0U);
  assert(target == limit || target % 1048576U == 0U);
  assert(target - wanted < 1048576U);
}

void proof_storage_chunk_progress(void) {
  uint64_t cap = nondet_u64();
  uint64_t decoded = nondet_u64();
  uint64_t chunk = nondet_u64();
  uint64_t available = nondet_u64();
  uint64_t next_available = nondet_u64();
  __CPROVER_assume(decoded <= cap);
  __CPROVER_assume(chunk <= cap - decoded && available <= next_available);
  uint64_t progress = femu_http1_chunked_payload_progress(decoded, chunk, available, cap);
  uint64_t next = femu_http1_chunked_payload_progress(decoded, chunk, next_available, cap);
  assert(decoded <= progress && progress <= next && next <= cap);
  assert(progress - decoded <= available && progress - decoded <= chunk);
  assert(progress - decoded == available || progress - decoded == chunk);
}
