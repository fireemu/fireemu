/* Verify the service adapters with actual arena allocation, including failed heap requests. */
#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#define FEMU_ARENA_MIN_CHUNK_CAP 16ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 64ULL

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"
#include "../../native/services/femu_services_internal.h"

size_t nondet_size(void);
uint64_t nondet_u64(void);
uint8_t nondet_byte(void);
bool nondet_bool(void);

void proof_service_object_limit(void) {
  femu_profile_t profile;
  uint64_t configured = nondet_u64();
  profile.storage_max_object_bytes = configured;
  uint64_t limit = femu_storage_object_limit(&profile);
  assert(limit == (configured == 0U ? FEMU_MAX_STORAGE_OBJ_BYTES : configured));
  assert(limit != 0U);
}

void proof_service_query_lookup(void) {
  uint8_t keys[] = {nondet_byte(), nondet_byte()};
  uint8_t values[] = {nondet_byte(), nondet_byte()};
  femu_qparams_t query;
  query.count = nondet_size();
  __CPROVER_assume(query.count <= 2U);
  for (size_t i = 0U; i < query.count; ++i) {
    query.keys[i] = femu_slice_from_bytes(&keys[i], 1U);
    query.vals[i] = femu_slice_from_bytes(&values[i], 1U);
  }
  femu_slice_t value = femu_slice_from_bytes(NULL, 0U);
  bool found = femu_svc_get_qparam(&query, "q", &value);
  bool first = query.count > 0U && keys[0] == 'q';
  bool second = query.count > 1U && keys[1] == 'q';
  assert(found == (first || second));
  if (found) {
    assert(value.len == 1U);
    assert(value.ptr == &values[first ? 0U : 1U]);
  } else {
    assert(value.ptr == NULL && value.len == 0U);
  }
}

void proof_service_slice_copy(void) {
  uint8_t bytes[] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
  size_t length = nondet_size();
  __CPROVER_assume(length <= sizeof(bytes));
  size_t budget = nondet_bool() ? 1U : 16U;
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, budget, budget)) return;
  femu_slice_t source = femu_slice_from_bytes(length ? bytes : NULL, length);
  femu_slice_t copy = femu_svc_arena_dup(&arena, source);
  assert((copy.ptr != NULL) == !arena.allocation_failed);
  if (copy.ptr) {
    assert(copy.len == length && copy.ptr != bytes);
    for (size_t i = 0U; i < length; ++i) assert(copy.ptr[i] == bytes[i]);
  } else {
    assert(copy.len == 0U);
  }
  femu_arena_destroy(&arena);
}

void proof_service_scratch_transfer(void) {
  femu_arena_t arena;
  size_t budget = nondet_bool() ? 2U : 16U;
  if (!femu_arena_init_bounded(&arena, budget, budget)) return;
  femu_sbuf_t buf;
  size_t capacity = nondet_size();
  __CPROVER_assume(capacity <= 3U);
  femu_sbuf_init(&buf, &arena, capacity);
  assert(buf.arena == &arena && buf.len == 0U && buf.cap == (buf.buf ? capacity : 0U));
  assert(buf.oom == (capacity > 0U && !buf.buf));
  bool appended = femu_sbuf_puts(&buf, "ab");
  assert(appended == !buf.oom && buf.len == (appended ? 2U : 0U));
  uint8_t c = nondet_byte();
  bool complete = femu_sbuf_put_byte(&buf, c);
  assert(complete == !buf.oom);
  assert(!complete || appended);
  femu_slice_t result = femu_slice_from_bytes(NULL, 0U);
  bool ok = femu_sbuf_finish_arena(&buf, &result);
  assert(!buf.buf && buf.cap == 0U && buf.len == 0U);
  assert(ok == (complete && !arena.allocation_failed));
  if (ok) {
    assert(result.len == 3U && result.ptr[3] == 0U);
    assert(result.ptr[0] == 'a' && result.ptr[1] == 'b' && result.ptr[2] == c);
  } else {
    assert(result.ptr == NULL && result.len == 0U);
  }
  femu_arena_destroy(&arena);
}
