#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_fs_query_limits.h"

bool nondet_bool(void);
uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint64_t nondet_u64(void);
size_t nondet_size(void);

void proof_fs_query_limits(void) {
  bool enforce = nondet_bool();
  uint8_t kind = nondet_u8();
  bool refuses = femu_fs_query_limit_refuses(enforce, kind);
  assert(refuses == (kind <= 1U || enforce));

  size_t n = nondet_size();
  assert(femu_fs_query_not_in_ok(n) == (n <= 10U));
  assert(femu_fs_query_inequality_ok(n) == (n <= 10U));
  assert(femu_fs_query_components_ok(n) == (n <= 100U));

  uint64_t a = nondet_u64();
  uint64_t b = nondet_u64();
  uint64_t s = femu_fs_sat_add_u64(a, b);
  assert(s >= a && s >= b);
  if (a <= UINT64_MAX - b) assert(s == a + b);
  else assert(s == UINT64_MAX);

  /* Bounded multiplication (exact) + 64-bit overflow boundary cases (general 64-bit mul/div is proven in PAL/Z3). */
  uint64_t ma = (uint64_t)nondet_u16();
  uint64_t mb = (uint64_t)nondet_u16();
  assert(femu_fs_sat_mul_u64(ma, mb) == ma * mb);
  assert(femu_fs_sat_mul_u64(0ULL, UINT64_MAX) == 0ULL);
  assert(femu_fs_sat_mul_u64(UINT64_MAX, 0ULL) == 0ULL);
  assert(femu_fs_sat_mul_u64(UINT64_MAX, 1ULL) == UINT64_MAX);
  assert(femu_fs_sat_mul_u64(UINT64_MAX, 2ULL) == UINT64_MAX);
  assert(femu_fs_sat_mul_u64(1ULL << 32, 1ULL << 32) == UINT64_MAX);

  /* Exact DNF Cartesian product component count on bounded inputs. */
  uint64_t c1 = (uint64_t)nondet_u16();
  uint64_t d1 = (uint64_t)nondet_u16();
  uint64_t c2 = (uint64_t)nondet_u16();
  uint64_t d2 = (uint64_t)nondet_u16();
  assert(femu_fs_dnf_and_comps(c1, d1, c2, d2) == c1 * d2 + c2 * d1);
}
