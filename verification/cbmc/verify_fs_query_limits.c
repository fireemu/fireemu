#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_fs_query_limits.h"

bool nondet_bool(void);
uint8_t nondet_u8(void);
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
}
