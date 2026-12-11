/* Independently characterize the possible results of the map key decoder. */
#include <assert.h>
#include "../../native/codec/femu_map_key_policy.h"

bool nondet_bool(void);
uint64_t nondet_u64(void);

void proof_fs_map_key_policy(void) {
  bool name = nondet_bool(), integer_tag = nondet_bool(), control = nondet_bool(), reserved = nondet_bool();
  uint64_t bytes = nondet_u64();
  unsigned result = femu_fs_map_key_case(name, integer_tag, control, bytes, reserved);
  assert(result <= 4U);
  assert((result == 1U) == name);
  assert((result == 2U) == (!name && integer_tag));
  assert((result == 3U) == (!name && !integer_tag && control));
  assert((result == 4U) == (!name && !integer_tag && !control && bytes <= 1500U && reserved));
#ifdef FEMU_MAP_KEY_BOUNDARY_REACH
  if (result == 4U && bytes == 1500U) assert(false);
#endif
}

#include "../../native/base/femu_utf8.c"

uint8_t nondet_byte(void);
size_t nondet_size_t(void);

void proof_fs_map_ascii_key(void) {
  uint8_t input[8];
  size_t n = nondet_size_t();
  __CPROVER_assume(n <= sizeof(input));
  bool control = false, name = n == 8U, tag = n == 8U;
  for (size_t i = 0U; i < sizeof(input); ++i) {
    input[i] = nondet_byte();
    __CPROVER_assume(input[i] <= 127U);
    if (i < n && (input[i] < 32U || input[i] == 127U)) control = true;
    name = name && input[i] == (uint8_t)"__name__"[i];
    tag = tag && input[i] == (uint8_t)"__type__"[i];
  }
  bool integer = nondet_bool();
  bool reserved = n >= 4U && input[0] == '_' && input[1] == '_' && input[n-2U] == '_' && input[n-1U] == '_';
  unsigned expect = name ? 1U : tag && integer ? 2U : control ? 3U : reserved ? 4U : 0U;
  assert(femu_fs_map_key_classify(femu_slice_from_bytes(input, n), integer) == expect);
}
