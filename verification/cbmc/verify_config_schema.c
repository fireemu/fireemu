#include <assert.h>

#include "../../native/io/femu_config.c"

uint8_t nondet_u8(void);
size_t nondet_size_t(void);

static bool release_component(const uint8_t *bytes, size_t start, size_t end) {
  if (start >= end || (end - start > 1U && bytes[start] == '0')) return false;
  for (size_t i = start; i < end; i++) {
    if (bytes[i] < '0' || bytes[i] > '9') return false;
  }
  return true;
}

void proof_config_schema_release_number(void) {
  uint8_t bytes[8];
  for (size_t i = 0U; i < sizeof(bytes); i++) bytes[i] = nondet_u8();
  size_t len = nondet_size_t();
  __CPROVER_assume(len <= sizeof(bytes));
  bool valid_name = len > 0U;
  for (size_t i = 0U; i < len; i++) {
    if (bytes[i] == 0U) valid_name = false;
  }
  assert(femu_config_zone_input(bytes, len) == valid_name);
  uint8_t oversized[64] = {0};
  assert(!femu_config_zone_input(oversized, sizeof(oversized)));
  size_t first = 0U;
  while (first < len && bytes[first] != '.') first++;
  bool expected = false;
  if (first < len) {
    size_t second = first + 1U;
    while (second < len && bytes[second] != '.') second++;
    expected = second < len && release_component(bytes, 0U, first) &&
               release_component(bytes, first + 1U, second) && release_component(bytes, second + 1U, len);
  }
  assert(femu_config_release_number(bytes, len) == expected);
}
