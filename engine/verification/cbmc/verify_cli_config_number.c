#include <assert.h>
#include "femu_config_number.h"

uint64_t nondet_u64(void);
int64_t nondet_i64(void);
unsigned nondet_unsigned(void);

void proof_cli_config_number(void) {
  uint64_t minimum = nondet_u64();
  uint64_t maximum = nondet_u64();
  __CPROVER_assume(minimum <= maximum);
  unsigned kind = nondet_unsigned();
  __CPROVER_assume(kind <= FEMU_JSON_UINT64);
  femu_json_val_t input = {.kind = (femu_json_kind_t)kind};
  uint64_t before = nondet_u64();
  uint64_t out = before;
  uint32_t expected = FEMU_CONFIG_NUMBER_TYPE;
  uint64_t value = before;
  if (kind == FEMU_JSON_INT64 || kind == FEMU_JSON_UINT64) {
    int64_t small = nondet_i64();
    if (kind == FEMU_JSON_INT64) input.u.int64_val = small;
    else input.u.uint64_val = nondet_u64();
    uint64_t magnitude = kind == FEMU_JSON_INT64 ? (uint64_t)small : input.u.uint64_val;
    if ((kind == FEMU_JSON_INT64 && small < 0) || magnitude < minimum) expected = FEMU_CONFIG_NUMBER_LOW;
    else if (magnitude > maximum) expected = FEMU_CONFIG_NUMBER_HIGH;
    else {
      expected = FEMU_CONFIG_NUMBER_OK;
      value = magnitude;
    }
  } else if (kind == FEMU_JSON_DOUBLE) {
    unsigned sample = nondet_unsigned();
    __CPROVER_assume(sample < 4U);
    input.u.double_val = sample == 0U ? -0.0 : sample == 1U ? 1.0 : sample == 2U ? -1.5 : 0.25;
    if (sample < 2U) expected = FEMU_CONFIG_NUMBER_HINT;
  }
  uint32_t issue = femu_config_unsigned_number(&input, minimum, maximum, &out);
  assert(issue == expected);
  assert(out == value);
  if (issue == FEMU_CONFIG_NUMBER_OK) {
    assert(minimum <= out && out <= maximum);
    if (maximum == UINT16_MAX) assert((uint16_t)out == out);
  } else {
    assert(out == before);
  }
}
