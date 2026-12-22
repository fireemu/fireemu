#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"
#include "../../native/codec/generated/FemuPbWire.c"

uint8_t nondet_byte(void);

/* Exercise the extracted wire reader as well as the wrappers that pass its bounds and write the decoded fields. */
void proof_fs_rpc_scalars(void) {
  uint8_t first = nondet_byte() & 127U;
  uint8_t last = nondet_byte() & 127U;
  uint8_t repeated[] = {8U, first, 8U, last};
  femu_slice_t input = femu_slice_from_bytes(repeated, sizeof(repeated));
  femu_timestamp_t stamp;
  int64_t wide;
  int32_t narrow;
  assert(pb_parse_int64_wrapper(input, &wide) && wide == last);
  assert(pb_parse_int32_wrapper(input, &narrow) && narrow == last);
  assert(pb_parse_timestamp_msg(input, &stamp) && stamp.seconds == last && stamp.nanos == 0U);
  input.len--;
  narrow = -1;
  assert(!pb_parse_int32_wrapper(input, &narrow) && narrow == -1);
  assert(!pb_parse_timestamp_msg(input, &stamp));

  /* One billion nanoseconds is outside Timestamp but a read selector defers the diagnostic. */
  uint8_t billion[] = {16U, 128U, 148U, 235U, 220U, 3U};
  input = femu_slice_from_bytes(billion, sizeof(billion));
  assert(!pb_parse_timestamp_msg(input, &stamp));
  assert(pb_parse_timestamp(input, true, &stamp) && stamp.nanos == 1000000000U && stamp.seconds == 0);

  uint8_t fixed[] = {9U, first, last, 0U, 0U, 0U, 0U, 0U, 0U};
  double value;
  input = femu_slice_from_bytes(fixed, sizeof(fixed));
  assert(pb_parse_double_wrapper(input, &value));
  assert(memcmp(&value, fixed + 1U, 8U) == 0);
  input.len--;
  assert(!pb_parse_double_wrapper(input, &value));

  bool exists_first = nondet_byte() != 0U;
  bool exists_last = nondet_byte() != 0U;
  uint8_t pairs[] = {exists_first ? 8U : 18U, 0U, exists_last ? 8U : 18U, exists_last ? last : 0U};
  input = femu_slice_from_bytes(pairs, sizeof(pairs));
  femu_fs_precond_t condition;
  bool parsed = pb_parse_precond_msg(input, &condition);
  assert(parsed == (exists_first == exists_last));
  if (parsed) {
    assert(condition.has_exists == exists_last && condition.has_update_time != exists_last);
    if (exists_last) assert(condition.exists == (last != 0U));
  }
}
