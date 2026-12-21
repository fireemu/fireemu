#include <assert.h>
#include "femu_auth_artifact_defaults.h"
#include "femu_json_attributes.h"
#include "femu_auth_stored_json.h"

size_t nondet_size(void);
_Bool nondet_bool(void);
int64_t nondet_i64(void);

void proof_cli_auth_file_attributes(void) {
  uint32_t depth = femu_auth_stored_depth(FEMU_JSON_DEFAULT_MAX_DEPTH);
  assert(depth <= FEMU_JSON_HARD_MAX_DEPTH);
  assert(depth - 1U == FEMU_JSON_DEFAULT_MAX_DEPTH);
  size_t bytes = nondet_size(), name = nondet_size();
  bool reserved = nondet_bool(), publish = nondet_bool(), remembered = nondet_bool();
  bool batch = nondet_bool(), present = nondet_bool();
  bool parse = femu_auth_attributes_parse(batch, present, bytes);
  assert((!parse) == (!present || (batch && bytes == 0U)));
  uint32_t action = femu_auth_attributes_input(bytes, 1000U);
  assert((action == 0U) == (bytes == 0U));
  assert((action == 1U) == (bytes >= 1U && bytes < 1001U));
  assert((action == 2U) == (bytes >= 1001U));
  assert(femu_auth_attributes_name(name, reserved) == !(name == 0U || reserved));
  assert(femu_auth_attributes_original(publish, remembered) == (remembered && !publish));
  int64_t point = nondet_i64();
  assert(femu_attributes_fixed_fraction(true, point) == (point >= -3 && point <= 0));
  assert(femu_attributes_fixed_fraction(false, point) == (point >= -4 && point <= 0));
}
