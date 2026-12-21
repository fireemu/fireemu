#include <assert.h>

#include "../../native/services/femu_listen_filter.h"

bool nondet_bool(void);
uint8_t nondet_uint8(void);
uint64_t nondet_uint64(void);

void proof_rest_unary(void) {
  uint8_t ch = nondet_uint8();
  assert(femu_rest_enum_upper(ch) == ((ch >= 'a' && ch <= 'z') ? ch - 'a' + 'A' : ch));

  bool strict = nondet_bool(), present = nondet_bool(), is_null = nondet_bool(), alias = nondet_bool();
  uint32_t member = femu_rest_unary_member(strict, present, is_null, alias);
  bool use_alias = strict && alias;
  bool use_json = present && (!strict || (!is_null && !alias));
  assert((member == 2) == use_alias);
  assert((member == 1) == use_json);
  assert((member == 0) == (!use_alias && !use_json));

  bool valid = nondet_bool();
  uint64_t op = nondet_uint64();
  uint32_t result = femu_listen_unary_operator(member != 0, valid, op);
  bool known = op == 2 || op == 3 || op == 4 || op == 5;
  assert((result == FEMU_FILTER_NO_OPERAND) == (!use_alias && !use_json));
  assert((result == FEMU_FILTER_NO_PATH) == ((use_alias || use_json) && !valid));
  assert((result == FEMU_FILTER_BAD_OPERATOR) == ((use_alias || use_json) && valid && !known));
  assert((result == FEMU_FILTER_READY) == ((use_alias || use_json) && valid && known));
}
