#include <assert.h>

#include "femu_json_esf.c"
#include "femu_fs_rest_json_syntax.h"

size_t nondet_size(void);
uint8_t nondet_byte(void);

void proof_json_esf_window(void) {
  size_t len = nondet_size(), at = nondet_size(), start = nondet_size();
  __CPROVER_assume(start <= at && at <= len);
  size_t begin = femu_json_esf_caret_begin(at, start);
  size_t end = femu_json_esf_caret_end(at, len);
  assert(start <= begin && begin <= at && at <= end && end <= len);
  assert(at - begin == (at - start < 20U ? at - start : 20U));
  assert(end - at == (len - at < 20U ? len - at : 20U));
  assert(end - begin <= 40U);
  assert(end == femu_fs_json_caret_end(at, len));
}

void proof_json_esf_lex(void) {
  uint8_t bytes[5];
  for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = nondet_byte();
  size_t len = nondet_size(), at = nondet_size();
  __CPROVER_assume(at <= len && len <= sizeof(bytes));
  assert(femu_json_esf_frontend_ws(bytes, len, at) == femu_fs_json_frontend_ws(bytes, len, at));
  if (at < len) {
    assert(femu_json_esf_digit(bytes[at]) == femu_fs_json_digit(bytes[at]));
    assert(femu_json_esf_bare_letter(bytes[at]) == femu_fs_json_bare_letter(bytes[at]));
    assert(femu_json_esf_invalid_utf8_prefix(bytes, len, at) == femu_fs_json_invalid_utf8_prefix(bytes, len, at));
  }
}
