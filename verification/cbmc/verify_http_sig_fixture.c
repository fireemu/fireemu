#include <assert.h>
#define FEMU_FIXTURE_HEADER_ONLY
#include "../../test/conformance/http_sig_driver.c"

char nondet_char(void);

void proof_http_sig_fixture(void) {
  char text[] = {nondet_char(), nondet_char(), '\n', 'x', ':', 'v', 0};
  __CPROVER_assume(text[0] && text[1] && text[0] != 'x');
  femu_slice_t value;
  bool found = fixture_header(text, femu_slice_from_cstr("x"), &value);
  assert(found && value.len == 1 && value.ptr[0] == 'v');
}
