#include <assert.h>
#include "femu_ui_scan.h"
#include "femu_ui_forward.h"

uint8_t nondet_u8(void);

/* Reference policy on decoded bytes, including malformed escapes and an unterminated final segment. */
void proof_ui_forward(void) {
  uint8_t path[7];
  size_t n = nondet_u8();
  __CPROVER_assume(n <= sizeof(path));
  for (size_t i = 0; i < n; ++i) path[i] = nondet_u8();
  size_t length = 0;
  bool only_dots = true;
  bool valid = true;
  for (size_t i = 0; i < n;) {
    size_t width;
    uint8_t c = femu_ui_decode_byte(path + i, n - i, &width);
    i += width;
    if (c == '/') {
      if (only_dots && (length == 1 || length == 2)) valid = false;
      length = 0;
      only_dots = true;
    } else {
      ++length;
      if (c != '.') only_dots = false;
    }
  }
  if (only_dots && (length == 1 || length == 2)) valid = false;
  assert(femu_ui_forward_valid(path, n) == valid);
}
