#include <assert.h>
#include "femu_ui_console.h"

uint8_t nondet_byte(void);
uint64_t nondet_length(void);

void proof_ui_console(void) {
  uint8_t byte = nondet_byte();
  assert(femu_ui_alert_byte(byte) == (byte >= ' ' && byte <= '~'));
  bool query = byte > ' ' && byte != '#' && byte != 127;
  assert(femu_ui_target_byte(byte, true) == query);
  assert(femu_ui_target_byte(byte, false) == (query && byte != '?'));
  uint64_t length = nondet_length();
  uint64_t shown = femu_ui_inline_bytes(length);
  assert(shown <= length && shown <= 128U * 1024U);
  assert(shown == length || shown == 128U * 1024U);
}
