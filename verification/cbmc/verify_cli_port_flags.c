#include <assert.h>
#include <stddef.h>

#include "femu_cli_port_parser.h"

uint8_t nondet_byte(void);
uint16_t nondet_port(void);

/* Exact step on every possible u16 prefix and byte, including the first overflow. */
void proof_cli_port_flags(void) {
  uint16_t prefix = nondet_port();
  uint8_t byte = nondet_byte();
  uint32_t step = femu_cli_port_step(prefix, byte);
  if (byte < '0' || byte > '9') {
    assert(step == UINT32_MAX);
  } else {
    uint32_t candidate = 10U * prefix + byte - '0';
    assert(step == candidate);
    assert((step > UINT16_MAX) == (prefix > 6553U || (prefix == 6553U && byte > '5')));
  }

  /* Compare the complete parser to unrestricted decimal accumulation over eight argument bytes. */
  char text[9];
  uint8_t len = nondet_byte();
  __CPROVER_assume(len <= 8U);
  for (size_t i = 0U; i < len; i++) {
    text[i] = (char)nondet_byte();
    __CPROVER_assume(text[i] != '\0');
  }
  text[len] = '\0';
  bool positive = len > 0U && text[0] == '+';
  bool valid = len > (positive ? 1U : 0U);
  uint32_t value = 0U;
  for (size_t i = 0U; i < len; i++) {
    if (i == 0U && positive) continue;
    if (text[i] < '0' || text[i] > '9') valid = false;
    else value = value * 10U + (uint32_t)(text[i] - '0');
  }
  uint16_t original = nondet_port(), parsed = original;
  bool success = femu_cli_parse_port(text, &parsed);
  assert(success == (valid && value <= UINT16_MAX));
  assert(success ? parsed == value : parsed == original);
}
