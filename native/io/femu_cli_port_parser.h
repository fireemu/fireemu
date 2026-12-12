#ifndef FEMU_CLI_PORT_PARSER_H
#define FEMU_CLI_PORT_PARSER_H

#include <stdbool.h>
#include <stdint.h>

#include "pal.h"

/* A u16 prefix and one decimal digit fit in 32 bits. Reserve UINT32_MAX for non-digits. */
static inline uint32_t femu_cli_port_step(uint32_t prefix, uint8_t byte)
  _requires(prefix <= 65535)
  _ensures((byte < 48 || byte > 57) ==> return == 4294967295U)
  _ensures((byte >= 48 && byte <= 57) ==> return == prefix * 10 + byte - 48)
{
  if (byte < 48U || byte > 57U) return UINT32_MAX;
  return prefix * 10U + ((uint32_t)byte - 48U);
}

/* Rust u16 accepts a single leading plus and arbitrarily many leading zeroes. */
static inline bool femu_cli_parse_port(const char *text, uint16_t *out) {
  if (*text == '+') text++;
  if (*text == '\0') return false;
  uint32_t value = 0U;
  while (*text != '\0') {
    value = femu_cli_port_step(value, (uint8_t)*text);
    if (value > 65535U) return false;
    text++;
  }
  *out = (uint16_t)value;
  return true;
}

#endif
