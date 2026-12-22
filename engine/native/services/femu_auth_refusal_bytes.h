#ifndef FEMU_AUTH_REFUSAL_BYTES_H
#define FEMU_AUTH_REFUSAL_BYTES_H

#include "femu_auth_text_out.h"

#define FEMU_AUTH_U_ESCAPE(c) (((c) < 32 || (c) == 127) && (c) != 0 && (c) != 9 && (c) != 10 && (c) != 13)

/* Render one byte of a debug string, including the shortest lowercase hexadecimal form for an unnamed control byte. */
static inline size_t femu_auth_debug_byte(uint8_t c, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6 && return > 0 && return <= 6)
  _ensures((c >= 32 && c != 127 && c != 34 && c != 92) ==> (return == 1 && out[0] == c))
  _ensures((c == 34 || c == 92) ==> (return == 2 && out[0] == 92 && out[1] == c))
  _ensures((c == 0 || c == 9 || c == 13 || c == 10) ==> (return == 2 && out[0] == 92 && out[1] == (c == 0 ? 48 : c == 9 ? 116 : c == 13 ? 114 : 110)))
  _ensures(FEMU_AUTH_U_ESCAPE(c) ==> (out[0] == 92 && out[1] == 117 && out[2] == 123 && out[return - 1] == 125 && out[return - 2] == FEMU_AUTH_HEX_LOWER(c % 16)))
  _ensures((FEMU_AUTH_U_ESCAPE(c) && c < 16) ==> return == 5)
  _ensures((FEMU_AUTH_U_ESCAPE(c) && c >= 16) ==> (return == 6 && out[3] == FEMU_AUTH_HEX_LOWER(c / 16)))
{
  uint32_t kind = femu_auth_debug_escape(c);
  if (kind == 0U) {
    out[0] = c;
    return 1U;
  }
  out[0] = '\\';
  if (kind != 6U) {
    out[1] = (uint8_t)(kind == 1U ? c : kind == 2U ? '0' : kind == 3U ? 't' : kind == 4U ? 'r' : 'n');
    return 2U;
  }
  out[1] = 'u';
  out[2] = '{';
  uint8_t low = (uint8_t)FEMU_AUTH_HEX_LOWER(c % 16U);
  if (c < 16U) {
    out[3] = low;
    out[4] = '}';
    return 5U;
  }
  out[3] = (uint8_t)FEMU_AUTH_HEX_LOWER(c / 16U);
  out[4] = low;
  out[5] = '}';
  return 6U;
}

#endif
