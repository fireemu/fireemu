#ifndef FEMU_DIAGNOSTIC_ESCAPE_H
#define FEMU_DIAGNOSTIC_ESCAPE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_DIAGNOSTIC_HEX(v) ((v) < 10 ? 48 + (v) : 87 + (v))

/* One byte of a text for a terminal or a log, in `dst`: the byte itself (1), or `\x` and two hexadecimal digits (4) for
 * a control byte or DEL, so no text can end a line, start a terminal command, or look like another control byte. */
static inline size_t femu_diagnostic_escape(_array uint8_t *dst, uint8_t c)
  _requires(dst._length >= 4)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == ((c < 32 || c == 127) ? 4 : 1))
  _ensures(return == 1 ==> dst[0] == c)
  _ensures(return == 4 ==> (dst[0] == 92 && dst[1] == 120 && dst[2] == 48 + c / 16 &&
                            (_specint)dst[3] == FEMU_DIAGNOSTIC_HEX((_specint)c % 16)))
{
  if (c >= 32U && c != 127U) {
    dst[0] = c;
    return 1U;
  }
  uint8_t low = (uint8_t)(c % 16U);
  dst[0] = 92U;
  dst[1] = 120U;
  dst[2] = (uint8_t)(48U + c / 16U);
  if (low < 10U) dst[3] = (uint8_t)(48U + low);
  else dst[3] = (uint8_t)(87U + low);
  return 4U;
}
#endif
