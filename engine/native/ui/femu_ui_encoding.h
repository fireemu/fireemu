#ifndef FEMU_UI_ENCODING_H
#define FEMU_UI_ENCODING_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

/* A sextet, 64 for ignored input, or 65 for malformed input. */
static inline uint32_t femu_ui_sextet(uint32_t c)
  _requires(c <= 255)
  _ensures(return <= 65)
  _ensures(c >= 65 && c <= 90 ==> return == c - 65)
  _ensures(c >= 97 && c <= 122 ==> return == c - 71)
  _ensures(c >= 48 && c <= 57 ==> return == c + 4)
  _ensures((return == 62) == (c == 43))
  _ensures((return == 63) == (c == 47))
  _ensures((return == 64) == (c == 61 || c == 32 || c == 9 || c == 13 || c == 10 || c == 12))
  _ensures(return < 62 ==> ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57)))
{
  if (c >= 65U && c <= 90U) return c - 65U;
  if (c >= 97U && c <= 122U) return c - 71U;
  if (c >= 48U && c <= 57U) return c + 4U;
  if (c == 43U) return 62U;
  if (c == 47U) return 63U;
  if (c == 61U || c == 32U || c == 9U || c == 13U || c == 10U || c == 12U) return 64U;
  return 65U;
}

/* Zero means that the method contains a non-letter. */
static inline uint8_t femu_ui_method_letter(uint32_t c)
  _requires(c <= 255)
  _ensures(return == ((c >= 97 && c <= 122) ? c - 32 : ((c >= 65 && c <= 90) ? c : 0)))
{
  if (c >= 97U && c <= 122U) return (uint8_t)(c - 32U);
  if (c >= 65U && c <= 90U) return (uint8_t)c;
  return 0U;
}

/* Skip boundary slashes, copy unreserved bytes and interior path slashes, escape everything else. */
static inline uint32_t femu_ui_uri_width(uint8_t c, bool path, uint64_t i, uint64_t n)
  _requires(i < n && c != 0)
  _ensures((return == 0) == (path && c == 47 && (i == 0 || i == n - 1)))
  _ensures(return != 0 ==> return == ((path && c == 47) || (c >= 48 && c <= 57) || (c >= 65 && c <= 90) ||
          (c >= 97 && c <= 122) || c == 45 || c == 95 || c == 46 || c == 126 ? 1 : 3))
{
  if (path && c == 47U) return i == 0U || i + 1U == n ? 0U : 1U;
  if (c >= 48U && c <= 57U) return 1U;
  if (c >= 65U && c <= 90U) return 1U;
  if (c >= 97U && c <= 122U) return 1U;
  if (c == 45U || c == 95U || c == 46U || c == 126U) return 1U;
  return 3U;
}
#endif
