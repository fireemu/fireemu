#ifndef FEMU_APPCHECK_TEXT_H
#define FEMU_APPCHECK_TEXT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The CLI escapes controls and the format characters listed by write_diagnostic_text in fireemu 0.79.3. */
static inline bool femu_appcheck_escape_scalar(uint32_t c)
  _ensures(return == (c < 32U || (127U <= c && c <= 159U) || c == 173U ||
                      (1536U <= c && c <= 1541U) || c == 1564U || c == 1757U || c == 1807U ||
                      (2192U <= c && c <= 2193U) || c == 2274U || c == 6158U ||
                      (8203U <= c && c <= 8207U) || (8234U <= c && c <= 8238U) ||
                      (8288U <= c && c <= 8292U) || (8294U <= c && c <= 8303U) ||
                      c == 65279U || (65529U <= c && c <= 65531U) || c == 69821U || c == 69837U ||
                      (78896U <= c && c <= 78911U) || (113824U <= c && c <= 113827U) ||
                      (119155U <= c && c <= 119162U) || c == 917505U || (917536U <= c && c <= 917631U)))
{
  return c < 0x20U || (c >= 0x7fU && c <= 0x9fU) || c == 0xadU ||
         (c >= 0x600U && c <= 0x605U) || c == 0x61cU || c == 0x6ddU || c == 0x70fU ||
         (c >= 0x890U && c <= 0x891U) || c == 0x8e2U || c == 0x180eU ||
         (c >= 0x200bU && c <= 0x200fU) || (c >= 0x202aU && c <= 0x202eU) ||
         (c >= 0x2060U && c <= 0x2064U) || (c >= 0x2066U && c <= 0x206fU) ||
         c == 0xfeffU || (c >= 0xfff9U && c <= 0xfffbU) || c == 0x110bdU || c == 0x110cdU ||
         (c >= 0x13430U && c <= 0x1343fU) || (c >= 0x1bca0U && c <= 0x1bca3U) ||
         (c >= 0x1d173U && c <= 0x1d17aU) || c == 0xe0001U || (c >= 0xe0020U && c <= 0xe007fU);
}

#endif
