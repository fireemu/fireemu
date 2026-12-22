#ifndef FEMU_UI_CONSOLE_H
#define FEMU_UI_CONSOLE_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ui_alert_byte(uint8_t c)
  _ensures(return == (c >= 32 && c <= 126))
{
  return c >= 32U && c < 127U;
}

static inline bool femu_ui_target_byte(uint8_t c, bool query)
  _ensures(return == (c > 32 && c != 127 && c != 35 && (query || c != 63)))
{
  return c > 32U && c != 127U && c != 35U && (query || c != 63U);
}

static inline uint64_t femu_ui_inline_bytes(uint64_t length)
  _ensures(return <= 131072)
  _ensures(length <= 131072 ==> return == length)
  _ensures(length > 131072 ==> return == 131072)
{
  return length > 131072ULL ? 131072ULL : length;
}

#endif
