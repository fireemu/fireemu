#ifndef FEMU_UI_HTTP_RULES_H
#define FEMU_UI_HTTP_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ui_final_status(uint32_t status)
  _ensures(return == (status >= 200 && status <= 599))
{
  return status >= 200U && status <= 599U;
}

static inline bool femu_ui_decimal_byte(uint8_t c)
  _ensures(return == (c >= 48 && c <= 57))
{
  return c >= 48U && c <= 57U;
}

static inline bool femu_ui_control_octet(uint8_t c)
  _ensures(return == (c < 32 || c == 127))
{
  return c < 32U || c == 127U;
}

static inline bool femu_ui_length_width(uint64_t n)
  _ensures(return == (n == 0 || n > 12))
{
  return n == 0U || n > 12U;
}

static inline bool femu_ui_no_payload(bool invoke, bool head, bool runner, uint32_t status)
  _ensures(return == ((invoke && head) || (runner && (status == 204 || status == 304))))
{
  return (invoke && head) || (runner && (status == 204U || status == 304U));
}

static inline bool femu_ui_copy_type(uint64_t n, uint64_t cap)
  _ensures(return == (n > 0 && n < cap))
{
  return n > 0U && n < cap;
}

static inline bool femu_ui_header_room(uint64_t i, uint64_t n, uint64_t used)
  _ensures(return == (i < n && used < 32))
{
  return i < n && used < 32U;
}

static inline bool femu_ui_ows(uint8_t c)
  _ensures(return == (c == 32 || c == 9))
{
  return c == 32U || c == 9U;
}

static inline bool femu_ui_bad_separator(uint64_t n, uint8_t c)
  _ensures(return == (n > 12 && c != 32))
{
  return n > 12U && c != 32U;
}

static inline bool femu_ui_token_room(uint64_t n)
  _ensures(return == (n < 64))
{
  return n < 64U;
}

#endif
