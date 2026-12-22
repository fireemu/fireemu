#ifndef FEMU_UI_REQUEST_RULES_H
#define FEMU_UI_REQUEST_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ui_token_width(uint64_t n, uint64_t presented)
  _ensures(return == (n > 0 && presented == n))
{
  return n > 0U && presented == n;
}

static inline bool femu_ui_json_oversize(uint64_t n, uint64_t limit)
  _ensures(return == (n > limit))
{
  return n > limit;
}

static inline bool femu_ui_root_overflow(uint64_t n, uint64_t cap)
  _ensures(return == (n >= cap))
{
  return n >= cap;
}

static inline bool femu_ui_app_filter(bool filtered, uint64_t n, uint64_t limit)
  _ensures(return == (filtered && n > 0 && n <= limit))
{
  return filtered && n > 0U && n <= limit;
}

static inline bool femu_ui_list_arguments(bool name, bool path, bool query, uint64_t n)
  _ensures(return == (name || path || query || n > 0))
{
  return name || path || query || n > 0U;
}

static inline bool femu_ui_unexpected_body(bool get, bool del, uint64_t n)
  _ensures(return == ((get || del) && n > 0))
{
  return (get || del) && n > 0U;
}

static inline bool femu_ui_empty_operand(uint64_t a, uint64_t b)
  _ensures(return == (a == 0 || b == 0))
{
  return a == 0U || b == 0U;
}

static inline bool femu_ui_cors_width(uint64_t n)
  _ensures(return == (n >= 15))
{
  return n >= 15U;
}

static inline bool femu_ui_origin_duplicate(uint64_t n)
  _ensures(return == (n > 1))
{
  return n > 1U;
}

static inline bool femu_ui_mint_has_id(uint64_t n, uint64_t prefix, uint64_t suffix)
  _ensures(return == (n > prefix && n - prefix > suffix))
{
  return n > prefix && n - prefix > suffix;
}

#endif
