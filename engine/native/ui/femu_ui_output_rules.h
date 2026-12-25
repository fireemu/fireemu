#ifndef FEMU_UI_OUTPUT_RULES_H
#define FEMU_UI_OUTPUT_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_ui_skip_append(bool failed, uint64_t n)
  _ensures(return == (failed || n == 0))
{
  return failed || n == 0U;
}

static inline bool femu_ui_needs_growth(uint64_t need, uint64_t cap)
  _ensures(return == (need > cap))
{
  return need > cap;
}

static inline bool femu_ui_session_before(bool less, bool equal, uint64_t n, uint64_t best)
  _ensures(return == (less || (equal && n < best)))
{
  return less || (equal && n < best);
}

static inline bool femu_ui_query_full(uint64_t used, uint64_t cap)
  _ensures(return == (cap == 0 || used >= cap - 1))
{
  return cap == 0U || used >= cap - 1U;
}

static inline bool femu_ui_query_candidate(uint64_t start, uint64_t end, uint64_t separator, uint64_t length)
  _ensures(return == (end > start && separator >= start && separator - start == length))
{
  return end > start && separator >= start && separator - start == length;
}

static inline bool femu_ui_inline_truncated(uint64_t n)
  _ensures(return == (n > 131072))
{
  return n > 131072U;
}

static inline bool femu_ui_alert_length(uint64_t n)
  _ensures(return == (n > 0 && n <= 128))
{
  return n > 0U && n <= 128U;
}

static inline bool femu_ui_bad_method_width(uint64_t n)
  _ensures(return == (n == 0 || n > 16))
{
  return n == 0U || n > 16U;
}

static inline bool femu_ui_add_json_type(uint64_t n, bool present)
  _ensures(return == (n > 0 && !present))
{
  return n > 0U && !present;
}

static inline bool femu_ui_invoke_oversize(uint64_t n)
  _ensures(return == (n > 102400))
{
  return n > 102400U;
}

#endif
