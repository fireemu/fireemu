#ifndef FEMU_FUNCTIONS_EVENT_TRACE_H
#define FEMU_FUNCTIONS_EVENT_TRACE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fn_event_trace_enabled(bool strict, uint8_t generation, bool remote_config)
  _ensures(return == (strict && generation == 2 && !remote_config))
{
  return strict && generation == 2U && !remote_config;
}

/* Trace and parent identifiers must each have at least one nonzero hex digit. */
static inline bool femu_fn_event_trace_nonzero(_array const uint8_t *digits, size_t len)
  _requires(len <= digits._length)
  _ensures(!return == _forall(size_t k, k < len ==> digits[k] == 48))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= digits._length)
    _invariant(_forall(size_t k, k < i ==> digits[k] == 48))
    _decreases(len - i)
  {
    if (digits[i] != 48U) return true;
    size_t next = i + 1U;
    _assert(next > i);
    i = next;
  }
  return false;
}

/* Return the prefix before the closing brace, or zero if there is no object to extend. */
static inline size_t femu_fn_event_trace_object(size_t len, uint8_t first, uint8_t last)
  _ensures(return != 0 ==> return < len && return + 1 == len)
  _ensures((return != 0) == (len >= 2 && first == 123 && last == 125))
{
  if (len == 0U || first != 123U || last != 125U) return 0U;
  return len - 1U;
}

/* The length of the event JSON before its closing brace, or zero if it is not an object to extend. */
static inline size_t femu_fn_event_trace_prefix(_array const uint8_t *event, size_t len)
  _requires(len <= event._length)
  _ensures(return == ((len >= 2 && event[0] == 123 && event[len - 1] == 125) ? len - 1 : 0))
{
  if (len == 0U) return 0U;
  return femu_fn_event_trace_object(len, event[0], event[len - 1U]);
}

#endif
