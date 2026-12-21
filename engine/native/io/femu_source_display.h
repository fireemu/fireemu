#ifndef FEMU_SOURCE_DISPLAY_H
#define FEMU_SOURCE_DISPLAY_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The display command reads the original string from the retained document. */
static inline bool femu_source_from_document(bool inspection, bool string_value)
  _ensures(return == (inspection && string_value))
{
  return inspection && string_value;
}

/* A custom command is always shared. Explicit incompatible requests fail at parse time. */
static inline bool femu_function_workers(bool requested, bool custom)
  _ensures(return == (requested && !custom))
{
  return requested && !custom;
}

static inline bool femu_function_timer_rows(bool isolated, bool array)
  _ensures(return == (isolated && array))
{
  return isolated && array;
}

static inline bool femu_function_wait_recovery(bool restarting, bool ready, bool waiting)
  _ensures(return == (restarting && !ready && !waiting))
{
  return restarting && !ready && !waiting;
}

/* A cold function can still accept its first invocation. */
static inline bool femu_function_alive(bool supervisor, bool started, bool alive)
  _ensures(return == (supervisor && (!started || alive)))
{
  return supervisor && (!started || alive);
}

static inline bool femu_function_limit(bool isolated, int64_t count)
  _ensures(return == (isolated && count > 64))
{
  return isolated && count > 64;
}

static inline bool femu_codebase_byte(uint8_t c)
  _ensures(return == ((97 <= c && c <= 122) || (48 <= c && c <= 57) || c == 95 || c == 45))
{
  return (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95 || c == 45;
}

#endif
