#ifndef FEMU_PROJECT_SELECTION_H
#define FEMU_PROJECT_SELECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_PROJECT_DEFAULT 0U
#define FEMU_PROJECT_CONFIG 1U
#define FEMU_PROJECT_LITERAL 2U
#define FEMU_PROJECT_ALIAS 3U

/* Look up the requested alias, or "default" when omitted, before choosing the fallback. */
static inline uint32_t femu_project_source(bool configured, bool requested, bool matched)
  _ensures(return == (matched ? 3 : (requested ? 2 : (configured ? 1 : 0))))
{
  if (matched) return FEMU_PROJECT_ALIAS;
  if (requested) return FEMU_PROJECT_LITERAL;
  return configured ? FEMU_PROJECT_CONFIG : FEMU_PROJECT_DEFAULT;
}

/* Leave room for the terminator in the daemon's owned storage. */
static inline bool femu_project_fits(size_t length, size_t capacity)
  _ensures(return == (length > 0 && length <= 63 && length < capacity))
{
  return length > 0U && length <= 63U && length < capacity;
}

#endif
