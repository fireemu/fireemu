#ifndef FEMU_FN_DATABASE_EVENT_H
#define FEMU_FN_DATABASE_EVENT_H
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* Disjoint anchors leave the remaining bytes for the single wildcard. */
static inline bool femu_fn_database_fits(size_t len, size_t prefix, size_t suffix)
  _ensures(return == (prefix <= len && suffix <= len - prefix))
{
  return prefix <= len && suffix <= len - prefix;
}

static inline bool femu_fn_database_accepts(bool changed, bool written, bool actual)
  _ensures(return == (changed && (written || actual)))
{
  return changed && (written || actual);
}
#endif
