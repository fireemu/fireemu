#ifndef FEMU_FS_REALTIME_H
#define FEMU_FS_REALTIME_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* -2 rejects invalid input, -1 preserves absence for a masked update. */
static inline int32_t femu_fs_realtime_input(bool present, bool enabled, bool disabled)
  _ensures(return == (!present ? -1 : enabled == disabled ? -2 : enabled ? 1 : 0))
{
  if (!present) return -1;
  if (enabled == disabled) return -2;
  return enabled ? 1 : 0;
}

/* A Standard Native database defaults to enabled. Datastore retains its disabled default. */
static inline int32_t femu_fs_realtime_create(int32_t requested, bool enterprise, bool datastore)
  _requires(requested >= -1 && requested <= 1)
  _ensures(return == (requested == -1 ? (enterprise || datastore ? 0 : 1) : requested))
  _ensures(return == 0 || return == 1)
{
  if (requested >= 0) return requested;
  return enterprise || datastore ? 0 : 1;
}

/* Check only when a stream first binds its database. */
static inline bool femu_fs_realtime_admit(bool strict, bool exact, bool disabled)
  _ensures(return == (!disabled || (!strict && !exact)))
{
  return !(disabled && (strict || exact));
}

#endif
