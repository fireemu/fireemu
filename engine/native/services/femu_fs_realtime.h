#ifndef FEMU_FS_REALTIME_H
#define FEMU_FS_REALTIME_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A RealtimeUpdatesMode written as its number: 1 enabled, 0 disabled, -1 unspecified, -2 no such value. */
static inline int32_t femu_fs_realtime_number(int64_t number)
  _ensures(return == (number == 0 ? -1 : (number == 1 ? 1 : (number == 2 ? 0 : -2))))
{
  if (number == 0) return -1;
  if (number == 1) return 1;
  return number == 2 ? 0 : -2;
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
