#ifndef FEMU_FS_ADMIN_TTL_H
#define FEMU_FS_ADMIN_TTL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_ttl */

/* Choose the edit and bound the suffix moved by memmove. The five cases are refusal, no change, removal, replacement and insertion. */
static inline uint32_t femu_fs_ttl_edit(size_t count, size_t at, bool same_group, bool same_field, bool enable, bool reserved, _out size_t *move)
  _requires(at <= count && count <= 64)
  _ensures(return == ((enable && reserved) ? 0 :
           (at < count && same_group) ? (!same_field ? (enable ? 0 : 1) : enable ? 3 : 2) :
           !enable ? 1 : count == 64 ? 0 : 4))
  _ensures(return == 2 ==> (at < count && *move == count - at - 1))
  _ensures(return == 3 ==> at < count)
  _ensures(return == 4 ==> (count < 64 && *move == count - at))
  _ensures((return == 2 || return == 4) ==> (_specint)at + 1 + (_specint)*move <= 64)
  _ensures((return != 2 && return != 4) ==> *move == 0)
{
  *move = 0U;
  if (enable && reserved) return 0U;
  if (at < count && same_group) {
    if (!same_field) return enable ? 0U : 1U;
    if (enable) return 3U;
    *move = count - at - 1U;
    return 2U;
  }
  if (!enable) return 1U;
  if (count == 64U) return 0U;
  *move = count - at;
  return 4U;
}

/* An existing group may update its own field even at the database limit. Conflicts are reported before the limit. */
static inline uint32_t femu_fs_ttl_admit(bool present, bool same_field, size_t count)
  _ensures(return == (present ? (same_field ? 0 : 1) : count >= 64 ? 2 : 0))
  _ensures((!present && return == 0) ==> count < 64)
{
  if (present) return same_field ? 0U : 1U;
  return count >= 64U ? 2U : 0U;
}

/* The project orders catalogs first. At an equal project the database decides whether to advance, reuse or insert here. */
static inline uint32_t femu_fs_ttl_position(int32_t project, int32_t database)
  _ensures(return == ((project < 0 || (project == 0 && database < 0)) ? 0 : (project == 0 && database == 0) ? 1 : 2))
{
  if (project < 0) return 0U;
  if (project > 0) return 2U;
  if (database < 0) return 0U;
  return database == 0 ? 1U : 2U;
}

/* The sweep budget spans databases. Never discard a successful count or spend the same capacity twice. */
static inline size_t femu_fs_sweep_remaining(bool admin, size_t deleted)
  _ensures(return == (!admin || deleted >= 1024 ? 0 : 1024 - deleted))
  _ensures(return > 0 ==> (_specint)deleted + (_specint)return == 1024)
{
  if (!admin || deleted >= 1024U) return 0U;
  return 1024U - deleted;
}

/* A failed scan cannot publish a partial deletion. A successful empty scan needs no transaction. */
static inline uint32_t femu_fs_sweep_result(bool oom, size_t deleted, size_t matches, _out size_t *next)
  _ensures(return == ((oom || (_specint)deleted + (_specint)matches > 1024) ? 0 : matches == 0 ? 1 : 2))
  _ensures((_specint)*next == (_specint)deleted + (return == 2 ? (_specint)matches : 0))
  _ensures(return != 0 ==> *next <= 1024)
{
  *next = deleted;
  if (oom || deleted > 1024U || matches > 1024U - deleted) return 0U;
  if (!matches) return 1U;
  *next = deleted + matches;
  return 2U;
}

/* PAL group: femu_fs_admin_overlay */

/* Admin sees the newest override immediately. A planning read keeps the last applied value until the build finishes. */
static inline uint32_t femu_fs_field_overlay(bool pending, bool ready, bool enabled, bool previous_enabled, bool previous_field)
  _ensures(return == ((pending || ready) ? (enabled ? 3 : 1) : previous_enabled ? 2 : previous_field ? 1 : 0))
  _ensures(return == 0 ==> (!pending && !ready && !previous_field))
{
  if (pending || ready) return enabled ? 3U : 1U;
  if (previous_enabled) return 2U;
  return previous_field ? 1U : 0U;
}

/* An index wins ties. An older patch is never shown as creating when a more recent one is present. */
static inline uint32_t femu_fs_field_latest(bool index, bool ttl, uint64_t index_time, uint64_t ttl_time)
  _ensures(return == ((index && (!ttl || index_time >= ttl_time)) ? 2 : ttl ? 1 : 0))
  _ensures((return == 1 ==> ttl) && (return == 2 ==> index))
{
  if (index && (!ttl || index_time >= ttl_time)) return 2U;
  return ttl ? 1U : 0U;
}

/* The flexible array stores the entire previous definition. The current and applied runtime values have six fixed slots each. */
static inline size_t femu_fs_field_storage(size_t current, size_t applied, size_t bytes, size_t header, size_t most)
  _ensures((_specint)return == ((current <= 6 && applied <= 6 && (_specint)bytes + (_specint)header <= (_specint)most)
           ? (_specint)bytes + (_specint)header : 0))
  _ensures(return > 0 ==> (current <= 6 && applied <= 6 && return <= most))
{
  if (current > 6U || applied > 6U || header > most || bytes > most - header) return 0U;
  return header + bytes;
}

#endif
