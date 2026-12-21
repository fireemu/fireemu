#ifndef FEMU_FS_ADMIN_ROUTES_H
#define FEMU_FS_ADMIN_ROUTES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_admin_routes */

/* An action begins only at a colon in the last path segment. Return the position after the rightmost slash or colon, or zero. */
static inline size_t femu_fs_admin_separator(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len && (return == 0 || path[return - 1] == 47 || path[return - 1] == 58))
  _ensures(_forall(size_t j, (return <= j && j < len) ==> (path[j] != 47 && path[j] != 58)))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= path._length)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> (path[j] != 47 && path[j] != 58)))
    _decreases(i)
  {
    if (path[i - 1U] == '/' || path[i - 1U] == ':') return i;
    i--;
  }
  return 0U;
}

/* Distinguish an empty suffix from an unknown suffix. Only the former permits ordinary resource methods. */
static inline uint32_t femu_fs_admin_action(bool empty, bool infrastructure, bool bulk, bool exporting, bool importing, bool cancel)
  _ensures(return == (empty ? 0 : infrastructure ? 1 : bulk ? 2 : exporting ? 3 : importing ? 4 : cancel ? 5 : 6))
{
  if (empty) return 0U;
  if (infrastructure) return 1U;
  if (bulk) return 2U;
  if (exporting) return 3U;
  if (importing) return 4U;
  return cancel ? 5U : 6U;
}

/* A zero result leaves the path for the data plane. The remaining cases are infrastructure, locations, databases, operations, enterprise features, fields and indexes. */
static inline uint32_t femu_fs_admin_route(size_t count, uint32_t action, bool db, bool location, bool schedule, bool backup,
                                          bool operation, bool enterprise, bool groups, bool fields, bool indexes)
  _ensures(return == (((db && count == 2 && action == 1) || (db && count >= 4 && schedule) || (location && count >= 4 && backup)) ? 1 :
    (location && (count == 2 || count == 3) && action == 0) ? 2 :
    (db && (((count == 2 || count == 3) && action == 0) || (count == 3 && action >= 2 && action <= 4))) ? 3 :
    (db && operation && (((count == 4 || count == 5) && action == 0) || (count == 5 && action == 5))) ? 4 :
    (db && enterprise && (count == 4 || count == 5) && action == 0) ? 5 :
    (db && groups && (count == 6 || count == 7) && action == 0) ? (fields ? 6 : indexes ? 7 : 0) : 0))
  _ensures((return == 2 || return == 3) ==> (count == 2 || count == 3))
  _ensures((return == 4 || return == 5) ==> (count == 4 || count == 5))
  _ensures((return == 6 || return == 7) ==> (count == 6 || count == 7))
{
  if (db && count == 2U && action == 1U) return 1U;
  if (count >= 4U && ((db && schedule) || (location && backup))) return 1U;
  if (action == 0U && (count == 2U || count == 3U)) {
    if (location) return 2U;
    return db ? 3U : 0U;
  }
  if (!db) return 0U;
  if (count == 3U && action >= 2U && action <= 4U) return 3U;
  if (count == 5U && action == 5U && operation) return 4U;
  if (action != 0U) return 0U;
  if (count == 4U || count == 5U) {
    if (operation) return 4U;
    return enterprise ? 5U : 0U;
  }
  if (!groups || (count != 6U && count != 7U)) return 0U;
  if (fields) return 6U;
  return indexes ? 7U : 0U;
}

/* PAL group: femu_fs_admin_http */

/* JSON parsing has already run. Unsupported infrastructure is reported before the owner check. */
static inline uint32_t femu_fs_admin_access(uint32_t route, bool owner)
  _ensures(return == (route == 1 ? 1 : owner ? 0 : route == 6 ? 2 : 3))
{
  if (route == 1U) return 1U;
  if (owner) return 0U;
  return route == 6U ? 2U : 3U;
}

/* List and create use the collection. Database methods require an id and batch actions require POST. */
static inline uint32_t femu_fs_admin_database_method(size_t count, uint32_t action, bool get, bool post, bool patch, bool remove)
  _ensures(return == (count == 2 && action == 0 ? (get ? 1 : post ? 2 : 0) :
                     count == 3 && action == 0 ? (get ? 3 : patch ? 4 : remove ? 5 : 0) :
                     count == 3 && post && action >= 2 && action <= 4 ? action + 4 : 0))
  _ensures(return >= 3 ==> count == 3)
{
  if (count == 2U && !action) {
    if (get) return 1U;
    return post ? 2U : 0U;
  }
  if (count != 3U) return 0U;
  if (!action) {
    if (get) return 3U;
    if (patch) return 4U;
    return remove ? 5U : 0U;
  }
  if (post && action >= 2U && action <= 4U) return action + 4U;
  return 0U;
}

/* An invalid, absent or zero page size shows every location. */
static inline uint32_t femu_fs_admin_location_count(uint32_t total, bool parsed, uint64_t size)
  _ensures((_specint)return == (parsed && size > 0 && (_specint)size < (_specint)total ? (_specint)size : (_specint)total))
  _ensures(return <= total)
{
  if (!parsed || !size || size >= total) return total;
  return (uint32_t)size;
}

/* The data port serves the unknown-method 404 as text. JSON error bodies retain their media type. */
static inline bool femu_fs_admin_text_reply(uint16_t status, size_t len, uint8_t first)
  _ensures(return == (status == 404 && len > 0 && first != 123))
{
  return status == 404U && len > 0U && first != '{';
}

#endif
