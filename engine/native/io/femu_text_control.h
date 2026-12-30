#ifndef FEMU_TEXT_CONTROL_H
#define FEMU_TEXT_CONTROL_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

/* 1 list, 2 create, 3 load, 4 get, 5 delete, 6 lifecycle. */
static inline uint8_t text_control_route(uint8_t verb, bool root, bool load, bool item, bool action)
  _ensures(return == (root ? (verb == 1 ? 1 : (verb == 3 ? 2 : 0)) :
    (load ? (verb == 3 ? 3 : 0) : (!item ? 0 : (action ? (verb == 3 ? 6 : 0) :
    (verb == 1 ? 4 : (verb == 5 ? 5 : 0)))))))
{
  if (root) return verb == 1U ? 1U : (verb == 3U ? 2U : 0U);
  if (load) return verb == 3U ? 3U : 0U;
  if (!item) return 0U;
  if (action) return verb == 3U ? 6U : 0U;
  return verb == 1U ? 4U : (verb == 5U ? 5U : 0U);
}

static inline bool text_build_allowed(bool failed, bool creating, bool fail, bool repair)
  _ensures(return == (fail ? !failed : (repair ? failed : creating)))
{
  if (fail) return !failed;
  if (repair) return failed;
  return creating;
}

static inline uint64_t text_build_progress(uint64_t done, uint64_t total, uint64_t batch)
  _requires(done <= total)
  _ensures(done <= return && return <= total)
  _ensures(return == (batch >= total - done ? total : done + batch))
{
  if (batch >= total - done) return total;
  return done + batch;
}

static inline bool text_short_reply(uint8_t route)
  _ensures(return == (route == 2 || route == 3 || route == 5))
{
  return route == 2U || route == 3U || route == 5U;
}

static inline uint8_t text_entry_change(uint8_t route, bool target)
  _ensures(return == (!target ? 0 : (route == 5 ? 1 : (route == 6 ? 2 : 0))))
{
  if (!target) return 0U;
  if (route == 5U) return 1U;
  if (route == 6U) return 2U;
  return 0U;
}

static inline bool text_target(bool item, bool id, bool has_project, bool project, bool has_database, bool database)
  _ensures(return == (item && id && (!has_project || project) && (!has_database || database)))
{
  return item && id && (!has_project || project) && (!has_database || database);
}

/* What a session's reset does to an entry: 0 keep, 1 drop, 2 put the file's definition back with a new build. */
static inline uint8_t text_reset_change(bool owned, bool file, bool changed)
  _ensures(return == (!owned ? 0 : (!file ? 1 : (changed ? 2 : 0))))
{
  if (!owned) return 0U;
  if (!file) return 1U;
  return changed ? 2U : 0U;
}

/* Which side of a restore an entry comes from. An index file read again since the capture wins over the captured one. */
static inline bool text_restore_live(bool owned, bool file, bool same_files)
  _ensures(return == (!owned || (file && !same_files)))
{
  return !owned || (file && !same_files);
}

static inline bool text_restore_saved(bool owned, bool file, bool same_files)
  _ensures(return == (owned && (!file || same_files)))
{
  return owned && (!file || same_files);
}

/* Build generations only grow: a restore never lets a later build take a number that was used. */
static inline uint64_t text_generation_floor(uint64_t live, uint64_t saved)
  _ensures(return >= live && return >= saved && (return == live || return == saved))
{
  return live >= saved ? live : saved;
}

/* A reload replaces only what the same index file defined. */
static inline bool text_reload_keep(bool file, bool same_database, bool generated_id)
  _ensures(return == !(file && same_database && generated_id))
{
  return !(file && same_database && generated_id);
}

static inline bool text_file_admitted(bool taken, uint64_t held, uint64_t limit)
  _ensures(return == (!taken && held < limit))
{
  return !taken && held < limit;
}

/* Why a prepared reload is not published: 0 none, 1 out of memory, 2 an entry was skipped, which only exact production
 * behavior refuses. */
static inline uint8_t text_reload_refusal(bool prepared, bool skipped, bool exact)
  _ensures(return == (!prepared ? 1 : (skipped && exact ? 2 : 0)))
{
  if (!prepared) return 1U;
  return skipped && exact ? 2U : 0U;
}

/* The first entry a request added is index zero of the request. */
static inline size_t text_request_index(size_t at, size_t before)
  _requires(before <= at)
  _ensures(return == at - before)
{
  return at - before;
}
#endif
