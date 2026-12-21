#ifndef FEMU_SCOPE_STAGE_H
#define FEMU_SCOPE_STAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Auth has its own store. Removing the session destroys it with the registry row.
 * The other stores are shared, so replace only the selected project's keys. */
enum { SCOPE_SKIP, SCOPE_RESET_AUTH, SCOPE_RESTORE_AUTH, SCOPE_CLEAR_SHARED, SCOPE_RESTORE_SHARED };
static inline uint32_t femu_scope_stage(uint32_t tree, uint32_t change, bool live)
  _requires(tree < 3 && change < 3)
  _ensures(return == (!live ? 0 : tree == 0 ? (change == 2 ? 0 : change == 1 ? 2 : 1) : (change == 1 ? 4 : 3)))
  _ensures((return == 2 || return == 4) == (live && change == 1))
  _ensures(return == 0 || live)
{
  if (!live) return 0U;
  if (tree != 0U) return change == 1U ? 4U : 3U;
  if (change == 2U) return 0U;
  return change == 1U ? 2U : 1U;
}

/* A failed batch discards every prepared fork. Slots without a live view must never be touched. */
enum { SCOPE_UNTOUCHED, SCOPE_DISCARD, SCOPE_ADOPT };
static inline uint32_t femu_scope_publish(bool prepared, bool batch_ok)
  _ensures(return == (!prepared ? 0 : batch_ok ? 2 : 1))
  _ensures((return == 2) == (prepared && batch_ok))
{
  if (!prepared) return 0U;
  return batch_ok ? 2U : 1U;
}

/* Only storage copies an isolated set of attachments. A fork of Auth drops live provider settings. */
enum { SCOPE_EMPTY, SCOPE_FORK_AUTH, SCOPE_COPY_STORAGE, SCOPE_FORK_DOCUMENTS };
static inline uint32_t femu_scope_capture(uint32_t tree, bool live)
  _requires(tree < 3)
  _ensures(return == (!live ? 0 : tree == 0 ? 1 : tree == 1 ? 2 : 3))
  _ensures((return == 2) == (live && tree == 1))
{
  if (!live) return 0U;
  if (tree == 0U) return 1U;
  return tree == 1U ? 2U : 3U;
}

/* An absent Pub/Sub snapshot imposes no listener requirement. */
enum { SCOPE_NO_PUBSUB, SCOPE_CLOSED_PUBSUB, SCOPE_PREPARE_PUBSUB };
static inline uint32_t femu_scope_listener(bool captured, bool open)
  _ensures(return == (!captured ? 0 : open ? 2 : 1))
{
  if (!captured) return 0U;
  return open ? 2U : 1U;
}

/* A daemon checkpoint omits named storage. Restoring it carries over both kinds of shared data. */
static inline bool femu_scope_carry(size_t sessions, bool live, uint32_t tree)
  _ensures(return == (sessions >= 2 && live && tree != 0))
{
  if (sessions < 2U || !live) return false;
  return tree != 0U;
}

/* A partial exclusion scan cannot be installed as the daemon's complete storage view. */
static inline bool femu_scope_storage_view(bool failed, size_t visited, size_t entries, uint64_t live_version, _out uint64_t *version)
  _ensures(return == (!failed && visited == entries))
  _ensures(*version == (return ? live_version : 0))
{
  if (failed || visited != entries) {
    *version = 0ULL;
    return false;
  }
  *version = live_version;
  return true;
}

#endif
