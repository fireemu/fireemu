#ifndef FEMU_SVC_STAGE_H
#define FEMU_SVC_STAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "femu_cow_btree.h"
#include "pal.h"

/* Declared databases retain their entry on deletion. An undeclared nonfinal entry is replaced with the last entry. */
static inline uint32_t femu_svc_forget_rules(size_t count, size_t index, bool declared, _out size_t *next)
  _ensures(return == (index >= count || declared ? 0 : index == count - 1 ? 1 : 2))
  _ensures(*next == (return == 0 ? count : count - 1))
  _ensures(return > 0 ==> index <= *next && *next < count)
  _ensures(return == 2 ==> index < *next)
{
  *next = count;
  if (index >= count || declared) return 0U;
  *next = count - 1U;
  return index == count - 1U ? 1U : 2U;
}

/* Checkpoint creation releases the timeline and staged Storage tree in reverse order if token capture fails. */
static inline bool femu_svc_capture_ready(bool timeline, bool storage, bool tokens, _out uint32_t *release)
  _ensures(return == (timeline && storage && tokens))
  _ensures(*release == (!timeline ? 0 : !storage ? 1 : !tokens ? 2 : 0))
  _ensures(*release > 0 ==> timeline && !return)
  _ensures(*release == 2 ==> storage)
{
  *release = 0U;
  if (!timeline) return false;
  if (!storage) {
    *release = 1U;
    return false;
  }
  if (!tokens) {
    *release = 2U;
    return false;
  }
  return true;
}

/* A missing Storage checkpoint is the only staging failure reported as a missing snapshot. Other failures report OOM. */
static inline femu_store_err_t femu_svc_restore_status(bool auth, bool storage, bool named, bool timeline, _out uint32_t *release)
  _ensures(return == (!auth ? FEMU_STORE_ERR_OOM : !storage ? FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND :
                      !named || !timeline ? FEMU_STORE_ERR_OOM : FEMU_STORE_OK))
  _ensures(*release == (!auth ? 0 : !storage ? 1 : !named || !timeline ? 2 : 0))
  _ensures((return == FEMU_STORE_OK) == (auth && storage && named && timeline))
  _ensures(*release > 0 ==> auth && return != FEMU_STORE_OK)
  _ensures(*release == 2 ==> storage)
{
  *release = 0U;
  if (!auth) return FEMU_STORE_ERR_OOM;
  if (!storage) {
    *release = 1U;
    return FEMU_STORE_ERR_SNAPSHOT_NOT_FOUND;
  }
  if (!named || !timeline) {
    *release = 2U;
    return FEMU_STORE_ERR_OOM;
  }
  return FEMU_STORE_OK;
}

/* Reset removes checkpoints from each store independently. A name may exist in only one of the two trees. */
static inline uint32_t femu_svc_reset_targets(bool auth, bool storage)
  _ensures(return == (auth ? 1 : 0) + (storage ? 2 : 0))
  _ensures(return < 4 && (return % 2 == 1) == auth && (return >= 2) == storage)
{
  if (auth) return storage ? 3U : 1U;
  return storage ? 2U : 0U;
}

#endif
