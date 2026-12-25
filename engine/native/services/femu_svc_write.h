#ifndef FEMU_SVC_WRITE_H
#define FEMU_SVC_WRITE_H

#include "femu_svc_status.h"

/* A malformed oneof has priority over lifetime and update time checks on every route. */
static inline femu_svc_err_t femu_svc_precondition(femu_fs_precond_t pc, bool exists, femu_timestamp_t current)
  _ensures(return == (pc.has_exists && pc.has_update_time ? FEMU_SVC_ERR_INVALID_ARGUMENT :
                      pc.has_exists && pc.exists && !exists ? FEMU_SVC_ERR_NOT_FOUND :
                      pc.has_exists && !pc.exists && exists ? FEMU_SVC_ERR_ALREADY_EXISTS :
                      pc.has_update_time && (!exists || current.seconds != pc.update_time.seconds ||
                                             current.nanos != pc.update_time.nanos) ? FEMU_SVC_ERR_FAILED_PRECONDITION : FEMU_SVC_OK))
{
  if (pc.has_exists && pc.has_update_time) return FEMU_SVC_ERR_INVALID_ARGUMENT;
  if (pc.has_exists) {
    if (pc.exists && !exists) return FEMU_SVC_ERR_NOT_FOUND;
    if (!pc.exists && exists) return FEMU_SVC_ERR_ALREADY_EXISTS;
  }
  if (pc.has_update_time && (!exists || current.seconds != pc.update_time.seconds ||
                             current.nanos != pc.update_time.nanos)) return FEMU_SVC_ERR_FAILED_PRECONDITION;
  return FEMU_SVC_OK;
}

/* An explicit time or existence condition overrides the current document when selecting the CEL method. */
static inline uint32_t femu_svc_update_method(femu_fs_precond_t pc, bool exists)
  _ensures(return == (pc.has_update_time || (pc.has_exists ? pc.exists : exists) ? 3 : 2))
{
  if (pc.has_update_time) return 3U;
  return (pc.has_exists ? pc.exists : exists) ? 3U : 2U;
}

/* A present mask edits the stored map or an empty map. Even a zero-length mask suppresses wholesale replacement. */
static inline uint32_t femu_svc_merge_base(bool masked, bool exists)
  _ensures(return == (!masked ? 0 : exists ? 1 : 2))
{
  if (!masked) return 0U;
  return exists ? 1U : 2U;
}

/* Index accounting may return a refusal while also reporting an allocation failure. The latter takes priority. */
static inline femu_svc_err_t femu_svc_index_status(bool oom, bool refused)
  _ensures(return == (oom ? FEMU_SVC_ERR_OOM : refused ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_OK))
{
  if (oom) return FEMU_SVC_ERR_OOM;
  return refused ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_OK;
}

/* Get and create only reveal whether the document exists after rules and, for create, the lock check succeed. */
static inline femu_svc_err_t femu_svc_presence_status(femu_svc_err_t previous, bool exists, bool creating)
  _ensures(return == (previous != FEMU_SVC_OK ? previous : creating && exists ? FEMU_SVC_ERR_ALREADY_EXISTS :
                      !creating && !exists ? FEMU_SVC_ERR_NOT_FOUND : FEMU_SVC_OK))
{
  if (previous != FEMU_SVC_OK) return previous;
  if (creating && exists) return FEMU_SVC_ERR_ALREADY_EXISTS;
  if (!creating && !exists) return FEMU_SVC_ERR_NOT_FOUND;
  return FEMU_SVC_OK;
}

/* Refuse a failed delete condition before pricing. A successful miss only advances the commit clock. */
static inline uint32_t femu_svc_delete_phase(femu_svc_err_t condition, bool rest, bool exists)
  _ensures(return == (condition != FEMU_SVC_OK ? (rest ? 1 : 0) : exists ? 3 : 2))
  _ensures(return >= 2 ==> condition == FEMU_SVC_OK)
{
  if (condition != FEMU_SVC_OK) return rest ? 1U : 0U;
  return exists ? 3U : 2U;
}

/* No mutation is published until the trigger, the live-budget test and timeline preparation have all succeeded. */
static inline femu_svc_err_t femu_svc_publication_status(bool accepted, bool fits, bool prepared)
  _ensures(return == (!accepted || !fits ? FEMU_SVC_ERR_RESOURCE_EXHAUSTED :
                      !prepared ? FEMU_SVC_ERR_OOM : FEMU_SVC_OK))
  _ensures((return == FEMU_SVC_OK) == (accepted && fits && prepared))
{
  if (!accepted || !fits) return FEMU_SVC_ERR_RESOURCE_EXHAUSTED;
  return prepared ? FEMU_SVC_OK : FEMU_SVC_ERR_OOM;
}

#endif
