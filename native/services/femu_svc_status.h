#ifndef FEMU_SVC_STATUS_H
#define FEMU_SVC_STATUS_H

#include "femu_order_key.h"

typedef enum {
  FEMU_SVC_OK = 0,
  FEMU_SVC_ERR_OOM,
  FEMU_SVC_ERR_INVALID_ARGUMENT,
  FEMU_SVC_ERR_NOT_FOUND,
  FEMU_SVC_ERR_ALREADY_EXISTS,
  FEMU_SVC_ERR_FAILED_PRECONDITION,
  FEMU_SVC_ERR_ABORTED,
  FEMU_SVC_ERR_PERMISSION_DENIED,
  FEMU_SVC_ERR_UNAUTHENTICATED,
  FEMU_SVC_ERR_RESOURCE_EXHAUSTED,
  FEMU_SVC_ERR_UNIMPLEMENTED,
  /* ABORTED: the write touches a document an active read-write transaction holds a lock on. */
  FEMU_SVC_ERR_CONTENTION,
  /* ABORTED: the transaction was aborted to break a lock cycle with an older transaction. */
  FEMU_SVC_ERR_DEADLOCK
} femu_svc_err_t;

typedef struct {
  bool has_exists;
  bool exists;
  bool has_update_time;
  femu_timestamp_t update_time;
} femu_fs_precond_t;

#endif
