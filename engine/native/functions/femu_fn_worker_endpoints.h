#ifndef FEMU_FN_WORKER_ENDPOINTS_H
#define FEMU_FN_WORKER_ENDPOINTS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline uint16_t femu_fn_worker_storage_port(bool storage_disabled, uint16_t dedicated_port, uint16_t shared_port)
  _ensures(storage_disabled ==> return == 0U)
  _ensures(!storage_disabled ==> return == (dedicated_port != 0U ? dedicated_port : shared_port))
{
  if (storage_disabled) return 0U;
  return dedicated_port != 0U ? dedicated_port : shared_port;
}

static inline bool femu_fn_worker_names_pubsub(uint16_t port)
  _ensures(return == (port != 0U))
{
  return port != 0U;
}

static inline bool femu_fn_worker_blocking_jwt(bool production, bool strict, bool python)
  _ensures(return == (production || strict || python))
{
  return production || strict || python;
}

#endif
