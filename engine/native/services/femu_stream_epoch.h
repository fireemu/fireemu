#ifndef FEMU_STREAM_EPOCH_H
#define FEMU_STREAM_EPOCH_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* A replacement must replay even when the restored version equals the delivered one. */
static inline bool femu_listen_skip_refresh(bool webchannel, bool replaced, uint64_t seen, uint64_t current)
  _ensures(return == (webchannel && !replaced && seen == current))
{
  return webchannel && !replaced && seen == current;
}

static inline bool femu_tx_replaced(bool occupied, uint64_t owner, uint64_t replaced)
  _ensures(return == (occupied && owner == replaced))
{
  return occupied && owner == replaced;
}

/* Only native gRPC Listen streams held by an authenticated end user (not owner or anonymous)
 * are subject to the one-hour lifetime and `POST /v1/firestore/listen:expire`. */
static inline bool femu_listen_is_end_user_grpc(bool webchannel, bool auth_present, bool admin_bypass)
  _ensures(return == (!webchannel && auth_present && !admin_bypass))
{
  return !webchannel && auth_present && !admin_bypass;
}

#endif
