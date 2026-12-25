#ifndef FEMU_UI_DISPATCH_H
#define FEMU_UI_DISPATCH_H

#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

/* The log stream and alerts check the verb before runtime availability. Other actions check availability first. */
static inline uint16_t femu_ui_functions_status(bool logs, bool alerts, bool get, bool post, bool runtime)
  _requires(!(get && post))
  _ensures(return == ((logs ? !get : alerts && !post) ? 405 : (!runtime ? 404 : (!logs && !post ? 405 : 200))))
{
  if (logs && !get) return 405U;
  if (!logs && alerts && !post) return 405U;
  if (!runtime) return 404U;
  if (!logs && !post) return 405U;
  return 200U;
}

/* A collection can be listed. An individual resource can also be replaced or deleted, but snapshots cannot be patched. */
static inline bool femu_ui_resource_method(bool collection, bool snapshot, bool get, bool put, bool del, bool patch)
  _requires(!(get && put) && !(del && patch))
  _ensures(return == (get || (!collection && (put || del || (!snapshot && patch)))))
{
  if (collection) return get;
  if (get || put || del) return true;
  return !snapshot && patch;
}

static inline bool femu_ui_resource_action(bool topics, bool subscriptions, bool post, bool publish, bool pull,
                                            bool acknowledge, bool modify_deadline, bool seek)
  _requires(!(topics && subscriptions))
  _ensures(return == (post && ((topics && publish) || (subscriptions && (pull || acknowledge || modify_deadline || seek)))))
{
  if (!post) return false;
  if (topics) return publish;
  if (!subscriptions) return false;
  return pull || acknowledge || modify_deadline || seek;
}

/* A nested listing is a GET on a topic without an action suffix. */
static inline bool femu_ui_nested_listing(bool topics, bool action, bool get, bool subscriptions, bool snapshots)
  _requires(!(subscriptions && snapshots))
  _ensures(return == (topics && !action && get && (subscriptions || snapshots)))
{
  if (!topics || action || !get) return false;
  return subscriptions || snapshots;
}

static inline uint64_t femu_ui_appcheck_size(uint64_t path, uint64_t capacity)
  _requires(capacity >= 13)
  _ensures((return == 0) == (path > capacity - 13))
  _ensures(return != 0 ==> (return == path + 13 && return <= capacity))
{
  if (path > capacity - 13U) return 0U;
  return path + 13U;
}

#endif
