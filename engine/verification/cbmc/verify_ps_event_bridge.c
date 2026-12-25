#include <assert.h>
#include "../../native/pubsub/femu_ps_event_bridge.h"

void proof_ps_event_bridge(bool enabled, bool local, bool subscribed, uint32_t name, uint32_t type, uint32_t topic) {
  assert(femu_ps_event_metadata(name, type, topic) == (uint64_t)name + type + topic + sizeof("topics/") - 1U);
  bool staged = femu_ps_stage_events(enabled, local, subscribed);
  if (!enabled || !local || !subscribed) assert(!staged);
  else assert(staged);
}
