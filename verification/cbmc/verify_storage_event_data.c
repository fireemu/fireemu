#include <assert.h>
#include "femu_storage_event.h"

_Bool nondet_bool(void);
size_t nondet_size(void);

void proof_storage_event_data(void) {
  bool versioned = nondet_bool(), subscribed = nondet_bool();
  uint8_t action = femu_storage_event_previous(versioned, subscribed);
  assert((action != 0U) == (versioned || subscribed));
  assert((action == 1U) == (subscribed && !versioned));
  assert((action == 3U) == versioned);

  size_t length = nondet_size();
  bool declared_empty = nondet_bool();
  bool fill = femu_storage_event_default_disposition(declared_empty, length);
  assert(femu_storage_event_text(declared_empty, length) == !fill);
  if (length != 0U || declared_empty) assert(!fill);
  else assert(fill);
}
