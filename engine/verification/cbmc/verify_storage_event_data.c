#include <assert.h>
#include "femu_storage_event.h"
#include "femu_storage_copy_empty.h"
#include "femu_storage_upload_type.h"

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
  /* Event data retains the type of each newly stored generation, including a zero-length type. */
  assert(!femu_storage_default_content_type(length == 0U, length));
  assert(femu_storage_default_content_type(declared_empty, length) == fill);
  bool gcs = nondet_bool(), text = nondet_bool();
  bool stored = nondet_bool();
  bool provide_default = !femu_storage_event_text(declared_empty, length) && femu_storage_public_firebase(stored, gcs);
  assert(provide_default == !(stored || gcs || declared_empty || length != 0U));
  size_t patched_length = text ? length : 0U;
  bool marker = femu_storage_empty_header(false, gcs, text, patched_length);
  assert(femu_storage_event_text(marker, patched_length) == (text && (gcs || length != 0U)));
  bool upload_marker = femu_storage_empty_header(false, true, text, patched_length);
  assert(femu_storage_event_text(upload_marker, patched_length) == text);
  assert(femu_storage_event_default_disposition(upload_marker, patched_length) == !text);
  if (length != 0U || declared_empty) assert(!fill);
  else assert(fill);
}
