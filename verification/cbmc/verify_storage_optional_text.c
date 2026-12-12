#include <assert.h>
#include "femu_storage_optional_text.h"

void proof_storage_optional_text(bool previous, bool supplied, bool text, bool replace, bool gcs_patch, bool upload, size_t length) {
  bool present = femu_storage_optional_text(previous, supplied, text, replace, gcs_patch || upload, length);
  if (!supplied) assert(present == (replace ? false : previous));
  else if (!text) assert(!present);
  else if (length == 0U) assert(present == (replace || gcs_patch || upload));
  else assert(present);
}
