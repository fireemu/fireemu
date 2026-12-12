#include <assert.h>
#include "femu_fn_message_data.h"

void proof_fn_message_data(bool missing, bool is_null, bool supplied) {
  bool encode = femu_fn_use_json(missing, is_null, supplied);
  assert(encode == ((missing && supplied) || (is_null && supplied)));
}
