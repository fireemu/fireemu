#include <assert.h>
#include "femu_fn_message_data.h"

void proof_fn_message_data(bool missing, bool is_null, bool supplied, uint64_t length, uint64_t padding) {
  bool encode = femu_fn_use_json(missing, is_null, supplied);
  assert(encode == ((missing && supplied) || (is_null && supplied)));
  assert(femu_fn_data_length(length, padding) == ((length & 3U) == 0U && padding < 3U));
  assert(!femu_fn_order_key(supplied, length) == (!supplied || length > 1024U));
}
