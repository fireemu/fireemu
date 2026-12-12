#include <assert.h>
#include "../../native/io/femu_restore_reply.h"

size_t nondet_size(void);

void proof_restore_reply(void) {
  uint8_t source[FEMU_BTREE_MAX_SNAP_NAME_LEN];
  size_t length = nondet_size(), i = nondet_size();
  __CPROVER_assume(i < length && length <= sizeof(source));
  uint8_t expected = source[i];
  femu_restore_name_t saved = femu_restore_save_name(femu_slice_from_bytes(source, length));
  memset(source, 0, sizeof(source));
  assert(saved.length == (int)length);
  assert((uint8_t)saved.bytes[i] == expected);
}
