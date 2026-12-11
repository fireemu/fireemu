#ifndef FEMU_FS_CREATE_BYTES_H
#define FEMU_FS_CREATE_BYTES_H

#include "femu_slice.h"

/* States 0 through 3 count sextets modulo four. State 4 expects the second pad, 5
 * completes a padded quantum, and 6 rejects all remaining input. */
static inline uint32_t femu_fs_create_bytes_step(uint32_t state, uint8_t byte)
  _requires(state <= 6)
  _ensures(return <= 6)
  _ensures((state == 6 || byte == 10 || byte == 13) ==> return == state)
  _ensures((byte == 61 && state == 2) ==> return == 4)
  _ensures((byte == 61 && (state == 3 || state == 4)) ==> return == 5)
  _ensures((byte == 61 && (state == 0 || state == 1 || state == 5)) ==> return == 6)
  _ensures((state <= 3 && ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) ||
                         (byte >= 48 && byte <= 57) || byte == 43 || byte == 45 || byte == 47 || byte == 95)) ==>
           return == (state + 1) % 4)
{
  if (state == 6U || byte == 10U || byte == 13U) return state;
  if (byte == 61U) {
    if (state == 2U) return 4U;
    if (state == 3U || state == 4U) return 5U;
    return 6U;
  }
  if (state <= 3U && ((byte >= 65U && byte <= 90U) || (byte >= 97U && byte <= 122U) ||
                     (byte >= 48U && byte <= 57U) || byte == 43U || byte == 45U || byte == 47U || byte == 95U))
    return (state + 1U) % 4U;
  return 6U;
}

#ifndef C2PULSE
static inline bool femu_fs_create_bytes_valid(femu_slice_t text) {
  uint32_t state = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    state = femu_fs_create_bytes_step(state, text.ptr[i]);
    if (state == 6U) return false;
  }
  return state == 0U || state == 2U || state == 3U || state == 5U;
}
#endif

#endif
