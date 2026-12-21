#ifndef FEMU_FS_REST_MASK_H
#define FEMU_FS_REST_MASK_H

#include "femu_slice.h"

/* REST document masks have an exclusive decoded path bound. Stored field names have an inclusive bound. */
static inline bool femu_fs_rest_mask_length_allowed(size_t decoded_bytes)
  _ensures(return == (decoded_bytes < 1500))
{
  return decoded_bytes < 1500U;
}

/* Unicode C0, DEL and C1 controls in UTF-8. Pass zero as the next byte at the end of the input. */
static inline bool femu_fs_field_control_byte(uint8_t first, uint8_t next)
  _ensures(return == (first < 32 || first == 127 || (first == 194 && 128 <= next && next <= 159)))
{
  return first < 32U || first == 127U || (first == 194U && next >= 128U && next <= 159U);
}

#endif
