#ifndef FEMU_RESTORE_REPLY_H
#define FEMU_RESTORE_REPLY_H

#include "femu_cow_btree.h"
#include <string.h>

typedef struct {
  char bytes[FEMU_BTREE_MAX_SNAP_NAME_LEN];
  int length;
} femu_restore_name_t;

/* A matching checkpoint guarantees that the validated name fits its fixed slot. */
static inline femu_restore_name_t femu_restore_save_name(femu_slice_t name) {
  femu_restore_name_t saved = {.length = (int)name.len};
  memcpy(saved.bytes, name.ptr, name.len);
  return saved;
}

#endif
