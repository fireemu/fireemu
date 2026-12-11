#ifndef FEMU_FS_CREATE_COLLECTION_PATH_H
#define FEMU_FS_CREATE_COLLECTION_PATH_H

#include "femu_slice.h"

static inline bool femu_fs_create_collection_slash_eligible(bool collection, bool slash, uint64_t raw_len)
  _ensures(return ==> collection && slash && raw_len <= 8192)
  _ensures(collection && slash && raw_len <= 8192 ==> return)
{
  return collection && slash && raw_len <= 8192U;
}

/* The relative path begins after the first raw "/documents/". The reference reports a
 * collection-specific diagnostic only when the sole segment containing an encoded slash
 * is the last one, it denotes a collection, and its original spelling fits 8192 bytes. */
static inline bool femu_fs_create_collection_slash(femu_slice_t relative, size_t *last_start) {
  size_t start = 0U;
  bool collection = true;
  bool slash = false;
  for (size_t i = 0U; i < relative.len; i++) {
    if (relative.ptr[i] == '/') {
      if (slash) return false;
      start = i + 1U;
      collection = !collection;
    } else if (relative.ptr[i] == '%' && relative.len - i >= 3U && relative.ptr[i + 1U] == '2' &&
               (relative.ptr[i + 2U] == 'F' || relative.ptr[i + 2U] == 'f')) {
      slash = true;
    }
  }
  if (!femu_fs_create_collection_slash_eligible(collection, slash, (uint64_t)(relative.len - start))) return false;
  *last_start = start;
  return true;
}

#endif
