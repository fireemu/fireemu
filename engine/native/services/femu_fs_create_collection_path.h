#ifndef FEMU_FS_CREATE_COLLECTION_PATH_H
#define FEMU_FS_CREATE_COLLECTION_PATH_H

#include "femu_slice.h"
#include "femu_svc_ascii.h"
#include "femu_fs_create_scan.h"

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
  while (start < relative.len) {
    size_t at = femu_fs_collection_boundary(relative.ptr, start, relative.len);
    if (at == relative.len) return false;
    if (relative.ptr[at] == '/') {
      start = at + 1U;
      collection = !collection;
      continue;
    }
    bool last = femu_svc_find(relative.ptr, at, relative.len, '/') == relative.len;
    if (!femu_fs_create_collection_slash_eligible(collection, last, (uint64_t)(relative.len - start))) return false;
    *last_start = start;
    return true;
  }
  return false;
}

#endif
