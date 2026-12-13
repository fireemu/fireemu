#ifndef FEMU_FS_MANAGED_EXPORT_H
#define FEMU_FS_MANAGED_EXPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Pure PAL kernels for Firestore managed export/import (`databases:exportDocuments`,
 * `databases:importDocuments`), matching Rust `fireemu-core-export` and `managed.rs`. */

#define FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS 100U
#define FEMU_LEVELDB_BLOCK_SIZE 32768U
#define FEMU_LEVELDB_HEADER_SIZE 7U
#define FEMU_LEVELDB_MASK_DELTA 0xa282ead8U

/* Pure PAL kernel: LevelDB masked CRC-32C. */
static inline uint32_t femu_leveldb_mask_crc(uint32_t crc) {
  return ((crc >> 15U) | (crc << 17U)) + FEMU_LEVELDB_MASK_DELTA;
}

/* Pure PAL kernel: validates collectionIds filter count (`FS-LIMIT-COLLECTION-FILTERS-EXPORT-IMPORT`). */
static inline bool femu_fs_managed_collection_limit_ok(size_t count)
  _ensures(return == (count <= FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS)) {
  return count <= FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS;
}

/* Pure PAL kernel: parses `gs://<bucket>[/<prefix>]`, trimming trailing `/` from prefix. */
static inline bool femu_fs_managed_parse_gcs(_array const uint8_t *uri, size_t len, size_t *out_bucket_off,
                                             size_t *out_bucket_len, size_t *out_prefix_off, size_t *out_prefix_len)
  _requires(uri._length == len) {
  *out_bucket_off = 0U;
  *out_bucket_len = 0U;
  *out_prefix_off = 0U;
  *out_prefix_len = 0U;
  if (len <= 5U) return false;
  if (uri[0] != (uint8_t)'g' || uri[1] != (uint8_t)'s' || uri[2] != (uint8_t)':' || uri[3] != (uint8_t)'/' ||
      uri[4] != (uint8_t)'/') {
    return false;
  }
  size_t slash = 5U;
  while (slash < len)
    _invariant(5U <= slash && slash <= len) {
    if (uri[slash] == (uint8_t)'/') break;
    slash++;
  }
  size_t blen = slash - 5U;
  if (blen == 0U) return false;
  *out_bucket_off = 5U;
  *out_bucket_len = blen;
  size_t poff = slash < len ? slash + 1U : len;
  size_t pend = len;
  while (pend > poff)
    _invariant(poff <= pend && pend <= len) {
    if (uri[pend - 1U] != (uint8_t)'/') break;
    pend--;
  }
  *out_prefix_off = slash < len ? poff : 0U;
  *out_prefix_len = pend - poff;
  return true;
}

/* Pure PAL kernel: validates that an output file name from partition metadata stays in its partition directory. */
static inline bool femu_fs_managed_output_name_local(_array const uint8_t *name, size_t len)
  _requires(name._length == len) {
  if (len == 0U) return false;
  if (len == 1U && name[0] == (uint8_t)'.') return false;
  if (len == 2U && name[0] == (uint8_t)'.' && name[1] == (uint8_t)'.') return false;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = name[i];
    if (c == (uint8_t)'/' || c == (uint8_t)'\\' || c < 0x20U || c == 0x7fU) return false;
  }
  return true;
}

#endif
