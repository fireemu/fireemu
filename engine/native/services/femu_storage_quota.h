#ifndef FEMU_STORAGE_QUOTA_H
#define FEMU_STORAGE_QUOTA_H

/* `storage.maxStoredBytes` (reference core-storage `store.rs` `check_stored_bytes` 1765-1787, `retained_blob_bytes`):
 * a local bound on the object data the Storage store retains, live and noncurrent generations of every bucket
 * together. The total is not kept beside the store: it is read from the store itself each time it is needed, so a
 * write that fails half-way (out of memory, a refused event) cannot leave it wrong, and a restore or a reset needs no
 * bookkeeping. The B-tree caches the sums of its nodes (femu_btree_weight_sum), so reading it costs the nodes written
 * since the last read. */

#include <stdbool.h>
#include <stdint.h>

#include "femu_cow_btree.h"
#include "femu_slice.h"
#include "femu_storage_quota_scan.h"

/* The message and the JSON API reason of the refusal (`StorageError::StoredBytesLimit`, adapter `core_err`). */
#define FEMU_STORAGE_QUOTA_MESSAGE "storage.maxStoredBytes limit exceeded"
#define FEMU_STORAGE_QUOTA_REASON "storageCapacityExceeded"

/* Whether a write of `size` bytes that frees `freed` (the object it replaces, when that one is not kept as a
 * noncurrent generation) may go ahead in a store holding `stored` bytes under `limit` (`0`: no bound). A write that
 * does not grow the total always may, even while the store is over the bound (after a restore or a lowered bound). */
/* femu_storage_quota_admits is in femu_storage_quota_scan.h, with its contract. */

/* The `size` a stored object record names (its first `"size":"<digits>"` member; every member before it is a
 * string), `0` when it names none. */
uint64_t femu_storage_quota_record_size(femu_slice_t record);

/* The size of the record at `key` of `store`, `0` when there is none. */
uint64_t femu_storage_quota_key_size(const femu_cow_btree_t *store, femu_slice_t key);

/* The object data `store` retains: the sizes of its live (`obj/`) and noncurrent (`ver/`) records, summed
 * (saturating). */
uint64_t femu_storage_quota_stored_bytes(const femu_cow_btree_t *store);

#endif
