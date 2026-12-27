#include "femu_storage_quota.h"


uint64_t femu_storage_quota_record_size(femu_slice_t record) {
  size_t at = femu_storage_quota_key_find(record.ptr, record.len);
  return at < record.len ? femu_storage_quota_size_value(record.ptr, record.len, at + 8U) : 0U;
}

uint64_t femu_storage_quota_key_size(const femu_cow_btree_t *store, femu_slice_t key) {
  femu_slice_t record;
  return femu_btree_get(store, key, &record) ? femu_storage_quota_record_size(record) : 0U;
}

/* A record's share of the bound: its size when it is a live or noncurrent generation. */
static uint64_t quota_weight(femu_slice_t key, femu_slice_t val) {
  return femu_storage_quota_counted(key.ptr, key.len) ? femu_storage_quota_record_size(val) : 0U;
}

uint64_t femu_storage_quota_stored_bytes(const femu_cow_btree_t *store) {
  /* Live records sort in `[obj/, obj0)`, noncurrent ones in `[ver/, ver0)`; the tree keeps the sums of its nodes in
   * cache slot 1, so a write costs the nodes on its path rather than a scan of the whole store. */
  return femu_btree_weight_sum_slot(store, quota_weight, 1U);
}
