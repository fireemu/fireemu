#include "femu_storage_quota.h"


uint64_t femu_storage_quota_record_size(femu_slice_t record) {
  size_t at = femu_storage_quota_key_find(record.ptr, record.len);
  return at < record.len ? femu_storage_quota_size_value(record.ptr, record.len, at + 8U) : 0U;
}

uint64_t femu_storage_quota_key_size(const femu_cow_btree_t *store, femu_slice_t key) {
  femu_slice_t record;
  return femu_btree_get(store, key, &record) ? femu_storage_quota_record_size(record) : 0U;
}

static bool quota_sum_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)key;
  uint64_t *sum = (uint64_t *)ctx;
  uint64_t size = femu_storage_quota_record_size(val);
  *sum = size > UINT64_MAX - *sum ? UINT64_MAX : *sum + size;
  return true;
}

uint64_t femu_storage_quota_stored_bytes(const femu_cow_btree_t *store) {
  /* Live records sort in `[obj/, obj0)`, noncurrent ones in `[ver/, ver0)` (`'0'` follows `'/'`). */
  static const char *const k_ranges[2][2] = {{"obj/", "obj0"}, {"ver/", "ver0"}};
  uint64_t sum = 0U;
  for (size_t r = 0U; r < 2U; r++) {
    (void)femu_btree_range_scan(store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr(k_ranges[r][0])},
                                (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(k_ranges[r][1])}, false,
                                0U, 0U, quota_sum_cb, &sum);
  }
  return sum;
}
