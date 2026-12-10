#include "femu_storage_quota.h"

#include <string.h>

bool femu_storage_quota_admits(uint64_t limit, uint64_t stored, uint64_t freed, uint64_t size) {
  if (limit == 0U || size <= freed) return true;
  uint64_t kept = stored > freed ? stored - freed : 0U;
  uint64_t after = size > UINT64_MAX - kept ? UINT64_MAX : kept + size;
  return after <= limit;
}

uint64_t femu_storage_quota_record_size(femu_slice_t record) {
  static const char k_key[] = "\"size\":\"";
  const size_t key_len = sizeof(k_key) - 1U;
  for (size_t i = 0U; i + key_len <= record.len; i++) {
    if (memcmp(record.ptr + i, k_key, key_len) != 0) continue;
    uint64_t value = 0U;
    size_t at = i + key_len;
    size_t first = at;
    for (; at < record.len && record.ptr[at] >= '0' && record.ptr[at] <= '9'; at++) {
      uint64_t digit = (uint64_t)(record.ptr[at] - '0');
      if (value > (UINT64_MAX - digit) / 10U) return 0U;
      value = value * 10U + digit;
    }
    return at > first && at < record.len && record.ptr[at] == '"' ? value : 0U;
  }
  return 0U;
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
