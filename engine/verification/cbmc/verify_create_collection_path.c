/* Compare the production collection path classifier with the segment-based REST rule. */
#include <assert.h>
#include "../../native/services/femu_fs_create_collection_path.h"

uint8_t nondet_byte(void);
uint64_t nondet_u64(void);
bool nondet_bool(void);
size_t nondet_size_t(void);

void proof_create_collection_path(void) {
  uint64_t raw_len = nondet_u64();
  bool is_collection = nondet_bool(), has_slash = nondet_bool();
  bool eligible = femu_fs_create_collection_slash_eligible(is_collection, has_slash, raw_len);
  assert(eligible == (is_collection && has_slash && raw_len < UINT64_C(8193)));
  uint8_t raw[11];
  for (size_t i = 0U; i < sizeof(raw); ++i) raw[i] = nondet_byte();
  size_t n = nondet_size_t();
  __CPROVER_assume(n <= sizeof(raw));
  size_t separators = 0U, last = 0U;
  for (size_t i = 0U; i < n; ++i) {
    if (raw[i] == '/') { ++separators; last = i + 1U; }
  }
  bool before = false, inside = false;
  for (size_t i = 2U; i < n; ++i) {
    if (raw[i - 2U] == '%' && raw[i - 1U] == '2' && (raw[i] == 'f' || raw[i] == 'F')) {
      if (i < last) before = true;
      else inside = true;
    }
  }
  bool expected = separators % 2U == 0U && !before && inside;
  size_t offset = 0U;
  bool result = femu_fs_create_collection_slash(femu_slice_from_bytes(raw, n), &offset);
  assert(result == expected);
  if (result) assert(offset == last && offset < n);
#ifdef FEMU_FS_CREATE_SLASH_REACH
  if (result && separators == 2U && last > 2U) assert(false);
#endif
}
