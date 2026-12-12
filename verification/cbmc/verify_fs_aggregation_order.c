#include <assert.h>
#include "../../native/services/femu_fs_aggregation_order.h"

void proof_fs_aggregation_order(bool aggregate, bool nearest, bool limited, uint32_t offset,
                                uint8_t n, uint8_t m, uint8_t first, uint8_t second, size_t orders, size_t start, size_t end) {
  assert(femu_fs_aggregate_cursor_fits(orders, start, end) == ((start > end ? start : end) <= orders));
  assert(femu_fs_path_byte_less(first, second) == ((first == '/' ? -1 : first) < (second == '/' ? -1 : second)));
  bool ordered = !aggregate || nearest || limited || offset != 0U;
  assert(femu_fs_fold_scan_order(aggregate, nearest, limited, offset) != ordered);

  uint8_t a[4], b[4];
  __CPROVER_assume(n <= sizeof(a) && m <= sizeof(b));
  /* Compare from the end, with a component boundary ranked below every payload byte. */
  int expected = n == m ? 0 : n < m ? -1 : 1;
  for (size_t i = n < m ? n : m; i != 0U; i--) {
    int x = a[i - 1U] == '/' ? -1 : a[i - 1U];
    int y = b[i - 1U] == '/' ? -1 : b[i - 1U];
    if (x != y) expected = x < y ? -1 : 1;
  }
  assert(femu_fs_path_order(femu_slice_from_bytes(a, n), femu_slice_from_bytes(b, m)) == expected);
}
