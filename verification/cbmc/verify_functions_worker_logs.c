#include <assert.h>

#define FEMU_WORKER_LOG_MAX_LINES 2U
#define FEMU_WORKER_LOG_MAX_BYTES 22U
#include "../../native/functions/femu_functions_worker_logs.c"

void proof_functions_worker_log_retention(void) {
  femu_worker_logs_t logs = {0};
  femu_worker_logs_start(&logs);
  femu_slice_t empty = {0};
  femu_slice_t level = femu_slice_from_bytes((const uint8_t *)"x", 1U);
  for (uint8_t i = 0U; i < 3U; i++) {
    uint8_t message = (uint8_t)('a' + i);
    femu_worker_logs_structured(&logs, level, femu_slice_from_bytes(&message, 1U), empty, empty, 2U);
  }
  assert(logs.count <= FEMU_WORKER_LOG_MAX_LINES && logs.count <= logs.next_cursor);
  assert(logs.bytes <= FEMU_WORKER_LOG_MAX_BYTES);
  for (size_t i = 0U; i < logs.count; i++) {
    const femu_worker_log_record_t *cur = femu_worker_logs_at(&logs, i);
    assert(cur->display.len == 3U && cur->display.ptr[2] >= 'a' && cur->display.ptr[2] <= 'c');
    if (i != 0U) assert(femu_worker_logs_at(&logs, i - 1U)->display.ptr[2] < cur->display.ptr[2]);
  }

  femu_worker_logs_start(&logs);
  assert(logs.runner == 2U && logs.next_cursor == 0U && logs.count == 0U && logs.bytes == 0U);
  femu_worker_logs_destroy(&logs);
}
