#include "femu_fn_core_rules.h"
#include "femu_fn_core_bytes.h"
#include "femu_fn_core_dispatch.h"
#include "femu_functions_worker_logs.h"

#include <stdlib.h>
#include <string.h>

#define WORKER_LOG_ENTRY_BYTES (1024U * 1024U)
#define WORKER_STDERR_BYTES (256U * 1024U)

static const char k_stderr_cut[] = "...[truncated]";
static const char k_entry_cut[] = "[runner log truncated: byte limit]";

static void remove_first(femu_worker_logs_t *logs) {
  femu_worker_log_record_t *record = &logs->records[logs->head];
  logs->bytes -= record->accounted_bytes;
  free(record->storage);
  logs->head = (size_t)femu_fn_ring_at(logs->head, 1U, FEMU_WORKER_LOG_MAX_LINES);
  logs->count--;
}

void femu_worker_logs_destroy(femu_worker_logs_t *logs) {
  while (logs->count != 0U) remove_first(logs);
  free(logs->records);
  free(logs->stderr_line);
  *logs = (femu_worker_logs_t){0};
}

void femu_worker_logs_start(femu_worker_logs_t *logs) {
  uint64_t prior = logs->runner;
  femu_worker_logs_destroy(logs);
  logs->runner = femu_fn_total_up(prior);
}

const femu_worker_log_record_t *femu_worker_logs_at(const femu_worker_logs_t *logs, size_t index) {
  return &logs->records[femu_fn_ring_at(logs->head, index, FEMU_WORKER_LOG_MAX_LINES)];
}

static void retain(femu_worker_logs_t *logs, femu_slice_t display, femu_slice_t function,
                   femu_slice_t invocation, size_t accounted, bool truncated) {
  if (logs->records == NULL) {
    logs->records = calloc(FEMU_WORKER_LOG_MAX_LINES, sizeof(*logs->records));
    if (logs->records == NULL) return;
  }
  char *storage = malloc(display.len + invocation.len + function.len + 1U);
  if (storage == NULL) return;
  size_t used = 0U;
  uint8_t *base = (uint8_t *)storage;
  femu_worker_log_record_t next = {.storage = storage, .accounted_bytes = accounted, .truncated = truncated,
                                   .display = display, .invocation = invocation, .function = function};
  if (display.ptr != NULL) {
    next.display.ptr = base;
    used = append_metadata(base, used, display.ptr, display.len);
  }
  if (invocation.ptr != NULL) {
    next.invocation.ptr = base + used;
    used = append_metadata(base, used, invocation.ptr, invocation.len);
  }
  if (function.ptr != NULL) {
    next.function.ptr = base + used;
    (void)append_metadata(base, used, function.ptr, function.len);
  }
  while (logs->count == FEMU_WORKER_LOG_MAX_LINES || logs->bytes + accounted > FEMU_WORKER_LOG_MAX_BYTES) {
    remove_first(logs);
  }
  logs->records[femu_fn_ring_at(logs->head, logs->count, FEMU_WORKER_LOG_MAX_LINES)] = next;
  logs->bytes += accounted;
  logs->count++;
  logs->next_cursor++;
}

femu_slice_t femu_worker_logs_structured(femu_worker_logs_t *logs, femu_slice_t level, femu_slice_t message,
                                femu_slice_t function, femu_slice_t invocation, size_t fields_bytes) {
  size_t display_len = 0U;
  size_t accounted = femu_fn_worker_log_layout(level.len, message.len, invocation.ptr != NULL, invocation.len,
                                               function.len, fields_bytes, WORKER_LOG_ENTRY_BYTES, &display_len);
  if (accounted == 0U) {
    femu_slice_t marker = femu_slice_from_cstr(k_entry_cut);
    retain(logs, marker, (femu_slice_t){0}, (femu_slice_t){0}, marker.len * 2U + 9U, true);
    return marker;
  }
  char *line = malloc(display_len);
  if (line == NULL) return (femu_slice_t){0};
  size_t used = 0U;
  if (level.ptr != NULL) used = append_metadata((uint8_t *)line, used, level.ptr, level.len);
  line[used++] = ' ';
  if (invocation.ptr != NULL) {
    used = append_metadata((uint8_t *)line, used, invocation.ptr, invocation.len);
    line[used++] = ' ';
  }
  if (message.ptr != NULL) (void)append_metadata((uint8_t *)line, used, message.ptr, message.len);
  retain(logs, femu_slice_from_bytes((const uint8_t *)line, display_len), function, invocation, accounted, false);
  free(line);
  return (femu_slice_t){0};
}

static void finish_stderr(femu_worker_logs_t *logs) {
  const size_t keep = WORKER_STDERR_BYTES - (sizeof(k_stderr_cut) - 1U);
  size_t len = 0U;
  bool truncated = logs->stderr_truncated;
  const uint8_t *raw = (const uint8_t *)logs->stderr_line;
  bool ends_with_cr = logs->stderr_len != 0U && raw[logs->stderr_len - 1U] == '\r';
  size_t capacity = femu_fn_worker_repair_room(logs->stderr_len, truncated, ends_with_cr, keep, &len);
  char *line = malloc(capacity + sizeof(k_stderr_cut));
  if (line == NULL) return;
  size_t used = 0U;
  for (size_t pos = 0U; pos < len;) {
    size_t step = femu_utf8_step(raw, len, pos);
    size_t written = step != 0U ? step : 3U;
    if (written > keep - used) {
      truncated = true;
      break;
    }
    memcpy(line + used, step != 0U ? (const char *)raw + pos : "\xef\xbf\xbd", written);
    used += written;
    pos += step != 0U ? step : femu_fn_bad_utf8_prefix(raw + pos, len - pos);
  }
  if (truncated) {
    memcpy(line + used, k_stderr_cut, sizeof(k_stderr_cut) - 1U);
    used += sizeof(k_stderr_cut) - 1U;
  }
  retain(logs, femu_slice_from_bytes((const uint8_t *)line, used), (femu_slice_t){0},
         (femu_slice_t){0}, used * 2U + 6U, truncated);
  free(line);
}

static void append_stderr(femu_worker_logs_t *logs, const char *bytes, size_t len) {
  const size_t keep = WORKER_STDERR_BYTES - (sizeof(k_stderr_cut) - 1U);
  if (logs->stderr_truncated || len == 0U) return;
  size_t copy = femu_fn_text_room(logs->stderr_len, len, keep + 1U);
  if (copy != 0U && logs->stderr_len + copy > logs->stderr_cap) {
    size_t capacity = femu_fn_grown_cap(logs->stderr_cap, logs->stderr_len + copy, 256U, WORKER_STDERR_BYTES);
    char *storage = realloc(logs->stderr_line, capacity);
    if (storage == NULL) {
      logs->stderr_truncated = true;
      return;
    }
    logs->stderr_line = storage;
    logs->stderr_cap = capacity;
  }
  if (copy != 0U) memcpy(logs->stderr_line + logs->stderr_len, bytes, copy);
  logs->stderr_len += copy;
  logs->stderr_truncated = copy != len;
}

void femu_worker_logs_stderr(femu_worker_logs_t *logs, const char *bytes, size_t len) {
  while (len != 0U) {
    size_t part = femu_fn_find_byte((const uint8_t *)bytes, 0U, len, '\n');
    append_stderr(logs, bytes, part);
    if (part == len) return;
    finish_stderr(logs);
    logs->stderr_len = 0U;
    logs->stderr_truncated = false;
    bytes += part + 1U;
    len -= part + 1U;
  }
}

void femu_worker_logs_stderr_eof(femu_worker_logs_t *logs) {
  if (logs->stderr_len != 0U || logs->stderr_truncated) finish_stderr(logs);
  logs->stderr_len = 0U;
  logs->stderr_truncated = false;
}
