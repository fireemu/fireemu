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
  logs->head = (logs->head + 1U) % FEMU_WORKER_LOG_MAX_LINES;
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
  logs->runner = prior + (prior != UINT64_MAX);
}

const femu_worker_log_record_t *femu_worker_logs_at(const femu_worker_logs_t *logs, size_t index) {
  return &logs->records[(logs->head + index) % FEMU_WORKER_LOG_MAX_LINES];
}

static femu_slice_t append_metadata(char *storage, size_t *used, femu_slice_t text) {
  if (text.ptr == NULL) return text;
  char *dest = storage + *used;
  if (text.len != 0U) memcpy(dest, text.ptr, text.len);
  *used += text.len;
  return femu_slice_from_bytes((const uint8_t *)dest, text.len);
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
  femu_worker_log_record_t next = {.storage = storage, .accounted_bytes = accounted, .truncated = truncated};
  next.display = append_metadata(storage, &used, display);
  next.invocation = append_metadata(storage, &used, invocation);
  next.function = append_metadata(storage, &used, function);
  while (logs->count == FEMU_WORKER_LOG_MAX_LINES || logs->bytes + accounted > FEMU_WORKER_LOG_MAX_BYTES) {
    remove_first(logs);
  }
  logs->records[(logs->head + logs->count) % FEMU_WORKER_LOG_MAX_LINES] = next;
  logs->bytes += accounted;
  logs->count++;
  logs->next_cursor++;
}

femu_slice_t femu_worker_logs_structured(femu_worker_logs_t *logs, femu_slice_t level, femu_slice_t message,
                                femu_slice_t function, femu_slice_t invocation, size_t fields_bytes) {
  size_t display_len = level.len + 1U + message.len + (invocation.ptr != NULL ? invocation.len + 1U : 0U);
  size_t accounted = display_len + level.len + message.len + function.len + invocation.len;
  if (fields_bytes > WORKER_LOG_ENTRY_BYTES || accounted > WORKER_LOG_ENTRY_BYTES - fields_bytes) {
    femu_slice_t marker = femu_slice_from_cstr(k_entry_cut);
    retain(logs, marker, (femu_slice_t){0}, (femu_slice_t){0}, marker.len * 2U + 9U, true);
    return marker;
  }
  char *line = malloc(display_len);
  if (line == NULL) return (femu_slice_t){0};
  size_t used = 0U;
  (void)append_metadata(line, &used, level);
  line[used++] = ' ';
  if (invocation.ptr != NULL) {
    (void)append_metadata(line, &used, invocation);
    line[used++] = ' ';
  }
  (void)append_metadata(line, &used, message);
  retain(logs, femu_slice_from_bytes((const uint8_t *)line, display_len), function, invocation, accounted + fields_bytes, false);
  free(line);
  return (femu_slice_t){0};
}

/* An ill-formed UTF-8 sequence consumes its valid prefix, as from_utf8_lossy does. */
static size_t bad_utf8_prefix(const uint8_t *bytes, size_t len) {
  uint8_t lead = bytes[0];
  if (lead < 0xC2U || lead > 0xF4U || len < 2U) return 1U;
  uint8_t min = lead == 0xE0U ? 0xA0U : lead == 0xF0U ? 0x90U : 0x80U;
  uint8_t max = lead == 0xEDU ? 0x9FU : lead == 0xF4U ? 0x8FU : 0xBFU;
  if (bytes[1] < min || bytes[1] > max || lead < 0xE0U || len < 3U) return 1U;
  if (bytes[2] < 0x80U || bytes[2] > 0xBFU || lead < 0xF0U || len < 4U) return 2U;
  return 3U;
}

static void finish_stderr(femu_worker_logs_t *logs) {
  const size_t keep = WORKER_STDERR_BYTES - (sizeof(k_stderr_cut) - 1U);
  size_t len = logs->stderr_len;
  bool truncated = logs->stderr_truncated;
  const uint8_t *raw = (const uint8_t *)logs->stderr_line;
  if (!truncated && len != 0U && raw[len - 1U] == '\r') len--;

  size_t capacity = len * 3U < keep ? len * 3U : keep;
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
    pos += step != 0U ? step : bad_utf8_prefix(raw + pos, len - pos);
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
  size_t room = keep - logs->stderr_len;
  size_t copy = len < room ? len : room;
  if (copy != 0U && logs->stderr_len + copy > logs->stderr_cap) {
    size_t capacity = logs->stderr_cap ? logs->stderr_cap : 256U;
    while (capacity < logs->stderr_len + copy) capacity *= 2U;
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
    const char *newline = memchr(bytes, '\n', len);
    size_t part = newline != NULL ? (size_t)(newline - bytes) : len;
    append_stderr(logs, bytes, part);
    if (newline == NULL) return;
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
