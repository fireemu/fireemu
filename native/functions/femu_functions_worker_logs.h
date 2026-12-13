#ifndef FEMU_FUNCTIONS_WORKER_LOGS_H
#define FEMU_FUNCTIONS_WORKER_LOGS_H

#include "femu_slice.h"

#ifndef FEMU_WORKER_LOG_MAX_LINES
#define FEMU_WORKER_LOG_MAX_LINES 1000U
#endif
#ifndef FEMU_WORKER_LOG_MAX_BYTES
#define FEMU_WORKER_LOG_MAX_BYTES (8U * 1024U * 1024U)
#endif

typedef struct {
  char *storage;
  femu_slice_t display, invocation, function;
  size_t accounted_bytes;
  bool truncated;
} femu_worker_log_record_t;

typedef struct {
  uint64_t runner, next_cursor;
  size_t head, count, bytes;
  femu_worker_log_record_t *records;
  char *stderr_line;
  size_t stderr_len, stderr_cap;
  bool stderr_truncated;
} femu_worker_logs_t;

/* A zero-initialized log has no runner. A spawned runner owns an independent log and cursor. */
void femu_worker_logs_start(femu_worker_logs_t *logs);
void femu_worker_logs_destroy(femu_worker_logs_t *logs);
/* Return the replacement message for oversized entries, even if retention fails. */
femu_slice_t femu_worker_logs_structured(femu_worker_logs_t *logs, femu_slice_t level, femu_slice_t message,
                                femu_slice_t function, femu_slice_t invocation, size_t fields_bytes);
void femu_worker_logs_stderr(femu_worker_logs_t *logs, const char *bytes, size_t len);
void femu_worker_logs_stderr_eof(femu_worker_logs_t *logs);
const femu_worker_log_record_t *femu_worker_logs_at(const femu_worker_logs_t *logs, size_t index);

#endif
