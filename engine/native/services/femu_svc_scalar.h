#ifndef FEMU_SVC_SCALAR_H
#define FEMU_SVC_SCALAR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A non-object and an object with the wrong number of effective fields have different REST errors. */
static inline uint32_t femu_svc_value_header(uint32_t kind, size_t fields)
  _ensures(return == (kind != 6 ? 1 : fields == 1 ? 0 : 2))
{
  if (kind != 6U) return 1U;
  return fields == 1U ? 0U : 2U;
}

/* Return 1 for the wrong type, 2 for a plain base64 error or 3 for a path-qualified diagnostic. */
static inline uint32_t femu_svc_bytes_fault(uint32_t kind, bool valid, bool path)
  _ensures(return == (kind != 4 ? 1 : valid ? 0 : path ? 3 : 2))
{
  if (kind != 4U) return 1U;
  if (valid) return 0U;
  return path ? 3U : 2U;
}

/* Parsing precedes range checks. A missing zone has its own error only when a wire path is available. */
static inline uint32_t femu_svc_timestamp_fault(bool parsed, bool in_range, bool path, bool zone_missing)
  _ensures(return == (parsed ? (in_range ? 0 : 1) : path && zone_missing ? 2 : 3))
{
  if (parsed) return in_range ? 0U : 1U;
  return path && zone_missing ? 2U : 3U;
}

/* Report immediately (0), retain the earlier reference (1), or remember the range error (2). */
static inline uint32_t femu_svc_defer_timestamp(bool collecting, bool range, uint32_t reference)
  _ensures(return == (!collecting || !range ? 0 : reference != 0 ? 1 : 2))
{
  if (!collecting || !range) return 0U;
  return reference ? 1U : 2U;
}

/* A long reference suppresses the echo even when the document is missing its final path component. */
static inline uint32_t femu_svc_reference_message(size_t length, uint32_t reason)
  _ensures(return == (length > 8192 ? 0 : reason == 2 ? 2 : 1))
{
  if (length > 8192U) return 0U;
  return reason == 2U ? 2U : 1U;
}

/* A scan for sub-microsecond timestamps and the subsequent deep copy must visit the same descendants. */
static inline uint32_t femu_svc_storage_walk(uint32_t kind)
  _ensures(return == (kind == 4 ? 1 : kind == 9 ? 2 : kind == 11 ? 3 : 0))
{
  if (kind == 4U) return 1U;
  if (kind == 9U) return 2U;
  return kind == 11U ? 3U : 0U;
}

#endif
