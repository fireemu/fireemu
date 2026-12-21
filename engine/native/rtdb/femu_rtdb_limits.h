#ifndef FEMU_RTDB_LIMITS_H
#define FEMU_RTDB_LIMITS_H

/* Size and depth limits of written data (fireemu-core-database/src/limits.rs).
 *
 * Production documents: data nests at most 32 levels, a path is at most 768 bytes (UTF-8, separators included, as
 * the SDKs and the official emulator count it), and a string value is at most 10 MiB. The reference writes with
 * these limits in both profiles (`WRITE_LIMITS = Limits::PRODUCTION`, adapter-database/src/rest.rs:161); tests may
 * pick smaller ones. A parsed path is held in a fixed buffer, so the path limit may not exceed
 * FEMU_RTDB_MAX_PATH_BYTES (femu_rtdb_limits_valid). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_error.h"

#define FEMU_RTDB_MAX_DEPTH 32U
#define FEMU_RTDB_MAX_PATH_BYTES 768U
#define FEMU_RTDB_MAX_STRING_BYTES (10U * 1024U * 1024U)

typedef struct {
  /* The maximum number of keys from the root to the deepest written value. */
  uint32_t max_depth;
  /* The maximum UTF-8 length of a path: its keys joined by `/`. */
  uint32_t max_path_bytes;
  /* The maximum UTF-8 length of one string value. */
  uint64_t max_string_bytes;
} femu_rtdb_limits_t;

/* The limits production documents (`Limits::PRODUCTION`, also `Limits::default()`). */
static inline femu_rtdb_limits_t femu_rtdb_limits_production(void)
  _ensures(return.max_depth == 32 && return.max_path_bytes == 768 && return.max_string_bytes == 10485760)
{
  femu_rtdb_limits_t limits;
  limits.max_depth = FEMU_RTDB_MAX_DEPTH;
  limits.max_path_bytes = FEMU_RTDB_MAX_PATH_BYTES;
  limits.max_string_bytes = FEMU_RTDB_MAX_STRING_BYTES;
  return limits;
}

/* Whether `value` stays within `limit` (every limit is inclusive: `value > limit` is refused). */
static inline bool femu_rtdb_within_limit(uint64_t value, uint64_t limit)
  _ensures(return == (value <= limit))
{
  return value <= limit;
}

static inline bool femu_rtdb_limits_valid(const femu_rtdb_limits_t *limits) {
  return limits != NULL && femu_rtdb_within_limit(limits->max_path_bytes, FEMU_RTDB_MAX_PATH_BYTES);
}

/* `check_path_bytes` (path.rs:142): a path of `bytes` bytes longer than the limit is refused. */
static inline femu_rtdb_err_t femu_rtdb_check_path_bytes(size_t bytes, const femu_rtdb_limits_t *limits)
  _ensures(return == (bytes <= limits->max_path_bytes ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_LONG))
{
  return femu_rtdb_within_limit((uint64_t)bytes, limits->max_path_bytes) ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_LONG;
}

/* The depth check of a write (node.rs:224, request.rs:152): deeper than the limit is refused. */
static inline femu_rtdb_err_t femu_rtdb_check_depth(size_t depth, const femu_rtdb_limits_t *limits)
  _ensures(return == (depth <= limits->max_depth ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_DEEP))
{
  return femu_rtdb_within_limit((uint64_t)depth, limits->max_depth) ? FEMU_RTDB_OK : FEMU_RTDB_ERR_PATH_TOO_DEEP;
}

/* The string check of a write (node.rs:232): a longer string value is refused. */
static inline femu_rtdb_err_t femu_rtdb_check_string_bytes(size_t bytes, const femu_rtdb_limits_t *limits)
  _ensures(return == ((_specint)bytes <= (_specint)limits->max_string_bytes ? FEMU_RTDB_OK : FEMU_RTDB_ERR_STRING_TOO_LONG))
{
  return femu_rtdb_within_limit((uint64_t)bytes, limits->max_string_bytes) ? FEMU_RTDB_OK
                                                                            : FEMU_RTDB_ERR_STRING_TOO_LONG;
}

#endif
