#ifndef FEMU_FS_RESPONSE_POLICY_H
#define FEMU_FS_RESPONSE_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A negative snprintf result or a truncated header must never become a byte count. */
static inline bool femu_fs_header_fits(int32_t written, uint32_t capacity)
  _ensures(return == (written >= 0 && (_specint)written < (_specint)capacity))
{
  if (written < 0) return false;
  return (uint32_t)written < capacity;
}

/* Count an error string and its surrounding bytes including the final NUL. Zero signals overflow for nonempty framing. */
static inline uint64_t femu_fs_response_span(uint64_t payload, uint64_t framing, uint64_t limit)
  _ensures(return <= limit)
  _ensures((_specint)return == ((_specint)payload + (_specint)framing <= (_specint)limit ?
                                 (_specint)payload + (_specint)framing : 0))
{
  if (framing > limit || payload > limit - framing) return 0U;
  return payload + framing;
}

/* Recorded request detail precedes map and strict decode diagnostics. A missing service always uses the generic text. */
static inline uint32_t femu_fs_error_detail(bool service, bool recorded, bool invalid, bool map, bool decode, bool strict)
  _ensures(return == (!service ? 0 : recorded ? 1 : !invalid ? 0 : map ? 2 : decode && strict ? 3 : 0))
{
  if (!service) return 0U;
  if (recorded) return 1U;
  if (!invalid) return 0U;
  if (map) return 2U;
  return decode && strict ? 3U : 0U;
}

static inline bool femu_fs_use_name_error(bool service, bool name, bool message, bool decode)
  _ensures(return == (service && name && (!message || decode)))
{
  return service && name && (!message || decode);
}

/* The service enum numbers are pinned by static assertions at the call site. */
static inline uint16_t femu_fs_request_error_http(uint32_t error)
  _ensures(return == (error == 2 || error == 5 ? 400 :
                      error == 3 ? 404 : error == 4 || error == 6 || error == 11 || error == 12 ? 409 :
                      error == 7 ? 403 : error == 8 ? 401 : error == 9 ? 429 : error == 10 ? 501 : 500))
{
  if (error == 2U || error == 5U) return 400U;
  if (error == 3U) return 404U;
  if (error == 4U || error == 6U || error == 11U || error == 12U) return 409U;
  if (error == 7U) return 403U;
  if (error == 8U) return 401U;
  if (error == 9U) return 429U;
  if (error == 10U) return 501U;
  return 500U;
}

/* Evaluation failure, allow, deny silently, or deny with a log entry. */
static inline uint32_t femu_fs_storage_result(bool evaluated, bool allowed, bool log_active)
  _ensures(return == (!evaluated ? 0 : allowed ? 1 : log_active ? 3 : 2))
{
  if (!evaluated) return 0U;
  if (allowed) return 1U;
  return log_active ? 3U : 2U;
}

/* Preserve the Firestore-specific array and count diagnostics. Invalid entries are reported as missing content there. */
static inline uint32_t femu_fs_rules_file_issue(bool array, size_t count, bool object)
  _ensures(return == (!array ? 1 : count != 1 ? 2 : !object ? 3 : 0))
  _ensures(return == 0 ==> (array && count == 1 && object))
{
  if (!array) return 1U;
  if (count != 1U) return 2U;
  return object ? 0U : 3U;
}

/* Only exhaustion of the named database ruleset table has a 429 response. */
static inline uint16_t femu_fs_rules_load_outcome(bool loaded, bool oom, bool named)
  _ensures(return == (oom && named ? 429 : loaded ? 200 : 400))
{
  if (oom && named) return 429U;
  return loaded ? 200U : 400U;
}

#endif
