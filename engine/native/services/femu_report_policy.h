#ifndef FEMU_REPORT_POLICY_H
#define FEMU_REPORT_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* CEL's composite kinds occupy 6 through 16. A list (19) or a map (21, 22) known in part is reported as a list or a map.
 * The last label covers fragments and unknown kinds. */
static inline uint32_t femu_report_composite(uint32_t kind)
  _ensures(return == (kind >= 6 && kind <= 16 ? kind - 6 : kind == 19 ? 5 : kind == 21 || kind == 22 ? 7 : 11))
  _ensures(return <= 11)
{
  if (kind == 19U) return 5U;
  if (kind == 21U || kind == 22U) return 7U;
  if (kind < 6U || kind > 16U) return 11U;
  return kind - 6U;
}

/* Compare offsets in source order and trace sequence numbers in reverse order. */
static inline int femu_report_order(uint64_t a, uint64_t b, bool newest)
  _ensures(return == (a == b ? 0 : (a < b) == newest ? 1 : -1))
{
  if (a == b) return 0;
  if (a < b) return newest ? 1 : -1;
  return newest ? -1 : 1;
}

/* A request trace uses only observations from this serial and their per-request counts. */
static inline bool femu_report_value(bool trace, uint64_t last, uint64_t serial, uint64_t total, uint64_t request, _out uint64_t *count)
  _ensures(return == (!trace || last == serial))
  _ensures(*count == (trace ? request : total))
{
  *count = trace ? request : total;
  return !trace || last == serial;
}

static inline bool femu_report_trace_allowed(uint32_t error, bool tracing, bool coverage)
  _ensures(return == (error == 0 && tracing && coverage))
{
  if (error != 0U) return false;
  return tracing && coverage;
}

/* Slot 100 means the trace must be discarded without advancing either sequence. */
static inline uint32_t femu_report_trace_slot(bool path_oom, bool body_oom, uint64_t len, uint64_t sequence)
  _ensures(return <= 100)
  _ensures((return == 100) == (path_oom || body_oom || (_specint)len > 1048576))
  _ensures(return < 100 ==> (_specint)return == (_specint)sequence % 100)
{
  if (path_oom || body_oom || len > 1048576U) return 100U;
  return (uint32_t)(sequence % 100ULL);
}

/* A span can only consume source to the right of the cursor, without moving backwards. */
static inline bool femu_report_html_span(size_t cursor, size_t start, size_t end, size_t len, _out size_t *gap)
  _ensures(return == (cursor <= start && start <= end && end <= len))
  _ensures(*gap == (return ? start - cursor : 0))
  _ensures(return ==> cursor + *gap <= len)
{
  *gap = 0U;
  if (start < cursor || end > len || start > end) return false;
  *gap = start - cursor;
  return true;
}

/* Default Firestore and Storage, followed by named databases and buckets. */
static inline size_t femu_report_slots(size_t databases, size_t buckets)
  _ensures(return == (databases <= 4096 && buckets <= 64 ? 2 + databases + buckets : 0))
  _ensures(return <= 4162)
{
  if (databases > 4096U || buckets > 64U) return 0U;
  return 2U + databases + buckets;
}

/* Missing and null fields retain their defaults, including a missing uid. */
enum { REPORT_FIELD_DEFAULT, REPORT_FIELD_STRING, REPORT_FIELD_REJECT };
static inline uint32_t femu_report_field_action(uint32_t kind, bool present)
  _ensures(return == (!present || kind == 0 ? 0 : kind == 4 ? 1 : 2))
{
  if (!present || kind == 0U) return 0U;
  return kind == 4U ? 1U : 2U;
}

/* Accept project reports and explicit database reports only. */
static inline uint16_t femu_report_coverage_action(bool matches, bool get, bool project, size_t segments, bool database)
  _ensures(return == (!matches ? 0 : get && project && (segments == 4 || (segments == 6 && database)) ? 200 : 400))
{
  if (!matches) return 0U;
  if (!get || !project) return 400U;
  if (segments == 4U || (segments == 6U && database)) return 200U;
  return 400U;
}

/* Shared file rules belong to the server project for diagnostics. */
static inline bool femu_report_project(bool shared, bool server_project, bool own_database)
  _ensures(return == (!shared || (server_project && own_database)))
{
  return !shared || (server_project && own_database);
}

/* Never expose a disabled account or treat an Auth read failure as a missing account. */
static inline uint16_t femu_report_replay_user(bool loaded, bool found, bool disabled)
  _ensures(return == (!loaded ? 500 : !found || disabled ? 404 : 200))
{
  if (!loaded) return 500U;
  return found && !disabled ? 200U : 404U;
}

/* A permission denial is a valid replay result. */
static inline uint16_t femu_report_replay_status(uint32_t error)
  _ensures(return == (error == 0 || error == 7 ? 200 : error == 2 ? 400 : 500))
{
  if (error == 0U || error == 7U) return 200U;
  return error == 2U ? 400U : 500U;
}

/* Session lookup takes precedence over the method check. */
static inline uint16_t femu_report_control_status(bool is_default, bool registered, bool method_ok)
  _ensures(return == (!is_default ? (registered ? 400 : 404) : method_ok ? 200 : 400))
{
  if (!is_default) return registered ? 400U : 404U;
  return method_ok ? 200U : 400U;
}

/* The caller resets observations only on a matching generation and interval. */
static inline bool femu_report_clear(uint64_t generation, uint64_t interval, uint64_t expected_generation, uint64_t expected_interval, _out uint64_t *next)
  _ensures(return == (generation == expected_generation && interval == expected_interval && interval < 18446744073709551615ULL))
  _ensures((_specint)*next == (_specint)interval + (return ? 1 : 0))
{
  if (generation != expected_generation || interval != expected_interval || interval == UINT64_MAX) {
    *next = interval;
    return false;
  }
  *next = interval + 1ULL;
  return true;
}

#endif
