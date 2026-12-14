#ifndef FEMU_CONTROL_DIAGNOSTICS_H
#define FEMU_CONTROL_DIAGNOSTICS_H

#include "femu_slice.h"
#include <string.h>

/* The raw suffix includes its slash. No percent decoding or method splitting precedes this comparison. */
static inline size_t femu_control_suffix_offset(size_t path_len, size_t suffix_len)
  _ensures(return <= path_len)
  _ensures(suffix_len <= path_len ==> return + suffix_len == path_len)
  _ensures(suffix_len > path_len ==> return == path_len)
{
  return suffix_len <= path_len ? path_len - suffix_len : path_len;
}

static inline uint32_t femu_control_function_action(bool is_default, bool has_runtime)
  _ensures((return == 400) == (!is_default))
  _ensures((return == 404) == (is_default && !has_runtime))
  _ensures((return == 0) == (is_default && has_runtime))
{
  if (!is_default) return 400U;
  return has_runtime ? 0U : 404U;
}

/* The parser has already checked the operation and action names. */
static inline bool femu_fault_action_allowed(bool delivery, bool invocation, bool write,
                                             bool duplicate, bool runner, bool conflict)
  _ensures(return == ((delivery == duplicate) && (!runner || invocation) && (!conflict || write)))
{
  if (duplicate != delivery) return false;
  if (runner && !invocation) return false;
  return !conflict || write;
}

static inline bool femu_fault_occurrence(bool scoped, uint64_t nth, uint64_t global, uint64_t local)
  _ensures(return == (nth == 0 || (scoped && nth == local) || (!scoped && nth == global)))
{
  if (nth == 0U) return true;
  return scoped ? nth == local : nth == global;
}

static inline bool femu_resources_quiet(size_t leaks, size_t stale, size_t truncated)
  _ensures(return == (leaks == 0 && stale == 0 && truncated == 0))
{
  return leaks == 0U && stale == 0U && truncated == 0U;
}

#ifndef C2PULSE
static inline bool femu_control_clock_action(femu_slice_t action) {
  static const char prefix[] = "/clock:";
  return action.len >= sizeof(prefix) - 1U && memcmp(action.ptr, prefix, sizeof(prefix) - 1U) == 0;
}

/* All registered sessions use the same Functions timer queue. */
static inline bool femu_control_runtime_due(bool has_runtime, femu_slice_t method, femu_slice_t action) {
  return has_runtime && femu_slice_eq(method, femu_slice_from_cstr("POST")) &&
         femu_slice_eq(action, femu_slice_from_cstr("/clock:runDue"));
}

static inline bool femu_control_diagnostic_ends_with(femu_slice_t path, const char *suffix, size_t len) {
  size_t offset = femu_control_suffix_offset(path.len, len);
  return offset < path.len && memcmp(path.ptr + offset, suffix, len) == 0;
}

static inline bool femu_control_function_diagnostic(femu_slice_t path) {
  static const char prefix[] = "/v1/sessions/";
  static const char history[] = "/functions/history";
  static const char logs[] = "/functions/logs";
  return path.len >= sizeof(prefix) - 1U && memcmp(path.ptr, prefix, sizeof(prefix) - 1U) == 0 &&
         (femu_control_diagnostic_ends_with(path, history, sizeof(history) - 1U) ||
          femu_control_diagnostic_ends_with(path, logs, sizeof(logs) - 1U));
}
#endif

#endif
