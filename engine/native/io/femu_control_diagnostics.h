#ifndef FEMU_CONTROL_DIAGNOSTICS_H
#define FEMU_CONTROL_DIAGNOSTICS_H

#include "femu_slice.h"
#include "femu_bytes_decide.h"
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
/* The slices below are glue: the byte comparisons are the proved femu_bytes_prefix, femu_bytes_eq and
 * femu_bytes_suffix. */
static inline bool femu_control_clock_action(femu_slice_t action) {
  return femu_bytes_prefix(action.ptr, action.len, (const uint8_t *)"/clock:", 7U, 0U);
}

/* All registered sessions use the same Functions timer queue. */
static inline bool femu_control_runtime_due(bool has_runtime, femu_slice_t method, femu_slice_t action) {
  return has_runtime && femu_bytes_eq(method.ptr, method.len, (const uint8_t *)"POST", 4U) &&
         femu_bytes_eq(action.ptr, action.len, (const uint8_t *)"/clock:runDue", 13U);
}

static inline bool femu_control_diagnostic_ends_with(femu_slice_t path, const char *suffix, size_t len) {
  return len > 0U && femu_bytes_suffix(path.ptr, path.len, (const uint8_t *)suffix, len, 0U);
}

static inline bool femu_control_function_diagnostic(femu_slice_t path) {
  return femu_bytes_prefix(path.ptr, path.len, (const uint8_t *)"/v1/sessions/", 13U, 0U) &&
         (femu_control_diagnostic_ends_with(path, "/functions/history", 18U) ||
          femu_control_diagnostic_ends_with(path, "/functions/logs", 15U) ||
          femu_control_diagnostic_ends_with(path, "/diagnostics/bundle", 19U));
}
#endif

#endif
