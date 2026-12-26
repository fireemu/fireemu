#ifndef FEMU_RTDB_RULES_STATE_SCAN_H
#define FEMU_RTDB_RULES_STATE_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The last reference releases both source and compiled observations. */
static inline bool femu_rtdb_rules_release(size_t *owners)
  _requires(*owners > 0)
  _ensures(*owners == _old(*owners) - 1 && return == (_old(*owners) == 1))
{
  *owners = *owners - 1U;
  return *owners == 0U;
}

/* Slot limits already account for the element size. Zero signals that the next allocation cannot fit. */
static inline size_t femu_rtdb_rules_grow(size_t current, size_t initial, size_t limit)
  _requires(initial > 0)
  _ensures((return == 0) == (current == 0 ? initial > limit : 2 * (_specint)current > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (current == 0 ? (_specint)initial : 2 * (_specint)current)))
{
  if (current == 0U) return initial <= limit ? initial : 0U;
  if (current > limit / 2U) return 0U;
  return current + current;
}

/* One trailing NUL for namespaces and diagnostic text, including empty text. */
static inline size_t femu_rtdb_rules_terminated(size_t used, size_t added, size_t limit)
  _ensures((return == 0) == ((_specint)used + (_specint)added >= limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)used + (_specint)added + 1))
{
  if (used >= limit || added >= limit - used) return 0U;
  return used + added + 1U;
}

/* The reserved members are token, provider and uid. Coverage levels likewise reserve three slots for their rules. */
static inline size_t femu_rtdb_rules_plus_three(size_t count, size_t limit)
  _ensures((return == 0) == ((_specint)count + 3 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)count + 3))
{
  if (count > limit || limit - count < 3U) return 0U;
  return count + 3U;
}

/* Worst case for String::from_utf8_lossy: a three-byte replacement per input byte, plus a spare byte. */
static inline size_t femu_rtdb_rules_lossy_cap(size_t len, size_t limit)
  _ensures((return == 0) == (3 * (_specint)len + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == 3 * (_specint)len + 1))
{
  if (limit == 0U || len > (limit - 1U) / 3U) return 0U;
  return len * 3U + 1U;
}

#define FEMU_RTDB_OBSERVATIONS_KEEP 0U
#define FEMU_RTDB_OBSERVATIONS_ALLOCATE 1U
#define FEMU_RTDB_OBSERVATIONS_FREE 2U

/* Re-enabling retries missing arrays after an allocation failure. Existing histograms survive a retry. */
static inline uint8_t femu_rtdb_rules_observation_action(bool enable, bool present, size_t nodes)
  _ensures(return == (enable ? (!present && nodes > 0 ? 1 : 0) : (present ? 2 : 0)))
{
  if (present) return enable ? FEMU_RTDB_OBSERVATIONS_KEEP : FEMU_RTDB_OBSERVATIONS_FREE;
  if (!enable || nodes == 0U) return FEMU_RTDB_OBSERVATIONS_KEEP;
  return FEMU_RTDB_OBSERVATIONS_ALLOCATE;
}

/* The emulator profile uses the scanner's number flag, strict mode checks the final map entry. */
static inline bool femu_rtdb_rules_valid_claims(bool strict, bool string_subject, bool scanner_iat, bool map_iat)
  _ensures(return == (string_subject && (strict ? map_iat : scanner_iat)))
{
  if (!string_subject) return false;
  return strict ? map_iat : scanner_iat;
}

#endif
