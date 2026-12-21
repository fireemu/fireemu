#ifndef FEMU_RTDB_RULES_FLOW_SCAN_H
#define FEMU_RTDB_RULES_FLOW_SCAN_H

#include "femu_rtdb_rules_eval.h"

/* An absent or rejected file cannot expose an index or grant access. */
static inline bool femu_rtdb_flow_loaded(bool ok, bool has_root)
  _ensures(return == (ok && has_root))
{
  return ok && has_root;
}

/* The cascade reserves space for every path key. Validation also walks below the written location and keeps one extra scratch slot. */
static inline size_t femu_rtdb_flow_bindings(size_t depth, bool validation, size_t limit)
  _ensures((return == 0) == ((_specint)depth + (validation ? 34 : 1) > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)depth + (validation ? 34 : 1)))
{
  size_t extra = validation ? FEMU_RTDB_MAX_DEPTH + 2U : 1U;
  if (extra > limit || depth > limit - extra) return 0U;
  return depth + extra;
}

/* Only a successful wildcard descent pushes a binding. The old count names its slot and remains the parent's scope length. */
static inline bool femu_rtdb_flow_bind(bool matched, bool wildcard, size_t capacity, size_t *count, _out size_t *slot)
  _requires(*count < capacity)
  _ensures(return == (matched && wildcard))
  _ensures(*slot == _old(*count) && *count <= capacity && (_specint)*count == (_specint)_old(*count) + (return ? 1 : 0))
{
  (void)capacity;
  *slot = *count;
  if (!matched || !wildcard) return false;
  *count = *count + 1U;
  return true;
}

#define FEMU_RTDB_CASCADE_NEXT 0U
#define FEMU_RTDB_CASCADE_GRANT 1U
#define FEMU_RTDB_CASCADE_DENY 2U

/* The first successful rule decides. At the target location a failed rule ends the search. */
static inline uint8_t femu_rtdb_flow_cascade(bool granted, uint32_t at, uint32_t target)
  _ensures(return == (granted ? 1 : at == target ? 2 : 0))
{
  if (granted) return FEMU_RTDB_CASCADE_GRANT;
  return at == target ? FEMU_RTDB_CASCADE_DENY : FEMU_RTDB_CASCADE_NEXT;
}

/* A deleted node has no remaining values to validate. Descendants matter only where a child rule could apply. */
static inline bool femu_rtdb_flow_descendants(bool exists, bool children, size_t rules)
  _ensures(return == (exists && children && rules > 0))
{
  return exists && children && rules != 0U;
}

#define FEMU_RTDB_VALIDATION_WALK 0U
#define FEMU_RTDB_VALIDATION_DONE 1U
#define FEMU_RTDB_VALIDATION_FAIL 2U

/* A missing rule subtree ends validation successfully. A matched subtree whose path cannot be built must fail. */
static inline uint8_t femu_rtdb_flow_validation(bool matched, bool appended)
  _ensures(return == (!matched ? 1 : appended ? 0 : 2))
{
  if (!matched) return FEMU_RTDB_VALIDATION_DONE;
  return appended ? FEMU_RTDB_VALIDATION_WALK : FEMU_RTDB_VALIDATION_FAIL;
}

/* Calls exclude their callee from the argument count. Arrays retain all children. Each reserves one spare slot. */
static inline size_t femu_rtdb_flow_items(size_t children, bool call, size_t limit)
  _ensures((return == 0) == ((_specint)children + (call && children > 0 ? 0 : 1) > limit))
  _ensures(return != 0 ==> (return <= limit && return - 1 == (call && children > 0 ? children - 1 : children)))
{
  size_t count = call && children > 0U ? children - 1U : children;
  return count >= limit ? 0U : count + 1U;
}

/* An isolated surrogate is replaced by U+FFFD in a report. Keep valid pairs together. */
static inline uint32_t femu_rtdb_flow_observed_unit(_array const uint16_t *s, size_t n, size_t i, _out size_t *width)
  _requires(s._length == n && i < n)
  _ensures(*width == (s[i] >= 55296 && s[i] <= 56319 && i + 1 < n && s[i + 1] >= 56320 && s[i + 1] <= 57343 ? 2 : 1))
  _ensures(*width == 1 ==> return == (s[i] >= 55296 && s[i] <= 57343 ? 65533 : s[i]))
  _ensures(*width == 2 ==> return == 65536 + (s[i] - 55296) * 1024 + s[i + 1] - 56320)
  _ensures(*width <= n - i && return <= 1114111)
{
  uint32_t first = s[i];
  if (first >= 0xD800U && first <= 0xDBFFU && i + 1U < n) {
    uint32_t second = s[i + 1U];
    if (second >= 0xDC00U && second <= 0xDFFFU) {
      *width = 2U;
      return 65536U + (first - 55296U) * 1024U + (second - 56320U);
    }
  }
  *width = 1U;
  return first >= 55296U && first <= 57343U ? 65533U : first;
}

/* Charging a failed operation leaves the previous counter intact. It cannot wrap, even for a saturated JSON copy cost. */
static inline bool femu_rtdb_flow_charge(uint64_t *work, uint64_t amount)
  _ensures(return == ((_specint)_old(*work) + (_specint)amount <= 1073741824))
  _ensures(!return ==> *work == _old(*work))
  _ensures(return ==> (*work == _old(*work) + amount && *work <= 1073741824))
{
  if (!femu_rtdb_rules_charge_fits(*work, amount)) return false;
  *work = *work + amount;
  return true;
}

/* A new result needs a histogram slot, room for the entire text and space after the entry header. Reject before narrowing the length. */
static inline size_t femu_rtdb_flow_entry(uint32_t count, uint32_t used, size_t bytes, size_t header, size_t limit)
  _requires(header > 0)
  _ensures((return == 0) == (count >= 64 || (_specint)used + (_specint)bytes > 65536 || (_specint)header + (_specint)bytes > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)header + (_specint)bytes && bytes <= 65536))
{
  if (bytes > 65536U || !femu_rtdb_coverage_fits(count, used, (uint32_t)bytes)) return 0U;
  if (header > limit || bytes > limit - header) return 0U;
  return header + bytes;
}

/* Commit after the copy succeeds. An allocation failure never consumes a slot or changes the byte budget. */
static inline void femu_rtdb_flow_commit(uint32_t *count, uint32_t *used, uint32_t bytes)
  _requires(*count < 64 && (_specint)*used + (_specint)bytes <= 65536)
  _ensures(*count == _old(*count) + 1 && *count <= 64)
  _ensures(*used == _old(*used) + bytes && *used <= 65536)
{
  *count = *count + 1U;
  *used = *used + bytes;
}

#endif
