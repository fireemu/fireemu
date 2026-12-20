#ifndef FEMU_FS_QUERY_DEBUG_H
#define FEMU_FS_QUERY_DEBUG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* These are the observable debug fields shared by the JSON and binary writers. */
typedef struct {
  uint64_t scanned;
  uint64_t documents;
  uint64_t billable;
  uint64_t knn;
  bool has_debug;
  bool has_knn;
  bool min_query_cost;
} fs_explain_debug_t;

/* Proof group: debug */

static inline void fs_explain_set_debug(_out fs_explain_debug_t *m, uint64_t scanned, uint64_t documents, uint64_t billable,
                                        bool has_knn, uint64_t knn, bool min_query_cost)
  _ensures(m->has_debug && m->scanned == scanned && m->documents == documents && m->billable == billable)
  _ensures(m->has_knn == has_knn && m->knn == knn && m->min_query_cost == min_query_cost)
{
  m->has_debug = true;
  m->scanned = scanned;
  m->documents = documents;
  m->billable = billable;
  m->has_knn = has_knn;
  m->knn = knn;
  m->min_query_cost = min_query_cost;
}

typedef struct {
  uint32_t lo;
  uint32_t hi;
} femu_fs_debug_range_t;

/* Rust's Debug formatter uses a Unicode escape precisely for the code points in the sorted, disjoint table. */
static inline bool fs_rust_debug_escapes(_array const femu_fs_debug_range_t *ranges, size_t count, uint32_t cp)
  _requires(ranges._length == count)
  _requires(_forall(size_t i, i < count ==> ranges[i].lo <= ranges[i].hi))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> ranges[i].hi < ranges[j].lo)))
  _ensures(return == _exists(size_t i, i < count && ranges[i].lo <= cp && cp <= ranges[i].hi))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && ranges._length == count)
    _invariant(_forall(size_t i, i < lo ==> ranges[i].hi < cp))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> cp < ranges[i].lo))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (cp < ranges[mid].lo) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> cp < ranges[i].lo));
      hi = mid;
    } else if (cp > ranges[mid].hi) {
      _assert(_forall(size_t i, i <= mid ==> ranges[i].hi < cp));
      lo = mid + 1U;
    } else {
      return true;
    }
  }
  return false;
}

/* Recover the code point from the width supplied by the UTF-8 validator. A malformed leading byte is copied as a single byte. */
static inline uint32_t femu_fs_debug_codepoint(_array const uint8_t *s, size_t width)
  _requires(1 <= width && width <= 4 && width <= s._length)
  _ensures(width == 1 ==> return == s[0])
  _ensures(width == 2 ==> (_specint)return == ((_specint)s[0] % 32) * 64 + (_specint)s[1] % 64)
  _ensures(width == 3 ==> (_specint)return == ((_specint)s[0] % 16) * 4096 + ((_specint)s[1] % 64) * 64 + (_specint)s[2] % 64)
  _ensures(width == 4 ==> (_specint)return == ((_specint)s[0] % 8) * 262144 + ((_specint)s[1] % 64) * 4096 + ((_specint)s[2] % 64) * 64 + (_specint)s[3] % 64)
{
  uint32_t head = s[0];
  if (width == 1U) return head;
  uint32_t b = (uint32_t)s[1] % 64U;
  if (width == 2U) return (head % 32U) * 64U + b;
  uint32_t c = (uint32_t)s[2] % 64U;
  if (width == 3U) return (head % 16U) * 4096U + b * 64U + c;
  return (head % 8U) * 262144U + b * 4096U + c * 64U + (uint32_t)s[3] % 64U;
}

/* The byte following a backslash for a two-byte escape. Zero means the ordinary Unicode rule takes over. */
static inline uint8_t femu_fs_debug_escape(uint8_t ch)
  _ensures(return == (ch == 9 ? 116 : ch == 13 ? 114 : ch == 10 ? 110 : ch == 92 || ch == 34 ? ch : ch == 0 ? 48 : 0))
{
  if (ch == '\t') return 't';
  if (ch == '\r') return 'r';
  if (ch == '\n') return 'n';
  if (ch == '\\' || ch == '"') return ch;
  if (ch == 0U) return '0';
  return 0U;
}

#endif
