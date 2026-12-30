#ifndef FEMU_RTDB_REQUEST_PLAN_H
#define FEMU_RTDB_REQUEST_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_limits.h"

_include_pulse(RtdbQuerySeparators,
  module S = FStar.Seq
  let rec count (text: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else count text (n - 1) + (if n <= S.length text && FStar.UInt8.v (S.index text (n - 1)) = 38 then 1 else 0)
);

/* The ambiguity check reserves space for every pair, including empty pairs. */
static inline size_t req_separators(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbQuerySeparators.count (reveal val_text) (SizeT.v $(len))))
{
  size_t i = 0U, total = 0U;
  while (i < len)
    _invariant(total <= i && i <= len && text._length == len)
    _invariant((_Bool)_inline_pulse(SizeT.v $(total) = RtdbQuerySeparators.count (reveal val_text) (SizeT.v $(i))))
    _decreases(len - i)
  {
    if (text[i] == '&') total++;
    i++;
  }
  return total;
}

/* Scan small queries directly. At sixteen names, sort the names and use binary search to avoid the quadratic cost of comparing every pair (54 ms for 28 KiB of names). */
static inline int req_lookup_plan(size_t count)
  _ensures(return == (count == 0 ? 0 : (count < 16 ? 1 : 2)))
{
  if (count == 0U) return 0;
  return count < 16U ? 1 : 2;
}

/* For equal decoded names the first occurrence gives the output position and the last gives the value. */
static inline void req_mark_group(_array bool *first, _out size_t *last, size_t begin, size_t end)
  _requires(begin < first._length && end < first._length)
  _ensures(first._length == _old(first._length) && first[begin] && *last == end && *last < first._length)
  _ensures(_forall(size_t k, (k < first._length && k != begin) ==> first[k] == _old(first[k])))
{
  first[begin] = true;
  *last = end;
}

/* A duplicate decoded before memory ran out still wins. */
static inline int req_repeat_result(size_t repeat, size_t seen, bool decoded)
  _ensures(return == (repeat < seen ? 1 : (decoded ? 0 : -1)))
{
  if (repeat < seen) return 1;
  return decoded ? 0 : -1;
}

/* The first segment matches .inspect exactly. The suffix may be empty or start with a slash. */
static inline bool req_inspect(_array const uint8_t *text, size_t len, size_t at)
  _requires(at <= len && len <= text._length)
  _ensures(return == (len - at >= 8 && text[at] == 46 && text[at + 1] == 105 && text[at + 2] == 110 && text[at + 3] == 115 &&
                      text[at + 4] == 112 && text[at + 5] == 101 && text[at + 6] == 99 && text[at + 7] == 116 &&
                      (len - at == 8 || text[at + 8] == 47)))
{
  if (len - at < 8U) return false;
  return text[at] == '.' && text[at + 1U] == 'i' && text[at + 2U] == 'n' && text[at + 3U] == 's' &&
         text[at + 4U] == 'p' && text[at + 5U] == 'e' && text[at + 6U] == 'c' && text[at + 7U] == 't' &&
         (len - at == 8U || text[at + 8U] == '/');
}

/* Path length precedes syntax and .info. Only writes apply the maximum depth at this stage. */
static inline int req_path_result(uint32_t error, bool info, bool writing, uint64_t depth, uint64_t max_depth)
  _ensures(return == (error == 3 ? 1 : (error != 0 || info ? 2 : (writing && depth > max_depth ? 3 : 0))))
{
  if (error == 3U) return 1;
  if (error != 0U || info) return 2;
  return writing && depth > max_depth ? 3 : 0;
}

static inline int req_print(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len == 6 && text[0] == 112 && text[1] == 114 && text[2] == 101 && text[3] == 116 && text[4] == 116 && text[5] == 121 ? 1 :
                      (len == 6 && text[0] == 115 && text[1] == 105 && text[2] == 108 && text[3] == 101 && text[4] == 110 && text[5] == 116 ? 2 : 0)))
{
  if (len != 6U) return 0;
  if (text[0] == 'p' && text[1] == 'r' && text[2] == 'e' && text[3] == 't' && text[4] == 't' && text[5] == 'y') return 1;
  if (text[0] == 's' && text[1] == 'i' && text[2] == 'l' && text[3] == 'e' && text[4] == 'n' && text[5] == 't') return 2;
  return 0;
}

static inline bool req_write_size(_array const uint8_t *v, size_t n)
  _requires(n <= v._length)
  _ensures(return == ((n == 4 && v[0] == 116 && v[1] == 105 && v[2] == 110 && v[3] == 121) ||
                      (n == 5 && v[0] == 115 && v[1] == 109 && v[2] == 97 && v[3] == 108 && v[4] == 108) ||
                      (n == 5 && v[0] == 108 && v[1] == 97 && v[2] == 114 && v[3] == 103 && v[4] == 101) ||
                      (n == 6 && v[0] == 109 && v[1] == 101 && v[2] == 100 && v[3] == 105 && v[4] == 117 && v[5] == 109) ||
                      (n == 9 && v[0] == 117 && v[1] == 110 && v[2] == 108 && v[3] == 105 && v[4] == 109 && v[5] == 105 &&
                       v[6] == 116 && v[7] == 101 && v[8] == 100)))
{
  if (n == 4U) return v[0] == 't' && v[1] == 'i' && v[2] == 'n' && v[3] == 'y';
  if (n == 5U) return (v[0] == 's' && v[1] == 'm' && v[2] == 'a' && v[3] == 'l' && v[4] == 'l') ||
                      (v[0] == 'l' && v[1] == 'a' && v[2] == 'r' && v[3] == 'g' && v[4] == 'e');
  if (n == 6U) return v[0] == 'm' && v[1] == 'e' && v[2] == 'd' && v[3] == 'i' && v[4] == 'u' && v[5] == 'm';
  return n == 9U && v[0] == 'u' && v[1] == 'n' && v[2] == 'l' && v[3] == 'i' && v[4] == 'm' && v[5] == 'i' &&
         v[6] == 't' && v[7] == 'e' && v[8] == 'd';
}

static inline bool req_trigger_option(_array const uint8_t *v, size_t len)
  _requires(len <= v._length)
  _ensures(return == ((len == 4 && v[0] == 116 && v[1] == 114 && v[2] == 117 && v[3] == 101) ||
                      (len == 5 && v[0] == 102 && v[1] == 97 && v[2] == 108 && v[3] == 115 && v[4] == 101)))
{
  if (len == 4U) return v[0] == 't' && v[1] == 'r' && v[2] == 'u' && v[3] == 'e';
  return len == 5U && v[0] == 'f' && v[1] == 'a' && v[2] == 'l' && v[3] == 's' && v[4] == 'e';
}

/* $priority, $key and $value select the built-in orders. Other names require child-path parsing. */
static inline int req_order_name(_array const uint8_t *v, size_t n)
  _requires(n <= v._length)
  _ensures(return == (n == 4 && v[0] == 36 && v[1] == 107 && v[2] == 101 && v[3] == 121 ? 1 :
                     (n == 6 && v[0] == 36 && v[1] == 118 && v[2] == 97 && v[3] == 108 && v[4] == 117 && v[5] == 101 ? 2 :
                     (n == 9 && v[0] == 36 && v[1] == 112 && v[2] == 114 && v[3] == 105 && v[4] == 111 && v[5] == 114 &&
                      v[6] == 105 && v[7] == 116 && v[8] == 121 ? 0 : 3))))
{
  if (n == 0U || v[0] != '$') return 3;
  if (n == 4U && v[1] == 'k' && v[2] == 'e' && v[3] == 'y') return 1;
  if (n == 6U && v[1] == 'v' && v[2] == 'a' && v[3] == 'l' && v[4] == 'u' && v[5] == 'e') return 2;
  if (n == 9U && v[1] == 'p' && v[2] == 'r' && v[3] == 'i' && v[4] == 'o' && v[5] == 'r' &&
      v[6] == 'i' && v[7] == 't' && v[8] == 'y') return 0;
  return 3;
}

static inline int req_json_result(uint32_t error)
  _ensures(return == (error == 2 ? -1 : (error == 0 ? 1 : 0)))
{
  if (error == 2U) return -1;
  return error == 0U ? 1 : 0;
}

/* REST constraint keys use the decoded UTF-8 byte length of one path component. */
static inline bool req_constraint_key(size_t len, bool valid)
  _ensures(return == (valid && len <= 768))
{
  return valid && len <= FEMU_RTDB_MAX_PATH_BYTES;
}

/* Report the key-order arity error before the type error. Other orders coerce containers to null. */
static inline int req_bounds(bool key_order, bool has_key, uint32_t kind)
  _ensures(return == (key_order && has_key ? -2 : (key_order && kind != 3 ? -1 : (kind == 4 || kind == 5 ? 1 : 0))))
{
  if (key_order && has_key) return -2;
  if (key_order && kind != 3U) return -1;
  return kind == 4U || kind == 5U ? 1 : 0;
}

static inline int req_conflicts(bool start_at, bool start_after, bool end_at, bool end_before, bool equal)
  _ensures(return == (start_at && start_after ? 1 : (end_at && end_before ? 2 :
                      (equal && (start_at || start_after || end_at || end_before) ? 3 : 0))))
{
  if (start_at && start_after) return 1;
  if (end_at && end_before) return 2;
  if (equal && (start_at || start_after || end_at || end_before)) return 3;
  return 0;
}

/* -1 rejects a query that specifies both limits. */
static inline int req_limit_side(bool first, bool last)
  _ensures(return == (first ? (last ? -1 : 1) : (last ? 2 : 0)))
{
  if (first && last) return -1;
  if (first) return 1;
  return last ? 2 : 0;
}

/* An unsuccessful snprintf must not turn a negative length into an unsigned byte count. */
static inline bool req_formatted(int length, uint64_t cap)
  _ensures(return == (length >= 0 && (_specint)length < (_specint)cap))
{
  return length >= 0 && (uint64_t)length < cap;
}

#endif
