#ifndef FEMU_RTDB_RULES_TRANSFORMS_SCAN_H
#define FEMU_RTDB_RULES_TRANSFORMS_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_rtdb_rules_eval_scan.h"

/* Each decoded input byte contributes at most two UTF-16 units. The extra unit is also reserved on empty input. */
static inline size_t femu_rtdb_transform_unit_slots(size_t n, size_t limit)
  _ensures((return == 0) == (2 * (_specint)n + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == 2 * (_specint)n + 1))
{
  if (limit == 0U || n > (limit - 1U) / 2U) return 0U;
  return n + n + 1U;
}

/* Concatenation and replacement count the unchanged prefix and the appended text against the same limit. */
static inline bool femu_rtdb_transform_fits(size_t written, size_t prefix, size_t append, size_t limit)
  _ensures(return == ((_specint)written + (_specint)prefix + (_specint)append <= limit))
{
  if (written > limit || prefix > limit - written) return false;
  return append <= limit - written - prefix;
}

/* Insert one replacement at each gap or replace a known number of non-overlapping matches. Check before multiplication, including when the original alone exceeds the result cap. */
static inline bool femu_rtdb_transform_size(size_t keep, size_t copies, size_t width, size_t limit, _out size_t *total)
  _ensures(return == ((_specint)keep + (_specint)copies * (_specint)width <= limit))
  _ensures(!return ==> *total == 0)
  _ensures(return ==> (*total <= limit && (_specint)*total == (_specint)keep + (_specint)copies * (_specint)width))
{
  *total = 0U;
  if (keep > limit) return false;
  if (copies != 0U && width > (limit - keep) / copies) return false;
  *total = keep + copies * width;
  return true;
}

/* Reserve one slot for an isolated surrogate before converting the preceding run. A zero-length run is allowed. */
static inline bool femu_rtdb_transform_room(size_t total, bool lone, size_t limit, _out size_t *room)
  _ensures(return == ((_specint)total + (lone ? 1 : 0) <= limit))
  _ensures(!return ==> *room == 0)
  _ensures(return ==> ((_specint)*room + (_specint)total + (lone ? 1 : 0) == limit))
{
  *room = 0U;
  if (total > limit || (lone && total == limit)) return false;
  *room = limit - total - (lone ? 1U : 0U);
  return true;
}

/* A case conversion appends a converted run and possibly a lone surrogate. Both piece arrays grow together. */
static inline size_t femu_rtdb_transform_pieces(size_t count, size_t capacity, size_t limit)
  _requires(count <= capacity && capacity >= 2 && capacity <= limit)
  _ensures(return == (capacity - count >= 2 ? capacity : 2 * (_specint)capacity <= limit ? 2 * (_specint)capacity : 0))
  _ensures(return == 0 || ((_specint)return >= (_specint)count + 2 && return <= limit))
{
  if (capacity - count >= 2U) return capacity;
  if (capacity > limit / 2U) return 0U;
  return capacity + capacity;
}

_include_pulse(RtdbRulesStarts,
  let rec count (s: Seq.seq UInt8.t) (i acc:nat) : Tot nat (decreases (if i < Seq.length s then Seq.length s - i else 0)) =
    if i >= Seq.length s then acc
    else let b = UInt8.v (Seq.index s i) in
         count s (i + 1) (if b >= 128 && b < 192 then acc else acc + 1)
);

/* UTF-8 continuations are the only bytes that do not start a gap for an empty-target replacement. */
static inline size_t femu_rtdb_transform_starts(_array const uint8_t *s, size_t n)
  _requires(n == s._length)
  _ensures(return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbRulesStarts.count (reveal val_s) 0 0))
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(count <= i && i <= n && s._length == n)
    _invariant((_Bool)_inline_pulse(RtdbRulesStarts.count (reveal val_s) 0 0 == RtdbRulesStarts.count (reveal val_s) (SizeT.v $(i)) (SizeT.v $(count))))
    _decreases(n - i)
  {
    uint8_t byte = s[i];
    if (byte < 128U || byte > 191U) count++;
    i++;
  }
  return count;
}

/* The full prefix or suffix must fit, and an empty target always matches. */
static inline bool femu_rtdb_transform_bytes_edge(_array const uint8_t *s, size_t n, _array const uint8_t *a, size_t len, bool suffix)
  _requires(n == s._length && len == a._length)
  _ensures(return == (len <= n && _forall(size_t j, j < len ==> s[(suffix ? n - len : 0) + j] == a[j])))
{
  if (len > n) return false;
  size_t start = suffix ? n - len : 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(len <= n && i <= len && s._length == n && a._length == len && start == (suffix ? n - len : 0))
    _invariant(_forall(size_t j, j < i ==> s[start + j] == a[j]))
    _decreases(len - i)
  {
    if (s[start + i] != a[i]) return false;
    i++;
  }
  return true;
}

/* UTF-16 edges use the actual units. A high surrogate by itself can be a prefix of a surrogate pair. */
static inline bool femu_rtdb_transform_units_edge(_array const uint16_t *s, size_t n, _array const uint16_t *a, size_t len, bool suffix)
  _requires(n == s._length && len == a._length)
  _ensures(return == (len <= n && _forall(size_t j, j < len ==> s[(suffix ? n - len : 0) + j] == a[j])))
{
  if (len > n) return false;
  size_t start = suffix ? n - len : 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(len <= n && i <= len && s._length == n && a._length == len && start == (suffix ? n - len : 0))
    _invariant(_forall(size_t j, j < i ==> s[start + j] == a[j]))
    _decreases(len - i)
  {
    if (s[start + i] != a[i]) return false;
    i++;
  }
  return true;
}

/* The strict dialect admits only d, w and non-alphanumeric escapes, except that a backslash is forbidden inside a class. */
static inline bool femu_rtdb_transform_strict_escape(uint32_t c, bool in_class)
  _ensures(return == (!((c >= 48 && c <= 57) || (c >= 65 && c <= 90) ||
                        (c >= 97 && c <= 122 && c != 100 && c != 119) || (in_class && c == 92))))
{
  if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) return false;
  if (c >= 'a' && c <= 'z') return c == 'd' || c == 'w';
  return !in_class || c != '\\';
}

/* In the emulator dialect an escaped CR, line separator or paragraph separator is one LF. Backslashes only quote the next character. */
static inline uint32_t femu_rtdb_transform_emulator(uint32_t c, bool *escaped)
  _ensures(return == (_old(*escaped) && (c == 13 || c == 8232 || c == 8233) ? 10 : c))
  _ensures(*escaped == (!_old(*escaped) && c == 92))
{
  bool prior = *escaped;
  *escaped = !prior && c == '\\';
  if (prior && (c == '\r' || c == 0x2028U || c == 0x2029U)) return '\n';
  return c;
}

/* The two bytes after '[' in a POSIX character class are themselves '[' and ':'. */
static inline bool femu_rtdb_transform_posix(_array const uint8_t *s, size_t n, size_t i)
  _requires(n == s._length && i <= n)
  _ensures(return == ((_specint)i + 1 < n && s[i] == 91 && s[i + 1] == 58))
{
  return n - i >= 2U && s[i] == '[' && s[i + 1U] == ':';
}

/* One unreserved ASCII character or one three-byte escape per UTF-8 byte, including %20 for space. */
static inline size_t femu_rtdb_transform_url_width(uint32_t c)
  _ensures(return == (FEMU_RTDB_EVAL_URL_KEPT(c) ? 1 : c < 128 ? 3 : c < 2048 ? 6 : c < 65536 ? 9 : 12))
  _ensures(1 <= return && return <= 12)
{
  if (femu_rtdb_eval_url_kept(c)) return 1U;
  if (c < 128U) return 3U;
  if (c < 2048U) return 6U;
  return c < 65536U ? 9U : 12U;
}

/* Write one percent escape. The two hexadecimal digits are always uppercase. */
static inline void femu_rtdb_transform_url_byte(uint8_t byte, _array uint8_t *out)
  _requires(out._length == 3)
  _ensures(out._length == 3 && out[0] == 37)
  _ensures(out[1] == byte / 16 + (byte / 16 < 10 ? 48 : 55))
  _ensures(out[2] == byte % 16 + (byte % 16 < 10 ? 48 : 55))
{
  out[0] = '%';
  out[1] = femu_rtdb_eval_hex_upper(byte / 16U);
  out[2] = femu_rtdb_eval_hex_upper(byte % 16U);
}

#endif
