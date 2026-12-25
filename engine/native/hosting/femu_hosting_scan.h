#ifndef FEMU_HOSTING_SCAN_H
#define FEMU_HOSTING_SCAN_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* Ignore, apply, report a skipped service, or fail. */
static inline int femu_hosting_action(bool given, bool named, bool invalid)
  _ensures(return == ((given && !named) ? 0 : (!invalid ? 1 : (given ? 3 : 2))))
{
  if (given && !named) return 0;
  if (!invalid) return 1;
  return given ? 3 : 2;
}

static inline size_t femu_hosting_digits(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] < 48 || s[return] > 57))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] >= 48 && s[j] <= 57)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(n - i)
  {
    if (s[i] < 48U || s[i] > 57U) return i;
    i++;
  }
  return i;
}

static inline size_t femu_hosting_upper_bound(_array const uint8_t *s, size_t n, size_t end, bool digits)
  _requires(end <= n && n <= s._length)
  _requires(end < n ==> (s[end] < 48 || s[end] > 57))
  _ensures(end <= return && return <= n)
  _ensures(return < n ==> (s[return] < 48 || s[return] > 57))
  _ensures((return > end) == (digits && end < n && s[end] == 44))
{
  if (digits && end < n && s[end] == 44U) return femu_hosting_digits(s, n, end + 1U);
  return end;
}

static inline size_t femu_hosting_repetition(_array const uint8_t *s, size_t n, size_t start, _out bool *valid)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] < 48 || s[return] > 57))
  _ensures((*valid) == (start < n && s[start] >= 48 && s[start] <= 57 && return < n && s[return] == 125))
{
  size_t lower = femu_hosting_digits(s, n, start);
  bool digits = lower > start;
  size_t end = femu_hosting_upper_bound(s, n, lower, digits);
  *valid = digits && end < n && s[end] == 125U;
  return end;
}

/* The letters whose escape may go on with a name or a number in braces: \p{Greek}, \P{Greek}, \x{41}. */
static inline bool femu_hosting_braced_escape(uint8_t c)
  _ensures(return == (c == 112 || c == 80 || c == 120))
{
  return c == 112U || c == 80U || c == 120U;
}

/* RE2 accepts malformed counted repetitions as literals. */
static inline int femu_hosting_braces(_array const uint8_t *s, size_t n, _out size_t *pos)
  _requires(n <= s._length)
  _ensures(return >= 0 && return <= 3)
  _ensures((return == 0) == (*pos == n))
  _ensures(return != 0 ==> *pos < n)
  _ensures(return >= 2 ==> s[*pos] == 123)
  _ensures(return == 1 ==> (s[*pos] < 48 || s[*pos] > 57))
  _ensures((n > 0 && s[0] == 123) ==> return != 0)
  _ensures(_forall(size_t j, j < n ==> s[j] != 123) ==> return == 0)
{
  size_t i = 0;
  *pos = n;
  bool escaped = false;
  bool inside = false;
  bool atom = false;
  bool named = false;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(i == 0 ==> (!escaped && !inside && !atom && !named))
    _invariant(i > 0 ==> s[0] != 123)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    size_t at = i;
    i++;
    bool braced = named && c == 123U;
    named = escaped && femu_hosting_braced_escape(c);
    if (escaped) {
      escaped = false;
    } else if (braced) {
      /* The name is RE2's to judge, and holds no other brace. */
      atom = true;
    } else if (c == 92U) {
      escaped = true;
      if (!inside) atom = true;
    } else if (inside) {
      if (c == 93U) {
        inside = false;
        atom = true;
      }
    } else if (c == 91U) {
      inside = true;
    } else if (c == 123U) {
      bool valid;
      size_t end = femu_hosting_repetition(s, n, i, &valid);
      if (end < n) {
        if (!valid) {
          *pos = end;
          return 1;
        }
        if (!atom) {
          *pos = at;
          return 3;
        }
        /* Digits, the comma and the closing brace leave the atom in place. */
      } else {
        *pos = at;
        return 2;
      }
    } else {
      atom = c != 40U && c != 124U;
    }
  }
  *pos = n;
  return 0;
}

/* 0 outside a class, 1 after its backslash, 2 at the start of a class (where `]` is a character), 3 in a class, 4 after
 * a backslash there. */
static inline uint32_t femu_hosting_syntax(uint32_t state, uint8_t c)
  _requires(state <= 4)
  _ensures(return <= 4)
  _ensures(state == 0 ==> return == (c == 92 ? 1 : (c == 91 ? 2 : 0)))
  _ensures(state == 1 ==> return == 0)
  _ensures(state == 2 ==> return == (c == 92 ? 4 : (c == 94 ? 2 : 3)))
  _ensures(state == 3 ==> return == (c == 92 ? 4 : (c == 93 ? 0 : 3)))
  _ensures(state == 4 ==> return == 3)
{
  if (state == 0U) {
    if (c == 92U) return 1U;
    return c == 91U ? 2U : 0U;
  }
  if (state == 1U) return 0U;
  if (state == 4U) return 3U;
  if (c == 92U) return 4U;
  if (state == 2U) return c == 94U ? 2U : 3U;
  return c == 93U ? 0U : 3U;
}

/* The groups that are open after `c`. A text of `len` bytes opens at most that many. */
static inline size_t femu_hosting_depth(uint32_t state, uint8_t c, size_t depth, size_t len)
  _requires(depth < len)
  _ensures(return <= depth + 1)
  _ensures((state == 0 && c == 40) ==> return == depth + 1)
  _ensures((state == 0 && c == 41 && depth > 0) ==> return == depth - 1)
  _ensures((state != 0 || (c != 40 && (c != 41 || depth == 0))) ==> return == depth)
{
  if (state != 0U) return depth;
  if (c == 40U && depth < len) return depth + 1U;
  if (c == 41U && depth > 0U) return depth - 1U;
  return depth;
}

/* The last group that opens the level `open`: the innermost one without an end. */
static inline size_t femu_hosting_group_at(_array const uint8_t *s, size_t n, size_t open)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == 40)
{
  size_t pos = n;
  size_t depth = 0;
  uint32_t state = 0;
  size_t i = 0;
  while (i < n)
    _invariant(i <= n && n <= s._length && pos <= n && state <= 4 && depth <= i)
    _invariant(pos < n ==> s[pos] == 40)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    depth = femu_hosting_depth(state, c, depth, n);
    if (state == 0U && c == 40U && depth == open) pos = i;
    state = femu_hosting_syntax(state, c);
    i++;
  }
  return pos;
}

/* How many groups have no end. */
static inline size_t femu_hosting_open_groups(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < n ==> s[j] != 40) ==> return == 0)
{
  size_t depth = 0;
  uint32_t state = 0;
  size_t i = 0;
  while (i < n)
    _invariant(i <= n && n <= s._length && state <= 4 && depth <= i)
    _invariant(_forall(size_t j, j < i ==> s[j] != 40) ==> depth == 0)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    depth = femu_hosting_depth(state, c, depth, n);
    state = femu_hosting_syntax(state, c);
    i++;
  }
  return depth;
}

/* The first end of a group that has no start. */
static inline size_t femu_hosting_unopened(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == 41)
  _ensures((n > 0 && s[0] == 41) ==> return == 0)
{
  size_t depth = 0;
  uint32_t state = 0;
  size_t i = 0;
  while (i < n)
    _invariant(i <= n && n <= s._length && state <= 4 && depth <= i)
    _invariant(i == 0 ==> state == 0)
    _invariant(i > 0 ==> s[0] != 41)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (state == 0U && c == 41U && depth == 0U) return i;
    depth = femu_hosting_depth(state, c, depth, n);
    state = femu_hosting_syntax(state, c);
    i++;
  }
  return n;
}

/* The start of a character class without an end. */
static inline size_t femu_hosting_open_class(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> s[return] == 91)
{
  size_t pos = n;
  uint32_t state = 0;
  size_t i = 0;
  while (i < n)
    _invariant(i <= n && n <= s._length && pos <= n && state <= 4)
    _invariant(pos < n ==> s[pos] == 91)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (state == 0U && c == 91U) pos = i;
    state = femu_hosting_syntax(state, c);
    i++;
  }
  return state >= 2U ? pos : n;
}

/* The longest part of at most `cap` bytes that does not end inside a UTF-8 character. */
static inline size_t femu_hosting_clip(_array const uint8_t *s, size_t n, size_t cap)
  _requires(n <= s._length)
  _ensures(return <= n && return <= cap)
  _ensures(n <= cap ==> return == n)
  _ensures((return > 0 && return < n) ==> (s[return] < 128 || s[return] > 191))
{
  if (n <= cap) return n;
  size_t end = cap;
  while (end > 0U && s[end] >= 128U && s[end] <= 191U)
    _invariant(end <= cap && cap < n && n <= s._length)
    _decreases(end)
  {
    end--;
  }
  return end;
}

/* The characters before `end`. */
static inline size_t femu_hosting_columns(_array const uint8_t *s, size_t end)
  _requires(end <= s._length)
  _ensures(return <= end)
  _ensures(_forall(size_t j, j < end ==> s[j] < 128) ==> return == end)
{
  size_t columns = 0;
  size_t i = 0;
  while (i < end)
    _invariant(columns <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] < 128) ==> columns == i)
    _decreases(end - i)
  {
    if (s[i] < 128U || s[i] > 191U) columns++;
    i++;
  }
  return columns;
}
#endif
