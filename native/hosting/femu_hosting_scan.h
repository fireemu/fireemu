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
  _ensures(return > end ==> (digits && end < n && s[end] == 44))
{
  if (digits && end < n && s[end] == 44U) return femu_hosting_digits(s, n, end + 1U);
  return end;
}

static inline size_t femu_hosting_repetition(_array const uint8_t *s, size_t n, size_t start, _out bool *valid)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] < 48 || s[return] > 57))
  _ensures(*valid ==> (return > start && return < n && s[return] == 125))
{
  size_t lower = femu_hosting_digits(s, n, start);
  bool digits = lower > start;
  size_t end = femu_hosting_upper_bound(s, n, lower, digits);
  *valid = digits && end < n && s[end] == 125U;
  return end;
}

/* RE2 accepts malformed counted repetitions as literals. */
static inline int femu_hosting_braces(_array const uint8_t *s, size_t n, _out size_t *pos)
  _requires(n <= s._length)
  _ensures(return >= 0 && return <= 3)
  _ensures((return == 0) == (*pos == n))
  _ensures(return != 0 ==> *pos < n)
  _ensures(return >= 2 ==> s[*pos] == 123)
  _ensures(return == 1 ==> (s[*pos] < 48 || s[*pos] > 57))
{
  size_t i = 0;
  *pos = n;
  bool escaped = false;
  bool inside = false;
  bool atom = false;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _decreases(n - i)
  {
    uint8_t c = s[i];
    size_t at = i;
    i++;
    if (escaped) {
      escaped = false;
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

static inline size_t femu_hosting_group(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return < n ==> (s[return] == 40 || s[return] == 91))
{
  size_t i = 0;
  size_t pos = n;
  bool escaped = false;
  while (i < n)
    _invariant(i <= n && n <= s._length && pos <= n)
    _invariant(pos < n ==> (s[pos] == 40 || s[pos] == 91))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!escaped && (c == 40U || c == 91U)) pos = i;
    escaped = !escaped && c == 92U;
    i++;
  }
  return pos;
}
#endif
