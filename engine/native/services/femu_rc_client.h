#ifndef FEMU_RC_CLIENT_H
#define FEMU_RC_CLIENT_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

static inline size_t femu_rc_digits(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n)
  _ensures(return == n || s[return] < 48 || s[return] > 57)
  _ensures(_forall(size_t j, j < return ==> (s[j] >= 48 && s[j] <= 57)))
{
  size_t i = 0U;
  while (i < n && s[i] >= 48U && s[i] <= 57U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(n - i)
  {
    i++;
  }
  return i;
}

static inline int femu_rc_component_order(size_t a, size_t b, int lexical)
  _ensures(return == (a < b ? -1 : a > b ? 1 : lexical))
{
  return a < b ? -1 : a > b ? 1 : lexical;
}

/* SemVer 2.0.0 section 11. Numeric identifiers precede non-numeric identifiers.
 * Missing identifiers sort first within a prerelease, but a release beats any prerelease. */
static inline int femu_rc_prerelease_order(bool first, bool left, bool right, bool a_num, bool b_num, int numeric, int lexical)
  _ensures(return == (left != right ? (left == first ? -1 : 1) :
                     !left ? 0 : a_num != b_num ? (a_num ? -1 : 1) : a_num ? numeric : lexical))
{
  if (left != right) return left == first ? -1 : 1;
  if (!left) return 0;
  if (a_num != b_num) return a_num ? -1 : 1;
  return a_num ? numeric : lexical;
}

static inline size_t femu_rc_zero_prefix(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return <= n && (return == n || s[return] != 48))
  _ensures(_forall(size_t j, j < return ==> s[j] == 48))
{
  size_t i = 0U;
  while (i < n && s[i] == 48U)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == 48))
    _decreases(n - i)
  {
    i++;
  }
  return i;
}

static inline bool femu_rc_locale_size(size_t actual, size_t target, bool language, uint8_t separator)
  _ensures(return == (target > 0 && (actual == target || (language && actual > target && (separator == 45 || separator == 95)))))
{
  return target > 0U && (actual == target || (language && actual > target && (separator == 45U || separator == 95U)));
}

static inline bool femu_rc_boolean(bool either, bool left, bool right)
  _ensures(return == (either ? left || right : left && right))
{
  return either ? left || right : left && right;
}
static inline uint8_t femu_rc_note_byte(uint8_t c)
  _ensures(return == (c < 32 || c == 127 ? 63 : c))
{
  return c < 32U || c == 127U ? 63U : c;
}

static inline bool femu_rc_component_more(bool dotted, size_t left, uint8_t separator)
  _ensures(return == (left == 0 || (dotted && left > 1 && separator == 46)))
{
  return left == 0U || (dotted && left > 1U && separator == 46U);
}
#endif
