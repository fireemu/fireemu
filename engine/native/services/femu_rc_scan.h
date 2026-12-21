#ifndef FEMU_RC_SCAN_H
#define FEMU_RC_SCAN_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

#define FEMU_RC_SPACE(c) (((c) >= 9 && (c) <= 13) || (c) == 32)
#define FEMU_RC_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_RC_LETTER(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95)
#define FEMU_RC_WORD(c) (FEMU_RC_LETTER(c) || FEMU_RC_DIGIT(c))

/* A prefix mismatch still consumes any preceding whitespace. */
static inline bool femu_rc_take_at(_array const uint8_t *s, size_t len, size_t at, _array const uint8_t *prefix, size_t count, _out size_t *next)
  _requires(at <= len && len <= s._length && count <= prefix._length)
  _ensures(return == (count <= len - at && _forall(size_t j, j < count ==> s[at + j] == prefix[j])))
  _ensures(*next == (return ? at + count : at) && *next <= len)
{
  *next = at;
  if (count > len - at) return false;
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= prefix._length)
    _invariant(at <= len && count <= len - at && len <= s._length && *next == at)
    _invariant(_forall(size_t j, j < i ==> s[at + j] == prefix[j]))
    _decreases(count - i)
  {
    if (s[at + i] != prefix[i]) return false;
    i++;
  }
  *next = at + count;
  return true;
}

/* Words, parameter names and installation IDs share an ASCII alphabet. Only IDs can contain '-'. */
static inline size_t femu_rc_word_end(_array const uint8_t *s, size_t len, size_t start, bool hyphen)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> !(FEMU_RC_WORD(s[return]) || (hyphen && s[return] == 45)))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (FEMU_RC_WORD(s[j]) || (hyphen && s[j] == 45))))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (FEMU_RC_WORD(s[j]) || (hyphen && s[j] == 45))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!FEMU_RC_WORD(c) && !(hyphen && c == 45U)) return i;
    i++;
  }
  return len;
}

static inline bool femu_rc_key(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && FEMU_RC_LETTER(s[0]) && _forall(size_t j, (j > 0 && j < len) ==> FEMU_RC_WORD(s[j]))))
{
  if (len == 0U || !FEMU_RC_LETTER(s[0])) return false;
  return femu_rc_word_end(s, len, 1U, false) == len;
}

/* A Firebase installation ID starts with c, d, e or f and has 21 further URL-safe characters. */
static inline bool femu_rc_installation_id(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 22 && s[0] >= 99 && s[0] <= 102 && _forall(size_t j, (j > 0 && j < len) ==> (FEMU_RC_WORD(s[j]) || s[j] == 45))))
{
  if (len != 22U || s[0] < 99U || s[0] > 102U) return false;
  return femu_rc_word_end(s, len, 1U, true) == len;
}

#endif
