#ifndef FEMU_TOML_LEX_H
#define FEMU_TOML_LEX_H
/* Unquoted TOML scalars, comments and datetime digits, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_decimal_scan.h"

#define FEMU_TOML_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_TOML_BLANK(c) ((c) == 32 || (c) == 9)
/* toml_parser 1.1.5 reads an unquoted value as atoms: runs that stop at `.=,[]{} \t#\r\n`. */
#define FEMU_TOML_ATOM(c) ((c) != 46 && (c) != 61 && (c) != 44 && (c) != 91 && (c) != 93 && (c) != 123 && \
  (c) != 125 && (c) != 32 && (c) != 9 && (c) != 35 && (c) != 13 && (c) != 10)
#define FEMU_TOML_ATOM_START(c) (FEMU_TOML_ATOM(c) && (c) != 34 && (c) != 39)

static inline bool femu_toml_atom_char(uint8_t ch)
  _ensures(return == FEMU_TOML_ATOM(ch))
{
  return ch != '.' && ch != '=' && ch != ',' && ch != '[' && ch != ']' && ch != '{' && ch != '}' && ch != ' ' &&
         ch != '\t' && ch != '#' && ch != '\r' && ch != '\n';
}

static inline bool femu_toml_atom_start(uint8_t ch)
  _ensures(return == FEMU_TOML_ATOM_START(ch))
{
  return femu_toml_atom_char(ch) && ch != '"' && ch != '\'';
}

/* The end of a run of atom bytes at `start`. */
static inline size_t femu_toml_atom_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_TOML_ATOM(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_TOML_ATOM(s[j])))
  _ensures(return > start ==> FEMU_TOML_ATOM(s[return - 1]))
  _ensures((start < n && FEMU_TOML_ATOM(s[start])) ==> return > start)
  _ensures(_forall(size_t j, (start < j && j < return) ==> FEMU_TOML_ATOM(s[j - 1])))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_TOML_ATOM(s[j])))
    _invariant(_forall(size_t j, (start < j && j < i) ==> FEMU_TOML_ATOM(s[j - 1])))
    _invariant(i > start ==> FEMU_TOML_ATOM(s[i - 1]))
    _decreases(n - i)
  {
    if (!femu_toml_atom_char(s[i])) return i;
    i++;
  }
  return i;
}

/* The end of a run of spaces and tabs at `start`. */
static inline size_t femu_toml_blank_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_TOML_BLANK(s[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_TOML_BLANK(s[j])))
  _ensures(return > start ==> FEMU_TOML_BLANK(s[return - 1]))
  _ensures(_forall(size_t j, (start <= j && j + 1 < return) ==> FEMU_TOML_BLANK(s[j + 1])))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_TOML_BLANK(s[j])))
    _invariant(_forall(size_t j, (start <= j && j + 1 < i) ==> FEMU_TOML_BLANK(s[j + 1])))
    _invariant(i > start ==> FEMU_TOML_BLANK(s[i - 1]))
    _decreases(n - i)
  {
    if (s[i] != ' ' && s[i] != '\t') return i;
    i++;
  }
  return i;
}

/* The end of a comment's text: the next carriage return or line feed, or `n`. */
static inline size_t femu_toml_line_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] == 13 || s[return] == 10))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] != 13 && s[j] != 10)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] != 13 && s[j] != 10)))
    _decreases(n - i)
  {
    if (s[i] == '\r' || s[i] == '\n') return i;
    i++;
  }
  return i;
}

#define FEMU_TOML_SCALAR_BYTE(c) (FEMU_TOML_ATOM(c) || (c) == 46 || FEMU_TOML_BLANK(c))
/* Where a scalar cannot go on at `i`: not a `.`, not an atom's first byte, and blanks there lead to no atom. */
#define FEMU_TOML_SCALAR_STOP(s, n, i) ((s)[i] != 46 && !FEMU_TOML_ATOM_START((s)[i]) && \
  (FEMU_TOML_BLANK((s)[i]) ==> _forall(size_t k, ((i) < k && k < (n) && FEMU_TOML_ATOM_START((s)[k])) ==> \
                                       !_forall(size_t m, ((i) <= m && m < k) ==> FEMU_TOML_BLANK((s)[m])))))

/* A quote inside a scalar only continues an atom; a blank inside a scalar leads, through more blanks, to an atom. */
#define FEMU_TOML_QUOTE_OK(s, from, j) ((FEMU_TOML_ATOM(s[j]) && !FEMU_TOML_ATOM_START(s[j])) ==> \
  (j > from && FEMU_TOML_ATOM(s[j - 1])))
#define FEMU_TOML_BLANK_OK(s, n, j) (FEMU_TOML_BLANK(s[j]) ==> \
  (j + 1 < n && (FEMU_TOML_BLANK(s[j + 1]) || FEMU_TOML_ATOM_START(s[j + 1]))))

/* One piece of an unquoted scalar at `i`: a `.`, an atom, or blanks with the atom after them; `i` when none. Each
 * case fixes the result: a quote, another byte that no piece starts with, or blanks with no atom after them give `i`. */
static inline size_t femu_toml_scalar_step(_array const uint8_t *s, size_t n, size_t i)
  _requires(i <= n && n <= s._length)
  _ensures(i <= return && return <= n)
  _ensures((i < n && s[i] == 46) ==> return == i + 1)
  _ensures((i < n && FEMU_TOML_ATOM_START(s[i])) ==>
           (return > i && (return == n || !FEMU_TOML_ATOM(s[return])) &&
            _forall(size_t j, (i <= j && j < return) ==> FEMU_TOML_ATOM(s[j]))))
  _ensures((i < n && FEMU_TOML_BLANK(s[i]) && return > i) ==>
           (return < n && FEMU_TOML_ATOM_START(s[return]) && _forall(size_t j, (i <= j && j < return) ==> FEMU_TOML_BLANK(s[j]))))
  _ensures((i < n && s[i] != 46 && !FEMU_TOML_ATOM_START(s[i]) && !FEMU_TOML_BLANK(s[i])) ==> return == i)
  _ensures((return == i && i < n) ==> FEMU_TOML_SCALAR_STOP(s, n, i))
  _ensures(_forall(size_t j, (i <= j && j < return) ==> FEMU_TOML_SCALAR_BYTE(s[j])))
  _ensures(_forall(size_t j, (i <= j && j < return) ==> FEMU_TOML_QUOTE_OK(s, i, j)))
  _ensures(_forall(size_t j, (i <= j && j < return) ==> FEMU_TOML_BLANK_OK(s, n, j)))
  _ensures(return > i ==> (!FEMU_TOML_BLANK(s[return - 1]) || (return < n && FEMU_TOML_ATOM_START(s[return]))))
  _ensures((return > i && return < n && FEMU_TOML_ATOM(s[return])) ==> !FEMU_TOML_ATOM(s[return - 1]))
{
  if (i == n) return i;
  uint8_t ch = s[i];
  if (ch == '.') return i + 1U;
  if (femu_toml_atom_start(ch)) return femu_toml_atom_end(s, n, i);
  if (ch != ' ' && ch != '\t') return i;
  size_t j = femu_toml_blank_end(s, n, i);
  if (j == n || !femu_toml_atom_start(s[j])) return i;
  return j;
}

/* The end of the unquoted scalar at `at` (toml_parser 1.1.5): atoms, `.` tokens, and blanks that another atom
 * follows. Inside it a quote only continues an atom and every blank leads to an atom; it does not end in a blank and
 * stops where no piece starts. These fix the end: an earlier or later end would break one of them. */
static inline size_t femu_toml_scalar_end(_array const uint8_t *s, size_t n, size_t at)
  _requires(at <= n && n <= s._length)
  _ensures(at <= return && return <= n)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_TOML_SCALAR_BYTE(s[j])))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_TOML_QUOTE_OK(s, at, j)))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_TOML_BLANK_OK(s, n, j)))
  _ensures(return > at ==> !FEMU_TOML_BLANK(s[return - 1]))
  _ensures(return < n ==> FEMU_TOML_SCALAR_STOP(s, n, return))
  _ensures((return > at && return < n && FEMU_TOML_ATOM(s[return])) ==> !FEMU_TOML_ATOM(s[return - 1]))
{
  size_t i = at;
  size_t next = femu_toml_scalar_step(s, n, at);
  while (next > i)
    _invariant(at <= i && i <= next && next <= n && n <= s._length)
    _invariant(_forall(size_t j, (at <= j && j < next) ==> FEMU_TOML_SCALAR_BYTE(s[j])))
    _invariant(_forall(size_t j, (at <= j && j < next) ==> FEMU_TOML_QUOTE_OK(s, at, j)))
    _invariant(_forall(size_t j, (at <= j && j < next) ==> FEMU_TOML_BLANK_OK(s, n, j)))
    _invariant((next == i && i < n) ==> FEMU_TOML_SCALAR_STOP(s, n, i))
    _invariant(next > at ==> (!FEMU_TOML_BLANK(s[next - 1]) || (next < n && FEMU_TOML_ATOM_START(s[next]))))
    _invariant((next > at && next < n && FEMU_TOML_ATOM(s[next])) ==> !FEMU_TOML_ATOM(s[next - 1]))
    _decreases(n - i)
  {
    i = next;
    next = femu_toml_scalar_step(s, n, i);
  }
  return i;
}

/* The first space at or after `start`, or `n`. */
static inline size_t femu_toml_space_at(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> s[return] == 32)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> s[j] != 32))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> s[j] != 32))
    _decreases(n - i)
  {
    if (s[i] == ' ') return i;
    i++;
  }
  return i;
}

/* Whether the reference decodes `s[at..end)` as a datetime: an optional sign (only when no space follows in
 * the scalar), then digits followed by `-` or `:`. `*digits` is where the digit run stops. */
static inline bool femu_toml_scalar_is_datetime(_array const uint8_t *s, size_t at, size_t end, _out size_t *digits)
  _requires(at < end && end <= s._length)
  _ensures((_specint)at <= (_specint)*digits && *digits <= end)
  _ensures((s[at] == 43 || s[at] == 45) ==> *digits >= at + 1)
  _ensures(_forall(size_t j, (at + ((s[at] == 43 || s[at] == 45) ? 1 : 0) <= j && j < *digits) ==> FEMU_TOML_DIGIT(s[j])))
  _ensures(*digits < end ==> !FEMU_TOML_DIGIT(s[*digits]))
  _ensures(return == (*digits > at + ((s[at] == 43 || s[at] == 45) ? 1 : 0) && *digits < end &&
                      (s[*digits] == 45 || s[*digits] == 58) &&
                      ((s[at] == 43 || s[at] == 45) ==> _forall(size_t j, (at <= j && j < end) ==> s[j] != 32))))
{
  size_t i = at;
  bool has_sign = s[at] == '+' || s[at] == '-';
  bool spaced = false;
  if (has_sign) {
    spaced = femu_toml_space_at(s, end, at) < end;
    i = at + 1U;
  }
  *digits = femu_decimal_end(s, end, i);
  if (spaced) return false;
  return *digits > i && *digits < end && (s[*digits] == '-' || s[*digits] == ':');
}

/* A two- or four-digit datetime field's value. */
static inline uint32_t femu_toml_dt_number(_array const uint8_t *s, size_t at, size_t len)
  _requires((len == 2 || len == 4) && at <= s._length && len <= s._length - at)
  _requires(_forall(size_t j, (at <= j && j < at + len) ==> FEMU_TOML_DIGIT(s[j])))
  _ensures(len == 2 ==> return == (s[at] - 48) * 10 + (s[at + 1] - 48))
  _ensures(len == 4 ==> return == (s[at] - 48) * 1000 + (s[at + 1] - 48) * 100 + (s[at + 2] - 48) * 10 + (s[at + 3] - 48))
{
  uint32_t v = (uint32_t)(s[at] - '0') * 10U + (uint32_t)(s[at + 1U] - '0');
  if (len == 4U) v = v * 100U + (uint32_t)(s[at + 2U] - '0') * 10U + (uint32_t)(s[at + 3U] - '0');
  return v;
}

#endif
