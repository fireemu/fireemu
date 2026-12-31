#ifndef FEMU_CLI_INIT_RULES_H
#define FEMU_CLI_INIT_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_init_absolute(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return == (a == 47 || (a == 92 && b == 92) ||
      (((a >= 65 && a <= 90) || (a >= 97 && a <= 122)) && b == 58 && (c == 47 || c == 92))))
{
  return a == '/' || (a == 92 && b == 92) ||
         (((a >= 'A' && a <= 'Z') || (a >= 'a' && a <= 'z')) && b == ':' && (c == '/' || c == 92));
}

/* Repeated value options report duplication even when no following argument exists. */
enum { FEMU_INIT_ASSIGN, FEMU_INIT_DUPLICATE, FEMU_INIT_MISSING };
static inline uint32_t femu_init_assignment(bool seen, bool takes_value, bool following)
  _ensures(return == (seen ? 1 : takes_value && !following ? 2 : 0))
{
  if (seen) return FEMU_INIT_DUPLICATE;
  return takes_value && !following ? FEMU_INIT_MISSING : FEMU_INIT_ASSIGN;
}

enum { FEMU_INIT_BAD_PROFILE, FEMU_INIT_STRICT, FEMU_INIT_EMULATOR };
static inline uint32_t femu_init_profile(bool prompt, bool empty, bool strict, bool emulator)
  _ensures(return == ((prompt && empty) || strict ? 1 : emulator ? 2 : 0))
{
  if ((prompt && empty) || strict) return FEMU_INIT_STRICT;
  return emulator ? FEMU_INIT_EMULATOR : FEMU_INIT_BAD_PROFILE;
}

static inline bool femu_init_interactive(int32_t interaction, bool terminals)
  _ensures(return == (interaction > 0 || (interaction == 0 && terminals)))
{
  if (interaction == 0) return terminals;
  return interaction > 0;
}

enum { FEMU_INIT_PROCEED, FEMU_INIT_CANCEL, FEMU_INIT_BAD_ANSWER };
static inline uint32_t femu_init_confirmation(bool no, bool nonempty, bool yes)
  _ensures(return == (no ? 1 : nonempty && !yes ? 2 : 0))
{
  if (no) return FEMU_INIT_CANCEL;
  return nonempty && !yes ? FEMU_INIT_BAD_ANSWER : FEMU_INIT_PROCEED;
}

/* Control characters use Rust escapes in diagnostics and TOML escapes in the file.
 * A short escape returns its second byte. 256 means to emit a Unicode escape. */
static inline uint32_t femu_init_escape(uint8_t c, bool quoted)
  _ensures(return == (c == 10 ? 110 : c == 13 ? 114 : c == 9 ? 116 : c < 32 || c == 127 ? 256 : quoted && (c == 34 || c == 92) ? c : 0))
{
  if (c == 10U) return 110U;
  if (c == 13U) return 114U;
  if (c == 9U) return 116U;
  if (c < 32U || c == 127U) return 256U;
  if (quoted && (c == 34U || c == 92U)) return c;
  return 0U;
}

/* A single-quoted string can carry a tab, but no other ASCII control, DEL, or apostrophe. */
#define FEMU_INIT_LITERAL_BYTE(c) (((c) >= 32 || (c) == 9) && (c) != 127 && (c) != 39)
static inline bool femu_init_literal_allowed(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t j, j < n ==> FEMU_INIT_LITERAL_BYTE(s[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_INIT_LITERAL_BYTE(s[j])))
    _decreases(n - i)
  {
    if (!FEMU_INIT_LITERAL_BYTE(s[i])) return false;
    i++;
  }
  return true;
}

static inline uint64_t femu_init_quote_capacity(uint64_t n, uint64_t limit)
  _requires(limit >= 3)
  _ensures((_specint)return == (6 * (_specint)n + 3 > (_specint)limit ? 0 : 6 * (_specint)n + 3))
{
  if (n > (limit - 3U) / 6U) return 0U;
  return n * 6U + 3U;
}

/* The reader never asks realloc for a wrapped size or a zero-byte allocation. */
static inline size_t femu_init_grow(size_t cap, size_t limit)
  _requires(limit >= 8192)
  _ensures((_specint)return == (cap == 0 ? 8192 : 2 * (_specint)cap > (_specint)limit ? 0 : 2 * (_specint)cap))
{
  if (cap == 0U) return 8192U;
  if (cap > limit / 2U) return 0U;
  return cap + cap;
}

enum { FEMU_INIT_REPLACE, FEMU_INIT_EXISTS, FEMU_INIT_LINK, FEMU_INIT_NOT_FILE };
static inline uint32_t femu_init_target(bool force, bool link, bool regular)
  _ensures(return == (!force ? 1 : link ? 2 : !regular ? 3 : 0))
{
  if (!force) return FEMU_INIT_EXISTS;
  if (link) return FEMU_INIT_LINK;
  return regular ? FEMU_INIT_REPLACE : FEMU_INIT_NOT_FILE;
}

/* Only completed siblings can be published. An exclusive link leaves the sibling for cleanup. */
enum { FEMU_INIT_ABORT, FEMU_INIT_EXCLUSIVE, FEMU_INIT_RENAME };
static inline uint32_t femu_init_publication(bool failed, bool force)
  _ensures(return == (failed ? 0 : force ? 2 : 1))
{
  if (failed) return FEMU_INIT_ABORT;
  return force ? FEMU_INIT_RENAME : FEMU_INIT_EXCLUSIVE;
}

/* Preserve the parser's specific reasons before interpreting the surrounding punctuation. */
enum {
  FEMU_INIT_EXPECT_VALUE, FEMU_INIT_EOF_VALUE, FEMU_INIT_TRAILING, FEMU_INIT_BAD_ESCAPE,
  FEMU_INIT_TOO_DEEP, FEMU_INIT_RANGE, FEMU_INIT_EXPECT_KEY, FEMU_INIT_EOF_OBJECT,
  FEMU_INIT_COMMA, FEMU_INIT_IDENTIFIER
};
static inline uint32_t femu_init_parse_reason(uint32_t error, uint8_t before, uint8_t at, bool eof)
  _ensures(return == (error == 5 ? 2 : error == 7 ? 3 : error == 12 ? 4 : error == 11 ? 5 :
                      before == 123 ? (eof ? 7 : 6) : before == 44 && (at == 125 || at == 93) ? 8 :
                      at == 110 || at == 102 || at == 116 ? 9 : eof ? 1 : 0))
{
  if (error == 5U) return FEMU_INIT_TRAILING;
  if (error == 7U) return FEMU_INIT_BAD_ESCAPE;
  if (error == 12U) return FEMU_INIT_TOO_DEEP;
  if (error == 11U) return FEMU_INIT_RANGE;
  if (before == 123U) return eof ? FEMU_INIT_EOF_OBJECT : FEMU_INIT_EXPECT_KEY;
  if (before == 44U && (at == 125U || at == 93U)) return FEMU_INIT_COMMA;
  if (at == 110U || at == 102U || at == 116U) return FEMU_INIT_IDENTIFIER;
  return eof ? FEMU_INIT_EOF_VALUE : FEMU_INIT_EXPECT_VALUE;
}

/* Count the matching prefix of a JSON keyword without looking past either input. */
static inline size_t femu_init_ident_end(_array const uint8_t *text, size_t n, size_t from, _array const uint8_t *word, size_t len)
  _requires(n <= text._length && from <= n && len <= word._length)
  _ensures(from <= return && return <= n && return - from <= len)
  _ensures(return == n || return - from == len || text[return] != word[return - from])
  _ensures(_forall(size_t j, from <= j && j < return ==> text[j] == word[j - from]))
{
  size_t i = from;
  while (i < n && i - from < len)
    _invariant(from <= i && i <= n && n <= text._length && i - from <= len && len <= word._length)
    _invariant(_forall(size_t j, from <= j && j < i ==> text[j] == word[j - from]))
    _decreases(n - i)
  {
    if (text[i] != word[i - from]) return i;
    i++;
  }
  return i;
}

static inline bool femu_init_import_options(bool project, bool bundle, bool quota, bool write_file, bool output, bool wizard)
  _ensures(return == (!(project && bundle) && (!quota || project) && !(write_file && output) && ((project || bundle) ? !wizard : (!write_file && !output))))
{
  if (project && bundle) return false;
  if (quota && !project) return false;
  if (write_file && output) return false;
  if (project || bundle) return !wizard;
  return !write_file && !output;
}

#endif
