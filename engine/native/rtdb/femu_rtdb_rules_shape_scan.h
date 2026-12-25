#ifndef FEMU_RTDB_RULES_SHAPE_SCAN_H
#define FEMU_RTDB_RULES_SHAPE_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_RTDB_ATOM_LITERAL 0U
#define FEMU_RTDB_ATOM_CLASS 1U
#define FEMU_RTDB_ATOM_EMPTY 2U
#define FEMU_RTDB_ATOM_GROUP 3U
#define FEMU_RTDB_ATOM_ESCAPE 4U
#define FEMU_RTDB_ATOM_SHORT 5U

/* An empty group is an atom of its own. Only a nonempty group opens a new nesting level. */
static inline uint8_t femu_rtdb_shape_atom(_array const uint32_t *s, size_t n, size_t i)
  _requires(s._length == n && i < n)
  _ensures(return == (s[i] == 91 ? 1 : s[i] == 40 ? (i + 1 < n && s[i + 1] == 41 ? 2 : 3) :
                      s[i] == 92 ? (i + 1 < n ? 4 : 5) : 0))
  _ensures(return == 2 || return == 4 ==> i + 1 < n)
{
  if (s[i] == '[') return FEMU_RTDB_ATOM_CLASS;
  if (s[i] == '(') return i + 1U < n && s[i + 1U] == ')' ? FEMU_RTDB_ATOM_EMPTY : FEMU_RTDB_ATOM_GROUP;
  if (s[i] == '\\') return i + 1U < n ? FEMU_RTDB_ATOM_ESCAPE : FEMU_RTDB_ATOM_SHORT;
  return FEMU_RTDB_ATOM_LITERAL;
}

#define FEMU_RTDB_FOLLOW_NEXT 0U
#define FEMU_RTDB_FOLLOW_OR 1U
#define FEMU_RTDB_FOLLOW_POP 2U
#define FEMU_RTDB_FOLLOW_EXTRA 3U
#define FEMU_RTDB_FOLLOW_MISSING 4U
#define FEMU_RTDB_FOLLOW_SPACE 5U
#define FEMU_RTDB_FOLLOW_DONE 6U

/* Check parentheses before consulting the automaton's missing whitespace class, even at the end of the pattern. */
static inline uint8_t femu_rtdb_shape_follow(_array const uint32_t *s, size_t n, size_t i, size_t depth, bool space)
  _requires(s._length == n && i <= n)
  _ensures(return == (i == n ? (depth > 0 ? 4 : space ? 5 : 6) :
                      s[i] == 124 ? 1 : s[i] == 41 ? (depth > 0 ? 2 : 3) : 0))
  _ensures(return == 2 ==> depth > 0 && i < n)
  _ensures(return == 1 ==> i < n)
{
  if (i == n) {
    if (depth > 0U) return FEMU_RTDB_FOLLOW_MISSING;
    return space ? FEMU_RTDB_FOLLOW_SPACE : FEMU_RTDB_FOLLOW_DONE;
  }
  if (s[i] == '|') return FEMU_RTDB_FOLLOW_OR;
  if (s[i] == ')') return depth > 0U ? FEMU_RTDB_FOLLOW_POP : FEMU_RTDB_FOLLOW_EXTRA;
  return FEMU_RTDB_FOLLOW_NEXT;
}

/* Strip anchors from the body, accounting for a possible one-character pattern. Empty input may have no backing storage. */
static inline size_t femu_rtdb_shape_body(size_t n, uint32_t first, uint32_t last, _out bool *start, _out bool *end)
  _ensures(*start == (n > 0 && first == 94))
  _ensures(*end == (n > (*start ? 1 : 0) && last == 36))
  _ensures(return <= n && (_specint)return + (*start ? 1 : 0) + (*end ? 1 : 0) == (_specint)n)
{
  *start = n > 0U && first == '^';
  size_t len = *start ? n - 1U : n;
  *end = len > 0U && last == '$';
  return *end ? len - 1U : len;
}

/* Two characters per missing anchor, plus one spare slot in the wrapped allocation. */
static inline size_t femu_rtdb_shape_slots(size_t body, bool start, bool end, size_t limit)
  _ensures((return == 0) == ((_specint)body + (start ? 0 : 2) + (end ? 0 : 2) + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)body + (start ? 0 : 2) + (end ? 0 : 2) + 1))
{
  size_t extra = 1U;
  if (!start) extra += 2U;
  if (!end) extra += 2U;
  if (extra > limit || body > limit - extra) return 0U;
  return body + extra;
}

#define FEMU_RTDB_PATTERN_SKIP 0U
#define FEMU_RTDB_PATTERN_LINE 1U
#define FEMU_RTDB_PATTERN_ESCAPE 2U
#define FEMU_RTDB_PATTERN_CLOSE 3U
#define FEMU_RTDB_PATTERN_CLASS 4U
#define FEMU_RTDB_PATTERN_PLAIN 5U

/* A slash closes the expression only outside a character class. The reader consumes escaped characters separately. */
static inline uint8_t femu_rtdb_shape_step(uint32_t c, bool format, bool in_class)
  _ensures(return == (format ? 0 : c == 10 || c == 13 || c == 8232 || c == 8233 ? 1 : c == 92 ? 2 :
                      c == 47 && !in_class ? 3 : c == 91 || (c != 93 && in_class) ? 4 : 5))
{
  if (format) return FEMU_RTDB_PATTERN_SKIP;
  if (c == '\n' || c == '\r' || c == 0x2028U || c == 0x2029U) return FEMU_RTDB_PATTERN_LINE;
  if (c == '\\') return FEMU_RTDB_PATTERN_ESCAPE;
  if (c == '/' && !in_class) return FEMU_RTDB_PATTERN_CLOSE;
  if (c == '[' || (c != ']' && in_class)) return FEMU_RTDB_PATTERN_CLASS;
  return FEMU_RTDB_PATTERN_PLAIN;
}

#define FEMU_RTDB_FLAG_NONE 0U
#define FEMU_RTDB_FLAG_IGNORE 1U
#define FEMU_RTDB_FLAG_REFUSED 2U
#define FEMU_RTDB_FLAG_SYNTAX 3U

/* Unsupported letters are syntax errors even after a recognized flag which the rules checker will refuse. */
static inline uint8_t femu_rtdb_shape_flag(uint8_t previous, uint32_t c)
  _ensures(return == (c != 103 && c != 105 && c != 109 && c != 121 ? 3 : previous == 0 && c == 105 ? 1 : 2))
{
  if (c != 'g' && c != 'i' && c != 'm' && c != 'y') return FEMU_RTDB_FLAG_SYNTAX;
  if (previous == FEMU_RTDB_FLAG_NONE && c == 'i') return FEMU_RTDB_FLAG_IGNORE;
  return FEMU_RTDB_FLAG_REFUSED;
}

#endif
