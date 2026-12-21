/* The expression language of Realtime Database rules: tokens and syntax
 * (fireemu-core-database/src/rules/parse.rs).
 *
 * It is a small subset of JavaScript expressions, read as the official emulator's JavaScript reader (Rhino 1.7R4 on
 * Java 21) reads them: the tokens, the places of its errors and its texts are the official emulator's. Positions are
 * character offsets into the expression; femu_rtdb_rules_file.c maps them to the line and column of the rules file.
 *
 * The parser recurses once per level of nesting, which `depth` bounds at FEMU_RTDB_RULES_MAX_EXPRESSION_DEPTH; the
 * tree lives in one array of nodes, so freeing it never recurses. */

/* First, before any header that defines another `_include_pulse` spec module: PAL opens every spec module defined
 * earlier in a translation unit inside the later ones, and this module must read the same here as in its own header's
 * kernel. */
#include "femu_rtdb_bytes.h"
#include "femu_rtdb_rules_lex_scan.h"

#include "femu_rtdb_rules.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_dec2flt.h"

#include "femu_rtdb_rules_java_chars.h"
#include "femu_rtdb_rules_parse_scan.h"
#include "femu_rtdb_rules_punct_scan.h"
#include "femu_rtdb_rules_token_scan.h"
#include "femu_rtdb_rules_file_scan.h"
#include "femu_rtdb_rules_lexer_scan.h"
#include "femu_rtdb_rules_output_scan.h"
#include "femu_rtdb_rules_parser_scan.h"
#include "femu_rtdb_rules_shape_scan.h"
#include "femu_rtdb_rules_sizing_scan.h"
#include "femu_rtdb_rules_state_scan.h"

/* --- Character classes --- */

bool femu_rtdb_rules_java_space_separator(uint32_t cp) {
  _ghost_stmt(RtdbJavaSpaceSeparatorRanges.apart ());
  FEMU_RTDB_RULES_RANGES_SEARCH(kFemuRtdbRulesJavaSpaceSeparator, FEMU_RTDB_RULES_JAVA_SPACE_SEPARATOR_COUNT, cp);
}

bool femu_rtdb_rules_java_format(uint32_t cp) {
  _ghost_stmt(RtdbJavaFormatRanges.apart ());
  FEMU_RTDB_RULES_RANGES_SEARCH(kFemuRtdbRulesJavaFormat, FEMU_RTDB_RULES_JAVA_FORMAT_COUNT, cp);
}

/* Whether `c` ends a line (and so a string literal or a `//` comment). */
static bool is_line_terminator(uint32_t c)
  _ensures(return == (c == 10 || c == 13 || c == 8232 || c == 8233))
{
  return c == '\n' || c == '\r' || c == 0x2028U || c == 0x2029U;
}

static bool is_ascii_digit(uint32_t c)
  _ensures(return == (c >= 48 && c <= 57))
{
  return c >= '0' && c <= '9';
}

static bool is_ascii_alpha(uint32_t c)
  _ensures(return == ((c >= 97 && c <= 122) || (c >= 65 && c <= 90)))
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool is_octal_digit(uint32_t c)
  _ensures(return == (c >= 48 && c <= 55))
{
  return c >= '0' && c <= '7';
}

/* --- Tokens --- */

/* The texts of femu_rtdb_rules_punct_t. */
#define PUNCT_COUNT ((uint8_t)FEMU_RTDB_RULES_PUNCT_COUNT)
#define PUNCT_TEXT(name, text) text,
static const char *const kPunct[FEMU_RTDB_RULES_PUNCT_COUNT] = {FEMU_RTDB_RULES_PUNCTS(PUNCT_TEXT)};

/* The words the reader treats as keywords: a name spelling one with a `\u` escape has its last character escaped
 * again (`true` is the name `true`), as Rhino 1.7R4 does. */
static const char *const kKeywords[] = {
    "break",    "case",     "catch",        "const",     "continue",   "debugger", "default",   "delete",
    "do",       "else",     "export",       "false",     "finally",    "for",      "function",  "if",
    "import",   "in",       "instanceof",   "new",       "null",       "return",   "switch",    "this",
    "throw",    "true",     "try",          "typeof",    "var",        "void",     "while",     "with",
    "abstract", "boolean",  "byte",         "char",      "class",      "double",   "enum",      "extends",
    "final",    "float",    "goto",         "implements", "int",       "interface", "long",     "native",
    "package",  "private",  "protected",    "public",    "short",      "static",   "super",     "synchronized",
    "throws",   "transient", "volatile",    "let",       "yield",
};

typedef struct {
  uint8_t kind;  /* tok_kind_t */
  uint8_t punct; /* femu_rtdb_rules_punct_t */
  uint8_t ignore_case;
  uint32_t start;
  uint32_t text_off;
  uint32_t text_len;
  double number;
} token_t;

typedef struct {
  _array const uint32_t *chars;
  size_t n;
  size_t at;
  /* Whether a line ended in the space before the token read last. */
  bool newline;

  /* The next token, whether a line ended before it, and where the reader stands after it. */
  bool has_peek;
  token_t peek_tok;
  bool peek_newline;
  size_t peek_end;
  /* Whether a `/` at the next token starts a regular expression. */
  bool regex_next;
  /* How deep the operand being read is nested. */
  uint32_t depth;
  /* Where the token read last ends. */
  size_t last_end;

  /* The refusal the rules check reports once the whole expression is read: the outermost, leftmost one. */
  bool refused;
  uint32_t refusal_at;
  uint32_t refusal_end;
  char *refusal_message;

  femu_rtdb_rules_expr_t *nodes;
  uint32_t node_count;
  uint32_t node_cap;
  uint8_t *pool;
  uint32_t pool_len;
  uint32_t pool_cap;
  uint16_t *units; /* scratch of the string literal being read */
  size_t unit_cap;
  uint32_t *scratch; /* scratch of the regular expression being read */
  size_t scratch_cap;

  bool failed; /* an error or an allocation failure stopped the parse */
  bool oom;
  uint32_t error_at;
  bool error_second_unit;
  char *error_message;
} parser_t;

/* --- Errors and storage --- */

static char *format_message(const char *format, ...) {
  va_list args;
  va_start(args, format);
  va_list copy;
  va_copy(copy, args);
  int len = vsnprintf(NULL, 0, format, args);
  va_end(args);
  char *text = len < 0 ? NULL : (char *)femu_rtdb_rules_alloc((size_t)len + 1U);
  if (text != NULL) vsnprintf(text, (size_t)len + 1U, format, copy);
  va_end(copy);
  return text;
}

static void fail_oom(parser_t *p)
  _ensures(p->failed && p->oom)
{
  p->failed = true;
  p->oom = true;
}

/* Stops the parse with `message` (owned) at `at`. */
static void fail_owned(parser_t *p, size_t at, bool second_unit, char *message) {
  if (p->failed) {
    free(message);
    return;
  }
  p->failed = true;
  if (message == NULL) {
    p->oom = true;
    return;
  }
  p->error_at = (uint32_t)at;
  p->error_second_unit = second_unit;
  p->error_message = message;
}

static void fail_at(parser_t *p, size_t at, const char *message) {
  fail_owned(p, at, false, format_message("%s", message));
}

/* "illegal character", reported where the reader stands after reading `c` at `at`: a character outside the Basic
 * Multilingual Plane, which the reader takes one unit at a time, is illegal at its first unit. */
static void fail_illegal(parser_t *p, size_t at, uint32_t c) {
  if (femu_rtdb_rules_utf16_len(c) == 2U) {
    fail_owned(p, at, true, format_message("illegal character"));
  } else {
    fail_at(p, at + 1U, "illegal character");
  }
}

/* Records a refusal of the node at `at..end` (`message` owned): of several, the outermost, leftmost one is kept, the
 * first recorded among equals. */
static void refuse(parser_t *p, size_t at, size_t end, char *message) {
  if (message == NULL) {
    fail_oom(p);
    return;
  }
  bool better = femu_rtdb_parser_refusal(p->refused, p->refusal_at, p->refusal_end, at, end);
  if (!better) {
    free(message);
    return;
  }
  free(p->refusal_message);
  p->refused = true;
  p->refusal_at = (uint32_t)at;
  p->refusal_end = (uint32_t)end;
  p->refusal_message = message;
}

static bool pool_reserve(parser_t *p, size_t extra) {
  if (p->failed) return false;
  size_t need = femu_rtdb_lexer_pool_need(p->pool_len, extra, SIZE_MAX);
  if (need == 0U) {
    fail_oom(p);
    return false;
  }
  if (need <= p->pool_cap) return true;
  size_t cap = femu_rtdb_rules_buffer_cap(p->pool_cap, 64U, need, UINT32_MAX);
  uint8_t *grown = cap == 0U ? NULL : (uint8_t *)femu_rtdb_rules_realloc(p->pool, cap);
  if (grown == NULL) {
    fail_oom(p);
    return false;
  }
  p->pool = grown;
  p->pool_cap = (uint32_t)cap;
  return true;
}

static bool pool_push_byte(parser_t *p, uint8_t byte) {
  if (!pool_reserve(p, 1U)) return false;
  p->pool[p->pool_len++] = byte;
  return true;
}

/* Appends the UTF-8 of `cp`; a surrogate is written as its three bytes (WTF-8). */
static bool pool_push_cp(parser_t *p, uint32_t cp) {
  if (!pool_reserve(p, 4U)) return false;
  p->pool_len += femu_rtdb_lexer_utf8(cp, p->pool + p->pool_len);
  return true;
}

static bool units_push(parser_t *p, size_t *len, uint32_t unit) {
  if (*len == p->unit_cap) {
    size_t cap = femu_rtdb_rules_grow(p->unit_cap, 32U, SIZE_MAX / sizeof(*p->units));
    uint16_t *grown = cap == 0U ? NULL : (uint16_t *)femu_rtdb_rules_realloc(p->units, cap * sizeof(*grown));
    if (grown == NULL) {
      fail_oom(p);
      return false;
    }
    p->units = grown;
    p->unit_cap = cap;
  }
  p->units[(*len)++] = (uint16_t)unit;
  return true;
}

/* Appends the UTF-16 units of the scalar value `cp`. */
static bool units_push_cp(parser_t *p, size_t *len, uint32_t cp) {
  uint32_t first, last;
  bool pair = femu_rtdb_lexer_split(cp, &first, &last);
  return units_push(p, len, first) && (!pair || units_push(p, len, last));
}

static bool scratch_push(parser_t *p, size_t *len, uint32_t c) {
  if (*len == p->scratch_cap) {
    size_t cap = femu_rtdb_rules_grow(p->scratch_cap, 32U, SIZE_MAX / sizeof(*p->scratch));
    uint32_t *grown = cap == 0U ? NULL : (uint32_t *)femu_rtdb_rules_realloc(p->scratch, cap * sizeof(*grown));
    if (grown == NULL) {
      fail_oom(p);
      return false;
    }
    p->scratch = grown;
    p->scratch_cap = cap;
  }
  p->scratch[(*len)++] = c;
  return true;
}

/* --- Lexer --- */

static bool has_char(const parser_t *p, size_t at)
  _ensures(return == (at < p->n))
{
  return at < p->n;
}

/* The first index from `i` on that holds no format character. */
/* The text the reader reads, as the F* specifications of femu_rtdb_rules_lex_scan.h see it. */
#define PARSER_TEXT(p) (reveal own_##p).own_chars

static size_t past_format(const parser_t *p, size_t i)
  _requires(p->chars._length == p->n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.past_format PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(i))))
  _ensures(i <= return && (i <= p->n ==> return <= p->n))
{
  return femu_rtdb_lex_past_format(p->chars, p->n, i);
}

static void skip_format(parser_t *p)
  _requires(p->chars._length == p->n)
  _ensures(p->n == _old(p->n) && p->chars._length == p->n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(p->at) = RtdbRulesLex.past_format PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(_old(p->at)))))
{
  p->at = past_format(p, p->at);
}

/* Skips white space and comments, which JavaScript reads anywhere: `//` to the end of the line and block comments.
 * The reader skips format characters while it reads the comment marks too. */
static bool skip_space(parser_t *p)
  _requires(p->chars._length == p->n && p->at <= p->n)
  _ensures(p->n == _old(p->n) && p->chars._length == p->n)
  _ensures(_old(p->at) <= p->at && p->at <= p->n)
  _ensures(!return ==> (p->at == _old(p->at) && p->newline == _old(p->newline)))
  _ensures((_Bool)_inline_pulse((if $(return) then SizeT.v $(p->at) else (-1)) =
                                 RtdbRulesLex.space_end PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(_old(p->at)))))
  _ensures((_Bool)_inline_pulse($(return) ==> ((if $(p->newline) then 1 else 0) =
                                 (if $(_old(p->newline)) then 1 else RtdbRulesLex.space_newline PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(_old(p->at)))))))
{
  bool newline;
  bool closed;
  size_t end = femu_rtdb_lex_space_end(p->chars, p->n, p->at, &newline, &closed);
  if (!closed) return false;
  bool had_newline = p->newline;
  p->newline = had_newline || newline;
  p->at = end;
  return true;
}

/* Whether the character `ahead` places on, format characters skipped, is a digit. */
static bool peek_digit(const parser_t *p, size_t ahead)
  _requires(p->chars._length == p->n && p->at <= p->n && ahead <= 2 && (_specint)p->n + 2 <= 18446744073709551615)
  _ensures(return == (_Bool)_inline_pulse(let a = RtdbRulesLex.past_format PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(p->at + ahead)) in
                                          a < SizeT.v $(p->n) && 48 <= RtdbRulesLex.ch PARSER_TEXT(p) a && RtdbRulesLex.ch PARSER_TEXT(p) a <= 57))
{
  return femu_rtdb_lex_digit_ahead(p->chars, p->n, p->at + ahead);
}

/* Where the official emulator's parser stands after a token that ends at `end` and needed a character of lookahead
 * to end: one past it, unless that is the end of the text. */
static size_t after_lookahead(const parser_t *p, size_t end)
  _requires(p->chars._length == p->n && end <= p->n)
  _ensures((_Bool)_inline_pulse(let a = RtdbRulesLex.past_format PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(end)) in
                                SizeT.v $(return) = (if a < SizeT.v $(p->n) then a + 1 else a)))
  _ensures(end <= return && return <= p->n)
{
  return femu_rtdb_lex_after_lookahead(p->chars, p->n, end);
}

static bool is_radix_digit(uint32_t c, uint32_t radix)
  _ensures(radix == 16 ==> return == ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)))
  _ensures(radix != 16 ==> return == (c >= 48 && c <= 57))
{
  if (radix == 16U) return femu_rtdb_rules_hex_value(c) < 16U;
  return is_ascii_digit(c);
}

/* Appends the digits at the reader's place (each read past format characters) to the pool; the count taken. */
static size_t lex_digits(parser_t *p, uint32_t radix) {
  size_t taken = 0U;
  for (;;) {
    size_t saved = p->at;
    skip_format(p);
    if (has_char(p, p->at) && is_radix_digit(p->chars[p->at], radix)) {
      if (!pool_push_byte(p, (uint8_t)p->chars[p->at])) return taken;
      p->at++;
      taken++;
    } else {
      p->at = saved;
      return taken;
    }
  }
}

/* Takes the next character, read past format characters, when it is `a` or `b`; 0 otherwise. */
static uint32_t lex_next_is(parser_t *p, uint32_t a, uint32_t b)
  _requires(p->chars._length == p->n && p->at <= p->n)
  _ensures(p->n == _old(p->n) && p->chars._length == p->n)
  _ensures((_Bool)_inline_pulse(let q = RtdbRulesLex.past_format PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(_old(p->at))) in
                                let c = RtdbRulesLex.ch PARSER_TEXT(p) q in
                                if q < SizeT.v $(p->n) && (c = FStar.UInt32.v $(a) || c = FStar.UInt32.v $(b))
                                then FStar.UInt32.v $(return) = c && SizeT.v $(p->at) = q + 1
                                else FStar.UInt32.v $(return) = 0 && SizeT.v $(p->at) = SizeT.v $(_old(p->at))))
{
  uint32_t taken;
  p->at = femu_rtdb_lex_next_is(p->chars, p->n, p->at, a, b, &taken);
  return taken;
}

/* A number: decimal (`1`, `1.5`, `.5`, `1.`, `1e3`), hexadecimal (`0x10`) or legacy octal (`010`). The digits are
 * collected past the end of the pool and dropped again. */
static bool lex_number(parser_t *p, size_t start, token_t *out) {
  uint32_t mark = p->pool_len;
  out->kind = TOK_NUMBER;
  out->start = (uint32_t)start;
  if (p->chars[p->at] == '0') {
    size_t saved = p->at;
    p->at++;
    if (lex_next_is(p, 'x', 'X') != 0U) {
      /* Read into a double, as there: any length, and `0x` alone is NaN. */
      size_t count = lex_digits(p, 16U);
      if (p->failed) return false;
      out->number = count == 0U ? (double)NAN : femu_rtdb_rules_radix_value(p->pool + mark, count, 16U);
      p->pool_len = mark;
      return true;
    }
    size_t count = lex_digits(p, 10U);
    if (p->failed) return false;
    if (count != 0U) {
      size_t bad = femu_rtdb_lexer_bad_octal(p->pool + mark, count);
      if (bad < count) {
        /* The official emulator refuses what its reader only warns about. */
        fail_owned(p, p->at, false,
                   format_message("illegal octal literal digit %c; interpreting it as a decimal digit", (int)p->pool[mark + bad]));
        return false;
      }
      out->number = femu_rtdb_rules_radix_value(p->pool + mark, count, 8U);
      p->pool_len = mark;
      return true;
    }
    p->at = saved;
  }
  (void)lex_digits(p, 10U);
  if (p->failed) return false;
  if (lex_next_is(p, '.', '.') != 0U) {
    if (!pool_push_byte(p, (uint8_t)'.')) return false;
    (void)lex_digits(p, 10U);
    if (p->failed) return false;
  }
  if (lex_next_is(p, 'e', 'E') != 0U) {
    if (!pool_push_byte(p, (uint8_t)'e')) return false;
    uint32_t sign = lex_next_is(p, '+', '-');
    if (sign != 0U && !pool_push_byte(p, (uint8_t)sign)) return false;
    size_t exponent = lex_digits(p, 10U);
    if (p->failed) return false;
    if (exponent == 0U) {
      fail_at(p, after_lookahead(p, p->at), "missing exponent");
      return false;
    }
  }
  /* The text is digits, at most one point and an exponent with digits, all of Rust's float grammar: femu_parse_f64
   * reads it as the reference's `text.parse::<f64>()` does, correctly rounded. */
  bool parsed = femu_parse_f64(p->pool + mark, p->pool_len - mark, &out->number);
  p->pool_len = mark;
  if (!parsed) {
    fail_at(p, after_lookahead(p, p->at), "invalid number");
    return false;
  }
  return true;
}

/* Moves the `len` UTF-16 units of the scratch into the pool as WTF-8; whether a surrogate stands alone in them. */
static bool units_to_pool(parser_t *p, size_t len, bool *lone) {
  *lone = false;
  for (size_t i = 0U; i < len; i++) {
    uint32_t unit = p->units[i];
    uint8_t kind = femu_rtdb_lexer_units(p->units, len, i);
    if (kind == FEMU_RTDB_LEX_PAIR) {
      unit = femu_rtdb_rules_surrogate_pair(unit, p->units[i + 1U]);
      i++;
    } else if (kind == FEMU_RTDB_LEX_LONE) {
      *lone = true;
    }
    if (!pool_push_cp(p, unit)) return false;
  }
  return true;
}

/* A string literal, with its escapes read as the official emulator's JavaScript reads them: `\n \t \r \b \f \v`,
 * `\xXX`, `\uXXXX`, legacy octal (`\101`, `\0`), and any other escaped character standing for itself (so an
 * incomplete `\u004` is `u004`). The literal is the UTF-16 units it spells, as Java holds a string. */
static bool lex_string(parser_t *p, size_t start, uint32_t quote, token_t *out) {
  p->at++;
  size_t len = 0U;
  for (;;) {
    if (!has_char(p, p->at)) {
      fail_at(p, p->n, "unterminated string literal");
      return false;
    }
    uint32_t c = p->chars[p->at++];
    uint8_t action = femu_rtdb_lexer_string_step(c, quote);
    if (action == FEMU_RTDB_LEX_CLOSER) break;
    if (action == FEMU_RTDB_LEX_NEWLINE) {
      /* A line ends the literal there (the reader has read the terminator: see on_line). */
      fail_at(p, p->at, "unterminated string literal");
      return false;
    }
    if (action == FEMU_RTDB_LEX_ORDINARY) {
      /* A format character in the body is kept, as there. */
      if (!units_push_cp(p, &len, c)) return false;
      continue;
    }
    /* After `\` the reader skips format characters, as it does everywhere but the body of a string. */
    skip_format(p);
    if (!has_char(p, p->at)) {
      fail_at(p, p->n, "unterminated string literal");
      return false;
    }
    uint32_t escaped = p->chars[p->at++];
    if (is_line_terminator(escaped)) {
      /* A line continuation adds nothing; `\r\n` is one. */
      if (escaped == '\r') {
        skip_format(p);
        if (has_char(p, p->at) && p->chars[p->at] == '\n') p->at++;
      }
      skip_format(p);
      continue;
    }
    uint32_t code;
    if (escaped == 'u' || escaped == 'x') {
      uint32_t digits[4];
      size_t count;
      if (!femu_rtdb_lex_hex(p->chars, p->n, p->at, escaped == 'u' ? 4U : 2U, digits, &count, &code, &p->at)) {
        if (!units_push(p, &len, escaped)) return false;
        for (size_t i = 0U; i < count; i++) {
          if (!units_push(p, &len, digits[i])) return false;
        }
        continue;
      }
    } else if (is_octal_digit(escaped)) {
      /* Up to three octal digits, at most \377. The reader looks one character past the escape, so format characters
       * after it are gone too. */
      size_t taken = 1U;
      code = escaped - '0';
      for (;;) {
        skip_format(p);
        if (has_char(p, p->at) && femu_rtdb_lexer_octal_step(p->chars[p->at], taken, &code)) {
          p->at++;
          taken++;
        } else {
          break;
        }
      }
    } else {
      code = escaped == 'v' ? 11U : femu_rtdb_file_escape(escaped);
    }
    if (!units_push_cp(p, &len, code)) return false;
  }
  bool lone;
  out->start = (uint32_t)start;
  out->text_off = p->pool_len;
  if (!units_to_pool(p, len, &lone)) return false;
  out->text_len = p->pool_len - out->text_off;
  out->kind = lone ? TOK_STR_UNITS : TOK_STR;
  return true;
}

/* --- The shape of a regular expression --- */

#define REGEX_ILLEGAL "Illegal regular expression, "
#define REGEX_ANCHOR REGEX_ILLEGAL "unescaped ^, ^ can only appear at the end of regular expressions"

/* The scan of the anchors below, as a function on the pattern: whether a `^` past the start or a `$` stands outside a
 * class before `len`, a `\` taking the character after it. */
_include_pulse(RtdbRulesAnchors,
  module S = FStar.Seq
  (* 1 when misplaced, 0 otherwise; `cls` is 1 inside a class. (No `bool`: the C preprocessor would rewrite it.) *)
  let rec misplaced (s: S.seq FStar.UInt32.t) (len: nat) (i: nat) (cls: nat)
    : Tot nat (decreases (if i < len then len - i else 0)) =
    if i >= len || len > S.length s then 0
    else
      let c = FStar.UInt32.v (S.index s i) in
      if c = 92 then misplaced s len (i + 2) cls
      else if c = 91 then misplaced s len (i + 1) 1
      else if c = 93 then misplaced s len (i + 1) 0
      else if (c = 94 && cls = 0 && i > 0) || (c = 36 && cls = 0) then 1
      else misplaced s len (i + 1) cls
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* How many `\` end the first `len` characters of `pattern`. */
static size_t regex_trailing_backslashes(_array const uint32_t *pattern, size_t len)
  _requires(len <= pattern._length)
  _ensures(return <= len)
  _ensures(_forall(size_t j, j < return ==> pattern[len - 1 - j] == 92))
  _ensures(return < len ==> pattern[len - 1 - return] != 92)
{
  size_t trailing = 0U;
  while (trailing < len && pattern[len - 1U - trailing] == '\\')
    _invariant(trailing <= len && len <= pattern._length)
    _invariant(_forall(size_t j, j < trailing ==> pattern[len - 1 - j] == 92))
    _decreases(len - trailing)
  {
    trailing++;
  }
  return trailing;
}

/* Whether a `^` past the start or a `$` stands outside a class in the first `len` characters of `pattern`. */
static bool regex_anchor_misplaced(_array const uint32_t *pattern, size_t len)
  _requires(len <= pattern._length)
  _ensures(return == (_Bool)_inline_pulse(RtdbRulesAnchors.misplaced (reveal val_pattern) (SizeT.v $(len)) 0 0 = 1))
{
  bool in_class = false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len + 1 && len <= pattern._length)
    _invariant((_Bool)_inline_pulse(RtdbRulesAnchors.misplaced (reveal val_pattern) (SizeT.v $(len)) 0 0 =
                                    RtdbRulesAnchors.misplaced (reveal val_pattern) (SizeT.v $(len)) (SizeT.v $(i)) (if $(in_class) then 1 else 0)))
    _decreases(len + 1 - i)
  {
    uint32_t c = pattern[i];
    if (!in_class && (c == '$' || (c == '^' && i > 0U))) return true;
    in_class = c == '[' ? true : (c == ']' ? false : in_class);
    i += c == '\\' ? 2U : 1U; /* a `\` takes the character after it */
  }
  return false;
}

/* What regex_check_anchors finds. */
#define REGEX_ANCHORS_OK 0U
#define REGEX_ANCHORS_DANGLING 1U  /* the pattern (its final `$` dropped) ends in an odd run of `\` */
#define REGEX_ANCHORS_MISPLACED 2U /* a `^` past the start or a `$` stands outside a class */

/* The pattern's length without its final `$`. */
#define REGEX_ANCHOR_BODY(pattern, len) ((len > 0 && pattern[len - 1] == 36) ? len - 1 : len)
/* `t` is the length of the run of `\` that ends the first `b` characters of `pattern`. */
#define REGEX_BACKSLASH_RUN(pattern, b, t)                                                                         \
  (t <= b && _forall(size_t j, j < t ==> pattern[b - 1 - j] == 92) && (t < b ==> pattern[b - 1 - t] != 92))

/* The anchors of a pattern, as the official emulator checks them: a final `$` is the end anchor (escaped or not, so
 * `/a\$/` leaves a dangling escape), and otherwise `^` may stand only first and `$` nowhere, outside a class. One of
 * REGEX_ANCHORS_OK, REGEX_ANCHORS_DANGLING (checked first) and REGEX_ANCHORS_MISPLACED. */
static uint32_t regex_check_anchors(_array const uint32_t *pattern, size_t len)
  _requires(len <= pattern._length)
  _ensures(return == 0 || return == 1 || return == 2)
  _ensures(_forall(size_t t, REGEX_BACKSLASH_RUN(pattern, REGEX_ANCHOR_BODY(pattern, len), t) ==>
                             ((return == 1) == (t % 2 == 1))))
  _ensures((return != 1 && len > 0 && pattern[len - 1] == 36) ==>
           ((return == 2) == (_Bool)_inline_pulse(RtdbRulesAnchors.misplaced (reveal val_pattern) (if SizeT.v $(len) > 0 then SizeT.v $(len) - 1 else 0) 0 0 = 1)))
  _ensures((return != 1 && !(len > 0 && pattern[len - 1] == 36)) ==>
           ((return == 2) == (_Bool)_inline_pulse(RtdbRulesAnchors.misplaced (reveal val_pattern) (SizeT.v $(len)) 0 0 = 1)))
{
  size_t body = len > 0U && pattern[len - 1U] == '$' ? len - 1U : len;
  if (regex_trailing_backslashes(pattern, body) % 2U == 1U) return REGEX_ANCHORS_DANGLING;
  if (regex_anchor_misplaced(pattern, body)) return REGEX_ANCHORS_MISPLACED;
  return REGEX_ANCHORS_OK;
}

typedef struct {
  _plain const uint32_t *chars;
  size_t n;
  _plain char *error; /* owned; set with `failed` */
  bool failed;
} shape_t;

/* The shape checks below, as functions on the pattern `s` of `n` characters: each gives what the C function returns
 * (a flag or an issue, the position a refusal names, and the end). Characters past the sequence read as -1. */
_include_pulse(RtdbRegexShape,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt32.t) (j: nat) : int = if j < S.length s then FStar.UInt32.v (S.index s j) else (-1)
  let is_digit (c: int) : nat = if 48 <= c && c <= 57 then 1 else 0
  let past_escape (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : nat = if i < n && ch s i = 92 then i + 1 else i
  let names_class (c: int) : nat = if c = 100 || c = 115 || c = 119 || c = 68 || c = 83 || c = 87 then 1 else 0
  (* (ok, end) of one class character at `i`. *)
  let char_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : nat & nat =
    let j = past_escape s n i in if j < n then (1, j + 1) else (0, j)
  (* (ok, end) of the rest of a range after the first character, which ends at `i`. *)
  let range_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : nat & nat =
    if not (i < n && ch s i = 45) then (1, i)
    else if i + 1 < n && ch s (i + 1) = 93 then (1, i + 1)
    else char_end s n (i + 1)
  (* (ok, end) of the class member at `i`. *)
  let member_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat) : nat & nat =
    if i + 1 < n && ch s i = 92 && names_class (ch s (i + 1)) = 1 then (1, i + 2)
    else
      let r = char_end s n (past_escape s n i) in
      if fst r = 0 then r else range_end s n (snd r)
  let rec digits_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (r: nat{i <= r /\ (i <= n ==> r <= n)}) (decreases (if i < n then n - i else 0)) =
    if i < n && is_digit (ch s i) = 1 then digits_end s n (i + 1) else i
  (* (issue, at, end): issue 0 with the end past the closing brace, or 1 or 2 with the end `i` and the position the refusal names. *)
  let count_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : r: (int & nat & nat){let (_, _, e) = r in i <= e /\ (i < n ==> e <= n)} =
    let after = digits_end s n (i + 1) in
    if after = i + 1 then (1, i + 1, i)
    else
      let e = if after < n && ch s after = 44 then digits_end s n (after + 1) else after in
      if e < n && ch s e = 125 then (0, 0, e + 1) else (2, e, i)
  let rep_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : r: (int & nat & nat){let (_, _, e) = r in i <= e /\ (i <= n ==> e <= n)} =
    if i >= n then (0, 0, i)
    else
      let c = ch s i in
      if c = 42 || c = 43 || c = 63 then (0, 0, i + 1)
      else if c = 123 then count_end s n i
      else (0, 0, i)
  let issue (r: int & nat & nat) : int = let (a, _, _) = r in a
  let place (r: int & nat & nat) : nat = let (_, b, _) = r in b
  let stop (r: int & nat & nat) : nat = let (_, _, e) = r in e
  let rec reps_end (s: S.seq FStar.UInt32.t) (n: nat) (i: nat)
    : Tot (int & nat & nat) (decreases (if i <= n then n - i else 0)) =
    let r = rep_end s n i in
    if stop r = i || i > n then r else reps_end s n (stop r)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

static bool shape_is(_array const uint32_t *chars, size_t n, size_t i, uint32_t c)
  _requires(n == chars._length)
  _ensures(return == (i < n && chars[i] == c))
{
  return i < n && chars[i] == c;
}

static void shape_fail(shape_t *s, char *message) {
  s->failed = true;
  s->error = message;
}

/* Where the character at `i` stands once an escaping `\` before it is passed. */
#define SHAPE_PAST_ESCAPE(chars, n, i) (((i) < (n) && (chars)[(i)] == 92) ? (i) + 1 : (i))

/* The end of one character of a class, which an optional `\` escapes; `*ok` false (and the place of the missing
 * character) at the end of the pattern. */
static size_t shape_class_char_end(_array const uint32_t *chars, size_t n, size_t i, _out bool *ok)
  _requires(n == chars._length && i <= n)
  _ensures(*ok == (SHAPE_PAST_ESCAPE(chars, n, i) < n))
  _ensures(*ok ==> return == SHAPE_PAST_ESCAPE(chars, n, i) + 1)
  _ensures(!*ok ==> return == SHAPE_PAST_ESCAPE(chars, n, i))
  _ensures(return <= n)
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.char_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = ((if $(*ok) then 1 else 0), SizeT.v $(return))))
{
  if (shape_is(chars, n, i, '\\')) i++;
  if (i >= n) {
    *ok = false;
    return i;
  }
  *ok = true;
  return i + 1U;
}

/* Whether `c`, after a `\` in a class, names a class: `d`, `s`, `w`, `D`, `S` or `W`. */
#define SHAPE_CLASS_NAME(c) ((c) == 100 || (c) == 115 || (c) == 119 || (c) == 68 || (c) == 83 || (c) == 87)

/* What follows the first character of a class member that ends at `i`: `-` and a second character make a range,
 * unless `]` follows the `-`. `*ok` false when the pattern ends where the second character is wanted. */
static size_t shape_range_end(_array const uint32_t *chars, size_t n, size_t i, _out bool *ok)
  _requires(n == chars._length && i <= n)
  _ensures(return <= n)
  _ensures(!(i < n && chars[i] == 45) ==> (*ok && return == i))
  _ensures((i < n && chars[i] == 45 && i + 1 < n && chars[i + 1] == 93) ==> (*ok && return == i + 1))
  _ensures((i < n && chars[i] == 45 && !(i + 1 < n && chars[i + 1] == 93)) ==>
           (*ok == (SHAPE_PAST_ESCAPE(chars, n, i + 1) < n) &&
            return == SHAPE_PAST_ESCAPE(chars, n, i + 1) + (*ok ? 1 : 0)))
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.range_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = ((if $(*ok) then 1 else 0), SizeT.v $(return))))
{
  *ok = true;
  if (!shape_is(chars, n, i, '-')) return i;
  if (shape_is(chars, n, i + 1U, ']')) return i + 1U;
  return shape_class_char_end(chars, n, i + 1U, ok);
}

/* The end of the class member at `i`: after a `\`, `d`, `s`, `w`, `D`, `S` or `W` names a class; otherwise one
 * character follows, itself optionally escaped, and then perhaps the rest of a range. `*ok` false when the pattern
 * ends where a character is wanted. */
static size_t shape_class_member_end(_array const uint32_t *chars, size_t n, size_t i, _out bool *ok)
  _requires(n == chars._length && i <= n)
  _ensures(return <= n)
  _ensures((i + 1 < n && chars[i] == 92 && SHAPE_CLASS_NAME(chars[i + 1])) ==> (*ok && return == i + 2))
  _ensures(!(i + 1 < n && chars[i] == 92 && SHAPE_CLASS_NAME(chars[i + 1])) &&
           SHAPE_PAST_ESCAPE(chars, n, SHAPE_PAST_ESCAPE(chars, n, i)) >= n ==>
           (!*ok && return == SHAPE_PAST_ESCAPE(chars, n, SHAPE_PAST_ESCAPE(chars, n, i))))
  _ensures(!(i + 1 < n && chars[i] == 92 && SHAPE_CLASS_NAME(chars[i + 1])) &&
           SHAPE_PAST_ESCAPE(chars, n, SHAPE_PAST_ESCAPE(chars, n, i)) < n ==>
           return > SHAPE_PAST_ESCAPE(chars, n, SHAPE_PAST_ESCAPE(chars, n, i)))
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.member_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = ((if $(*ok) then 1 else 0), SizeT.v $(return))))
{
  if (shape_is(chars, n, i, '\\')) {
    i++;
    if (i < n) {
      uint32_t c = chars[i];
      if (c == 'd' || c == 's' || c == 'w' || c == 'D' || c == 'S' || c == 'W') {
        *ok = true;
        return i + 1U;
      }
    }
  }
  i = shape_class_char_end(chars, n, i, ok);
  if (!*ok) return i;
  return shape_range_end(chars, n, i, ok);
}

/* The first index from `i` on that holds no ASCII digit. */
static size_t shape_digits_end(_array const uint32_t *chars, size_t n, size_t i)
  _requires(n == chars._length && i <= n)
  _ensures(i <= return && return <= n)
  _ensures(return < n ==> (chars[return] < 48 || chars[return] > 57))
  _ensures(_forall(size_t j, (i <= j && j < return) ==> (chars[j] >= 48 && chars[j] <= 57)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) = RtdbRegexShape.digits_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i))))
{
  size_t at = i;
  while (at < n && is_ascii_digit(chars[at]))
    _invariant(i <= at && at <= n && n == chars._length)
    _invariant(_forall(size_t j, (i <= j && j < at) ==> (chars[j] >= 48 && chars[j] <= 57)))
    _invariant((_Bool)_inline_pulse(RtdbRegexShape.digits_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = RtdbRegexShape.digits_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(at))))
    _decreases(n - at)
  {
    at++;
  }
  return at;
}

/* The ways the repetitions after an atom can be malformed. */
#define SHAPE_REPEAT_OK 0
#define SHAPE_REPEAT_NO_INTEGER 1 /* `{` without a digit after it */
#define SHAPE_REPEAT_NO_CLOSE 2   /* `{n`, `{n,` or `{n,m` without `}` */

/* Whether `c` starts a repetition: `*`, `+`, `?` or `{`. */
#define SHAPE_REPEAT_START(c) ((c) == 42 || (c) == 43 || (c) == 63 || (c) == 123)

/* The end of the counted repetition whose `{` is at `i` (`{n}`, `{n,}` or `{n,m}`), past its `}`. When it is malformed,
 * `*issue` says how, the answer is `i` and `*at` is the position the refusal names. */
static size_t shape_count_end(_array const uint32_t *chars, size_t n, size_t i, _out int *issue, _out size_t *at)
  _requires(n == chars._length && i < n && chars[i] == 123)
  _ensures(*issue == 0 || *issue == 1 || *issue == 2)
  _ensures((*issue != 0) == (return == i))
  _ensures(*issue == 0 ==> (i + 2 < return && return <= n))
  _ensures(i <= return && return <= n)
  _ensures(return > i ==> chars[return - 1] == 125)
  _ensures(*issue == 0 ==> _forall(size_t j, (i < j && j < return - 1) ==> ((chars[j] >= 48 && chars[j] <= 57) || chars[j] == 44)))
  _ensures((*issue == 1) == (i + 1 == n || chars[i + 1] < 48 || chars[i + 1] > 57))
  _ensures(*issue == 1 ==> *at == i + 1)
  _ensures(*issue == 2 ==> (i + 1 < *at && *at <= n && (*at == n || chars[*at] != 125)))
  _ensures(*issue == 2 ==> _forall(size_t j, (i < j && j < *at) ==> ((chars[j] >= 48 && chars[j] <= 57) || chars[j] == 44)))
  _ensures(*issue == 2 && *at < n ==> (chars[*at] < 48 || chars[*at] > 57))
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.count_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = (Int32.v $(*issue), SizeT.v $(*at), SizeT.v $(return))))
{
  size_t after = shape_digits_end(chars, n, i + 1U);
  if (after == i + 1U) {
    *issue = SHAPE_REPEAT_NO_INTEGER;
    *at = i + 1U;
    return i;
  }
  size_t end = shape_is(chars, n, after, ',') ? shape_digits_end(chars, n, after + 1U) : after;
  if (!shape_is(chars, n, end, '}')) {
    *issue = SHAPE_REPEAT_NO_CLOSE;
    *at = end;
    return i;
  }
  *issue = SHAPE_REPEAT_OK;
  *at = 0U;
  return end + 1U;
}

/* The end of the one repetition at `i` (`*`, `+`, `?` or a counted one), `i` when none starts there. When a counted
 * one is malformed, `*issue` says how, the answer is `i` and `*at` is the position the refusal names. */
static size_t shape_repetition_end(_array const uint32_t *chars, size_t n, size_t i, _out int *issue, _out size_t *at)
  _requires(n == chars._length && i <= n)
  _ensures(i <= return && return <= n)
  _ensures(*issue == 0 || *issue == 1 || *issue == 2)
  _ensures(return > i ==> (*issue == 0 && (chars[i] == 42 || chars[i] == 43 || chars[i] == 63 || chars[i] == 123)))
  _ensures(return > i ==> (chars[return - 1] == 42 || chars[return - 1] == 43 || chars[return - 1] == 63 || chars[return - 1] == 125))
  _ensures((return == i && *issue == 0) == (i == n || !SHAPE_REPEAT_START(chars[i])))
  _ensures(*issue != 0 ==> (return == i && i < n && chars[i] == 123))
  _ensures(*issue == 1 ==> (*at == i + 1 && (i + 1 == n || chars[i + 1] < 48 || chars[i + 1] > 57)))
  _ensures(*issue == 2 ==> (i + 1 < *at && *at <= n && (*at == n || chars[*at] != 125)))
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.rep_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = (Int32.v $(*issue), SizeT.v $(*at), SizeT.v $(return))))
{
  *at = 0U;
  *issue = SHAPE_REPEAT_OK;
  if (i >= n) return i;
  uint32_t c = chars[i];
  if (c == '*' || c == '+' || c == '?') return i + 1U;
  if (c != '{') return i;
  return shape_count_end(chars, n, i, issue, at);
}

/* The end of the repetitions (`*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`) at `i`. When a counted one is malformed,
 * `*issue` says how, the answer is where it starts (its `{`) and `*at` is the position the refusal names. */
static size_t shape_repetitions_end(_array const uint32_t *chars, size_t n, size_t i, _out int *issue, _out size_t *at)
  _requires(n == chars._length && i <= n)
  _ensures(i <= return && return <= n)
  _ensures(return > i ==> (chars[return - 1] == 42 || chars[return - 1] == 43 || chars[return - 1] == 63 ||
                           chars[return - 1] == 125))
  _ensures(*issue == 0 || *issue == 1 || *issue == 2)
  _ensures(*issue == 0 ==> (return == n || !SHAPE_REPEAT_START(chars[return])))
  _ensures(*issue != 0 ==> (return < n && chars[return] == 123))
  _ensures(*issue == 1 ==> (*at == return + 1 && (return + 1 == n || chars[return + 1] < 48 || chars[return + 1] > 57)))
  _ensures(*issue == 2 ==> (return + 1 < *at && *at <= n && (*at == n || chars[*at] != 125)))
  _ensures((_Bool)_inline_pulse(RtdbRegexShape.reps_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = (Int32.v $(*issue), SizeT.v $(*at), SizeT.v $(return))))
{
  size_t pos = i;
  size_t next = shape_repetition_end(chars, n, pos, issue, at);
  while (next != pos)
    _invariant(i <= pos && pos <= next && next <= n && n == chars._length)
    _invariant(pos > i ==> (chars[pos - 1] == 42 || chars[pos - 1] == 43 || chars[pos - 1] == 63 || chars[pos - 1] == 125))
    _invariant(next > pos ==> (chars[next - 1] == 42 || chars[next - 1] == 43 || chars[next - 1] == 63 || chars[next - 1] == 125))
    _invariant(*issue == 0 || *issue == 1 || *issue == 2)
    _invariant((next == pos && *issue == 0) == (pos == n || !SHAPE_REPEAT_START(chars[pos])))
    _invariant(*issue != 0 ==> (next == pos && pos < n && chars[pos] == 123))
    _invariant(*issue == 1 ==> (*at == pos + 1 && (pos + 1 == n || chars[pos + 1] < 48 || chars[pos + 1] > 57)))
    _invariant(*issue == 2 ==> (pos + 1 < *at && *at <= n && (*at == n || chars[*at] != 125)))
    _invariant((_Bool)_inline_pulse(RtdbRegexShape.rep_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(pos)) = (Int32.v $(*issue), SizeT.v $(*at), SizeT.v $(next))))
    _invariant((_Bool)_inline_pulse(RtdbRegexShape.reps_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(i)) = RtdbRegexShape.reps_end (reveal val_chars) (SizeT.v $(n)) (SizeT.v $(pos))))
    _decreases(n - pos)
  {
    pos = next;
    next = shape_repetition_end(chars, n, pos, issue, at);
  }
  return pos;
}

static bool shape_names_whitespace(_array const uint32_t *chars, size_t n, size_t i)
  _requires(n == chars._length && i < n)
  _ensures(return == (chars[i] == 92 && i + 1 < n && (chars[i + 1] == 115 || chars[i + 1] == 83)))
{
  return shape_is(chars, n, i, '\\') && (shape_is(chars, n, i + 1U, 's') || shape_is(chars, n, i + 1U, 'S'));
}

/* Reads the wrapped pattern as the official emulator's grammar does: an unclosed group is "expected ')' at position
 * <end>", a `)` without its group "end-of-string expected", and a `{` must open `{n}`, `{n,}` or `{n,m}`. The scan
 * keeps a counter instead of a stack, so nesting costs no recursion. */
static void shape_scan(shape_t *s) {
  if (s->n == 0U) return; /* `^$`: the empty string. */
  /* `\s` and `\S` as the grammar reads them: the automaton has no whitespace class, which fails once the grammar has
   * read the pattern. */
  bool whitespace_class = false;
  size_t depth = 0U;
  size_t i = 0U;
  for (;;) {
    /* One atom. */
    if (i >= s->n) {
      shape_fail(s, format_message(REGEX_ILLEGAL "unexpected end-of-string"));
      return;
    }
    uint8_t atom = femu_rtdb_shape_atom(s->chars, s->n, i);
    if (atom == FEMU_RTDB_ATOM_CLASS) {
      i++;
      if (shape_is(s->chars, s->n, i, '^')) i++;
      for (;;) {
        if (i < s->n && shape_names_whitespace(s->chars, s->n, i)) whitespace_class = true;
        bool ok;
        i = shape_class_member_end(s->chars, s->n, i, &ok);
        if (!ok) {
          shape_fail(s, format_message(REGEX_ILLEGAL "unexpected end-of-string"));
          return;
        }
        if (i >= s->n || s->chars[i] == ']') break;
      }
      if (i >= s->n) {
        shape_fail(s, format_message(REGEX_ILLEGAL "expected ']' at position %zu", i));
        return;
      }
      i++;
    } else if (atom == FEMU_RTDB_ATOM_EMPTY) {
      i += 2U;
    } else if (atom == FEMU_RTDB_ATOM_GROUP) {
      depth++;
      i++;
      continue;
    } else if (atom == FEMU_RTDB_ATOM_SHORT) {
      shape_fail(s, format_message(REGEX_ILLEGAL "unexpected end-of-string"));
      return;
    } else if (atom == FEMU_RTDB_ATOM_ESCAPE) {
      if (shape_names_whitespace(s->chars, s->n, i)) whitespace_class = true;
      i += 2U;
    } else {
      i++;
    }
    /* Its repetitions, then what follows: more of the concatenation, another alternative, the group's end (the group
     * is an atom: its repetitions follow) or the pattern's. */
    for (;;) {
      int issue;
      size_t at;
      i = shape_repetitions_end(s->chars, s->n, i, &issue, &at);
      if (issue == SHAPE_REPEAT_NO_INTEGER) {
        shape_fail(s, format_message(REGEX_ILLEGAL "integer expected at position %zu", at));
        return;
      }
      if (issue == SHAPE_REPEAT_NO_CLOSE) {
        shape_fail(s, format_message(REGEX_ILLEGAL "expected '}' at position %zu", at));
        return;
      }
      uint8_t follow = femu_rtdb_shape_follow(s->chars, s->n, i, depth, whitespace_class);
      if (follow == FEMU_RTDB_FOLLOW_POP) {
        depth--;
        i++;
        continue;
      }
      if (follow == FEMU_RTDB_FOLLOW_EXTRA) {
        shape_fail(s, format_message(REGEX_ILLEGAL "end-of-string expected"));
        return;
      }
      if (follow == FEMU_RTDB_FOLLOW_MISSING) {
        shape_fail(s, format_message(REGEX_ILLEGAL "expected ')' at position %zu", i));
        return;
      }
      if (follow == FEMU_RTDB_FOLLOW_SPACE) {
        shape_fail(s, format_message(REGEX_ILLEGAL "'whitespacechar' not found"));
        return;
      }
      if (follow == FEMU_RTDB_FOLLOW_DONE) return;
      if (follow == FEMU_RTDB_FOLLOW_OR) i++;
      break;
    }
  }
}

/* The groups and counted repetitions of a pattern, as the official emulator checks them. It reads the pattern wrapped
 * as it searches with it (`.*` before an unanchored start and after an unanchored end), and its positions count in
 * that text. The refusal's text (owned), or NULL; `*oom` when the wrapped copy could not be allocated. */
static char *regex_check_shape(const uint32_t *pattern, size_t len, bool *oom) {
  bool anchored_start, anchored_end;
  size_t body_len = femu_rtdb_shape_body(len, len == 0U ? 0U : pattern[0], len == 0U ? 0U : pattern[len - 1U],
                                         &anchored_start, &anchored_end);
  const uint32_t *body = anchored_start ? pattern + 1U : pattern;
  size_t slots = femu_rtdb_shape_slots(body_len, anchored_start, anchored_end, SIZE_MAX / sizeof(uint32_t));
  uint32_t *wrapped = slots == 0U ? NULL : (uint32_t *)femu_rtdb_rules_alloc(slots * sizeof(*wrapped));
  if (wrapped == NULL) {
    *oom = true;
    return NULL;
  }
  size_t at = 0U;
  if (!anchored_start) {
    wrapped[at++] = '.';
    wrapped[at++] = '*';
  }
  if (body_len > 0U) memcpy(wrapped + at, body, body_len * sizeof(*wrapped));
  at += body_len;
  if (!anchored_end) {
    wrapped[at++] = '.';
    wrapped[at++] = '*';
  }
  shape_t shape = {wrapped, slots - 1U, NULL, false};
  shape_scan(&shape);
  free(wrapped);
  if (shape.failed && shape.error == NULL) *oom = true;
  return shape.error;
}

/* A regular-expression literal. What the rules check refuses in it (flags, anchors, groups, counts, a pattern the
 * official emulator cannot determinize) is recorded as a refusal: any syntax error of the expression comes first. */
static bool lex_regex(parser_t *p, size_t start, token_t *out) {
  p->at++;
  size_t len = 0U;
  bool in_class = false;
  for (;;) {
    if (!has_char(p, p->at)) {
      fail_at(p, p->n, "unterminated regular expression literal");
      return false;
    }
    uint32_t c = p->chars[p->at++];
    uint8_t action = femu_rtdb_shape_step(c, femu_rtdb_lex_is_format(c), in_class);
    if (action == FEMU_RTDB_PATTERN_SKIP) continue;
    if (action == FEMU_RTDB_PATTERN_LINE) {
      fail_at(p, p->at, "unterminated regular expression literal");
      return false;
    }
    if (action == FEMU_RTDB_PATTERN_ESCAPE) {
      if (!scratch_push(p, &len, c)) return false;
      skip_format(p);
      if (!has_char(p, p->at)) {
        fail_at(p, p->n, "unterminated regular expression literal");
        return false;
      }
      uint32_t next = p->chars[p->at++];
      /* The reader reads CR LF as one line terminator (a LF). */
      if (next == '\r' && has_char(p, p->at) && p->chars[p->at] == '\n') {
        next = '\n';
        p->at++;
      }
      if (!scratch_push(p, &len, next)) return false;
    } else if (action == FEMU_RTDB_PATTERN_CLOSE) {
      break;
    } else {
      in_class = action == FEMU_RTDB_PATTERN_CLASS;
      if (!scratch_push(p, &len, c)) return false;
    }
  }
  /* Flags, a format character among them skipped. The reader takes the JavaScript flags `g`, `i`, `m` and `y` and
   * refuses any other letter where it stands; the check then takes `i` alone. */
  uint8_t flags = FEMU_RTDB_FLAG_NONE;
  for (;;) {
    size_t saved = p->at;
    skip_format(p);
    if (!has_char(p, p->at) || !is_ascii_alpha(p->chars[p->at])) {
      p->at = saved;
      break;
    }
    flags = femu_rtdb_shape_flag(flags, p->chars[p->at]);
    if (flags == FEMU_RTDB_FLAG_SYNTAX) {
      fail_at(p, p->at + 1U, "invalid flag after regular expression");
      return false;
    }
    p->at++;
  }
  bool ignore_case = flags == FEMU_RTDB_FLAG_IGNORE;
  char *refusal = NULL;
  bool oom = false;
  if (flags == FEMU_RTDB_FLAG_REFUSED) {
    refusal = format_message("regular expressions do not support flags other than i");
    oom = refusal == NULL;
  } else {
    uint32_t anchors = regex_check_anchors(p->scratch, len);
    if (anchors == REGEX_ANCHORS_DANGLING) {
      refusal = format_message(REGEX_ILLEGAL "unexpected end-of-string");
    } else if (anchors == REGEX_ANCHORS_MISPLACED) {
      refusal = format_message(REGEX_ANCHOR);
    }
    if (refusal == NULL) refusal = regex_check_shape(p->scratch, len, &oom);
    if (refusal == NULL && !oom) {
      const char *refused = femu_rtdb_rules_regex_admit(p->scratch, len, ignore_case, &oom);
      if (refused != NULL && !oom) {
        refusal = format_message("%s", refused);
        oom = refusal == NULL;
      }
    }
  }
  if (oom) {
    free(refusal);
    fail_oom(p);
    return false;
  }
  if (refusal != NULL) refuse(p, start, p->at, refusal);
  out->kind = TOK_REGEX;
  out->start = (uint32_t)start;
  out->ignore_case = ignore_case ? 1U : 0U;
  out->text_off = p->pool_len;
  for (size_t i = 0U; i < len; i++) {
    if (!pool_push_cp(p, p->scratch[i])) return false;
  }
  out->text_len = p->pool_len - out->text_off;
  return !p->failed;
}

/* A name starting at `start`; `escaped` when it starts with `\u` (the reader stands on the `u`). Names follow Java's
 * identifier classes; a `\uXXXX` escape stands for any character. */
static bool lex_name(parser_t *p, size_t start, bool escaped, token_t *out) {
  bool contains_escape = escaped;
  bool in_escape = escaped;
  out->kind = TOK_NAME;
  out->start = (uint32_t)start;
  out->text_off = p->pool_len;
  for (;;) {
    if (in_escape) {
      /* Four hex digits after `\u`, each read past format characters. */
      p->at++;
      uint32_t value = 0U;
      for (int i = 0; i < 4; i++) {
        skip_format(p);
        if (!has_char(p, p->at)) {
          fail_at(p, p->at, "invalid Unicode escape sequence");
          return false;
        }
        uint32_t digit = femu_rtdb_rules_hex_value(p->chars[p->at++]);
        if (!femu_rtdb_lexer_name_hex(digit, i == 3, &value)) {
          fail_at(p, p->at, "invalid Unicode escape sequence");
          return false;
        }
      }
      if (!pool_push_cp(p, value)) return false;
      in_escape = false;
      continue;
    }
    if (!has_char(p, p->at)) break;
    uint32_t c = p->chars[p->at];
    uint8_t step = femu_rtdb_lexer_name_step(c, femu_rtdb_lex_is_format(c), femu_rtdb_rules_java_identifier_part(c));
    if (step == FEMU_RTDB_NAME_SKIP) {
      p->at++; /* Dropped from the name (`tr<U+200B>ue` is `true`). */
    } else if (step == FEMU_RTDB_NAME_ESCAPE) {
      p->at++;
      skip_format(p);
      if (has_char(p, p->at) && p->chars[p->at] == 'u') {
        in_escape = true;
        contains_escape = true;
        continue;
      }
      if (has_char(p, p->at)) p->at++;
      fail_at(p, p->at, "illegal character");
      return false;
    } else if (step == FEMU_RTDB_NAME_KEEP) {
      /* (U+FEFF is white space to the reader, so it ends the name.) */
      if (!pool_push_cp(p, c)) return false;
      p->at++;
    } else {
      break;
    }
  }
  out->text_len = p->pool_len - out->text_off;
  if (contains_escape) {
    for (size_t i = 0U; i < sizeof(kKeywords) / sizeof(kKeywords[0]); i++) {
      size_t len = strlen(kKeywords[i]);
      if (femu_rtdb_bytes_is(p->pool + out->text_off, out->text_len, (const uint8_t *)kKeywords[i], len)) {
        /* An escaped keyword stays a name, its last character escaped again. */
        uint8_t again[6];
        size_t used = femu_rtdb_report_escape(p->pool[p->pool_len - 1U], again);
        p->pool_len--;
        for (size_t k = 0U; k < used; k++) {
          if (!pool_push_byte(p, again[k])) return false;
        }
        out->text_len = p->pool_len - out->text_off;
        break;
      }
    }
  }
  return true;
}

/* The next token. `regex_allowed` is true where an operand is expected, so a `/` starts a regular expression there
 * and divides elsewhere. */
static bool lex_next(parser_t *p, bool regex_allowed, token_t *out) {
  memset(out, 0, sizeof(*out));
  p->newline = false;
  if (!skip_space(p)) {
    fail_at(p, p->n, "unterminated comment");
    return false;
  }
  size_t start = p->at;
  out->start = (uint32_t)start;
  if (!has_char(p, p->at)) {
    out->kind = TOK_END;
    return true;
  }
  uint32_t c = p->chars[p->at];
  uint8_t kind = femu_rtdb_lexer_token(c, regex_allowed, c == '.' && peek_digit(p, 1U));
  if (kind == FEMU_RTDB_LEX_NUMBER) return lex_number(p, start, out);
  if (kind == FEMU_RTDB_LEX_STRING) return lex_string(p, start, c, out);
  if (kind == FEMU_RTDB_LEX_REGEX) return lex_regex(p, start, out);
  if (kind == FEMU_RTDB_LEX_ESCAPED_NAME) {
    p->at++;
    skip_format(p);
    if (!has_char(p, p->at) || p->chars[p->at] != 'u') {
      /* Not a name: the reader has looked at the character after the `\`. */
      if (has_char(p, p->at)) p->at++;
      fail_at(p, p->at, "illegal character");
      return false;
    }
    return lex_name(p, start, true, out);
  }
  if (femu_rtdb_rules_java_identifier_start(c)) return lex_name(p, start, false, out);
  if (!femu_rtdb_lexer_punct(c)) {
    fail_illegal(p, start, c);
    return false;
  }
  /* A format character inside an operator is skipped, as there. (The first character is never one: the space before
   * a token was skipped.) */
  for (uint8_t i = 0U; i < PUNCT_COUNT; i++) {
    size_t at = p->at;
    bool matched = true;
    for (const char *expected = kPunct[i]; *expected != '\0'; expected++) {
      at = past_format(p, at);
      if (!has_char(p, at) || p->chars[at] != (uint32_t)(unsigned char)*expected) {
        matched = false;
        break;
      }
      at++;
    }
    if (matched) {
      p->at = at;
      out->kind = TOK_PUNCT;
      out->punct = i;
      return true;
    }
  }
  fail_at(p, start, "Unsupported javascript syntax.");
  return false;
}

/* --- Parser --- */

/* Whether `token` is the punctuator FEMU_RTDB_RULES_PUNCT_<name>. */
#define TOK_IS(token, name) TOK_IS_PUNCT(token, FEMU_RTDB_RULES_PUNCT_##name)
#define TOK_IS_PUNCT(token, number) femu_rtdb_parser_punct((token)->kind, (token)->punct, (number))

#define tok_name_is(p, token, name) \
  ((token)->kind == TOK_NAME &&       \
   femu_rtdb_bytes_is((p)->pool + (token)->text_off, (token)->text_len, FEMU_RTDB_LIT(name)))

static const token_t *peek(parser_t *p) {
  uint8_t action = femu_rtdb_parser_peek(p->failed, p->has_peek);
  if (action == FEMU_RTDB_PEEK_STOP) return NULL;
  if (action == FEMU_RTDB_PEEK_LEX) {
    if (!lex_next(p, p->regex_next, &p->peek_tok)) {
      if (!p->failed) fail_oom(p);
      return NULL;
    }
    p->has_peek = true;
    p->peek_newline = p->newline;
    p->peek_end = p->at;
  }
  return &p->peek_tok;
}

static bool peek_is(parser_t *p, femu_rtdb_rules_punct_t punct) {
  const token_t *token = peek(p);
  return token != NULL && TOK_IS_PUNCT(token, punct);
}

/* Reads the next token into `*out`. */
static bool next(parser_t *p, token_t *out) {
  if (peek(p) == NULL) return false;
  *out = p->peek_tok;
  p->has_peek = false;
  p->last_end = p->peek_end;
  /* After an operand a `/` divides; after an operator or `(` it starts a regex. */
  p->regex_next = femu_rtdb_parser_regex_next(out->kind, out->punct);
  return true;
}

/* Takes the next token when it is `punct`; `*eaten` says whether. False when the parse failed. */
static bool eat(parser_t *p, femu_rtdb_rules_punct_t punct, bool *eaten) {
  const token_t *token = peek(p);
  if (token == NULL) return false;
  *eaten = TOK_IS_PUNCT(token, punct);
  if (!*eaten) return true;
  token_t taken;
  return next(p, &taken);
}

/* Where the official emulator's JavaScript parser reports an error at `token`, which ends at `end`: its end, one
 * further after a token that needs lookahead to end. */
#define RHINO_IDENTIFIER_PARTS kFemuRtdbRulesJavaIdentifierPart, FEMU_RTDB_RULES_JAVA_IDENTIFIER_PART_COUNT
static size_t rhino_end(const parser_t *p, token_t token, size_t end, _array const femu_rtdb_rules_unit_range_t *parts, size_t count)
  _requires(p->chars._length == p->n && token.start <= p->n && end <= p->n && TOKEN_TABLE_OK)
  _requires((token.kind == TOK_STR || token.kind == TOK_STR_UNITS || token.kind == TOK_NUMBER || token.kind == TOK_REGEX) ==> token.start < p->n)
  _ensures(return <= p->n)
  _ensures(token.kind == TOK_END ==> return == token.start)
  _ensures(token.kind > TOK_END ==> return == end)
  _ensures(token.kind == TOK_PUNCT ==> (return == end ||
           (_Bool)_inline_pulse(SizeT.v $(return) = RtdbTokenEnd.after PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(end)))))
  _ensures(token.kind == TOK_NAME ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = RtdbTokenEnd.after PARSER_TEXT(p) (SizeT.v $(p->n)) (SizeT.v $(end))))
  _ensures((token.kind == TOK_STR || token.kind == TOK_STR_UNITS) ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = RtdbRulesLex.quoted_end PARSER_TEXT(p) (SizeT.v $(p->n)) (UInt32.v $(token.start))))
  _ensures((token.kind == TOK_NUMBER || token.kind == TOK_REGEX) ==>
           (_Bool)_inline_pulse(SizeT.v $(return) = RtdbTokenEnd.after PARSER_TEXT(p) (SizeT.v $(p->n))
                                (RtdbTokenEnd.run (reveal val_parts) (if UInt8.v $(token.kind) = 0 then 1 else 0)
                                  PARSER_TEXT(p) (SizeT.v $(p->n)) (UInt32.v $(token.start) + 1))))
{
  return femu_rtdb_rules_token_end(p->chars, p->n, parts, count, token.kind, token.punct, token.start, end);
}

/* Where the reader stands once it has read the next token: after an operand it has looked at what follows. */
static bool after_next(parser_t *p, size_t *out) {
  const token_t *token = peek(p);
  if (token == NULL) return false;
  *out = rhino_end(p, *token, p->peek_end, RHINO_IDENTIFIER_PARTS);
  return true;
}

/* The closing `)` or `]` of a group, call or array, refused with the official emulator's text otherwise. */
static bool close_with(parser_t *p, femu_rtdb_rules_punct_t closer, const char *message) {
  token_t token;
  if (!next(p, &token)) return false;
  if (TOK_IS_PUNCT(&token, closer)) return true;
  fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), message);
  return false;
}

static uint32_t new_node(parser_t *p, femu_rtdb_rules_expr_kind_t kind, size_t at, size_t start, size_t end) {
  if (p->failed) return FEMU_RTDB_RULES_NONE;
  if (p->node_count == p->node_cap) {
    size_t cap = femu_rtdb_rules_grow(p->node_cap, 16U, SIZE_MAX / sizeof(*p->nodes));
    femu_rtdb_rules_expr_t *grown = cap == 0U || cap > UINT32_MAX / 2U ? NULL :
        (femu_rtdb_rules_expr_t *)femu_rtdb_rules_realloc(p->nodes, cap * sizeof(*grown));
    if (grown == NULL) {
      fail_oom(p);
      return FEMU_RTDB_RULES_NONE;
    }
    p->nodes = grown;
    p->node_cap = (uint32_t)cap;
  }
  femu_rtdb_rules_expr_t *node = &p->nodes[p->node_count];
  memset(node, 0, sizeof(*node));
  node->kind = (uint8_t)kind;
  node->at = (uint32_t)at;
  node->start = (uint32_t)start;
  node->end = (uint32_t)end;
  node->diag_start = node->start;
  node->diag_end = node->end;
  node->first_child = FEMU_RTDB_RULES_NONE;
  node->last_child = FEMU_RTDB_RULES_NONE;
  node->next_sibling = FEMU_RTDB_RULES_NONE;
  return p->node_count++;
}

static void add_child(parser_t *p, uint32_t parent, uint32_t child) {
  femu_rtdb_rules_expr_t *node = &p->nodes[parent];
  p->nodes[child].next_sibling = FEMU_RTDB_RULES_NONE;
  uint32_t tail = femu_rtdb_parser_attach(&node->first_child, &node->last_child, &node->child_count, child);
  if (tail != FEMU_RTDB_RULES_NONE) p->nodes[tail].next_sibling = child;
}

/* One level deeper, refused past the bound with the official emulator's text for 562 nested groups. */
static bool deeper(parser_t *p) {
  if (!femu_rtdb_parser_enter(&p->depth)) {
    fail_at(p, 0U, "Rule expression may not be empty.");
    return false;
  }
  return true;
}

static uint32_t parse_assignment(parser_t *p);
static uint32_t parse_unary(parser_t *p);
static uint32_t parse_member_expression(parser_t *p);
static bool parse_statement(parser_t *p, size_t *out_at, uint32_t *out_expr);

/* `a, b, ...`: read as the reader reads it, refused once the text is read. */
static uint32_t parse_expression_list(parser_t *p) {
  uint32_t first = parse_assignment(p);
  if (first == FEMU_RTDB_RULES_NONE) return first;
  if (!peek_is(p, FEMU_RTDB_RULES_PUNCT_COMMA)) return p->failed ? FEMU_RTDB_RULES_NONE : first;
  size_t end = p->nodes[first].end;
  for (;;) {
    bool eaten;
    if (!eat(p, FEMU_RTDB_RULES_PUNCT_COMMA, &eaten)) return FEMU_RTDB_RULES_NONE;
    if (!eaten) break;
    uint32_t item = parse_assignment(p);
    if (item == FEMU_RTDB_RULES_NONE) return item;
    end = p->nodes[item].end;
  }
  refuse(p, p->nodes[first].at, end, format_message("Rule expressions may not contain ',' operator."));
  return p->failed ? FEMU_RTDB_RULES_NONE : first;
}

/* What follows an `@` (read already): a name, `*` or `[expression]`. Answers where it starts. */
static bool parse_xml_attribute(parser_t *p, size_t *out_at) {
  token_t token;
  if (!next(p, &token)) return false;
  *out_at = token.start;
  uint8_t shape = femu_rtdb_parser_attribute(token.kind, token.punct);
  if (shape == FEMU_RTDB_PARSE_VALUE) return true;
  if (shape == FEMU_RTDB_PARSE_GROUP) {
    return parse_expression_list(p) != FEMU_RTDB_RULES_NONE && close_with(p, FEMU_RTDB_RULES_PUNCT_RBRACKET, "missing ] in index expression");
  }
  fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing name after .@");
  return false;
}

/* `{ id: value, ... }`, after its `{`: read as the reader reads it. */
static bool parse_object_literal(parser_t *p) {
  for (;;) {
    token_t token;
    if (!next(p, &token)) return false;
    uint8_t shape = femu_rtdb_parser_property(token.kind, token.punct);
    if (shape == FEMU_RTDB_PARSE_GROUP) return true;
    if (shape == FEMU_RTDB_PARSE_INVALID) {
      fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "invalid property id");
      return false;
    }
    if (!next(p, &token)) return false;
    if (!TOK_IS(&token, COLON)) {
      fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing : after property id");
      return false;
    }
    if (parse_assignment(p) == FEMU_RTDB_RULES_NONE) return false;
    if (!next(p, &token)) return false;
    if (TOK_IS(&token, RBRACE)) return true;
    if (!TOK_IS(&token, COMMA)) {
      fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing } after property list");
      return false;
    }
  }
}

static uint32_t parse_primary(parser_t *p) {
  token_t token;
  if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
  size_t at = token.start;
  uint32_t node = FEMU_RTDB_RULES_NONE;
  switch ((tok_kind_t)token.kind) {
    case TOK_NUMBER:
      node = new_node(p, FEMU_RTDB_RULES_EXPR_NUMBER, at, at, p->last_end);
      if (node != FEMU_RTDB_RULES_NONE) p->nodes[node].number = token.number;
      return node;
    case TOK_STR:
    case TOK_STR_UNITS:
    case TOK_REGEX: {
      femu_rtdb_rules_expr_kind_t kind = (femu_rtdb_rules_expr_kind_t)femu_rtdb_parser_text_kind(token.kind);
      node = new_node(p, kind, at, at, p->last_end);
      if (node == FEMU_RTDB_RULES_NONE) return node;
      p->nodes[node].text_off = token.text_off;
      p->nodes[node].text_len = token.text_len;
      p->nodes[node].boolean = token.ignore_case;
      return node;
    }
    case TOK_NAME:
      if (tok_name_is(p, &token, "true") || tok_name_is(p, &token, "false")) {
        node = new_node(p, FEMU_RTDB_RULES_EXPR_BOOL, at, at, p->last_end);
        if (node != FEMU_RTDB_RULES_NONE) p->nodes[node].boolean = tok_name_is(p, &token, "true") ? 1U : 0U;
        return node;
      }
      if (tok_name_is(p, &token, "null")) return new_node(p, FEMU_RTDB_RULES_EXPR_NULL, at, at, p->last_end);
      if (tok_name_is(p, &token, "this")) {
        refuse(p, at, p->last_end, format_message("Rule expressions may not contain 'this' keyword."));
        return new_node(p, FEMU_RTDB_RULES_EXPR_NULL, at, at, p->last_end);
      }
      node = new_node(p, FEMU_RTDB_RULES_EXPR_NAME, at, at, p->last_end);
      if (node == FEMU_RTDB_RULES_NONE) return node;
      p->nodes[node].text_off = token.text_off;
      p->nodes[node].text_len = token.text_len;
      return node;
    case TOK_END:
      fail_at(p, at, "Unexpected end of expression");
      return FEMU_RTDB_RULES_NONE;
    case TOK_PUNCT:
      break;
  }
  if (TOK_IS(&token, LPAREN)) {
    uint32_t inner = parse_expression_list(p);
    if (inner == FEMU_RTDB_RULES_NONE || !close_with(p, FEMU_RTDB_RULES_PUNCT_RPAREN, "missing ) in parenthetical")) {
      return FEMU_RTDB_RULES_NONE;
    }
    p->nodes[inner].start = (uint32_t)at;
    p->nodes[inner].end = (uint32_t)p->last_end;
    return inner;
  }
  if (TOK_IS(&token, LBRACKET)) {
    /* The items are collected first: the node is made once the literal is read, as there. */
    uint32_t first = FEMU_RTDB_RULES_NONE, last = FEMU_RTDB_RULES_NONE, count = 0U;
    for (;;) {
      bool eaten;
      if (!eat(p, FEMU_RTDB_RULES_PUNCT_RBRACKET, &eaten)) return FEMU_RTDB_RULES_NONE;
      if (eaten) break;
      const token_t *ahead = peek(p);
      if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
      if (ahead->kind == TOK_END) {
        fail_at(p, ahead->start, "missing ] after element list");
        return FEMU_RTDB_RULES_NONE;
      }
      uint32_t item = parse_assignment(p);
      if (item == FEMU_RTDB_RULES_NONE) return item;
      p->nodes[item].next_sibling = FEMU_RTDB_RULES_NONE;
      uint32_t tail = femu_rtdb_parser_attach(&first, &last, &count, item);
      if (tail != FEMU_RTDB_RULES_NONE) p->nodes[tail].next_sibling = item;
      if (!eat(p, FEMU_RTDB_RULES_PUNCT_COMMA, &eaten)) return FEMU_RTDB_RULES_NONE;
      if (!eaten) {
        if (!close_with(p, FEMU_RTDB_RULES_PUNCT_RBRACKET, "missing ] after element list")) return FEMU_RTDB_RULES_NONE;
        break;
      }
    }
    node = new_node(p, FEMU_RTDB_RULES_EXPR_ARRAY, at, at, p->last_end);
    if (node == FEMU_RTDB_RULES_NONE) return node;
    p->nodes[node].first_child = first;
    p->nodes[node].last_child = last;
    p->nodes[node].child_count = count;
    return node;
  }
  if (TOK_IS(&token, LBRACE)) {
    if (!parse_object_literal(p)) return FEMU_RTDB_RULES_NONE;
    refuse(p, at, p->last_end, format_message("Rule expressions may not contain object literals."));
    return new_node(p, FEMU_RTDB_RULES_EXPR_NULL, at, at, p->last_end);
  }
  if (TOK_IS(&token, AT)) {
    /* `@name`, an XML attribute, refused where its name starts. */
    size_t name;
    if (!parse_xml_attribute(p, &name)) return FEMU_RTDB_RULES_NONE;
    refuse(p, name, p->last_end, format_message("Unsupported javascript syntax."));
    return new_node(p, FEMU_RTDB_RULES_EXPR_NULL, at, at, p->last_end);
  }
  fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "syntax error");
  return FEMU_RTDB_RULES_NONE;
}

/* An operand and its member, index and call steps. Each step is a level the evaluator recurses through. */
static uint32_t parse_member_expression(parser_t *p) {
  uint32_t expr = parse_primary(p);
  if (expr == FEMU_RTDB_RULES_NONE) return expr;
  uint32_t steps = 0U;
  for (;;) {
    const token_t *ahead = peek(p);
    if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
    uint8_t step_kind = femu_rtdb_parser_member(ahead->kind, ahead->punct);
    if (step_kind == FEMU_RTDB_PARSE_STOP) {
      p->depth -= steps;
      return expr;
    }
    if (!deeper(p)) return FEMU_RTDB_RULES_NONE;
    steps++;
    token_t token;
    if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
    size_t at = p->nodes[expr].at, start = p->nodes[expr].start;
    if (step_kind == FEMU_RTDB_PARSE_MEMBER) {
      if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
      if (TOK_IS(&token, AT)) {
        /* `.@name`, an XML attribute. */
        size_t unused;
        if (!parse_xml_attribute(p, &unused)) return FEMU_RTDB_RULES_NONE;
        refuse(p, at, p->last_end, format_message("Unsupported javascript."));
        if (p->failed) return FEMU_RTDB_RULES_NONE;
        continue;
      }
      if (token.kind != TOK_NAME) {
        fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing name after . operator");
        return FEMU_RTDB_RULES_NONE;
      }
      uint32_t member = new_node(p, FEMU_RTDB_RULES_EXPR_MEMBER, at, start, p->last_end);
      if (member == FEMU_RTDB_RULES_NONE) return member;
      p->nodes[member].name_start = token.start;
      p->nodes[member].name_end = (uint32_t)p->last_end;
      p->nodes[member].text_off = token.text_off;
      p->nodes[member].text_len = token.text_len;
      add_child(p, member, expr);
      expr = member;
    } else if (step_kind == FEMU_RTDB_PARSE_INDEX) {
      uint32_t index = parse_expression_list(p);
      if (index == FEMU_RTDB_RULES_NONE || !close_with(p, FEMU_RTDB_RULES_PUNCT_RBRACKET, "missing ] in index expression")) {
        return FEMU_RTDB_RULES_NONE;
      }
      bool by_name = p->nodes[index].kind == FEMU_RTDB_RULES_EXPR_STR;
      uint32_t step = new_node(p, by_name ? FEMU_RTDB_RULES_EXPR_MEMBER : FEMU_RTDB_RULES_EXPR_INDEX, at, start,
                               p->last_end);
      if (step == FEMU_RTDB_RULES_NONE) return step;
      add_child(p, step, expr);
      if (by_name) {
        p->nodes[step].name_start = p->nodes[index].diag_start;
        p->nodes[step].name_end = p->nodes[index].diag_end;
        p->nodes[step].text_off = p->nodes[index].text_off;
        p->nodes[step].text_len = p->nodes[index].text_len;
      } else {
        add_child(p, step, index);
      }
      expr = step;
    } else {
      uint32_t first = FEMU_RTDB_RULES_NONE, last = FEMU_RTDB_RULES_NONE, count = 0U;
      bool eaten;
      if (!eat(p, FEMU_RTDB_RULES_PUNCT_RPAREN, &eaten)) return FEMU_RTDB_RULES_NONE;
      while (!eaten) {
        uint32_t argument = parse_assignment(p);
        if (argument == FEMU_RTDB_RULES_NONE) return argument;
        p->nodes[argument].next_sibling = FEMU_RTDB_RULES_NONE;
        uint32_t tail = femu_rtdb_parser_attach(&first, &last, &count, argument);
        if (tail != FEMU_RTDB_RULES_NONE) p->nodes[tail].next_sibling = argument;
        bool comma;
        if (!eat(p, FEMU_RTDB_RULES_PUNCT_COMMA, &comma)) return FEMU_RTDB_RULES_NONE;
        if (!comma) {
          if (!close_with(p, FEMU_RTDB_RULES_PUNCT_RPAREN, "missing ) after argument list")) return FEMU_RTDB_RULES_NONE;
          eaten = true;
        }
      }
      uint32_t call = new_node(p, FEMU_RTDB_RULES_EXPR_CALL, at, start, p->last_end);
      if (call == FEMU_RTDB_RULES_NONE) return call;
      add_child(p, call, expr);
      if (first != FEMU_RTDB_RULES_NONE) {
        p->nodes[expr].next_sibling = first;
        p->nodes[call].last_child = last;
        p->nodes[call].child_count += count;
      }
      expr = call;
    }
  }
}

/* A postfix decrement or increment of `expr` on the same line, refused as there. */
static uint32_t parse_postfix(parser_t *p) {
  uint32_t expr = parse_member_expression(p);
  if (expr == FEMU_RTDB_RULES_NONE) return expr;
  const token_t *ahead = peek(p);
  if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
  if (femu_rtdb_parser_postfix(ahead->kind, ahead->punct, p->peek_newline)) {
    token_t op;
    if (!next(p, &op)) return FEMU_RTDB_RULES_NONE;
    if (!femu_rtdb_rules_assignable(p->nodes[expr].kind)) {
      /* An invalid operand is reported where the operator ends. */
      fail_at(p, p->last_end, update_operand_message(op.kind, op.punct));
      return FEMU_RTDB_RULES_NONE;
    }
    refuse(p, p->nodes[expr].at, p->last_end,
           format_message("Rule expressions may not contain '%s' operator.", kPunct[op.punct]));
    if (p->failed) return FEMU_RTDB_RULES_NONE;
  }
  return expr;
}

/* A unary operator the rules refuse (`~`, `+`, `typeof`, `void`, `delete`) at `at`, and its operand. */
static uint32_t parse_refused_unary(parser_t *p, size_t at, char *message) {
  token_t op;
  if (message == NULL) {
    fail_oom(p);
    return FEMU_RTDB_RULES_NONE;
  }
  if (!next(p, &op)) {
    free(message);
    return FEMU_RTDB_RULES_NONE;
  }
  uint32_t operand = parse_unary(p);
  if (operand == FEMU_RTDB_RULES_NONE) {
    free(message);
    return operand;
  }
  refuse(p, at, p->nodes[operand].end, message);
  return p->failed ? FEMU_RTDB_RULES_NONE : starting_at(operand, (uint32_t)at, &p->nodes[operand].at, &p->nodes[operand].start);
}

static uint32_t parse_unary_operand(parser_t *p) {
  const token_t *ahead = peek(p);
  if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
  token_t token = *ahead;
  size_t at = token.start;
  uint8_t kind = femu_rtdb_parser_unary(token.kind, token.punct);
  if (kind == FEMU_RTDB_PARSE_NOT || kind == FEMU_RTDB_PARSE_NEG) {
    if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
    uint32_t operand = parse_unary(p);
    if (operand == FEMU_RTDB_RULES_NONE) return operand;
    uint32_t node = new_node(p, kind == FEMU_RTDB_PARSE_NOT ? FEMU_RTDB_RULES_EXPR_NOT : FEMU_RTDB_RULES_EXPR_NEG, at, at,
                             p->nodes[operand].end);
    if (node != FEMU_RTDB_RULES_NONE) add_child(p, node, operand);
    return node;
  }
  if (kind == FEMU_RTDB_PARSE_UPDATE) {
    /* The JavaScript reader parses a prefix decrement or increment of a member expression, which the rules refuse
     * where the operator stands; it refuses any other operand itself, once it has read the token after it. */
    if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
    uint32_t operand = parse_member_expression(p);
    if (operand == FEMU_RTDB_RULES_NONE) return operand;
    if (!femu_rtdb_rules_assignable(p->nodes[operand].kind)) {
      size_t where;
      if (after_next(p, &where)) fail_at(p, where, update_operand_message(token.kind, token.punct));
      return FEMU_RTDB_RULES_NONE;
    }
    refuse(p, at, p->nodes[operand].end,
           format_message("Rule expressions may not contain '%s' operator.", kPunct[token.punct]));
    return p->failed ? FEMU_RTDB_RULES_NONE : starting_at(operand, (uint32_t)at, &p->nodes[operand].at, &p->nodes[operand].start);
  }
  if (kind == FEMU_RTDB_PARSE_REFUSE) {
    return parse_refused_unary(
        p, at, format_message("Rule expressions may not contain '%s' operator.", kPunct[token.punct]));
  }
  if (tok_name_is(p, &token, "typeof") || tok_name_is(p, &token, "void") || tok_name_is(p, &token, "delete")) {
    return parse_refused_unary(p, at,
                               format_message("Rule expressions may not contain '%.*s' operator.",
                                              (int)token.text_len, (const char *)p->pool + token.text_off));
  }
  return parse_postfix(p);
}

static uint32_t parse_unary(parser_t *p) {
  if (!deeper(p)) return FEMU_RTDB_RULES_NONE;
  uint32_t operand = parse_unary_operand(p);
  p->depth--;
  return operand;
}

static uint32_t parse_binary(parser_t *p, uint8_t min_level) {
  uint32_t left = parse_unary(p);
  if (left == FEMU_RTDB_RULES_NONE) return left;
  /* The levels this chain of operators adds, given back when it ends. */
  uint32_t nested = 0U;
  for (;;) {
    const token_t *ahead = peek(p);
    if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
    /* The binary operator `ahead` is: its level and operator, or in `refused` the text of one the rules refuse. */
    int op = -1;
    const char *refused = NULL;
    uint8_t level = 0U;
    if (ahead->kind == TOK_PUNCT) {
      level = femu_rtdb_rules_punct_level(ahead->punct, &op);
      if (op < 0) refused = kPunct[ahead->punct];
    } else if (tok_name_is(p, ahead, "in") || tok_name_is(p, ahead, "instanceof")) {
      level = 7U;
      refused = ahead->text_len == 2U ? "in" : "instanceof";
    }
    if (level == 0U || level <= min_level) break;
    token_t token;
    if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
    uint32_t right = parse_binary(p, level);
    if (right == FEMU_RTDB_RULES_NONE) return right;
    size_t end = p->nodes[right].end;
    if (refused != NULL) {
      /* The rules check reports a forbidden operator where its left operand starts. */
      refuse(p, p->nodes[left].at, end, format_message("Rule expressions may not contain '%s' operator.", refused));
      if (p->failed) return FEMU_RTDB_RULES_NONE;
      continue;
    }
    uint8_t shape = femu_rtdb_parser_binary(op, p->nodes[left].kind, p->nodes[left].op);
    if (shape == FEMU_RTDB_PARSE_APPEND) {
      femu_rtdb_rules_expr_t *prefix = &p->nodes[p->nodes[left].last_child];
      prefix->prefix_start = p->nodes[left].diag_start;
      prefix->prefix_end = p->nodes[left].diag_end;
      p->nodes[left].diag_start = p->nodes[left].start;
      p->nodes[left].diag_end = (uint32_t)end;
      add_child(p, left, right);
      p->nodes[left].end = (uint32_t)end;
      continue;
    }
    if (!deeper(p)) return FEMU_RTDB_RULES_NONE;
    nested++;
    uint32_t node = new_node(p, shape == FEMU_RTDB_PARSE_CHAIN ? FEMU_RTDB_RULES_EXPR_CHAIN : FEMU_RTDB_RULES_EXPR_BINARY,
                             p->nodes[left].at, p->nodes[left].start, end);
    if (node == FEMU_RTDB_RULES_NONE) return node;
    p->nodes[node].op = (uint8_t)op;
    add_child(p, node, left);
    add_child(p, node, right);
    left = node;
  }
  p->depth -= nested;
  return left;
}

static uint32_t parse_ternary(parser_t *p) {
  uint32_t condition = parse_binary(p, 0U);
  if (condition == FEMU_RTDB_RULES_NONE) return condition;
  bool eaten;
  if (!eat(p, FEMU_RTDB_RULES_PUNCT_QUESTION, &eaten)) return FEMU_RTDB_RULES_NONE;
  if (!eaten) return condition;
  if (!deeper(p)) return FEMU_RTDB_RULES_NONE;
  uint32_t then = parse_assignment(p);
  if (then == FEMU_RTDB_RULES_NONE) return then;
  token_t token;
  if (!next(p, &token)) return FEMU_RTDB_RULES_NONE;
  if (!femu_rtdb_parser_punct(token.kind, token.punct, FEMU_RTDB_RULES_PUNCT_COLON)) {
    fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing : in conditional expression");
    return FEMU_RTDB_RULES_NONE;
  }
  uint32_t otherwise = parse_assignment(p);
  if (otherwise == FEMU_RTDB_RULES_NONE) return otherwise;
  p->depth--;
  uint32_t node = new_node(p, FEMU_RTDB_RULES_EXPR_TERNARY, p->nodes[condition].at, p->nodes[condition].start,
                           p->nodes[otherwise].end);
  if (node == FEMU_RTDB_RULES_NONE) return node;
  add_child(p, node, condition);
  add_child(p, node, then);
  add_child(p, node, otherwise);
  return node;
}

/* `a = b`, `a += b`, ...: read, and refused once the text is read. */
static uint32_t parse_assignment(parser_t *p) {
  uint32_t target = parse_ternary(p);
  if (target == FEMU_RTDB_RULES_NONE) return target;
  const token_t *ahead = peek(p);
  if (ahead == NULL) return FEMU_RTDB_RULES_NONE;
  if (ahead->kind != TOK_PUNCT || !femu_rtdb_rules_punct_assigns(ahead->punct)) return target;
  token_t token;
  if (!next(p, &token) || !deeper(p)) return FEMU_RTDB_RULES_NONE;
  uint32_t value = parse_assignment(p);
  if (value == FEMU_RTDB_RULES_NONE) return value;
  p->depth--;
  refuse(p, p->nodes[target].at, p->nodes[value].end, format_message("Rule expressions may not contain assignments."));
  return p->failed ? FEMU_RTDB_RULES_NONE : target;
}

/* The end of an expression statement, as the reader inserts semicolons. */
static bool end_statement(parser_t *p) {
  const token_t *ahead = peek(p);
  if (ahead == NULL) return false;
  token_t token = *ahead;
  uint8_t action = femu_rtdb_parser_terminator(token.kind, token.punct, p->peek_newline);
  if (action == FEMU_RTDB_PARSE_EXPLICIT) return next(p, &token);
  if (action == FEMU_RTDB_PARSE_IMPLICIT) return true;
  if (!next(p, &token)) return false;
  fail_at(p, rhino_end(p, token, p->last_end, RHINO_IDENTIFIER_PARTS), "missing ; before statement");
  return false;
}

/* One statement: `;`, a `{ ... }` block, a labelled statement (`name: statement`) or an expression ended by `;`, a
 * line break, a `}` or the end of the text. `*out_expr` is its expression, NONE for the other kinds. */
static bool parse_statement(parser_t *p, size_t *out_at, uint32_t *out_expr) {
  const token_t *ahead = peek(p);
  if (ahead == NULL) return false;
  token_t token = *ahead;
  size_t at = token.start;
  *out_at = at;
  *out_expr = FEMU_RTDB_RULES_NONE;
  if (TOK_IS(&token, SEMICOLON)) return next(p, &token);
  if (TOK_IS(&token, LBRACE)) {
    if (!next(p, &token) || !deeper(p)) return false;
    for (;;) {
      ahead = peek(p);
      if (ahead == NULL) return false;
      if (TOK_IS(ahead, RBRACE)) {
        if (!next(p, &token)) return false;
        break;
      }
      if (ahead->kind == TOK_END) {
        fail_at(p, ahead->start, "missing } in compound statement");
        return false;
      }
      size_t inner_at;
      uint32_t inner_expr;
      if (!parse_statement(p, &inner_at, &inner_expr)) return false;
    }
    p->depth--;
    return true;
  }
  uint32_t expr = parse_expression_list(p);
  if (expr == FEMU_RTDB_RULES_NONE) return false;
  /* A name alone, not in parentheses, followed by `:`. */
  if (femu_rtdb_parser_label(p->nodes[expr].kind, p->nodes[expr].at, p->nodes[expr].start, at)) {
    ahead = peek(p);
    if (ahead == NULL) return false;
    if (TOK_IS(ahead, COLON)) {
      size_t inner_at;
      uint32_t inner_expr;
      if (!next(p, &token) || !deeper(p) || !parse_statement(p, &inner_at, &inner_expr)) return false;
      p->depth--;
      return true;
    }
  }
  if (!end_statement(p)) return false;
  *out_expr = expr;
  return true;
}

/* The depth of the tree below `root` (a leaf is 1): how deep the checker and the evaluator recurse. Walked with a
 * stack of its own; 0 when that could not be allocated. */
static uint32_t tree_depth(parser_t *p, uint32_t root) {
  typedef struct {
    uint32_t node;
    uint32_t depth;
  } entry_t;
  size_t slots = femu_rtdb_rules_terminated(p->node_count, 0U, SIZE_MAX / sizeof(entry_t));
  entry_t *pending = slots == 0U ? NULL : (entry_t *)femu_rtdb_rules_alloc(slots * sizeof(*pending));
  if (pending == NULL) return 0U;
  size_t count = 0U;
  uint32_t deepest = 0U;
  pending[count++] = (entry_t){root, 1U};
  while (count > 0U) {
    entry_t entry = pending[--count];
    if (entry.depth > deepest) deepest = entry.depth;
    for (uint32_t child = p->nodes[entry.node].first_child; child != FEMU_RTDB_RULES_NONE;
         child = p->nodes[child].next_sibling) {
      uint32_t depth = femu_rtdb_parser_child_depth(count, p->node_count, entry.depth);
      if (depth == 0U) {
        free(pending);
        return 0U;
      }
      pending[count++] = (entry_t){child, depth};
    }
  }
  free(pending);
  return deepest;
}

/* The text as the official emulator reads it: JavaScript statements, every one of them parsed first (a syntax error
 * anywhere comes first), of which the rules then take exactly one expression statement. */
static uint32_t parse_script(parser_t *p) {
  size_t count = 0U, first_at = 0U, second_at = 0U;
  uint32_t first_expr = FEMU_RTDB_RULES_NONE;
  for (;;) {
    const token_t *ahead = peek(p);
    if (ahead == NULL) break;
    if (ahead->kind == TOK_END) break;
    size_t at;
    uint32_t expr;
    if (!parse_statement(p, &at, &expr)) break;
    if (count == 0U) {
      first_at = at;
      first_expr = expr;
    } else if (count == 1U) {
      second_at = at;
    }
    count++;
  }
  uint8_t result = femu_rtdb_parser_script(p->failed, p->oom, count, first_expr, p->refused);
  if (result == FEMU_RTDB_SCRIPT_OOM || result == FEMU_RTDB_SCRIPT_SYNTAX) {
    /* The reader reports its own errors at an offset in the line it stands on. */
    if (result == FEMU_RTDB_SCRIPT_SYNTAX) {
      size_t place;
      bool second;
      femu_rtdb_rules_error_place(p->chars, p->n, p->error_at, p->error_second_unit, &place, &second);
      p->error_at = (uint32_t)place;
      p->error_second_unit = second;
    }
    return FEMU_RTDB_RULES_NONE;
  }
  if (result == FEMU_RTDB_SCRIPT_MULTIPLE) {
    fail_at(p, second_at, "Rule expressions may not contain multiple expressions.");
  } else if (result == FEMU_RTDB_SCRIPT_EMPTY) {
    fail_at(p, 0U, "Rule expression may not be empty.");
  } else if (result == FEMU_RTDB_SCRIPT_STATEMENT) {
    fail_at(p, first_at, "Unsupported javascript syntax.");
  } else if (result == FEMU_RTDB_SCRIPT_REFUSED) {
    /* The check walks the tree from its root, left to right: the outermost, leftmost refusal is the one reported. */
    fail_owned(p, p->refusal_at, false, p->refusal_message);
    p->refusal_message = NULL;
  } else {
    /* The counter bounds the parser's own recursion; the tree it built is measured too, since an operand read early
     * can land deep (`1 - (...) - 0 - 0 ...`). */
    uint8_t measured = femu_rtdb_parser_measured(tree_depth(p, first_expr));
    if (measured == FEMU_RTDB_SCRIPT_OOM) {
      fail_oom(p);
    } else if (measured == FEMU_RTDB_SCRIPT_EMPTY) {
      fail_at(p, 0U, "Rule expression may not be empty.");
    }
  }
  return p->failed ? FEMU_RTDB_RULES_NONE : first_expr;
}

void femu_rtdb_rules_parse(const uint32_t *text, size_t len, femu_rtdb_rules_parsed_t *out) {
  memset(out, 0, sizeof(*out));
  out->root = FEMU_RTDB_RULES_NONE;
  parser_t parser;
  memset(&parser, 0, sizeof(parser));
  parser.chars = text;
  parser.n = len;
  parser.regex_next = true;
  if (femu_rtdb_parser_result(len, false, false) == FEMU_RTDB_SCRIPT_OOM) {
    out->status = FEMU_RTDB_ERR_OOM;
    return;
  }
  uint32_t root = parse_script(&parser);
  free(parser.units);
  free(parser.scratch);
  free(parser.refusal_message);
  uint8_t result = femu_rtdb_parser_result(len, parser.failed, parser.oom);
  if (result != FEMU_RTDB_SCRIPT_TREE) {
    free(parser.nodes);
    free(parser.pool);
    if (result == FEMU_RTDB_SCRIPT_OOM) {
      free(parser.error_message);
      out->status = FEMU_RTDB_ERR_OOM;
      return;
    }
    out->error.at = parser.error_at;
    out->error.second_unit = parser.error_second_unit;
    out->error.message = parser.error_message;
    out->error.message_len = strlen(parser.error_message);
    return;
  }
  out->nodes = parser.nodes;
  out->node_count = parser.node_count;
  out->root = root;
  out->pool = parser.pool;
  out->pool_len = parser.pool_len;
}
