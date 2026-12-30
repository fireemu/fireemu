#include "femu_ps_filter.h"

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

bool femu_ps_filter_is_ident_start(uint8_t b)
  _ensures(return == ((b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 95))
{
  return (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 95U;
}

bool femu_ps_filter_is_ident_byte(uint8_t b)
{
  return (b >= 48U && b <= 57U) || (b >= 65U && b <= 90U) || (b >= 97U && b <= 122U) || b == 95U || b == 45U ||
         b == 126U || b == 37U || b == 43U;
}

bool femu_ps_filter_is_space(uint8_t b)
  _ensures(return == (b == 32 || b == 9 || b == 10 || b == 13))
{
  return b == 32U || b == 9U || b == 10U || b == 13U;
}

size_t femu_ps_filter_ident_end(_array const uint8_t *src, size_t len, size_t at)
{
  size_t i = at;
  while (i < len)
    _invariant(i >= at && i <= len && src._length == len)
    _invariant(_forall(size_t k, at <= k && k < i ==> FEMU_PS_IDENT_BYTE(src[k])))
    _decreases(len - i)
  {
    if (!femu_ps_filter_is_ident_byte(src[i])) {
      return i;
    }
    i = i + 1U;
  }
  return i;
}

/* --- C-with-PAL kernels --- */

/* Rust's `char::is_whitespace`: the White_Space code points. */
static bool is_unicode_whitespace(uint32_t c)
  _ensures(return == ((c >= 9 && c <= 13) || c == 32 || c == 133 || c == 160 || c == 5760 || (c >= 8192 && c <= 8202) ||
                      c == 8232 || c == 8233 || c == 8239 || c == 8287 || c == 12288))
{
  return (c >= 0x09U && c <= 0x0DU) || c == 0x20U || c == 0x85U || c == 0xA0U || c == 0x1680U ||
         (c >= 0x2000U && c <= 0x200AU) || c == 0x2028U || c == 0x2029U || c == 0x202FU || c == 0x205FU ||
         c == 0x3000U;
}

void femu_ps_filter_init_always(femu_ps_filter_t *f) {
  f->source_len = 0U;
  f->strings_len = 0U;
  f->node_count = 0U;
  f->root = 0U;
}

typedef enum {
  TOK_IDENT = 0,
  TOK_STR,
  TOK_ATTRIBUTES,
  TOK_DOT,
  TOK_COLON,
  TOK_EQ,
  TOK_NE,
  TOK_LPAREN,
  TOK_RPAREN,
  TOK_COMMA,
  TOK_MINUS
} tok_kind_t;

/* The `Debug` names of the tokens `expect` asks for (`expected {want:?} in filter`). */
static const char *tok_debug_name(tok_kind_t kind)
  _ensures(kind == 7 ==> return == FEMU_PS_LITERAL(76y :: 80y :: 97y :: 114y :: 101y :: 110y :: 0y :: []))
  _ensures(kind == 8 ==> return == FEMU_PS_LITERAL(82y :: 80y :: 97y :: 114y :: 101y :: 110y :: 0y :: []))
  _ensures(kind == 2 ==> return == FEMU_PS_LITERAL(65y :: 116y :: 116y :: 114y :: 105y :: 98y :: 117y :: 116y :: 101y :: 115y :: 0y :: []))
  _ensures(kind == 3 ==> return == FEMU_PS_LITERAL(68y :: 111y :: 116y :: 0y :: []))
  _ensures(kind != 2 && kind != 3 && kind != 7 && kind != 8 ==> return == FEMU_PS_LITERAL(67y :: 111y :: 109y :: 109y :: 97y :: 0y :: []))
{
  switch (kind) {
    case TOK_LPAREN: return "LParen";
    case TOK_RPAREN: return "RParen";
    case TOK_ATTRIBUTES: return "Attributes";
    case TOK_DOT: return "Dot";
    default: return "Comma";
  }
}


femu_slice_t femu_ps_filter_source(const femu_ps_filter_t *f) {
  femu_slice_t source = {f->source, f->source_len};
  return source;
}

#ifndef C2PULSE

#include <string.h>

#include "femu_ps_core_rules.h"
#include "femu_ps_parity.h"
#include "femu_ps_rest_scan.h"

/* A token: its kind, its first byte in the source, and (identifiers and strings) its text in `out->strings`. */
typedef struct {
  uint8_t kind;
  uint16_t start;
  uint16_t text_off;
  uint16_t text_len;
} tok_t;

typedef struct {
  const uint8_t *src;
  size_t len;
  femu_ps_filter_t *out;
  femu_ps_error_t *err;
  tok_t toks[FEMU_PS_FILTER_MAX_BYTES];
  size_t ntok;
  size_t pos;
  unsigned depth;
} parser_t;

/* `char::is_whitespace` (Unicode White_Space), which `str::trim` strips. */

static bool only_whitespace(const uint8_t *src, size_t len) {
  for (size_t at = 0U; at < len;) {
    size_t step = 0U;
    uint32_t c = femu_ps_utf8_scalar_at(src, len, at, &step);
    if (!is_unicode_whitespace(c)) return false;
    at += step;
  }
  return true;
}

/* At most one token per source byte, so the array cannot overflow. */
static void push_tok(parser_t *p, tok_kind_t kind, size_t start, size_t text_off, size_t text_len) {
  tok_t *t = &p->toks[p->ntok++];
  t->kind = (uint8_t)kind;
  t->start = (uint16_t)start;
  t->text_off = (uint16_t)text_off;
  t->text_len = (uint16_t)text_len;
}

/* Copies `n` bytes into the filter's string area and returns their offset (the area cannot overflow: identifiers
 * and decoded strings are never longer than their source). */
static size_t put_text(parser_t *p, const uint8_t *bytes, size_t n) {
  size_t off = p->out->strings_len;
  memcpy(p->out->strings + off, bytes, n);
  p->out->strings_len = (uint16_t)(off + n);
  return off;
}

/* `lex_string`: a double-quoted string starting at `start`, with quoted, hexadecimal and Unicode escapes. Returns the index after the
 * closing quote, or 0 on a refusal. */
static size_t lex_string(parser_t *p, size_t start) {
  size_t off = p->out->strings_len;
  size_t i = start + 1U;
  while (i < p->len) {
    uint8_t b = p->src[i];
    if (b == '"') {
      push_tok(p, TOK_STR, start, off, p->out->strings_len - off);
      return i + 1U;
    }
    if (b == '\\') {
      if (i + 1U >= p->len) {
        femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, "dangling escape in filter string");
        return 0U;
      }
      uint8_t next = p->src[i + 1U];
      uint32_t digits = femu_ps_escape_digits(next);
      if (digits != 0U) {
        if (p->len - i - 2U < digits) {
          femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, "short hexadecimal escape");
          return 0U;
        }
        const uint8_t *end = p->src + i + 2U + digits;
        int scalar = femu_ps_escape_scalar(digits == 4U ? femu_ps_hex_value(end[-4]) : 0,
                                           digits == 4U ? femu_ps_hex_value(end[-3]) : 0,
                                           femu_ps_hex_value(end[-2]), femu_ps_hex_value(end[-1]));
        if (scalar < 0) {
          femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, "invalid hexadecimal escape");
          return 0U;
        }
        uint8_t encoded[4];
        uint32_t width = femu_ps_utf8_put(encoded, (uint32_t)scalar);
        put_text(p, encoded, width);
        i += 2U + digits;
        continue;
      }
      if (!femu_ps_filter_escape_ok(next)) {
        /* The reference shows the byte as `*other as char` (a Latin-1 reading). */
        femu_ps_buf_t m;
        femu_ps_buf_init(&m);
        femu_ps_buf_str(&m, "invalid escape '\\");
        femu_ps_buf_scalar(&m, next);
        femu_ps_buf_str(&m, "' in filter string");
        femu_ps_fail_buf(p->err, FEMU_PS_INVALID_ARGUMENT, &m);
        return 0U;
      }
      put_text(p, &next, 1U);
      i += 2U;
      continue;
    }
    size_t step = femu_utf8_step(p->src, p->len, i);
    put_text(p, p->src + i, step);
    i += step;
  }
  femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, "unterminated string in filter");
  return 0U;
}

static bool lex(parser_t *p) {
  static const uint8_t kAttributes[] = "attributes";
  size_t i = 0U;
  while (i < p->len) {
    uint8_t b = p->src[i];
    bool next_eq = i + 1U < p->len && p->src[i + 1U] == '=';
    if (femu_ps_minus(b)) {
      push_tok(p, TOK_MINUS, i, 0U, 0U);
      i++;
      continue;
    }
    switch (femu_ps_filter_lex_action(b, next_eq)) {
      case 0U: i++; break;
      case 1U:
        push_tok(p, (tok_kind_t)femu_ps_filter_punct(b), i, 0U, 0U);
        i++;
        break;
      case 2U:
        push_tok(p, TOK_NE, i, 0U, 0U);
        i += 2U;
        break;
      case 3U: return femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, "'!' must be part of '!='");
      case 4U: {
        size_t next = lex_string(p, i);
        if (next == 0U) return false;
        i = next;
        break;
      }
      case 5U: {
        size_t end = femu_ps_filter_ident_end(p->src, p->len, i);
        size_t n = end - i;
        if (femu_ps_filter_word_is(p->src + i, n, kAttributes, sizeof(kAttributes) - 1U, false)) {
          push_tok(p, TOK_ATTRIBUTES, i, 0U, 0U);
        } else {
          size_t off = put_text(p, p->src + i, n);
          push_tok(p, TOK_IDENT, i, off, n);
        }
        i = end;
        break;
      }
      default: {
        femu_ps_buf_t m;
        femu_ps_buf_init(&m);
        femu_ps_buf_str(&m, "unexpected character in filter at byte ");
        femu_ps_buf_u64(&m, (uint64_t)i);
        return femu_ps_fail_buf(p->err, FEMU_PS_INVALID_ARGUMENT, &m);
      }
    }
  }
  return true;
}

static const tok_t *peek(const parser_t *p) {
  return p->pos < p->ntok ? &p->toks[p->pos] : NULL;
}

static const tok_t *bump(parser_t *p) {
  const tok_t *t = peek(p);
  if (t != NULL) p->pos++;
  return t;
}

static bool ident_is(const parser_t *p, const tok_t *t, const char *word, bool ignore_case) {
  if (t == NULL || t->kind != TOK_IDENT) return false;
  return femu_ps_filter_word_is(p->out->strings + t->text_off, t->text_len, (const uint8_t *)word, strlen(word),
                                ignore_case);
}

static bool eat_keyword(parser_t *p, const char *upper) {
  if (ident_is(p, peek(p), upper, false)) {
    p->pos++;
    return true;
  }
  return false;
}

static int add_node(parser_t *p, femu_ps_filter_kind_t kind, uint16_t a, uint16_t b, uint16_t c, uint16_t d) {
  /* At most one node per token, so the array (one slot per source byte) cannot overflow. */
  uint16_t idx = p->out->node_count++;
  femu_ps_filter_node_t *n = &p->out->nodes[idx];
  n->kind = (uint8_t)kind;
  n->a = a;
  n->b = b;
  n->c = c;
  n->d = d;
  return (int)idx;
}

static int fail(parser_t *p, const char *message) {
  femu_ps_fail(p->err, FEMU_PS_INVALID_ARGUMENT, message);
  return -1;
}

static int parse_or(parser_t *p);

/* `enter`: one more nesting level, refused past FEMU_PS_FILTER_MAX_DEPTH. */
static bool enter(parser_t *p) {
  p->depth++;
  if (p->depth > FEMU_PS_FILTER_MAX_DEPTH) {
    fail(p, "filter nests too deeply");
    return false;
  }
  return true;
}

static bool expect(parser_t *p, tok_kind_t want) {
  const tok_t *t = peek(p);
  if (t != NULL && t->kind == (uint8_t)want) {
    p->pos++;
    return true;
  }
  femu_ps_buf_t m;
  femu_ps_buf_init(&m);
  femu_ps_buf_str(&m, "expected ");
  femu_ps_buf_str(&m, tok_debug_name(want));
  femu_ps_buf_str(&m, " in filter");
  femu_ps_fail_buf(p->err, FEMU_PS_INVALID_ARGUMENT, &m);
  return false;
}

/* `parse_attr_key`: a bare identifier or a quoted string. */
static bool parse_attr_key(parser_t *p, const tok_t **key) {
  const tok_t *t = bump(p);
  if (t == NULL || (t->kind != TOK_IDENT && t->kind != TOK_STR)) {
    fail(p, "expected an attribute key");
    return false;
  }
  *key = t;
  return true;
}

/* `parse_string`: a quoted string; a stray `=` reports its line and column (in characters). */
static bool parse_string(parser_t *p, const tok_t **value) {
  const tok_t *t = bump(p);
  if (t != NULL && t->kind == TOK_STR) {
    *value = t;
    return true;
  }
  if (t != NULL && t->kind == TOK_EQ) {
    size_t column = 1U;
    size_t line = femu_ps_filter_line_col(p->src, t->start, &column);
    femu_ps_buf_t m;
    femu_ps_buf_init(&m);
    femu_ps_buf_str(&m, "Invalid filter expression: failed to parse (syntax error at line ");
    femu_ps_buf_u64(&m, (uint64_t)line);
    femu_ps_buf_str(&m, ", column ");
    femu_ps_buf_u64(&m, (uint64_t)column);
    femu_ps_buf_str(&m, ", token '=').");
    femu_ps_fail_buf(p->err, FEMU_PS_INVALID_ARGUMENT, &m);
    return false;
  }
  fail(p, "expected a quoted string");
  return false;
}

static int leaf(parser_t *p, femu_ps_filter_kind_t kind, const tok_t *key, const tok_t *value) {
  return add_node(p, kind, key->text_off, key->text_len, value != NULL ? value->text_off : 0U,
                  value != NULL ? value->text_len : 0U);
}

static int parse_has_prefix(parser_t *p) {
  p->pos++; /* hasPrefix */
  const tok_t *key = NULL;
  const tok_t *prefix = NULL;
  if (!expect(p, TOK_LPAREN) || !expect(p, TOK_ATTRIBUTES) || !expect(p, TOK_DOT) || !parse_attr_key(p, &key) ||
      !expect(p, TOK_COMMA) || !parse_string(p, &prefix) || !expect(p, TOK_RPAREN)) {
    return -1;
  }
  return leaf(p, FEMU_PS_FILTER_HAS_PREFIX, key, prefix);
}

/* `attributes.key = "v"` or `attributes.key != "v"`, after the dot. */
static int parse_comparison(parser_t *p) {
  const tok_t *key = NULL;
  const tok_t *value = NULL;
  if (!parse_attr_key(p, &key)) return -1;
  const tok_t *op = bump(p);
  if (op == NULL || (op->kind != TOK_EQ && op->kind != TOK_NE)) {
    return fail(p, "expected '=' or '!=' after attributes.key");
  }
  if (!parse_string(p, &value)) return -1;
  /* FEMU_PS_FILTER_NE follows FEMU_PS_FILTER_EQ. */
  return leaf(p, (femu_ps_filter_kind_t)(FEMU_PS_FILTER_EQ + (op->kind == TOK_NE)), key, value);
}

static int parse_attribute_term(parser_t *p) {
  p->pos++; /* attributes */
  const tok_t *t = bump(p);
  const tok_t *key = NULL;
  if (t != NULL && t->kind == TOK_COLON) {
    if (!parse_attr_key(p, &key)) return -1;
    return leaf(p, FEMU_PS_FILTER_HAS, key, NULL);
  }
  if (t != NULL && t->kind == TOK_DOT) return parse_comparison(p);
  return fail(p, "expected ':' or '.' after 'attributes'");
}

/* `( expr )`. */
static int parse_group(parser_t *p) {
  p->pos++;
  if (!enter(p)) return -1;
  int inner = parse_or(p);
  if (inner < 0) return -1;
  p->depth--;
  const tok_t *close = bump(p);
  if (close == NULL || close->kind != TOK_RPAREN) {
    return fail(p, "expected ')' in filter");
  }
  return inner;
}

static int parse_primary(parser_t *p) {
  const tok_t *t = peek(p);
  if (t != NULL && t->kind == TOK_LPAREN) return parse_group(p);
  if (ident_is(p, t, "hasPrefix", false)) {
    return parse_has_prefix(p);
  }
  if (t != NULL && t->kind == TOK_ATTRIBUTES) {
    return parse_attribute_term(p);
  }
  return fail(p, "expected a filter term (attributes..., hasPrefix(...), NOT, '(')");
}

static int parse_not(parser_t *p) {
  bool minus = peek(p) != NULL && peek(p)->kind == TOK_MINUS;
  if (minus || eat_keyword(p, "NOT")) {
    if (minus) p->pos++;
    if (!enter(p)) return -1;
    int inner = parse_not(p);
    if (inner < 0) return -1;
    p->depth--;
    return add_node(p, FEMU_PS_FILTER_NOT, (uint16_t)inner, 0U, 0U, 0U);
  }
  return parse_primary(p);
}

/* Each parenthesized group starts a fresh chain. */
static int parse_or(parser_t *p) {
  int left = parse_not(p);
  bool seen = false, previous_and = false;
  while (left >= 0) {
    bool next_and = eat_keyword(p, "AND");
    if (!next_and && !eat_keyword(p, "OR")) break;
    if (!femu_ps_boolean_chain(seen, previous_and, next_and)) return fail(p, "mixed AND and OR require parentheses");
    seen = true;
    previous_and = next_and;
    int right = parse_not(p);
    if (right < 0) return -1;
    left = add_node(p, next_and ? FEMU_PS_FILTER_AND : FEMU_PS_FILTER_OR, (uint16_t)left, (uint16_t)right, 0U, 0U);
  }
  return left;
}

bool femu_ps_filter_parse(femu_ps_filter_t *out, const uint8_t *src, size_t len, femu_ps_error_t *err) {
  femu_ps_filter_init_always(out);
  if (len > FEMU_PS_FILTER_MAX_BYTES) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "filter exceeds 256 bytes");
  }
  if (!femu_utf8_validate(src, len)) {
    return femu_ps_fail(err, FEMU_PS_INVALID_ARGUMENT, "invalid UTF-8 in filter");
  }
  if (only_whitespace(src, len)) {
    return true;
  }
  parser_t p;
  p.src = src;
  p.len = len;
  p.out = out;
  p.err = err;
  p.ntok = 0U;
  p.pos = 0U;
  p.depth = 0U;
  bool ok = lex(&p);
  int root = ok ? parse_or(&p) : -1;
  if (root >= 0 && p.pos != p.ntok) {
    root = fail(&p, "unexpected trailing tokens in filter");
  }
  if (root < 0) {
    femu_ps_filter_init_always(out);
    return false;
  }
  memcpy(out->source, src, len);
  out->source_len = (uint16_t)len;
  out->root = (uint16_t)root;
  return true;
}

static bool slice_eq(femu_slice_t a, const uint8_t *b, size_t n) {
  return a.len == n && (n == 0U || memcmp(a.ptr, b, n) == 0);
}

static bool eval(const femu_ps_filter_t *f, uint16_t idx, const femu_ps_attr_t *attrs, size_t count) {
  const femu_ps_filter_node_t *n = &f->nodes[idx];
  switch ((femu_ps_filter_kind_t)n->kind) {
    case FEMU_PS_FILTER_NOT: return !eval(f, n->a, attrs, count);
    case FEMU_PS_FILTER_AND: return eval(f, n->a, attrs, count) && eval(f, n->b, attrs, count);
    case FEMU_PS_FILTER_OR: return eval(f, n->a, attrs, count) || eval(f, n->b, attrs, count);
    default: break;
  }
  const femu_ps_attr_t *a = femu_ps_attr_find(attrs, count, femu_slice_from_bytes(f->strings + n->a, n->b));
  const uint8_t *value = f->strings + n->c;
  femu_slice_t held = a != NULL ? a->value : femu_slice_from_bytes(value, 0U);
  bool equal = slice_eq(held, value, n->d);
  /* A value of the same length starts with the leaf's value exactly when it equals it. */
  bool prefixed = equal || (held.len > n->d && (n->d == 0U || memcmp(held.ptr, value, n->d) == 0));
  return femu_ps_filter_leaf_match(n->kind, a != NULL, equal, prefixed);
}

bool femu_ps_filter_matches(const femu_ps_filter_t *f, const femu_ps_attr_t *attrs, size_t count) {
  if (f->node_count == 0U) {
    return true;
  }
  return eval(f, f->root, attrs, count);
}

#endif /* !C2PULSE */
