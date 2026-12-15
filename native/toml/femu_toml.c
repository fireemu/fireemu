#include "femu_toml_buffer.h"
#include "femu_json.h"
#include <inttypes.h>
#include <stdarg.h>

#include "femu_toml_datetime.h"
#include "femu_toml_number.h"
#include "femu_toml_text.h"

#define TOML_PRIVATE "$__toml_private_datetime"
#define TOML_DEPTH_ERROR "cannot recurse further; max recursion depth met"

typedef enum { TOML_VALUE, TOML_TABLE, TOML_TABLE_ARRAY } toml_kind_t;

/* The kind of the last value parsed; the names follow the reference's "cannot extend value of type" diagnostics. */
typedef enum {
  TOML_V_STRING,
  TOML_V_INTEGER,
  TOML_V_FLOAT,
  TOML_V_BOOLEAN,
  TOML_V_DATETIME,
  TOML_V_ARRAY,
  TOML_V_TABLE
} toml_value_kind_t;

static const char *const k_toml_value_kind_names[] = {"string", "integer", "float", "boolean", "datetime", "array",
                                                       "inline table"};

typedef struct toml_node {
  femu_slice_t key;
  size_t at, end;
  toml_kind_t kind;
  bool header_defined;     /* opened by its own `[header]` */
  bool dotted;             /* created by a dotted key; only such tables take more dotted keys */
  uint8_t value_kind;      /* a leaf's `toml_value_kind_t`, for diagnostics */
  femu_slice_t value_json; /* a leaf's value */
  toml_conversion_error_t *conversion_error;
  struct toml_node *first;
  struct toml_node *last;
  struct toml_node *next;
} toml_node_t;

typedef struct {
  const uint8_t *s;
  size_t len;
  size_t pos;
  femu_toml_diag_t *diag;
  femu_toml_stage_t stage;
  bool oom;
  femu_arena_t *arena;
  bool failed;
  bool nonfinite;
  bool has_private;
  bool datetime;       /* a datetime value was read (refused after parsing, like the reference) */
  bool only_datetimes; /* re-parse that marks only datetimes, to tell which special value is reported */
  uint8_t value_kind;  /* `toml_value_kind_t` of the value just read */
} toml_t;

static femu_toml_span_t span(size_t start, size_t end) {
  return (femu_toml_span_t){true, start, end};
}

static bool toml_fail_at(toml_t *t, size_t at, const char *fmt, ...) {
  if (t->failed) return false;
  t->failed = true;
  femu_toml_diag_t *d = t->diag;
  if (!d) return false;
  d->stage = t->stage;
  d->line = d->column = 1U;
  for (size_t i = 0U; i < at && i < t->len; i++) {
    if (t->s[i] == '\n') {
      d->line++;
      d->column = 1U;
    } else if ((t->s[i] & 0xc0U) != 0x80U) {
      d->column++;
    }
  }
  if (!d->unexpected.present) d->unexpected = span(at, at);
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(d->description, sizeof(d->description), fmt, ap);
  va_end(ap);
  return false;
}

static bool toml_oom(toml_t *t, size_t at) {
  t->oom = true;
  return toml_fail_at(t, at, "out of memory");
}

static bool report(toml_t *t, femu_toml_span_t unexpected, femu_toml_span_t context,
                   const char *description, const femu_toml_expected_t *expected, size_t count) {
  if (t->diag && !t->failed) {
    t->diag->unexpected = unexpected;
    t->diag->context = context;
    t->diag->has_expected = expected != NULL;
    t->diag->count = count;
    for (size_t i = 0; i < count; ++i) t->diag->expected[i] = expected[i];
  }
  return toml_fail_at(t, unexpected.start, "%s", description);
}

#define LIT(x) {true, (x)}
#define DESC(x) {false, (x)}
#define EXPECT(...) (const femu_toml_expected_t[]){__VA_ARGS__}, (sizeof((const femu_toml_expected_t[]){__VA_ARGS__}) / sizeof(femu_toml_expected_t))
#define NOTHING (const femu_toml_expected_t[]){{0}}, 0U
#define NO_CONTEXT (femu_toml_span_t){0}

void femu_toml_message(const femu_toml_diag_t *d, char *out, size_t cap) {
  if (!cap) return;
  int n = snprintf(out, cap, "%s%s", d->description, d->has_expected ? ", expected " : "");
  if (!d->has_expected || n < 0 || (size_t)n >= cap) return;
  size_t used = (size_t)n;
  if (!d->count) (void)snprintf(out + used, cap - used, "nothing");
  for (size_t i = 0; i < d->count && used < cap; ++i) {
    const femu_toml_expected_t *e = &d->expected[i];
    bool newline = e->literal && !strcmp(e->text, "\n");
    const char *quote = e->literal && !newline ? "`" : "";
    n = snprintf(out + used, cap - used, "%s%s%s%s", i ? ", " : "", quote, newline ? "newline" : e->text, quote);
    if (n < 0) return;
    used += (size_t)n;
  }
}

static int toml_peek(const toml_t *t, size_t ahead) {
  return t->pos + ahead < t->len ? (int)t->s[t->pos + ahead] : -1;
}

static void toml_skip_spaces(toml_t *t) {
  while (t->pos < t->len && (t->s[t->pos] == ' ' || t->s[t->pos] == '\t')) t->pos++;
}

static size_t comment_end(const toml_t *t) {
  size_t i = t->pos;
  while (i < t->len && t->s[i] != '\r' && t->s[i] != '\n') ++i;
  return i;
}

static bool toml_comment(toml_t *t) {
  if (toml_peek(t, 0U) != '#') return true;
  size_t comment = t->pos++;
  while (t->pos < t->len) {
    uint8_t ch = t->s[t->pos];
    if (ch == '\n' || ch == '\r') break;
    if (!femu_toml_comment_byte(ch))
      return report(t, span(t->pos, t->pos), span(comment, comment_end(t)), "invalid comment character", EXPECT(DESC("printable characters")));
    t->pos++;
  }
  return true;
}

static bool toml_skip_line_tail(toml_t *t) {
  toml_skip_spaces(t);
  if (!toml_comment(t)) return false;
  if (toml_peek(t, 0U) == '\r' && femu_toml_break_width('\r', (uint8_t)toml_peek(t, 1U)) == 0U)
    return report(t, span(t->pos + 1U, t->pos + 1U), span(t->pos, t->pos + 1U), "carriage return must be followed by newline", EXPECT(LIT("\n")));
  return true;
}

/* Spaces, a comment, and then the end of the line (or of the document). */
static size_t token_end(const toml_t *t, size_t at);

static bool toml_end_of_line(toml_t *t) {
  size_t tail = t->pos;
  if (!toml_skip_line_tail(t)) return false;
  if (toml_peek(t, 0U) == '\r') t->pos++;
  if (t->pos < t->len && t->s[t->pos] != '\n') return report(t, span(t->pos, t->pos), span(tail, token_end(t, t->pos)), "unexpected key or value", EXPECT(LIT("\n"), LIT("#")));
  if (t->pos < t->len) t->pos++;
  return true;
}

static bool toml_line_break(toml_t *t) {
  size_t width = femu_toml_break_width((uint8_t)toml_peek(t, 0U), (uint8_t)toml_peek(t, 1U));
  t->pos += width;
  return width != 0U;
}

/* Spaces, newlines and comments inside arrays and inline tables. */
static bool toml_skip_blank(toml_t *t) {
  do {
    if (!toml_skip_line_tail(t)) return false;
  } while (toml_line_break(t));
  return true;
}

static int hex_value(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

static void put_utf8(toml_buf_t *b, uint32_t cp) {
  uint8_t u[4];
  size_t n;
  if (cp < 0x80U) {
    u[0] = (uint8_t)cp;
    n = 1U;
  } else if (cp < 0x800U) {
    u[0] = (uint8_t)(0xC0U | (cp >> 6));
    u[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 2U;
  } else if (cp < 0x10000U) {
    u[0] = (uint8_t)(0xE0U | (cp >> 12));
    u[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    u[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 3U;
  } else {
    u[0] = (uint8_t)(0xF0U | (cp >> 18));
    u[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
    u[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    u[3] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 4U;
  }
  tb_put(b, u, n);
}

/* toml_parser collects structural errors before decoding any keys or values. Replay
 * just that pass on failure so successful documents still need only one traversal.
 * Quoted tokens consume escapes without validating them. */
static void toml_scan_string(toml_t *t) {
  uint8_t quote = t->s[t->pos++];
  bool multi = toml_peek(t, 0U) == quote && toml_peek(t, 1U) == quote;
  if (multi) t->pos += 2U;
  while (t->pos < t->len) {
    uint8_t c = t->s[t->pos];
    if (!multi && c == '\n') return;
    if (multi && c == quote) {
      size_t run = femu_toml_quotes(t->s + t->pos, t->len - t->pos, quote);
      t->pos += run;
      if (run >= 3U) return;
    } else {
      t->pos++;
      if (c == quote) return;
      if (quote == '"' && c == '\\' && (toml_peek(t, 0U) == '"' || toml_peek(t, 0U) == '\\')) t->pos++;
    }
  }
}

/* Only values allow triple delimiters. Literal strings preserve backslashes. */
static bool toml_string(toml_t *t, femu_slice_t *out, bool value) {
  size_t start = t->pos;
  uint8_t quote = t->s[t->pos];
  bool multi = toml_peek(t, 1U) == quote && toml_peek(t, 2U) == quote;
  toml_t token = *t;
  toml_scan_string(&token);
  bool basic = quote == '"';
  if (multi && !value)
    return report(t, span(start, token.pos), NO_CONTEXT,
                  basic ? "keys cannot be multi-line basic strings" : "keys cannot be multi-line literal strings",
                  EXPECT(DESC("basic string"), DESC("literal string")));
  size_t width = multi ? 3U : 1U;
  if (token.pos - start < 2U * width || memcmp(t->s + start, t->s + token.pos - width, width) != 0) {
    const char *description = basic ? (multi ? "invalid multi-line basic string" : "invalid basic string")
                                    : (multi ? "invalid multi-line literal string" : "invalid literal string");
    return report(t, span(token.pos, token.pos), NO_CONTEXT, description, EXPECT(LIT(basic ? "\"" : "'")));
  }
  size_t end = token.pos - width;
  t->pos += width;
  if (multi) (void)toml_line_break(t);
  toml_buf_t b = {0};
  for (;;) {
    size_t line_start = t->pos;
    if (multi && toml_line_break(t)) {
      tb_put(&b, t->s + line_start, t->pos - line_start);
      continue;
    }
    if (t->pos >= t->len || t->s[t->pos] == '\n') {
      free(b.buf);
      return toml_fail_at(t, start, "unterminated string");
    }
    uint8_t ch = t->s[t->pos];
    if (ch == quote) {
      if (!multi) {
        t->pos++;
        break;
      }
      size_t run = femu_toml_quotes(t->s + t->pos, t->len - t->pos, quote);
      tb_put(&b, t->s + t->pos, femu_toml_quote_content(run));
      t->pos += run;
      if (run >= 3U) break;
      continue;
    }
    if ((ch < 0x20U && ch != '\t') || ch == 0x7FU) {
      free(b.buf);
      if (multi && ch == '\r')
        return report(t, span(t->pos + 1U, t->pos + 1U), span(t->pos, t->pos + 1U), "carriage return must be followed by newline", EXPECT(LIT("\n")));
      if (basic) {
        femu_toml_span_t bad = span(t->pos, t->pos + 1U);
        if (multi) return report(t, bad, NO_CONTEXT, "invalid multi-line basic string", EXPECT(LIT("\\"), DESC("characters")));
        return report(t, bad, NO_CONTEXT, "invalid basic string", EXPECT(DESC("non-double-quote visible characters"), LIT("\\")));
      }
      return report(t, span(t->pos, t->pos), NO_CONTEXT, multi ? "invalid multi-line literal string" : "invalid literal string",
                    EXPECT(DESC(multi ? "non-single-quote characters" : "non-single-quote visible characters")));
    }
    if (ch == '\\' && quote == '"') {
      if (multi) {
        size_t slash = t->pos++;
        toml_skip_spaces(t);
        if (toml_line_break(t)) {
          do {
            toml_skip_spaces(t);
          } while (toml_line_break(t));
          continue;
        }
        if (t->pos > slash + 1U) {
          free(b.buf);
          return report(t, span(t->pos, t->pos), NO_CONTEXT, "invalid multi-line basic string", EXPECT(LIT("\n")));
        }
        t->pos = slash;
      }
      int e = t->pos + 1U < end ? toml_peek(t, 1U) : -1;
      static const char k_simple[] = "betnfr\"\\";
      static const char k_value[] = "\b\033\t\n\f\r\"\\";
      const char *hit = e > 0 ? strchr(k_simple, e) : NULL;
      if (hit != NULL) {
        char v = k_value[hit - k_simple];
        tb_put(&b, &v, 1U);
        t->pos += 2U;
        continue;
      }
      size_t digits = femu_toml_escape_digits((uint8_t)e);
      uint32_t cp = 0U;
      if (!digits) {
        free(b.buf);
        return report(t, span(t->pos + 1U, t->pos + 1U), NO_CONTEXT, "missing escaped value", EXPECT(LIT("b"), LIT("e"), LIT("f"), LIT("n"), LIT("r"), LIT("\\"), LIT("\""), LIT("x"), LIT("u"), LIT("U")));
      }
      for (size_t i = 0U; i < digits; i++) {
        size_t at = t->pos + 2U + i;
        int h = at < end ? hex_value(t->s[at]) : -1;
        if (h < 0) {
          free(b.buf);
          return report(t, span(at, at), NO_CONTEXT, "too few unicode value digits", EXPECT(DESC("unicode hexadecimal value")));
        }
        cp = (cp << 4) | (uint32_t)h;
      }
      if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        free(b.buf);
        return report(t, span(t->pos + 2U, t->pos + 2U), NO_CONTEXT, "invalid value", EXPECT(DESC("unicode hexadecimal value")));
      }
      put_utf8(&b, cp);
      t->pos += 2U + digits;
      continue;
    }
    tb_put(&b, &ch, 1U);
    t->pos++;
  }
  if (b.oom) {
    free(b.buf);
    return toml_oom(t, start);
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(t->arena, b.len + 1U);
  if (dst == NULL) {
    free(b.buf);
    return toml_oom(t, start);
  }
  if (b.len > 0U) memcpy(dst, b.buf, b.len);
  free(b.buf);
  *out = femu_slice_from_bytes(dst, b.len);
  return true;
}


/* A dotted key: up to `FEMU_TOML_LIMIT` bare or quoted parts, and where each part starts. */
typedef struct {
  femu_slice_t parts[FEMU_TOML_LIMIT];
  size_t at[FEMU_TOML_LIMIT];
  size_t header_at, header_end;
  size_t count;
} toml_key_t;

static bool toml_atom_char(uint8_t ch);
static size_t toml_scalar_end(const toml_t *t, size_t at);

static bool toml_key_parts(toml_t *t, femu_slice_t *parts, size_t *at, size_t *count) {
  *count = 0U;
  for (;;) {
    toml_skip_spaces(t);
    int ch = toml_peek(t, 0U);
    femu_slice_t part;
    size_t part_at = t->pos;
    if (ch == '"' || ch == '\'') {
      if (!toml_string(t, &part, false)) return false;
    } else {
      size_t s = t->pos;
      while (is_bare_key_char(toml_peek(t, 0U))) t->pos++;
      if (t->pos < t->len && toml_atom_char(t->s[t->pos])) {
        size_t end = t->pos + 1U;
        while (end < t->len && toml_atom_char(t->s[end]) && !is_bare_key_char(t->s[end])) ++end;
        return report(t, span(t->pos, end), NO_CONTEXT, "invalid unquoted key", EXPECT(DESC("letters"), DESC("numbers"), LIT("-"), LIT("_")));
      }
      if (t->pos == s) return report(t, span(s, s), NO_CONTEXT, "unquoted keys cannot be empty", EXPECT(DESC("letters"), DESC("numbers"), LIT("-"), LIT("_")));
      part = femu_slice_from_bytes(t->s + s, t->pos - s);
    }
    if (*count == FEMU_TOML_LIMIT) {
      toml_fail_at(t, t->pos, "recursion limit");
      t->diag->unexpected = NO_CONTEXT;
      return false;
    }
    if (at != NULL) at[*count] = part_at;
    parts[(*count)++] = part;
    toml_skip_spaces(t);
    if (toml_peek(t, 0U) != '.') return true;
    t->pos++;
  }
}

static bool toml_key(toml_t *t, toml_key_t *key) {
  return toml_key_parts(t, key->parts, key->at, &key->count);
}

static toml_node_t *node_new(toml_t *t, femu_slice_t key, toml_kind_t kind) {
  toml_node_t *n = (toml_node_t *)femu_arena_alloc(t->arena, sizeof(toml_node_t));
  if (n == NULL) return NULL;
  memset(n, 0, sizeof(*n));
  if (key.len == sizeof(TOML_PRIVATE) - 1U && memcmp(key.ptr, TOML_PRIVATE, key.len) == 0) t->has_private = true;
  n->key = key;
  n->kind = kind;
  return n;
}

static toml_node_t *node_child(toml_node_t *table, femu_slice_t key) {
  for (toml_node_t *n = table->first; n != NULL; n = n->next) {
    if (femu_slice_eq(n->key, key)) return n;
  }
  return NULL;
}

static void node_append(toml_node_t *table, toml_node_t *child) {
  if (table->last == NULL) table->first = child;
  else table->last->next = child;
  table->last = child;
}


static bool toml_duplicate_key(toml_t *t, size_t at) {
  return report(t, span(at, token_end(t, at)), NO_CONTEXT, "duplicate key", NULL, 0U);
}

static bool toml_cannot_extend(toml_t *t, const toml_node_t *value, size_t at) {
  if (t->diag) t->diag->unexpected = span(at, token_end(t, at));
  return toml_fail_at(t, at, "cannot extend value of type %s with a dotted key", k_toml_value_kind_names[value->value_kind]);
}

/* The table `key->parts[0..count)` names below `root`, made as needed; `NULL` (after failing) when it cannot be
 * entered. As in the reference's `descend_path`: a table of arrays is entered at its last row; a dotted key
 * (`dotted`) cannot enter a table a header defined; crossing a value fails at that value's part. A dotted key also
 * cannot put its value in a table that dotted keys did not make (the reference's "mixed table types"): that fails at
 * the value's own part. */
static toml_node_t *toml_walk(toml_t *t, toml_node_t *root, const toml_key_t *key, size_t count, bool dotted, bool in_inline) {
  toml_node_t *cur = root;
  for (size_t i = 0U; i < count; i++) {
    toml_node_t *next = node_child(cur, key->parts[i]);
    if (next == NULL) {
      next = node_new(t, key->parts[i], TOML_TABLE);
      if (next == NULL) {
        (void)toml_oom(t, key->at[i]);
        return NULL;
      }
      next->at = key->at[i];
      if (t->has_private) next->end = token_end(t, next->at);
      next->dotted = dotted;
      node_append(cur, next);
    } else if (next->kind == TOML_VALUE) {
      if (in_inline && next->value_kind == TOML_V_TABLE) (void)toml_duplicate_key(t, key->at[i]);
      else (void)toml_cannot_extend(t, next, key->at[i]);
      return NULL;
    } else if (next->kind == TOML_TABLE_ARRAY) {
      next = next->last;
    } else if (dotted && next->header_defined) {
      (void)toml_duplicate_key(t, key->at[i]);
      return NULL;
    }
    cur = next;
  }
  if (dotted && count > 0U && !cur->dotted) {
    (void)toml_duplicate_key(t, key->at[count]);
    return NULL;
  }
  return cur;
}

/* Store the value just read as the leaf `key->parts[count - 1]` of `table`. */
static bool toml_put_leaf(toml_t *t, toml_node_t *table, const toml_key_t *key, size_t start, const toml_buf_t *value) {
  size_t last = key->count - 1U;
  if (node_child(table, key->parts[last]) != NULL) return toml_duplicate_key(t, key->at[last]);
  toml_node_t *leaf = node_new(t, key->parts[last], TOML_VALUE);
  uint8_t *copy = leaf != NULL ? (uint8_t *)femu_arena_alloc(t->arena, value->len + 1U) : NULL;
  if (copy == NULL || value->oom) return toml_oom(t, key->at[0]);
  if (value->len > 0U) memcpy(copy, value->buf, value->len);
  copy[value->len] = 0;
  leaf->at = start;
  leaf->end = t->pos;
  leaf->value_json = femu_slice_from_bytes(copy, value->len);
  leaf->value_kind = t->value_kind;
  leaf->conversion_error = value->conversion_error;
  node_append(table, leaf);
  return true;
}

static bool toml_value(toml_t *t, toml_buf_t *out, uint32_t depth);
static bool toml_serialize(const toml_node_t *table, toml_buf_t *out);

static bool toml_emit(toml_t *t, toml_node_t *root, toml_buf_t *out);

/* An inline table is serialized at once (it cannot be extended later). */
static bool toml_inline_table(toml_t *t, toml_buf_t *out, uint32_t depth) {
  t->pos++;
  toml_node_t *root = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (root == NULL) return toml_oom(t, t->pos);
  for (;;) {
    size_t after_separator = t->pos;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) == '}') {
      t->pos++;
      return toml_emit(t, root, out);
    }
    if (toml_peek(t, 0U) == -1) return report(t, span(after_separator, after_separator), NO_CONTEXT, "unclosed inline table", EXPECT(LIT("}")));
    toml_key_t key;
    if (!toml_key(t, &key)) return false;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) != '=') return report(t, span(t->pos, t->pos), NO_CONTEXT, "invalid literal string", EXPECT(LIT("'")));
    t->pos++;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) == '}') return report(t, span(t->pos, t->pos), NO_CONTEXT, "invalid literal string", EXPECT(LIT("'")));
    size_t start = t->pos;
    toml_buf_t value = {0};
    if (!toml_value(t, &value, depth)) {
      free(value.buf);
      return false;
    }
    toml_node_t *table = toml_walk(t, root, &key, key.count - 1U, true, true);
    bool ok = table != NULL && toml_put_leaf(t, table, &key, start, &value);
    free(value.buf);
    if (!ok) return false;
    size_t after_value = t->pos;
    if (!toml_skip_blank(t)) return false;
    int ch = toml_peek(t, 0U);
    if (ch == -1) return report(t, span(after_value, after_value), NO_CONTEXT, "unclosed inline table", EXPECT(LIT("}")));
    if (ch == ',') t->pos++;
    else if (ch != '}') return toml_fail_at(t, t->pos, "expected , or }");
  }
}

static bool toml_array(toml_t *t, toml_buf_t *out, uint32_t depth) {
  t->pos++;
  tb_puts(out, "[");
  bool first = true;
  for (;;) {
    if (!toml_skip_blank(t)) return false;
    if (t->pos >= t->len) return toml_fail_at(t, t->pos, "unterminated array");
    if (t->s[t->pos] == ']') {
      t->pos++;
      tb_puts(out, "]");
      return true;
    }
    if (!first) tb_puts(out, ",");
    first = false;
    if (!toml_value(t, out, depth)) return false;
    if (!toml_skip_blank(t)) return false;
    if (t->pos >= t->len) return toml_fail_at(t, t->pos, "unterminated array");
    if (t->s[t->pos] == ',') {
      t->pos++;
    } else if (t->s[t->pos] != ']') {
      return toml_fail_at(t, t->pos, "expected , or ]");
    }
  }
}

static bool toml_separator_error(toml_t *t, size_t at) {
  return report(t, span(at, at + 1U), NO_CONTEXT, "`_` may only go between digits", NOTHING);
}

/* Rust converts numeric tokens only after decoding the document. Keep conversion
 * errors on their values until table order is known. Array elements share a buffer,
 * so the first failing element wins. No partial JSON is returned on failure. */
static bool toml_defer_conversion(toml_t *t, toml_buf_t *out, size_t at, const char *fmt, ...) {
  if (!out->conversion_error) {
    toml_conversion_error_t *error = femu_arena_alloc(t->arena, sizeof(*error));
    if (!error) return toml_oom(t, at);
    error->integer_suffix = NULL;
    error->at = at;
    error->end = t->pos;
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(error->message, sizeof(error->message), fmt, args);
    va_end(args);
    out->conversion_error = error;
  }
  return true;
}

/* The reference distinguishes a rejected i128/u128 value from a token too wide even for the TOML parser. */
static bool toml_wide_integer(toml_t *t, toml_buf_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
  const unsigned __int128 sign = (unsigned __int128)1U << 127U;
  const unsigned __int128 limit = negative ? sign : (unsigned __int128)-1;
  unsigned __int128 n = 0;
  for (size_t i = first; i < t->pos; ++i) {
    if (t->s[i] == '_') continue;
    uint32_t digit = femu_toml_digit(t->s[i]);
    if (n > (limit - digit) / radix) return toml_defer_conversion(t, out, at, "integer number overflowed");
    n = n * radix + digit;
  }
  const char *suffix = !negative && n >= sign ? " as u128" : " as i128";
  char digits[40];
  size_t pos = sizeof(digits) - 1U;
  digits[pos] = '\0';
  do {
    digits[--pos] = (char)('0' + n % 10U);
    n /= 10U;
  } while (n != 0);
  if (out->conversion_error) return true;
  if (negative) tb_puts(out, "-");
  tb_puts(out, digits + pos);
  if (!toml_defer_conversion(t, out, at, "invalid type: integer `%s%s`%s, expected any valid TOML value",
                             negative ? "-" : "", digits + pos, suffix)) return false;
  out->conversion_error->integer_suffix = suffix;
  return true;
}

static bool toml_integer(toml_t *t, toml_buf_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
  t->value_kind = TOML_V_INTEGER;
  uint64_t n = 0;
  for (size_t i = first; i < t->pos; ++i) {
    if (t->s[i] == '_') continue;
    if (!femu_toml_append(n, radix, femu_toml_digit(t->s[i]), &n)) return toml_wide_integer(t, out, at, first, radix, negative);
  }
  if (negative && n > (uint64_t)INT64_MAX + 1U) return toml_wide_integer(t, out, at, first, radix, true);
  char num[24];
  (void)snprintf(num, sizeof(num), "%s%" PRIu64, negative && n > 0U ? "-" : "", n);
  tb_puts(out, num);
  if (!negative && n > INT64_MAX && !out->conversion_error) {
    if (!toml_defer_conversion(t, out, at, "u64 value was too large")) return false;
    out->conversion_error->integer_suffix = "";
  }
  return true;
}

/* Validate all float groups before checking separators, as in ensure_float. */
static bool toml_float_digits(toml_t *t, size_t *cursor, const char *part, bool mantissa) {
  size_t first = *cursor, digits = 0U;
  while (*cursor < t->pos) {
    uint8_t c = t->s[*cursor];
    if (femu_toml_digit(c) < 10U) digits++;
    else if (c != '_') break;
    (*cursor)++;
  }
  if (digits == 0U) return report(t, span(first, first), NO_CONTEXT, part, EXPECT(DESC("digits")));
  if (mantissa && digits > 1U && t->s[first] == '0')
    return report(t, span(first, first + 1U), NO_CONTEXT, "unexpected leading zero", NOTHING);
  return true;
}

static bool toml_float(toml_t *t, toml_buf_t *out, size_t at, size_t i) {
  if (!toml_float_digits(t, &i, "invalid mantissa", true)) return false;
  if (i < t->pos && t->s[i] == '.') {
    ++i;
    if (!toml_float_digits(t, &i, "invalid fraction", false)) return false;
  }
  if (i < t->pos && (t->s[i] == 'e' || t->s[i] == 'E')) {
    ++i;
    if (i < t->pos && (t->s[i] == '+' || t->s[i] == '-')) ++i;
    if (!toml_float_digits(t, &i, "invalid exponent", false)) return false;
  }
  if (i != t->pos) return report(t, span(i, t->pos), NO_CONTEXT, "invalid float", NOTHING);
  for (size_t k = at; k < t->pos; k++) {
    if (t->s[k] == '_' && (k == at || k + 1U == t->pos || femu_toml_digit(t->s[k - 1U]) >= 10U ||
                           femu_toml_digit(t->s[k + 1U]) >= 10U)) return toml_separator_error(t, k);
  }
  size_t offset = out->len;
  for (size_t k = at + (t->s[at] == '+'); k < t->pos; ++k) {
    if (t->s[k] != '_') tb_put(out, t->s + k, 1U);
  }
  if (out->oom) return toml_oom(t, at);
  femu_slice_t token = femu_slice_from_bytes((const uint8_t *)out->buf + offset, out->len - offset);
  femu_json_val_t value;
  femu_json_err_t status = femu_json_parse_preserve_number_kinds(token, t->arena, &value);
  t->value_kind = TOML_V_FLOAT;
  if (status == FEMU_JSON_ERR_NUMBER_RANGE) return toml_defer_conversion(t, out, at, "floating-point number overflowed");
  if (status != FEMU_JSON_OK) return toml_oom(t, at);
  return true;
}

static bool toml_invalid_scalar(toml_t *t, size_t at, size_t end);

static bool toml_number(toml_t *t, toml_buf_t *out, size_t at) {
  const uint8_t *s = t->s;
  size_t end = t->pos;
  if (at == end) return report(t, span(at, end), NO_CONTEXT, "string values must be quoted", EXPECT(DESC("literal string")));
  bool negative = s[at] == '-';
  size_t first = at + (negative || s[at] == '+');
  if (first == end) return report(t, span(at, end), NO_CONTEXT, "string values must be quoted", EXPECT(DESC("literal string")));
  if (s[first] == '+' || s[first] == '-') return report(t, span(first, first + 1U), NO_CONTEXT, "redundant numeric sign", NOTHING);
  if (end - first == 3U && (memcmp(s + first, "nan", 3U) == 0 || memcmp(s + first, "inf", 3U) == 0)) {
    t->nonfinite = true;
    t->value_kind = TOML_V_FLOAT;
    tb_puts(out, t->only_datetimes ? "0" : "null");
    return true;
  }
  if (s[first] == 'i' || s[first] == 'I') return report(t, span(first, t->pos), NO_CONTEXT, "invalid float", EXPECT(LIT("inf")));
  if (s[first] == 'n' || s[first] == 'N') return report(t, span(first, t->pos), NO_CONTEXT, "invalid float", EXPECT(LIT("nan")));
  if (s[first] == '.') return report(t, span(at, at), NO_CONTEXT, "invalid mantissa", EXPECT(DESC("digits")));
  uint32_t radix = 10U;
  if (s[first] == '0' && end - first >= 2U) {
    uint8_t next = s[first + 1U];
    switch (next) {
      case 'X': case 'x': radix = 16U; break;
      case 'O': case 'o': radix = 8U; break;
      case 'B': case 'b': radix = 2U; break;
      default: break;
    }
    if (radix != 10U) {
      if (first != at) return report(t, span(at, at + 1U), NO_CONTEXT, "integers with a radix cannot be signed", NOTHING);
      if (next < 'a') return report(t, span(at, at + 2U), NO_CONTEXT, "radix must be lowercase", EXPECT(LIT(next == 'X' ? "0x" : next == 'B' ? "0b" : "0o")));
      first += 2U;
    }
  }
  if (radix == 10U) {
    size_t rest = first;
    while (rest < end && femu_toml_digit(s[rest]) < 10U) rest++;
    if (rest == first && s[first] != '_') return toml_invalid_scalar(t, at, end);
    if (memchr(s + rest, '.', end - rest) || memchr(s + rest, 'e', end - rest) || memchr(s + rest, 'E', end - rest))
      return toml_float(t, out, at, first);
    if (rest < end && s[rest] != '_') return toml_invalid_scalar(t, at, end);
    if (s[first] == '0' && end - first > 1U) return report(t, span(first, first + 1U), NO_CONTEXT, "unexpected leading zero", NOTHING);
  }
  size_t i = femu_toml_digits_end(s, end, first, radix);
  if (i == end && first != end) return toml_integer(t, out, at, first, radix, negative);
  if (radix != 10U && i < end) {
    if (i == first && (s[i] == '+' || s[i] == '-')) return report(t, span(i, i + 1U), NO_CONTEXT, "unexpected sign", NOTHING);
    for (size_t k = i; k < end; ++k) {
      if (s[k] != '_' && femu_toml_digit(s[k]) >= radix)
        return toml_fail_at(t, k, "invalid %s number", radix == 2U ? "binary" : radix == 8U ? "octal" : "hexadecimal");
    }
  }
  for (size_t k = i; k < end; ++k) {
    if (s[k] == '_' && (k == first || k + 1U == end || femu_toml_digit(s[k - 1U]) >= 16U ||
                         femu_toml_digit(s[k + 1U]) >= 16U)) return toml_separator_error(t, k);
  }
  t->value_kind = TOML_V_INTEGER;
  return toml_defer_conversion(t, out, at, "integer number overflowed");
}

/* The reference (toml_parser 1.1.5) reads an unquoted value as one scalar: atoms (runs that stop at
 * `.=,[]{} \t#\r\n`), `.` tokens, and blanks followed by another atom. */
static bool toml_atom_char(uint8_t ch) {
  return ch != '.' && ch != '=' && ch != ',' && ch != '[' && ch != ']' && ch != '{' && ch != '}' && ch != ' ' &&
         ch != '\t' && ch != '#' && ch != '\r' && ch != '\n';
}

static bool toml_atom_start(uint8_t ch) { return toml_atom_char(ch) && ch != '"' && ch != '\''; }

/* The end of the scalar starting at `at`. */
static size_t toml_scalar_end(const toml_t *t, size_t at) {
  size_t i = at;
  while (i < t->len) {
    uint8_t ch = t->s[i];
    if (ch == '.') {
      i++;
    } else if (toml_atom_start(ch)) {
      while (i < t->len && toml_atom_char(t->s[i])) i++;
    } else if (ch == ' ' || ch == '\t') {
      size_t j = i;
      while (j < t->len && (t->s[j] == ' ' || t->s[j] == '\t')) j++;
      if (j == t->len || !toml_atom_start(t->s[j])) break;
      i = j;
    } else {
      break;
    }
  }
  return i;
}

static size_t token_end(const toml_t *t, size_t at) {
  if (at >= t->len) return t->len;
  if (t->s[at] == '"' || t->s[at] == '\'') {
    toml_t copy = *t;
    copy.pos = at;
    toml_scan_string(&copy);
    return copy.pos;
  }
  if (!toml_atom_char(t->s[at])) return at + 1U;
  while (at < t->len && toml_atom_char(t->s[at])) ++at;
  return at;
}

/* Empty key components are decoder errors. Return the end of the last component
 * before trailing whitespace, or zero if a component is missing. */
static size_t toml_scan_key(toml_t *t) {
  for (;;) {
    toml_skip_spaces(t);
    size_t start = t->pos;
    int ch = toml_peek(t, 0U);
    if (ch == '"' || ch == '\'') toml_scan_string(t);
    else while (t->pos < t->len && toml_atom_char(t->s[t->pos])) t->pos++;
    size_t end = t->pos;
    toml_skip_spaces(t);
    if (toml_peek(t, 0U) != '.') return end == start ? 0U : end;
    t->pos++;
  }
}

static bool toml_scan_value(toml_t *t, unsigned depth);

static bool toml_scan_container(toml_t *t, unsigned depth) {
  femu_toml_span_t opening = span(t->pos, t->pos + 1U);
  bool table = t->s[t->pos++] == '{';
  int close = table ? '}' : ']';
  enum { KEY, ASSIGN, VALUE, COMMA } state = table ? KEY : VALUE;
  static const femu_toml_expected_t expected[] = {DESC("key"), LIT("="), DESC("value"), LIT(",")};
  for (;;) {
    size_t last = t->pos;
    while (last && (t->s[last - 1U] == ' ' || t->s[last - 1U] == '\t')) last--;
    if (!toml_skip_blank(t)) return false;
    int ch = toml_peek(t, 0U);
    if (ch < 0)
      return report(t, span(last, last), opening, table ? "unclosed inline table" : "unclosed array", EXPECT(LIT(table ? "}" : "]")));
    if (ch == close) {
      t->pos++;
      return true;
    }
    if (ch == ',') {
      if (state != COMMA)
        return report(t, span(t->pos, t->pos + !table), opening, table ? "extra comma in inline table" : "extra comma in array", &expected[state], 1U);
      state = table ? KEY : VALUE;
      t->pos++;
    } else if (ch == '=') {
      if (!table) return report(t, span(t->pos, t->pos + 1U), opening, "unexpected `=` in array", EXPECT(DESC("value"), LIT("]")));
      if (state != KEY && state != ASSIGN)
        return report(t, span(t->pos, t->pos), opening, "extra assignment between key-value pairs", &expected[state], 1U);
      t->pos++;
      state = VALUE;
    } else if (ch == '}' || ch == ']') {
      if (!table && state == COMMA)
        return report(t, span(t->pos, t->pos), opening, "missing comma between array elements", EXPECT(LIT(",")));
      if (table && state != VALUE)
        return report(t, span(t->pos, t->pos), opening, "invalid inline table element", &expected[state], 1U);
      return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), table ? "missing array opening" : "missing inline table opening", EXPECT(LIT(table ? "[" : "{")));
    } else if (state == VALUE) {
      if (!toml_scan_value(t, depth)) return false;
      state = COMMA;
    } else if (state == ASSIGN) {
      return report(t, span(t->pos, t->pos), opening, "missing assignment between key-value pairs", EXPECT(LIT("=")));
    } else if (table && (ch == '[' || ch == '{')) {
      return report(t, span(t->pos, t->pos), opening, "missing key for inline table element", &expected[state], 1U);
    } else if (state == KEY) {
      (void)toml_scan_key(t);
      state = ASSIGN;
    } else {
      return report(t, span(t->pos, t->pos), opening, table ? "missing comma between key-value pairs" : "missing comma between array elements", EXPECT(LIT(",")));
    }
  }
}

static bool toml_scan_value(toml_t *t, unsigned depth) {
  int ch = toml_peek(t, 0U);
  if (ch == '[' || ch == '{') {
    if (depth >= FEMU_TOML_LIMIT)
      return report(t, span(t->pos, t->pos + 1U), NO_CONTEXT, TOML_DEPTH_ERROR, NULL, 0U);
    return toml_scan_container(t, depth + 1U);
  }
  if (ch == '=') return report(t, span(t->pos, t->pos + 1U), span(t->pos, t->pos + 1U), "extra `=`", NOTHING);
  if (ch == ']') return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), "missing array opening", EXPECT(LIT("[")));
  if (ch == '}') return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), "missing inline table opening", EXPECT(LIT("{")));
  if (ch == '"' || ch == '\'') toml_scan_string(t);
  else t->pos = toml_scalar_end(t, t->pos);
  return true;
}

static bool toml_scan_document(toml_t *t) {
  while (toml_skip_blank(t) && t->pos < t->len) {
    int ch = toml_peek(t, 0U);
    if (ch == ']') return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), "missing table open", EXPECT(LIT("[")));
    if (ch == ',' || ch == '{' || ch == '}') return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), "invalid key-value pair", EXPECT(DESC("key")));
    if (ch == '[') {
      size_t header = t->pos++;
      bool array = toml_peek(t, 0U) == '[';
      if (array) t->pos++;
      size_t end = toml_scan_key(t);
      if (toml_peek(t, 0U) != ']') {
        if (end != 0U)
          return report(t, span(end, end), span(header, end), array ? "unclosed array table" : "unclosed table", EXPECT(LIT(array ? "]]" : "]")));
        while (t->pos < t->len && t->s[t->pos] != '\n' && t->s[t->pos] != '\r') t->pos++;
        continue;
      }
      t->pos++;
      if (array) {
        if (toml_peek(t, 0U) != ']') return report(t, span(t->pos, t->pos), span(header, t->pos), "unclosed array table", EXPECT(LIT("]")));
        t->pos++;
      }
    } else {
      (void)toml_scan_key(t);
      if (toml_peek(t, 0U) != '=')
        return report(t, span(t->pos, t->pos), span(t->pos, t->pos), ch == '.' ? "missing value for key" : "key with no value", EXPECT(LIT("=")));
      t->pos++;
      toml_skip_spaces(t);
      if (!toml_scan_value(t, 0U)) return false;
    }
    if (!toml_end_of_line(t)) return false;
  }
  return !t->failed;
}

/* Whether the reference decodes `s[at..end)` as a datetime: optional signs (only without a blank), then digits
 * followed by `-` or `:` (decode_unquoted_scalar and decode_datetime_or_float_or_integer). */
static bool toml_scalar_is_datetime(const uint8_t *s, size_t at, size_t end) {
  size_t i = at;
  if (s[i] == '+' || s[i] == '-') {
    if (memchr(s + at, ' ', end - at) != NULL) return false;
    i++;
  }
  size_t digits = i;
  while (digits < end && s[digits] >= '0' && s[digits] <= '9') digits++;
  return digits > i && digits < end && (s[digits] == '-' || s[digits] == ':');
}

/* decode_invalid: an unquoted scalar that is no value, told by how it ends. */
static bool toml_invalid_scalar(toml_t *t, size_t at, size_t end) {
  static const char *const kQuotes[] = {"\'\'\'", "\"\"\"", "\'", "\""};
  for (size_t q = 0U; q < sizeof(kQuotes) / sizeof(kQuotes[0]); q++) {
    size_t n = strlen(kQuotes[q]);
    if (end - at >= n && memcmp(t->s + end - n, kQuotes[q], n) == 0) {
      return report(t, span(at, at), NO_CONTEXT, "missing opening quote", EXPECT(LIT(kQuotes[q])));
    }
  }
  return report(t, span(at, end), NO_CONTEXT, "string values must be quoted", EXPECT(DESC("literal string")));
}

/* The tokens of toml_datetime's Lexer: a digit run, one of `-:.Tt Zz+`, or the unknown rest. */
typedef enum { DT_DIGITS, DT_DASH, DT_COLON, DT_DOT, DT_T, DT_SPACE, DT_Z, DT_PLUS, DT_UNKNOWN } toml_dt_kind_t;

typedef struct {
  const uint8_t *s;
  size_t pos;
  size_t end;
} toml_dt_lexer_t;

typedef struct {
  toml_dt_kind_t kind;
  size_t at;
  size_t len;
} toml_dt_token_t;

static bool dt_next(toml_dt_lexer_t *lx, toml_dt_token_t *tk) {
  if (lx->pos >= lx->end) return false;
  uint8_t ch = lx->s[lx->pos];
  size_t len = 1U;
  tk->at = lx->pos;
  switch (ch) {
    case '-': tk->kind = DT_DASH; break;
    case ':': tk->kind = DT_COLON; break;
    case '.': tk->kind = DT_DOT; break;
    case 'T': case 't': tk->kind = DT_T; break;
    case ' ': tk->kind = DT_SPACE; break;
    case 'Z': case 'z': tk->kind = DT_Z; break;
    case '+': tk->kind = DT_PLUS; break;
    default:
      if (ch >= '0' && ch <= '9') {
        tk->kind = DT_DIGITS;
        while (lx->pos + len < lx->end && lx->s[lx->pos + len] >= '0' && lx->s[lx->pos + len] <= '9') len++;
      } else {
        tk->kind = DT_UNKNOWN;
        len = lx->end - lx->pos;
      }
      break;
  }
  tk->len = len;
  lx->pos += len;
  return true;
}

/* The next token, when it is of `kind`. */
static bool dt_take(toml_dt_lexer_t *lx, toml_dt_kind_t kind, toml_dt_token_t *tk) {
  return dt_next(lx, tk) && tk->kind == kind;
}

/* Whether the next token is of `kind`, without taking it. */
static bool dt_peek_is(const toml_dt_lexer_t *lx, toml_dt_kind_t kind) {
  toml_dt_lexer_t peek = *lx;
  toml_dt_token_t tk;
  return dt_next(&peek, &tk) && tk.kind == kind;
}

/* A two- or four-digit token's value (the length is checked first). */
static uint32_t dt_value(const uint8_t *s, const toml_dt_token_t *tk) {
  uint32_t v = 0U;
  for (size_t k = 0U; k < tk->len; k++) v = v * 10U + (uint32_t)(s[tk->at + k] - '0');
  return v;
}

/* DatetimeParseError's text: `invalid <what>` (or `invalid datetime`), then `, expected <expected>` if any. */
static bool dt_fail(toml_t *t, size_t at, const char *what, const char *expected) {
  t->diag->unexpected = span(at, toml_scalar_end(t, at));
  if (expected == NULL) return toml_fail_at(t, at, "invalid %s", what != NULL ? what : "datetime");
  return toml_fail_at(t, at, "invalid %s, expected %s", what != NULL ? what : "datetime", expected);
}

/* `HH:MM[:SS[.fraction]]` after a date or alone (Datetime::from_str's partial-time). */
static bool dt_time(toml_t *t, size_t at, toml_dt_lexer_t *lx) {
  toml_dt_token_t hour, minute, second, tk;
  bool has_second = false;
  if (!dt_take(lx, DT_DIGITS, &hour)) return dt_fail(t, at, "time", "hour");
  if (!dt_take(lx, DT_COLON, &tk)) return dt_fail(t, at, "time", "`:` (HH:MM)");
  if (!dt_take(lx, DT_DIGITS, &minute)) return dt_fail(t, at, "time", "minute");
  if (dt_peek_is(lx, DT_COLON)) {
    (void)dt_next(lx, &tk);
    if (!dt_take(lx, DT_DIGITS, &second)) return dt_fail(t, at, "time", "second");
    has_second = true;
    if (dt_peek_is(lx, DT_DOT)) {
      (void)dt_next(lx, &tk);
      if (!dt_take(lx, DT_DIGITS, &tk)) return dt_fail(t, at, "time", "nanosecond");
    }
  }
  if (hour.len != 2U) return dt_fail(t, at, "time", "a two-digit hour (HH)");
  if (minute.len != 2U) return dt_fail(t, at, "time", "a two-digit minute (MM)");
  if (has_second && second.len != 2U) return dt_fail(t, at, "time", "a two-digit second (SS)");
  if (dt_value(t->s, &hour) > 23U) return dt_fail(t, at, "time", "hour between 00 and 23");
  if (dt_value(t->s, &minute) > 59U) return dt_fail(t, at, "time", "minute between 00 and 59");
  if (has_second && dt_value(t->s, &second) > 60U) return dt_fail(t, at, "time", "second between 00 and 60");
  return true;
}

/* `Z` or `(+|-)HH:MM` after a date and time, if any. */
static bool dt_offset(toml_t *t, size_t at, toml_dt_lexer_t *lx) {
  toml_dt_token_t tk, hours, minutes;
  if (!dt_next(lx, &tk) || tk.kind == DT_Z) return true;
  if (tk.kind != DT_PLUS && tk.kind != DT_DASH) return dt_fail(t, at, "offset", "`Z`, +OFFSET, -OFFSET");
  if (!dt_take(lx, DT_DIGITS, &hours)) return dt_fail(t, at, "offset", "hour");
  if (!dt_take(lx, DT_COLON, &tk)) return dt_fail(t, at, "offset", "`:` (HH:MM)");
  if (!dt_take(lx, DT_DIGITS, &minutes)) return dt_fail(t, at, "offset", "minute");
  if (hours.len != 2U) return dt_fail(t, at, "offset", "a two-digit hour (HH)");
  if (minutes.len != 2U) return dt_fail(t, at, "offset", "a two-digit minute (MM)");
  if (dt_value(t->s, &hours) > 23U) return dt_fail(t, at, "offset", "hours between 00 and 23");
  if (dt_value(t->s, &minutes) > 59U) return dt_fail(t, at, "offset", "minutes between 00 and 59");
  return true;
}

/* An offset datetime, local datetime, local date or local time in `s[at..end)`, checked as toml_datetime 0.7.5's
 * Datetime::from_str does, with its error text. The reference refuses every datetime in configuration files once
 * the document has parsed, so this only validates it. */
static bool toml_datetime(toml_t *t, size_t at, size_t end) {
  toml_dt_lexer_t lx = {t->s, at, end};
  toml_dt_token_t year, month, day, tk;
  bool has_date = false;
  if (!dt_take(&lx, DT_DIGITS, &year)) return dt_fail(t, at, NULL, "year or hour");
  if (!dt_next(&lx, &tk) || (tk.kind != DT_DASH && tk.kind != DT_COLON)) {
    return dt_fail(t, at, NULL, "`-` (YYYY-MM) or `:` (HH:MM)");
  }
  if (tk.kind == DT_DASH) {
    if (!dt_take(&lx, DT_DIGITS, &month)) return dt_fail(t, at, "date", "month");
    if (!dt_take(&lx, DT_DASH, &tk)) return dt_fail(t, at, "date", "`-` (MM-DD)");
    if (!dt_take(&lx, DT_DIGITS, &day)) return dt_fail(t, at, "date", "day");
    if (year.len != 4U) return dt_fail(t, at, "date", "a four-digit year (YYYY)");
    if (month.len != 2U) return dt_fail(t, at, "date", "a two-digit month (MM)");
    if (day.len != 2U) return dt_fail(t, at, "date", "a two-digit day (DD)");
    uint32_t m = dt_value(t->s, &month), d = dt_value(t->s, &day);
    if (m < 1U || m > 12U) return dt_fail(t, at, "date", "month between 01 and 12");
    uint32_t last = femu_toml_month_days(dt_value(t->s, &year), m);
    if (d < 1U || d > last) {
      char expected[24];
      (void)snprintf(expected, sizeof(expected), "day between 01 and %02u", last);
      return dt_fail(t, at, "date", expected);
    }
    has_date = true;
  } else {
    lx.pos = at; /* a local time: read again from the start */
  }
  bool has_time = !has_date;
  if (has_date && dt_next(&lx, &tk)) {
    if (tk.kind != DT_T && tk.kind != DT_SPACE) return dt_fail(t, at, "date-time", "`T` between date and time");
    has_time = true;
  }
  if (has_time && !dt_time(t, at, &lx)) return false;
  if (has_date && has_time && !dt_offset(t, at, &lx)) return false;
  if (lx.pos < end) return dt_fail(t, at, NULL, NULL);
  t->pos = end;
  return true;
}

static bool toml_value(toml_t *t, toml_buf_t *out, uint32_t depth) {
  size_t start = t->pos;
  int ch = toml_peek(t, 0U);
  if (ch == '"' || ch == '\'') {
    femu_slice_t s;
    if (!toml_string(t, &s, true)) return false;
    tb_put_json_string(out, s);
    t->value_kind = TOML_V_STRING;
    return true;
  }
  if (ch == '[' || ch == '{') {
    if (depth >= FEMU_TOML_LIMIT)
      return report(t, span(start, start + 1U), NO_CONTEXT, TOML_DEPTH_ERROR, NULL, 0U);
    bool ok = ch == '[' ? toml_array(t, out, depth + 1U) : toml_inline_table(t, out, depth + 1U);
    t->value_kind = ch == '[' ? TOML_V_ARRAY : TOML_V_TABLE;
    return ok;
  }
  size_t scalar_end = toml_scalar_end(t, start);
  if (scalar_end > start && toml_scalar_is_datetime(t->s, start, scalar_end)) {
    if (!toml_datetime(t, start, scalar_end)) return false;
    /* TOML has no null. A temporary marker lets us report the full key after parsing all tables. */
    t->datetime = true;
    t->value_kind = TOML_V_DATETIME;
    tb_puts(out, "null");
    return true;
  }
  if (scalar_end > start && memchr(t->s + start, ' ', scalar_end - start) != NULL)
    return toml_invalid_scalar(t, start, scalar_end);
  t->pos = scalar_end;
  femu_slice_t tok = femu_slice_from_bytes(t->s + start, t->pos - start);
  if (femu_slice_eq(tok, femu_slice_from_cstr("true")) || femu_slice_eq(tok, femu_slice_from_cstr("false"))) {
    tb_put(out, tok.ptr, tok.len);
    t->value_kind = TOML_V_BOOLEAN;
    return true;
  }
  if (ch == 't' || ch == 'T' || ch == 'f' || ch == 'F')
    return report(t, span(start, t->pos), NO_CONTEXT, "invalid boolean", EXPECT(LIT(ch == 't' || ch == 'T' ? "true" : "false")));
  return toml_number(t, out, start);
}

/* Serde displays finite floats in decimal notation, even when the shortest JSON uses an exponent. */
static void toml_float_display(double number, char out[352]) {
  char text[FEMU_JSON_F64_MAX_BYTES];
  femu_json_format_f64(number, text);
  char *e = strchr(text, 'e');
  if (!e) {
    memcpy(out, text, strlen(text) + 1U);
    return;
  }
  int point = 1 + atoi(e + 1);
  char *digits = text;
  if (*digits == '-') {
    *out++ = '-';
    digits++;
  }
  /* Binary64 exponents range from -324 to 308 with at most 17 significant digits. */
  if (point <= 0) {
    *out++ = '0';
    *out++ = '.';
    for (int i = point; i < 0; i++) *out++ = '0';
  }
  for (; digits < e; digits++) {
    if (*digits == '.') continue;
    if (point == 0) *out++ = '.';
    *out++ = *digits;
    point--;
  }
  if (point >= 0) {
    while (point-- > 0) *out++ = '0';
    *out++ = '.';
    *out++ = '0';
  }
  *out = '\0';
}

/* A map whose first sorted key is the Serde datetime field is decoded as one datetime.
 * Resolve this only after the table is complete, preserving ordinary syntax and duplicate errors. */
static bool toml_private_value(toml_t *t, toml_node_t *table, const toml_node_t *field) {
  toml_buf_t error = {0};
  toml_t source = *t;
  source.pos = field->end;
  size_t at = field->at;
  unsigned kind = field->kind == TOML_TABLE_ARRAY ? TOML_V_ARRAY :
                  field->kind == TOML_TABLE ? TOML_V_TABLE : field->value_kind;
  const char *expected = "expected string containing a datetime";
  if (kind == TOML_V_STRING) {
    femu_slice_t decoded;
    source.pos = at;
    if (!toml_string(&source, &decoded, true)) return toml_oom(t, at);
    femu_toml_diag_t diagnostic = {0};
    toml_t date = {.s = decoded.ptr, .len = decoded.len, .diag = &diagnostic};
    if (!toml_datetime(&date, 0U, decoded.len))
      toml_defer_conversion(&source, &error, at, "%s", diagnostic.description);
    else t->datetime = true;
  } else if (kind == TOML_V_INTEGER || kind == TOML_V_BOOLEAN || kind == TOML_V_FLOAT) {
    const char *type = k_toml_value_kind_names[kind];
    const char *value = (const char *)field->value_json.ptr;
    char decimal[352];
    const char *suffix = "";
    if (field->conversion_error && field->conversion_error->integer_suffix)
      suffix = field->conversion_error->integer_suffix;
    else if (field->conversion_error) error.conversion_error = field->conversion_error;
    else if (kind == TOML_V_FLOAT) {
      type = "floating point";
      if (t->s[field->end - 1U] == 'n') value = "NaN";
      else if (t->s[field->end - 1U] == 'f') value = t->s[at] == '-' ? "-inf" : "inf";
      else {
        double number;
        char *end;
        if (!femu_json_parse_f64_c_locale(value, &end, &number)) return toml_oom(t, at);
        toml_float_display(number, decimal);
        value = decimal;
      }
    }
    toml_defer_conversion(&source, &error, at, "invalid type: %s `%s`%s, %s", type, value, suffix, expected);
  } else {
    toml_defer_conversion(&source, &error, at, "invalid type: %s, %s", kind == TOML_V_ARRAY ? "sequence" : "map", expected);
  }
  if (source.oom) return toml_oom(t, at);
  table->kind = TOML_VALUE;
  table->value_json = femu_slice_from_cstr("null");
  table->conversion_error = error.conversion_error;
  return true;
}

static bool toml_resolve_private(toml_t *t, toml_node_t *table) {
  toml_node_t *first = table->first;
  if (first && table->kind == TOML_TABLE) {
    for (toml_node_t *n = first->next; n; n = n->next)
      if (femu_slice_cmp(n->key, first->key) < 0) first = n;
    if (femu_slice_eq(first->key, femu_slice_from_cstr(TOML_PRIVATE)))
      return toml_private_value(t, table, first);
  }
  for (toml_node_t *n = table->first; n; n = n->next)
    if (n->kind != TOML_VALUE && !toml_resolve_private(t, n)) return false;
  return true;
}

static bool toml_emit(toml_t *t, toml_node_t *root, toml_buf_t *out) {
  if (t->has_private && !toml_resolve_private(t, root)) return false;
  if (root->kind != TOML_VALUE) return toml_serialize(root, out);
  if (!out->conversion_error) out->conversion_error = root->conversion_error;
  tb_puts(out, "null");
  return true;
}

static bool toml_serialize(const toml_node_t *table, toml_buf_t *out) {
  bool array = table->kind == TOML_TABLE_ARRAY;
  /* Select by UTF-8 key order without reordering the JSON. Equal (array row)
   * keys keep the first failure. */
  const toml_node_t *failed = NULL;
  toml_conversion_error_t *prior = out->conversion_error, *selected = NULL;
  tb_puts(out, array ? "[" : "{");
  for (const toml_node_t *n = table->first; n != NULL; n = n->next) {
    if (n != table->first) tb_puts(out, ",");
    if (!array) {
      tb_put_json_string(out, n->key);
      tb_puts(out, ":");
    }
    out->conversion_error = n->conversion_error;
    if (n->kind == TOML_VALUE) {
      tb_put(out, n->value_json.ptr, n->value_json.len);
    } else {
      (void)toml_serialize(n, out);
    }
    if (out->conversion_error && (!failed || (!array && femu_slice_cmp(n->key, failed->key) < 0))) {
      failed = n;
      selected = out->conversion_error;
    }
  }
  out->conversion_error = prior ? prior : selected;
  tb_puts(out, array ? "]" : "}");
  return true;
}

/* The reference attaches an array-table row at the next header or EOF.
 * Errors inside the row therefore precede conflicts on its destination path. */
static bool toml_append_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t *row) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *array = node_child(parent, key->parts[last]);
  if (array != NULL && array->kind != TOML_TABLE_ARRAY) return toml_duplicate_key(t, key->at[last]);
  if (array == NULL) {
    array = node_new(t, key->parts[last], TOML_TABLE_ARRAY);
    if (array == NULL) return toml_oom(t, key->at[0]);
    array->at = key->header_at;
    array->end = key->header_end;
    node_append(parent, array);
  }
  node_append(array, row);
  return true;
}

/* `[key]`: a table not yet defined by a header or by dotted keys (an implicit parent may be defined once). */
static bool toml_define_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t **current) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *table = node_child(parent, key->parts[last]);
  if (table == NULL) {
    table = node_new(t, key->parts[last], TOML_TABLE);
    if (table == NULL) return toml_oom(t, key->at[0]);
    node_append(parent, table);
  } else if (table->kind != TOML_TABLE || table->header_defined || table->dotted) {
    return toml_duplicate_key(t, key->at[last]);
  }
  table->at = key->header_at;
  table->end = t->pos;
  table->header_defined = true;
  *current = table;
  return true;
}

static bool toml_header(toml_t *t, toml_node_t *root, toml_node_t **current, toml_key_t *pending) {
  if (pending->count && !toml_append_table(t, root, pending, *current)) return false;
  pending->header_at = t->pos;
  bool array = toml_peek(t, 1U) == '[';
  t->pos += array ? 2U : 1U;
  if (!toml_key(t, pending)) return false;
  if (array) {
    if (toml_peek(t, 0U) != ']' || toml_peek(t, 1U) != ']') return toml_fail_at(t, t->pos, "expected ]]");
    t->pos += 2U;
    pending->header_end = t->pos;
    if (!toml_end_of_line(t)) return false;
    *current = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
    if (*current == NULL) return toml_oom(t, pending->at[0]);
    (*current)->header_defined = true;
    return true;
  }
  if (toml_peek(t, 0U) != ']') return toml_fail_at(t, t->pos, "expected ]");
  t->pos++;
  if (!toml_define_table(t, root, pending, current)) return false;
  pending->count = 0U;
  return toml_end_of_line(t);
}

static bool toml_key_value(toml_t *t, toml_node_t *current) {
  toml_key_t key;
  if (!toml_key(t, &key)) return false;
  if (toml_peek(t, 0U) != '=') return toml_fail_at(t, t->pos, "expected =");
  t->pos++;
  toml_skip_spaces(t);
  /* The decoder finishes the right-hand side before inserting the key. */
  size_t start = t->pos;
  toml_buf_t value = {0};
  bool ok = toml_value(t, &value, 0U);
  if (ok) {
    toml_node_t *table = toml_walk(t, current, &key, key.count - 1U, true, false);
    ok = table != NULL && toml_put_leaf(t, table, &key, start, &value);
  }
  free(value.buf);
  return ok && toml_end_of_line(t);
}

/* Parse `text` into `*json` (no special-value check). With `only_datetimes`, non-finite floats read as 0 so that only
 * datetimes leave a marker. */
static bool toml_convert(toml_t *t, femu_slice_t *json) {
  toml_node_t *root = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (root == NULL) return toml_oom(t, 0U);
  toml_node_t *current = root;
  toml_key_t pending = {0};
  while (t->pos < t->len) {
    toml_skip_spaces(t);
    int ch = toml_peek(t, 0U);
    bool ok;
    if (ch == '#' || ch == '\n' || ch == '\r' || ch < 0) {
      ok = toml_end_of_line(t);
    } else if (ch == '[') {
      ok = toml_header(t, root, &current, &pending);
    } else {
      ok = toml_key_value(t, current);
    }
    if (!ok) return false;
  }
  if (pending.count && !toml_append_table(t, root, &pending, current)) return false;
  toml_buf_t out = {0};
  if (!toml_emit(t, root, &out)) return false;
  if (out.oom) {
    free(out.buf);
    return toml_oom(t, t->pos);
  }
  if (out.conversion_error) {
    free(out.buf);
    t->stage = FEMU_TOML_VALUE;
    t->diag->unexpected = span(out.conversion_error->at, out.conversion_error->end);
    return toml_fail_at(t, out.conversion_error->at, "%s", out.conversion_error->message);
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(t->arena, out.len + 1U);
  if (dst == NULL) {
    free(out.buf);
    return toml_oom(t, t->pos);
  }
  memcpy(dst, out.buf, out.len);
  dst[out.len] = '\0';
  free(out.buf);
  *json = femu_slice_from_bytes(dst, out.len);
  return true;
}


const femu_toml_diag_t *femu_toml_diagnostic(const femu_toml_result_t *result) {
  if (result->structure.stage != FEMU_TOML_NONE) return &result->structure;
  return result->primary.stage == FEMU_TOML_NONE ? NULL : &result->primary;
}

femu_toml_status_t femu_toml_parse(femu_slice_t text, femu_arena_t *arena, bool dates_only, femu_toml_result_t *result) {
  *result = (femu_toml_result_t){0};
  if (text.len && !femu_utf8_validate(text.ptr, text.len)) return FEMU_TOML_INVALID_UTF8;
  size_t start = text.len >= 3U && memcmp(text.ptr, "\xef\xbb\xbf", 3U) == 0 ? 3U : 0U;
  toml_t parser = {.pos = start, .s = text.ptr, .len = text.len, .arena = arena, .only_datetimes = dates_only,
                   .diag = &result->primary, .stage = FEMU_TOML_TABLE};
  if (toml_convert(&parser, &result->json)) {
    result->datetime = parser.datetime;
    result->nonfinite = parser.nonfinite;
    return FEMU_TOML_OK;
  }
  if (parser.oom) return FEMU_TOML_OOM;
  toml_t scan = {.pos = start, .s = text.ptr, .len = text.len, .diag = &result->structure, .stage = FEMU_TOML_STRUCTURE};
  (void)toml_scan_document(&scan);
  return FEMU_TOML_ERROR;
}
