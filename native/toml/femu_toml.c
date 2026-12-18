#include "femu_decimal_scan.h"
#include "femu_toml_buffer.h"
#include "femu_toml_scan.h"
#include "femu_toml_lex.h"
#include "femu_toml_value.h"
#include "femu_toml_rules.h"
#include "femu_key_index.h"
#include "femu_json.h"
#include <inttypes.h>
#include <stdarg.h>
#include <math.h>

#include "femu_toml_datetime.h"
#include "femu_toml_number.h"
#include "femu_toml_text.h"

#define TOML_PRIVATE "$__toml_private_datetime"
#define TOML_DEPTH_ERROR "cannot recurse further; max recursion depth met"

typedef struct toml_conversion_error {
  size_t at, end;
  const char *integer_suffix;
  char integer[42];
  char message[FEMU_TOML_MESSAGE_CAP];
} toml_conversion_error_t;

static const char *const k_toml_value_kind_names[] = {"string", "integer", "float", "boolean", "datetime", "array",
                                                       "inline table"};

typedef struct {
  _array const uint8_t *s; /* PAL: `len` bytes of it are the document (see toml_peek) */
  size_t len;
  size_t pos;
  femu_toml_diag_t *diag;
  femu_toml_stage_t stage;
  bool oom;
  femu_arena_t *arena;
  bool failed;
  bool has_private;
  struct toml_index *index; /* shared by copies of the parser; NULL: lookups walk the children */
} toml_t;

/* One entry of the key index: `child` is the child of `parent` whose key hashes to `hash`. */
typedef struct {
  const toml_node_t *parent;
  toml_node_t *child;
  uint64_t hash;
} toml_slot_t;

/* Keyed children a document has before the index is built: small documents (configuration files) walk the
 * children, which is cheaper than hashing. */
#define TOML_INDEX_FROM 32U

/* The key index: open addressing, at most half full. Until `early_count` reaches TOML_INDEX_FROM, children are only
 * listed in `early` and lookups walk the children. `off`: a growth failed, so lookups walk the children. */
struct toml_index {
  toml_slot_t *slots;
  uint64_t cap, count;
  bool off;
  size_t early_count;
  toml_slot_t early[TOML_INDEX_FROM];
};

static femu_toml_span_t span(size_t start, size_t end) {
  return (femu_toml_span_t){true, start, end};
}

static bool toml_fail_at(toml_t *t, size_t at, const char *fmt, ...) {
  if (t->failed) return false;
  t->failed = true;
  femu_toml_diag_t *d = t->diag;
  if (!d) return false;
  d->stage = t->stage;
  size_t column = 0U;
  d->line = femu_toml_line_col(t->s, t->len, at, &column) + 1U;
  d->column = column + 1U;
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
  if (!d->has_expected || !femu_toml_printed(n, cap)) return;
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

/* For the contracts: the byte `k` places after `pos`, or -1 past the end, as toml_peek reads it. */
#define TOML_BYTE_AT(s, len, pos, k) ((_specint)pos + k < (_specint)len ? (int)s[pos + k] : -1)

/* The byte `ahead` after `pos` in `s[0..len)`, -1 past the end. The parser state holds pointers, so the decisions take
 * the bytes and positions themselves (PAL --portable cannot check struct layouts with pointer fields). */
static int toml_byte_at(_array const uint8_t *s, size_t len, size_t pos, size_t ahead)
  _requires(len <= s._length)
  _ensures(return == TOML_BYTE_AT(s, len, pos, ahead))
{
  /* `pos < len` first, so `len - pos` cannot wrap; the same answer as `pos + ahead < len`. */
  return pos < len && ahead < len - pos ? (int)s[pos + ahead] : -1;
}

/* The width of the line break at `pos` of `s[0..len)`: 1 for LF, 2 for CR LF, else 0. */
static size_t toml_break_at(_array const uint8_t *s, size_t len, size_t pos)
  _requires(len <= s._length)
  _ensures(return == (TOML_BYTE_AT(s, len, pos, 0) == 10 ? 1 :
                      ((TOML_BYTE_AT(s, len, pos, 0) == 13 && TOML_BYTE_AT(s, len, pos, 1) == 10) ? 2 : 0)))
{
  return femu_toml_break_width((uint8_t)toml_byte_at(s, len, pos, 0U), (uint8_t)toml_byte_at(s, len, pos, 1U));
}

static int toml_peek(const toml_t *t, size_t ahead) {
  return toml_byte_at(t->s, t->len, t->pos, ahead);
}


static bool toml_comment(toml_t *t) {
  if (toml_peek(t, 0U) != '#') return true;
  size_t comment = t->pos++;
  /* Line breaks are not comment bytes either: the comment ends cleanly there. */
  t->pos = femu_toml_comment_stop(t->s, t->len, t->pos);
  if (t->pos < t->len && t->s[t->pos] != '\n' && t->s[t->pos] != '\r')
    return report(t, span(t->pos, t->pos), span(comment, femu_toml_line_end(t->s, t->len, t->pos)), "invalid comment character", EXPECT(DESC("printable characters")));
  return true;
}

static bool toml_skip_line_tail(toml_t *t) {
  t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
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
  uint32_t end = femu_toml_line_close(toml_peek(t, 0U));
  if (end == 2U) return report(t, span(t->pos, t->pos), span(tail, token_end(t, t->pos)), "unexpected key or value", EXPECT(LIT("\n"), LIT("#")));
  if (end == 1U) t->pos++;
  return true;
}

static bool toml_line_break(toml_t *t) {
  size_t width = toml_break_at(t->s, t->len, t->pos);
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

/* `cp` is a scalar value (femu_toml_scalar_value). */
static void put_utf8(toml_buf_t *b, uint32_t cp) {
  uint8_t u[4] = {0U, 0U, 0U, 0U};
  size_t n = femu_toml_utf8_put(u, cp);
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
    uint32_t step = femu_toml_string_skip(multi, quote, c, toml_peek(t, 1U));
    if (step == 0U) return;
    if (step == 1U) {
      size_t run = femu_toml_quotes(t->s + t->pos, t->len - t->pos, quote);
      t->pos += run;
      if (run >= 3U) return;
    } else {
      t->pos += step == 4U ? 2U : 1U;
      if (step == 2U) return;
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
    if (!femu_toml_comment_byte(ch)) {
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
        t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
        if (toml_line_break(t)) {
          do {
            t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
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
      int simple = femu_toml_simple_escape(e);
      if (simple >= 0) {
        char v = (char)simple;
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
      size_t stop = femu_toml_unicode_digits(t->s, t->pos + 2U, end, digits, &cp);
      if (stop != t->pos + 2U + digits) {
        free(b.buf);
        return report(t, span(stop, stop), NO_CONTEXT, "too few unicode value digits", EXPECT(DESC("unicode hexadecimal value")));
      }
      if (!femu_toml_scalar_value(cp)) {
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


static bool toml_key_parts(toml_t *t, femu_slice_t *parts, size_t *at, size_t *count) {
  *count = 0U;
  for (;;) {
    t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
    int ch = toml_peek(t, 0U);
    femu_slice_t part;
    size_t part_at = t->pos;
    if (ch == '"' || ch == '\'') {
      if (!toml_string(t, &part, false)) return false;
    } else {
      size_t s = t->pos;
      t->pos = femu_toml_key_end(t->s, t->len, s);
      if (t->pos < t->len && femu_toml_atom_char(t->s[t->pos])) {
        size_t end = t->pos + 1U;
        while (end < t->len && femu_toml_atom_char(t->s[end]) && !is_bare_key_char(t->s[end])) ++end;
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
    t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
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
  n->value_kind = kind == TOML_TABLE_ARRAY ? TOML_V_ARRAY : TOML_V_TABLE;
  return n;
}

static uint64_t index_hash(const toml_node_t *parent, femu_slice_t key) {
  uint64_t seed = 14695981039346656037ULL ^ ((uint64_t)(uintptr_t)parent * 0x9E3779B97F4A7C15ULL);
  return femu_key_index_hash(seed, key.ptr, key.len);
}

/* Puts an entry in slots known to have room. */
static void index_place(toml_slot_t *slots, uint64_t cap, toml_slot_t entry) {
  for (uint64_t step = 0U; step < cap; step++) {
    toml_slot_t *slot = &slots[femu_key_index_slot(entry.hash, step, cap)];
    if (slot->child == NULL) {
      *slot = entry;
      return;
    }
  }
}

static void index_insert(struct toml_index *ix, const toml_node_t *parent, toml_node_t *child);

/* Records `child` under `parent`; a failed growth turns the index off rather than failing the parse. */
static void index_add(toml_t *t, const toml_node_t *parent, toml_node_t *child) {
  struct toml_index *ix = t->index;
  uint32_t step = femu_toml_index_step(ix != NULL && !ix->off, ix != NULL ? ix->early_count : 0U, TOML_INDEX_FROM);
  if (step == 0U) return;
  if (step != 3U) {
    ix->early[ix->early_count++] = (toml_slot_t){parent, child, 0U};
    if (step == 1U) return;
    /* The last early child: record them all. A failure turns the index off part way, and lookups then walk. */
    for (size_t i = 0U; i < TOML_INDEX_FROM && !ix->off; i++) index_insert(ix, ix->early[i].parent, ix->early[i].child);
    return;
  }
  index_insert(ix, parent, child);
}

/* Records `child` under `parent` in the hash slots; a failed growth turns the index off. */
static void index_insert(struct toml_index *ix, const toml_node_t *parent, toml_node_t *child) {
  uint64_t cap = 0U;
  uint32_t room = femu_key_index_room(ix->count, ix->cap, &cap);
  if (room == 2U) {
    ix->off = true;
    return;
  }
  if (room == 1U) {
    toml_slot_t *grown = (toml_slot_t *)calloc((size_t)cap, sizeof(toml_slot_t));
    if (grown == NULL) {
      ix->off = true;
      return;
    }
    for (uint64_t i = 0U; i < ix->cap; i++) {
      if (ix->slots[i].child != NULL) index_place(grown, cap, ix->slots[i]);
    }
    free(ix->slots);
    ix->slots = grown;
    ix->cap = cap;
  }
  index_place(ix->slots, ix->cap, (toml_slot_t){parent, child, index_hash(parent, child->key)});
  ix->count++;
}

static void index_free(toml_t *t) {
  if (t->index == NULL) return;
  free(t->index->slots);
  t->index->slots = NULL;
  t->index = NULL;
}

/* The child of `table` named `key`. Keys are unique among a table's children (a second one is refused before it is
 * added), so the index answers what walking the children would. */
static toml_node_t *node_child(toml_t *t, toml_node_t *table, femu_slice_t key) {
  const struct toml_index *ix = t->index;
  if (ix == NULL || ix->off || ix->early_count < TOML_INDEX_FROM) {
    for (toml_node_t *n = table->first; n != NULL; n = n->next) {
      if (femu_slice_eq(n->key, key)) return n;
    }
    return NULL;
  }
  uint64_t hash = index_hash(table, key);
  for (uint64_t step = 0U; step < ix->cap; step++) {
    const toml_slot_t *slot = &ix->slots[femu_key_index_slot(hash, step, ix->cap)];
    if (slot->child == NULL) return NULL;
    if (slot->hash == hash && slot->parent == table && femu_slice_eq(slot->child->key, key)) return slot->child;
  }
  return NULL;
}

/* Appends an array item or a row of a table of arrays: these are never looked up by key. */
static void node_append_item(toml_node_t *list, toml_node_t *item) {
  if (list->last == NULL) list->first = item;
  else list->last->next = item;
  list->last = item;
}

/* Appends a keyed child of a table and records it in the key index. */
static void node_append(toml_t *t, toml_node_t *table, toml_node_t *child) {
  node_append_item(table, child);
  index_add(t, table, child);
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
    toml_node_t *next = node_child(t, cur, key->parts[i]);
    uint32_t step = next == NULL ? 0U :
        femu_toml_walk_step(true, (uint32_t)next->kind, next->value_kind == TOML_V_TABLE, in_inline, dotted, next->header_defined);
    if (step == 0U) {
      next = node_new(t, key->parts[i], TOML_TABLE);
      if (next == NULL) {
        (void)toml_oom(t, key->at[i]);
        return NULL;
      }
      next->at = key->at[i];
      if (t->has_private) next->end = token_end(t, next->at);
      next->dotted = dotted;
      node_append(t, cur, next);
    } else if (step == 4U) {
      (void)toml_cannot_extend(t, next, key->at[i]);
      return NULL;
    } else if (step == 3U) {
      (void)toml_duplicate_key(t, key->at[i]);
      return NULL;
    } else if (step == 2U) {
      next = next->last;
    }
    cur = next;
  }
  if (femu_toml_dotted_clash(dotted, count, cur->dotted)) {
    (void)toml_duplicate_key(t, key->at[count]);
    return NULL;
  }
  return cur;
}

/* Store the value just read as the leaf `key->parts[count - 1]` of `table`. */
static bool toml_put_leaf(toml_t *t, toml_node_t *table, const toml_key_t *key, size_t start, toml_node_t *leaf) {
  size_t last = key->count - 1U;
  if (node_child(t, table, key->parts[last]) != NULL) return toml_duplicate_key(t, key->at[last]);
  leaf->at = start;
  leaf->end = t->pos;
  node_append(t, table, leaf);
  return true;
}

static bool toml_value(toml_t *t, toml_node_t *out, uint32_t depth);

static bool toml_inline_table(toml_t *t, toml_node_t *out, uint32_t depth) {
  t->pos++;
  toml_node_t *root = out;
  for (;;) {
    size_t after_separator = t->pos;
    if (!toml_skip_blank(t)) return false;
    uint32_t open = femu_toml_list_open(toml_peek(t, 0U), '}');
    if (open == 1U) {
      t->pos++;
      return true;
    }
    if (open == 0U) return report(t, span(after_separator, after_separator), NO_CONTEXT, "unclosed inline table", EXPECT(LIT("}")));
    toml_key_t key;
    if (!toml_key(t, &key)) return false;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) != '=') return report(t, span(t->pos, t->pos), NO_CONTEXT, "invalid literal string", EXPECT(LIT("'")));
    t->pos++;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) == '}') return report(t, span(t->pos, t->pos), NO_CONTEXT, "invalid literal string", EXPECT(LIT("'")));
    size_t start = t->pos;
    toml_node_t *value = node_new(t, key.parts[key.count - 1U], TOML_VALUE);
    if (!value) return toml_oom(t, start);
    if (!toml_value(t, value, depth)) return false;
    toml_node_t *table = toml_walk(t, root, &key, key.count - 1U, true, true);
    bool ok = table != NULL && toml_put_leaf(t, table, &key, start, value);
    if (!ok) return false;
    size_t after_value = t->pos;
    if (!toml_skip_blank(t)) return false;
    uint32_t after = femu_toml_list_after(toml_peek(t, 0U), '}');
    if (after == 0U) return report(t, span(after_value, after_value), NO_CONTEXT, "unclosed inline table", EXPECT(LIT("}")));
    if (after == 1U) t->pos++;
    else if (after == 3U) return toml_fail_at(t, t->pos, "expected , or }");
  }
}

static bool toml_array(toml_t *t, toml_node_t *out, uint32_t depth) {
  t->pos++;
  for (;;) {
    if (!toml_skip_blank(t)) return false;
    uint32_t open = femu_toml_list_open(toml_peek(t, 0U), ']');
    if (open == 0U) return toml_fail_at(t, t->pos, "unterminated array");
    if (open == 1U) {
      t->pos++;
      return true;
    }
    toml_node_t *item = node_new(t, (femu_slice_t){0}, TOML_VALUE);
    if (!item) return toml_oom(t, t->pos);
    item->at = t->pos;
    if (!toml_value(t, item, depth)) return false;
    item->end = t->pos;
    node_append_item(out, item);
    if (!toml_skip_blank(t)) return false;
    uint32_t after = femu_toml_list_after(toml_peek(t, 0U), ']');
    if (after == 0U) return toml_fail_at(t, t->pos, "unterminated array");
    if (after == 1U) t->pos++;
    else if (after == 3U) return toml_fail_at(t, t->pos, "expected , or ]");
  }
}

static bool toml_separator_error(toml_t *t, size_t at) {
  return report(t, span(at, at + 1U), NO_CONTEXT, "`_` may only go between digits", NOTHING);
}

/* Rust converts numeric tokens only after decoding the document. Keep conversion
 * errors on their values until table order is known. */
static bool toml_defer_conversion(toml_t *t, toml_node_t *out, size_t at, const char *fmt, ...) {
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
static bool toml_wide_integer(toml_t *t, toml_node_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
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
  if (!toml_defer_conversion(t, out, at, "invalid type: integer `%s%s`%s, expected any valid TOML value",
                             negative ? "-" : "", digits + pos, suffix)) return false;
  out->conversion_error->integer_suffix = suffix;
  snprintf(out->conversion_error->integer, sizeof(out->conversion_error->integer), "%s%s", negative ? "-" : "", digits + pos);
  return true;
}

static bool toml_integer(toml_t *t, toml_node_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
  out->value_kind = TOML_V_INTEGER;
  uint64_t n = 0;
  if (!femu_toml_magnitude(t->s, first, t->pos, radix, &n)) return toml_wide_integer(t, out, at, first, radix, negative);
  int64_t value = 0;
  uint8_t fit = femu_toml_signed(negative, n, &value);
  if (fit == 1U) return toml_wide_integer(t, out, at, first, radix, true);
  if (fit == 2U && !out->conversion_error) {
    if (!toml_defer_conversion(t, out, at, "u64 value was too large")) return false;
    out->conversion_error->integer_suffix = "";
    snprintf(out->conversion_error->integer, sizeof(out->conversion_error->integer), "%" PRIu64, n);
  } else {
    out->as.integer = fit == 0U ? value : (int64_t)n;
  }
  return true;
}

/* Validate all float groups before checking separators, as in ensure_float. */
static bool toml_float_digits(toml_t *t, size_t *cursor, const char *part, bool mantissa) {
  size_t first = *cursor;
  size_t one = t->pos;
  size_t two = t->pos;
  *cursor = femu_toml_digit_group(t->s, first, t->pos, &one, &two);
  if (one == t->pos) return report(t, span(first, first), NO_CONTEXT, part, EXPECT(DESC("digits")));
  if (mantissa && two != t->pos && t->s[first] == '0')
    return report(t, span(first, first + 1U), NO_CONTEXT, "unexpected leading zero", NOTHING);
  return true;
}

static bool toml_float(toml_t *t, toml_node_t *out, size_t at, size_t i) {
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
  size_t separator = femu_toml_bad_separator(t->s, at, at, t->pos, 10U);
  if (separator < t->pos) return toml_separator_error(t, separator);
  char *token = femu_arena_alloc(t->arena, t->pos - at + 1U);
  if (!token) return toml_oom(t, at);
  size_t length = 0;
  for (size_t k = at + (t->s[at] == '+'); k < t->pos; ++k)
    if (t->s[k] != '_') token[length++] = (char)t->s[k];
  token[length] = 0;
  char *end;
  out->value_kind = TOML_V_FLOAT;
  if (!femu_json_parse_f64_c_locale(token, &end, &out->as.floating.number)) return toml_oom(t, at);
  if (end != token + length || !isfinite(out->as.floating.number))
    return toml_defer_conversion(t, out, at, "floating-point number overflowed");
  out->as.floating.spelling = femu_slice_from_bytes((const uint8_t *)token, length);
  return true;
}

static bool toml_invalid_scalar(toml_t *t, size_t at, size_t end);

static bool toml_number(toml_t *t, toml_node_t *out, size_t at) {
  const uint8_t *s = t->s;
  size_t end = t->pos;
  if (at == end) return report(t, span(at, end), NO_CONTEXT, "string values must be quoted", EXPECT(DESC("literal string")));
  bool negative = s[at] == '-';
  size_t first = at + (negative || s[at] == '+');
  if (first == end) return report(t, span(at, end), NO_CONTEXT, "string values must be quoted", EXPECT(DESC("literal string")));
  if (s[first] == '+' || s[first] == '-') return report(t, span(first, first + 1U), NO_CONTEXT, "redundant numeric sign", NOTHING);
  if (end - first == 3U && (memcmp(s + first, "nan", 3U) == 0 || memcmp(s + first, "inf", 3U) == 0)) {
    out->value_kind = TOML_V_FLOAT;
    double magnitude = s[first] == 'n' ? NAN : INFINITY;
    out->as.floating.number = negative ? -magnitude : magnitude;
    return true;
  }
  if (s[first] == 'i' || s[first] == 'I') return report(t, span(first, t->pos), NO_CONTEXT, "invalid float", EXPECT(LIT("inf")));
  if (s[first] == 'n' || s[first] == 'N') return report(t, span(first, t->pos), NO_CONTEXT, "invalid float", EXPECT(LIT("nan")));
  if (s[first] == '.') return report(t, span(at, at), NO_CONTEXT, "invalid mantissa", EXPECT(DESC("digits")));
  uint32_t radix = femu_toml_radix(s, first, end);
  if (radix != 10U) {
    uint8_t next = s[first + 1U];
    if (first != at) return report(t, span(at, at + 1U), NO_CONTEXT, "integers with a radix cannot be signed", NOTHING);
    if (next < 'a') return report(t, span(at, at + 2U), NO_CONTEXT, "radix must be lowercase", EXPECT(LIT(next == 'X' ? "0x" : next == 'B' ? "0b" : "0o")));
    first += 2U;
  }
  if (radix == 10U) {
    size_t rest = femu_toml_decimal_end(s, first, end);
    if (rest == first && s[first] != '_') return toml_invalid_scalar(t, at, end);
    if (femu_toml_float_mark(s, rest, end) < end)
      return toml_float(t, out, at, first);
    if (rest < end && s[rest] != '_') return toml_invalid_scalar(t, at, end);
    if (s[first] == '0' && end - first > 1U) return report(t, span(first, first + 1U), NO_CONTEXT, "unexpected leading zero", NOTHING);
  }
  size_t i = femu_toml_digits_end(s, end, first, radix);
  if (i == end && first != end) return toml_integer(t, out, at, first, radix, negative);
  if (radix != 10U && i < end) {
    if (i == first && (s[i] == '+' || s[i] == '-')) return report(t, span(i, i + 1U), NO_CONTEXT, "unexpected sign", NOTHING);
    size_t k = femu_toml_bad_digit(s, i, end, radix);
    if (k < end) return toml_fail_at(t, k, "invalid %s number", radix == 2U ? "binary" : radix == 8U ? "octal" : "hexadecimal");
  }
  size_t separator = femu_toml_bad_separator(s, first, i, end, 16U);
  if (separator < end) return toml_separator_error(t, separator);
  out->value_kind = TOML_V_INTEGER;
  return toml_defer_conversion(t, out, at, "integer number overflowed");
}

static size_t token_end(const toml_t *t, size_t at) {
  if (at >= t->len) return t->len;
  if (t->s[at] == '"' || t->s[at] == '\'') {
    toml_t copy = *t;
    copy.pos = at;
    toml_scan_string(&copy);
    return copy.pos;
  }
  if (!femu_toml_atom_char(t->s[at])) return at + 1U;
  return femu_toml_atom_end(t->s, t->len, at);
}

/* Empty key components are decoder errors. Return the end of the last component
 * before trailing whitespace, or zero if a component is missing. */
static size_t toml_scan_key(toml_t *t) {
  for (;;) {
    t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
    size_t start = t->pos;
    int ch = toml_peek(t, 0U);
    if (ch == '"' || ch == '\'') toml_scan_string(t);
    else t->pos = femu_toml_atom_end(t->s, t->len, t->pos);
    size_t end = t->pos;
    t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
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
    switch (femu_toml_container_step(table, (uint32_t)state, ch, close)) {
      case 0U:
        t->pos++;
        return true;
      case 1U:
        return report(t, span(last, last), opening, table ? "unclosed inline table" : "unclosed array", EXPECT(LIT(table ? "}" : "]")));
      case 2U:
        return report(t, span(t->pos, t->pos + !table), opening, table ? "extra comma in inline table" : "extra comma in array", &expected[state], 1U);
      case 3U:
        state = table ? KEY : VALUE;
        t->pos++;
        break;
      case 4U:
        return report(t, span(t->pos, t->pos + 1U), opening, "unexpected `=` in array", EXPECT(DESC("value"), LIT("]")));
      case 5U:
        return report(t, span(t->pos, t->pos), opening, "extra assignment between key-value pairs", &expected[state], 1U);
      case 6U:
        t->pos++;
        state = VALUE;
        break;
      case 7U:
        return report(t, span(t->pos, t->pos), opening, "missing comma between array elements", EXPECT(LIT(",")));
      case 8U:
        return report(t, span(t->pos, t->pos), opening, "invalid inline table element", &expected[state], 1U);
      case 9U:
        return report(t, span(t->pos, t->pos), span(t->pos, t->pos + 1U), table ? "missing array opening" : "missing inline table opening", EXPECT(LIT(table ? "[" : "{")));
      case 10U:
        if (!toml_scan_value(t, depth)) return false;
        state = COMMA;
        break;
      case 11U:
        return report(t, span(t->pos, t->pos), opening, "missing assignment between key-value pairs", EXPECT(LIT("=")));
      case 12U:
        return report(t, span(t->pos, t->pos), opening, "missing key for inline table element", &expected[state], 1U);
      case 13U:
        (void)toml_scan_key(t);
        state = ASSIGN;
        break;
      default:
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
  else t->pos = femu_toml_scalar_end(t->s, t->len, t->pos);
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
      t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
      if (!toml_scan_value(t, 0U)) return false;
    }
    if (!toml_end_of_line(t)) return false;
  }
  return !t->failed;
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
  _array const uint8_t *s; /* PAL: `end` bytes of it are the scalar's text (see dt_next) */
  size_t pos;
  size_t end;
} toml_dt_lexer_t;

typedef struct {
  toml_dt_kind_t kind;
  size_t at;
  size_t len;
} toml_dt_token_t;

_Static_assert(DT_DIGITS == 0 && DT_DASH == 1 && DT_COLON == 2 && DT_DOT == 3 && DT_T == 4 && DT_SPACE == 5 &&
               DT_Z == 6 && DT_PLUS == 7 && DT_UNKNOWN == 8, "femu_toml_dt_kind numbers the kinds in this order");

/* One token of toml_datetime's Lexer at `pos` of `s[0..end)`: its kind and length; false at the end. */
static bool dt_token_at(_array const uint8_t *s, size_t end, size_t pos, _out uint32_t *kind, _out size_t *len)
  _requires(end <= s._length)
  _ensures(return == (pos < end))
  _ensures(return ==> (*kind == FEMU_TOML_DT_KIND(s[pos]) && 1 <= *len && (_specint)pos + *len <= end))
  _ensures((return && *kind == 0) ==>
           (_forall(size_t j, (pos <= j && j < pos + *len) ==> (s[j] >= 48 && s[j] <= 57)) &&
            ((_specint)pos + *len < end ==> (s[pos + *len] < 48 || s[pos + *len] > 57))))
  _ensures((return && *kind >= 1 && *kind <= 7) ==> *len == 1)
  _ensures((return && *kind == 8) ==> (_specint)pos + *len == end)
{
  *kind = 8U;
  *len = 0U;
  if (pos >= end) return false;
  uint32_t k = femu_toml_dt_kind(s[pos]);
  size_t n = 1U;
  if (k == 0U) n = femu_decimal_end(s, end, pos + 1U) - pos;
  if (k == 8U) n = end - pos;
  *kind = k;
  *len = n;
  return true;
}

static bool dt_next(toml_dt_lexer_t *lx, toml_dt_token_t *tk) {
  uint32_t kind = 0U;
  size_t len = 0U;
  if (!dt_token_at(lx->s, lx->end, lx->pos, &kind, &len)) return false;
  tk->at = lx->pos;
  tk->kind = (toml_dt_kind_t)kind;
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

/* DatetimeParseError's text: `invalid <what>` (or `invalid datetime`), then `, expected <expected>` if any. */
static bool dt_fail(toml_t *t, size_t at, const char *what, const char *expected) {
  t->diag->unexpected = span(at, femu_toml_scalar_end(t->s, t->len, at));
  if (expected == NULL) return toml_fail_at(t, at, "invalid %s", what != NULL ? what : "datetime");
  return toml_fail_at(t, at, "invalid %s, expected %s", what != NULL ? what : "datetime", expected);
}

/* `HH:MM[:SS[.fraction]]` after a date or alone (Datetime::from_str's partial-time). */
static bool dt_time(toml_t *t, size_t at, toml_dt_lexer_t *lx, femu_toml_datetime_t *date) {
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
      /* The node is zeroed when made (node_new), so the fraction is the whole value. */
      date->nanosecond = femu_toml_fraction9(t->s, tk.at, tk.len);
    }
  }
  if (hour.len != 2U) return dt_fail(t, at, "time", "a two-digit hour (HH)");
  if (minute.len != 2U) return dt_fail(t, at, "time", "a two-digit minute (MM)");
  if (has_second && second.len != 2U) return dt_fail(t, at, "time", "a two-digit second (SS)");
  uint32_t range = femu_toml_time_check(femu_toml_dt_number(t->s, hour.at, hour.len),
                                        femu_toml_dt_number(t->s, minute.at, minute.len), has_second,
                                        has_second ? femu_toml_dt_number(t->s, second.at, second.len) : 0U);
  if (range == 1U) return dt_fail(t, at, "time", "hour between 00 and 23");
  if (range == 2U) return dt_fail(t, at, "time", "minute between 00 and 59");
  if (range == 3U) return dt_fail(t, at, "time", "second between 00 and 60");
  date->has_time = true;
  date->has_second = has_second;
  date->hour = femu_toml_dt_number(t->s, hour.at, hour.len);
  date->minute = femu_toml_dt_number(t->s, minute.at, minute.len);
  date->second = has_second ? femu_toml_dt_number(t->s, second.at, second.len) : 0U;
  return true;
}

/* `Z` or `(+|-)HH:MM` after a date and time, if any. */
static bool dt_offset(toml_t *t, size_t at, toml_dt_lexer_t *lx, femu_toml_datetime_t *date) {
  toml_dt_token_t tk, hours, minutes;
  if (!dt_next(lx, &tk)) return true;
  date->has_offset = true;
  date->zulu = tk.kind == DT_Z;
  if (date->zulu) return true;
  bool negative = tk.kind == DT_DASH;
  if (tk.kind != DT_PLUS && tk.kind != DT_DASH) return dt_fail(t, at, "offset", "`Z`, +OFFSET, -OFFSET");
  if (!dt_take(lx, DT_DIGITS, &hours)) return dt_fail(t, at, "offset", "hour");
  if (!dt_take(lx, DT_COLON, &tk)) return dt_fail(t, at, "offset", "`:` (HH:MM)");
  if (!dt_take(lx, DT_DIGITS, &minutes)) return dt_fail(t, at, "offset", "minute");
  if (hours.len != 2U) return dt_fail(t, at, "offset", "a two-digit hour (HH)");
  if (minutes.len != 2U) return dt_fail(t, at, "offset", "a two-digit minute (MM)");
  int32_t east = 0;
  uint32_t range = femu_toml_offset_value(femu_toml_dt_number(t->s, hours.at, hours.len),
                                          femu_toml_dt_number(t->s, minutes.at, minutes.len), negative, &east);
  if (range == 1U) return dt_fail(t, at, "offset", "hours between 00 and 23");
  if (range == 2U) return dt_fail(t, at, "offset", "minutes between 00 and 59");
  date->offset_minutes = east;
  return true;
}

/* An offset datetime, local datetime, local date or local time in `s[at..end)`, checked as toml_datetime 0.7.5's
 * Datetime::from_str does, with its error text. */
static bool toml_datetime(toml_t *t, size_t at, size_t end, femu_toml_datetime_t *date) {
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
    uint32_t m = femu_toml_dt_number(t->s, month.at, month.len), d = femu_toml_dt_number(t->s, day.at, day.len);
    uint32_t last = m >= 1U && m <= 12U ? femu_toml_month_days(femu_toml_dt_number(t->s, year.at, year.len), m) : 0U;
    uint32_t range = femu_toml_date_check(m, d, last);
    if (range == 1U) return dt_fail(t, at, "date", "month between 01 and 12");
    if (range == 2U) {
      char expected[24];
      (void)snprintf(expected, sizeof(expected), "day between 01 and %02u", last);
      return dt_fail(t, at, "date", expected);
    }
    date->year = femu_toml_dt_number(t->s, year.at, year.len);
    date->month = m;
    date->day = d;
    date->has_date = has_date = true;
  } else {
    lx.pos = at; /* a local time: read again from the start */
  }
  bool has_time = !has_date;
  if (has_date && dt_next(&lx, &tk)) {
    if (tk.kind != DT_T && tk.kind != DT_SPACE) return dt_fail(t, at, "date-time", "`T` between date and time");
    has_time = true;
  }
  if (has_time && !dt_time(t, at, &lx, date)) return false;
  if (has_date && has_time && !dt_offset(t, at, &lx, date)) return false;
  if (lx.pos < end) return dt_fail(t, at, NULL, NULL);
  t->pos = end;
  return true;
}

static bool toml_value(toml_t *t, toml_node_t *out, uint32_t depth) {
  size_t start = t->pos;
  int ch = toml_peek(t, 0U);
  if (ch == '"' || ch == '\'') {
    femu_slice_t s;
    if (!toml_string(t, &s, true)) return false;
    out->as.string = s;
    out->value_kind = TOML_V_STRING;
    return true;
  }
  if (ch == '[' || ch == '{') {
    if (depth >= FEMU_TOML_LIMIT)
      return report(t, span(start, start + 1U), NO_CONTEXT, TOML_DEPTH_ERROR, NULL, 0U);
    bool ok = ch == '[' ? toml_array(t, out, depth + 1U) : toml_inline_table(t, out, depth + 1U);
    out->value_kind = ch == '[' ? TOML_V_ARRAY : TOML_V_TABLE;
    return ok;
  }
  size_t scalar_end = femu_toml_scalar_end(t->s, t->len, start);
  size_t digits = 0U;
  if (scalar_end > start && femu_toml_scalar_is_datetime(t->s, start, scalar_end, &digits)) {
    if (!toml_datetime(t, start, scalar_end, &out->as.datetime)) return false;
    out->value_kind = TOML_V_DATETIME;
    return true;
  }
  if (scalar_end > start && memchr(t->s + start, ' ', scalar_end - start) != NULL)
    return toml_invalid_scalar(t, start, scalar_end);
  t->pos = scalar_end;
  femu_slice_t tok = femu_slice_from_bytes(t->s + start, t->pos - start);
  if (femu_slice_eq(tok, femu_slice_from_cstr("true")) || femu_slice_eq(tok, femu_slice_from_cstr("false"))) {
    out->as.boolean = ch == 't';
    out->value_kind = TOML_V_BOOLEAN;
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
  }
  for (uint32_t i = femu_toml_zero_run(point, true); i > 0U; i--) *out++ = '0';
  for (; digits < e; digits++) {
    if (*digits == '.') continue;
    if (point == 0) *out++ = '.';
    *out++ = *digits;
    point--;
  }
  if (point >= 0) {
    for (uint32_t i = femu_toml_zero_run(point, false); i > 0U; i--) *out++ = '0';
    *out++ = '.';
    *out++ = '0';
  }
  *out = '\0';
}

/* A map whose first sorted key is the Serde datetime field is decoded as one datetime.
 * Resolve this only after the table is complete, preserving ordinary syntax and duplicate errors. */
static bool toml_private_value(toml_t *t, toml_node_t *table, const toml_node_t *field) {
  toml_node_t error = {0};
  toml_t source = *t;
  source.pos = field->end;
  size_t at = field->at;
  unsigned kind = femu_toml_field_kind((uint32_t)field->kind, (uint32_t)field->value_kind);
  const char *expected = "expected string containing a datetime";
  uint32_t shown = femu_toml_private_class(kind);
  if (shown == 0U) {
    femu_slice_t decoded = field->as.string;
    femu_toml_diag_t diagnostic = {0};
    toml_t date = {.s = decoded.ptr, .len = decoded.len, .diag = &diagnostic};
    if (!toml_datetime(&date, 0U, decoded.len, &table->as.datetime))
      toml_defer_conversion(&source, &error, at, "%s", diagnostic.description);
  } else if (shown == 1U) {
    const char *type = k_toml_value_kind_names[kind];
    char decimal[352];
    const char *value = decimal;
    const char *suffix = "";
    if (field->conversion_error && field->conversion_error->integer_suffix) {
      suffix = field->conversion_error->integer_suffix;
      value = field->conversion_error->integer;
    } else if (field->conversion_error) error.conversion_error = field->conversion_error;
    else if (kind == TOML_V_INTEGER) snprintf(decimal, sizeof(decimal), "%" PRId64, field->as.integer);
    else if (kind == TOML_V_BOOLEAN) value = field->as.boolean ? "true" : "false";
    else {
      type = "floating point";
      double number = field->as.floating.number;
      static const char *const words[3] = {"NaN", "-inf", "inf"};
      uint32_t word = femu_toml_float_word(isnan(number), isinf(number), number < 0);
      if (word < 3U) value = words[word];
      else toml_float_display(number, decimal);
    }
    toml_defer_conversion(&source, &error, at, "invalid type: %s `%s`%s, %s", type, value, suffix, expected);
  } else {
    toml_defer_conversion(&source, &error, at, "invalid type: %s, %s", kind == TOML_V_ARRAY ? "sequence" : "map", expected);
  }
  if (source.oom) return toml_oom(t, at);
  table->kind = TOML_VALUE;
  table->value_kind = TOML_V_DATETIME;
  table->first = table->last = NULL;
  table->conversion_error = error.conversion_error;
  return true;
}

/* Resolve Serde values after syntax checks. Each subtree returns its earliest
 * conversion failure in sorted table order or declaration order for arrays. */
static bool toml_resolve(toml_t *t, toml_node_t *table) {
  bool array = table->value_kind == TOML_V_ARRAY;
  if (!femu_toml_resolves((uint32_t)table->value_kind)) return true;
  toml_node_t *first = table->first;
  if (!array && first && t->has_private) {
    for (toml_node_t *n = first->next; n; n = n->next)
      if (femu_slice_cmp(n->key, first->key) < 0) first = n;
    if (femu_slice_eq(first->key, femu_slice_from_cstr(TOML_PRIVATE)))
      return toml_private_value(t, table, first);
  }
  const toml_node_t *failed = NULL;
  for (toml_node_t *n = first; n; n = n->next) {
    if (!toml_resolve(t, n)) return false;
    if (n->conversion_error && femu_toml_failure_wins(failed != NULL, array, failed != NULL && !array && femu_slice_cmp(n->key, failed->key) < 0))
      failed = n;
  }
  if (failed) table->conversion_error = failed->conversion_error;
  return true;
}

/* The reference attaches an array-table row at the next header or EOF.
 * Errors inside the row therefore precede conflicts on its destination path. */
static bool toml_append_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t *row) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *array = node_child(t, parent, key->parts[last]);
  uint32_t step = femu_toml_append_step(array != NULL, array != NULL ? (uint32_t)array->kind : 0U);
  if (step == 2U) return toml_duplicate_key(t, key->at[last]);
  if (step == 0U) {
    array = node_new(t, key->parts[last], TOML_TABLE_ARRAY);
    if (array == NULL) return toml_oom(t, key->at[0]);
    array->at = key->header_at;
    array->end = key->header_end;
    node_append(t, parent, array);
  }
  node_append_item(array, row);
  return true;
}

/* `[key]`: a table not yet defined by a header or by dotted keys (an implicit parent may be defined once). */
static bool toml_define_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t **current) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *table = node_child(t, parent, key->parts[last]);
  uint32_t step = table == NULL ? 0U : femu_toml_define_step(true, (uint32_t)table->kind, table->header_defined, table->dotted);
  if (step == 0U) {
    table = node_new(t, key->parts[last], TOML_TABLE);
    if (table == NULL) return toml_oom(t, key->at[0]);
    node_append(t, parent, table);
  } else if (step == 2U) {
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
    if (!femu_toml_header_close(true, toml_peek(t, 0U), toml_peek(t, 1U))) return toml_fail_at(t, t->pos, "expected ]]");
    t->pos += 2U;
    pending->header_end = t->pos;
    if (!toml_end_of_line(t)) return false;
    *current = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
    if (*current == NULL) return toml_oom(t, pending->at[0]);
    (*current)->header_defined = true;
    return true;
  }
  if (!femu_toml_header_close(false, toml_peek(t, 0U), -1)) return toml_fail_at(t, t->pos, "expected ]");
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
  t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
  /* The decoder finishes the right-hand side before inserting the key. */
  size_t start = t->pos;
  toml_node_t *value = node_new(t, key.parts[key.count - 1U], TOML_VALUE);
  if (!value) return toml_oom(t, start);
  bool ok = toml_value(t, value, 0U);
  if (ok) {
    toml_node_t *table = toml_walk(t, current, &key, key.count - 1U, true, false);
    ok = table != NULL && toml_put_leaf(t, table, &key, start, value);
  }
  return ok && toml_end_of_line(t);
}

static bool toml_convert(toml_t *t, const toml_node_t **result) {
  toml_node_t *root = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (root == NULL) return toml_oom(t, 0U);
  toml_node_t *current = root;
  toml_key_t pending = {0};
  while (t->pos < t->len) {
    t->pos = femu_toml_blank_end(t->s, t->len, t->pos);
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
  if (!toml_resolve(t, root)) return false;
  const toml_conversion_error_t *error = root->conversion_error;
  if (error) {
    t->stage = FEMU_TOML_VALUE;
    t->diag->unexpected = span(error->at, error->end);
    return toml_fail_at(t, error->at, "%s", error->message);
  }
  *result = root;
  return true;
}


const femu_toml_diag_t *femu_toml_diagnostic(const femu_toml_result_t *result) {
  if (result->structure.stage != FEMU_TOML_NONE) return &result->structure;
  return result->primary.stage == FEMU_TOML_NONE ? NULL : &result->primary;
}

femu_toml_status_t femu_toml_parse(femu_slice_t text, femu_arena_t *arena, femu_toml_result_t *result) {
  *result = (femu_toml_result_t){0};
  if (text.len && !femu_utf8_validate(text.ptr, text.len)) return FEMU_TOML_INVALID_UTF8;
  size_t start = text.len >= 3U && memcmp(text.ptr, "\xef\xbb\xbf", 3U) == 0 ? 3U : 0U;
  toml_t parser = {.pos = start, .s = text.ptr, .len = text.len, .arena = arena,
                   .diag = &result->primary, .stage = FEMU_TOML_TABLE};
  struct toml_index index; /* `early` is written before it is read */
  index.slots = NULL;
  index.cap = index.count = 0U;
  index.off = false;
  index.early_count = 0U;
  parser.index = &index;
  bool converted = toml_convert(&parser, &result->root);
  index_free(&parser);
  if (converted) return FEMU_TOML_OK;
  if (parser.oom) return FEMU_TOML_OOM;
  toml_t scan = {.pos = start, .s = text.ptr, .len = text.len, .diag = &result->structure, .stage = FEMU_TOML_STRUCTURE};
  (void)toml_scan_document(&scan);
  return FEMU_TOML_ERROR;
}
