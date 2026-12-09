/* Load-time admission of a regular-expression literal of Realtime Database rules: the memory and work of a check,
 * the reader, the tree, and the driver that compiles the tree node by node. See femu_rtdb_regex_admission.h; the
 * automata are in femu_rtdb_regex_admission_dfa.c. */

#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_java21_case.h"
#include "femu_rtdb_regex_admission_internal.h"

/* --- C-with-PAL kernels --- */

bool femu_rtdb_regex_guard_exceeded(uint64_t count, uint64_t threshold)
  _ensures(return == (count > 0 && count - 1 > threshold))
{
  if (count == 0U) {
    return false;
  }
  return count - 1U > threshold;
}

uint32_t femu_rtdb_regex_count_push(uint32_t value, uint32_t digit)
  _requires(value <= FEMU_RTDB_REGEX_COUNT_OVERFLOW && digit <= 9)
  _ensures(return <= FEMU_RTDB_REGEX_COUNT_OVERFLOW)
  _ensures(value <= 214748364 && value * 10 + digit <= FEMU_RTDB_REGEX_COUNT_MAX ==> return == value * 10 + digit)
  _ensures(value > 214748364 ==> return == FEMU_RTDB_REGEX_COUNT_OVERFLOW)
{
  if (value > 214748364U) {
    return FEMU_RTDB_REGEX_COUNT_OVERFLOW;
  }
  uint32_t next = value * 10U + digit;
  if (next > FEMU_RTDB_REGEX_COUNT_MAX) {
    return FEMU_RTDB_REGEX_COUNT_OVERFLOW;
  }
  return next;
}

bool femu_rtdb_regex_adjacent(uint16_t hi, uint16_t lo)
  _ensures(return == (hi < 65535 && lo == hi + 1))
{
  if (hi == 65535U) {
    return false;
  }
  return (uint32_t)lo == (uint32_t)hi + 1U;
}

#ifndef C2PULSE

/* --- Java 21 character facts (java21_case.rs) --- */

bool femu_rtdb_java21_in_ranges(const femu_rtdb_java21_pair_t *ranges, size_t count, uint16_t unit) {
  /* The first range that does not end before the unit. */
  size_t lo = 0U, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (ranges[mid].second < unit) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  return lo < count && ranges[lo].first <= unit;
}

uint16_t femu_rtdb_java21_mapped(const femu_rtdb_java21_pair_t *pairs, size_t count, uint16_t unit) {
  size_t lo = 0U, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (pairs[mid].first < unit) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  if (lo < count && pairs[lo].first == unit) return pairs[lo].second;
  return unit;
}

bool femu_rtdb_java21_alphabetic(uint16_t unit) {
  return femu_rtdb_java21_in_ranges(femu_rtdb_java21_alphabetic_ranges, femu_rtdb_java21_alphabetic_count, unit);
}

uint16_t femu_rtdb_java21_lower(uint16_t unit) {
  return femu_rtdb_java21_mapped(femu_rtdb_java21_lower_pairs, femu_rtdb_java21_lower_count, unit);
}

uint16_t femu_rtdb_java21_upper(uint16_t unit) {
  return femu_rtdb_java21_mapped(femu_rtdb_java21_upper_pairs, femu_rtdb_java21_upper_count, unit);
}

/* --- The memory and the work of one check --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
static size_t g_fail_at = 0U;
static size_t g_steps = 0U;

void femu_rtdb_regex_admission_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_steps = 0U;
}

size_t femu_rtdb_regex_admission_debug_steps(void) { return g_steps; }

static bool step_ok(void) {
  g_steps++;
  return g_fail_at == 0U || g_steps != g_fail_at;
}
#else
static bool step_ok(void) { return true; }
#endif

bool femu_ra_fail(femu_ra_ctx_t *ctx, femu_ra_fail_t why) {
  if (ctx->fail == FEMU_RA_FAIL_NONE) ctx->fail = why;
  return false;
}

void *femu_ra_alloc(femu_ra_ctx_t *ctx, size_t count, size_t elem) {
  if (count > (SIZE_MAX - sizeof(femu_ra_block_t)) / elem) {
    femu_ra_fail(ctx, FEMU_RA_FAIL_LIMIT);
    return NULL;
  }
  /* An empty array still is an allocation of its own. */
  size_t size = count * elem;
  if (size == 0U) size = 1U;
  if (size > ctx->max_bytes || ctx->live > ctx->max_bytes - size) {
    femu_ra_fail(ctx, FEMU_RA_FAIL_LIMIT);
    return NULL;
  }
  femu_ra_block_t *block = step_ok() ? (femu_ra_block_t *)malloc(sizeof(*block) + size) : NULL;
  if (block == NULL) {
    femu_ra_fail(ctx, FEMU_RA_FAIL_OOM);
    return NULL;
  }
  block->size = size;
  block->reserved = 0U;
  block->prev = NULL;
  block->next = ctx->blocks;
  if (ctx->blocks != NULL) ctx->blocks->prev = block;
  ctx->blocks = block;
  ctx->live += size;
  if (ctx->live > ctx->peak) ctx->peak = ctx->live;
  memset(block + 1, 0, size);
  return block + 1;
}

void femu_ra_free(femu_ra_ctx_t *ctx, void *ptr) {
  if (ptr == NULL) return;
  femu_ra_block_t *block = (femu_ra_block_t *)ptr - 1;
  if (block->prev != NULL) {
    block->prev->next = block->next;
  } else {
    ctx->blocks = block->next;
  }
  if (block->next != NULL) block->next->prev = block->prev;
  ctx->live -= block->size;
  free(block);
}

void *femu_ra_grow(femu_ra_ctx_t *ctx, void *old, size_t *cap, size_t need, size_t elem) {
  if (old != NULL && need <= *cap) return old;
  size_t next = *cap < 4U ? 8U : *cap * 2U;
  if (next < need) next = need;
  void *grown = femu_ra_alloc(ctx, next, elem);
  if (grown == NULL) return NULL;
  if (old != NULL) {
    memcpy(grown, old, *cap * elem);
    femu_ra_free(ctx, old);
  }
  *cap = next;
  return grown;
}

bool femu_ra_work(femu_ra_ctx_t *ctx, uint64_t units) {
  if (units > ctx->max_work || ctx->work > ctx->max_work - units) return femu_ra_fail(ctx, FEMU_RA_FAIL_LIMIT);
  ctx->work += units;
  return true;
}

/* Frees whatever the check still holds. */
static void ctx_release(femu_ra_ctx_t *ctx) {
  while (ctx->blocks != NULL) femu_ra_free(ctx, ctx->blocks + 1);
}

/* --- The tree (regex_admission/ast.rs `Ast`) --- */

typedef enum {
  AST_EMPTY,
  AST_ANY,
  AST_LITERAL,
  AST_STRING,
  AST_RANGE,
  AST_UNION,
  AST_CONCAT,
  AST_INTERSECTION,
  AST_COMPLEMENT,
  AST_OPTIONAL,
  AST_STAR,
  AST_MINIMUM,
  AST_BOUNDED,
} ast_kind_t;

typedef struct ast {
  ast_kind_t kind;
  /* LITERAL: `lo`. RANGE: `lo..=hi`. */
  uint16_t lo;
  uint16_t hi;
  /* MINIMUM: `min`. BOUNDED: `min` and `max`. */
  uint32_t min;
  uint32_t max;
  /* The children; a node with one child has it in `a`. */
  struct ast *a;
  struct ast *b;
  /* STRING. */
  uint16_t *units;
  size_t len;
  size_t cap;
} ast_t;

static ast_t *ast_new(femu_ra_ctx_t *ctx, ast_kind_t kind, ast_t *a, ast_t *b) {
  ast_t *node = (ast_t *)femu_ra_alloc(ctx, 1U, sizeof(*node));
  if (node == NULL) return NULL;
  node->kind = kind;
  node->a = a;
  node->b = b;
  return node;
}

/* A node over children that may have failed to build (NULL): then NULL. */
static ast_t *ast_over(femu_ra_ctx_t *ctx, ast_kind_t kind, ast_t *a, ast_t *b) {
  if (a == NULL || (b == NULL && (kind == AST_UNION || kind == AST_CONCAT || kind == AST_INTERSECTION))) return NULL;
  return ast_new(ctx, kind, a, b);
}

static ast_t *ast_range(femu_ra_ctx_t *ctx, uint16_t lo, uint16_t hi) {
  ast_t *node = ast_new(ctx, AST_RANGE, NULL, NULL);
  if (node == NULL) return NULL;
  node->lo = lo;
  node->hi = hi;
  return node;
}

static ast_t *ast_literal(femu_ra_ctx_t *ctx, uint16_t unit) {
  ast_t *node = ast_new(ctx, AST_LITERAL, NULL, NULL);
  if (node == NULL) return NULL;
  node->lo = unit;
  return node;
}

static bool ast_simple(const ast_t *node) { return node->kind == AST_LITERAL || node->kind == AST_STRING; }

static bool ast_append(femu_ra_ctx_t *ctx, ast_t *string, const uint16_t *units, size_t len) {
  uint16_t *grown = (uint16_t *)femu_ra_grow(ctx, string->units, &string->cap, string->len + len + 1U, sizeof(*grown));
  if (grown == NULL) return false;
  string->units = grown;
  for (size_t i = 0U; i < len; i++) string->units[string->len + i] = units[i];
  string->len += len;
  return true;
}

/* reader.rs `string_join`: the units of two simple nodes as one STRING (which reuses `a`; `b` is freed). */
static ast_t *ast_join(femu_ra_ctx_t *ctx, ast_t *a, ast_t *b) {
  if (a->kind == AST_LITERAL) {
    uint16_t unit = a->lo;
    a->kind = AST_STRING;
    if (!ast_append(ctx, a, &unit, 1U)) return NULL;
  }
  bool ok = b->kind == AST_LITERAL ? ast_append(ctx, a, &b->lo, 1U) : ast_append(ctx, a, b->units, b->len);
  if (!ok) return NULL;
  femu_ra_free(ctx, b->units);
  femu_ra_free(ctx, b);
  return a;
}

/* reader.rs `concat`: two neighbours of a concatenation, with simple neighbours joined across a group's edge. */
static ast_t *ast_concat(femu_ra_ctx_t *ctx, ast_t *a, ast_t *b) {
  if (ast_simple(a) && ast_simple(b)) return ast_join(ctx, a, b);
  if (a->kind == AST_CONCAT && ast_simple(a->b) && ast_simple(b)) {
    a->b = ast_join(ctx, a->b, b);
    return a->b != NULL ? a : NULL;
  }
  if (b->kind == AST_CONCAT && ast_simple(a) && ast_simple(b->a)) {
    b->a = ast_join(ctx, a, b->a);
    return b->a != NULL ? b : NULL;
  }
  return ast_new(ctx, AST_CONCAT, a, b);
}

/* ast.rs `ascii_char`: a character under the flag `i`. */
static ast_t *ast_case_char(femu_ra_ctx_t *ctx, uint16_t unit) {
  if (!femu_rtdb_java21_alphabetic(unit)) return ast_literal(ctx, unit);
  return ast_over(ctx, AST_UNION, ast_literal(ctx, femu_rtdb_java21_lower(unit)),
                  ast_literal(ctx, femu_rtdb_java21_upper(unit)));
}

/* ast.rs `ascii_range`: a class range under the flag `i`, as the official emulator builds it: the range is cut where
 * letters start and stop, and a run of letters is the range between the lower cases of its ends and the range
 * between the upper cases, both counted from the start of the whole range. A range that ends at U+FFFF never
 * finishes there, and is refused. */
static ast_t *ast_case_range(femu_ra_ctx_t *ctx, uint16_t lo, uint16_t hi) {
  if (hi == 65535U) {
    femu_ra_fail(ctx, FEMU_RA_FAIL_CASE_RANGE);
    return NULL;
  }
  ast_t *result = ast_new(ctx, AST_EMPTY, NULL, NULL);
  if (lo > hi) return result;
  if (!femu_ra_work(ctx, (uint64_t)hi - lo + 1U)) return NULL;
  bool letters = femu_rtdb_java21_alphabetic(lo);
  for (uint32_t unit = lo; unit <= hi; unit++) {
    bool next = femu_rtdb_java21_alphabetic((uint16_t)unit);
    if (next == letters && unit != hi) continue;
    uint16_t end = unit == hi ? (uint16_t)unit : (uint16_t)(unit - 1U);
    ast_t *part;
    if (letters) {
      part = ast_over(ctx, AST_UNION, ast_range(ctx, femu_rtdb_java21_lower(lo), femu_rtdb_java21_lower(end)),
                      ast_range(ctx, femu_rtdb_java21_upper(lo), femu_rtdb_java21_upper(end)));
    } else {
      part = ast_range(ctx, lo, end);
    }
    result = ast_over(ctx, AST_UNION, result, part);
    if (result == NULL) return NULL;
    letters = next;
  }
  return result;
}

/* --- The reader (regex_admission/reader.rs) --- */

typedef struct {
  ast_t **v;
  size_t len;
  size_t cap;
} ast_stack_t;

static bool ast_push(femu_ra_ctx_t *ctx, ast_stack_t *stack, ast_t *node) {
  ast_t **grown = (ast_t **)femu_ra_grow(ctx, stack->v, &stack->cap, stack->len + 1U, sizeof(*grown));
  if (grown == NULL) return false;
  stack->v = grown;
  stack->v[stack->len++] = node;
  return true;
}

/* Where an open group's own entries start on the two stacks. */
typedef struct {
  size_t concat_base;
  size_t branch_base;
} frame_t;

typedef struct {
  femu_ra_ctx_t *ctx;
  const uint16_t *units;
  size_t count;
  size_t at;
  bool ignore_case;
  /* The atoms of the alternative being read, and the finished alternatives, of every open group. */
  ast_stack_t concat;
  ast_stack_t branches;
  frame_t frame;
  frame_t *parents;
  size_t parent_count;
  size_t parent_cap;
} reader_t;

static bool reader_refuse(reader_t *r) { return femu_ra_fail(r->ctx, FEMU_RA_FAIL_GRAMMAR); }

static bool reader_peek_is(const reader_t *r, uint16_t unit) { return r->at < r->count && r->units[r->at] == unit; }

static bool reader_take(reader_t *r, uint16_t unit) {
  if (!reader_peek_is(r, unit)) return false;
  r->at++;
  return true;
}

static bool reader_next(reader_t *r, uint16_t *unit) {
  if (r->at >= r->count) return reader_refuse(r);
  *unit = r->units[r->at++];
  return true;
}

static bool reader_peek_digit(const reader_t *r) {
  return r->at < r->count && r->units[r->at] >= '0' && r->units[r->at] <= '9';
}

static ast_t *reader_char(reader_t *r, uint16_t unit) {
  return r->ignore_case ? ast_case_char(r->ctx, unit) : ast_literal(r->ctx, unit);
}

/* `Frame::push`: simple neighbours are joined as they arrive. */
static bool frame_push(reader_t *r, ast_t *tree) {
  if (r->concat.len > r->frame.concat_base && ast_simple(r->concat.v[r->concat.len - 1U]) && ast_simple(tree)) {
    ast_t *joined = ast_join(r->ctx, r->concat.v[r->concat.len - 1U], tree);
    if (joined == NULL) return false;
    r->concat.v[r->concat.len - 1U] = joined;
    return true;
  }
  return ast_push(r->ctx, &r->concat, tree);
}

/* `Frame::branch`: the alternative read so far (never empty), folded from the right. */
static bool frame_branch(reader_t *r) {
  ast_t *tree = r->concat.v[--r->concat.len];
  while (r->concat.len > r->frame.concat_base) {
    tree = ast_concat(r->ctx, r->concat.v[--r->concat.len], tree);
    if (tree == NULL) return false;
  }
  return ast_push(r->ctx, &r->branches, tree);
}

/* `Frame::finish`: the group's alternatives, folded from the right. */
static ast_t *frame_finish(reader_t *r) {
  if (!frame_branch(r)) return NULL;
  ast_t *tree = r->branches.v[--r->branches.len];
  while (r->branches.len > r->frame.branch_base) {
    tree = ast_new(r->ctx, AST_UNION, r->branches.v[--r->branches.len], tree);
    if (tree == NULL) return NULL;
  }
  return tree;
}

/* `count`: digits as a Java int. */
static bool reader_count(reader_t *r, uint32_t *out) {
  if (!reader_peek_digit(r)) return reader_refuse(r);
  uint32_t value = 0U;
  while (reader_peek_digit(r)) value = femu_rtdb_regex_count_push(value, (uint32_t)(r->units[r->at++] - '0'));
  if (value == FEMU_RTDB_REGEX_COUNT_OVERFLOW) return reader_refuse(r);
  *out = value;
  return true;
}

/* `repeat`: every repetition that follows an atom. */
static ast_t *reader_repeat(reader_t *r, ast_t *tree) {
  while (tree != NULL) {
    if (reader_take(r, '?')) {
      tree = ast_new(r->ctx, AST_OPTIONAL, tree, NULL);
    } else if (reader_take(r, '*')) {
      tree = ast_new(r->ctx, AST_STAR, tree, NULL);
    } else if (reader_take(r, '+')) {
      tree = ast_new(r->ctx, AST_MINIMUM, tree, NULL);
      if (tree != NULL) tree->min = 1U;
    } else if (reader_take(r, '{')) {
      uint32_t min = 0U, max = 0U;
      bool bounded = true;
      if (!reader_count(r, &min)) return NULL;
      max = min;
      if (reader_take(r, ',')) {
        if (reader_peek_digit(r)) {
          if (!reader_count(r, &max)) return NULL;
        } else {
          bounded = false;
        }
      }
      if (!reader_take(r, '}')) {
        reader_refuse(r);
        return NULL;
      }
      tree = ast_new(r->ctx, bounded ? AST_BOUNDED : AST_MINIMUM, tree, NULL);
      if (tree != NULL) {
        tree->min = min;
        tree->max = max;
      }
    } else {
      return tree;
    }
  }
  return NULL;
}

/* `shorthand`, after a backslash: `\d \D \w \W`. `*found` false: the escape is an escaped character. `\s` and `\S`
 * are refused (the shape check refuses them before this one). */
static ast_t *reader_shorthand(reader_t *r, bool *found) {
  *found = false;
  if (r->at >= r->count) return NULL;
  uint16_t unit = r->units[r->at];
  ast_t *tree;
  if (unit == 'd' || unit == 'D') {
    tree = ast_range(r->ctx, '0', '9');
  } else if (unit == 'w' || unit == 'W') {
    tree = ast_over(r->ctx, AST_UNION,
                    ast_over(r->ctx, AST_UNION, ast_range(r->ctx, '0', '9'), ast_range(r->ctx, 'a', 'z')),
                    ast_over(r->ctx, AST_UNION, ast_range(r->ctx, 'A', 'Z'), ast_literal(r->ctx, '_')));
  } else if (unit == 's' || unit == 'S') {
    *found = true;
    reader_refuse(r);
    return NULL;
  } else {
    return NULL;
  }
  *found = true;
  r->at++;
  if (unit == 'D' || unit == 'W') return ast_over(r->ctx, AST_COMPLEMENT, tree, NULL);
  return tree;
}

/* `escaped_char`: a character, after an optional backslash. */
static bool reader_escaped(reader_t *r, uint16_t *unit) {
  (void)reader_take(r, '\\');
  return reader_next(r, unit);
}

/* `class_member`: a shorthand, a character, or a range of characters. */
static ast_t *reader_class_member(reader_t *r) {
  uint16_t first = 0U, last = 0U;
  if (reader_take(r, '\\')) {
    bool found = false;
    ast_t *tree = reader_shorthand(r, &found);
    if (found) return tree;
  }
  if (!reader_escaped(r, &first)) return NULL;
  if (!reader_take(r, '-')) return reader_char(r, first);
  if (reader_peek_is(r, ']')) return ast_over(r->ctx, AST_UNION, reader_char(r, first), reader_char(r, '-'));
  if (!reader_escaped(r, &last)) return NULL;
  return r->ignore_case ? ast_case_range(r->ctx, first, last) : ast_range(r->ctx, first, last);
}

/* `class`, after `[`. */
static ast_t *reader_class(reader_t *r) {
  bool negate = reader_take(r, '^');
  ast_t *tree = reader_class_member(r);
  while (tree != NULL && r->at < r->count && r->units[r->at] != ']') {
    tree = ast_over(r->ctx, AST_UNION, tree, reader_class_member(r));
  }
  if (tree == NULL) return NULL;
  if (!reader_take(r, ']')) {
    reader_refuse(r);
    return NULL;
  }
  if (!negate) return tree;
  return ast_over(r->ctx, AST_INTERSECTION, ast_new(r->ctx, AST_ANY, NULL, NULL),
                  ast_over(r->ctx, AST_COMPLEMENT, tree, NULL));
}

/* `atom`. */
static ast_t *reader_atom(reader_t *r) {
  uint16_t unit = 0U;
  if (reader_take(r, '.')) return ast_new(r->ctx, AST_ANY, NULL, NULL);
  if (reader_take(r, '[')) return reader_class(r);
  if (reader_take(r, '\\')) {
    bool found = false;
    ast_t *tree = reader_shorthand(r, &found);
    if (found) return tree;
  } else if (reader_peek_is(r, '$') || reader_peek_is(r, '^')) {
    reader_refuse(r);
    return NULL;
  }
  if (!reader_next(r, &unit)) return NULL;
  return reader_char(r, unit);
}

static bool reader_open(reader_t *r) {
  frame_t *grown = (frame_t *)femu_ra_grow(r->ctx, r->parents, &r->parent_cap, r->parent_count + 1U, sizeof(*grown));
  if (grown == NULL) return false;
  r->parents = grown;
  r->parents[r->parent_count++] = r->frame;
  r->frame.concat_base = r->concat.len;
  r->frame.branch_base = r->branches.len;
  return true;
}

/* `expression`: the whole pattern. Groups are frames on a stack, so nesting costs no native stack. An alternative
 * starts with an atom whatever its first character is: `(|a)` is a group of `|a`. */
static ast_t *reader_expression(reader_t *r) {
  for (;;) {
    ast_t *tree;
    if (!femu_ra_work(r->ctx, 1U)) return NULL;
    if (reader_take(r, '(')) {
      if (!reader_take(r, ')')) {
        if (!reader_open(r)) return NULL;
        continue;
      }
      tree = ast_new(r->ctx, AST_STRING, NULL, NULL);
    } else {
      tree = reader_atom(r);
    }
    for (;;) {
      tree = reader_repeat(r, tree);
      if (tree == NULL || !frame_push(r, tree)) return NULL;
      if (reader_take(r, '|')) {
        if (!frame_branch(r)) return NULL;
        break;
      }
      if (r->at < r->count && r->units[r->at] != ')') break;
      /* The end of the pattern or `)`: the group, or the whole, is read. */
      tree = frame_finish(r);
      if (tree == NULL) return NULL;
      if (r->parent_count == 0U) return tree;
      if (!reader_take(r, ')')) {
        reader_refuse(r);
        return NULL;
      }
      r->frame = r->parents[--r->parent_count];
    }
  }
}

/* reader.rs `literal`: the tree of `units`, which already are the pattern as it is searched with (see
 * search_form). */
static ast_t *read_literal(femu_ra_ctx_t *ctx, const uint16_t *units, size_t count, bool ignore_case) {
  if (count == 0U) return ast_new(ctx, AST_STRING, NULL, NULL);
  reader_t r;
  memset(&r, 0, sizeof(r));
  r.ctx = ctx;
  r.units = units;
  r.count = count;
  r.ignore_case = ignore_case;
  ast_t *tree = reader_expression(&r);
  if (tree != NULL && r.at != r.count) {
    reader_refuse(&r);
    tree = NULL;
  }
  femu_ra_free(ctx, r.concat.v);
  femu_ra_free(ctx, r.branches.v);
  femu_ra_free(ctx, r.parents);
  return tree;
}

/* The pattern as it is searched with: without a leading `^` and a trailing `$`, and with `.*` where one of them was
 * missing (reader.rs `literal`: "RegexLiteral performs these textual anchor adjustments"). */
static uint16_t *search_form(femu_ra_ctx_t *ctx, const uint16_t *units, size_t count, size_t *out_count) {
  size_t from = 0U, to = count, n = 0U;
  bool open_start = !(count > 0U && units[0] == '^');
  if (!open_start) from = 1U;
  bool open_end = !(to > from && units[to - 1U] == '$');
  if (!open_end) to--;
  uint16_t *out = (uint16_t *)femu_ra_alloc(ctx, (to - from) + 4U, sizeof(*out));
  if (out == NULL) return NULL;
  if (open_start) {
    out[n++] = '.';
    out[n++] = '*';
  }
  for (size_t i = from; i < to; i++) out[n++] = units[i];
  if (open_end) {
    out[n++] = '.';
    out[n++] = '*';
  }
  *out_count = n;
  return out;
}

/* --- The driver (ast.rs `compile`) --- */

/* The value of a compiled node: one word (the reference's `Singleton`), or an automaton. Which of the two matters:
 * words concatenate to a word without a determinization, and so without a guard. */
typedef struct {
  bool singleton;
  uint16_t *word;
  size_t len;
  femu_ra_dfa_t *dfa;
} value_t;

typedef struct {
  const ast_t *node;
  /* 0: the node is still to be opened; otherwise one more than the number of its children's values. */
  size_t children;
} task_t;

typedef struct {
  femu_ra_ctx_t *ctx;
  task_t *tasks;
  size_t task_count;
  size_t task_cap;
  value_t *values;
  size_t value_count;
  size_t value_cap;
  const ast_t **leaves;
  size_t leaf_count;
  size_t leaf_cap;
  const ast_t **pending;
  size_t pending_count;
  size_t pending_cap;
  /* What the last node took: the trace of the reference's tests. */
  size_t steps;
  bool has_guard;
  uint64_t guard;
} compiler_t;

static void value_free(femu_ra_ctx_t *ctx, value_t *value) {
  femu_ra_free(ctx, value->word);
  femu_ra_dfa_free(ctx, value->dfa);
  value->word = NULL;
  value->dfa = NULL;
}

/* `expanded`: the automaton of a value, in place. */
static bool value_expand(femu_ra_ctx_t *ctx, value_t *value) {
  if (!value->singleton) return true;
  value->dfa = femu_ra_dfa_word(ctx, value->word, value->len);
  if (value->dfa == NULL) return false;
  femu_ra_free(ctx, value->word);
  value->word = NULL;
  value->len = 0U;
  value->singleton = false;
  return true;
}

static bool value_word(femu_ra_ctx_t *ctx, value_t *out, const uint16_t *units, size_t len) {
  out->word = (uint16_t *)femu_ra_alloc(ctx, len, sizeof(*out->word));
  if (out->word == NULL) return false;
  for (size_t i = 0U; i < len; i++) out->word[i] = units[i];
  out->len = len;
  out->singleton = true;
  return true;
}

static bool push_task(compiler_t *c, const ast_t *node, size_t children) {
  task_t *grown = (task_t *)femu_ra_grow(c->ctx, c->tasks, &c->task_cap, c->task_count + 1U, sizeof(*grown));
  if (grown == NULL) return false;
  c->tasks = grown;
  c->tasks[c->task_count].node = node;
  c->tasks[c->task_count].children = children;
  c->task_count++;
  return true;
}

static bool push_node(femu_ra_ctx_t *ctx, const ast_t ***list, size_t *count, size_t *cap, const ast_t *node) {
  const ast_t **grown = (const ast_t **)femu_ra_grow(ctx, *list, cap, *count + 1U, sizeof(*grown));
  if (grown == NULL) return false;
  *list = grown;
  (*list)[(*count)++] = node;
  return true;
}

/* ast.rs `leaves`: the operands of a chain of unions (or of concatenations), left to right. */
static bool collect_leaves(compiler_t *c, const ast_t *node) {
  ast_kind_t kind = node->kind;
  c->leaf_count = 0U;
  c->pending_count = 0U;
  if (!push_node(c->ctx, &c->pending, &c->pending_count, &c->pending_cap, node)) return false;
  while (c->pending_count > 0U) {
    const ast_t *next = c->pending[--c->pending_count];
    if (!femu_ra_work(c->ctx, 1U)) return false;
    if (next->kind == kind) {
      if (!push_node(c->ctx, &c->pending, &c->pending_count, &c->pending_cap, next->b) ||
          !push_node(c->ctx, &c->pending, &c->pending_count, &c->pending_cap, next->a)) {
        return false;
      }
    } else if (!push_node(c->ctx, &c->leaves, &c->leaf_count, &c->leaf_cap, next)) {
      return false;
    }
  }
  return true;
}

/* Opens a node: its own task again, to apply once its children's values are there, and the children above it. */
static bool open_node(compiler_t *c, const ast_t *node) {
  switch (node->kind) {
    case AST_UNION:
    case AST_CONCAT:
      if (!collect_leaves(c, node) || !push_task(c, node, c->leaf_count + 1U)) return false;
      for (size_t i = c->leaf_count; i > 0U; i--) {
        if (!push_task(c, c->leaves[i - 1U], 0U)) return false;
      }
      return true;
    case AST_INTERSECTION:
      return push_task(c, node, 3U) && push_task(c, node->b, 0U) && push_task(c, node->a, 0U);
    case AST_COMPLEMENT:
    case AST_OPTIONAL:
    case AST_STAR:
    case AST_MINIMUM:
    case AST_BOUNDED:
      return push_task(c, node, 2U) && push_task(c, node->a, 0U);
    case AST_EMPTY:
    case AST_ANY:
    case AST_LITERAL:
    case AST_STRING:
    case AST_RANGE:
      break;
  }
  return push_task(c, node, 1U);
}

/* regex_admission.rs `concat` of words: one word. */
static bool apply_word_concat(compiler_t *c, value_t *children, size_t count, value_t *out) {
  size_t total = 0U;
  for (size_t i = 0U; i < count; i++) total += children[i].len;
  out->word = (uint16_t *)femu_ra_alloc(c->ctx, total, sizeof(*out->word));
  if (out->word == NULL || !femu_ra_work(c->ctx, (uint64_t)total)) return false;
  for (size_t i = 0U; i < count; i++) {
    for (size_t j = 0U; j < children[i].len; j++) out->word[out->len++] = children[i].word[j];
  }
  out->singleton = true;
  return true;
}

/* `collection_union` and `concat`, `optional`, `star`: the children joined, then determinized under the guard. */
static bool apply_join(compiler_t *c, femu_ra_join_t how, value_t *children, size_t count, value_t *out) {
  bool ok = false;
  const femu_ra_dfa_t **items = (const femu_ra_dfa_t **)femu_ra_alloc(c->ctx, count, sizeof(*items));
  if (items == NULL) return false;
  size_t n = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (!value_expand(c->ctx, &children[i])) goto done;
    const femu_ra_dfa_t *dfa = children[i].dfa;
    if (how == FEMU_RA_JOIN_CONCAT && femu_ra_dfa_is_empty(dfa)) {
      /* Nothing concatenates with the empty language: the empty automaton, without a determinization. */
      out->dfa = femu_ra_dfa_empty(c->ctx);
      ok = out->dfa != NULL;
      goto done;
    }
    /* A union leaves out what reads nothing; a concatenation, past its first operand, what reads only the empty
       word. */
    if (how == FEMU_RA_JOIN_UNION && femu_ra_dfa_is_empty(dfa)) continue;
    if (how == FEMU_RA_JOIN_CONCAT && i > 0U && femu_ra_dfa_is_epsilon(dfa)) continue;
    items[n++] = dfa;
  }
  out->dfa = femu_ra_dfa_join(c->ctx, how, items, n, &c->guard);
  c->has_guard = out->dfa != NULL;
  ok = out->dfa != NULL;
done:
  femu_ra_free(c->ctx, items);
  return ok;
}

/* symbolic.rs `construct`: the shortcuts, which take no guard, then the guarded construction. */
static bool apply_bounded(compiler_t *c, const ast_t *node, value_t *child, value_t *out) {
  if (!value_expand(c->ctx, child)) return false;
  if (node->min > node->max) {
    out->dfa = femu_ra_dfa_empty(c->ctx);
  } else if (node->max == 0U) {
    return value_word(c->ctx, out, NULL, 0U);
  } else if (node->min == 1U && node->max == 1U) {
    out->dfa = child->dfa;
    child->dfa = NULL;
  } else if (node->min > 1U && node->min == node->max && femu_ra_dfa_is_empty(child->dfa)) {
    out->dfa = femu_ra_dfa_empty(c->ctx);
  } else {
    out->dfa = femu_ra_dfa_bounded(c->ctx, child->dfa, node->min, node->max, &c->guard);
    c->has_guard = out->dfa != NULL;
  }
  return out->dfa != NULL;
}

/* minimum.rs `construct`. */
static bool apply_minimum(compiler_t *c, const ast_t *node, value_t *child, value_t *out) {
  if (!value_expand(c->ctx, child)) return false;
  if (node->min > 0U && femu_ra_dfa_is_empty(child->dfa)) {
    out->dfa = femu_ra_dfa_empty(c->ctx);
  } else {
    out->dfa = femu_ra_dfa_minimum(c->ctx, child->dfa, node->min, &c->guard);
    c->has_guard = out->dfa != NULL;
  }
  return out->dfa != NULL;
}

/* The value of a node from the values of its children. */
static bool apply_node(compiler_t *c, const ast_t *node, value_t *children, size_t count, value_t *out) {
  femu_ra_ctx_t *ctx = c->ctx;
  c->has_guard = false;
  c->guard = 0U;
  switch (node->kind) {
    case AST_EMPTY:
      out->dfa = femu_ra_dfa_empty(ctx);
      return out->dfa != NULL;
    case AST_ANY:
      out->dfa = femu_ra_dfa_range(ctx, 0U, 65535U);
      return out->dfa != NULL;
    case AST_LITERAL:
      return value_word(ctx, out, &node->lo, 1U);
    case AST_STRING:
      return value_word(ctx, out, node->units, node->len);
    case AST_RANGE:
      /* regex_admission.rs `range`: nothing, one unit (a word), or an automaton. */
      if (node->lo == node->hi) return value_word(ctx, out, &node->lo, 1U);
      out->dfa = node->lo > node->hi ? femu_ra_dfa_empty(ctx) : femu_ra_dfa_range(ctx, node->lo, node->hi);
      return out->dfa != NULL;
    case AST_UNION:
      return apply_join(c, FEMU_RA_JOIN_UNION, children, count, out);
    case AST_CONCAT: {
      bool words = true;
      for (size_t i = 0U; i < count; i++) words = words && children[i].singleton;
      if (words) return apply_word_concat(c, children, count, out);
      return apply_join(c, FEMU_RA_JOIN_CONCAT, children, count, out);
    }
    case AST_INTERSECTION:
      if (!value_expand(ctx, &children[0]) || !value_expand(ctx, &children[1])) return false;
      out->dfa = femu_ra_dfa_intersection(ctx, children[0].dfa, children[1].dfa);
      return out->dfa != NULL;
    case AST_COMPLEMENT:
      if (!value_expand(ctx, &children[0])) return false;
      out->dfa = femu_ra_dfa_complement(ctx, children[0].dfa);
      return out->dfa != NULL;
    case AST_OPTIONAL:
      return apply_join(c, FEMU_RA_JOIN_OPTIONAL, children, 1U, out);
    case AST_STAR:
      return apply_join(c, FEMU_RA_JOIN_STAR, children, 1U, out);
    case AST_MINIMUM:
      return apply_minimum(c, node, &children[0], out);
    case AST_BOUNDED:
      break;
  }
  return apply_bounded(c, node, &children[0], out);
}

/* ast.rs `compile`: every node's value from its children's, children first, on a stack of tasks. The value of the
 * whole tree is left in `out`; false with the failure recorded. */
static bool compile_tree(compiler_t *c, const ast_t *root, value_t *out) {
  if (!push_task(c, root, 0U)) return false;
  while (c->task_count > 0U) {
    task_t task = c->tasks[--c->task_count];
    if (!femu_ra_work(c->ctx, 1U)) return false;
    if (task.children == 0U) {
      if (!open_node(c, task.node)) return false;
      continue;
    }
    size_t count = task.children - 1U;
    value_t *grown =
        (value_t *)femu_ra_grow(c->ctx, c->values, &c->value_cap, c->value_count + 1U, sizeof(*grown));
    if (grown == NULL) return false;
    c->values = grown;
    value_t value;
    memset(&value, 0, sizeof(value));
    value_t *children = c->values + (c->value_count - count);
    bool ok = apply_node(c, task.node, children, count, &value);
    for (size_t i = 0U; i < count; i++) value_free(c->ctx, &children[i]);
    c->value_count -= count;
    if (!ok) {
      value_free(c->ctx, &value);
      return false;
    }
    c->values[c->value_count++] = value;
    c->steps++;
  }
  *out = c->values[0];
  c->value_count = 0U;
  return true;
}

/* --- The check --- */

const char *femu_rtdb_regex_admission_message(femu_rtdb_regex_admission_kind_t kind) {
  switch (kind) {
    case FEMU_RTDB_REGEX_ADMITTED: return NULL;
    case FEMU_RTDB_REGEX_REFUSED_RESOURCE: return "Illegal regular expression, could not determinize efficiently";
    case FEMU_RTDB_REGEX_REFUSED_CASE_RANGE:
      return "Could not check regular expression: case-insensitive range ends at U+FFFF";
    case FEMU_RTDB_REGEX_REFUSED_GRAMMAR:
      return "Could not check regular expression: admission grammar disagrees with the literal parser";
    case FEMU_RTDB_REGEX_REFUSED_LIMIT: return "Could not check regular expression: work limit exceeded";
    case FEMU_RTDB_REGEX_REFUSED_ENCODING: return "Could not check regular expression: pattern is not UTF-8";
    case FEMU_RTDB_REGEX_UNCHECKED_OOM: break;
  }
  return "Could not check regular expression: allocation failed";
}

static femu_rtdb_regex_admission_kind_t kind_of(femu_ra_fail_t fail) {
  switch (fail) {
    case FEMU_RA_FAIL_NONE: return FEMU_RTDB_REGEX_ADMITTED;
    case FEMU_RA_FAIL_LIMIT: return FEMU_RTDB_REGEX_REFUSED_LIMIT;
    case FEMU_RA_FAIL_RESOURCE: return FEMU_RTDB_REGEX_REFUSED_RESOURCE;
    case FEMU_RA_FAIL_CASE_RANGE: return FEMU_RTDB_REGEX_REFUSED_CASE_RANGE;
    case FEMU_RA_FAIL_GRAMMAR: return FEMU_RTDB_REGEX_REFUSED_GRAMMAR;
    case FEMU_RA_FAIL_ENCODING: return FEMU_RTDB_REGEX_REFUSED_ENCODING;
    case FEMU_RA_FAIL_OOM: break;
  }
  return FEMU_RTDB_REGEX_UNCHECKED_OOM;
}

/* The most bytes a check may be allowed: state and edge numbers are 32 bits wide, and nothing a check within this
 * bound can hold comes near them. */
#define RA_MAX_BYTES_CEILING ((size_t)1U << 30)

static void ctx_init(femu_ra_ctx_t *ctx, const femu_rtdb_regex_admission_limits_t *limits) {
  memset(ctx, 0, sizeof(*ctx));
  ctx->max_work = limits != NULL ? limits->max_work : FEMU_RTDB_REGEX_DEFAULT_MAX_WORK;
  ctx->max_bytes = limits != NULL ? limits->max_bytes : FEMU_RTDB_REGEX_DEFAULT_MAX_BYTES;
  if (ctx->max_bytes > RA_MAX_BYTES_CEILING) ctx->max_bytes = RA_MAX_BYTES_CEILING;
}

/* Writes the answer, frees everything, and returns the error. */
static femu_rtdb_err_t ctx_finish(femu_ra_ctx_t *ctx, femu_rtdb_regex_admission_t *out) {
  ctx_release(ctx);
  out->kind = kind_of(ctx->fail);
  out->message = femu_rtdb_regex_admission_message(out->kind);
  out->work = ctx->work;
  out->peak_bytes = ctx->peak;
  return ctx->fail == FEMU_RA_FAIL_OOM ? FEMU_RTDB_ERR_OOM : FEMU_RTDB_OK;
}

/* What a run keeps for the test hooks. */
typedef struct {
  ast_t *tree;
  value_t value;
  compiler_t compiler;
} run_t;

/* regex_admission.rs `check`: reads the literal and compiles its tree. The failure, if any, is in the context. */
static void run_units(femu_ra_ctx_t *ctx, const uint16_t *units, size_t count, bool ignore_case, run_t *run) {
  memset(run, 0, sizeof(*run));
  run->compiler.ctx = ctx;
  size_t n = 0U;
  if (!femu_ra_work(ctx, (uint64_t)count + 1U)) return;
  uint16_t *search = search_form(ctx, units, count, &n);
  if (search == NULL) return;
  run->tree = read_literal(ctx, search, n, ignore_case);
  if (run->tree == NULL) return;
  (void)compile_tree(&run->compiler, run->tree, &run->value);
}

/* The units of UTF-8 text, or NULL with the failure recorded. Only well-formed UTF-8 (RFC 3629) is read: no
 * overlong forms, no surrogates, nothing above U+10FFFF. */
static uint16_t *decode_utf8(femu_ra_ctx_t *ctx, const uint8_t *text, size_t len, size_t *out_count) {
  uint16_t *units = (uint16_t *)femu_ra_alloc(ctx, len, sizeof(*units));
  if (units == NULL) return NULL;
  size_t n = 0U, i = 0U;
  while (i < len) {
    uint8_t lead = text[i];
    uint32_t code;
    size_t more;
    uint32_t least;
    if (lead < 0x80U) {
      units[n++] = lead;
      i++;
      continue;
    } else if (lead >= 0xC2U && lead <= 0xDFU) {
      code = lead & 0x1FU;
      more = 1U;
      least = 0x80U;
    } else if (lead >= 0xE0U && lead <= 0xEFU) {
      code = lead & 0x0FU;
      more = 2U;
      least = 0x800U;
    } else if (lead >= 0xF0U && lead <= 0xF4U) {
      code = lead & 0x07U;
      more = 3U;
      least = 0x10000U;
    } else {
      goto bad;
    }
    if (len - i <= more) goto bad;
    for (size_t k = 1U; k <= more; k++) {
      uint8_t next = text[i + k];
      if ((next & 0xC0U) != 0x80U) goto bad;
      code = (code << 6) | (next & 0x3FU);
    }
    if (code < least || code > 0x10FFFFU || (code >= 0xD800U && code <= 0xDFFFU)) goto bad;
    i += more + 1U;
    if (code < 0x10000U) {
      units[n++] = (uint16_t)code;
    } else {
      code -= 0x10000U;
      units[n++] = (uint16_t)(0xD800U + (code >> 10));
      units[n++] = (uint16_t)(0xDC00U + (code & 0x3FFU));
    }
  }
  *out_count = n;
  return units;
bad:
  femu_ra_fail(ctx, FEMU_RA_FAIL_ENCODING);
  return NULL;
}

femu_rtdb_err_t femu_rtdb_regex_admission_check_units(const uint16_t *units, size_t count, bool case_insensitive,
                                                      const femu_rtdb_regex_admission_limits_t *limits,
                                                      femu_rtdb_regex_admission_t *out) {
  femu_ra_ctx_t ctx;
  run_t run;
  ctx_init(&ctx, limits);
  run_units(&ctx, units, count, case_insensitive, &run);
  return ctx_finish(&ctx, out);
}

femu_rtdb_err_t femu_rtdb_regex_admission_check(const uint8_t *pattern, size_t len, bool case_insensitive,
                                                const femu_rtdb_regex_admission_limits_t *limits,
                                                femu_rtdb_regex_admission_t *out) {
  femu_ra_ctx_t ctx;
  run_t run;
  size_t count = 0U;
  ctx_init(&ctx, limits);
  uint16_t *units = decode_utf8(&ctx, pattern, len, &count);
  if (units != NULL) run_units(&ctx, units, count, case_insensitive, &run);
  return ctx_finish(&ctx, out);
}

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* --- Test hooks: what a check built, as the reference's tests print it --- */

typedef struct {
  char *v;
  size_t len;
  size_t cap;
  bool failed;
} text_t;

static void text_put(text_t *t, const char *s) {
  size_t n = strlen(s);
  if (t->failed) return;
  if (t->len + n + 1U > t->cap) {
    size_t cap = (t->len + n + 1U) * 2U;
    char *grown = (char *)realloc(t->v, cap);
    if (grown == NULL) {
      t->failed = true;
      return;
    }
    t->v = grown;
    t->cap = cap;
  }
  memcpy(t->v + t->len, s, n + 1U);
  t->len += n;
}

static void text_num(text_t *t, uint64_t value) {
  char digits[24];
  size_t at = sizeof(digits);
  digits[--at] = '\0';
  do {
    digits[--at] = (char)('0' + value % 10U);
    value /= 10U;
  } while (value != 0U);
  text_put(t, digits + at);
}

/* The text, or NULL when it could not be built. */
static char *text_take(text_t *t) {
  text_put(t, "");
  if (t->failed) {
    free(t->v);
    return NULL;
  }
  return t->v;
}

/* ast.rs `encode`. Recursive: for the shallow trees of tests only. */
static void encode_ast(text_t *t, const ast_t *node) {
  static const char *const open[] = {"E", "A", "L(", "S(", "R(", "U(", "C(", "I(", "N(", "O(", "T(", "M(", "B("};
  text_put(t, open[node->kind]);
  switch (node->kind) {
    case AST_EMPTY:
    case AST_ANY:
      return;
    case AST_LITERAL:
      text_num(t, node->lo);
      break;
    case AST_STRING:
      for (size_t i = 0U; i < node->len; i++) {
        if (i > 0U) text_put(t, ",");
        text_num(t, node->units[i]);
      }
      break;
    case AST_RANGE:
      text_num(t, node->lo);
      text_put(t, ",");
      text_num(t, node->hi);
      break;
    case AST_UNION:
    case AST_CONCAT:
    case AST_INTERSECTION:
      encode_ast(t, node->a);
      text_put(t, ",");
      encode_ast(t, node->b);
      break;
    case AST_BOUNDED:
    case AST_MINIMUM:
      text_num(t, node->min);
      text_put(t, ",");
      if (node->kind == AST_BOUNDED) {
        text_num(t, node->max);
        text_put(t, ",");
      }
      encode_ast(t, node->a);
      break;
    case AST_COMPLEMENT:
    case AST_OPTIONAL:
    case AST_STAR:
      encode_ast(t, node->a);
      break;
  }
  text_put(t, ")");
}

/* regex_admission.rs `normal`: the states numbered as a breadth-first walk over the sorted edges meets them. */
static void encode_value(text_t *t, const value_t *value) {
  static const char hex[] = "0123456789abcdef";
  if (value->singleton) {
    text_put(t, "S:");
    for (size_t i = 0U; i < value->len; i++) {
      char unit[6];
      unit[0] = hex[value->word[i] >> 12];
      unit[1] = hex[(value->word[i] >> 8) & 15U];
      unit[2] = hex[(value->word[i] >> 4) & 15U];
      unit[3] = hex[value->word[i] & 15U];
      unit[4] = '\0';
      if (i > 0U) text_put(t, ",");
      text_put(t, unit);
    }
    return;
  }
  const femu_ra_dfa_t *dfa = value->dfa;
  uint32_t *ids = (uint32_t *)calloc(dfa->n, sizeof(*ids));
  uint32_t *queue = (uint32_t *)calloc(dfa->n, sizeof(*queue));
  if (ids == NULL || queue == NULL) {
    t->failed = true;
    free(ids);
    free(queue);
    return;
  }
  uint32_t count = 0U;
  queue[count++] = dfa->initial;
  ids[dfa->initial] = 1U;
  text_put(t, "G:");
  for (uint32_t at = 0U; at < count; at++) {
    uint32_t q = queue[at];
    text_num(t, at);
    text_put(t, dfa->accept[q] != 0U ? "+[" : "-[");
    for (size_t e = dfa->row[q]; e < dfa->row[q + 1U]; e++) {
      const femu_ra_edge_t *edge = &dfa->edges[e];
      if (ids[edge->to] == 0U) {
        queue[count++] = edge->to;
        ids[edge->to] = count;
      }
      text_num(t, edge->lo);
      text_put(t, "-");
      text_num(t, edge->hi);
      text_put(t, ":");
      text_num(t, ids[edge->to] - 1U);
      text_put(t, ",");
    }
    text_put(t, "]");
  }
  free(ids);
  free(queue);
}

femu_rtdb_err_t femu_rtdb_regex_admission_debug(const uint8_t *pattern, size_t len, bool case_insensitive,
                                                const femu_rtdb_regex_admission_limits_t *limits, bool want_tree,
                                                femu_rtdb_regex_admission_debug_t *out) {
  femu_ra_ctx_t ctx;
  run_t run;
  size_t count = 0U;
  text_t tree = {NULL, 0U, 0U, false}, normal = {NULL, 0U, 0U, false};
  memset(out, 0, sizeof(*out));
  memset(&run, 0, sizeof(run));
  ctx_init(&ctx, limits);
  uint16_t *units = decode_utf8(&ctx, pattern, len, &count);
  if (units != NULL) run_units(&ctx, units, count, case_insensitive, &run);
  if (want_tree && run.tree != NULL && ctx.fail != FEMU_RA_FAIL_OOM) {
    encode_ast(&tree, run.tree);
    out->tree = text_take(&tree);
    if (out->tree == NULL) femu_ra_fail(&ctx, FEMU_RA_FAIL_OOM);
  }
  if (ctx.fail == FEMU_RA_FAIL_NONE) {
    encode_value(&normal, &run.value);
    out->normal = text_take(&normal);
    if (out->normal == NULL) {
      femu_ra_fail(&ctx, FEMU_RA_FAIL_OOM);
      free(out->tree);
      out->tree = NULL;
    }
  }
  out->steps = run.compiler.steps;
  out->has_guard = run.compiler.has_guard;
  out->guard = run.compiler.guard;
  return ctx_finish(&ctx, &out->outcome);
}

void femu_rtdb_regex_admission_debug_free(femu_rtdb_regex_admission_debug_t *debug) {
  free(debug->tree);
  free(debug->normal);
  debug->tree = NULL;
  debug->normal = NULL;
}

static char *debug_encode(femu_ra_ctx_t *ctx, const ast_t *tree) {
  text_t text = {NULL, 0U, 0U, false};
  char *out = NULL;
  if (tree != NULL) {
    encode_ast(&text, tree);
    out = text_take(&text);
  }
  ctx_release(ctx);
  return out;
}

char *femu_rtdb_regex_admission_debug_case_char(uint16_t unit) {
  femu_ra_ctx_t ctx;
  ctx_init(&ctx, NULL);
  return debug_encode(&ctx, ast_case_char(&ctx, unit));
}

char *femu_rtdb_regex_admission_debug_case_range(uint16_t lo, uint16_t hi) {
  femu_ra_ctx_t ctx;
  ctx_init(&ctx, NULL);
  return debug_encode(&ctx, ast_case_range(&ctx, lo, hi));
}
#endif

#endif /* C2PULSE */
