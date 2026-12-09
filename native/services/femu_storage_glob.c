/* The `matchGlob` pattern of a Cloud Storage JSON API listing (reference `crates/fireemu-core-storage/src/glob.rs`):
 * production's refusals (`validate`), the compiler (`scan`, `Members`, `compile`) and the matcher that runs every
 * state of the program side by side (`Matcher`, `Threads`). */

#include "femu_storage_glob.h"

#include <stdio.h>
#include <string.h>

typedef enum { SG_LITERAL, SG_ONE, SG_CLASS, SG_ANY_CHAR, SG_SPLIT, SG_JUMP, SG_MATCH } sg_op_t;

struct femu_st_glob_inst {
  sg_op_t op;
  bool negated;
  uint32_t a; /* The literal, the first split target, the jump target, or the class's first range */
  uint32_t b; /* The second split target, or the class's range count */
};

typedef enum { SG_RAW_LITERAL, SG_RAW_SEGMENT, SG_RAW_ANY, SG_RAW_ONE, SG_RAW_CLASS, SG_RAW_OPEN, SG_RAW_CLOSE,
               SG_RAW_COMMA } sg_raw_kind_t;

typedef struct {
  sg_raw_kind_t kind;
  uint32_t ch;           /* SG_RAW_LITERAL */
  bool negated;          /* SG_RAW_CLASS */
  size_t range_at, range_count;
} sg_raw_t;

#define SG_NONE SIZE_MAX

/* The character of `s` at `*at` (U+FFFD for a byte outside well-formed UTF-8), `*at` moved past it. */
static uint32_t sg_next_char(femu_slice_t s, size_t *at) {
  size_t step = femu_utf8_step(s.ptr, s.len, *at);
  uint8_t b0 = s.ptr[*at];
  if (step == 0U) {
    *at += 1U;
    return 0xFFFDU;
  }
  uint32_t cp = step == 1U ? b0 : step == 2U ? (uint32_t)(b0 & 0x1FU) : step == 3U ? (uint32_t)(b0 & 0x0FU)
                                                                                   : (uint32_t)(b0 & 0x07U);
  for (size_t k = 1U; k < step; k++) cp = (cp << 6) | (uint32_t)(s.ptr[*at + k] & 0x3FU);
  *at += step;
  return cp;
}

/* The characters of `s` into `out` (room for `s.len`); returns how many. */
static size_t sg_decode(femu_slice_t s, uint32_t *out) {
  size_t n = 0U;
  for (size_t at = 0U; at < s.len;) out[n++] = sg_next_char(s, &at);
  return n;
}

static uint32_t *sg_chars(femu_slice_t s, femu_arena_t *arena, size_t *count) {
  uint32_t *out = (uint32_t *)femu_arena_alloc(arena, (s.len + 1U) * sizeof(uint32_t));
  if (out == NULL) return NULL;
  *count = sg_decode(s, out);
  return out;
}

/* `read_member`: the range a set member starting at `at` stands for and the index after it (`SG_NONE`: cut off). */
static size_t sg_read_member(const uint32_t *chars, size_t len, size_t at, uint32_t *low, uint32_t *high) {
  if (at >= len) return SG_NONE;
  uint32_t lo = chars[at];
  if (lo == '\\') {
    if (at + 1U >= len) return SG_NONE;
    lo = chars[at + 1U];
    at += 2U;
  } else {
    at += 1U;
  }
  uint32_t hi = lo;
  if (at + 1U < len && chars[at] == '-' && chars[at + 1U] != ']') {
    hi = chars[at + 1U];
    at += 2U;
    if (hi == '\\') {
      if (at >= len) return SG_NONE;
      hi = chars[at];
      at += 1U;
    }
  }
  *low = lo;
  *high = hi;
  return at;
}

/* `Members`: where each member leads and where the set a member starts in closes, for the whole pattern at once. */
typedef struct {
  size_t *next;  /* NULL when the pattern has no `[` */
  size_t *close;
} sg_members_t;

static bool sg_members(const uint32_t *chars, size_t len, femu_arena_t *arena, sg_members_t *m) {
  m->next = NULL;
  m->close = NULL;
  bool any = false;
  for (size_t i = 0U; i < len; i++) any = any || chars[i] == '[';
  if (!any) return true;
  m->next = (size_t *)femu_arena_alloc(arena, len * sizeof(size_t));
  m->close = (size_t *)femu_arena_alloc(arena, len * sizeof(size_t));
  if (m->next == NULL || m->close == NULL) return false;
  for (size_t at = 0U; at < len; at++) {
    uint32_t lo, hi;
    m->next[at] = sg_read_member(chars, len, at, &lo, &hi);
  }
  for (size_t k = len; k > 0U; k--) {
    size_t at = k - 1U;
    if (chars[at] == ']') {
      m->close[at] = at + 1U;
    } else {
      size_t after = m->next[at];
      m->close[at] = after != SG_NONE && after < len ? m->close[after] : SG_NONE;
    }
  }
  return true;
}

/* `Members::class`: the set opening at `start` (its ranges appended to `ranges` when not NULL) and the index after its
 * `]`, or `SG_NONE` when it never closes. */
static size_t sg_class(const uint32_t *chars, size_t len, const sg_members_t *m, size_t start, bool *negated,
                       uint32_t (*ranges)[2], size_t *range_count) {
  if (m->next == NULL) return SG_NONE;
  size_t at = start + 1U;
  *negated = at < len && (chars[at] == '!' || chars[at] == '^');
  if (*negated) at++;
  if (at >= len || m->next[at] == SG_NONE) return SG_NONE;
  size_t after_first = m->next[at];
  if (after_first >= len || m->close[after_first] == SG_NONE) return SG_NONE;
  size_t end = m->close[after_first];
  size_t member = at, n = 0U;
  bool first = true;
  for (size_t pass = 0U; pass <= len && member < len; pass++) {
    if (chars[member] == ']' && !first) {
      *range_count = n;
      return end;
    }
    first = false;
    uint32_t lo, hi;
    size_t after = sg_read_member(chars, len, member, &lo, &hi);
    if (after == SG_NONE) return SG_NONE;
    if (ranges != NULL) {
      ranges[n][0] = lo;
      ranges[n][1] = hi;
    }
    n++;
    member = after;
  }
  return SG_NONE;
}

bool femu_st_glob_refusal(femu_slice_t pattern, char *msg, size_t cap) {
  if (cap > 0U) msg[0] = '\0';
  if (pattern.len > FEMU_ST_GLOB_MAX_PATTERN_BYTES) {
    (void)snprintf(msg, cap,
                   "Maximum length of the glob pattern is %u bytes in UTF-8 encoding, but glob was %zu bytes long.",
                   FEMU_ST_GLOB_MAX_PATTERN_BYTES, pattern.len);
    return true;
  }
  /* A pattern of at most 1024 bytes: its working arrays fit on the stack. */
  uint32_t chars[FEMU_ST_GLOB_MAX_PATTERN_BYTES + 1U];
  size_t next[FEMU_ST_GLOB_MAX_PATTERN_BYTES + 1U], close[FEMU_ST_GLOB_MAX_PATTERN_BYTES + 1U];
  size_t len = sg_decode(pattern, chars);
  sg_members_t m = {NULL, NULL};
  bool any = false;
  for (size_t i = 0U; i < len; i++) any = any || chars[i] == '[';
  if (any) {
    m.next = next;
    m.close = close;
    for (size_t at = 0U; at < len; at++) {
      uint32_t lo, hi;
      next[at] = sg_read_member(chars, len, at, &lo, &hi);
    }
    for (size_t k = len; k > 0U; k--) {
      size_t at = k - 1U;
      close[at] = chars[at] == ']' ? at + 1U : (next[at] != SG_NONE && next[at] < len ? close[next[at]] : SG_NONE);
    }
  }
  size_t open_first = SG_NONE, depth = 0U;
  size_t open_at[FEMU_ST_GLOB_MAX_PATTERN_BYTES + 1U];
  size_t at = 0U;
  for (size_t pass = 0U; pass <= len && at < len; pass++) {
    uint32_t c = chars[at];
    if (c == '\\') {
      at += 2U;
    } else if (c == '[') {
      bool negated;
      size_t count;
      size_t after = sg_class(chars, len, &m, at, &negated, NULL, &count);
      if (after == SG_NONE) {
        (void)snprintf(msg, cap,
                       "Glob pattern character class has no closing ']' for opening '[' at index %zu. Either add a "
                       "closing ']' or use '\\[' to match a literal '['.",
                       at);
        return true;
      }
      at = after;
    } else if (c == '{') {
      open_at[depth++] = at;
      at++;
    } else if (c == '}') {
      if (depth > 0U) depth--;
      at++;
    } else {
      at++;
    }
  }
  if (depth > 0U) open_first = open_at[0];
  if (open_first != SG_NONE) {
    (void)snprintf(msg, cap,
                   "Glob pattern brace expansion opening '{' at index %zu has no closing '}'. Use '\\{' to match a "
                   "literal '{'.",
                   open_first);
    return true;
  }
  return false;
}

/* `scan`: the elements of the pattern, braces as they stand. */
static sg_raw_t *sg_scan(const uint32_t *chars, size_t len, const sg_members_t *m, femu_arena_t *arena,
                         uint32_t (*ranges)[2], size_t *range_total, size_t *count) {
  sg_raw_t *raw = (sg_raw_t *)femu_arena_alloc(arena, (len + 1U) * sizeof(sg_raw_t));
  size_t n = 0U, at = 0U;
  if (raw == NULL) return NULL;
  for (size_t pass = 0U; pass <= len && at < len; pass++) {
    uint32_t c = chars[at];
    sg_raw_t *r = &raw[n++];
    memset(r, 0, sizeof(*r));
    if (c == '\\') {
      r->kind = SG_RAW_LITERAL;
      if (at + 1U < len) {
        r->ch = chars[at + 1U];
        at += 2U;
      } else {
        r->ch = '\\';
        at += 1U;
      }
    } else if (c == '*') {
      if (at + 1U < len && chars[at + 1U] == '*') {
        r->kind = SG_RAW_ANY;
        at += 2U;
        while (at < len && chars[at] == '*') at++;
      } else {
        r->kind = SG_RAW_SEGMENT;
        at++;
      }
    } else if (c == '?') {
      r->kind = SG_RAW_ONE;
      at++;
    } else if (c == '[') {
      bool negated = false;
      size_t rc = 0U;
      size_t after = sg_class(chars, len, m, at, &negated, ranges + *range_total, &rc);
      if (after != SG_NONE) {
        r->kind = SG_RAW_CLASS;
        r->negated = negated;
        r->range_at = *range_total;
        r->range_count = rc;
        *range_total += rc;
        at = after;
      } else {
        r->kind = SG_RAW_LITERAL;
        r->ch = '[';
        at++;
      }
    } else if (c == '{') {
      r->kind = SG_RAW_OPEN;
      at++;
    } else if (c == '}') {
      r->kind = SG_RAW_CLOSE;
      at++;
    } else if (c == ',') {
      r->kind = SG_RAW_COMMA;
      at++;
    } else {
      r->kind = SG_RAW_LITERAL;
      r->ch = c;
      at++;
    }
  }
  *count = n;
  return raw;
}

static void sg_emit(femu_st_glob_inst_t *p, size_t *n, sg_op_t op, uint32_t a, uint32_t b, bool negated) {
  p[*n].op = op;
  p[*n].a = a;
  p[*n].b = b;
  p[*n].negated = negated;
  (*n)++;
}

bool femu_st_glob_compile(femu_slice_t pattern, femu_arena_t *arena, femu_st_glob_t *out) {
  memset(out, 0, sizeof(*out));
  size_t len = 0U, raw_count = 0U, range_total = 0U;
  uint32_t *chars = sg_chars(pattern, arena, &len);
  if (chars == NULL) return false;
  sg_members_t m;
  if (!sg_members(chars, len, arena, &m)) return false;
  /* One range per character is the most a pattern's sets can hold; one more for the `/` of `*`. */
  uint32_t(*ranges)[2] = (uint32_t(*)[2])femu_arena_alloc(arena, (len + 2U) * sizeof(uint32_t[2]));
  if (ranges == NULL) return false;
  sg_raw_t *raw = sg_scan(chars, len, &m, arena, ranges, &range_total, &raw_count);
  if (raw == NULL) return false;
  ranges[range_total][0] = '/';
  ranges[range_total][1] = '/';
  uint32_t slash_range = (uint32_t)range_total;
  /* Pair the braces: a `}` closes the nearest unpaired `{` before it. */
  bool *paired = (bool *)femu_arena_alloc(arena, raw_count + 1U);
  size_t *open = (size_t *)femu_arena_alloc(arena, (raw_count + 1U) * sizeof(size_t));
  if (paired == NULL || open == NULL) return false;
  memset(paired, 0, raw_count + 1U);
  size_t open_n = 0U;
  for (size_t i = 0U; i < raw_count; i++) {
    if (raw[i].kind == SG_RAW_OPEN) open[open_n++] = i;
    if (raw[i].kind == SG_RAW_CLOSE && open_n > 0U) {
      paired[open[--open_n]] = true;
      paired[i] = true;
    }
  }
  /* At most five instructions per element (a double star before a slash), plus the match. */
  femu_st_glob_inst_t *p = (femu_st_glob_inst_t *)femu_arena_alloc(arena, (raw_count * 5U + 1U) * sizeof(*p));
  /* An open group: its split and the jumps leaving its finished alternatives (one per comma, in `exits`). */
  size_t *group_split = (size_t *)femu_arena_alloc(arena, (raw_count + 1U) * sizeof(size_t));
  size_t *group_exit_base = (size_t *)femu_arena_alloc(arena, (raw_count + 1U) * sizeof(size_t));
  size_t *exits = (size_t *)femu_arena_alloc(arena, (raw_count + 1U) * sizeof(size_t));
  if (p == NULL || group_split == NULL || group_exit_base == NULL || exits == NULL) return false;
  size_t n = 0U, groups = 0U, exit_n = 0U;
  bool slash_taken = false;
  for (size_t i = 0U; i < raw_count; i++) {
    if (slash_taken) {
      slash_taken = false;
      continue;
    }
    const sg_raw_t *r = &raw[i];
    uint32_t start = (uint32_t)n;
    switch (r->kind) {
      case SG_RAW_LITERAL:
        sg_emit(p, &n, SG_LITERAL, r->ch, 0U, false);
        break;
      case SG_RAW_ANY:
        if (i + 1U < raw_count && raw[i + 1U].kind == SG_RAW_LITERAL && raw[i + 1U].ch == '/') {
          /* `**` then `/`: any directories, or none. */
          sg_emit(p, &n, SG_SPLIT, start + 1U, start + 5U, false);
          sg_emit(p, &n, SG_SPLIT, start + 2U, start + 4U, false);
          sg_emit(p, &n, SG_ANY_CHAR, 0U, 0U, false);
          sg_emit(p, &n, SG_JUMP, start + 1U, 0U, false);
          sg_emit(p, &n, SG_LITERAL, '/', 0U, false);
          slash_taken = true;
          break;
        }
        sg_emit(p, &n, SG_SPLIT, start + 1U, start + 3U, false);
        sg_emit(p, &n, SG_ANY_CHAR, 0U, 0U, false);
        sg_emit(p, &n, SG_JUMP, start, 0U, false);
        break;
      case SG_RAW_SEGMENT:
        sg_emit(p, &n, SG_SPLIT, start + 1U, start + 3U, false);
        sg_emit(p, &n, SG_CLASS, slash_range, 1U, true);
        sg_emit(p, &n, SG_JUMP, start, 0U, false);
        break;
      case SG_RAW_ONE:
        sg_emit(p, &n, SG_ONE, 0U, 0U, false);
        break;
      case SG_RAW_CLASS:
        sg_emit(p, &n, SG_CLASS, (uint32_t)r->range_at, (uint32_t)r->range_count, r->negated);
        break;
      case SG_RAW_OPEN:
        if (paired[i]) {
          /* Replaced by a split when the pair has a second alternative. */
          group_split[groups] = n;
          group_exit_base[groups] = exit_n;
          groups++;
          sg_emit(p, &n, SG_JUMP, start + 1U, 0U, false);
        } else {
          sg_emit(p, &n, SG_LITERAL, '{', 0U, false);
        }
        break;
      case SG_RAW_COMMA:
        if (groups > 0U) {
          size_t g = groups - 1U;
          exits[exit_n++] = n;
          sg_emit(p, &n, SG_JUMP, start, 0U, false);
          uint32_t next_split = (uint32_t)n;
          p[group_split[g]].op = SG_SPLIT;
          p[group_split[g]].a = (uint32_t)group_split[g] + 1U;
          p[group_split[g]].b = next_split;
          sg_emit(p, &n, SG_JUMP, next_split + 1U, 0U, false);
          group_split[g] = next_split;
        } else {
          sg_emit(p, &n, SG_LITERAL, ',', 0U, false);
        }
        break;
      case SG_RAW_CLOSE:
        if (paired[i]) {
          groups--;
          for (size_t e = group_exit_base[groups]; e < exit_n; e++) p[exits[e]].a = (uint32_t)n;
          exit_n = group_exit_base[groups];
        } else {
          sg_emit(p, &n, SG_LITERAL, '}', 0U, false);
        }
        break;
    }
  }
  sg_emit(p, &n, SG_MATCH, 0U, 0U, false);
  out->program = p;
  out->len = n;
  out->ranges = ranges;
  out->current = (uint32_t *)femu_arena_alloc(arena, n * sizeof(uint32_t));
  out->next = (uint32_t *)femu_arena_alloc(arena, n * sizeof(uint32_t));
  out->seen = (uint32_t *)femu_arena_alloc(arena, n * sizeof(uint32_t));
  out->pending = (uint32_t *)femu_arena_alloc(arena, (2U * n + 1U) * sizeof(uint32_t));
  if (out->current == NULL || out->next == NULL || out->seen == NULL || out->pending == NULL) return false;
  memset(out->seen, 0, n * sizeof(uint32_t));
  out->generation = 0U;
  return true;
}

/* `Threads::clear`: a new generation of marks (all marks cleared when the counter wraps). */
static void sg_clear(femu_st_glob_t *g) {
  if (g->generation == UINT32_MAX) {
    memset(g->seen, 0, g->len * sizeof(uint32_t));
    g->generation = 0U;
  }
  g->generation++;
}

/* `Threads::add`: `pc` and every instruction reachable from it without consuming a character, each once. */
static void sg_add(femu_st_glob_t *g, uint32_t *list, size_t *list_len, uint32_t pc) {
  size_t pending = 0U;
  g->pending[pending++] = pc;
  while (pending > 0U) {
    uint32_t at = g->pending[--pending];
    if (g->seen[at] == g->generation) continue;
    g->seen[at] = g->generation;
    list[(*list_len)++] = at;
    const femu_st_glob_inst_t *inst = &g->program[at];
    if (inst->op == SG_JUMP) {
      g->pending[pending++] = inst->a;
    } else if (inst->op == SG_SPLIT) {
      g->pending[pending++] = inst->b;
      g->pending[pending++] = inst->a;
    }
  }
}

static bool sg_steps(const femu_st_glob_t *g, const femu_st_glob_inst_t *inst, uint32_t c) {
  switch (inst->op) {
    case SG_LITERAL:
      return inst->a == c;
    case SG_ONE:
      return c != '/';
    case SG_CLASS: {
      if (c == '/') return false;
      bool in = false;
      for (uint32_t k = 0U; k < inst->b && !in; k++) in = g->ranges[inst->a + k][0] <= c && c <= g->ranges[inst->a + k][1];
      return in != inst->negated;
    }
    case SG_ANY_CHAR:
      return true;
    default:
      return false;
  }
}

bool femu_st_glob_matches(femu_st_glob_t *g, femu_slice_t name) {
  size_t cur_n = 0U;
  uint32_t *cur = g->current, *nxt = g->next;
  sg_clear(g);
  sg_add(g, cur, &cur_n, 0U);
  for (size_t at = 0U; at < name.len;) {
    uint32_t c = sg_next_char(name, &at);
    if (cur_n == 0U) return false;
    size_t nxt_n = 0U;
    sg_clear(g);
    for (size_t i = 0U; i < cur_n; i++) {
      if (sg_steps(g, &g->program[cur[i]], c)) sg_add(g, nxt, &nxt_n, cur[i] + 1U);
    }
    uint32_t *swap = cur;
    cur = nxt;
    nxt = swap;
    cur_n = nxt_n;
  }
  for (size_t i = 0U; i < cur_n; i++) {
    if (g->program[cur[i]].op == SG_MATCH) return true;
  }
  return false;
}
