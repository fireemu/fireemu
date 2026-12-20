/* The `matchGlob` pattern of a Cloud Storage JSON API listing (reference `crates/fireemu-core-storage/src/glob.rs`):
 * production's refusals (`validate`), the compiler (`scan`, `Members`, `compile`) and the matcher that runs every
 * state of the program side by side (`Matcher`, `Threads`). */

#include "femu_storage_glob.h"
#include "femu_storage_glob_scan.h"
#include "femu_storage_glob_rules.h"

#include <stdio.h>
#include <string.h>

typedef struct {
  sg_raw_kind_t kind;
  uint32_t ch;           /* SG_RAW_LITERAL */
  bool negated;          /* SG_RAW_CLASS */
  size_t range_at, range_count;
} sg_raw_t;

#define SG_NONE SIZE_MAX

/* The characters of `s` into `out` (room for `s.len`); returns how many. */
static size_t sg_decode(femu_slice_t s, uint32_t *out) {
  size_t n = 0U;
  for (size_t at = 0U; at < s.len;) {
    size_t width = femu_utf8_step(s.ptr, s.len, at);
    out[n++] = sg_next_char(s.ptr, s.len, at, width, &at);
  }
  return n;
}

static uint32_t *sg_chars(femu_slice_t s, femu_arena_t *arena, size_t *count) {
  if (s.len >= SIZE_MAX / sizeof(uint32_t)) return NULL;
  uint32_t *out = (uint32_t *)femu_arena_alloc(arena, (s.len + 1U) * sizeof(uint32_t));
  if (out == NULL) return NULL;
  *count = sg_decode(s, out);
  return out;
}

/* `Members`: where each member leads and where the set a member starts in closes, for the whole pattern at once. */
typedef struct {
  size_t *next;  /* NULL when the pattern has no `[` */
  size_t *close;
} sg_members_t;

static bool sg_members(const uint32_t *chars, size_t len, femu_arena_t *arena, sg_members_t *m) {
  if (sg_first_class(chars, len) == len) return true;
  if (arena != NULL) {
    m->next = (size_t *)femu_arena_alloc(arena, len * sizeof(size_t));
    m->close = (size_t *)femu_arena_alloc(arena, len * sizeof(size_t));
    if (m->next == NULL || m->close == NULL) return false;
  }
  for (size_t at = 0U; at < len; at++) {
    uint32_t lo, hi;
    m->next[at] = femu_storage_glob_member(chars, len, at, SG_NONE, &lo, &hi);
  }
  for (size_t k = len; k > 0U; k--) {
    size_t at = k - 1U;
    size_t after = m->next[at];
    size_t continuation = after < len ? m->close[after] : SG_NONE;
    m->close[at] = sg_class_close(chars[at], at, len, after, continuation, SG_NONE);
  }
  return true;
}

/* `Members::class`: the set opening at `start` (its ranges appended to `ranges` when not NULL) and the index after its
 * `]`, or `SG_NONE` when it never closes. */
static size_t sg_class(const uint32_t *chars, size_t len, const sg_members_t *m, size_t start, bool *negated,
                       uint32_t (*ranges)[2], size_t *range_count) {
  if (m->next == NULL) return SG_NONE;
  size_t at = sg_class_start(chars, len, start, negated);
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
    size_t after = femu_storage_glob_member(chars, len, member, SG_NONE, &lo, &hi);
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
  sg_members_t m = {next, close};
  (void)sg_members(chars, len, NULL, &m);
  size_t open_first = SG_NONE, depth = 0U;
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
    } else {
      sg_raw_kind_t kind = sg_plain_kind(c);
      if (kind == SG_RAW_OPEN) {
        if (depth == 0U) open_first = at;
        depth++;
      } else if (kind == SG_RAW_CLOSE && depth > 0U) {
        depth--;
      }
      at++;
    }
  }
  if (depth > 0U) {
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
      size_t end = sg_after_stars(chars, len, at);
      r->kind = end - at > 1U ? SG_RAW_ANY : SG_RAW_SEGMENT;
      at = end;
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
    } else {
      r->kind = sg_plain_kind(c);
      if (r->kind == SG_RAW_LITERAL) r->ch = c;
      at++;
    }
  }
  *count = n;
  return raw;
}

bool femu_st_glob_compile(femu_slice_t pattern, femu_arena_t *arena, femu_st_glob_t *out) {
  memset(out, 0, sizeof(*out));
  size_t len = 0U, raw_count = 0U, range_total = 0U;
  uint32_t *chars = sg_chars(pattern, arena, &len);
  if (chars == NULL) return false;
  if (!sg_workspace_fits(len, SIZE_MAX / sizeof(sg_raw_t), SIZE_MAX / sizeof(size_t), SIZE_MAX / sizeof(uint32_t[2]))) return false;
  sg_members_t m = {NULL, NULL};
  if (!sg_members(chars, len, arena, &m)) return false;
  /* One range per character is the most a pattern's sets can hold; one more for the `/` of `*`. */
  uint32_t(*ranges)[2] = (uint32_t(*)[2])femu_arena_alloc(arena, (len + 2U) * sizeof(uint32_t[2]));
  if (ranges == NULL) return false;
  sg_raw_t *raw = sg_scan(chars, len, &m, arena, ranges, &range_total, &raw_count);
  if (raw == NULL || !sg_program_fits(raw_count, SIZE_MAX / sizeof(femu_st_glob_inst_t), SIZE_MAX / sizeof(uint32_t))) return false;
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
        p[n++] = sg_emit(SG_LITERAL, r->ch, 0U, false);
        break;
      case SG_RAW_ANY:
        if (i + 1U < raw_count && sg_directory(raw[i + 1U].kind, raw[i + 1U].ch)) {
          /* `**` then `/`: any directories, or none. */
          p[n++] = sg_emit(SG_SPLIT, start + 1U, start + 5U, false);
          p[n++] = sg_emit(SG_SPLIT, start + 2U, start + 4U, false);
          p[n++] = sg_emit(SG_ANY_CHAR, 0U, 0U, false);
          p[n++] = sg_emit(SG_JUMP, start + 1U, 0U, false);
          p[n++] = sg_emit(SG_LITERAL, '/', 0U, false);
          slash_taken = true;
          break;
        }
        p[n++] = sg_emit(SG_SPLIT, start + 1U, start + 3U, false);
        p[n++] = sg_emit(SG_ANY_CHAR, 0U, 0U, false);
        p[n++] = sg_emit(SG_JUMP, start, 0U, false);
        break;
      case SG_RAW_SEGMENT:
        p[n++] = sg_emit(SG_SPLIT, start + 1U, start + 3U, false);
        p[n++] = sg_emit(SG_CLASS, slash_range, 1U, true);
        p[n++] = sg_emit(SG_JUMP, start, 0U, false);
        break;
      case SG_RAW_ONE:
        p[n++] = sg_emit(SG_ONE, 0U, 0U, false);
        break;
      case SG_RAW_CLASS:
        p[n++] = sg_emit(SG_CLASS, (uint32_t)r->range_at, (uint32_t)r->range_count, r->negated);
        break;
      case SG_RAW_OPEN:
        if (paired[i]) {
          /* Replaced by a split when the pair has a second alternative. */
          group_split[groups] = n;
          group_exit_base[groups] = exit_n;
          groups++;
          p[n++] = sg_emit(SG_JUMP, start + 1U, 0U, false);
        } else {
          p[n++] = sg_emit(SG_LITERAL, '{', 0U, false);
        }
        break;
      case SG_RAW_COMMA:
        if (groups > 0U) {
          size_t g = groups - 1U;
          exits[exit_n++] = n;
          p[n++] = sg_emit(SG_JUMP, start, 0U, false);
          uint32_t next_split = (uint32_t)n;
          p[group_split[g]].op = SG_SPLIT;
          p[group_split[g]].a = (uint32_t)group_split[g] + 1U;
          p[group_split[g]].b = next_split;
          p[n++] = sg_emit(SG_JUMP, next_split + 1U, 0U, false);
          group_split[g] = next_split;
        } else {
          p[n++] = sg_emit(SG_LITERAL, ',', 0U, false);
        }
        break;
      case SG_RAW_CLOSE:
        if (paired[i]) {
          groups--;
          for (size_t e = group_exit_base[groups]; e < exit_n; e++) p[exits[e]].a = (uint32_t)n;
          exit_n = group_exit_base[groups];
        } else {
          p[n++] = sg_emit(SG_LITERAL, '}', 0U, false);
        }
        break;
    }
  }
  p[n++] = sg_emit(SG_MATCH, 0U, 0U, false);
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

/* `Threads::add`: `pc` and every instruction reachable from it without consuming a character, each once. */
static void sg_add(femu_st_glob_t *g, uint32_t *list, size_t *list_len, uint32_t pc) {
  size_t pending = 0U;
  g->pending[pending++] = pc;
  while (pending > 0U) {
    uint32_t at = g->pending[--pending];
    const femu_st_glob_inst_t *inst = &g->program[at];
    uint32_t visits = sg_visit(inst->op, g->seen[at], g->generation);
    if (visits == 0U) continue;
    g->seen[at] = g->generation;
    list[(*list_len)++] = at;
    if (visits == 3U) g->pending[pending++] = inst->b;
    if (visits >= 2U) g->pending[pending++] = inst->a;
  }
}

bool femu_st_glob_matches(femu_st_glob_t *g, femu_slice_t name) {
  size_t cur_n = 0U;
  uint32_t *cur = g->current, *nxt = g->next;
  g->generation = sg_clear(g->seen, g->len, g->generation);
  sg_add(g, cur, &cur_n, 0U);
  for (size_t at = 0U; at < name.len;) {
    size_t width = femu_utf8_step(name.ptr, name.len, at);
    uint32_t c = sg_next_char(name.ptr, name.len, at, width, &at);
    if (cur_n == 0U) return false;
    size_t nxt_n = 0U;
    g->generation = sg_clear(g->seen, g->len, g->generation);
    for (size_t i = 0U; i < cur_n; i++) {
      const femu_st_glob_inst_t *inst = &g->program[cur[i]];
      bool member = false;
      if (inst->op == SG_CLASS && c != '/') {
        for (uint32_t k = 0U; k < inst->b && !member; k++) {
          const uint32_t *range = g->ranges[inst->a + k];
          member = range[0] <= c && c <= range[1];
        }
      }
      if (sg_steps(inst->op, inst->a, inst->negated, member, c)) sg_add(g, nxt, &nxt_n, cur[i] + 1U);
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
