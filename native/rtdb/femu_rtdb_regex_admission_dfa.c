/* The automata of the regular-expression admission check (femu_rtdb_regex_admission.h): trimming and minimization,
 * complement and intersection, the guarded subset construction, and the guarded constructions of counted
 * repetitions. See femu_rtdb_regex_admission_internal.h for the representation. */

#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_regex_admission_internal.h"

#define RA_NONE UINT32_MAX
#define RA_LAST_UNIT 65535U
/* The most keys a guarded construction may hold: the first and FEMU_RTDB_REGEX_GUARD_THRESHOLD more. */
#define RA_INTERN_MAX (FEMU_RTDB_REGEX_GUARD_THRESHOLD + 1U)
/* Hash slots for them: a power of two above twice as many. */
#define RA_INTERN_SLOTS 16384U

/* --- Small vectors --- */

typedef struct {
  uint32_t *v;
  size_t len;
  size_t cap;
} ra_u32s_t;

typedef struct {
  uint64_t *v;
  size_t len;
  size_t cap;
} ra_u64s_t;

static bool u32s_push(femu_ra_ctx_t *ctx, ra_u32s_t *s, uint32_t x) {
  uint32_t *v = (uint32_t *)femu_ra_grow(ctx, s->v, &s->cap, s->len + 1U, sizeof(*v));
  if (v == NULL) return false;
  s->v = v;
  s->v[s->len++] = x;
  return true;
}

static bool u64s_push(femu_ra_ctx_t *ctx, ra_u64s_t *s, uint64_t x) {
  uint64_t *v = (uint64_t *)femu_ra_grow(ctx, s->v, &s->cap, s->len + 1U, sizeof(*v));
  if (v == NULL) return false;
  s->v = v;
  s->v[s->len++] = x;
  return true;
}

static uint64_t pack(uint32_t high, uint32_t low) { return ((uint64_t)high << 32) | (uint64_t)low; }
static uint32_t high_of(uint64_t x) { return (uint32_t)(x >> 32); }
static uint32_t low_of(uint64_t x) { return (uint32_t)(x & 0xffffffffULL); }

static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : (x > y ? 1 : 0);
}

static void sort_u64(ra_u64s_t *s) {
  if (s->len > 1U) qsort(s->v, s->len, sizeof(*s->v), cmp_u64);
}

/* Sorts and drops repeats. */
static void sort_unique_u64(ra_u64s_t *s) {
  sort_u64(s);
  size_t out = 0U;
  for (size_t i = 0U; i < s->len; i++) {
    if (out == 0U || s->v[out - 1U] != s->v[i]) s->v[out++] = s->v[i];
  }
  s->len = out;
}

/* --- Building an automaton state by state --- */

typedef struct {
  femu_ra_ctx_t *ctx;
  uint8_t *accept;
  size_t accept_cap;
  uint32_t *row;
  size_t row_cap;
  femu_ra_edge_t *edges;
  size_t edge_cap;
  size_t n;
  size_t ne;
} ra_build_t;

static void build_init(ra_build_t *b, femu_ra_ctx_t *ctx) {
  memset(b, 0, sizeof(*b));
  b->ctx = ctx;
}

static void build_drop(ra_build_t *b) {
  femu_ra_free(b->ctx, b->accept);
  femu_ra_free(b->ctx, b->row);
  femu_ra_free(b->ctx, b->edges);
  b->accept = NULL;
  b->row = NULL;
  b->edges = NULL;
}

/* Starts the next state; its edges follow, in order of `lo`. */
static bool build_state(ra_build_t *b, bool accept) {
  uint8_t *a = (uint8_t *)femu_ra_grow(b->ctx, b->accept, &b->accept_cap, b->n + 1U, sizeof(*a));
  if (a == NULL) return false;
  b->accept = a;
  uint32_t *r = (uint32_t *)femu_ra_grow(b->ctx, b->row, &b->row_cap, b->n + 2U, sizeof(*r));
  if (r == NULL) return false;
  b->row = r;
  b->accept[b->n] = accept ? 1U : 0U;
  b->row[b->n] = (uint32_t)b->ne;
  b->n++;
  return true;
}

/* An edge of the state being built; it extends the edge before it when both lead to one state and touch. */
static bool build_edge(ra_build_t *b, uint16_t lo, uint16_t hi, uint32_t to) {
  if (b->ne > b->row[b->n - 1U]) {
    femu_ra_edge_t *last = &b->edges[b->ne - 1U];
    if (last->to == to && femu_rtdb_regex_adjacent(last->hi, lo)) {
      last->hi = hi;
      return true;
    }
  }
  femu_ra_edge_t *e = (femu_ra_edge_t *)femu_ra_grow(b->ctx, b->edges, &b->edge_cap, b->ne + 1U, sizeof(*e));
  if (e == NULL) return false;
  b->edges = e;
  b->edges[b->ne].lo = lo;
  b->edges[b->ne].hi = hi;
  b->edges[b->ne].to = to;
  b->ne++;
  return true;
}

/* The automaton built (at least one state), or NULL; either way the builder is spent. */
static femu_ra_dfa_t *build_finish(ra_build_t *b, uint32_t initial) {
  femu_ra_dfa_t *dfa = (femu_ra_dfa_t *)femu_ra_alloc(b->ctx, 1U, sizeof(*dfa));
  if (dfa == NULL) {
    build_drop(b);
    return NULL;
  }
  b->row[b->n] = (uint32_t)b->ne;
  dfa->n = (uint32_t)b->n;
  dfa->initial = initial;
  dfa->accept = b->accept;
  dfa->row = b->row;
  dfa->edges = b->edges;
  return dfa;
}

void femu_ra_dfa_free(femu_ra_ctx_t *ctx, femu_ra_dfa_t *dfa) {
  if (dfa == NULL) return;
  femu_ra_free(ctx, dfa->accept);
  femu_ra_free(ctx, dfa->row);
  femu_ra_free(ctx, dfa->edges);
  femu_ra_free(ctx, dfa);
}

femu_ra_dfa_t *femu_ra_dfa_empty(femu_ra_ctx_t *ctx) {
  ra_build_t b;
  build_init(&b, ctx);
  if (!build_state(&b, false)) {
    build_drop(&b);
    return NULL;
  }
  return build_finish(&b, 0U);
}

femu_ra_dfa_t *femu_ra_dfa_word(femu_ra_ctx_t *ctx, const uint16_t *units, size_t len) {
  ra_build_t b;
  build_init(&b, ctx);
  if (!femu_ra_work(ctx, (uint64_t)len + 1U)) return NULL;
  for (size_t i = 0U; i < len; i++) {
    if (!build_state(&b, false) || !build_edge(&b, units[i], units[i], (uint32_t)i + 1U)) {
      build_drop(&b);
      return NULL;
    }
  }
  if (!build_state(&b, true)) {
    build_drop(&b);
    return NULL;
  }
  return build_finish(&b, 0U);
}

femu_ra_dfa_t *femu_ra_dfa_range(femu_ra_ctx_t *ctx, uint16_t lo, uint16_t hi) {
  ra_build_t b;
  build_init(&b, ctx);
  if (!build_state(&b, false) || !build_edge(&b, lo, hi, 1U) || !build_state(&b, true)) {
    build_drop(&b);
    return NULL;
  }
  return build_finish(&b, 0U);
}

bool femu_ra_dfa_is_empty(const femu_ra_dfa_t *dfa) { return dfa->n == 1U && dfa->accept[0] == 0U; }

bool femu_ra_dfa_is_epsilon(const femu_ra_dfa_t *dfa) {
  return dfa->accept[dfa->initial] != 0U && dfa->row[dfa->initial] == dfa->row[dfa->initial + 1U];
}

/* The state the unit leads to from `q`, or RA_NONE. */
static uint32_t row_target(const femu_ra_dfa_t *dfa, uint32_t q, uint16_t unit) {
  size_t lo = dfa->row[q], hi = dfa->row[q + 1U];
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (dfa->edges[mid].hi < unit) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  if (lo < dfa->row[q + 1U] && dfa->edges[lo].lo <= unit) return dfa->edges[lo].to;
  return RA_NONE;
}

/* --- Trimming: only the states that the initial state reaches and that reach an accepting state --- */

/* `in` may have useless states; its rows are sorted and disjoint. The answer numbers the states in the order a
 * breadth-first walk from the initial state meets them. */
static femu_ra_dfa_t *trim(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *in) {
  size_t n = in->n, ne = in->row[n];
  femu_ra_dfa_t *out = NULL;
  ra_build_t b;
  build_init(&b, ctx);
  if (!femu_ra_work(ctx, (uint64_t)n + ne)) return NULL;
  uint32_t *order = (uint32_t *)femu_ra_alloc(ctx, n, sizeof(*order));
  uint32_t *map = (uint32_t *)femu_ra_alloc(ctx, n, sizeof(*map));
  uint32_t *rev_off = (uint32_t *)femu_ra_alloc(ctx, n + 1U, sizeof(*rev_off));
  uint32_t *rev = (uint32_t *)femu_ra_alloc(ctx, ne, sizeof(*rev));
  uint32_t *stack = (uint32_t *)femu_ra_alloc(ctx, n, sizeof(*stack));
  uint8_t *seen = (uint8_t *)femu_ra_alloc(ctx, n, sizeof(*seen));
  uint8_t *live = (uint8_t *)femu_ra_alloc(ctx, n, sizeof(*live));
  if (order == NULL || map == NULL || rev_off == NULL || rev == NULL || stack == NULL || seen == NULL || live == NULL) {
    goto done;
  }
  /* Forward. */
  size_t count = 0U;
  order[count++] = in->initial;
  seen[in->initial] = 1U;
  for (size_t at = 0U; at < count; at++) {
    uint32_t q = order[at];
    for (size_t e = in->row[q]; e < in->row[q + 1U]; e++) {
      uint32_t to = in->edges[e].to;
      if (seen[to] == 0U) {
        seen[to] = 1U;
        order[count++] = to;
      }
    }
  }
  /* The sources of every state, then backward from the accepting ones. */
  for (size_t e = 0U; e < ne; e++) rev_off[in->edges[e].to + 1U]++;
  for (size_t q = 0U; q < n; q++) rev_off[q + 1U] += rev_off[q];
  for (size_t q = 0U; q < n; q++) stack[q] = rev_off[q];
  for (size_t q = 0U; q < n; q++) {
    for (size_t e = in->row[q]; e < in->row[q + 1U]; e++) rev[stack[in->edges[e].to]++] = (uint32_t)q;
  }
  size_t top = 0U;
  for (size_t q = 0U; q < n; q++) {
    if (in->accept[q] != 0U) {
      live[q] = 1U;
      stack[top++] = (uint32_t)q;
    }
  }
  while (top > 0U) {
    uint32_t q = stack[--top];
    for (size_t e = rev_off[q]; e < rev_off[q + 1U]; e++) {
      uint32_t from = rev[e];
      if (live[from] == 0U) {
        live[from] = 1U;
        stack[top++] = from;
      }
    }
  }
  if (live[in->initial] == 0U) {
    out = femu_ra_dfa_empty(ctx);
    goto done;
  }
  uint32_t next = 0U;
  for (size_t at = 0U; at < count; at++) {
    map[order[at]] = live[order[at]] != 0U ? next++ : RA_NONE;
  }
  for (size_t at = 0U; at < count; at++) {
    uint32_t q = order[at];
    if (live[q] == 0U) continue;
    if (!build_state(&b, in->accept[q] != 0U)) goto failed;
    for (size_t e = in->row[q]; e < in->row[q + 1U]; e++) {
      const femu_ra_edge_t *edge = &in->edges[e];
      if (live[edge->to] == 0U) continue;
      if (!build_edge(&b, edge->lo, edge->hi, map[edge->to])) goto failed;
    }
  }
  out = build_finish(&b, 0U);
  goto done;
failed:
  build_drop(&b);
done:
  femu_ra_free(ctx, order);
  femu_ra_free(ctx, map);
  femu_ra_free(ctx, rev_off);
  femu_ra_free(ctx, rev);
  femu_ra_free(ctx, stack);
  femu_ra_free(ctx, seen);
  femu_ra_free(ctx, live);
  return out;
}

/* --- Minimization: partition refinement over the automaton completed with a dead state --- */

/* A source of a splitter: the intervals of units that lead it into the splitter, and the block it is in. */
typedef struct {
  const uint64_t *sig;
  uint32_t len;
  uint32_t block;
  uint32_t src;
} ra_rec_t;

static int cmp_rec(const void *a, const void *b) {
  const ra_rec_t *x = (const ra_rec_t *)a, *y = (const ra_rec_t *)b;
  if (x->block != y->block) return x->block < y->block ? -1 : 1;
  uint32_t common = x->len < y->len ? x->len : y->len;
  for (uint32_t i = 0U; i < common; i++) {
    uint32_t p = low_of(x->sig[i]), q = low_of(y->sig[i]);
    if (p != q) return p < q ? -1 : 1;
  }
  if (x->len != y->len) return x->len < y->len ? -1 : 1;
  return 0;
}

static bool same_signature(const ra_rec_t *x, const ra_rec_t *y) {
  if (x->len != y->len) return false;
  for (uint32_t i = 0U; i < x->len; i++) {
    if (low_of(x->sig[i]) != low_of(y->sig[i])) return false;
  }
  return true;
}

/* The quotient of a trimmed automaton by the equivalence of states, with one more state for the dead block (which
 * trimming then removes). A block is refined by every block as a splitter: two of its states stay together only when
 * the same units lead both into the splitter. A block that splits keeps its largest piece under its number; the
 * other pieces are new blocks and so later splitters (Hopcroft's rule: the pieces of a block that already split the
 * others need not all split them again). */
static femu_ra_dfa_t *refine(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *in) {
  size_t n = in->n, ne = in->row[n], dead = n, total = n + 1U;
  femu_ra_dfa_t *out = NULL;
  ra_build_t b;
  build_init(&b, ctx);
  if (!femu_ra_work(ctx, (uint64_t)n + ne)) return NULL;
  uint32_t *in_off = (uint32_t *)femu_ra_alloc(ctx, total + 1U, sizeof(*in_off));
  uint32_t *cursor = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*cursor));
  uint32_t *elems = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*elems));
  uint32_t *loc = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*loc));
  uint32_t *blk = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*blk));
  uint32_t *bstart = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*bstart));
  uint32_t *bend = (uint32_t *)femu_ra_alloc(ctx, total, sizeof(*bend));
  ra_rec_t *recs = (ra_rec_t *)femu_ra_alloc(ctx, total, sizeof(*recs));
  uint64_t *incoming = NULL, *gathered = NULL;
  if (in_off == NULL || cursor == NULL || elems == NULL || loc == NULL || blk == NULL || bstart == NULL ||
      bend == NULL || recs == NULL) {
    goto done;
  }
  /* Who leads into each state, on which units; a unit without an edge leads into the dead state, which keeps every
     unit. */
  for (size_t q = 0U; q < n; q++) {
    uint32_t at = 0U;
    for (size_t e = in->row[q]; e < in->row[q + 1U]; e++) {
      if (at < in->edges[e].lo) in_off[dead + 1U]++;
      in_off[in->edges[e].to + 1U]++;
      at = (uint32_t)in->edges[e].hi + 1U;
    }
    if (at <= RA_LAST_UNIT) in_off[dead + 1U]++;
  }
  in_off[dead + 1U]++;
  for (size_t q = 0U; q < total; q++) in_off[q + 1U] += in_off[q];
  size_t in_count = in_off[total];
  incoming = (uint64_t *)femu_ra_alloc(ctx, in_count, sizeof(*incoming));
  gathered = (uint64_t *)femu_ra_alloc(ctx, in_count, sizeof(*gathered));
  if (incoming == NULL || gathered == NULL) goto done;
  for (size_t q = 0U; q < total; q++) cursor[q] = in_off[q];
  for (size_t q = 0U; q < n; q++) {
    uint32_t at = 0U;
    for (size_t e = in->row[q]; e < in->row[q + 1U]; e++) {
      const femu_ra_edge_t *edge = &in->edges[e];
      if (at < edge->lo) incoming[cursor[dead]++] = pack((uint32_t)q, (at << 16) | ((uint32_t)edge->lo - 1U));
      incoming[cursor[edge->to]++] = pack((uint32_t)q, ((uint32_t)edge->lo << 16) | edge->hi);
      at = (uint32_t)edge->hi + 1U;
    }
    if (at <= RA_LAST_UNIT) incoming[cursor[dead]++] = pack((uint32_t)q, (at << 16) | RA_LAST_UNIT);
  }
  incoming[cursor[dead]++] = pack((uint32_t)dead, RA_LAST_UNIT);
  /* Block 0: the states that do not accept (the dead one among them); block 1: those that do. */
  size_t rejecting = 0U;
  for (size_t q = 0U; q < total; q++) {
    if (q == dead || in->accept[q] == 0U) {
      elems[rejecting] = (uint32_t)q;
      loc[q] = (uint32_t)rejecting++;
      blk[q] = 0U;
    }
  }
  size_t placed = rejecting;
  for (size_t q = 0U; q < n; q++) {
    if (in->accept[q] != 0U) {
      elems[placed] = (uint32_t)q;
      loc[q] = (uint32_t)placed++;
      blk[q] = 1U;
    }
  }
  size_t blocks = 1U;
  bstart[0] = 0U;
  bend[0] = (uint32_t)rejecting;
  if (rejecting < total) {
    bstart[1] = (uint32_t)rejecting;
    bend[1] = (uint32_t)total;
    blocks = 2U;
  }
  for (size_t splitter = 0U; splitter < blocks; splitter++) {
    /* Everything that leads into the splitter as it is now, by source. */
    size_t k = 0U;
    for (size_t i = bstart[splitter]; i < bend[splitter]; i++) {
      uint32_t target = elems[i];
      size_t span = (size_t)in_off[target + 1U] - in_off[target];
      memcpy(gathered + k, incoming + in_off[target], span * sizeof(*gathered));
      k += span;
    }
    if (!femu_ra_work(ctx, (uint64_t)k + 1U)) goto done;
    qsort(gathered, k, sizeof(*gathered), cmp_u64);
    /* One record per source; its intervals joined where they touch, written back in place. */
    size_t nrec = 0U, w = 0U;
    for (size_t r = 0U; r < k;) {
      uint32_t src = high_of(gathered[r]);
      size_t first = w;
      uint32_t lo = low_of(gathered[r]) >> 16, hi = low_of(gathered[r]) & 0xffffU;
      r++;
      while (r < k && high_of(gathered[r]) == src) {
        uint32_t next_lo = low_of(gathered[r]) >> 16, next_hi = low_of(gathered[r]) & 0xffffU;
        if (next_lo == hi + 1U) {
          hi = next_hi;
        } else {
          gathered[w++] = pack(src, (lo << 16) | hi);
          lo = next_lo;
          hi = next_hi;
        }
        r++;
      }
      gathered[w++] = pack(src, (lo << 16) | hi);
      recs[nrec].sig = gathered + first;
      recs[nrec].len = (uint32_t)(w - first);
      recs[nrec].block = blk[src];
      recs[nrec].src = src;
      nrec++;
    }
    qsort(recs, nrec, sizeof(*recs), cmp_rec);
    for (size_t a = 0U; a < nrec;) {
      uint32_t block = recs[a].block;
      size_t z = a + 1U, groups = 1U;
      while (z < nrec && recs[z].block == block) {
        if (!same_signature(&recs[z - 1U], &recs[z])) groups++;
        z++;
      }
      size_t size = (size_t)bend[block] - bstart[block], touched = z - a;
      if (groups == 1U && touched == size) {
        a = z;
        continue;
      }
      if (!femu_ra_work(ctx, (uint64_t)size)) goto done;
      /* The touched states to the front of the block, group after group; the untouched stay behind them. */
      size_t pos = bstart[block];
      for (size_t r = a; r < z; r++) {
        uint32_t s = recs[r].src, i = loc[s], other = elems[pos];
        elems[pos] = s;
        loc[s] = (uint32_t)pos;
        elems[i] = other;
        loc[other] = i;
        pos++;
      }
      /* The largest piece keeps the block's number. */
      size_t start = bstart[block], end = bend[block];
      size_t best_start = start + touched, best_len = size - touched;
      for (size_t r = a; r < z;) {
        size_t g = r + 1U;
        while (g < z && same_signature(&recs[g - 1U], &recs[g])) g++;
        if (g - r > best_len) {
          best_len = g - r;
          best_start = start + (r - a);
        }
        r = g;
      }
      for (size_t r = a; r <= z;) {
        /* The pieces: each group, then the untouched (r == z). */
        size_t g, piece_start, piece_end;
        if (r < z) {
          g = r + 1U;
          while (g < z && same_signature(&recs[g - 1U], &recs[g])) g++;
          piece_start = start + (r - a);
          piece_end = start + (g - a);
        } else {
          g = z + 1U;
          piece_start = start + touched;
          piece_end = end;
        }
        if (piece_start == best_start) {
          bstart[block] = (uint32_t)piece_start;
          bend[block] = (uint32_t)(piece_start + best_len);
        } else if (piece_start < piece_end) {
          bstart[blocks] = (uint32_t)piece_start;
          bend[blocks] = (uint32_t)piece_end;
          for (size_t i = piece_start; i < piece_end; i++) blk[elems[i]] = (uint32_t)blocks;
          blocks++;
        }
        r = g;
      }
      a = z;
    }
  }
  for (size_t id = 0U; id < blocks; id++) {
    uint32_t rep = elems[bstart[id]];
    if (rep == dead) {
      if (!build_state(&b, false)) goto failed;
      continue;
    }
    if (!build_state(&b, in->accept[rep] != 0U)) goto failed;
    for (size_t e = in->row[rep]; e < in->row[rep + 1U]; e++) {
      const femu_ra_edge_t *edge = &in->edges[e];
      if (!build_edge(&b, edge->lo, edge->hi, blk[edge->to])) goto failed;
    }
  }
  out = build_finish(&b, blk[in->initial]);
  goto done;
failed:
  build_drop(&b);
done:
  femu_ra_free(ctx, in_off);
  femu_ra_free(ctx, cursor);
  femu_ra_free(ctx, elems);
  femu_ra_free(ctx, loc);
  femu_ra_free(ctx, blk);
  femu_ra_free(ctx, bstart);
  femu_ra_free(ctx, bend);
  femu_ra_free(ctx, recs);
  femu_ra_free(ctx, incoming);
  femu_ra_free(ctx, gathered);
  return out;
}

/* The canonical automaton of `raw`'s language; `raw` (NULL: a failure already recorded) is freed. */
static femu_ra_dfa_t *normalize(femu_ra_ctx_t *ctx, femu_ra_dfa_t *raw) {
  if (raw == NULL) return NULL;
  femu_ra_dfa_t *trimmed = trim(ctx, raw);
  femu_ra_dfa_free(ctx, raw);
  if (trimmed == NULL) return NULL;
  femu_ra_dfa_t *quotient = refine(ctx, trimmed);
  femu_ra_dfa_free(ctx, trimmed);
  if (quotient == NULL) return NULL;
  femu_ra_dfa_t *out = trim(ctx, quotient);
  femu_ra_dfa_free(ctx, quotient);
  return out;
}

/* --- Complement and intersection --- */

femu_ra_dfa_t *femu_ra_dfa_complement(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *dfa) {
  ra_build_t b;
  build_init(&b, ctx);
  uint32_t sink = dfa->n;
  if (!femu_ra_work(ctx, (uint64_t)dfa->n + dfa->row[dfa->n])) return NULL;
  for (uint32_t q = 0U; q < dfa->n; q++) {
    if (!build_state(&b, dfa->accept[q] == 0U)) goto failed;
    uint32_t at = 0U;
    for (size_t e = dfa->row[q]; e < dfa->row[q + 1U]; e++) {
      const femu_ra_edge_t *edge = &dfa->edges[e];
      if (at < edge->lo && !build_edge(&b, (uint16_t)at, (uint16_t)(edge->lo - 1U), sink)) goto failed;
      if (!build_edge(&b, edge->lo, edge->hi, edge->to)) goto failed;
      at = (uint32_t)edge->hi + 1U;
    }
    if (at <= RA_LAST_UNIT && !build_edge(&b, (uint16_t)at, (uint16_t)RA_LAST_UNIT, sink)) goto failed;
  }
  /* Where every refused unit leads: a state that accepts whatever follows. */
  if (!build_state(&b, true) || !build_edge(&b, 0U, (uint16_t)RA_LAST_UNIT, sink)) goto failed;
  return normalize(ctx, build_finish(&b, dfa->initial));
failed:
  build_drop(&b);
  return NULL;
}

femu_ra_dfa_t *femu_ra_dfa_intersection(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *a, const femu_ra_dfa_t *b) {
  ra_build_t out;
  build_init(&out, ctx);
  femu_ra_dfa_t *raw = NULL;
  /* The number of a pair of states plus one; 0: not met yet. */
  uint32_t *ids = (uint32_t *)femu_ra_alloc(ctx, (size_t)a->n * b->n, sizeof(*ids));
  ra_u64s_t pairs = {NULL, 0U, 0U};
  if (ids == NULL || !u64s_push(ctx, &pairs, pack(a->initial, b->initial))) goto done;
  ids[(size_t)a->initial * b->n + b->initial] = 1U;
  for (size_t at = 0U; at < pairs.len; at++) {
    uint32_t p = high_of(pairs.v[at]), q = low_of(pairs.v[at]);
    if (!build_state(&out, a->accept[p] != 0U && b->accept[q] != 0U)) goto failed;
    size_t i = a->row[p], j = b->row[q];
    while (i < a->row[p + 1U] && j < b->row[q + 1U]) {
      const femu_ra_edge_t *x = &a->edges[i], *y = &b->edges[j];
      if (!femu_ra_work(ctx, 1U)) goto failed;
      uint16_t lo = x->lo > y->lo ? x->lo : y->lo, hi = x->hi < y->hi ? x->hi : y->hi;
      if (lo <= hi) {
        size_t slot = (size_t)x->to * b->n + y->to;
        if (ids[slot] == 0U) {
          if (!u64s_push(ctx, &pairs, pack(x->to, y->to))) goto failed;
          ids[slot] = (uint32_t)pairs.len;
        }
        if (!build_edge(&out, lo, hi, ids[slot] - 1U)) goto failed;
      }
      /* Past whichever ends first; both when they end together. */
      bool x_ends = x->hi <= y->hi, y_ends = y->hi <= x->hi;
      if (x_ends) i++;
      if (y_ends) j++;
    }
  }
  raw = build_finish(&out, 0U);
  goto done;
failed:
  build_drop(&out);
done:
  femu_ra_free(ctx, ids);
  femu_ra_free(ctx, pairs.v);
  return normalize(ctx, raw);
}

/* --- Keys of a guarded construction, each given a number when first met --- */

typedef struct {
  femu_ra_ctx_t *ctx;
  ra_u32s_t pool;
  /* Key `id` is `pool[off[id]..off[id + 1])`. */
  uint32_t *off;
  /* The number of a key plus one, by hash, open addressing; 0: free. */
  uint32_t *slots;
  uint32_t count;
} ra_intern_t;

static bool intern_init(ra_intern_t *it, femu_ra_ctx_t *ctx) {
  memset(it, 0, sizeof(*it));
  it->ctx = ctx;
  it->off = (uint32_t *)femu_ra_alloc(ctx, RA_INTERN_MAX + 1U, sizeof(*it->off));
  it->slots = (uint32_t *)femu_ra_alloc(ctx, RA_INTERN_SLOTS, sizeof(*it->slots));
  return it->off != NULL && it->slots != NULL;
}

static void intern_drop(ra_intern_t *it) {
  femu_ra_free(it->ctx, it->pool.v);
  femu_ra_free(it->ctx, it->off);
  femu_ra_free(it->ctx, it->slots);
}

static bool same_words(const uint32_t *a, const uint32_t *b, size_t len) {
  for (size_t i = 0U; i < len; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/* The number of `key`. A key not met before gets the next number, unless the guard is passed: every key met is a
 * subset the reference visits, so one more than the guard allows refuses the literal (regex_admission.rs
 * `determinize`: "Refuse its inevitable guarded dequeue before queue allocation"). */
static bool intern_get(ra_intern_t *it, const uint32_t *key, size_t len, uint32_t *id) {
  if (!femu_ra_work(it->ctx, (uint64_t)len + 1U)) return false;
  uint64_t hash = 14695981039346656037ULL ^ (uint64_t)len;
  for (size_t i = 0U; i < len; i++) hash = (hash ^ key[i]) * 1099511628211ULL;
  size_t slot = (size_t)((hash ^ (hash >> 32)) & (RA_INTERN_SLOTS - 1U));
  while (it->slots[slot] != 0U) {
    uint32_t have = it->slots[slot] - 1U;
    if ((size_t)it->off[have + 1U] - it->off[have] == len && same_words(it->pool.v + it->off[have], key, len)) {
      *id = have;
      return true;
    }
    slot = (slot + 1U) & (RA_INTERN_SLOTS - 1U);
  }
  if (femu_rtdb_regex_guard_exceeded((uint64_t)it->count + 1U, FEMU_RTDB_REGEX_GUARD_THRESHOLD)) {
    return femu_ra_fail(it->ctx, FEMU_RA_FAIL_RESOURCE);
  }
  uint32_t *pool = (uint32_t *)femu_ra_grow(it->ctx, it->pool.v, &it->pool.cap, it->pool.len + len + 1U, sizeof(*pool));
  if (pool == NULL) return false;
  it->pool.v = pool;
  for (size_t i = 0U; i < len; i++) it->pool.v[it->pool.len + i] = key[i];
  it->pool.len += len;
  it->off[it->count + 1U] = (uint32_t)it->pool.len;
  it->slots[slot] = it->count + 1U;
  *id = it->count++;
  return true;
}

/* A copy of key `id` (interning another key may move the pool). */
static bool intern_copy(ra_intern_t *it, uint32_t id, ra_u32s_t *out) {
  size_t len = (size_t)it->off[id + 1U] - it->off[id];
  uint32_t *v = (uint32_t *)femu_ra_grow(it->ctx, out->v, &out->cap, len + 1U, sizeof(*v));
  if (v == NULL) return false;
  out->v = v;
  for (size_t i = 0U; i < len; i++) out->v[i] = it->pool.v[it->off[id] + i];
  out->len = len;
  return true;
}

/* --- The subset construction over the joined automata --- */

typedef struct {
  const femu_ra_dfa_t *dfa;
  /* The number of its state 0 in the joined automaton. */
  uint32_t base;
} ra_part_t;

/* The reference's nondeterministic automaton of a node, not stored but read off its parts
 * (regex_admission.rs `collection_union`, `concat`, `optional`, `star`; a "copy of the edges" there is a second row
 * here):
 *   UNION     a root (state 0) with the rows of every part's initial state; it accepts when one of them does.
 *   CONCAT    an accepting state of a part also has the rows of the next part's initial state, and of the one after
 *             while those read the empty word; it accepts when every later part reads the empty word.
 *   OPTIONAL  a new initial state (the last) with the row of the old one; it accepts.
 *   STAR      the same, and every accepting state also has the row of the old initial state. */
typedef struct {
  femu_ra_join_t how;
  const ra_part_t *parts;
  size_t count;
  uint32_t n;
  uint32_t initial;
  /* The state that is no part's: the root of a union, the new initial state of OPTIONAL and STAR; RA_NONE. */
  uint32_t extra;
  bool extra_accepts;
  /* CONCAT: whether every part after this one reads the empty word. */
  const uint8_t *rest_nullable;
} ra_nfa_t;

static bool part_nullable(const ra_part_t *part) { return part->dfa->accept[part->dfa->initial] != 0U; }

/* The part a state (not the extra one) belongs to. */
static size_t nfa_part(const ra_nfa_t *nfa, uint32_t state) {
  size_t lo = 0U, hi = nfa->count;
  while (hi - lo > 1U) {
    size_t mid = lo + (hi - lo) / 2U;
    if (nfa->parts[mid].base <= state) {
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return lo;
}

static bool nfa_accepts(const ra_nfa_t *nfa, uint32_t state) {
  if (state == nfa->extra) return nfa->extra_accepts;
  size_t j = nfa_part(nfa, state);
  bool own = nfa->parts[j].dfa->accept[state - nfa->parts[j].base] != 0U;
  if (nfa->how == FEMU_RA_JOIN_CONCAT) return own && nfa->rest_nullable[j] != 0U;
  return own;
}

/* The row of state `q` of a part as events of a sweep over the units: at `lo` its target joins the subset, after
 * `hi` it leaves. An event is the position, then the target and whether it joins. */
static bool push_row(femu_ra_ctx_t *ctx, ra_u64s_t *events, const ra_part_t *part, uint32_t q) {
  const femu_ra_dfa_t *dfa = part->dfa;
  for (size_t e = dfa->row[q]; e < dfa->row[q + 1U]; e++) {
    uint32_t target = (part->base + dfa->edges[e].to) << 1;
    if (!u64s_push(ctx, events, pack(dfa->edges[e].lo, target | 1U)) ||
        !u64s_push(ctx, events, pack((uint32_t)dfa->edges[e].hi + 1U, target))) {
      return false;
    }
  }
  return true;
}

static bool nfa_rows(femu_ra_ctx_t *ctx, const ra_nfa_t *nfa, uint32_t state, ra_u64s_t *events) {
  if (state == nfa->extra) {
    for (size_t j = 0U; j < nfa->count; j++) {
      if (!push_row(ctx, events, &nfa->parts[j], nfa->parts[j].dfa->initial)) return false;
    }
    return true;
  }
  size_t j = nfa_part(nfa, state);
  const ra_part_t *part = &nfa->parts[j];
  uint32_t q = state - part->base;
  if (!push_row(ctx, events, part, q)) return false;
  if (part->dfa->accept[q] == 0U) return true;
  if (nfa->how == FEMU_RA_JOIN_STAR) return push_row(ctx, events, part, part->dfa->initial);
  if (nfa->how == FEMU_RA_JOIN_CONCAT) {
    for (size_t t = j + 1U; t < nfa->count; t++) {
      if (!push_row(ctx, events, &nfa->parts[t], nfa->parts[t].dfa->initial)) return false;
      if (!part_nullable(&nfa->parts[t])) break;
    }
  }
  return true;
}

/* The states a sweep is in, sorted, and how many open edges lead to each. */
typedef struct {
  ra_u32s_t states;
  uint32_t *open;
} ra_active_t;

static bool active_change(femu_ra_ctx_t *ctx, ra_active_t *active, uint32_t target, bool joins) {
  if (joins) {
    if (active->open[target]++ != 0U) return true;
  } else {
    if (--active->open[target] != 0U) return true;
  }
  size_t lo = 0U, hi = active->states.len;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (active->states.v[mid] < target) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  if (!femu_ra_work(ctx, (uint64_t)(active->states.len - lo) + 1U)) return false;
  if (joins) {
    if (!u32s_push(ctx, &active->states, target)) return false;
    for (size_t i = active->states.len - 1U; i > lo; i--) active->states.v[i] = active->states.v[i - 1U];
    active->states.v[lo] = target;
  } else {
    for (size_t i = lo; i + 1U < active->states.len; i++) active->states.v[i] = active->states.v[i + 1U];
    active->states.len--;
  }
  return true;
}

/* regex_admission.rs `determinize`: every reachable subset of states is a state; the empty subset is one of them
 * when some unit leads nowhere. Subsets are numbered as they are met, and meeting one more than the guard allows
 * refuses. */
static femu_ra_dfa_t *determinize(femu_ra_ctx_t *ctx, const ra_nfa_t *nfa, uint64_t *guard) {
  ra_intern_t subsets;
  ra_build_t b;
  ra_u64s_t events = {NULL, 0U, 0U};
  ra_active_t active = {{NULL, 0U, 0U}, NULL};
  femu_ra_dfa_t *raw = NULL;
  uint32_t id = 0U;
  build_init(&b, ctx);
  if (!intern_init(&subsets, ctx)) goto done;
  active.open = (uint32_t *)femu_ra_alloc(ctx, nfa->n, sizeof(*active.open));
  if (active.open == NULL || !intern_get(&subsets, &nfa->initial, 1U, &id)) goto done;
  for (uint32_t current = 0U; current < subsets.count; current++) {
    size_t from = subsets.off[current], to = subsets.off[current + 1U];
    bool accept = false;
    events.len = 0U;
    for (size_t i = from; i < to; i++) {
      uint32_t state = subsets.pool.v[i];
      if (nfa_accepts(nfa, state)) accept = true;
      if (!nfa_rows(ctx, nfa, state, &events)) goto failed;
    }
    if (!build_state(&b, accept) || !femu_ra_work(ctx, (uint64_t)events.len + (to - from) + 1U)) goto failed;
    sort_u64(&events);
    /* Between two positions the subset does not change: one edge to it. */
    uint32_t start = 0U;
    for (size_t e = 0U; e <= events.len; e++) {
      uint32_t at = e < events.len ? high_of(events.v[e]) : RA_LAST_UNIT + 1U;
      if (at > start) {
        if (!intern_get(&subsets, active.states.v, active.states.len, &id) ||
            !build_edge(&b, (uint16_t)start, (uint16_t)(at - 1U), id)) {
          goto failed;
        }
        start = at;
      }
      if (e < events.len) {
        uint32_t change = low_of(events.v[e]);
        if (!active_change(ctx, &active, change >> 1, (change & 1U) != 0U)) goto failed;
      }
    }
  }
  *guard = subsets.count;
  raw = build_finish(&b, 0U);
  goto done;
failed:
  build_drop(&b);
done:
  intern_drop(&subsets);
  femu_ra_free(ctx, events.v);
  femu_ra_free(ctx, active.states.v);
  femu_ra_free(ctx, active.open);
  return raw;
}

femu_ra_dfa_t *femu_ra_dfa_join(femu_ra_ctx_t *ctx, femu_ra_join_t how, const femu_ra_dfa_t *const *items,
                                size_t count, uint64_t *guard) {
  ra_nfa_t nfa;
  memset(&nfa, 0, sizeof(nfa));
  femu_ra_dfa_t *raw = NULL;
  ra_part_t *parts = (ra_part_t *)femu_ra_alloc(ctx, count, sizeof(*parts));
  uint8_t *rest = (uint8_t *)femu_ra_alloc(ctx, count, sizeof(*rest));
  if (parts == NULL || rest == NULL || !femu_ra_work(ctx, (uint64_t)count + 1U)) goto done;
  nfa.how = how;
  nfa.parts = parts;
  nfa.count = count;
  nfa.rest_nullable = rest;
  nfa.extra = RA_NONE;
  uint32_t next = how == FEMU_RA_JOIN_UNION ? 1U : 0U;
  for (size_t j = 0U; j < count; j++) {
    parts[j].dfa = items[j];
    parts[j].base = next;
    next += items[j]->n;
    if (part_nullable(&parts[j])) nfa.extra_accepts = true;
  }
  bool all = true;
  for (size_t j = count; j > 0U; j--) {
    rest[j - 1U] = all ? 1U : 0U;
    if (!part_nullable(&parts[j - 1U])) all = false;
  }
  if (how == FEMU_RA_JOIN_UNION) {
    nfa.extra = 0U;
    nfa.initial = 0U;
  } else if (how == FEMU_RA_JOIN_CONCAT) {
    nfa.initial = items[0]->initial;
  } else {
    nfa.extra = next++;
    nfa.initial = nfa.extra;
    nfa.extra_accepts = true;
  }
  nfa.n = next;
  raw = determinize(ctx, &nfa, guard);
done:
  femu_ra_free(ctx, parts);
  femu_ra_free(ctx, rest);
  return normalize(ctx, raw);
}

/* --- Counted repetitions (regex_admission/symbolic.rs and minimum.rs) --- */

/* The units at which a row of `q` starts or has just ended. */
static bool push_points(femu_ra_ctx_t *ctx, ra_u64s_t *points, const femu_ra_dfa_t *dfa, uint32_t q) {
  for (size_t e = dfa->row[q]; e < dfa->row[q + 1U]; e++) {
    if (!u64s_push(ctx, points, dfa->edges[e].lo)) return false;
    if (dfa->edges[e].hi < RA_LAST_UNIT && !u64s_push(ctx, points, (uint64_t)dfa->edges[e].hi + 1U)) return false;
  }
  return true;
}

/* Of sorted pairs, the first of every run with one high half (so the least low half). */
static void keep_least_per_high(ra_u64s_t *pairs) {
  size_t out = 0U;
  for (size_t i = 0U; i < pairs->len; i++) {
    if (out == 0U || high_of(pairs->v[out - 1U]) != high_of(pairs->v[i])) pairs->v[out++] = pairs->v[i];
  }
  pairs->len = out;
}

static bool push_pairs(femu_ra_ctx_t *ctx, ra_u32s_t *key, const ra_u64s_t *pairs) {
  for (size_t i = 0U; i < pairs->len; i++) {
    if (!u32s_push(ctx, key, high_of(pairs->v[i])) || !u32s_push(ctx, key, low_of(pairs->v[i]))) return false;
  }
  return true;
}

/* How a key tracks the copies of the child that a word may be in (symbolic.rs `Subset`, minimum.rs `Prefix`):
 *   ROOT      nothing read yet.
 *   NONE      (`{min,}` with `min` 0 only) no counted copies: the tail alone.
 *   NULLABLE  the child reads the empty word, so a word may be in any later copy too: per child state, the least
 *             copy it may be in (pairs of state, copy; one per state).
 *   INDEXED   otherwise: every copy and child state it may be in (pairs of copy, state). */
enum { RA_KEY_ROOT = 0U, RA_KEY_NONE = 1U, RA_KEY_NULLABLE = 2U, RA_KEY_INDEXED = 3U };

/* What the scratch of one construction holds. */
typedef struct {
  femu_ra_ctx_t *ctx;
  const femu_ra_dfa_t *child;
  ra_u32s_t current;
  ra_u32s_t next;
  ra_u64s_t points;
  ra_u64s_t pairs;
  ra_u64s_t tail;
} ra_repeat_t;

static void repeat_drop(ra_repeat_t *r) {
  femu_ra_free(r->ctx, r->current.v);
  femu_ra_free(r->ctx, r->next.v);
  femu_ra_free(r->ctx, r->points.v);
  femu_ra_free(r->ctx, r->pairs.v);
  femu_ra_free(r->ctx, r->tail.v);
}

/* The pairs of a NULLABLE key after `unit`: each state's target keeps its copy, and where a state accepts, the next
 * copy may start (`bound`: the copies there are; a copy at the bound is no copy). symbolic.rs and minimum.rs `next`.
 * `*restart`: whether a next copy started. */
static bool nullable_step(ra_repeat_t *r, const uint32_t *pairs, size_t count, uint32_t bound, uint16_t unit,
                          bool *restart) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t first_accept = bound;
  r->pairs.len = 0U;
  *restart = false;
  for (size_t i = 0U; i < count; i++) {
    uint32_t q = pairs[2U * i], first = pairs[2U * i + 1U];
    uint32_t to = row_target(child, q, unit);
    if (to != RA_NONE && !u64s_push(r->ctx, &r->pairs, pack(to, first))) return false;
    if (child->accept[q] != 0U && first < first_accept) first_accept = first;
  }
  if (first_accept < bound) {
    uint32_t to = row_target(child, child->initial, unit);
    if (to != RA_NONE) {
      *restart = true;
      if (first_accept + 1U < bound && !u64s_push(r->ctx, &r->pairs, pack(to, first_accept + 1U))) return false;
    }
  }
  sort_u64(&r->pairs);
  keep_least_per_high(&r->pairs);
  return true;
}

/* The pairs of an INDEXED key after `unit`: each state's target stays in its copy, and where a state accepts, the
 * next copy starts; past the last counted copy (`bound`) it is the tail instead (`*overflow`). */
static bool indexed_step(ra_repeat_t *r, const uint32_t *pairs, size_t count, uint32_t bound, uint16_t unit,
                         bool *overflow) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t start = row_target(child, child->initial, unit);
  r->pairs.len = 0U;
  *overflow = false;
  for (size_t i = 0U; i < count; i++) {
    uint32_t copy = pairs[2U * i], q = pairs[2U * i + 1U];
    uint32_t to = row_target(child, q, unit);
    if (to != RA_NONE && !u64s_push(r->ctx, &r->pairs, pack(copy, to))) return false;
    if (child->accept[q] == 0U || start == RA_NONE) continue;
    if (copy + 1U < bound) {
      if (!u64s_push(r->ctx, &r->pairs, pack(copy + 1U, start))) return false;
    } else {
      *overflow = true;
    }
  }
  sort_unique_u64(&r->pairs);
  return true;
}

/* The breakpoints of the key in `r->current`: its pairs are `pairs[0..count)` with the child state at `state_at`,
 * and `tail` child states follow them. */
static bool repeat_points(ra_repeat_t *r, const uint32_t *pairs, size_t count, size_t state_at, const uint32_t *tail,
                          size_t tail_len) {
  r->points.len = 0U;
  if (!u64s_push(r->ctx, &r->points, 0U) || !push_points(r->ctx, &r->points, r->child, r->child->initial)) {
    return false;
  }
  for (size_t i = 0U; i < count; i++) {
    if (!push_points(r->ctx, &r->points, r->child, pairs[2U * i + state_at])) return false;
  }
  for (size_t i = 0U; i < tail_len; i++) {
    if (!push_points(r->ctx, &r->points, r->child, tail[i])) return false;
  }
  if (!femu_ra_work(r->ctx, (uint64_t)r->points.len + count + tail_len)) return false;
  sort_unique_u64(&r->points);
  return true;
}

/* symbolic.rs `Subset::next`. A key is its kind, then its pairs. */
static bool bounded_next(ra_repeat_t *r, uint32_t max, uint16_t unit) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t kind = r->current.v[0];
  const uint32_t *pairs = r->current.v + 1U;
  size_t count = (r->current.len - 1U) / 2U;
  bool ignored = false;
  r->next.len = 0U;
  if (kind == RA_KEY_ROOT) {
    uint32_t to = row_target(child, child->initial, unit);
    bool nullable = child->accept[child->initial] != 0U;
    if (!u32s_push(r->ctx, &r->next, nullable ? RA_KEY_NULLABLE : RA_KEY_INDEXED)) return false;
    if (to == RA_NONE) return true;
    return u32s_push(r->ctx, &r->next, nullable ? to : 0U) && u32s_push(r->ctx, &r->next, nullable ? 0U : to);
  }
  if (kind == RA_KEY_NULLABLE) {
    if (!nullable_step(r, pairs, count, max, unit, &ignored)) return false;
  } else {
    if (!indexed_step(r, pairs, count, max, unit, &ignored)) return false;
  }
  return u32s_push(r->ctx, &r->next, kind) && push_pairs(r->ctx, &r->next, &r->pairs);
}

/* symbolic.rs `Subset::accepts`. */
static bool bounded_accepts(const ra_repeat_t *r, uint32_t min) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t kind = r->current.v[0];
  const uint32_t *pairs = r->current.v + 1U;
  size_t count = (r->current.len - 1U) / 2U;
  if (kind == RA_KEY_ROOT) return min == 0U || child->accept[child->initial] != 0U;
  for (size_t i = 0U; i < count; i++) {
    if (kind == RA_KEY_NULLABLE) {
      if (child->accept[pairs[2U * i]] != 0U) return true;
    } else if (child->accept[pairs[2U * i + 1U]] != 0U && (min == 0U || pairs[2U * i] >= min - 1U)) {
      return true;
    }
  }
  return false;
}

femu_ra_dfa_t *femu_ra_dfa_bounded(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *child, uint32_t min, uint32_t max,
                                   uint64_t *guard) {
  ra_intern_t keys;
  ra_build_t b;
  ra_repeat_t r;
  femu_ra_dfa_t *raw = NULL;
  uint32_t id = 0U;
  memset(&r, 0, sizeof(r));
  r.ctx = ctx;
  r.child = child;
  build_init(&b, ctx);
  if (!intern_init(&keys, ctx)) goto done;
  if (min == 0U || child->accept[child->initial] != 0U) {
    if (!u32s_push(ctx, &r.next, RA_KEY_ROOT)) goto done;
  } else if (!u32s_push(ctx, &r.next, RA_KEY_INDEXED) || !u32s_push(ctx, &r.next, 0U) ||
             !u32s_push(ctx, &r.next, child->initial)) {
    goto done;
  }
  if (!intern_get(&keys, r.next.v, r.next.len, &id)) goto done;
  for (uint32_t current = 0U; current < keys.count; current++) {
    if (!intern_copy(&keys, current, &r.current) || !build_state(&b, bounded_accepts(&r, min))) goto failed;
    size_t count = (r.current.len - 1U) / 2U;
    size_t state_at = r.current.v[0] == RA_KEY_NULLABLE ? 0U : 1U;
    if (!repeat_points(&r, r.current.v + 1U, count, state_at, NULL, 0U)) goto failed;
    for (size_t k = 0U; k < r.points.len; k++) {
      uint16_t lo = (uint16_t)r.points.v[k];
      uint16_t hi = k + 1U < r.points.len ? (uint16_t)(r.points.v[k + 1U] - 1U) : (uint16_t)RA_LAST_UNIT;
      if (!femu_ra_work(ctx, (uint64_t)count + 1U) || !bounded_next(&r, max, lo) ||
          !intern_get(&keys, r.next.v, r.next.len, &id) || !build_edge(&b, lo, hi, id)) {
        goto failed;
      }
    }
  }
  *guard = keys.count;
  raw = build_finish(&b, 0U);
  goto done;
failed:
  build_drop(&b);
done:
  intern_drop(&keys);
  repeat_drop(&r);
  return normalize(ctx, raw);
}

/* minimum.rs `Key::next`. A key is the kind of its prefix, the number of the prefix's pairs, the pairs, and then
 * the tail: the child states of the copies past the counted ones, which keep their identities. */
static bool minimum_next(ra_repeat_t *r, uint32_t min, uint16_t unit) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t kind = r->current.v[0];
  size_t count = r->current.v[1];
  const uint32_t *pairs = r->current.v + 2U;
  const uint32_t *tail = pairs + 2U * count;
  size_t tail_len = r->current.len - 2U - 2U * count;
  uint32_t start = row_target(child, child->initial, unit);
  uint32_t next_kind = kind;
  bool restart = false;
  r->tail.len = 0U;
  r->pairs.len = 0U;
  for (size_t i = 0U; i < tail_len; i++) {
    uint32_t to = row_target(child, tail[i], unit);
    if (to != RA_NONE && !u64s_push(r->ctx, &r->tail, to)) return false;
    if (child->accept[tail[i]] != 0U) restart = true;
  }
  if (kind == RA_KEY_ROOT) {
    restart = true;
    if (min == 0U) {
      next_kind = RA_KEY_NONE;
    } else {
      /* Only a child that reads the empty word starts at the root with a positive minimum. */
      next_kind = RA_KEY_NULLABLE;
      if (start != RA_NONE && !u64s_push(r->ctx, &r->pairs, pack(start, 0U))) return false;
    }
  } else if (kind == RA_KEY_NULLABLE) {
    bool again = false;
    if (!nullable_step(r, pairs, count, min, unit, &again)) return false;
    if (again) restart = true;
  } else if (kind == RA_KEY_INDEXED) {
    bool overflow = false;
    if (!indexed_step(r, pairs, count, min, unit, &overflow)) return false;
    if (overflow) restart = true;
  }
  if (restart && start != RA_NONE && !u64s_push(r->ctx, &r->tail, start)) return false;
  sort_unique_u64(&r->tail);
  r->next.len = 0U;
  if (!u32s_push(r->ctx, &r->next, next_kind) || !u32s_push(r->ctx, &r->next, (uint32_t)r->pairs.len) ||
      !push_pairs(r->ctx, &r->next, &r->pairs)) {
    return false;
  }
  for (size_t i = 0U; i < r->tail.len; i++) {
    if (!u32s_push(r->ctx, &r->next, (uint32_t)r->tail.v[i])) return false;
  }
  return true;
}

/* minimum.rs `Key::accepts`. */
static bool minimum_accepts(const ra_repeat_t *r, uint32_t min) {
  const femu_ra_dfa_t *child = r->child;
  uint32_t kind = r->current.v[0];
  size_t count = r->current.v[1];
  const uint32_t *pairs = r->current.v + 2U;
  for (size_t i = 2U + 2U * count; i < r->current.len; i++) {
    if (child->accept[r->current.v[i]] != 0U) return true;
  }
  if (kind == RA_KEY_ROOT) return min == 0U || child->accept[child->initial] != 0U;
  for (size_t i = 0U; i < count; i++) {
    if (kind == RA_KEY_NULLABLE) {
      if (child->accept[pairs[2U * i]] != 0U) return true;
    } else if (pairs[2U * i] + 1U == min && child->accept[pairs[2U * i + 1U]] != 0U) {
      return true;
    }
  }
  return false;
}

femu_ra_dfa_t *femu_ra_dfa_minimum(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *child, uint32_t min, uint64_t *guard) {
  ra_intern_t keys;
  ra_build_t b;
  ra_repeat_t r;
  femu_ra_dfa_t *raw = NULL;
  uint32_t id = 0U;
  memset(&r, 0, sizeof(r));
  r.ctx = ctx;
  r.child = child;
  build_init(&b, ctx);
  if (!intern_init(&keys, ctx)) goto done;
  if (min == 0U || child->accept[child->initial] != 0U) {
    if (!u32s_push(ctx, &r.next, RA_KEY_ROOT) || !u32s_push(ctx, &r.next, 0U)) goto done;
  } else if (!u32s_push(ctx, &r.next, RA_KEY_INDEXED) || !u32s_push(ctx, &r.next, 1U) ||
             !u32s_push(ctx, &r.next, 0U) || !u32s_push(ctx, &r.next, child->initial)) {
    goto done;
  }
  if (!intern_get(&keys, r.next.v, r.next.len, &id)) goto done;
  for (uint32_t current = 0U; current < keys.count; current++) {
    if (!intern_copy(&keys, current, &r.current) || !build_state(&b, minimum_accepts(&r, min))) goto failed;
    size_t count = r.current.v[1];
    size_t state_at = r.current.v[0] == RA_KEY_NULLABLE ? 0U : 1U;
    const uint32_t *tail = r.current.v + 2U + 2U * count;
    size_t tail_len = r.current.len - 2U - 2U * count;
    if (!repeat_points(&r, r.current.v + 2U, count, state_at, tail, tail_len)) goto failed;
    for (size_t k = 0U; k < r.points.len; k++) {
      uint16_t lo = (uint16_t)r.points.v[k];
      uint16_t hi = k + 1U < r.points.len ? (uint16_t)(r.points.v[k + 1U] - 1U) : (uint16_t)RA_LAST_UNIT;
      if (!femu_ra_work(ctx, (uint64_t)r.current.len + 1U) || !minimum_next(&r, min, lo) ||
          !intern_get(&keys, r.next.v, r.next.len, &id) || !build_edge(&b, lo, hi, id)) {
        goto failed;
      }
    }
  }
  *guard = keys.count;
  raw = build_finish(&b, 0U);
  goto done;
failed:
  build_drop(&b);
done:
  intern_drop(&keys);
  repeat_drop(&r);
  return normalize(ctx, raw);
}
