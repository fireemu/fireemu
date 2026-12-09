#ifndef FEMU_RTDB_REGEX_ADMISSION_INTERNAL_H
#define FEMU_RTDB_REGEX_ADMISSION_INTERNAL_H

/* What femu_rtdb_regex_admission.c (the reader, the tree and the driver) and femu_rtdb_regex_admission_dfa.c (the
 * automata) share. Not an interface for anything else. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_regex_admission.h"

/* --- One check: its memory, its work and why it stopped --- */

typedef enum {
  FEMU_RA_FAIL_NONE = 0,
  FEMU_RA_FAIL_OOM,
  FEMU_RA_FAIL_LIMIT,
  FEMU_RA_FAIL_RESOURCE,
  FEMU_RA_FAIL_CASE_RANGE,
  FEMU_RA_FAIL_GRAMMAR,
  FEMU_RA_FAIL_ENCODING,
} femu_ra_fail_t;

/* The header of an allocation: the check keeps every live one in a list, so stopping anywhere frees everything. */
typedef struct femu_ra_block {
  struct femu_ra_block *prev;
  struct femu_ra_block *next;
  size_t size;
  size_t reserved;
} femu_ra_block_t;

typedef struct {
  femu_ra_block_t *blocks;
  size_t live;
  size_t peak;
  size_t max_bytes;
  uint64_t work;
  uint64_t max_work;
  /* The first failure; later ones do not replace it. */
  femu_ra_fail_t fail;
} femu_ra_ctx_t;

/* Records a failure (the first one wins) and returns false. */
bool femu_ra_fail(femu_ra_ctx_t *ctx, femu_ra_fail_t why);
/* `count` zeroed elements of `elem` bytes, or NULL with the failure recorded (out of memory, or past the bound). */
void *femu_ra_alloc(femu_ra_ctx_t *ctx, size_t count, size_t elem);
void femu_ra_free(femu_ra_ctx_t *ctx, void *ptr);
/* Room for `need` elements in the array `old` of `*cap`: `old` itself, or a larger copy (then `old` is freed), or
 * NULL with the failure recorded (then `old` stays). */
void *femu_ra_grow(femu_ra_ctx_t *ctx, void *old, size_t *cap, size_t need, size_t elem);
/* Spends `units` of work; false with the failure recorded once the bound is passed. */
bool femu_ra_work(femu_ra_ctx_t *ctx, uint64_t units);

/* --- Automata --- */

/* A transition on the units `lo..=hi`. */
typedef struct {
  uint16_t lo;
  uint16_t hi;
  uint32_t to;
} femu_ra_edge_t;

/* A deterministic automaton without a dead state: the edges of state `q` are `edges[row[q]..row[q + 1])`, sorted by
 * `lo` and disjoint; a unit without an edge is refused.
 *
 * Every automaton these functions return is the canonical one of its language: every state is reachable and reaches
 * an accepting state, no two states are equivalent, and neighbouring edges to one state are one edge. The empty
 * language is one state that does not accept and has no edges. (The reference minimizes every value the same way,
 * regex_admission/minimize.rs, so the automata agree up to the numbering of states, which no count depends on.) */
typedef struct {
  uint32_t n;
  uint32_t initial;
  uint8_t *accept;
  uint32_t *row;
  femu_ra_edge_t *edges;
} femu_ra_dfa_t;

/* How the automata of a tree node's children are put together before the subset construction
 * (regex_admission.rs `collection_union`, `concat`, `optional`, `star`). */
typedef enum {
  FEMU_RA_JOIN_UNION,
  FEMU_RA_JOIN_CONCAT,
  FEMU_RA_JOIN_OPTIONAL,
  FEMU_RA_JOIN_STAR,
} femu_ra_join_t;

void femu_ra_dfa_free(femu_ra_ctx_t *ctx, femu_ra_dfa_t *dfa);
femu_ra_dfa_t *femu_ra_dfa_empty(femu_ra_ctx_t *ctx);
/* The chain that reads exactly `units`. */
femu_ra_dfa_t *femu_ra_dfa_word(femu_ra_ctx_t *ctx, const uint16_t *units, size_t len);
/* One unit of `lo..=hi`; `lo <= hi`. */
femu_ra_dfa_t *femu_ra_dfa_range(femu_ra_ctx_t *ctx, uint16_t lo, uint16_t hi);
bool femu_ra_dfa_is_empty(const femu_ra_dfa_t *dfa);
/* Whether the automaton reads the empty word and nothing else. */
bool femu_ra_dfa_is_epsilon(const femu_ra_dfa_t *dfa);

/* Every word of units the automaton refuses (`complement`). */
femu_ra_dfa_t *femu_ra_dfa_complement(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *dfa);
/* The words both read (`intersection`). */
femu_ra_dfa_t *femu_ra_dfa_intersection(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *a, const femu_ra_dfa_t *b);
/* Joins `count` automata into the reference's nondeterministic one and determinizes it under the guard; `*guard` is
 * the number of subsets visited. For a union the empty automata are left out by the caller, for a concatenation the
 * epsilon ones after the first; OPTIONAL and STAR take one automaton. */
femu_ra_dfa_t *femu_ra_dfa_join(femu_ra_ctx_t *ctx, femu_ra_join_t how, const femu_ra_dfa_t *const *items,
                                size_t count, uint64_t *guard);
/* `child{min,max}` past the shortcuts of symbolic.rs `construct` (so `min <= max`, `max > 0`), under the guard. */
femu_ra_dfa_t *femu_ra_dfa_bounded(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *child, uint32_t min, uint32_t max,
                                   uint64_t *guard);
/* `child{min,}` past the shortcut of minimum.rs `construct`, under the guard. */
femu_ra_dfa_t *femu_ra_dfa_minimum(femu_ra_ctx_t *ctx, const femu_ra_dfa_t *child, uint32_t min, uint64_t *guard);

#endif
