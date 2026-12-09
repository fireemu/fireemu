#ifndef FEMU_FS_INDEX_H
#define FEMU_FS_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_firestore_admin.h"
#include "femu_services.h"

/* Production's composite index rules for Firestore Standard queries (reference
 * `crates/fireemu-core-firestore/src/index.rs` planner, `fireemu-adapter-grpc/src/index_messages.rs` refusal texts,
 * `service/explain.rs` plan summary):
 *
 * - a query is served by the automatic single-field index (or the primary key), by a configured composite index, or
 *   by a merge of indexes production performs itself (scalar equalities, the recorded stage-B shapes);
 * - otherwise the strict profile refuses it with FAILED_PRECONDITION and the console link that creates the index it
 *   needs (`create_composite`, or `create_exemption` for a disabled single-field index); a vector search names the
 *   `gcloud` command of its vector index;
 * - the emulator profile serves it as if the index existed (`AssumedIndex`).
 *
 * Everything the planner returns lives in the caller's arena. */

/* One automatic single-field index mode of a field override (`indexes[]` of a `fieldOverrides` entry). */
typedef struct {
  bool group; /* `COLLECTION_GROUP` scope; otherwise `COLLECTION` */
  femu_fs_index_mode_t mode;
  uint32_t dimension; /* `FEMU_FS_INDEX_VECTOR` only */
} femu_fs_sf_mode_t;

/* A single-field override: the automatic modes of `field` (canonical; "" for the collection group's `*` default) and
 * of its map descendants that declare none of their own. */
typedef struct {
  const char *collection_group;
  const char *field;
  size_t mode_count;
  const femu_fs_sf_mode_t *modes;
} femu_fs_field_override_t;

/* The indexes a query on one database may use: the composites in catalog order and the single-field overrides. */
typedef struct {
  const femu_fs_index_def_t *const *composites;
  size_t composite_count;
  const femu_fs_field_override_t *overrides;
  size_t override_count;
} femu_fs_index_set_t;

/* `IndexValidationPolicy`. */
typedef enum {
  FEMU_FS_INDEX_POLICY_PRODUCTION = 0,        /* strict, `firestore.missingIndexes: "refuse"` */
  FEMU_FS_INDEX_POLICY_PRODUCTION_REPORT = 1, /* strict, `firestore.missingIndexes: "report"` */
  FEMU_FS_INDEX_POLICY_EMULATOR = 2,
} femu_fs_index_policy_t;

typedef enum {
  FEMU_FS_PLAN_USE_INDEX = 0,
  FEMU_FS_PLAN_MERGE,
  FEMU_FS_PLAN_MISSING,  /* production refuses the query: `requirement` is the index it needs */
  FEMU_FS_PLAN_ASSUMED,  /* served as if `requirement` existed */
  FEMU_FS_PLAN_KINDLESS, /* no collection-specific index represents the query */
  FEMU_FS_PLAN_UNPLANNED /* the query does not parse as the planner reads it; the caller refuses it elsewhere */
} femu_fs_plan_kind_t;

/* How one DNF disjunct reads its index entries: one index, or the members of a merge in join order. */
typedef struct {
  bool merge;
  size_t count;
  femu_fs_index_def_t *indexes;
} femu_fs_planned_scan_t;

typedef struct {
  femu_fs_plan_kind_t kind;
  /* MISSING / ASSUMED: the index production requires (canonical: equalities, the array field, the ordered fields). */
  femu_fs_index_def_t requirement;
  /* MISSING: the index the console link names (production's display order for the recorded shapes). */
  femu_fs_index_def_t link;
  /* Whether the query has inequality filters on more than one field. */
  bool multiple_inequalities;
  /* The scan of each DNF disjunct, in DNF order (an assumed index stands for itself); none for MISSING / KINDLESS. */
  size_t scan_count;
  femu_fs_planned_scan_t *scans;
  /* Every distinct missing (or assumed) index of the query, in DNF planning order. */
  size_t missing_count;
  femu_fs_index_def_t *missing;
} femu_fs_plan_t;

/* Plans `query` (a plain query when `aggregation` is false; otherwise with `aggs`) against `set`. `false` only when
 * the arena is exhausted. A query the planner cannot read (an invalid field path, a filter shape the validator
 * refuses) is FEMU_FS_PLAN_UNPLANNED: the caller's own checks refuse it. */
bool femu_fs_index_plan(const femu_structured_query_t *query,
                        bool aggregation,
                        const femu_aggregation_t *aggs,
                        size_t agg_count,
                        const femu_fs_index_set_t *set,
                        femu_fs_index_policy_t policy,
                        femu_arena_t *arena,
                        femu_fs_plan_t *out);

/* Production's refusal of a query on `projects/<project>/databases/<database>` that needs `requirement`. */
const char *femu_fs_index_missing_message(femu_slice_t project,
                                          femu_slice_t database,
                                          const femu_fs_index_def_t *requirement,
                                          bool multiple_inequalities,
                                          femu_arena_t *arena);

/* The refusal while an Admin create still builds the index (`index_id`), and after the index was deleted. */
const char *femu_fs_index_building_message(femu_slice_t project,
                                           femu_slice_t database,
                                           const char *index_id,
                                           const femu_fs_index_def_t *requirement,
                                           femu_arena_t *arena);
const char *femu_fs_index_deleted_message(femu_slice_t project,
                                          femu_slice_t database,
                                          const char *index_id,
                                          const femu_fs_index_def_t *requirement,
                                          femu_arena_t *arena);

/* What production answers a plan-only Explain of a query that needs a missing index. */
#define FEMU_FS_PLAN_ONLY_MISSING_INDEX "no matching index found."

/* Whether two definitions are the same index once each carries its implied `__name__` field (`with_implied_name`). */
bool femu_fs_index_same_with_implied_name(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b);

/* An index as production's Explain plan summary prints it: `(g ASC, n ASC, __name__ ASC)`. */
const char *femu_fs_index_properties(const femu_fs_index_def_t *index, femu_arena_t *arena);

/* How many index scans one DNF disjunct of `query` becomes in the plan summary (`!=` two, `not-in` one more than its
 * values), per disjunct in DNF order; `counts` holds `plan->scan_count` entries. `false` when the arena is exhausted
 * or the query does not plan. */
bool femu_fs_index_scan_counts(const femu_structured_query_t *query, femu_arena_t *arena, size_t *counts, size_t cap);

#endif
