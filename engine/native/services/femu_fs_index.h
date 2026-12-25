#ifndef FEMU_FS_INDEX_H
#define FEMU_FS_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_firestore_admin.h"
#include "femu_fs_index_charge.h"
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
  /* MISSING: how many leading fields of `requirement` are its equalities and array field. An index may hold them in any
   * order (`femu_fs_index_answers`). */
  size_t requirement_prefix;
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

/* Whether `index` is the index `requirement` asks for, implied `__name__` aside: the first `prefix` fields (its
 * equalities and its array field, assumed distinct in `requirement`) in any order—equalities in either direction for
 * standard composites and exact direction for vector indexes—and the other fields exactly. For standard composites, a collection-group index answers a collection requirement even with an empty prefix. Vector indexes require matching scopes. */
bool femu_fs_index_answers(const femu_fs_index_def_t *index, const femu_fs_index_def_t *requirement, size_t prefix);

/* An index as production's Explain plan summary prints it: `(g ASC, n ASC, __name__ ASC)`. */
const char *femu_fs_index_properties(const femu_fs_index_def_t *index, femu_arena_t *arena);

/* One disjunct of a query's DNF as the planner reads it (`Query::dnf`): its atoms (an `in` becomes equalities, an
 * `array-contains-any` single-value ones; paths canonical) and how many index scans it becomes in the plan summary
 * (`!=` two, `not-in` one more than its values). */
typedef struct {
  size_t count;
  femu_query_filter_t *atoms;
  size_t scans;
} femu_fs_disjunct_t;

/* The DNF of `query` (one empty disjunct when it has no filter), in the planner's order: the plan's `scans` follow it.
 * `false` when the arena is exhausted or the query does not plan. */
bool femu_fs_index_dnf(const femu_structured_query_t *query, femu_arena_t *arena, femu_fs_disjunct_t **out, size_t *count);

/* --- Index accounting (reference `index_usage.rs`), applied by the strict profile only --- */

/* `IndexSet::document_index_usage`: charges every automatic single-field entry (`set`'s overrides, else ascending,
 * descending and array-contains in collection scope) and every entry of the composites of the document's collection
 * group, for the valid document `doc_name` holding `fields` (a map). NULL when production accepts it, with `*out`
 * filled (`charged_bytes` is the create charge: the entries plus the stored bytes); otherwise production's refusal
 * text, in `arena` ("Index entry is too large.", "too many index entries for entity /<relative name>",
 * "Transaction too big. Decrease transaction size."). `*out_oom` is set when the arena ran out (the text is then
 * NULL). The catalog never holds a composite the reference refuses as invalid (`fsa_shape_refusal` refuses it under
 * every profile), so that refusal is not repeated here. */
const char *femu_fs_document_index_usage(const femu_fs_index_set_t *set,
                                         femu_slice_t doc_name,
                                         const femu_value_t *fields,
                                         femu_arena_t *arena,
                                         femu_fs_index_usage_t *out,
                                         bool *out_oom);

/* `IndexSet::delete_transaction_check`: production's refusal of deleting the stored document `doc_name` holding
 * `fields` over `route`, or NULL. */
const char *femu_fs_delete_transaction_refusal(const femu_fs_index_set_t *set,
                                               femu_slice_t doc_name,
                                               const femu_value_t *fields,
                                               femu_fs_write_route_t route,
                                               femu_arena_t *arena,
                                               bool *out_oom);

#define FEMU_FS_TRANSACTION_TOO_BIG_TEXT "Transaction too big. Decrease transaction size."
#define FEMU_FS_ENTRY_TOO_LARGE_TEXT "Index entry is too large."

#endif
