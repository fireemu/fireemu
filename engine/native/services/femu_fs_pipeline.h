#ifndef FEMU_FS_PIPELINE_H
#define FEMU_FS_PIPELINE_H

#include "femu_services.h"

enum { SEARCH_TEXT = 1, SEARCH_GEO = 2 };
/* Start at a stage at depth zero. Recursive calls visit function nodes. */
unsigned femu_pipeline_search_kinds(const femu_json_val_t *node, unsigned depth);

/* One immutable scan and reusable row workspace per checked scalar expression. */
typedef struct femu_scalar_plan {
  struct femu_scalar_plan *next;
  const femu_json_val_t *stages;
  const struct fs_pipeline_order *orders;
  femu_fs_doc_t *source, *work;
  size_t count;
  bool scanned;
} femu_scalar_plan_t;

/* Keep acquisition and transaction range tracking in the owning service. */
typedef struct femu_pipeline_env {
  femu_arena_t *arena;
  void *source;
  femu_timestamp_t now;
  uint64_t daemon_seed;
  uint64_t *sample_requests;
  uint64_t *expression_rng;
  const struct pipeline_binding *binding;
  femu_scalar_plan_t *scalars;
  size_t *scalar_remaining;
  const char **detail;
  femu_slice_t *wrong_type;
  const struct fs_pipeline_order **sort_cursor;
  const femu_json_val_t *indexes;
  femu_slice_t project, database, collection;
  bool preserve_replace_name, allow_subquery, strict, production_exact, sorting, recorded_array_sum;
  bool *lexical_note_pending;
  femu_svc_err_t (*scan)(void *, const femu_json_val_t *, femu_fs_doc_t **, size_t *);
  const femu_value_t *(*lookup)(const femu_value_t *, femu_slice_t);
  femu_svc_err_t (*assign)(femu_value_t *, femu_slice_t, const femu_value_t *, femu_arena_t *);
  bool (*remove)(femu_fs_doc_t *, femu_slice_t, femu_arena_t *);
  femu_svc_err_t (*sort)(const struct femu_pipeline_env *, femu_fs_doc_t *, size_t, const femu_json_val_t *);
  bool (*literal)(const femu_json_val_t *, femu_arena_t *, femu_value_t *, bool *);
} femu_pipeline_env_t;

const femu_json_val_t *femu_pipeline_get(const femu_json_val_t *object, const char *key);
const char *femu_pipeline_suffix(femu_arena_t *arena, const char *prefix, femu_slice_t suffix);
femu_svc_err_t femu_pipeline_sample_args(const femu_pipeline_env_t *env, const femu_json_val_t *args, femu_value_t *size);
femu_svc_err_t femu_pipeline_unknown_function(const femu_pipeline_env_t *env, femu_slice_t name);
const char *femu_pipeline_kind_name(femu_val_kind_t kind);
femu_svc_err_t femu_pipeline_wrong_type(const femu_pipeline_env_t *env, const char *name, const char *expected, femu_val_kind_t kind);
femu_svc_err_t femu_pipeline_constant_error(const femu_pipeline_env_t *env, const femu_json_val_t *expr);
femu_svc_err_t femu_pipeline_write_row(const femu_pipeline_env_t *env, const femu_fs_doc_t *row,
    const femu_json_val_t *id, const femu_json_val_t *fields, femu_slice_t *key, femu_value_t *map);
int femu_pipeline_name_cmp(femu_slice_t a, femu_slice_t b);
femu_svc_err_t femu_pipeline_sort_value(const femu_pipeline_env_t *env, const femu_fs_doc_t *row,
                                        const femu_json_val_t *expr, femu_value_t *out);
/* The refusal of a pipeline whose derived values need more memory than one evaluation may use. */
#define FEMU_PIPELINE_TOO_LARGE "a pipeline that derives this much data is unsupported locally"
/* The bytes that order a value. A value too large or too deep to compare is refused with its own text. */
femu_svc_err_t femu_pipeline_value_key(const femu_pipeline_env_t *env, const femu_value_t *value, femu_slice_t *out);
/* Set one entry by its key, which may hold any characters. */
bool femu_pipeline_set_key(femu_value_t *map, femu_slice_t key, const femu_value_t *value, femu_arena_t *arena);
femu_svc_err_t femu_pipeline_select_missing(femu_value_t *fields, femu_slice_t path, femu_arena_t *arena);
/* Levels of unions inside unions. */
enum { FEMU_PIPELINE_UNION_DEPTH = 32 };

bool femu_pipeline_extended(const femu_json_val_t *stages);
uint64_t femu_pipeline_expression_seed(uint64_t seed, uint64_t request);
femu_svc_err_t femu_pipeline_transform(const femu_pipeline_env_t *env, const femu_json_val_t *stages,
                                      femu_fs_doc_t **docs, size_t *count);
#endif
