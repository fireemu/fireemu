#ifndef FEMU_FS_PIPELINE_H
#define FEMU_FS_PIPELINE_H

#include "femu_services.h"

/* Keep acquisition and transaction range tracking in the owning service. */
typedef struct {
  femu_arena_t *arena;
  void *source;
  femu_timestamp_t now;
  uint64_t daemon_seed;
  uint64_t *sample_requests;
  uint64_t *expression_rng;
  const struct pipeline_binding *binding;
  const char **detail;
  const femu_json_val_t *indexes;
  femu_slice_t project, database, collection;
  bool strict, production_exact;
  bool *lexical_note_pending;
  femu_svc_err_t (*scan)(void *, femu_slice_t, femu_fs_doc_t **, size_t *);
  const femu_value_t *(*lookup)(const femu_value_t *, femu_slice_t);
  femu_svc_err_t (*assign)(femu_value_t *, femu_slice_t, const femu_value_t *, femu_arena_t *);
  bool (*remove)(femu_fs_doc_t *, femu_slice_t, femu_arena_t *);
  femu_svc_err_t (*sort)(femu_fs_doc_t *, size_t, const femu_json_val_t *, femu_arena_t *);
  bool (*literal)(const femu_json_val_t *, femu_arena_t *, femu_value_t *, bool *);
} femu_pipeline_env_t;

const femu_json_val_t *femu_pipeline_get(const femu_json_val_t *object, const char *key);
const char *femu_pipeline_suffix(femu_arena_t *arena, const char *prefix, femu_slice_t suffix);
femu_svc_err_t femu_pipeline_sample_args(const femu_pipeline_env_t *env, const femu_json_val_t *args, femu_value_t *size);
bool femu_pipeline_extended(const femu_json_val_t *stages);
femu_svc_err_t femu_pipeline_transform(const femu_pipeline_env_t *env, const femu_json_val_t *stages,
                                      femu_fs_doc_t **docs, size_t *count, bool *derived);
#endif
