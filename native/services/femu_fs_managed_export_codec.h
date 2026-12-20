#ifndef FEMU_FS_MANAGED_EXPORT_CODEC_H
#define FEMU_FS_MANAGED_EXPORT_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_order_key.h"
#include "femu_slice.h"

typedef struct {
  femu_slice_t project;
  femu_slice_t database;
  femu_slice_t rel_path; /* e.g. "users/alice/posts/p1" */
  femu_value_t fields_map; /* FEMU_VAL_MAP */
} femu_fs_managed_doc_t;

typedef struct {
  femu_slice_t name;
  femu_slice_t bytes;
} femu_fs_managed_file_t;

typedef enum {
  FEMU_FS_PART_ALL_KINDS = 0,
  FEMU_FS_PART_KIND = 1,
  FEMU_FS_PART_NAMESPACE = 2,
} femu_fs_part_kind_t;

typedef struct {
  femu_fs_part_kind_t kind;
  femu_slice_t value;
  femu_slice_t metadata_file;
  uint64_t documents;
  uint64_t bytes;
} femu_fs_overall_entry_t;

typedef enum {
  FEMU_FS_IMP_OK = 0,
  FEMU_FS_IMP_MISSING_METADATA = 1,
  FEMU_FS_IMP_KINDS_UNAVAILABLE = 2,
  FEMU_FS_IMP_MALFORMED = 3,
  FEMU_FS_IMP_OOM = 4,
  FEMU_FS_IMP_LIMIT = 5,
} femu_fs_import_err_t;

bool femu_fs_managed_encode_export(femu_slice_t export_name,
                                   femu_slice_t database,
                                   const femu_slice_t *collection_ids,
                                   size_t col_count,
                                   const femu_slice_t *namespace_ids,
                                   size_t ns_count,
                                   uint64_t start_micros,
                                   uint64_t end_micros,
                                   const femu_fs_managed_doc_t *docs,
                                   size_t doc_count,
                                   bool framed_partition_bytes,
                                   femu_arena_t *arena,
                                   femu_fs_managed_file_t **out_files,
                                   size_t *out_file_count,
                                   uint64_t *out_doc_count,
                                   uint64_t *out_byte_count);

femu_fs_import_err_t femu_fs_managed_read_overall(femu_slice_t bytes,
                                                  femu_arena_t *arena,
                                                  femu_fs_overall_entry_t **out_entries,
                                                  size_t *out_count,
                                                  const char **out_err);

femu_fs_import_err_t femu_fs_managed_read_partition_outputs(femu_slice_t bytes,
                                                            femu_arena_t *arena,
                                                            femu_slice_t **out_files,
                                                            size_t *out_count,
                                                            const char **out_err);

femu_fs_import_err_t femu_fs_managed_read_output(femu_slice_t bytes,
                                                 size_t max_docs,
                                                 femu_arena_t *arena,
                                                 femu_fs_managed_doc_t **out_docs,
                                                 size_t *out_count,
                                                 uint64_t *out_entity_bytes,
                                                 const char **out_err);

#endif
