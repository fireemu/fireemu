#ifndef FEMU_STORAGE_VERSIONS_H
#define FEMU_STORAGE_VERSIONS_H

/* Cloud Storage object versioning and the bucket resource under the strict profile (reference
 * `crates/fireemu-core-storage/src/store.rs` `noncurrent`, `versioning`, `bucket_metadata`, and
 * `crates/fireemu-adapter-http/src/storage.rs` `gcs_bucket`, `FieldMask`, `versions_token`).
 *
 * Both live in the storage store next to the objects (`obj/{bucket}/{name}`), so snapshots and resets keep them in
 * step:
 * - `ver/{bucket}/{name}\0{generation, 20 digits}`: a noncurrent generation, its stored object JSON with
 *   `timeDeleted`. The NUL (never part of an object name) sorts every generation of a name before any longer name, so
 *   a key scan reads name then generation order.
 * - `bkt/{bucket}`: the bucket's configuration (versioning, uniform bucket-level access, labels, metageneration).
 *
 * The handlers that use them are in `femu_storage.c`. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"
#include "femu_json.h"

/* --- Bucket configuration --- */

typedef struct {
  int versioning;          /* -1: never configured, 0: disabled, 1: enabled */
  uint64_t retention_seconds;
  femu_slice_t created, updated, soft_time, retention_time, retention_period;
  const femu_json_val_t *lifecycle, *website;
  bool default_hold;
  femu_slice_t public_access_prevention; /* Empty until explicitly set. */
  int64_t ubla_enabled_at_ms;
  bool has_ubla_enabled_at_ms;
  int uniform_access;      /* -1: never configured, 0 or 1 */
  uint64_t metageneration; /* 1 until a patch */
  femu_slice_t location, storage_class; /* As the creation named them, in upper case; empty for the defaults */
  const femu_json_val_t *cors; /* Absent inherits static rules. An empty array overrides them. */
  femu_slice_t *label_keys;
  femu_slice_t *label_values;
  size_t label_count; /* Sorted by key, each key once */
  size_t label_cap;
} femu_st_bucket_conf_t;

/* The defaults of a bucket nobody configured. */
void femu_st_bucket_conf_init(femu_st_bucket_conf_t *conf);

/* `bkt/{bucket}`. */
bool femu_st_bucket_conf_key(femu_slice_t bucket, femu_arena_t *arena, femu_slice_t *out);

/* Reads a stored record into `conf` (the defaults first). `false` for a record that does not read or out of memory. */
bool femu_st_bucket_conf_parse(femu_slice_t stored, femu_arena_t *arena, femu_st_bucket_conf_t *conf);

/* The record to store. */
bool femu_st_bucket_conf_write(const femu_st_bucket_conf_t *conf, femu_arena_t *arena, femu_slice_t *out);

/* Whether the configuration alone makes the bucket known (`bucket_known`: versioning or uniform access configured). */
bool femu_st_bucket_conf_known(const femu_st_bucket_conf_t *conf);

/* Sets `key` to `value`, or removes it when `remove` (`patch_bucket_labels`). `false` when out of memory. */
bool femu_st_bucket_conf_label(femu_st_bucket_conf_t *conf, femu_slice_t key, femu_slice_t value, bool remove,
                               femu_arena_t *arena);

/* `bucket_etag`: the standard base64 of the protobuf message {1: metageneration}. `out` holds at least 24 bytes. */
size_t femu_st_bucket_etag(uint64_t metageneration, char *out, size_t cap);

/* --- Noncurrent generations --- */

/* `ver/{bucket}/{name}\0{generation}`. */
bool femu_st_version_key(femu_slice_t bucket, femu_slice_t name, uint64_t generation, femu_arena_t *arena,
                         femu_slice_t *out);

/* The first key of the noncurrent generations of `bucket` and the key past them. */
bool femu_st_version_range(femu_slice_t bucket, femu_arena_t *arena, femu_slice_t *lo, femu_slice_t *hi);

/* The name and generation of a key of `bucket`; `false` for a key that is not one. */
bool femu_st_version_key_split(femu_slice_t key, femu_slice_t bucket, femu_slice_t *name, uint64_t *generation);

/* --- The page token of a versions listing (`versions_token`, `versions_cursor`) --- */

typedef struct {
  bool prefix;       /* `p:{prefix}`; otherwise `i:{generation}:{name}` */
  femu_slice_t name; /* The prefix, or the object name */
  uint64_t generation;
} femu_st_version_cursor_t;

/* `false` for a token that names no entry (production answers 400 `Invalid pageToken`). */
bool femu_st_version_cursor_parse(femu_slice_t token, femu_st_version_cursor_t *out);

bool femu_st_version_cursor_format(const femu_st_version_cursor_t *cursor, femu_arena_t *arena, femu_slice_t *out);

/* --- The `fields` partial response (`FieldMask`, `project_fields`) --- */

/* `json` narrowed to the selectors of `spec` (`a,b`, `a/b`, `a(b,c)`, `*`), written compactly. `false` for a body
 * that is not JSON or out of memory. */
bool femu_st_fields_project(femu_slice_t json, femu_slice_t spec, femu_arena_t *arena, femu_slice_t *out);

#endif
