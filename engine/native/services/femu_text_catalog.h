#ifndef FEMU_TEXT_CATALOG_H
#define FEMU_TEXT_CATALOG_H

/* The Enterprise text indexes: the definitions of the index files and of the control API, with their build progress.
 *
 * A published catalog never changes. Every change builds the next one whole and then swaps it in, so a query, a test
 * world or a snapshot that holds an older one keeps it. Build generations come from one counter that only grows, across
 * resets, restores and reloads.
 *
 * A session owns the entries of its projects. Its reset drops the entries the control API added and gives an entry of an
 * index file its declared state back. Its snapshot holds a copy of its own entries alone. An index file read again after
 * a snapshot was taken keeps its new definitions when that snapshot is restored. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_json.h"
#include "femu_services.h"

typedef struct femu_text_build {
  uint64_t generation, processed, total;
  bool captured;        /* `total` is known */
  bool file;            /* Defined by an index file */
  const char *declared; /* The state its file gave an entry the control API changed (static text), else NULL */
  femu_slice_t failure;
} femu_text_build_t;

typedef struct {
  const femu_json_val_t *entry;
  femu_slice_t state; /* The entry's state from now on; empty: as the entry says */
  femu_text_build_t build;
} femu_text_item_t;

typedef struct {
  femu_slice_t project, database, group, id;
} femu_text_name_t;

typedef bool (*femu_text_owner_fn_t)(void *ctx, femu_slice_t project);

/* The Admin API index of an entry, with or without the local wrapper around it. */
const femu_json_val_t *femu_text_index_of(const femu_json_val_t *entry);
/* The parts of the index name. `false`: the entry has no such name. */
bool femu_text_index_name(const femu_json_val_t *entry, femu_text_name_t *out);
femu_slice_t femu_text_index_state(const femu_json_val_t *entry);
bool femu_text_same_index(const femu_text_name_t *a, const femu_text_name_t *b);

/* The live catalog. A catalog that nothing changed since startup has only entries of index files. */
size_t femu_text_catalog_count(const femu_services_t *svc);
femu_text_item_t femu_text_catalog_at(const femu_services_t *svc, size_t i);
uint64_t femu_text_catalog_generation(const femu_services_t *svc);
uint64_t femu_text_catalog_file_loads(const femu_services_t *svc);

/* A catalog that owns copies of everything `items` borrows. NULL: out of memory. */
femu_fs_text_catalog_t *femu_text_catalog_make(const femu_text_item_t *items, size_t count, uint64_t generation,
                                               uint64_t file_loads);
/* Takes the caller's reference. NULL: the live catalog stays. */
void femu_text_catalog_publish(femu_services_t *svc, femu_fs_text_catalog_t *next);

/* Each of these prepares a catalog and changes nothing. `false`: out of memory. `*out` is NULL when there is nothing to
 * hold or to change. */
bool femu_text_catalog_capture(const femu_services_t *svc, femu_text_owner_fn_t owns, void *ctx, femu_fs_text_catalog_t **out);
bool femu_text_catalog_prepare_reset(const femu_services_t *svc, femu_text_owner_fn_t owns, void *ctx, femu_fs_text_catalog_t **out);
bool femu_text_catalog_prepare_restore(const femu_services_t *svc, const femu_fs_text_catalog_t *saved, femu_text_owner_fn_t owns,
                                       void *ctx, femu_fs_text_catalog_t **out);
/* Replaces the entries that the index file of `database` defined with `file`'s. `*skipped` counts the new entries whose
 * ID another definition of the database holds, or that exceed the database's limit. */
bool femu_text_catalog_prepare_reload(const femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                      const femu_json_val_t *file, femu_fs_text_catalog_t **out, size_t *skipped);
uint64_t femu_text_catalog_bytes(const femu_fs_text_catalog_t *cat);

#endif
