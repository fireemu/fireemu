#ifndef FEMU_FIRESTORE_ADMIN_H
#define FEMU_FIRESTORE_ADMIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_services.h"

#define FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS 300LL

/* The Firestore Admin API (`google.firestore.admin.v1.FirestoreAdmin`) for Standard Native databases, as the reference
 * serves it (`crates/fireemu-adapter-grpc/src/admin/`: `rest.rs` routes and database resources, `catalog.rs` the
 * database catalog, `operations.rs` long-running operations, `indexes.rs` / `index_rest.rs` composite indexes):
 *
 * - databases: create (a finished operation), get, list (`showDeleted`), patch (`updateMask`), delete (an operation
 *   that never finishes; a deleted database is listed under its uid with `showDeleted=true`);
 * - indexes: create (an operation; the index builds for 1.5 s, then is READY), get, list (`-` for every group),
 *   delete; the composite indexes of a `firestore.indexes.json` are listed READY;
 * - fields: get, filtered list, and patch TTL policies or single-field index overrides;
 * - operations: get, list (`filter=done=...`), delete, cancel.
 *
 * Every route requires the owner credential (`Bearer owner`). The catalog lives in the services
 * (`svc->fs_admin`, created on first use, freed by `femu_services_destroy`). */

#define FEMU_FS_INDEX_MAX_FIELDS 100U
/* File capacity is independent of the billing-disabled Admin create quota. */
#define FEMU_FS_MAX_COMPOSITE_INDEXES 8192U

typedef enum {
  FEMU_FS_INDEX_ASCENDING = 1,
  FEMU_FS_INDEX_DESCENDING = 2,
  FEMU_FS_INDEX_CONTAINS = 3,
  FEMU_FS_INDEX_VECTOR = 4,
} femu_fs_index_mode_t;

typedef struct {
  char *path; /* canonical field path (heap, NUL-terminated) */
  femu_fs_index_mode_t mode;
  uint32_t dimension; /* `FEMU_FS_INDEX_VECTOR` only */
} femu_fs_index_field_t;

/* One composite index definition (reference `IndexDefinition`); the strings and the field array are owned by the
 * catalog. */
typedef struct {
  char *collection_group;
  bool collection_group_scope; /* `COLLECTION_GROUP`; otherwise `COLLECTION` */
  size_t field_count;
  femu_fs_index_field_t *fields;
} femu_fs_index_def_t;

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

typedef struct femu_fs_admin femu_fs_admin_t;

/* Production's rule for a database id `databases.create` accepts (reference `admin/rest.rs` `valid_database_id`):
 * `(default)`, or 4-63 characters of `[a-z0-9-]` starting with a letter and not ending with a hyphen. */
bool femu_fs_database_id_creatable(femu_slice_t id);

/* Production's refusal text for any other id. */
#define FEMU_FS_DATABASE_ID_RULE "database_id should be 4-63 characters, and valid characters are /[a-z][0-9]-/"

void femu_fs_admin_destroy(femu_fs_admin_t *admin);

/* How long a deleted database id stays taken, in seconds (`firestore.deletedDatabaseIdCooldownSeconds`, 0..300;
 * production's 300 by default). A reset keeps it. */
void femu_fs_admin_set_deleted_id_cooldown(femu_services_t *svc, int64_t seconds);

/* Forgets what requests created (databases, indexes, operations); the configured index files and the cooldown stay. */
void femu_fs_admin_reset(femu_fs_admin_t *a, bool (*includes)(void *, femu_slice_t), void *ctx);

/* One project's part of the catalog (databases, indexes, field overrides, TTL policies, operations) for a named-session
 * snapshot, as a catalog of its own that `femu_fs_admin_destroy` frees; `live` may be NULL. NULL: out of memory. The
 * owners of managed-export buckets are no part of it: they guard other projects. */
femu_fs_admin_t *femu_fs_admin_capture(const femu_fs_admin_t *live, femu_slice_t project);

/* The same for every project `includes` answers true for (the daemon's own snapshots: all but those of the named
 * sessions), or for all of them without a predicate. */
femu_fs_admin_t *femu_fs_admin_capture_where(const femu_fs_admin_t *live, bool (*includes)(void *, femu_slice_t), void *ctx);

/* The whole catalog for a test world (`femu_world_clone.h`): every project's rows, the configured index files, the
 * bucket owners and the counters that make ids. NULL: out of memory. */
femu_fs_admin_t *femu_fs_admin_clone(const femu_fs_admin_t *live);

/* The memory a captured catalog holds, for the snapshot byte budget. */
uint64_t femu_fs_admin_captured_bytes(const femu_fs_admin_t *captured);

/* Does everything of a restore that can fail: `*prepared` is a copy of `captured` and the live catalog has room for it.
 * `false`: out of memory or over the catalog's limits, and nothing changed. */
bool femu_fs_admin_prepare_restore(femu_services_t *svc, const femu_fs_admin_t *captured, femu_slice_t project,
                                   femu_fs_admin_t **prepared);
bool femu_fs_admin_prepare_restore_where(femu_services_t *svc, const femu_fs_admin_t *captured,
                                         bool (*includes)(void *, femu_slice_t), void *ctx, femu_fs_admin_t **prepared);

/* Replaces the project's part of the live catalog with `prepared` and frees it. The counters that make ids stay, so an
 * id given out since the snapshot is not given out again. */
void femu_fs_admin_commit_restore(femu_services_t *svc, femu_slice_t project, femu_fs_admin_t *prepared);
void femu_fs_admin_commit_restore_where(femu_services_t *svc, bool (*includes)(void *, femu_slice_t), void *ctx,
                                        femu_fs_admin_t *prepared);

/* Optional pre-commit hook (used by gRPC adapter to pre-encode protobuf + allocate the gRPC frame
 * before managed operations publish state). Returning false aborts the staged mutation with INTERNAL. */
typedef bool (*femu_fs_admin_precommit_fn)(void *ctx, femu_slice_t json_reply);

/* Serves `method` `path_raw` (`/v1/projects/...`) when it is an Admin route; `false` for any other request. The reply is
 * JSON in `arena`. */
bool femu_fs_admin_http1(femu_services_t *svc,
                         femu_slice_t method,
                         femu_slice_t path_raw,
                         femu_slice_t query_raw,
                         femu_slice_t body,
                         femu_slice_t authorization,
                         femu_i128_t now,
                         femu_arena_t *arena,
                         uint16_t *out_status,
                         femu_slice_t *out_body,
                         bool *out_mutated);

bool femu_fs_admin_http1_ex(femu_services_t *svc,
                            femu_slice_t method,
                            femu_slice_t path_raw,
                            femu_slice_t query_raw,
                            femu_slice_t body,
                            femu_slice_t authorization,
                            femu_i128_t now,
                            femu_arena_t *arena,
                            femu_fs_admin_precommit_fn precommit,
                            void *precommit_ctx,
                            uint16_t *out_status,
                            femu_slice_t *out_body,
                            bool *out_mutated);

/* Serves the gRPC `google.firestore.admin.v1.FirestoreAdmin` and `google.longrunning.Operations` method `path`
 * (`/<service>/<method>`) through `femu_fs_admin_http1`; `false` for another service. The outputs are those of
 * `femu_services_dispatch_grpc_framed` (`out_framed` is `malloc`ed; `out_message` lives in `arena`). */
bool femu_fs_admin_grpc(femu_services_t *svc,
                        femu_slice_t path,
                        femu_slice_t authorization,
                        femu_slice_t pb,
                        femu_i128_t now,
                        femu_arena_t *arena,
                        uint32_t *out_status,
                        const char **out_message,
                        uint8_t **out_framed,
                        size_t *out_framed_len,
                        bool *out_mutated);

/* The REST request (`out_method`, `out_path`, `out_query`, `out_body`, NUL-terminated in `arena`) that
 * `femu_fs_admin_grpc` makes of the gRPC Admin request `pb` to method `path`. `false` for another service;
 * `*out_status` is `FEMU_GRPC_OK` (0) for a request it would make, else the refusal (`out_message`). */
bool femu_fs_admin_grpc_rest_request(femu_slice_t path,
                                     femu_slice_t pb,
                                     femu_arena_t *arena,
                                     uint32_t *out_status,
                                     const char **out_message,
                                     const char **out_method,
                                     const char **out_path,
                                     const char **out_query,
                                     const char **out_body);

/* The proto3 JSON of the Admin message `type_url` (`type.googleapis.com/...`, an `Any` payload, a request body or a
 * list answer) encoded as `pb`, NUL-terminated in `arena`; NULL when the type is unknown or `pb` does not decode. */
const char *femu_fs_admin_grpc_pb_to_json(const char *type_url, femu_slice_t pb, femu_arena_t *arena);

/* The protobuf of the Admin message `type_url` from its JSON `json` (in `arena`); `false` when the type is
 * unknown or the JSON does not parse as an object. */
bool femu_fs_admin_grpc_json_to_pb(const char *type_url, femu_slice_t json, femu_arena_t *arena, femu_slice_t *out_pb);

#define FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE 64U

#define FEMU_FS_MAX_SWEEP_DELETES 1024U
bool femu_fs_admin_sweep_database(femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                  femu_i128_t now, size_t *deleted);
bool femu_fs_admin_ttl_sweep(femu_services_t *svc, femu_slice_t project, femu_i128_t now, size_t *deleted);
bool femu_fs_ttl_expired(const femu_value_t *fields, femu_slice_t path, uint32_t offset, femu_i128_t now);

/* Project-specific TTL catalogs include inherited policies after the first project override. */
typedef struct {
  char *group, *field;
  char offset[16];
  femu_i128_t start;
  uint64_t mono;
} femu_fs_ttl_field_t;

typedef struct femu_fs_ttl_catalog {
  char project[64], database[64];
  size_t count;
  femu_fs_ttl_field_t fields[FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE];
  struct femu_fs_ttl_catalog *next;
} femu_fs_ttl_catalog_t;

bool femu_fs_admin_next_database(const femu_services_t *svc, size_t *cursor, femu_slice_t *database);
const femu_fs_ttl_catalog_t *femu_fs_admin_ttl_catalogs(const femu_services_t *svc);

/* Loads the composite indexes of a `firestore.indexes.json` (`text`, named `path` in messages) as the configured
 * indexes of `database` in every project (reference `control.rs` `parse_indexes_with_notes`, emulator checks: the
 * shape the reference refuses under either profile). `false` with `err` set. A later load for the same database
 * replaces the earlier one. */
bool femu_fs_admin_configure_indexes(femu_services_t *svc,
                                     femu_slice_t database,
                                     femu_slice_t text,
                                     const char *path,
                                     char *err,
                                     size_t err_cap);

bool femu_fs_admin_configure_indexes_counted(femu_services_t *svc,
                                     femu_slice_t database,
                                     femu_slice_t text,
                                     const char *path,
                                     char *err,
                                     size_t err_cap, size_t *search_count);

/* The composite indexes configured for `database` (from its index file): `*out` points into the catalog until the next
 * configuration. 0 when there are none. */
size_t femu_fs_admin_configured_indexes(const femu_services_t *svc,
                                        femu_slice_t database,
                                        const femu_fs_index_def_t **out);

/* The indexes a query on `database` of `project` may use at `now` (reference `local.rs` `planning_indexes`): the
 * index file's composites and field overrides, less those deleted through the Admin API or gone with their database,
 * plus every READY index the Admin API created. Arrays in `arena`; strings point into the catalog until it next
 * changes. `false` when the arena is exhausted. */
bool femu_fs_admin_planning_set(const femu_services_t *svc,
                                femu_slice_t project,
                                femu_slice_t database,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                femu_fs_index_set_t *out);

/* The id of the live index an Admin create still builds whose definition `requirement` names (its first `prefix`
 * fields in any order, `femu_fs_index_answers`), copied to `id` (16 bytes); `false` when there is none (`IndexRegistry::building`). */
bool femu_fs_admin_building_index(const femu_services_t *svc,
                                  femu_slice_t project,
                                  femu_slice_t database,
                                  const femu_fs_index_def_t *requirement,
                                  size_t prefix,
                                  femu_i128_t now,
                                  char id[16]);

/* The id of the most recently deleted index (created or configured) that `requirement` names
 * (`IndexRegistry::deleted`). */
bool femu_fs_admin_deleted_index(const femu_services_t *svc,
                                 femu_slice_t project,
                                 femu_slice_t database,
                                 const femu_fs_index_def_t *requirement,
                                 size_t prefix,
                                 char id[16]);

/* What the catalog says of a data-plane request to `database` of `project` (reference `catalog.rs`
 * `data_plane_refusal`): live (in the catalog), deleted (and not created again), refused by its mode, or unknown (never seen by the Admin
 * API). */
typedef enum {
  FEMU_FS_ADMIN_DB_UNKNOWN = 0,
  FEMU_FS_ADMIN_DB_LIVE = 1,
  FEMU_FS_ADMIN_DB_DELETED = 2,
  /* Created in Datastore mode: the Firestore API refuses it. */
  FEMU_FS_ADMIN_DB_DATASTORE = 3,
  /* An Enterprise database created without Firestore (Native) data access. */
  FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS = 4,
  /* Live for ordinary operations. Only new Listen streams check this setting. */
  FEMU_FS_ADMIN_DB_REALTIME_DISABLED = 5,
} femu_fs_admin_db_state_t;

bool femu_fs_admin_optimistic(const femu_services_t *svc, femu_slice_t project, femu_slice_t database);
femu_fs_admin_db_state_t femu_fs_admin_database_state(const femu_services_t *svc, femu_slice_t project, femu_slice_t database);

#endif
