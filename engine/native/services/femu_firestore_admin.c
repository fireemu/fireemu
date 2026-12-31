#include "femu_json_comment.h"
#include "femu_fs_index_id.h"
#include "femu_fs_scalar.h"
#include "femu_fs_text_scan.h"
#include "femu_format.h"
#include "femu_firestore_admin.h"
#include "femu_gson_scan.h"
#include "femu_google_json.h"
#include "femu_fs_bulk_delete.h"
#include "femu_fs_managed_export.h"
#include "femu_fs_managed_export_codec.h"
#include "femu_fs_index.h"
#include "femu_fs_override_policy.h"
#include "femu_fs_json_syntax.h"
#include "femu_fs_ids.h"
#include "femu_fs_admin_text.h"
#include "femu_fs_admin_scalar.h"
#include "femu_fs_admin_ids.h"
#include "femu_fs_admin_field_input.h"
#include "femu_fs_admin_catalog_clock.h"
#include "femu_fs_admin_catalog_decide.h"
#include "femu_fs_realtime.h"
#include "femu_fs_admin_catalog_names.h"
#include "femu_fs_admin_indexes.h"
#include "femu_fs_admin_operations.h"
#include "femu_fs_admin_snapshot.h"
#include "femu_snapshot_bytes.h"
#include "femu_fs_admin_reply.h"
#include "femu_fs_admin_batch.h"
#include "femu_fs_admin_batch_time.h"
#include "femu_fs_admin_batch_status.h"
#include "femu_fs_admin_modes.h"
#include "femu_fs_admin_ttl.h"
#include "femu_fs_admin_fields.h"
#include "femu_fs_admin_routes.h"
#include "femu_fs_admin_config.h"
#include "femu_fs_managed_wire.h"
#include "femu_svc_same.h"
#include "femu_svc_split.h"
#include "femu_fs_index_rules.h"
#include "femu_storage_conditions.h"
#include "femu_svc_text_out.h"
#include "femu_storage_base64.h"
#include "femu_storage_varint.h"
#include "femu_text_slice.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

#include <inttypes.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "femu_clock.h"
#include "femu_crypto.h"
#include "femu_json.h"
#include "femu_server.h"
#include "femu_services_internal.h"
#include "femu_wire.h"

/* Reference `crates/fireemu-adapter-grpc/src/admin/`: `rest.rs` (routes, `database_json`, `parse_create`,
 * `update_mask`, `delete_database`), `catalog.rs` (`AdminCatalog`, uids, the 300-second id cooldown), `operations.rs`
 * (`OperationStore::record`, `opaque_id`, the routes), `indexes.rs` (`IndexRegistry`, `encode_index_id`,
 * `with_implied_name`, `is_index_id`, the 1.5-second build), `index_rest.rs` (`parse_index`, `index_json`,
 * `operation_json`), `locations.rs` (`locations.json`). */

#define FSA_ID_MAX 64U
#define FSA_UID_LEN 36U
#define FSA_VERSION_RETENTION_SECONDS 3600LL
#define FSA_OPERATIONS_PER_DATABASE 128U
/* Local bounds the reference does not have: what one daemon keeps. */
#define FSA_MAX_DATABASES 1024U
#define FSA_MAX_DELETED 4096U
#define FSA_MAX_INDEXES 8192U
#define FSA_MAX_OPERATIONS (1U << 20)
#define FSA_MAX_CONFIGURED_FILES 101U

typedef enum { FSA_NATIVE = 0, FSA_DATASTORE = 1 } fsa_type_t;
typedef enum { FSA_STANDARD = 0, FSA_ENTERPRISE = 1 } fsa_edition_t;
typedef enum { FSA_REALTIME_DISABLED = 0, FSA_REALTIME_ENABLED = 1 } fsa_realtime_mode_t;
typedef enum { FSA_PESSIMISTIC = 0, FSA_OPTIMISTIC = 1, FSA_OPTIMISTIC_EG = 2 } fsa_concurrency_t;

_Static_assert(FSA_MAX_CONFIGURED_FILES == 101U, "Configuration slot bound");
_Static_assert(FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE == 64U && FEMU_FS_MAX_SWEEP_DELETES == 1024U, "TTL catalog and sweep bounds");
_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3 &&
                   FEMU_JSON_STRING == 4 && FEMU_JSON_UINT64 == 7, "Admin scalar JSON tags");
_Static_assert(FSA_NATIVE == 0 && FSA_DATASTORE == 1 && FSA_STANDARD == 0 && FSA_ENTERPRISE == 1, "Database modes");
_Static_assert(FSA_REALTIME_DISABLED == 0 && FSA_REALTIME_ENABLED == 1, "Realtime update modes");
_Static_assert(FSA_PESSIMISTIC == 0 && FSA_OPTIMISTIC == 1 && FSA_OPTIMISTIC_EG == 2, "Concurrency modes");
_Static_assert(FSA_MAX_DATABASES == 1024 && FEMU_FS_MAX_DECLARED_DATABASES == 100, "Database cursor bounds");
_Static_assert(FEMU_FS_INDEX_MAX_FIELDS == 100 && FEMU_FS_MAX_COMPOSITE_INDEXES == FSA_MAX_INDEXES, "Index limits");
_Static_assert(FEMU_FS_INDEX_ASCENDING == 1 && FEMU_FS_INDEX_DESCENDING == 2 && FEMU_FS_INDEX_CONTAINS == 3 &&
                   FEMU_FS_INDEX_VECTOR == 4, "Field mode ordinals");
_Static_assert(FSA_OPERATIONS_PER_DATABASE == 128, "Per-database operation retention");

typedef struct {
  char project[FSA_ID_MAX];
  char database[FSA_ID_MAX];
  char uid[FSA_UID_LEN + 1U];
  femu_i128_t create_time;
  femu_i128_t update_time;
  char location[40];
  fsa_type_t type;
  fsa_edition_t edition;
  fsa_concurrency_t concurrency;
  fsa_realtime_mode_t realtime_updates_mode;
  bool native_data_access;
  bool mongodb_data_access;
  bool delete_protection;
  bool free_tier;
  /* A tombstone: `delete_time` is when. */
  femu_i128_t delete_time;
} fsa_db_t;

typedef enum {
  FSA_OP_CREATE_DB,
  FSA_OP_UPDATE_DB,
  FSA_OP_DELETE_DB,
  FSA_OP_INDEX,
  FSA_OP_BULK_DELETE,
  FSA_OP_EXPORT,
  FSA_OP_IMPORT,
  FSA_OP_FIELD
} fsa_op_kind_t;

_Static_assert(FSA_OP_INDEX == 3 && FSA_OP_BULK_DELETE == 4 && FSA_OP_EXPORT == 5 && FSA_OP_IMPORT == 6 &&
                   FSA_OP_FIELD == 7, "Listable operation kinds");
_Static_assert(FSA_OP_CREATE_DB == 0 && FSA_OP_DELETE_DB == 2, "Operation identifier widths");

typedef struct {
  char project[FSA_ID_MAX];
  char database[FSA_ID_MAX];
  char id[96];
  char alias[96]; /* a delete's long name; empty otherwise */
  fsa_op_kind_t kind;
  char *field_group;
  size_t progress_at;
  femu_i128_t start;
  uint64_t mono;
  char *initial; /* JSON (heap) */
  char *current; /* JSON (heap); an index operation is computed from its index */
  char index_id[16];
  bool deleted; /* removed by `operations.delete` (its id is remembered) */
} fsa_op_t;

typedef struct {
  char project[FSA_ID_MAX];
  char database[FSA_ID_MAX];
  char id[16];
  femu_fs_index_def_t def;
  femu_i128_t start_time;
  uint64_t started_mono_ns;
  char operation[96];
  bool configured; /* a withdrawn configured index (kept for `deleted`) */
  bool deleted;
  uint64_t deleted_seq; /* the order of deletes (`IndexRegistry::deleted` takes the latest) */
} fsa_index_t;

typedef struct {
  char database[FSA_ID_MAX];
  size_t count;
  femu_fs_index_def_t *defs;
  /* The file's single-field overrides (heap strings and modes). */
  femu_fs_ttl_catalog_t shared_ttl;
  size_t override_count;
  femu_fs_field_override_t *overrides;
} fsa_configured_t;

/* A configured index withdrawn by a delete in one project's database. */
typedef struct {
  char project[FSA_ID_MAX];
  char database[FSA_ID_MAX];
  char id[16];
  uint64_t seq; /* the order of deletes */
} fsa_withdrawn_t;

typedef struct fsa_override {
  char project[FSA_ID_MAX], database[FSA_ID_MAX];
  femu_i128_t start;
  uint64_t mono;
  bool enabled, previous_enabled;
  femu_fs_field_override_t value, previous, before;
  femu_fs_sf_mode_t modes[6], applied[6];
  struct fsa_override *next;
  femu_fs_sf_mode_t prior[];
} fsa_override_t;

static void fsa_override_free(fsa_override_t *p) {
  if (!p) return;
  free((void *)p->value.collection_group);
  free((void *)p->value.field);
  free(p);
}

struct femu_fs_admin {
  fsa_override_t *fields;
  femu_fs_ttl_catalog_t *ttl;
  int64_t cooldown_seconds;
  bool started;
  femu_i128_t created_at;
  uint64_t uid_seed;
  uint64_t index_seed;
  uint64_t op_ordinal;
  size_t db_count, db_cap;
  fsa_db_t *dbs;
  size_t deleted_count, deleted_cap;
  fsa_db_t *deleted;
  size_t op_count, op_cap;
  fsa_op_t *ops;
  size_t index_count, index_cap;
  fsa_index_t *indexes;
  size_t withdrawn_count, withdrawn_cap;
  fsa_withdrawn_t *withdrawn;
  /* Databases whose configured indexes were dropped with the database (`drop_database`). */
  size_t dropped_count, dropped_cap;
  fsa_withdrawn_t *dropped;
  size_t configured_count;
  size_t configured_capacity;
  fsa_configured_t *configured;
  uint64_t delete_seq;
  /* Custom bucket -> owning project for managed export/import isolation (`managed_storage.rs`). */
  struct fsa_bucket_owner_s {
    char bucket[256];
    char project[FSA_ID_MAX];
  } *bucket_owners;
  size_t bucket_owner_count, bucket_owner_cap;
};

/* --- Small helpers --- */

static bool fsa_grow(void **items, size_t *cap, size_t count, size_t size, size_t max) {
  if (count < *cap) return true;
  if (count >= max) return false;
  size_t next = femu_fs_next_capacity(*cap, max);
  size_t bytes = femu_fs_batch_bytes(next, size, SIZE_MAX);
  if (bytes == 0U) return false;
  void *p = realloc(*items, bytes);
  if (p == NULL) return false;
  *items = p;
  *cap = next;
  return true;
}

static bool fsa_eq(const char *a, femu_slice_t b) {
  return femu_svc_same((const uint8_t *)a, strlen(a), b.len ? b.ptr : (const uint8_t *)"", b.len);
}

static uint64_t fsa_mono_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0U;
  return femu_fs_catalog_mono((uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
}

static void fsa_def_free(femu_fs_index_def_t *d) {
  for (size_t i = 0U; i < d->field_count; i++) free(d->fields[i].path);
  free(d->fields);
  free(d->collection_group);
  memset(d, 0, sizeof(*d));
}

static bool fsa_def_eq(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b) {
  if (!femu_fs_catalog_def_header(strcmp(a->collection_group, b->collection_group) == 0, a->collection_group_scope,
                                  b->collection_group_scope, a->field_count, b->field_count)) {
    return false;
  }
  for (size_t i = 0U; i < a->field_count; i++) {
    if (!femu_fs_catalog_field_kind(a->fields[i].mode, a->fields[i].dimension, b->fields[i].mode, b->fields[i].dimension) ||
        strcmp(a->fields[i].path, b->fields[i].path) != 0) {
      return false;
    }
  }
  return true;
}

bool femu_fs_database_id_creatable(femu_slice_t id) { return femu_fs_creatable_database_id(id.ptr, id.len); }

/* --- Catalog life cycle --- */

static void fsa_op_free(fsa_op_t *op) {
  free(op->field_group);
  op->field_group = NULL;
  free(op->initial);
  free(op->current);
  op->initial = NULL;
  op->current = NULL;
}

static bool fsa_was_deleted(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database);

bool femu_fs_admin_next_database(const femu_services_t *svc, size_t *cursor, femu_slice_t *database) {
  const femu_fs_admin_t *admin = svc->fs_admin;
  size_t live = admin ? admin->db_count : 0U;
  for (;;) {
    size_t idx;
    uint32_t source = femu_fs_catalog_next(live, svc->fs_declared_db_count, cursor, &idx);
    if (source == 0U) return false;
    if (source == 1U) {
      *database = femu_slice_from_cstr(admin->dbs[idx].database);
      return true;
    }
    femu_slice_t declared = femu_slice_from_bytes((const uint8_t *)svc->fs_declared_db[idx],
                                                  svc->fs_declared_db_len[idx]);
    if (admin && fsa_was_deleted(admin, svc->project_id, declared)) continue;
    *database = declared;
    return true;
  }
}

const femu_fs_ttl_catalog_t *femu_fs_admin_ttl_catalogs(const femu_services_t *svc) {
  return svc->fs_admin ? svc->fs_admin->ttl : NULL;
}

static void fsa_ttl_clear(femu_fs_ttl_catalog_t *catalog) {
  for (size_t i = 0; i < catalog->count; ++i) {
    free(catalog->fields[i].group);
    free(catalog->fields[i].field);
  }
  catalog->count = 0;
}

static void fsa_ttl_drop(femu_fs_ttl_catalog_t **link) {
  femu_fs_ttl_catalog_t *old = *link;
  *link = old->next;
  fsa_ttl_clear(old);
  free(old);
}

void femu_fs_admin_reset(femu_fs_admin_t *a, bool (*includes)(void *, femu_slice_t), void *ctx) {
  if (a == NULL) return;
  /* Compact each owning array in order. Only the retained prefix owns payloads after this pass. */
#define SELECTED(row) (!includes || includes(ctx, femu_slice_from_cstr((row).project)))
#define FILTER(rows, count, release) do { \
    size_t kept = 0U; \
    for (size_t i = 0U; i < a->count; i++) { \
      if (SELECTED(a->rows[i])) { release; } \
      else a->rows[kept++] = a->rows[i]; \
    } \
    a->count = kept; \
  } while (0)
  FILTER(dbs, db_count, (void)0);
  FILTER(deleted, deleted_count, (void)0);
  FILTER(ops, op_count, fsa_op_free(&a->ops[i]));
  FILTER(indexes, index_count, fsa_def_free(&a->indexes[i].def));
  FILTER(withdrawn, withdrawn_count, (void)0);
  FILTER(dropped, dropped_count, (void)0);
  FILTER(bucket_owners, bucket_owner_count, (void)0);
#undef FILTER
  for (fsa_override_t **link = &a->fields; *link;) {
    fsa_override_t *p = *link;
    if (SELECTED(*p)) {
      *link = p->next;
      fsa_override_free(p);
    } else link = &p->next;
  }
  for (femu_fs_ttl_catalog_t **link = &a->ttl; *link;) {
    if (SELECTED(**link)) fsa_ttl_drop(link);
    else link = &(*link)->next;
  }
#undef SELECTED
  if (includes) return;
  free(a->dbs);
  free(a->deleted);
  free(a->ops);
  free(a->indexes);
  free(a->withdrawn);
  free(a->dropped);
  free(a->bucket_owners);
  a->dbs = NULL;
  a->deleted = NULL;
  a->ops = NULL;
  a->indexes = NULL;
  a->withdrawn = NULL;
  a->dropped = NULL;
  a->bucket_owners = NULL;
  a->bucket_owner_count = a->bucket_owner_cap = 0U;
  a->db_count = a->db_cap = a->deleted_count = a->deleted_cap = a->op_count = a->op_cap = 0U;
  a->index_count = a->index_cap = a->withdrawn_count = a->withdrawn_cap = a->dropped_count = a->dropped_cap = 0U;
  a->started = false;
}

static void fsa_overrides_free(femu_fs_field_override_t *o, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    free((void *)o[i].collection_group);
    free((void *)o[i].field);
    free((void *)o[i].modes);
  }
  free(o);
}

void femu_fs_admin_destroy(femu_fs_admin_t *a) {
  if (a == NULL) return;
  femu_fs_admin_reset(a, NULL, NULL);
  for (size_t i = 0U; i < a->configured_count; i++) {
    for (size_t k = 0U; k < a->configured[i].count; k++) fsa_def_free(&a->configured[i].defs[k]);
    free(a->configured[i].defs);
    fsa_ttl_clear(&a->configured[i].shared_ttl);
    fsa_overrides_free(a->configured[i].overrides, a->configured[i].override_count);
  }
  free(a->configured);
  free(a);
}

static femu_fs_admin_t *fsa_of(femu_services_t *svc) {
  if (svc->fs_admin == NULL) {
    svc->fs_admin = (femu_fs_admin_t *)calloc(1U, sizeof(femu_fs_admin_t));
    if (svc->fs_admin == NULL) return NULL;
    svc->fs_admin->uid_seed = 0x41444d494e554944ULL;
    svc->fs_admin->cooldown_seconds = FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS;
    svc->fs_admin->index_seed = 0x1d3e5a1700000001ULL;
  }
  return svc->fs_admin;
}

/* `opaque_id` (`operations.rs`): URL-safe base64 of SHA-256 digests of the seed and a counter, cut to `length`. */
static void fsa_opaque_id(const char *seed, size_t length, char *out) {
  size_t o = 0U;
  for (uint32_t counter = 0U; o < length; counter++) {
    femu_sha256_ctx_t ctx;
    femu_sha256_init(&ctx);
    static const char k_tag[] = "fireemu:admin-operation:";
    femu_sha256_update(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1U);
    femu_sha256_update(&ctx, (const uint8_t *)seed, strlen(seed));
    uint8_t be[4];
    femu_storage_be32_put(counter, be);
    femu_sha256_update(&ctx, be, 4U);
    uint8_t d[FEMU_SHA256_DIGEST_BYTES];
    femu_sha256_final(&ctx, d);
    uint8_t text[43];
    size_t chars = femu_svc_base64url(d, sizeof(d), text);
    o = femu_fs_admin_digest_chunk((uint8_t *)out, length, o, text, chars);
  }
  out[o] = '\0';
}

/* --- Locations (`locations.json`: the regions and multi-regions Firestore offers) --- */

static const struct { const char *id, *fields; } k_locations[] = {
    {"eur3", "\"locationId\":\"eur3\",\"displayName\":\"Europe\",\"labels\":{\"appengine.googleapis.com/geo\":\"europe-west\",\"cloud.googleapis.com/location\":\"eur3\",\"cloud.googleapis.com/geo\":\"eur3\"}"},
    {"nam5", "\"locationId\":\"nam5\",\"displayName\":\"United States\",\"labels\":{\"appengine.googleapis.com/geo\":\"us-central\",\"cloud.googleapis.com/location\":\"nam5\",\"cloud.googleapis.com/geo\":\"nam5\"}"},
    {"nam7", "\"locationId\":\"nam7\",\"displayName\":\"United States\",\"labels\":{\"cloud.googleapis.com/location\":\"nam7\",\"cloud.googleapis.com/geo\":\"nam7\"}"},
    {"africa-south1", "\"locationId\":\"africa-south1\",\"displayName\":\"Johannesburg\",\"labels\":{\"cloud.googleapis.com/location\":\"africa-south1\",\"cloud.googleapis.com/region\":\"africa-south1\"}"},
    {"asia-east1", "\"locationId\":\"asia-east1\",\"displayName\":\"Taiwan\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-east1\",\"cloud.googleapis.com/location\":\"asia-east1\",\"cloud.googleapis.com/region\":\"asia-east1\"}"},
    {"asia-east2", "\"locationId\":\"asia-east2\",\"displayName\":\"Hong Kong\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-east2\",\"cloud.googleapis.com/location\":\"asia-east2\",\"cloud.googleapis.com/region\":\"asia-east2\"}"},
    {"asia-northeast1", "\"locationId\":\"asia-northeast1\",\"displayName\":\"Tokyo\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-northeast1\",\"cloud.googleapis.com/location\":\"asia-northeast1\",\"cloud.googleapis.com/region\":\"asia-northeast1\"}"},
    {"asia-northeast2", "\"locationId\":\"asia-northeast2\",\"displayName\":\"Osaka\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-northeast2\",\"cloud.googleapis.com/location\":\"asia-northeast2\",\"cloud.googleapis.com/region\":\"asia-northeast2\"}"},
    {"asia-northeast3", "\"locationId\":\"asia-northeast3\",\"displayName\":\"Seoul\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-northeast3\",\"cloud.googleapis.com/location\":\"asia-northeast3\",\"cloud.googleapis.com/region\":\"asia-northeast3\"}"},
    {"asia-south1", "\"locationId\":\"asia-south1\",\"displayName\":\"Mumbai\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-south1\",\"cloud.googleapis.com/location\":\"asia-south1\",\"cloud.googleapis.com/region\":\"asia-south1\"}"},
    {"asia-south2", "\"locationId\":\"asia-south2\",\"displayName\":\"Delhi\",\"labels\":{\"cloud.googleapis.com/location\":\"asia-south2\",\"cloud.googleapis.com/region\":\"asia-south2\"}"},
    {"asia-southeast1", "\"locationId\":\"asia-southeast1\",\"displayName\":\"Singapore\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-southeast1\",\"cloud.googleapis.com/location\":\"asia-southeast1\",\"cloud.googleapis.com/region\":\"asia-southeast1\"}"},
    {"asia-southeast2", "\"locationId\":\"asia-southeast2\",\"displayName\":\"Jakarta\",\"labels\":{\"appengine.googleapis.com/region\":\"asia-southeast2\",\"cloud.googleapis.com/location\":\"asia-southeast2\",\"cloud.googleapis.com/region\":\"asia-southeast2\"}"},
    {"asia-southeast3", "\"locationId\":\"asia-southeast3\",\"displayName\":\"Bangkok\",\"labels\":{\"cloud.googleapis.com/location\":\"asia-southeast3\",\"cloud.googleapis.com/region\":\"asia-southeast3\"}"},
    {"australia-southeast1", "\"locationId\":\"australia-southeast1\",\"displayName\":\"Sydney\",\"labels\":{\"appengine.googleapis.com/region\":\"australia-southeast1\",\"cloud.googleapis.com/location\":\"australia-southeast1\",\"cloud.googleapis.com/region\":\"australia-southeast1\"}"},
    {"australia-southeast2", "\"locationId\":\"australia-southeast2\",\"displayName\":\"Melbourne\",\"labels\":{\"cloud.googleapis.com/location\":\"australia-southeast2\",\"cloud.googleapis.com/region\":\"australia-southeast2\"}"},
    {"europe-central2", "\"locationId\":\"europe-central2\",\"displayName\":\"Warsaw\",\"labels\":{\"appengine.googleapis.com/region\":\"europe-central2\",\"cloud.googleapis.com/location\":\"europe-central2\",\"cloud.googleapis.com/region\":\"europe-central2\"}"},
    {"europe-north1", "\"locationId\":\"europe-north1\",\"displayName\":\"Finland\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-north1\",\"cloud.googleapis.com/region\":\"europe-north1\"}"},
    {"europe-north2", "\"locationId\":\"europe-north2\",\"displayName\":\"Stockholm\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-north2\",\"cloud.googleapis.com/region\":\"europe-north2\"}"},
    {"europe-southwest1", "\"locationId\":\"europe-southwest1\",\"displayName\":\"Madrid\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-southwest1\",\"cloud.googleapis.com/region\":\"europe-southwest1\"}"},
    {"europe-west1", "\"locationId\":\"europe-west1\",\"displayName\":\"Belgium\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west1\",\"cloud.googleapis.com/region\":\"europe-west1\"}"},
    {"europe-west10", "\"locationId\":\"europe-west10\",\"displayName\":\"Berlin\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west10\",\"cloud.googleapis.com/region\":\"europe-west10\"}"},
    {"europe-west12", "\"locationId\":\"europe-west12\",\"displayName\":\"Turin\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west12\",\"cloud.googleapis.com/region\":\"europe-west12\"}"},
    {"europe-west2", "\"locationId\":\"europe-west2\",\"displayName\":\"London\",\"labels\":{\"appengine.googleapis.com/region\":\"europe-west2\",\"cloud.googleapis.com/location\":\"europe-west2\",\"cloud.googleapis.com/region\":\"europe-west2\"}"},
    {"europe-west3", "\"locationId\":\"europe-west3\",\"displayName\":\"Frankfurt\",\"labels\":{\"appengine.googleapis.com/region\":\"europe-west3\",\"cloud.googleapis.com/location\":\"europe-west3\",\"cloud.googleapis.com/region\":\"europe-west3\"}"},
    {"europe-west4", "\"locationId\":\"europe-west4\",\"displayName\":\"Netherlands\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west4\",\"cloud.googleapis.com/region\":\"europe-west4\"}"},
    {"europe-west6", "\"locationId\":\"europe-west6\",\"displayName\":\"Zurich\",\"labels\":{\"appengine.googleapis.com/region\":\"europe-west6\",\"cloud.googleapis.com/location\":\"europe-west6\",\"cloud.googleapis.com/region\":\"europe-west6\"}"},
    {"europe-west8", "\"locationId\":\"europe-west8\",\"displayName\":\"Milan\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west8\",\"cloud.googleapis.com/region\":\"europe-west8\"}"},
    {"europe-west9", "\"locationId\":\"europe-west9\",\"displayName\":\"Paris\",\"labels\":{\"cloud.googleapis.com/location\":\"europe-west9\",\"cloud.googleapis.com/region\":\"europe-west9\"}"},
    {"me-central1", "\"locationId\":\"me-central1\",\"displayName\":\"Doha\",\"labels\":{\"cloud.googleapis.com/location\":\"me-central1\",\"cloud.googleapis.com/region\":\"me-central1\"}"},
    {"me-central2", "\"locationId\":\"me-central2\",\"displayName\":\"Dammam\",\"labels\":{\"cloud.googleapis.com/location\":\"me-central2\",\"cloud.googleapis.com/region\":\"me-central2\"}"},
    {"me-west1", "\"locationId\":\"me-west1\",\"displayName\":\"Tel Aviv\",\"labels\":{\"cloud.googleapis.com/location\":\"me-west1\",\"cloud.googleapis.com/region\":\"me-west1\"}"},
    {"northamerica-northeast1", "\"locationId\":\"northamerica-northeast1\",\"displayName\":\"Montréal\",\"labels\":{\"appengine.googleapis.com/region\":\"northamerica-northeast1\",\"cloud.googleapis.com/location\":\"northamerica-northeast1\",\"cloud.googleapis.com/region\":\"northamerica-northeast1\"}"},
    {"northamerica-northeast2", "\"locationId\":\"northamerica-northeast2\",\"displayName\":\"Toronto\",\"labels\":{\"cloud.googleapis.com/location\":\"northamerica-northeast2\",\"cloud.googleapis.com/region\":\"northamerica-northeast2\"}"},
    {"northamerica-south1", "\"locationId\":\"northamerica-south1\",\"displayName\":\"Mexico\",\"labels\":{\"cloud.googleapis.com/location\":\"northamerica-south1\",\"cloud.googleapis.com/region\":\"northamerica-south1\"}"},
    {"southamerica-east1", "\"locationId\":\"southamerica-east1\",\"displayName\":\"São Paulo\",\"labels\":{\"appengine.googleapis.com/region\":\"southamerica-east1\",\"cloud.googleapis.com/location\":\"southamerica-east1\",\"cloud.googleapis.com/region\":\"southamerica-east1\"}"},
    {"southamerica-west1", "\"locationId\":\"southamerica-west1\",\"displayName\":\"Santiago\",\"labels\":{\"cloud.googleapis.com/location\":\"southamerica-west1\",\"cloud.googleapis.com/region\":\"southamerica-west1\"}"},
    {"us-central1", "\"locationId\":\"us-central1\",\"displayName\":\"Iowa\",\"labels\":{\"cloud.googleapis.com/location\":\"us-central1\",\"cloud.googleapis.com/region\":\"us-central1\"}"},
    {"us-east1", "\"locationId\":\"us-east1\",\"displayName\":\"South Carolina\",\"labels\":{\"appengine.googleapis.com/region\":\"us-east1\",\"cloud.googleapis.com/location\":\"us-east1\",\"cloud.googleapis.com/region\":\"us-east1\"}"},
    {"us-east4", "\"locationId\":\"us-east4\",\"displayName\":\"Northern Virginia\",\"labels\":{\"appengine.googleapis.com/region\":\"us-east4\",\"cloud.googleapis.com/location\":\"us-east4\",\"cloud.googleapis.com/region\":\"us-east4\"}"},
    {"us-east5", "\"locationId\":\"us-east5\",\"displayName\":\"Columbus\",\"labels\":{\"cloud.googleapis.com/location\":\"us-east5\",\"cloud.googleapis.com/region\":\"us-east5\"}"},
    {"us-south1", "\"locationId\":\"us-south1\",\"displayName\":\"Dallas\",\"labels\":{\"cloud.googleapis.com/location\":\"us-south1\",\"cloud.googleapis.com/region\":\"us-south1\"}"},
    {"us-west1", "\"locationId\":\"us-west1\",\"displayName\":\"Oregon\",\"labels\":{\"appengine.googleapis.com/region\":\"us-west1\",\"cloud.googleapis.com/location\":\"us-west1\",\"cloud.googleapis.com/region\":\"us-west1\"}"},
    {"us-west2", "\"locationId\":\"us-west2\",\"displayName\":\"Los Angeles\",\"labels\":{\"appengine.googleapis.com/region\":\"us-west2\",\"cloud.googleapis.com/location\":\"us-west2\",\"cloud.googleapis.com/region\":\"us-west2\"}"},
    {"us-west3", "\"locationId\":\"us-west3\",\"displayName\":\"Salt Lake City\",\"labels\":{\"appengine.googleapis.com/region\":\"us-west3\",\"cloud.googleapis.com/location\":\"us-west3\",\"cloud.googleapis.com/region\":\"us-west3\"}"},
    {"us-west4", "\"locationId\":\"us-west4\",\"displayName\":\"Las Vegas\",\"labels\":{\"appengine.googleapis.com/region\":\"us-west4\",\"cloud.googleapis.com/location\":\"us-west4\",\"cloud.googleapis.com/region\":\"us-west4\"}"},
};

static bool fsa_location_exists(femu_slice_t location) {
  for (size_t i = 0U; i < sizeof(k_locations) / sizeof(k_locations[0]); i++) {
    if (fsa_eq(k_locations[i].id, location)) return true;
  }
  return false;
}

/* --- Replies --- */

typedef struct {
  femu_arena_t *arena;
  uint16_t *status;
  femu_slice_t *body;
} fsa_reply_t;

static uint16_t fsa_http_status(const char *code) {
  static const char *const codes[] = {
    "INVALID_ARGUMENT", "FAILED_PRECONDITION", "PERMISSION_DENIED", "NOT_FOUND", "ALREADY_EXISTS",
    "ABORTED", "RESOURCE_EXHAUSTED", "INTERNAL", "UNIMPLEMENTED"
  };
  _Static_assert(sizeof(codes) / sizeof(codes[0]) == 9, "Admin error status table");
  size_t i = 0U;
  while (i < sizeof(codes) / sizeof(codes[0]) && !femu_svc_text_is((const uint8_t *)code, (const uint8_t *)codes[i], strlen(codes[i]))) i++;
  return femu_fs_catalog_http_status(i);
}

/* `{"error":{"code":..,"message":..,"status":..[,"details":<details_json>]}}` (`rest/mod.rs` `error_response`). */
static bool fsa_error_details(fsa_reply_t *r, const char *code, const char *message, const char *details_json) {
  uint16_t http = fsa_http_status(code);
  femu_sbuf_t b;
  femu_sbuf_init(&b, r->arena, 256U);
  char head[48];
  (void)snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)http);
  (void)femu_sbuf_puts(&b, head);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, ",\"status\":\"");
  (void)femu_sbuf_puts(&b, code);
  (void)femu_sbuf_puts(&b, "\"");
  if (details_json != NULL) {
    (void)femu_sbuf_puts(&b, ",\"details\":");
    (void)femu_sbuf_puts(&b, details_json);
  }
  (void)femu_sbuf_puts(&b, "}}");
  *r->status = http;
  if (!femu_sbuf_finish_arena(&b, r->body)) {
    *r->status = 500U;
    *r->body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"Out of memory\",\"status\":\"INTERNAL\"}}");
  }
  return true;
}

static bool fsa_error(fsa_reply_t *r, const char *code, const char *message) {
  return fsa_error_details(r, code, message, NULL);
}

/* A refusal that echoes `value` whole between `before` and `after` (the reference formats the value into the text). */
static bool fsa_error_echo(fsa_reply_t *r, const char *code, const char *before, femu_slice_t value, const char *after) {
  femu_sbuf_t m;
  const char *visible = femu_visible_text(r->arena, value);
  size_t visible_len = strlen(visible);
  size_t size = femu_fs_catalog_echo_size(strlen(before), visible_len, strlen(after), SIZE_MAX);
  if (size == 0U) return fsa_error(r, "INTERNAL", "Out of memory");
  femu_sbuf_init(&m, r->arena, size);
  (void)femu_sbuf_puts(&m, before);
  (void)femu_sbuf_puts(&m, visible);
  (void)femu_sbuf_puts(&m, after);
  (void)femu_sbuf_put_byte(&m, '\0');
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&m, &text)) return fsa_error(r, "INTERNAL", "Out of memory");
  return fsa_error(r, code, (const char *)text.ptr);
}

static bool fsa_errorf(fsa_reply_t *r, const char *code, const char *fmt, ...) __attribute__((format(FEMU_PRINTF_FMT, 3, 4)));
static bool fsa_errorf(fsa_reply_t *r, const char *code, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  femu_slice_t text = femu_format(r->arena, true, fmt, ap);
  va_end(ap);
  return text.ptr != NULL ? fsa_error(r, code, (const char *)text.ptr) : fsa_error(r, "INTERNAL", "Out of memory");
}

/* A `BadRequest` refusal naming `field` (`index_rest.rs` `violation`, `rest.rs` `invalid_enum`). */
static bool fsa_violation(fsa_reply_t *r, const char *field, const char *message) {
  femu_sbuf_t d;
  femu_sbuf_init(&d, r->arena, 256U);
  (void)femu_sbuf_puts(&d, "[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":");
  (void)femu_sbuf_put_json_str(&d, femu_slice_from_cstr(field));
  (void)femu_sbuf_puts(&d, ",\"description\":");
  (void)femu_sbuf_put_json_str(&d, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&d, "}]}]");
  (void)femu_sbuf_put_byte(&d, '\0');
  femu_slice_t details;
  if (!femu_sbuf_finish_arena(&d, &details)) return fsa_error(r, "INTERNAL", "Out of memory");
  return fsa_error_details(r, "INVALID_ARGUMENT", message, (const char *)details.ptr);
}

static bool fsa_ok_cstr(fsa_reply_t *r, const char *json) {
  femu_slice_t out = femu_svc_arena_dup(r->arena, femu_slice_from_cstr(json));
  return fsa_ok(r->status, &r->body->ptr, &r->body->len, out.ptr, out.len);
}

static void fsa_put_time(femu_sbuf_t *b, femu_i128_t t) {
  char buf[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(t, true, buf, NULL) != FEMU_CLOCK_OK) memcpy(buf, "1970-01-01T00:00:00Z", 21U);
  (void)femu_sbuf_put_byte(b, '"');
  (void)femu_sbuf_puts(b, buf);
  (void)femu_sbuf_put_byte(b, '"');
}

/* A JSON value written back as text (`{value}` in the reference's enum refusal: `serde_json`'s `Display`). */
static bool fsa_value_text(const femu_json_val_t *v, femu_arena_t *arena, char *out, size_t cap) {
  femu_slice_t text;
  if (femu_json_write(v, arena, &text) != FEMU_JSON_OK) return false;
  return femu_svc_copy_text((uint8_t *)out, cap, text.ptr, text.len);
}

/* --- Databases --- */

/* `database_json`: the resource, `deleted` adding what a tombstone carries. The etag is a digest of the resource and
 * the read instant (production's changes on every read). */
static bool fsa_database_json(femu_sbuf_t *b, const fsa_db_t *d, femu_i128_t now, bool deleted, bool with_type) {
  femu_arena_t *arena = b->arena;
  femu_sbuf_t r;
  femu_sbuf_init(&r, arena, 1024U);
  (void)femu_sbuf_puts(&r, "{\"name\":\"projects/");
  (void)femu_sbuf_puts(&r, d->project);
  (void)femu_sbuf_puts(&r, "/databases/");
  (void)femu_sbuf_puts(&r, deleted ? d->uid : d->database);
  (void)femu_sbuf_puts(&r, "\",\"uid\":\"");
  (void)femu_sbuf_puts(&r, d->uid);
  (void)femu_sbuf_puts(&r, "\",\"createTime\":");
  fsa_put_time(&r, d->create_time);
  (void)femu_sbuf_puts(&r, ",\"updateTime\":");
  fsa_put_time(&r, d->update_time);
  if (deleted) {
    (void)femu_sbuf_puts(&r, ",\"deleteTime\":");
    fsa_put_time(&r, d->delete_time);
  }
  (void)femu_sbuf_puts(&r, ",\"locationId\":");
  (void)femu_sbuf_put_json_str(&r, femu_slice_from_cstr(d->location));
  (void)femu_sbuf_puts(&r, ",\"type\":\"");
  (void)femu_sbuf_puts(&r, fsa_type_name(d->type));
  (void)femu_sbuf_puts(&r, "\",\"concurrencyMode\":\"");
  (void)femu_sbuf_puts(&r, fsa_concurrency_name(d->concurrency));
  (void)femu_sbuf_puts(&r, "\",\"versionRetentionPeriod\":\"3600s\",\"earliestVersionTime\":");
  femu_i128_t window = deleted ? d->delete_time : fsa_add_ns(now, -(int64_t)FSA_VERSION_RETENTION_SECONDS * 1000000000LL);
  uint32_t source = femu_fs_catalog_earliest(deleted, d->create_time.hi, d->create_time.lo, window.hi, window.lo);
  femu_i128_t earliest = source == 2U ? d->delete_time : source == 1U ? d->create_time : window;
  fsa_put_time(&r, earliest);
  (void)femu_sbuf_puts(&r, ",\"appEngineIntegrationMode\":\"DISABLED\","
                           "\"pointInTimeRecoveryEnablement\":\"POINT_IN_TIME_RECOVERY_DISABLED\",\"deleteProtectionState\":\"");
  (void)femu_sbuf_puts(&r, d->delete_protection ? "DELETE_PROTECTION_ENABLED" : "DELETE_PROTECTION_DISABLED");
  (void)femu_sbuf_puts(&r, "\"");
  if (deleted) {
    (void)femu_sbuf_puts(&r, ",\"previousId\":");
    (void)femu_sbuf_put_json_str(&r, femu_slice_from_cstr(d->database));
  }
  (void)femu_sbuf_puts(&r, ",\"databaseEdition\":\"");
  (void)femu_sbuf_puts(&r, fsa_edition_name(d->edition));
  (void)femu_sbuf_puts(&r, "\",\"freeTier\":");
  (void)femu_sbuf_puts(&r, d->free_tier && !deleted ? "true" : "false");
  (void)femu_sbuf_puts(&r, d->realtime_updates_mode == FSA_REALTIME_ENABLED
                              ? ",\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\""
                              : ",\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_DISABLED\"");
  if (d->edition == FSA_ENTERPRISE) {
    (void)femu_sbuf_puts(&r, d->native_data_access ? ",\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""
                                                   : ",\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\"");
    (void)femu_sbuf_puts(&r, d->mongodb_data_access ? ",\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""
                                                    : ",\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\"");
  }
  (void)femu_sbuf_puts(&r, ",\"enhancedTextSearchQueryMode\":\"ENHANCED_QUERY_MODE_ENABLED\"");
  femu_slice_t resource;
  if (!femu_sbuf_finish_arena(&r, &resource)) return false;
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  static const char k_tag[] = "fireemu:database-etag:";
  femu_sha256_update(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1U);
  femu_sha256_update(&ctx, resource.ptr, resource.len);
  uint8_t be[4][4] = {{0}};
  femu_storage_be32_put((uint32_t)((uint64_t)now.hi >> 32U), be[0]);
  femu_storage_be32_put((uint32_t)now.hi, be[1]);
  femu_storage_be32_put((uint32_t)(now.lo >> 32U), be[2]);
  femu_storage_be32_put((uint32_t)now.lo, be[3]);
  femu_sha256_update(&ctx, (const uint8_t *)be, sizeof(be));
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256_final(&ctx, digest);
  femu_slice_t etag;
  if (femu_base64_std_encode(femu_slice_from_bytes(digest, 18U), arena, &etag) != FEMU_CRYPTO_OK) return false;
  if (with_type) {
    (void)femu_sbuf_puts(b, "{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Database\",");
    (void)femu_sbuf_put(b, resource.ptr + 1U, resource.len - 1U);
  } else {
    (void)femu_sbuf_put(b, resource.ptr, resource.len);
  }
  (void)femu_sbuf_puts(b, ",\"etag\":\"");
  (void)femu_sbuf_put(b, etag.ptr, etag.len);
  return femu_sbuf_puts(b, "\"}");
}

static fsa_db_t *fsa_live(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  for (size_t i = 0U; i < a->db_count; i++) {
    if (fsa_eq(a->dbs[i].project, project) && fsa_eq(a->dbs[i].database, database)) return &a->dbs[i];
  }
  return NULL;
}

static bool fsa_was_deleted(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  for (size_t i = 0U; i < a->deleted_count; i++) {
    if (fsa_eq(a->deleted[i].project, project) && fsa_eq(a->deleted[i].database, database)) return true;
  }
  return false;
}

static fsa_db_t *fsa_insert_db(femu_fs_admin_t *a, const fsa_db_t *d) {
  if (!fsa_grow((void **)&a->dbs, &a->db_cap, a->db_count, sizeof(fsa_db_t), FSA_MAX_DATABASES)) return NULL;
  a->dbs[a->db_count] = *d;
  return &a->dbs[a->db_count++];
}

/* --- Named-session snapshots --- */

/* False when `from` is a string there is no room for. */
static bool fsa_text_copy(const char *from, char **to) {
  *to = from ? strdup(from) : NULL;
  return !from || *to;
}

static bool fsa_op_copy(const fsa_op_t *from, fsa_op_t *to) {
  *to = *from;
  bool group = fsa_text_copy(from->field_group, &to->field_group);
  bool initial = fsa_text_copy(from->initial, &to->initial);
  bool current = fsa_text_copy(from->current, &to->current);
  if (group && initial && current) return true;
  fsa_op_free(to);
  return false;
}

static bool fsa_def_copy(const femu_fs_index_def_t *from, femu_fs_index_def_t *to) {
  *to = (femu_fs_index_def_t){.collection_group_scope = from->collection_group_scope};
  to->fields = calloc(from->field_count ? from->field_count : 1U, sizeof(*to->fields));
  bool ok = fsa_text_copy(from->collection_group, &to->collection_group) && to->fields;
  while (ok && to->field_count < from->field_count) {
    size_t at = to->field_count++; /* counted first, so a half-made field is freed with the others */
    to->fields[at] = from->fields[at];
    ok = fsa_text_copy(from->fields[at].path, &to->fields[at].path);
  }
  if (!ok) fsa_def_free(to);
  return ok;
}

static fsa_override_t *fsa_override_copy(const fsa_override_t *from) {
  size_t prior = femu_fs_batch_bytes(from->before.mode_count, sizeof(from->prior[0]), SIZE_MAX - sizeof(*from));
  if (!prior && from->before.mode_count) return NULL;
  fsa_override_t *to = malloc(sizeof(*to) + prior);
  if (!to) return NULL;
  memcpy(to, from, sizeof(*to));
  if (prior) memcpy(to->prior, from->prior, prior);
  to->next = NULL;
  to->value.collection_group = strdup(from->value.collection_group);
  to->value.field = strdup(from->value.field);
  if (!to->value.collection_group || !to->value.field) {
    fsa_override_free(to);
    return NULL;
  }
  /* The rest points into the row itself or borrows the two strings, as `fsa_prepare_override` lays it out. */
  to->value.modes = to->modes;
  to->before.modes = to->prior;
  if (from->previous.modes) to->previous.modes = to->applied;
  if (from->previous.field) {
    to->previous.collection_group = to->value.collection_group;
    to->previous.field = to->value.field;
  }
  return to;
}

static femu_fs_ttl_catalog_t *fsa_ttl_copy(const femu_fs_ttl_catalog_t *from) {
  femu_fs_ttl_catalog_t *to = calloc(1U, sizeof(*to));
  if (!to) return NULL;
  memcpy(to->project, from->project, sizeof(to->project));
  memcpy(to->database, from->database, sizeof(to->database));
  while (to->count < from->count) {
    femu_fs_ttl_field_t field = from->fields[to->count];
    field.group = strdup(field.group);
    field.field = strdup(field.field);
    to->fields[to->count++] = field; /* counted first, so a half-made row is freed with the others */
    if (!field.group || !field.field) {
      fsa_ttl_clear(to);
      free(to);
      return NULL;
    }
  }
  return to;
}

/* The projects a snapshot covers; without a predicate (a test world's copy), all of them. */
typedef struct {
  bool (*includes)(void *, femu_slice_t);
  void *ctx;
} fsa_scope_t;

static bool fsa_covers(fsa_scope_t scope, const char *project) {
  return scope.includes == NULL || scope.includes(scope.ctx, femu_slice_from_cstr(project));
}

/* The field overrides of the scope's projects, in the order they are in. */
static bool fsa_capture_overrides(femu_fs_admin_t *copy, const femu_fs_admin_t *live, fsa_scope_t scope) {
  fsa_override_t **field = &copy->fields;
  for (const fsa_override_t *p = live->fields; p; p = p->next) {
    if (!fsa_covers(scope, p->project)) continue;
    if ((*field = fsa_override_copy(p)) == NULL) return false;
    field = &(*field)->next;
  }
  return true;
}

/* And its TTL policies. */
static bool fsa_capture_ttl(femu_fs_admin_t *copy, const femu_fs_admin_t *live, fsa_scope_t scope) {
  femu_fs_ttl_catalog_t **ttl = &copy->ttl;
  for (const femu_fs_ttl_catalog_t *p = live->ttl; p; p = p->next) {
    if (!fsa_covers(scope, p->project)) continue;
    if ((*ttl = fsa_ttl_copy(p)) == NULL) return false;
    ttl = &(*ttl)->next;
  }
  return true;
}

typedef struct {
  const void *rows; /* each starts with its project */
  size_t count, size, most;
  bool (*own)(const void *from, void *to); /* copies what a row's bytes point to; NULL when they point to nothing */
} fsa_rows_t;

_Static_assert(offsetof(fsa_db_t, project) == 0 && offsetof(fsa_op_t, project) == 0 && offsetof(fsa_index_t, project) == 0 &&
                   offsetof(fsa_withdrawn_t, project) == 0, "fsa_capture_rows reads a row's project at its start");

static bool fsa_capture_row(fsa_rows_t from, const char *row, char *copy) {
  memcpy(copy, row, from.size);
  return from.own == NULL || from.own(row, copy);
}

/* Copies the rows of the scope's projects to `*to`. A row whose copy fails is not counted. */
static bool fsa_capture_rows(fsa_rows_t from, fsa_scope_t scope, void **to, size_t *count, size_t *cap) {
  for (size_t i = 0U; i < from.count; i++) {
    const char *row = (const char *)from.rows + i * from.size;
    if (!fsa_covers(scope, row)) continue;
    if (!fsa_grow(to, cap, *count, from.size, from.most) ||
        !fsa_capture_row(from, row, (char *)*to + *count * from.size)) return false;
    (*count)++;
  }
  return true;
}

static bool fsa_op_own(const void *from, void *to) { return fsa_op_copy(from, to); }

static bool fsa_index_own(const void *from, void *to) {
  return fsa_def_copy(&((const fsa_index_t *)from)->def, &((fsa_index_t *)to)->def);
}

femu_fs_admin_t *femu_fs_admin_capture_where(const femu_fs_admin_t *live, bool (*includes)(void *, femu_slice_t), void *ctx) {
  const fsa_scope_t scope = {includes, ctx};
  femu_fs_admin_t *copy = calloc(1U, sizeof(*copy));
  if (copy == NULL || live == NULL) return copy;
#define ROWS(rows, count, cap, most, own) \
  fsa_capture_rows((fsa_rows_t){live->rows, live->count, sizeof(*live->rows), most, own}, scope, (void **)&copy->rows, &copy->count, &copy->cap)
  bool ok = ROWS(dbs, db_count, db_cap, FSA_MAX_DATABASES, NULL) &&
            ROWS(deleted, deleted_count, deleted_cap, FSA_MAX_DELETED, NULL) &&
            ROWS(withdrawn, withdrawn_count, withdrawn_cap, FSA_MAX_INDEXES, NULL) &&
            ROWS(dropped, dropped_count, dropped_cap, FSA_MAX_DELETED, NULL) &&
            ROWS(ops, op_count, op_cap, FSA_MAX_OPERATIONS, fsa_op_own) &&
            ROWS(indexes, index_count, index_cap, FSA_MAX_INDEXES, fsa_index_own) &&
            fsa_capture_overrides(copy, live, scope) && fsa_capture_ttl(copy, live, scope);
#undef ROWS
  if (ok) return copy;
  femu_fs_admin_destroy(copy);
  return NULL;
}

static bool fsa_is_project(void *ctx, femu_slice_t project) { return femu_slice_eq(*(const femu_slice_t *)ctx, project); }

femu_fs_admin_t *femu_fs_admin_capture(const femu_fs_admin_t *live, femu_slice_t project) {
  return femu_fs_admin_capture_where(live, fsa_is_project, &project);
}

static bool fsa_configured_defs_copy(const fsa_configured_t *from, fsa_configured_t *to) {
  to->defs = calloc(from->count ? from->count : 1U, sizeof(*to->defs));
  while (to->defs && to->count < from->count) {
    if (!fsa_def_copy(&from->defs[to->count], &to->defs[to->count])) return false;
    to->count++;
  }
  return to->defs != NULL;
}

static bool fsa_configured_overrides_copy(const fsa_configured_t *from, fsa_configured_t *to) {
  to->overrides = calloc(from->override_count ? from->override_count : 1U, sizeof(*to->overrides));
  while (to->overrides && to->override_count < from->override_count) {
    const femu_fs_field_override_t *src = &from->overrides[to->override_count];
    femu_fs_field_override_t *dst = &to->overrides[to->override_count++]; /* counted first, so a half-made row is freed */
    size_t bytes = femu_fs_batch_bytes(src->mode_count, sizeof(*src->modes), SIZE_MAX);
    femu_fs_sf_mode_t *modes = bytes ? malloc(bytes) : NULL;
    dst->modes = modes;
    dst->mode_count = src->mode_count;
    dst->collection_group = strdup(src->collection_group);
    dst->field = strdup(src->field);
    if (!dst->collection_group || !dst->field || (src->mode_count && !modes)) return false;
    if (modes) memcpy(modes, src->modes, bytes);
  }
  return to->overrides != NULL;
}

/* One index file's rows. Its TTL policies stand inline, so they are copied through a separate catalog. */
static bool fsa_configured_copy(const fsa_configured_t *from, fsa_configured_t *to) {
  memcpy(to->database, from->database, sizeof(to->database));
  femu_fs_ttl_catalog_t *ttl = fsa_ttl_copy(&from->shared_ttl);
  if (!ttl) return false;
  to->shared_ttl = *ttl; /* The strings move with the row. */
  free(ttl);
  return fsa_configured_defs_copy(from, to) && fsa_configured_overrides_copy(from, to);
}

static bool fsa_configured_rows_copy(const femu_fs_admin_t *live, femu_fs_admin_t *copy) {
  size_t capacity = live->configured_count ? live->configured_count : 1U;
  copy->configured = calloc(capacity, sizeof(*copy->configured));
  if (copy->configured == NULL) return false;
  copy->configured_capacity = capacity;
  bool ok = true;
  while (ok && copy->configured_count < live->configured_count) {
    size_t at = copy->configured_count++; /* counted first, so a half-made row is freed with the others */
    ok = fsa_configured_copy(&live->configured[at], &copy->configured[at]);
  }
  return ok;
}

static bool fsa_bucket_owners_copy(const femu_fs_admin_t *live, femu_fs_admin_t *copy) {
  size_t owners = live->bucket_owner_count;
  if (owners == 0U) return true;
  copy->bucket_owners = calloc(owners, sizeof(*copy->bucket_owners));
  if (copy->bucket_owners == NULL) return false;
  memcpy(copy->bucket_owners, live->bucket_owners, owners * sizeof(*copy->bucket_owners));
  copy->bucket_owner_count = copy->bucket_owner_cap = owners;
  return true;
}

femu_fs_admin_t *femu_fs_admin_clone(const femu_fs_admin_t *live) {
  femu_fs_admin_t *copy = femu_fs_admin_capture_where(live, NULL, NULL);
  if (copy == NULL || live == NULL) return copy;
  copy->cooldown_seconds = live->cooldown_seconds;
  copy->started = live->started;
  copy->created_at = live->created_at;
  copy->uid_seed = live->uid_seed;
  copy->index_seed = live->index_seed;
  copy->op_ordinal = live->op_ordinal;
  copy->delete_seq = live->delete_seq;
  if (fsa_configured_rows_copy(live, copy) && fsa_bucket_owners_copy(live, copy)) return copy;
  femu_fs_admin_destroy(copy);
  return NULL;
}

static uint64_t fsa_text_bytes(const char *text) { return text ? strlen(text) + 1U : 0U; }

uint64_t femu_fs_admin_captured_bytes(const femu_fs_admin_t *captured) {
  /* The row counts are bounded by the catalog's limits, so the products fit. */
  uint64_t total = sizeof(*captured);
  total += (uint64_t)(captured->db_count + captured->deleted_count) * sizeof(fsa_db_t);
  total += (uint64_t)(captured->withdrawn_count + captured->dropped_count) * sizeof(fsa_withdrawn_t);
  for (size_t i = 0U; i < captured->op_count; i++) {
    const fsa_op_t *op = &captured->ops[i];
    total = scope_bytes_add(total, sizeof(*op) + fsa_text_bytes(op->field_group));
    total = scope_bytes_add(total, fsa_text_bytes(op->initial) + fsa_text_bytes(op->current));
  }
  for (size_t i = 0U; i < captured->index_count; i++) {
    const femu_fs_index_def_t *def = &captured->indexes[i].def;
    total = scope_bytes_add(total, sizeof(captured->indexes[i]) + fsa_text_bytes(def->collection_group));
    for (size_t k = 0U; k < def->field_count; k++) {
      total = scope_bytes_add(total, sizeof(def->fields[k]) + fsa_text_bytes(def->fields[k].path));
    }
  }
  for (const fsa_override_t *p = captured->fields; p; p = p->next) {
    total = scope_bytes_add(total, sizeof(*p) + p->before.mode_count * sizeof(p->prior[0]));
    total = scope_bytes_add(total, fsa_text_bytes(p->value.collection_group) + fsa_text_bytes(p->value.field));
  }
  for (const femu_fs_ttl_catalog_t *p = captured->ttl; p; p = p->next) {
    total = scope_bytes_add(total, sizeof(*p));
    for (size_t i = 0U; i < p->count; i++) {
      total = scope_bytes_add(total, fsa_text_bytes(p->fields[i].group) + fsa_text_bytes(p->fields[i].field));
    }
  }
  return total;
}

bool femu_fs_admin_prepare_restore_where(femu_services_t *svc, const femu_fs_admin_t *captured,
                                         bool (*includes)(void *, femu_slice_t), void *ctx, femu_fs_admin_t **prepared) {
  const fsa_scope_t scope = {includes, ctx};
  *prepared = NULL;
  femu_fs_admin_t *live = fsa_of(svc);
  if (live == NULL) return false;
#define RESERVE(rows, count, cap, most) do { \
    size_t own = 0U, needed; \
    for (size_t i = 0U; i < live->count; i++) own += fsa_covers(scope, live->rows[i].project) ? 1U : 0U; \
    if (!femu_fs_admin_restored_rows(live->count, own, captured->count, (most), &needed)) return false; \
    while (live->cap < needed) { \
      if (!fsa_grow((void **)&live->rows, &live->cap, live->cap, sizeof(*live->rows), (most))) return false; \
    } \
  } while (0)
  RESERVE(dbs, db_count, db_cap, FSA_MAX_DATABASES);
  RESERVE(deleted, deleted_count, deleted_cap, FSA_MAX_DELETED);
  RESERVE(withdrawn, withdrawn_count, withdrawn_cap, FSA_MAX_INDEXES);
  RESERVE(dropped, dropped_count, dropped_cap, FSA_MAX_DELETED);
  RESERVE(ops, op_count, op_cap, FSA_MAX_OPERATIONS);
  RESERVE(indexes, index_count, index_cap, FSA_MAX_INDEXES);
#undef RESERVE
  *prepared = femu_fs_admin_capture_where(captured, includes, ctx);
  return *prepared != NULL;
}

bool femu_fs_admin_prepare_restore(femu_services_t *svc, const femu_fs_admin_t *captured, femu_slice_t project,
                                   femu_fs_admin_t **prepared) {
  return femu_fs_admin_prepare_restore_where(svc, captured, fsa_is_project, &project, prepared);
}

void femu_fs_admin_commit_restore_where(femu_services_t *svc, bool (*includes)(void *, femu_slice_t), void *ctx,
                                        femu_fs_admin_t *prepared) {
  femu_fs_admin_t *live = svc->fs_admin;
  size_t owners = live->bucket_owner_count;
  live->bucket_owner_count = 0U; /* a restore gives no bucket back */
  femu_fs_admin_reset(live, includes, ctx);
  live->bucket_owner_count = owners;
  /* The rows move, so `prepared` keeps none of the memory they point to. */
#define MOVE(rows, count) do { \
    if (prepared->count) memcpy(live->rows + live->count, prepared->rows, prepared->count * sizeof(*live->rows)); \
    live->count += prepared->count; \
    prepared->count = 0U; \
  } while (0)
  MOVE(dbs, db_count);
  MOVE(deleted, deleted_count);
  MOVE(withdrawn, withdrawn_count);
  MOVE(dropped, dropped_count);
  MOVE(ops, op_count);
  MOVE(indexes, index_count);
#undef MOVE
  fsa_override_t **field = &live->fields;
  while (*field) field = &(*field)->next;
  *field = prepared->fields;
  prepared->fields = NULL;
  /* The policies are kept in project order (`fsa_store_ttl`), and `prepared` has them in that order: one merge. What is
   * left of the live ones belongs to other projects, so no two rows compare equal. */
  femu_fs_ttl_catalog_t **ttl = &live->ttl;
  while (prepared->ttl) {
    femu_fs_ttl_catalog_t *row = prepared->ttl;
    while (*ttl && strcmp((*ttl)->project, row->project) <= 0) ttl = &(*ttl)->next;
    prepared->ttl = row->next;
    row->next = *ttl;
    *ttl = row;
    ttl = &row->next;
  }
  femu_fs_admin_destroy(prepared);
}

void femu_fs_admin_commit_restore(femu_services_t *svc, femu_slice_t project, femu_fs_admin_t *prepared) {
  femu_fs_admin_commit_restore_where(svc, fsa_is_project, &project, prepared);
}

/* `AdminCatalog::get`: a record, made on first sight for a database that exists without a create and was never
 * deleted. NULL: none (or out of room). */
static fsa_db_t *fsa_get(femu_services_t *svc, femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  fsa_db_t *d = fsa_live(a, project, database);
  bool declared = d == NULL && fs_database_exists_unprompted(svc, database);
  bool deleted = declared && fsa_was_deleted(a, project, database);
  if (femu_fs_catalog_origin(d != NULL, declared, deleted) != 2U) return d;
  fsa_db_t rec;
  memset(&rec, 0, sizeof(rec));
  if (!femu_svc_copy_text((uint8_t *)rec.project, FSA_ID_MAX, project.ptr, project.len) ||
      !femu_svc_copy_text((uint8_t *)rec.database, FSA_ID_MAX, database.ptr, database.len)) return NULL;
  fsa_next_uid(&a->uid_seed, (uint8_t *)rec.uid);
  rec.create_time = a->created_at;
  rec.update_time = a->created_at;
  memcpy(rec.location, "us-central1", sizeof("us-central1"));
  rec.native_data_access = true;
  rec.free_tier = femu_slice_eq(database, femu_slice_from_cstr("(default)"));
  rec.edition = rec.free_tier && svc->profile.firestore_enterprise ? FSA_ENTERPRISE : FSA_STANDARD;
  rec.concurrency = rec.edition == FSA_ENTERPRISE ? FSA_OPTIMISTIC : FSA_PESSIMISTIC;
  /* Official `firestore:databases:create` defaults Firestore-mode Enterprise DBs to realtime ENABLED. */
  rec.realtime_updates_mode = FSA_REALTIME_ENABLED;
  return fsa_insert_db(a, &rec);
}

/* --- Operations --- */

static fsa_op_t *fsa_push_op(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  /* At most 128 per database: the oldest goes first. */
  size_t held = 0U, oldest = 0U;
  for (size_t i = 0U; i < a->op_count; i++) {
    fsa_op_t *entry = &a->ops[i];
    bool matches = !entry->deleted && fsa_eq(entry->project, project) && fsa_eq(entry->database, database);
    if (femu_fs_catalog_observe_op(i, entry->deleted, matches, &held, &oldest)) {
      fsa_op_free(&a->ops[oldest]);
      size_t tail = femu_fs_catalog_tail(a->op_count, oldest);
      memmove(&a->ops[oldest], &a->ops[oldest + 1U], tail * sizeof(fsa_op_t));
      a->op_count--;
      break;
    }
  }
  if (!fsa_grow((void **)&a->ops, &a->op_cap, a->op_count, sizeof(fsa_op_t), FSA_MAX_OPERATIONS)) return NULL;
  fsa_op_t *op = &a->ops[a->op_count++];
  memset(op, 0, sizeof(*op));
  (void)femu_svc_copy_text((uint8_t *)op->project, FSA_ID_MAX, project.ptr, project.len);
  (void)femu_svc_copy_text((uint8_t *)op->database, FSA_ID_MAX, database.ptr, database.len);
  return op;
}

static fsa_op_t *fsa_find_op(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, femu_slice_t id,
                             bool include_deleted) {
  for (size_t i = 0U; i < a->op_count; i++) {
    fsa_op_t *op = &a->ops[i];
    if (!fsa_eq(op->project, project) || !fsa_eq(op->database, database)) continue;
    bool alias = op->alias[0] != '\0';
    if (femu_fs_catalog_match_op(op->deleted, include_deleted, fsa_eq(op->id, id), alias, alias && fsa_eq(op->alias, id))) return op;
  }
  return NULL;
}

static char *fsa_strdup_slice(femu_slice_t s) {
  size_t bytes = femu_fs_catalog_echo_size(0U, s.len, 0U, SIZE_MAX);
  if (!bytes) return NULL;
  char *p = (char *)malloc(bytes);
  if (p == NULL) return NULL;
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  p[s.len] = '\0';
  return p;
}

/* `OperationStore::record` for the database operations: a finished operation (create, update) or a delete that never
 * finishes, answered under a long name and read back under the short one. */
static bool fsa_record_db_op(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, fsa_op_kind_t kind,
                             const char *metadata_type, femu_slice_t response, femu_arena_t *arena, femu_slice_t *out) {
  char seed[256];
  static const char *const k_kinds[] = {"CreateDatabase", "UpdateDatabase", "DeleteDatabase", "CreateIndex", "BulkDeleteDocuments"};
  (void)snprintf(seed, sizeof(seed), "%.*s/%.*s/%s/%llu", (int)project.len, (const char *)project.ptr, (int)database.len,
                 (const char *)database.ptr, k_kinds[kind], (unsigned long long)a->op_ordinal++);
  fsa_op_t *op = fsa_push_op(a, project, database);
  if (op == NULL) return false;
  op->kind = kind;
  size_t suffix;
  size_t id_len = femu_fs_catalog_op_lengths(kind, &suffix);
  fsa_opaque_id(seed, id_len, op->id);
  femu_sbuf_t b;
  if (response.len > SIZE_MAX - 512U) return false;
  femu_sbuf_init(&b, arena, response.len + 512U);
  char prefix[200];
  (void)snprintf(prefix, sizeof(prefix), "projects/%.*s/databases/%.*s/operations/", (int)project.len,
                 (const char *)project.ptr, (int)database.len, (const char *)database.ptr);
  char meta[160];
  (void)snprintf(meta, sizeof(meta), "{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.%s\"}", metadata_type);
  if (kind == FSA_OP_DELETE_DB) {
    char tail[32], long_seed[300];
    (void)snprintf(long_seed, sizeof(long_seed), "%s/long", seed);
    fsa_opaque_id(long_seed, suffix, tail);
    memcpy(op->alias, op->id, id_len);
    memcpy(op->alias + id_len, tail, suffix + 1U);
    (void)femu_sbuf_puts(&b, "{\"name\":\"");
    (void)femu_sbuf_puts(&b, prefix);
    (void)femu_sbuf_puts(&b, op->alias);
    (void)femu_sbuf_puts(&b, "\",\"metadata\":");
    (void)femu_sbuf_puts(&b, meta);
    (void)femu_sbuf_puts(&b, ",\"response\":");
    (void)femu_sbuf_put(&b, response.ptr, response.len);
    (void)femu_sbuf_puts(&b, "}");
    femu_slice_t initial;
    if (!femu_sbuf_finish_arena(&b, &initial)) return false;
    char current[600];
    (void)snprintf(current, sizeof(current),
                   "{\"name\":\"%s%s\",\"metadata\":%s,\"response\":{\"@type\":\"type.googleapis.com/google.firestore."
                   "admin.v1.Database\"}}",
                   prefix, op->id, meta);
    op->initial = fsa_strdup_slice(initial);
    op->current = strdup(current);
    *out = initial;
  } else {
    (void)femu_sbuf_puts(&b, "{\"name\":\"");
    (void)femu_sbuf_puts(&b, prefix);
    (void)femu_sbuf_puts(&b, op->id);
    (void)femu_sbuf_puts(&b, "\",\"metadata\":");
    (void)femu_sbuf_puts(&b, meta);
    (void)femu_sbuf_puts(&b, ",\"done\":true,\"response\":");
    (void)femu_sbuf_put(&b, response.ptr, response.len);
    (void)femu_sbuf_puts(&b, "}");
    femu_slice_t initial;
    if (!femu_sbuf_finish_arena(&b, &initial)) return false;
    op->initial = fsa_strdup_slice(initial);
    op->current = fsa_strdup_slice(initial);
    *out = initial;
  }
  return op->initial != NULL && op->current != NULL;
}

/* --- Data removal --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t keys[64];
  size_t count;
  bool oom;
} fsa_keys_t;

static bool fsa_collect_key(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)val;
  fsa_keys_t *k = (fsa_keys_t *)ctx;
  femu_slice_t copy = femu_svc_arena_dup(k->arena, key);
  uint32_t action = femu_fs_catalog_collect(k->count, copy.ptr != NULL);
  if (action == 0U) {
    k->oom = true;
    return false;
  }
  k->keys[k->count++] = copy;
  return action == 1U;
}

static void fsa_db_prefix(femu_slice_t project, femu_slice_t database, char *lo, char *hi, size_t cap, size_t *len) {
  int n = snprintf(lo, cap, "projects/%.*s/databases/%.*s/documents/", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr);
  *len = femu_fs_catalog_prefix_size(n, cap);
  if (*len == 0U) return;
  femu_fs_catalog_upper((const uint8_t *)lo, (uint8_t *)hi, *len);
}

/* The first document key of a database (`managed.rs` `first_document_key`: `/c/d[/c2/d2...]`), or empty. */
static bool fsa_first_document(femu_services_t *svc, femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                               femu_slice_t *out) {
  char lo[200] = {0}, hi[200] = {0};
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  *out = femu_slice_from_bytes(NULL, 0U);
  if (n == 0U || svc->firestore_store == NULL) return true;
  fsa_keys_t keys;
  memset(&keys, 0, sizeof(keys));
  keys.arena = arena;
  femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
  femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
  (void)femu_btree_range_scan(svc->firestore_store, blo, bhi, false, 0U, 1U, fsa_collect_key, &keys);
  if (keys.oom) return false;
  if (keys.count > 0U) {
    femu_slice_t k = keys.keys[0];
    /* `documents/c/d` → `/c/d`. */
    size_t offset;
    if (!femu_fs_catalog_relative(n, k.len, &offset)) return false;
    *out = femu_slice_from_bytes(k.ptr + offset, k.len - offset);
  }
  return true;
}

/* Removes every document of the database (`LocalBackend::delete_database`), staged on a fork so a failure leaves the
 * store as it was (the server's `clear_scoped_documents`). */
static bool fsa_drop_documents(femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  char lo[200] = {0}, hi[200] = {0};
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  if (n == 0U || svc->firestore_store == NULL) return true;
  femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
  femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
  femu_cow_btree_t staged;
  femu_btree_fork_view(svc->firestore_store, &staged);
  bool any = false, ok = true;
  while (ok) {
    femu_arena_t arena;
    if (!femu_arena_init(&arena, 16384U)) {
      ok = false;
      break;
    }
    fsa_keys_t keys;
    memset(&keys, 0, sizeof(keys));
    keys.arena = &arena;
    (void)femu_btree_range_scan(&staged, blo, bhi, false, 0U, 64U, fsa_collect_key, &keys);
    ok = !keys.oom;
    for (size_t i = 0U; ok && i < keys.count; i++) ok = femu_btree_remove(&staged, keys.keys[i], NULL) == FEMU_STORE_OK;
    femu_arena_destroy(&arena);
    uint32_t action = femu_fs_catalog_drop_batch(ok, keys.count);
    if (action != 2U) break;
    any = true;
  }
  if (!ok) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(svc->firestore_store, &staged);
  femu_fs_timeline_reset_database(svc, project, database, false);
  if (any) femu_services_bump_incarnation(svc);
  return true;
}

/* --- Indexes --- */

static void fsa_put_field(femu_sbuf_t *b, const char *path, const femu_fs_index_field_t *f) {
  char buf[96];
  (void)femu_sbuf_puts(b, "{\"fieldPath\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(path));
  (void)femu_sbuf_put_byte(b, ',');
  const char *mode = fsa_mode_json(f->mode);
  if (!mode) {
    (void)snprintf(buf, sizeof(buf), "\"vectorConfig\":{\"dimension\":%u,\"flat\":{}}", (unsigned)f->dimension);
    mode = buf;
  }
  (void)femu_sbuf_puts(b, mode);
  (void)femu_sbuf_put_byte(b, '}');
}

/* The fields as shown, with the implied `__name__` (`with_implied_name`): before the vector field, else last, in the
 * direction of the last field. */
static void fsa_put_fields(femu_sbuf_t *b, const femu_fs_index_def_t *d) {
  size_t arrays = 0U, vector = d->field_count;
  bool names_document = false;
  for (size_t i = 0U; i < d->field_count; i++) {
    bool named = femu_svc_text_is((const uint8_t *)d->fields[i].path, (const uint8_t *)"__name__", 8U);
    femu_fs_admin_index_field(i, d->field_count, d->fields[i].mode, named, &arrays, &vector, &names_document);
  }
  bool has_vector = vector < d->field_count;
  size_t n = d->field_count, name_at = names_document ? SIZE_MAX : femu_fs_name_at(has_vector, vector, n);
  femu_fs_index_field_t implied = {NULL, FEMU_FS_INDEX_ASCENDING, 0U};
  if (femu_fs_name_descending(has_vector, n, n > 0U ? (uint32_t)d->fields[n - 1U].mode : 0U)) implied.mode = FEMU_FS_INDEX_DESCENDING;
  (void)femu_sbuf_put_byte(b, '[');
  bool first = true;
  for (size_t i = 0U; i <= d->field_count; i++) {
    if (i == name_at) {
      if (!first) (void)femu_sbuf_put_byte(b, ',');
      fsa_put_field(b, "__name__", &implied);
      first = false;
    }
    if (i < d->field_count) {
      if (!first) (void)femu_sbuf_put_byte(b, ',');
      fsa_put_field(b, d->fields[i].path, &d->fields[i]);
      first = false;
    }
  }
  (void)femu_sbuf_put_byte(b, ']');
}

static void fsa_put_index_name(femu_sbuf_t *b, const char *project, const char *database, const femu_fs_index_def_t *d,
                               const char *id) {
  femu_sbuf_t tmp;
  femu_sbuf_init(&tmp, b->arena, 256U);
  (void)femu_sbuf_puts(&tmp, "projects/");
  (void)femu_sbuf_puts(&tmp, project);
  (void)femu_sbuf_puts(&tmp, "/databases/");
  (void)femu_sbuf_puts(&tmp, database);
  (void)femu_sbuf_puts(&tmp, "/collectionGroups/");
  (void)femu_sbuf_puts(&tmp, d->collection_group);
  (void)femu_sbuf_puts(&tmp, "/indexes/");
  (void)femu_sbuf_puts(&tmp, id);
  femu_slice_t s;
  if (!femu_sbuf_finish_arena(&tmp, &s)) {
    b->oom = true;
    return;
  }
  (void)femu_sbuf_put_json_str(b, s);
}

static void fsa_put_index(femu_sbuf_t *b, const char *project, const char *database, const femu_fs_index_def_t *d,
                          const char *id, bool ready, bool with_type) {
  (void)femu_sbuf_puts(b, with_type ? "{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Index\",\"name\":"
                                    : "{\"name\":");
  fsa_put_index_name(b, project, database, d, id);
  (void)femu_sbuf_puts(b, d->collection_group_scope ? ",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":"
                                                    : ",\"queryScope\":\"COLLECTION\",\"fields\":");
  fsa_put_fields(b, d);
  (void)femu_sbuf_puts(b, ready ? ",\"state\":\"READY\",\"density\":\"SPARSE_ALL\"}"
                                : ",\"state\":\"CREATING\",\"density\":\"SPARSE_ALL\"}");
}

/* `configured_index_id`: a stable id from the definition. */
static void fsa_configured_id(const femu_fs_index_def_t *d, char out[16]) {
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  static const char k_tag[] = "fireemu:configured-index:";
  femu_sha256_update(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1U);
  femu_sha256_update(&ctx, (const uint8_t *)d->collection_group, strlen(d->collection_group) + 1U);
  uint8_t scope = d->collection_group_scope ? 1U : 0U;
  femu_sha256_update(&ctx, &scope, 1U);
  for (size_t i = 0U; i < d->field_count; i++) {
    femu_sha256_update(&ctx, (const uint8_t *)d->fields[i].path, strlen(d->fields[i].path) + 1U);
    uint8_t mode = (uint8_t)d->fields[i].mode, dimension[4];
    femu_storage_be32_put(d->fields[i].dimension, dimension);
    femu_sha256_update(&ctx, &mode, 1U);
    femu_sha256_update(&ctx, dimension, sizeof(dimension));
  }
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256_final(&ctx, digest);
  fsa_encode_index_id(femu_fs_be64_get(digest), (uint8_t *)out);
}

static const fsa_configured_t *fsa_configured_of(const femu_fs_admin_t *a, femu_slice_t database) {
  if (a == NULL) return NULL;
  for (size_t i = 0U; i < a->configured_count; i++) {
    if (fsa_eq(a->configured[i].database, database)) return &a->configured[i];
  }
  return NULL;
}

static bool fsa_listed(const fsa_withdrawn_t *items, size_t count, femu_slice_t project, femu_slice_t database,
                       const char *id) {
  for (size_t i = 0U; i < count; i++) {
    bool same = fsa_eq(items[i].project, project) && fsa_eq(items[i].database, database);
    if (femu_fs_admin_withdrawal(same, id == NULL, same && id && strcmp(items[i].id, id) == 0)) return true;
  }
  return false;
}

/* One index as `view` lists it: configured (READY from the start) or created. */
typedef struct {
  const femu_fs_index_def_t *def;
  char id[16];
  const fsa_index_t *runtime; /* NULL for a configured one */
} fsa_view_t;

static fsa_index_t *fsa_live_index(femu_fs_admin_t *a, size_t i, femu_slice_t project, femu_slice_t database) {
  fsa_index_t *ix = &a->indexes[i];
  bool same_project = !ix->deleted && fsa_eq(ix->project, project);
  return femu_fs_admin_runtime_index(ix->deleted, same_project, same_project && fsa_eq(ix->database, database)) ? ix : NULL;
}

/* The indexes of a database, configured ones first (`IndexRegistry::view`); `count` is set; heap array. */
static fsa_view_t *fsa_view(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, size_t *count) {
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  *count = 0U;
  size_t cap = femu_fs_admin_view_capacity(cfg ? cfg->count : 0U, a->index_count, SIZE_MAX / sizeof(fsa_view_t));
  if (!cap) return NULL;
  fsa_view_t *out = (fsa_view_t *)calloc(cap, sizeof(fsa_view_t));
  if (out == NULL) return NULL;
  if (cfg != NULL && !fsa_listed(a->dropped, a->dropped_count, project, database, NULL)) {
    for (size_t i = 0U; i < cfg->count; i++) {
      char id[16];
      fsa_configured_id(&cfg->defs[i], id);
      bool withdrawn = fsa_listed(a->withdrawn, a->withdrawn_count, project, database, id);
      bool shadowed = false;
      for (size_t k = 0U; !withdrawn && !shadowed && k < a->index_count; k++) {
        const fsa_index_t *ix = fsa_live_index(a, k, project, database);
        shadowed = ix && fsa_def_eq(&ix->def, &cfg->defs[i]);
      }
      if (!femu_fs_admin_configured_index(withdrawn, false, shadowed)) continue;
      out[*count].def = &cfg->defs[i];
      memcpy(out[*count].id, id, sizeof(id));
      (*count)++;
    }
  }
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = fsa_live_index(a, k, project, database);
    if (ix == NULL) continue;
    out[*count].def = &ix->def;
    memcpy(out[*count].id, ix->id, sizeof(ix->id));
    out[*count].runtime = ix;
    (*count)++;
  }
  return out;
}

/* The shape checks every profile applies (`check_capacity`), then `check_necessary` when asked. NULL: fine. */
static const char *fsa_shape_refusal(const femu_fs_index_def_t *d, bool necessary) {
  size_t arrays = 0U, vector = d->field_count;
  bool names_document = false;
  for (size_t i = 0U; i < d->field_count; i++) {
    bool named = femu_svc_text_is((const uint8_t *)d->fields[i].path, (const uint8_t *)"__name__", 8U);
    femu_fs_admin_index_field(i, d->field_count, d->fields[i].mode, named, &arrays, &vector, &names_document);
  }
  bool has_vector = vector < d->field_count;
  static const char *const k_refusals[] = {
      NULL, "FS-LIMIT-FIELDS-PER-COMPOSITE-INDEX: maximum 100 fields", "a composite index may contain only one array field",
      "this index is not necessary, configure using single field index controls"};
  return k_refusals[femu_fs_composite_refusal(d->field_count, FEMU_FS_INDEX_MAX_FIELDS, arrays, names_document, has_vector, necessary)];
}

static bool fsa_def_add_field(femu_fs_index_def_t *d, femu_slice_t canonical, femu_fs_index_mode_t mode, uint32_t dim) {
  size_t slots = femu_fs_admin_field_slots(d->field_count);
  if (!slots) return true; /* Counted, refused by the shape check. */
  femu_fs_index_field_t *f = (femu_fs_index_field_t *)realloc(d->fields, slots * sizeof(*f));
  if (f == NULL) return false;
  d->fields = f;
  f[d->field_count].path = fsa_strdup_slice(canonical);
  f[d->field_count].mode = mode;
  f[d->field_count].dimension = dim;
  if (f[d->field_count].path == NULL) return false;
  d->field_count = slots;
  return true;
}

static uint32_t fsa_dimension(const femu_json_val_t *config) {
  const femu_json_val_t *d = config->kind == FEMU_JSON_OBJECT ? femu_json_object_get(config, femu_slice_from_cstr("dimension")) : NULL;
  if (d == NULL) return 0U;
  if (d->kind == FEMU_JSON_INT64) return femu_fs_dimension_value((uint64_t)d->u.int64_val);
  uint64_t v = 0U;
  if (d->kind == FEMU_JSON_STRING && femu_svc_parse_u64_strict(d->u.str_val, &v)) return femu_fs_dimension_value(v);
  return 0U;
}

/* The JSON parser selects the union member. Read only that member and pass its value to the scalar decision. */
static bool fsa_json_truthy(const femu_json_val_t *v) {
  return femu_fs_admin_truth(v->kind, v->kind == FEMU_JSON_BOOL && v->u.bool_val,
                            v->kind == FEMU_JSON_INT64 ? v->u.int64_val : 0,
                            v->kind == FEMU_JSON_UINT64 ? v->u.uint64_val : 0U,
                            v->kind == FEMU_JSON_DOUBLE ? v->u.double_val : 0.0,
                            v->kind == FEMU_JSON_STRING ? v->u.str_val.len : 0U);
}

/* `parse_index` (`index_rest.rs`), production's order. On refusal the reply is written and `false` returned. */
static bool fsa_parse_index(femu_slice_t group, const femu_json_val_t *body, femu_arena_t *arena, femu_fs_index_def_t *d,
                            fsa_reply_t *r, bool *refused) {
  memset(d, 0, sizeof(*d));
  *refused = true;
  const femu_json_val_t *scope = body->kind == FEMU_JSON_OBJECT ? femu_json_object_get(body, femu_slice_from_cstr("queryScope")) : NULL;
  bool string_scope = scope && scope->kind == FEMU_JSON_STRING;
  uint32_t scope_kind = femu_fs_admin_query_scope(!scope || scope->kind == FEMU_JSON_NULL, string_scope,
      string_scope && fsa_eq("QUERY_SCOPE_UNSPECIFIED", scope->u.str_val),
      string_scope && fsa_eq("COLLECTION", scope->u.str_val), string_scope && fsa_eq("COLLECTION_GROUP", scope->u.str_val));
  if (scope_kind <= 1U) {
    if (scope_kind == 1U) {
      char v[256];
      if (!fsa_value_text(scope, arena, v, sizeof(v))) v[0] = '\0';
      char msg[400];
      femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "index.query_scope",
                         "type.googleapis.com/google.firestore.admin.v1.Index.QueryScope", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(v));
      return fsa_violation(r, "index.query_scope", msg) && false;
    }
    return fsa_error(r, "INVALID_ARGUMENT", "query_scope must be specified.") && false;
  }
  d->collection_group_scope = scope_kind == 3U;
  if (scope_kind == 4U) {
    char msg[600];
    femu_slice_t shown = scope->u.str_val;
    if (shown.len > 200U) shown.len = 200U;
    femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "index.query_scope",
                       "type.googleapis.com/google.firestore.admin.v1.Index.QueryScope", FEMU_GOOGLE_RAW, shown);
    return fsa_violation(r, "index.query_scope", msg) && false;
  }
  const femu_json_val_t *fields = femu_json_object_get(body, femu_slice_from_cstr("fields"));
  size_t count = fields != NULL && fields->kind == FEMU_JSON_ARRAY ? fields->u.array_val.count : 0U;
  static const char *const k_modes[] = {"order", "arrayConfig", "vectorConfig"};
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *f = &fields->u.array_val.items[i];
    const femu_json_val_t *set[3] = {NULL, NULL, NULL};
    bool present[3];
    for (size_t k = 0U; k < 3U; k++) {
      const femu_json_val_t *v = f->kind == FEMU_JSON_OBJECT ? femu_json_object_get(f, femu_slice_from_cstr(k_modes[k])) : NULL;
      set[k] = v;
      present[k] = v != NULL && v->kind != FEMU_JSON_NULL;
    }
    size_t conflict = femu_fs_admin_mode_conflict(present[0], present[1], present[2]);
    if (conflict) {
      char field[40], msg[200];
      femu_google_indexed(field, sizeof(field), "index.fields", i, false, NULL);
      femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_ONEOF, field, "value_mode", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(k_modes[conflict]));
      fsa_def_free(d);
      return fsa_violation(r, field, msg) && false;
    }
    const femu_json_val_t *path = f->kind == FEMU_JSON_OBJECT ? femu_json_object_get(f, femu_slice_from_cstr("fieldPath")) : NULL;
    femu_slice_t path_text = path != NULL && path->kind == FEMU_JSON_STRING ? path->u.str_val : femu_slice_from_bytes(NULL, 0U);
    bool ordered = present[0] && set[0]->kind == FEMU_JSON_STRING;
    bool array = present[1] && set[1]->kind == FEMU_JSON_STRING;
    uint32_t mode = femu_fs_admin_field_mode(ordered && fsa_eq("ASCENDING", set[0]->u.str_val),
                                           ordered && fsa_eq("DESCENDING", set[0]->u.str_val),
                                           array && fsa_eq("CONTAINS", set[1]->u.str_val), present[2]);
    uint32_t dim = mode == FEMU_FS_INDEX_VECTOR ? fsa_dimension(set[2]) : 0U;
    if (!mode) {
      fsa_def_free(d);
      return fsa_error(r, "INVALID_ARGUMENT", "index field value_mode must be specified.") && false;
    }
    femu_slice_t canonical;
    if (!femu_services_canonical_field_path(path_text, arena, &canonical)) {
      fsa_def_free(d);
      return fsa_errorf(r, "INVALID_ARGUMENT", "Invalid field path: %.*s", (int)(path_text.len > 400U ? 400U : path_text.len),
                        (const char *)path_text.ptr) && false;
    }
    if (!fsa_def_add_field(d, canonical, (femu_fs_index_mode_t)mode, dim)) {
      fsa_def_free(d);
      return fsa_error(r, "INTERNAL", "Out of memory") && false;
    }
  }
  if (!femu_fs_collection_group_id(group.ptr, group.len, femu_utf8_validate(group.ptr, group.len))) {
    fsa_def_free(d);
    return fsa_error(r, "INVALID_ARGUMENT", "Invalid collection group id.") && false;
  }
  d->collection_group = fsa_strdup_slice(group);
  if (d->collection_group == NULL) {
    fsa_def_free(d);
    return fsa_error(r, "INTERNAL", "Out of memory") && false;
  }
  const char *shape = fsa_shape_refusal(d, true);
  if (shape != NULL) {
    fsa_def_free(d);
    return fsa_error(r, "INVALID_ARGUMENT", shape) && false;
  }
  *refused = false;
  return true;
}

/* An index operation as it reads now (`operations.rs` `current_counted`, `index_rest.rs` `operation_json`). */
static void fsa_put_index_operation(femu_sbuf_t *b, const char *project, const char *database, const char *op_id,
                                    const femu_fs_index_def_t *d, const char *index_id, femu_i128_t start, bool ready, size_t count) {
  (void)femu_sbuf_puts(b, "{\"name\":\"projects/");
  (void)femu_sbuf_puts(b, project);
  (void)femu_sbuf_puts(b, "/databases/");
  (void)femu_sbuf_puts(b, database);
  (void)femu_sbuf_puts(b, "/operations/");
  (void)femu_sbuf_puts(b, op_id);
  (void)femu_sbuf_puts(b, "\",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.IndexOperationMetadata\","
                          "\"startTime\":");
  fsa_put_time(b, start);
  if (ready) {
    (void)femu_sbuf_puts(b, ",\"endTime\":");
    fsa_put_time(b, fsa_add_ns(start, 1000000LL));
  }
  (void)femu_sbuf_puts(b, ",\"index\":");
  fsa_put_index_name(b, project, database, d, index_id);
  if (!ready) {
    (void)femu_sbuf_puts(b, ",\"state\":\"INITIALIZING\"}}");
    return;
  }
  (void)femu_sbuf_puts(b, ",\"state\":\"SUCCESSFUL\",\"progressDocuments\":{");
  if (count) {
    char progress[128];
    snprintf(progress, sizeof(progress), "\"estimatedWork\":\"%zu\",\"completedWork\":\"%zu\"", count, count);
    (void)femu_sbuf_puts(b, progress);
  }
  (void)femu_sbuf_puts(b, "}},\"done\":true,\"response\":");
  fsa_put_index(b, project, database, d, index_id, true, true);
  (void)femu_sbuf_put_byte(b, '}');
}

/* --- Request context --- */

typedef struct {
  femu_services_t *svc;
  femu_fs_admin_t *a;
  femu_i128_t now;
  femu_arena_t *arena;
  fsa_reply_t r;
  femu_qparams_t qp;
  const femu_json_val_t *body; /* NULL: no body or not JSON */
  femu_json_val_t body_val;
  bool *mutated;
  femu_fs_admin_precommit_fn precommit;
  void *precommit_ctx;
} fsa_ctx_t;

static const femu_json_val_t *fsa_member(const fsa_ctx_t *c, const char *name) {
  if (c->body == NULL || c->body->kind != FEMU_JSON_OBJECT) return NULL;
  return femu_json_object_get(c->body, femu_slice_from_cstr(name));
}

typedef struct {
  const char *name;
  int value; /* -1: the unspecified value */
} fsa_enum_t;

/* `parse_enum`: absent or null is none; a name outside `values` is production's refusal (`refused`). */
static bool fsa_parse_enum(fsa_ctx_t *c, const char *key, const char *field, const char *type_name, const fsa_enum_t *values,
                           size_t count, int *out, bool *refused) {
  *out = -1;
  *refused = false;
  const femu_json_val_t *v = fsa_member(c, key);
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  /* PITR uses the same ProtoJSON numbers as RealtimeUpdatesMode. */
  if (strcmp(key, "pointInTimeRecoveryEnablement") == 0 && v->kind == FEMU_JSON_INT64) {
    int32_t mode = femu_fs_realtime_number(v->u.int64_val);
    if (mode != -2) {
      *out = mode;
      return true;
    }
  }
  if (v->kind == FEMU_JSON_STRING) {
    for (size_t i = 0U; i < count; i++) {
      if (femu_svc_same(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)values[i].name, strlen(values[i].name))) {
        *out = values[i].value;
        return true;
      }
    }
  }
  char text[300];
  if (!fsa_value_text(v, c->arena, text, sizeof(text))) memcpy(text, "?", 2U);
  char msg[600];
  char kind[192];
  snprintf(kind, sizeof(kind), "type.googleapis.com/google.firestore.admin.v1.%s", type_name);
  femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, field, kind, FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(text));
  *refused = true;
  return fsa_violation(&c->r, field, msg);
}

static const fsa_enum_t k_types[] = {
    {"DATABASE_TYPE_UNSPECIFIED", -1}, {"FIRESTORE_NATIVE", FSA_NATIVE}, {"DATASTORE_MODE", FSA_DATASTORE}};
static const fsa_enum_t k_editions[] = {
    {"DATABASE_EDITION_UNSPECIFIED", -1}, {"STANDARD", FSA_STANDARD}, {"ENTERPRISE", FSA_ENTERPRISE}};
static const fsa_enum_t k_concurrency[] = {{"CONCURRENCY_MODE_UNSPECIFIED", -1},
                                           {"PESSIMISTIC", FSA_PESSIMISTIC},
                                           {"OPTIMISTIC", FSA_OPTIMISTIC},
                                           {"OPTIMISTIC_WITH_ENTITY_GROUPS", FSA_OPTIMISTIC_EG}};
static const fsa_enum_t k_pitr[] = {
    {"POINT_IN_TIME_RECOVERY_ENABLEMENT_UNSPECIFIED", -1},
    {"POINT_IN_TIME_RECOVERY_DISABLED", 0}, {"POINT_IN_TIME_RECOVERY_ENABLED", 1}};
static const fsa_enum_t k_protection[] = {
    {"DELETE_PROTECTION_STATE_UNSPECIFIED", -1}, {"DELETE_PROTECTION_DISABLED", 0}, {"DELETE_PROTECTION_ENABLED", 1}};

#define FSA_ENUM(c, key, field, type, values, out, refused) \
  fsa_parse_enum((c), (key), (field), (type), (values), sizeof(values) / sizeof((values)[0]), (out), (refused))

/* `realtimeUpdatesMode` by its name or, as ProtoJSON also reads an enum, by its number. */
static bool fsa_parse_realtime(fsa_ctx_t *c, int *out, bool *refused) {
  static const fsa_enum_t modes[] = {{"REALTIME_UPDATES_MODE_UNSPECIFIED", -1},
                                     {"REALTIME_UPDATES_MODE_ENABLED", FSA_REALTIME_ENABLED},
                                     {"REALTIME_UPDATES_MODE_DISABLED", FSA_REALTIME_DISABLED}};
  const femu_json_val_t *v = fsa_member(c, "realtimeUpdatesMode");
  int32_t mode = -2;
  if (v != NULL && v->kind == FEMU_JSON_INT64) mode = femu_fs_realtime_number(v->u.int64_val);
  if (v != NULL && v->kind == FEMU_JSON_DOUBLE) { /* 1.0 and 1e0 are the integer 1. */
    for (int64_t number = 0; number <= 2; number++) {
      if (v->u.double_val == (double)number) mode = femu_fs_realtime_number(number);
    }
  }
  if (mode != -2) {
    *out = mode;
    *refused = false;
    return true;
  }
  return FSA_ENUM(c, "realtimeUpdatesMode", "database.realtime_updates_mode", "Database.RealtimeUpdatesMode", modes, out, refused);
}

static bool fsa_missing_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  return fsa_errorf(&c->r, "NOT_FOUND", "Project '%.*s' or database '%.*s' does not exist.", (int)project.len,
                    (const char *)project.ptr, (int)database.len, (const char *)database.ptr);
}

static bool fsa_reply_database(fsa_ctx_t *c, const fsa_db_t *d) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  if (!fsa_database_json(&b, d, c->now, false, false)) {
    femu_sbuf_free(&b);
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
}

static bool fsa_list_databases(fsa_ctx_t *c, femu_slice_t project) {
  femu_slice_t v;
  uint32_t show = 0U;
  for (size_t i = 0U; i < c->qp.count; i++) {
    if (!fsa_eq("showDeleted", c->qp.keys[i])) continue;
    v = c->qp.vals[i];
    show = femu_fs_catalog_show_deleted(show, fsa_eq("true", v), fsa_eq("false", v));
  }
  if (show == 3U) return fsa_error(&c->r, "INVALID_ARGUMENT", "showDeleted must be true or false");
  bool show_deleted = show == 2U;
  if (femu_svc_get_qparam(&c->qp, "pageSize", &v) || femu_svc_get_qparam(&c->qp, "pageToken", &v)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "pageSize and pageToken are not supported");
  }
  /* The unprompted ones come into the catalog on first sight. */
  (void)fsa_get(c->svc, c->a, project, femu_slice_from_cstr("(default)"));
  for (size_t i = 0U; i < c->svc->fs_declared_db_count; i++) {
    (void)fsa_get(c->svc, c->a, project,
                  femu_slice_from_bytes((const uint8_t *)c->svc->fs_declared_db[i], c->svc->fs_declared_db_len[i]));
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 2048U);
  (void)femu_sbuf_puts(&b, "{\"databases\":[");
  bool any = false;
  for (size_t i = 0U; i < c->a->db_count; i++) {
    if (!fsa_eq(c->a->dbs[i].project, project)) continue;
    if (any) (void)femu_sbuf_put_byte(&b, ',');
    (void)fsa_database_json(&b, &c->a->dbs[i], c->now, false, false);
    any = true;
  }
  for (size_t i = 0U; show_deleted && i < c->a->deleted_count; i++) {
    if (!fsa_eq(c->a->deleted[i].project, project)) continue;
    if (any) (void)femu_sbuf_put_byte(&b, ',');
    (void)fsa_database_json(&b, &c->a->deleted[i], c->now, true, false);
    any = true;
  }
  (void)femu_sbuf_puts(&b, "]}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  /* Proto3 JSON leaves out an empty list. */
  return any ? fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len) : fsa_ok_cstr(&c->r, "{}");
}

static bool fsa_get_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  if (d != NULL) return fsa_reply_database(c, d);
  if (fsa_was_deleted(c->a, project, database)) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  return fsa_missing_database(c, project, database);
}

static bool fsa_create_database(fsa_ctx_t *c, femu_slice_t project) {
  femu_slice_t database = femu_slice_from_bytes(NULL, 0U);
  (void)femu_svc_get_qparam(&c->qp, "databaseId", &database);
  if (!femu_fs_database_id_creatable(database)) {
    if (femu_fs_uuid_id(database.ptr, database.len))
      return fsa_error(&c->r, "INVALID_ARGUMENT", "database_id must not be UUID or UUID like string that matches ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$");
    return fsa_error(&c->r, "INVALID_ARGUMENT", FEMU_FS_DATABASE_ID_RULE);
  }
  int type = -1, edition = -1, concurrency = -1, protection = -1;
  bool refused = false;
  int pitr;
  if (!FSA_ENUM(c, "pointInTimeRecoveryEnablement", "database.point_in_time_recovery_enablement",
                "Database.PointInTimeRecoveryEnablement", k_pitr, &pitr, &refused) || refused) return true;
  if (femu_fs_pitr_unsupported(true, pitr))
    return fsa_error(&c->r, "UNIMPLEMENTED", "Point-in-time recovery is not supported.");

  if (!FSA_ENUM(c, "type", "database.type", "Database.DatabaseType", k_types, &type, &refused) || refused) return true;
  if (!FSA_ENUM(c, "databaseEdition", "database.database_edition", "Database.DatabaseEdition", k_editions, &edition,
                &refused) ||
      refused) {
    return true;
  }
  if (!FSA_ENUM(c, "concurrencyMode", "database.concurrency_mode", "Database.ConcurrencyMode", k_concurrency, &concurrency,
                &refused) ||
      refused) {
    return true;
  }
  if (!FSA_ENUM(c, "deleteProtectionState", "database.delete_protection_state", "Database.DeleteProtectionState",
                k_protection, &protection, &refused) ||
      refused) {
    return true;
  }
  static const fsa_enum_t modes[] = {
      {"DATA_ACCESS_MODE_UNSPECIFIED", -1}, {"DATA_ACCESS_MODE_DISABLED", 0}, {"DATA_ACCESS_MODE_ENABLED", 1}};
  int native_mode, mongo_mode;
  if (!FSA_ENUM(c, "firestoreDataAccessMode", "database.firestore_data_access_mode", "Database.DataAccessMode",
                modes, &native_mode, &refused) || refused) return true;
  if (!FSA_ENUM(c, "mongodbCompatibleDataAccessMode", "database.mongodb_compatible_data_access_mode", "Database.DataAccessMode",
                modes, &mongo_mode, &refused) || refused) return true;
  int realtime;
  if (!fsa_parse_realtime(c, &realtime, &refused) || refused) return true;
  const femu_json_val_t *loc = fsa_member(c, "locationId");
  bool location = loc != NULL && loc->kind == FEMU_JSON_STRING && loc->u.str_val.len > 0U;
  bool known = location && type >= 0 && fsa_location_exists(loc->u.str_val);
  uint32_t issue = femu_fs_catalog_create_fields(location, type, known);
  if (issue == 1U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "location_id must be specified when creating a database.");
  }
  if (issue == 2U) return fsa_error(&c->r, "INVALID_ARGUMENT", "database type must be set.");
  if (issue == 3U) {
    return fsa_error_echo(&c->r, "PERMISSION_DENIED", "Permission denied on 'locations/", loc->u.str_val,
                          "' (or it may not exist).");
  }
  const femu_json_val_t *cmek = fsa_member(c, "cmekConfig");
  const femu_json_val_t *tags = fsa_member(c, "tags");
  bool has_tags = tags != NULL && tags->kind == FEMU_JSON_OBJECT;
  uint32_t option = femu_fs_catalog_create_options(cmek != NULL && cmek->kind != FEMU_JSON_NULL, has_tags,
                                                    has_tags ? tags->u.object_val.count : 0U);
  if (option == 1U) {
    static const char k_cmek[] =
        "You have reached the maximum number of CMEK (Customer-managed encryption keys) databases per project or per "
        "organization. Please delete an unused CMEK database and try again. Or you haven't requested CMEK database "
        "creation allowlist for this project. Please request access by filling out the form at "
        "https://forms.gle/D3cB7xY6A44aVusY9";
    return fsa_error_details(&c->r, "RESOURCE_EXHAUSTED", k_cmek,
                             "[{\"@type\":\"type.googleapis.com/google.rpc.QuotaFailure\",\"violations\":[{\"description\":"
                             "\"You have reached the maximum number of CMEK (Customer-managed encryption keys) databases "
                             "per project or per organization. Please delete an unused CMEK database and try again. Or you "
                             "haven't requested CMEK database creation allowlist for this project. Please request access by "
                             "filling out the form at https://forms.gle/D3cB7xY6A44aVusY9\"}]}]");
  }
  if (option == 2U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT",
                     "INVALID_ARGUMENT: field [tags.tagKey] has issue [Invalid tag key specified. Please specify a valid "
                     "tag key in the format <tag namespace>/<tag key name> where the tag namespace is the ID of the "
                     "organization or name of the project that the tag key is defined in or tagKeys/<tag_key_id>. For "
                     "example: \"123/environment\", or \"my-project/env\", or \"tagKeys/123\".]\nfield [tags.tagValue] "
                     "has issue [Invalid tag value specified. Please specify a valid tag value. This must be the name of "
                     "the value created under the specified tag key. For example: \"production\", or \"tagValues/456\".]");
  }
  /* `AdminCatalog::create`. */
  bool unprompted = fs_database_exists_unprompted(c->svc, database);
  bool live = fsa_live(c->a, project, database) != NULL;
  bool deleted = !live && unprompted && fsa_was_deleted(c->a, project, database);
  if (femu_fs_catalog_origin(live, unprompted, deleted) != 0U) {
    return fsa_error(&c->r, "ALREADY_EXISTS", "Database already exists. Please use another database_id");
  }
  femu_i128_t last = femu_i128_zero();
  bool has_last = false;
  for (size_t i = 0U; i < c->a->deleted_count; i++) {
    if (!fsa_eq(c->a->deleted[i].project, project) || !fsa_eq(c->a->deleted[i].database, database)) continue;
    femu_i128_t t = c->a->deleted[i].delete_time;
    if (!has_last || femu_i128_cmp(t, last) > 0) last = t;
    has_last = true;
  }
  if (has_last) {
    uint64_t delay = (uint64_t)c->a->cooldown_seconds * 1000000000ULL;
    if (!femu_fs_catalog_elapsed(c->now.hi, c->now.lo, last.hi, last.lo, delay)) {
      unsigned __int128 left = (unsigned __int128)femu_i128_to_native(last) + delay - (unsigned __int128)femu_i128_to_native(c->now);
      return fsa_errorf(&c->r, "FAILED_PRECONDITION",
                        "Database ID '%.*s' is not available in project '%.*s'. Please retry in %lld seconds.",
                        (int)database.len, (const char *)database.ptr, (int)project.len, (const char *)project.ptr,
                        (long long)(left / 1000000000));
    }
  }
  fsa_db_t rec;
  memset(&rec, 0, sizeof(rec));
  if (!femu_svc_copy_text((uint8_t *)rec.project, FSA_ID_MAX, project.ptr, project.len) ||
      !femu_svc_copy_text((uint8_t *)rec.database, FSA_ID_MAX, database.ptr, database.len) ||
      loc->u.str_val.len >= sizeof(rec.location)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", FEMU_FS_DATABASE_ID_RULE);
  }
  memcpy(rec.location, loc->u.str_val.ptr, loc->u.str_val.len);
  fsa_next_uid(&c->a->uid_seed, (uint8_t *)rec.uid);
  rec.create_time = c->now;
  rec.update_time = c->now;
  rec.type = (fsa_type_t)type;
  uint32_t selected;
  rec.concurrency = (fsa_concurrency_t)femu_fs_catalog_defaults(edition, concurrency, &selected);
  rec.edition = (fsa_edition_t)selected;
  rec.native_data_access = femu_fs_catalog_access(rec.edition == FSA_STANDARD, native_mode);
  /* Production (2026-12-24): Enterprise defaults MongoDB access to DISABLED when Firestore access is enabled and MongoDB is omitted; explicit dual-API enablement still enables both. */
  rec.mongodb_data_access = femu_fs_catalog_access(rec.edition == FSA_ENTERPRISE && !rec.native_data_access, mongo_mode);
  rec.realtime_updates_mode = (fsa_realtime_mode_t)femu_fs_realtime_create(realtime, rec.edition == FSA_ENTERPRISE, rec.type == FSA_DATASTORE);
  rec.delete_protection = protection == 1;
  rec.free_tier = femu_slice_eq(database, femu_slice_from_cstr("(default)"));
  fsa_db_t *d = fsa_insert_db(c->a, &rec);
  if (d == NULL) return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "fireemu holds no more databases");
  /* A fresh database starts without the indexes a deleted one had (`drop_database` was applied at the delete). */
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  (void)fsa_database_json(&b, d, c->now, false, true);
  femu_slice_t resource, op;
  if (!femu_sbuf_finish_arena(&b, &resource) ||
      !fsa_record_db_op(c->a, project, database, FSA_OP_CREATE_DB, "CreateDatabaseMetadata", resource, c->arena, &op)) {
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  *c->mutated = true;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, op.ptr, op.len);
}

static bool fsa_patch_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
  (void)femu_svc_get_qparam(&c->qp, "updateMask", &raw);
  /* The paths named (all of them when the mask names none). */
  bool want_pitr = false;
  bool any_path = false, want_protection = false, want_concurrency = false, want_type = false, want_realtime = false;
  size_t i = 0U;
  while (i < raw.len) {
    size_t end;
    size_t next = femu_svc_split_next(raw.ptr, i, raw.len, ',', &end);
    femu_slice_t p = femu_text_trim(femu_slice_from_bytes(raw.ptr + i, end - i));
    i = next;
    if (p.len == 0U) continue;
    uint32_t path = femu_fs_catalog_mask_path(
        fsa_eq("deleteProtectionState", p) || fsa_eq("delete_protection_state", p),
        fsa_eq("concurrencyMode", p) || fsa_eq("concurrency_mode", p), fsa_eq("type", p),
        fsa_eq("pointInTimeRecoveryEnablement", p) || fsa_eq("point_in_time_recovery_enablement", p),
        fsa_eq("locationId", p) || fsa_eq("location_id", p), fsa_eq("databaseEdition", p) || fsa_eq("database_edition", p),
        fsa_eq("realtimeUpdatesMode", p) || fsa_eq("realtime_updates_mode", p));
    want_pitr = want_pitr || path == 4U;
    if (path == 5U) return fsa_error(&c->r, "INVALID_ARGUMENT", "Changing database location is not supported.");
    if (path == 6U) return fsa_error(&c->r, "INVALID_ARGUMENT", "Changing the edition of a database is not supported.");
    if (path == 8U) return fsa_error(&c->r, "INVALID_ARGUMENT", "Invalid updateMask for database proto.");
    any_path = true;
    want_protection = want_protection || path == 1U;
    want_concurrency = want_concurrency || path == 2U;
    want_type = want_type || path == 3U;
    want_realtime = want_realtime || path == 7U;
  }
  int concurrency = -1, protection = -1, type = -1;
  bool refused = false;
  int pitr;
  if (!FSA_ENUM(c, "pointInTimeRecoveryEnablement", "database.point_in_time_recovery_enablement",
                "Database.PointInTimeRecoveryEnablement", k_pitr, &pitr, &refused) || refused) return true;
  if (femu_fs_pitr_unsupported(want_pitr || !any_path, pitr))
    return fsa_error(&c->r, "UNIMPLEMENTED", "Point-in-time recovery is not supported.");

  if (!FSA_ENUM(c, "concurrencyMode", "database.concurrency_mode", "Database.ConcurrencyMode", k_concurrency, &concurrency,
                &refused) ||
      refused) {
    return true;
  }
  if (!FSA_ENUM(c, "deleteProtectionState", "database.delete_protection_state", "Database.DeleteProtectionState",
                k_protection, &protection, &refused) ||
      refused) {
    return true;
  }
  if (!FSA_ENUM(c, "type", "database.type", "Database.DatabaseType", k_types, &type, &refused) || refused) return true;
  int realtime;
  if (!fsa_parse_realtime(c, &realtime, &refused) || refused) return true;
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  if (femu_fs_catalog_probe_documents(d != NULL, any_path, want_type, type)) {
    femu_slice_t key;
    if (!fsa_first_document(c->svc, project, database, c->arena, &key)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    if (key.len > 0U) {
      return fsa_error_echo(&c->r, "FAILED_PRECONDITION", "A document with key '", key,
                            "' exists in the database. The database must be empty to make this change. Delete this "
                            "document and try again.");
    }
  }
  if (d == NULL) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  d->concurrency = (fsa_concurrency_t)femu_fs_catalog_patch(any_path, want_concurrency, concurrency, d->concurrency);
  d->delete_protection = femu_fs_catalog_patch(any_path, want_protection, protection, d->delete_protection) == 1;
  fsa_type_t prev_type = d->type;
  d->type = (fsa_type_t)femu_fs_catalog_patch(any_path, want_type, type, d->type);
  if (d->type == FSA_DATASTORE) {
    d->realtime_updates_mode = FSA_REALTIME_DISABLED;
  } else if (prev_type == FSA_DATASTORE && d->edition == FSA_STANDARD && (!want_realtime || realtime < 0)) {
    d->realtime_updates_mode = FSA_REALTIME_ENABLED;
  } else {
    d->realtime_updates_mode = (fsa_realtime_mode_t)femu_fs_catalog_patch(any_path, want_realtime, realtime, d->realtime_updates_mode);
  }
  if (!want_pitr || want_type || want_protection || want_concurrency || want_realtime) d->update_time = c->now;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  (void)fsa_database_json(&b, d, c->now, false, true);
  femu_slice_t resource, op;
  if (!femu_sbuf_finish_arena(&b, &resource) ||
      !fsa_record_db_op(c->a, project, database, FSA_OP_UPDATE_DB, "UpdateDatabaseMetadata", resource, c->arena, &op)) {
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  *c->mutated = true;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, op.ptr, op.len);
}

/* `IndexRegistry::drop_database` and `FieldRegistry::forget`: a database created again starts without them. */
static void fsa_drop_indexes(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  size_t w = 0U;
  for (size_t i = 0U; i < a->index_count; i++) {
    size_t target;
    if (femu_fs_admin_compact_index(fsa_eq(a->indexes[i].project, project), fsa_eq(a->indexes[i].database, database),
                                    i, a->index_count, &w, &target)) {
      if (target != i) a->indexes[target] = a->indexes[i];
    } else {
      fsa_def_free(&a->indexes[i].def);
    }
  }
  a->index_count = w;
  w = 0U;
  for (size_t i = 0U; i < a->withdrawn_count; i++) {
    size_t target;
    if (femu_fs_admin_compact_index(fsa_eq(a->withdrawn[i].project, project), fsa_eq(a->withdrawn[i].database, database),
                                    i, a->withdrawn_count, &w, &target) && target != i) {
      a->withdrawn[target] = a->withdrawn[i];
    }
  }
  a->withdrawn_count = w;
  if (!fsa_listed(a->dropped, a->dropped_count, project, database, NULL) &&
      fsa_grow((void **)&a->dropped, &a->dropped_cap, a->dropped_count, sizeof(fsa_withdrawn_t), FSA_MAX_DELETED)) {
    fsa_withdrawn_t *d = &a->dropped[a->dropped_count++];
    memset(d, 0, sizeof(*d));
    (void)femu_svc_copy_text((uint8_t *)d->project, FSA_ID_MAX, project.ptr, project.len);
    (void)femu_svc_copy_text((uint8_t *)d->database, FSA_ID_MAX, database.ptr, database.len);
  }
}

static bool fsa_delete_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  femu_slice_t etag;
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  bool has_etag = femu_svc_get_qparam(&c->qp, "etag", &etag);
  bool valid_etag = has_etag && femu_fs_base64_text(etag.ptr, etag.len);
  uint32_t issue = femu_fs_catalog_delete(d != NULL, has_etag, valid_etag, d != NULL && d->delete_protection);
  if (issue == 1U) return fsa_error(&c->r, "INTERNAL", "Internal error encountered.");
  if (issue == 2U) return fsa_error(&c->r, "ABORTED", "There are concurrent database changes, please try again.");
  if (issue == 3U) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  if (issue == 4U) {
    return fsa_error(&c->r, "FAILED_PRECONDITION",
                     "Cannot delete the database because delete protection state is set to DELETE_PROTECTION_ENABLED.");
  }
  if (!fsa_grow((void **)&c->a->deleted, &c->a->deleted_cap, c->a->deleted_count, sizeof(fsa_db_t), FSA_MAX_DELETED)) {
    return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "fireemu holds no more deleted databases");
  }
  if (!fsa_drop_documents(c->svc, project, database)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  fsa_db_t tomb = *d;
  tomb.delete_time = c->now;
  c->a->deleted[c->a->deleted_count++] = tomb;
  size_t at = (size_t)(d - c->a->dbs);
  memmove(&c->a->dbs[at], &c->a->dbs[at + 1U], femu_fs_catalog_tail(c->a->db_count, at) * sizeof(fsa_db_t));
  c->a->db_count--;
  fsa_drop_indexes(c->a, project, database);
  for (fsa_override_t **link = &c->a->fields; *link;) {
    fsa_override_t *p = *link;
    if (fsa_eq(p->project, project) && fsa_eq(p->database, database)) {
      *link = p->next;
      fsa_override_free(p);
    } else link = &p->next;
  }
  for (femu_fs_ttl_catalog_t **p = &c->a->ttl; *p; p = &(*p)->next) {
    if (fsa_eq((*p)->project, project) && fsa_eq((*p)->database, database)) {
      fsa_ttl_drop(p);
      break;
    }
  }
  /* A database created again under the id starts without the rules set for this one (reference `admin/rest.rs` 899). */
  femu_services_forget_database_rules(c->svc, project, database);
  femu_services_forget_database_rules(c->svc, femu_slice_from_cstr(""), database);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  (void)fsa_database_json(&b, &tomb, c->now, true, true);
  femu_slice_t resource, op;
  if (!femu_sbuf_finish_arena(&b, &resource) ||
      !fsa_record_db_op(c->a, project, database, FSA_OP_DELETE_DB, "DeleteDatabaseMetadata", resource, c->arena, &op)) {
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  *c->mutated = true;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, op.ptr, op.len);
}

/* --- Index routes --- */

static bool fsa_indexes(fsa_ctx_t *c, femu_slice_t method, femu_slice_t project, femu_slice_t database, femu_slice_t group,
                        size_t rest_count, femu_slice_t id) {
  if (fsa_get(c->svc, c->a, project, database) == NULL) return fsa_missing_database(c, project, database);
  bool any_group = femu_slice_eq(group, femu_slice_from_cstr("-"));
  uint32_t route = femu_fs_admin_index_route(rest_count, fsa_eq("POST", method), fsa_eq("GET", method), fsa_eq("DELETE", method));
  if (route == 1U) {
    if (c->body == NULL) return fsa_error(&c->r, "INVALID_ARGUMENT", "query_scope must be specified.");
    femu_fs_index_def_t def;
    bool refused = false;
    if (!fsa_parse_index(group, c->body, c->arena, &def, &c->r, &refused)) return true;
    size_t n = 0U;
    fsa_view_t *view = fsa_view(c->a, project, database, &n);
    if (view == NULL) {
      fsa_def_free(&def);
      return fsa_error(&c->r, "INTERNAL", "Out of memory");
    }
    size_t duplicate = 0U;
    while (duplicate < n && !fsa_def_eq(view[duplicate].def, &def)) duplicate++;
    uint32_t issue = femu_fs_admin_create_index(duplicate, n);
    if (issue == 1U) {
      char msg[64];
      (void)snprintf(msg, sizeof(msg), "index already exists with index ID = %s", view[duplicate].id);
      free(view);
      fsa_def_free(&def);
      return fsa_error(&c->r, "ALREADY_EXISTS", msg);
    }
    free(view);
    if (issue == 2U) {
      fsa_def_free(&def);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "Maximum number of composite indexes for a database: 8192");
    }
    if (!fsa_grow((void **)&c->a->indexes, &c->a->index_cap, c->a->index_count, sizeof(fsa_index_t), FSA_MAX_INDEXES)) {
      fsa_def_free(&def);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "Maximum number of composite indexes for a database: 8192");
    }
    fsa_index_t *ix = &c->a->indexes[c->a->index_count];
    memset(ix, 0, sizeof(*ix));
    (void)femu_svc_copy_text((uint8_t *)ix->project, FSA_ID_MAX, project.ptr, project.len);
    (void)femu_svc_copy_text((uint8_t *)ix->database, FSA_ID_MAX, database.ptr, database.len);
    char seed[200];
    (void)snprintf(seed, sizeof(seed), "%.*s/%.*s/reserved/%llu", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr, (unsigned long long)c->a->op_ordinal++);
    fsa_opaque_id(seed, 88U, ix->operation);
    c->a->index_seed += 0x9e3779b97f4a7c15ULL;
    fsa_encode_index_id(c->a->index_seed, (uint8_t *)ix->id);
    ix->def = def;
    ix->start_time = c->now;
    ix->started_mono_ns = fsa_mono_ns();
    fsa_op_t *op = fsa_push_op(c->a, project, database);
    if (op == NULL) {
      fsa_def_free(&ix->def);
      return fsa_error(&c->r, "INTERNAL", "Out of memory");
    }
    c->a->index_count++;
    op->kind = FSA_OP_INDEX;
    memcpy(op->id, ix->operation, sizeof(op->id));
    memcpy(op->index_id, ix->id, sizeof(op->index_id));
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 512U);
    fsa_put_index_operation(&b, ix->project, ix->database, ix->operation, &ix->def, ix->id, ix->start_time, false, 0U);
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    op->initial = fsa_strdup_slice(out);
    *c->mutated = true;
    return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
  }
  if (route == 2U) {
    size_t n = 0U;
    fsa_view_t *view = fsa_view(c->a, project, database, &n);
    if (view == NULL) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 1024U);
    (void)femu_sbuf_puts(&b, "{\"indexes\":[");
    bool any = false;
    char project_c[FSA_ID_MAX], database_c[FSA_ID_MAX];
    (void)femu_svc_copy_text((uint8_t *)project_c, FSA_ID_MAX, project.ptr, project.len);
    (void)femu_svc_copy_text((uint8_t *)database_c, FSA_ID_MAX, database.ptr, database.len);
    for (size_t i = 0U; i < n; i++) {
      if (!any_group && !fsa_eq(view[i].def->collection_group, group)) continue;
      if (any) (void)femu_sbuf_put_byte(&b, ',');
      bool ready = view[i].runtime == NULL || femu_fs_catalog_ready(view[i].runtime->start_time, view[i].runtime->started_mono_ns,
                                                               c->now, fsa_mono_ns(), false);
      fsa_put_index(&b, project_c, database_c, view[i].def, view[i].id, ready, false);
      any = true;
    }
    free(view);
    (void)femu_sbuf_puts(&b, "]}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return any ? fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len) : fsa_ok_cstr(&c->r, "{}");
  }
  if (route == 3U) {
    if (!(id.len <= 1000000000000U && femu_fs_index_id_ok(id.ptr, id.len))) {
      return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Invalid index resource id \"", id, "\".");
    }
    size_t n = 0U;
    fsa_view_t *view = fsa_view(c->a, project, database, &n);
    if (view == NULL) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    for (size_t i = 0U; i < n; i++) {
      bool same = fsa_eq(view[i].id, id);
      uint32_t match = femu_fs_admin_index_lookup(same, any_group, same && !any_group && fsa_eq(view[i].def->collection_group, group));
      if (!match) continue;
      if (match == 2U) break;
      char project_c[FSA_ID_MAX], database_c[FSA_ID_MAX];
      (void)femu_svc_copy_text((uint8_t *)project_c, FSA_ID_MAX, project.ptr, project.len);
      (void)femu_svc_copy_text((uint8_t *)database_c, FSA_ID_MAX, database.ptr, database.len);
      femu_sbuf_t b;
      femu_sbuf_init(&b, c->arena, 512U);
      bool ready = view[i].runtime == NULL || femu_fs_catalog_ready(view[i].runtime->start_time, view[i].runtime->started_mono_ns,
                                                               c->now, fsa_mono_ns(), false);
      fsa_put_index(&b, project_c, database_c, view[i].def, view[i].id, ready, false);
      free(view);
      femu_slice_t out;
      if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
      return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
    }
    free(view);
    return fsa_error(&c->r, "NOT_FOUND", "index not found.");
  }
  if (route == 4U) {
    bool removed = false;
    for (size_t i = 0U; i < c->a->index_count && !removed; i++) {
      fsa_index_t *ix = fsa_live_index(c->a, i, project, database);
      if (ix != NULL && fsa_eq(ix->id, id) && (any_group || fsa_eq(ix->def.collection_group, group))) {
        ix->deleted = true;
        ix->deleted_seq = ++c->a->delete_seq;
        removed = true;
      }
    }
    if (!removed) {
      size_t n = 0U;
      fsa_view_t *view = fsa_view(c->a, project, database, &n);
      for (size_t i = 0U; view != NULL && i < n; i++) {
        if (view[i].runtime == NULL && fsa_eq(view[i].id, id) &&
            (any_group || fsa_eq(view[i].def->collection_group, group)) &&
            fsa_grow((void **)&c->a->withdrawn, &c->a->withdrawn_cap, c->a->withdrawn_count, sizeof(fsa_withdrawn_t),
                     FSA_MAX_INDEXES)) {
          fsa_withdrawn_t *w = &c->a->withdrawn[c->a->withdrawn_count++];
          memset(w, 0, sizeof(*w));
          (void)femu_svc_copy_text((uint8_t *)w->project, FSA_ID_MAX, project.ptr, project.len);
          (void)femu_svc_copy_text((uint8_t *)w->database, FSA_ID_MAX, database.ptr, database.len);
          memcpy(w->id, view[i].id, sizeof(w->id));
          w->seq = ++c->a->delete_seq;
          break;
        }
      }
      free(view);
    }
    *c->mutated = true;
    return fsa_ok_cstr(&c->r, "{}");
  }
  return false;
}

/* --- Operation routes --- */

typedef struct {
  size_t prefix_len;
  const char *group;
  size_t count;
} fsa_progress_t;

static bool fsa_count_group(femu_slice_t key, femu_slice_t value, void *ctx) {
  (void)value;
  fsa_progress_t *progress = ctx;
  if (key.len <= progress->prefix_len) return true;
  const uint8_t *path = key.ptr + progress->prefix_len;
  size_t start, end;
  if (femu_fs_bulk_delete_last_collection(path, key.len - progress->prefix_len, &start, &end) &&
      fsa_eq(progress->group, femu_slice_from_bytes(path + start, end - start))) ++progress->count;
  return true;
}

static bool fsa_put_field_operation(fsa_ctx_t *c, femu_sbuf_t *b, const fsa_op_t *op) {
  if (!femu_fs_catalog_ready(op->start, op->mono, c->now, op->mono ? fsa_mono_ns() : 0U, true)) return femu_sbuf_puts(b, op->initial);
  fsa_progress_t progress = {.group = op->field_group};
  char lo[200] = {0}, hi[200] = {0};
  fsa_db_prefix(femu_slice_from_cstr(op->project), femu_slice_from_cstr(op->database), lo, hi, sizeof(lo), &progress.prefix_len);
  if (progress.prefix_len && c->svc->firestore_store) {
    femu_range_bound_t lower = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, progress.prefix_len)};
    femu_range_bound_t upper = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, progress.prefix_len)};
    (void)femu_btree_range_scan(c->svc->firestore_store, lower, upper, false, 0, SIZE_MAX, fsa_count_group, &progress);
  }
  size_t len = op->current && progress.count ? strlen(op->current) : 0U;
  uint32_t insert = femu_fs_admin_op_progress(op->current != NULL, len, op->progress_at, progress.count);
  if (!insert) return false;
  if (insert == 1U) return femu_sbuf_puts(b, op->current);
  char json[128];
  snprintf(json, sizeof(json), ",\"progressDocuments\":{\"estimatedWork\":\"%zu\",\"completedWork\":\"%zu\"}",
           progress.count, progress.count);
  return femu_sbuf_put(b, op->current, op->progress_at) && femu_sbuf_puts(b, json) &&
         femu_sbuf_puts(b, op->current + op->progress_at);
}

static bool fsa_put_operation(fsa_ctx_t *c, femu_sbuf_t *b, const fsa_op_t *op) {
  uint32_t source = femu_fs_admin_op_source(op->kind, op->current != NULL);
  if (source == 1U) return fsa_put_field_operation(c, b, op);
  if (source != 2U) return femu_sbuf_puts(b, source == 3U ? op->current : "{}");
  femu_slice_t project = femu_slice_from_cstr(op->project), database = femu_slice_from_cstr(op->database);
  for (size_t i = 0U; i < c->a->index_count; i++) {
    const fsa_index_t *ix = fsa_live_index(c->a, i, project, database);
    if (ix && strcmp(ix->id, op->index_id) == 0) {
      fsa_progress_t progress = {.group = ix->def.collection_group};
      char lo[200] = {0}, hi[200] = {0};
      fsa_db_prefix(project, database, lo, hi, sizeof(lo), &progress.prefix_len);
      if (progress.prefix_len && c->svc->firestore_store) {
        femu_range_bound_t lower = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, progress.prefix_len)};
        femu_range_bound_t upper = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, progress.prefix_len)};
        (void)femu_btree_range_scan(c->svc->firestore_store, lower, upper, false, 0, SIZE_MAX, fsa_count_group, &progress);
      }
      fsa_put_index_operation(b, ix->project, ix->database, op->id, &ix->def, ix->id, ix->start_time,
                              femu_fs_catalog_ready(ix->start_time, ix->started_mono_ns, c->now, fsa_mono_ns(), false), progress.count);
      return true;
    }
  }
  return femu_sbuf_puts(b, op->initial != NULL ? op->initial : "{}");
}

static bool fsa_operation_done(fsa_ctx_t *c, const fsa_op_t *op) {
  if (op->kind == FSA_OP_FIELD) return femu_fs_catalog_ready(op->start, op->mono, c->now, op->mono ? fsa_mono_ns() : 0U, true);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)fsa_put_operation(c, &b, op);
  femu_slice_t s;
  if (!femu_sbuf_finish_arena(&b, &s)) return false;
  femu_json_val_t v;
  if (femu_json_parse(s, c->arena, &v) != FEMU_JSON_OK || v.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *done = femu_json_object_get(&v, femu_slice_from_cstr("done"));
  return done != NULL && done->kind == FEMU_JSON_BOOL && done->u.bool_val;
}

static bool fsa_operations(fsa_ctx_t *c, femu_slice_t method, femu_slice_t project, femu_slice_t database,
                           size_t rest_count, femu_slice_t id, femu_slice_t action) {
  uint32_t route = femu_fs_admin_op_route(rest_count, fsa_eq("GET", method), fsa_eq("DELETE", method),
                                         fsa_eq("POST", method), action.len == 0U, fsa_eq("cancel", action));
  if (!route) return false;
  if (route == 1U) {
    bool has_ops = false;
    for (size_t i = 0U; i < c->a->op_count; i++) {
      if (fsa_eq(c->a->ops[i].project, project) && fsa_eq(c->a->ops[i].database, database)) has_ops = true;
    }
    if (fsa_get(c->svc, c->a, project, database) == NULL && !has_ops) return fsa_missing_database(c, project, database);
    int filter = -1;
    femu_slice_t f;
    /* The last `filter` given. */
    for (size_t i = 0U; i < c->qp.count; i++) {
      if (femu_slice_eq(c->qp.keys[i], femu_slice_from_cstr("filter"))) f = c->qp.vals[i], filter = -2;
    }
    if (filter == -2) {
      f = femu_text_trim(f);
      filter = -1;
      if (f.len > 0U) {
        size_t eq = femu_svc_find(f.ptr, 0U, f.len, '=');
        size_t start, len;
        if (!femu_fs_admin_op_split(f.len, eq, &start, &len)) {
          return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Error evaluating filter: Filtering does not support GLOBAL comparator ",
                                f, ".");
        }
        femu_slice_t field = femu_text_trim(femu_slice_from_bytes(f.ptr, eq));
        femu_slice_t value = femu_text_trim(femu_slice_from_bytes(f.ptr + start, len));
        filter = femu_fs_admin_op_filter(fsa_eq("done", field), fsa_eq("true", value), fsa_eq("false", value));
        if (filter < 0) {
          return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Error evaluating filter: Unsupported filter ", f, ".");
        }
      }
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 1024U);
    (void)femu_sbuf_puts(&b, "{\"operations\":[");
    bool any = false;
    for (size_t i = 0U; i < c->a->op_count; i++) {
      const fsa_op_t *op = &c->a->ops[i];
      bool same_project = !op->deleted && fsa_eq(op->project, project);
      uint32_t visible = femu_fs_admin_op_visibility(op->deleted, same_project, same_project && fsa_eq(op->database, database),
                                                   op->kind, filter);
      if (!visible || (visible == 2U && fsa_operation_done(c, op) != (filter == 1))) continue;
      if (any) (void)femu_sbuf_put_byte(&b, ',');
      (void)fsa_put_operation(c, &b, op);
      any = true;
    }
    (void)femu_sbuf_puts(&b, "]}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return any ? fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len) : fsa_ok_cstr(&c->r, "{}");
  }
  fsa_op_t *op = fsa_find_op(c->a, project, database, id, false);
  bool hidden = route == 2U && !op && fsa_find_op(c->a, project, database, id, true);
  bool done = route == 3U && op && fsa_operation_done(c, op);
  uint32_t issue = femu_fs_admin_op_result(route, op != NULL, hidden, done, op && op->kind == FSA_OP_INDEX);
  if (issue == 1U) return fsa_error(&c->r, "NOT_FOUND", "Operation does not exist");
  if (issue == 2U) return fsa_error(&c->r, "NOT_FOUND", "Requested entity was not found.");
  if (issue == 3U) return fsa_error(&c->r, "FAILED_PRECONDITION", "Precondition check failed.");
  if (issue == 4U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "CancelOperation is not supported for operation type BUILD_INDEX.");
  }
  if (route == 2U) {
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 1024U);
    (void)fsa_put_operation(c, &b, op);
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
  }
  fsa_op_free(op);
  op->deleted = true;
  *c->mutated = true;
  return fsa_ok_cstr(&c->r, "{}");
}

/* --- Managed operation staging --- */

_Static_assert(FEMU_SVC_ERR_INVALID_ARGUMENT == 2 && FEMU_SVC_ERR_FAILED_PRECONDITION == 5 &&
                   FEMU_SVC_ERR_ABORTED == 6 && FEMU_SVC_ERR_PERMISSION_DENIED == 7 &&
                   FEMU_SVC_ERR_RESOURCE_EXHAUSTED == 9 && FEMU_SVC_ERR_CONTENTION == 11 &&
                   FEMU_SVC_ERR_DEADLOCK == 12, "Managed operation errors");
_Static_assert(FEMU_FS_PART_ALL_KINDS == 0 && FEMU_FS_PART_KIND == 1 && FEMU_FS_PART_NAMESPACE == 2,
               "Managed partition kinds");
_Static_assert(FSA_ID_MAX == 64, "Bucket owner project bound");

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  const femu_slice_t *cols;
  size_t col_count;
  bool all;
  femu_slice_t *keys;
  femu_slice_t *vals;
  size_t count;
  size_t cap;
  bool oom;
  size_t budget;
  const femu_fs_ttl_catalog_t *policies;
  femu_i128_t now;
  femu_arena_t *scratch;
} fsa_kv_list_t;

static bool fsa_collect_kv(femu_slice_t key, femu_slice_t val, void *ctx) {
  fsa_kv_list_t *l = (fsa_kv_list_t *)ctx;
  if (key.len <= l->prefix_len) return true;
  if (!l->all) {
    const uint8_t *rel = key.ptr + l->prefix_len;
    size_t rel_len = key.len - l->prefix_len;
    size_t cs = 0U, ce = 0U;
    if (!femu_fs_bulk_delete_last_collection(rel, rel_len, &cs, &ce)) return true;
    femu_slice_t col_seg = femu_slice_from_bytes(rel + cs, ce - cs);
    bool matched = false;
    for (size_t j = 0U; j < l->col_count; j++) {
      if (femu_slice_eq(col_seg, l->cols[j])) {
        if (l->policies) {
          const femu_fs_ttl_field_t *policy = &l->policies->fields[j];
          femu_value_t fields;
          femu_arena_reset_state(l->scratch);
          if (!femu_fs_managed_decode_doc(key, val, l->scratch, &fields)) {
            l->oom = true;
            return false;
          }
          uint32_t offset = (uint32_t)strtoul(policy->offset, NULL, 10);
          if (!femu_fs_ttl_expired(&fields, femu_slice_from_cstr(policy->field), offset, l->now)) return true;
        }
        matched = true;
        break;
      }
    }
    if (!matched) return true;
  }
  if (l->count == l->cap) {
    size_t ncap = femu_fs_record_capacity(l->cap, 16U, SIZE_MAX / sizeof(femu_slice_t));
    if (!ncap) {
      l->oom = true;
      return false;
    }
    femu_slice_t *nk = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nk));
    femu_slice_t *nv = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nv));
    if (nk == NULL || nv == NULL) {
      l->oom = true;
      return false;
    }
    if (l->count > 0U) {
      memcpy(nk, l->keys, l->count * sizeof(*nk));
      memcpy(nv, l->vals, l->count * sizeof(*nv));
    }
    l->keys = nk;
    l->vals = nv;
    l->cap = ncap;
  }
  uint8_t *kp = (uint8_t *)femu_arena_alloc(l->arena, key.len);
  uint8_t *vp = val.len > 0U ? (uint8_t *)femu_arena_alloc(l->arena, val.len) : NULL;
  if ((key.len > 0U && kp == NULL) || (val.len > 0U && vp == NULL)) {
    l->oom = true;
    return false;
  }
  if (key.len > 0U) memcpy(kp, key.ptr, key.len);
  if (val.len > 0U) memcpy(vp, val.ptr, val.len);
  size_t slot;
  uint32_t action = femu_fs_batch_append(&l->count, l->cap, l->budget, &slot);
  if (!action) return false;
  l->keys[slot] = femu_slice_from_bytes(kp, key.len);
  l->vals[slot] = femu_slice_from_bytes(vp, val.len);
  return action == 1U;
}

static void fsa_put_str_array(femu_sbuf_t *b, const femu_slice_t *items, size_t count) {
  (void)femu_sbuf_puts(b, "[");
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) (void)femu_sbuf_puts(b, ",");
    (void)femu_sbuf_put_json_str(b, items[i]);
  }
  (void)femu_sbuf_puts(b, "]");
}

static bool fsa_bulk_delete_documents(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  const femu_json_val_t *jcols = fsa_member(c, "collectionIds");
  const femu_json_val_t *jnss = fsa_member(c, "namespaceIds");
  femu_slice_t *cols = NULL, *nss = NULL;
  size_t col_count = 0U, ns_count = 0U;
  for (unsigned which = 0U; which < 2U; which++) {
    const femu_json_val_t *filter = which ? jnss : jcols;
    bool array = filter && filter->kind == FEMU_JSON_ARRAY;
    size_t length = array ? filter->u.array_val.count : 0U;
    uint32_t action = femu_fs_batch_filter(false, !filter || filter->kind == FEMU_JSON_NULL, array, length);
    if (action != 2U) continue;
    size_t bytes = femu_fs_batch_bytes(length, sizeof(femu_slice_t), SIZE_MAX);
    femu_slice_t *values = bytes ? (femu_slice_t *)femu_arena_alloc(c->arena, bytes) : NULL;
    if (!values) return fsa_error(&c->r, "INTERNAL", "out of memory");
    size_t kept = 0U;
    for (size_t i = 0U; i < length; i++) {
      const femu_json_val_t *v = &filter->u.array_val.items[i];
      size_t slot;
      uint32_t item = femu_fs_batch_filter_item(false, v->kind == FEMU_JSON_STRING, i, length, &kept, &slot);
      if (item == 2U) values[slot] = v->u.str_val;
    }
    if (which) {
      nss = values;
      ns_count = kept;
    } else {
      cols = values;
      col_count = kept;
    }
  }
  /* Match Rust precedence: (1) project/DB existence, (2) empty filter, (3) DB data-plane mode refusal. */
  femu_slice_t admit_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t admit_err = femu_fs_managed_admit_database(c->svc, project, database, false, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, true, false);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }
  if (!femu_fs_bulk_delete_filter_valid(col_count, ns_count)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT",
                     "Empty entity filter. To delete all entities, Use database deletion instead.");
  }
  admit_err = femu_fs_managed_admit_database(c->svc, project, database, true, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, true, true);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  /* Intentional atomicity note: Rust commits in 500-doc chunks; fireemu-fstar stages the full bulk delete in a single
   * CoW B-tree commit so OOM, lock contention, or gRPC frame failure never leaves a partial-delete state. */
  char lo[200] = {0}, hi[200] = {0};
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  uint64_t deleted_docs = 0ULL;
  uint64_t deleted_bytes = 0ULL;
  femu_i128_t commit_ns = c->now;
  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  bool has_staged = false;
  if (femu_fs_batch_scan(ns_count, col_count, n, c->svc->firestore_store != NULL)) {
    femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
    femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
    fsa_kv_list_t matched;
    memset(&matched, 0, sizeof(matched));
    matched.arena = c->arena;
    matched.prefix_len = n;
    matched.cols = cols;
    matched.col_count = col_count;
    (void)femu_btree_range_scan(c->svc->firestore_store, blo, bhi, false, 0U, SIZE_MAX, fsa_collect_kv, &matched);
    if (matched.oom) return fsa_error(&c->r, "INTERNAL", "out of memory");
    if (matched.count > 0U) {
      femu_slice_t stage_err_msg = femu_slice_from_bytes(NULL, 0U);
      femu_svc_err_t serr = femu_fs_managed_stage_delete(c->svc, project, database, matched.keys, matched.vals,
                                                         matched.count, c->now, c->arena, &staged, &deleted_bytes,
                                                         &commit_ns, &stage_err_msg);
      if (serr != FEMU_SVC_OK) {
        const char *code = femu_fs_batch_stage_error(serr);
        const char *msg = stage_err_msg.len ? (const char *)stage_err_msg.ptr : femu_fs_batch_stage_message(serr, false);
        return fsa_error(&c->r, code, msg);
      }
      deleted_docs = (uint64_t)matched.count;
      has_staged = true;
    }
  }

  femu_i128_t start_ns = c->now;
  femu_i128_t snap_ns = fsa_add_ns(start_ns, femu_fs_batch_snapshot_delay(start_ns.hi, start_ns.lo));
  femu_i128_t end_ns = fsa_add_ns(start_ns, 1000000);
  char start_str[FEMU_RFC3339_MAX_BYTES], end_str[FEMU_RFC3339_MAX_BYTES], snap_str[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(start_ns, true, start_str, NULL) != FEMU_CLOCK_OK) memcpy(start_str, "1970-01-01T00:00:00Z", 21U);
  if (femu_format_rfc3339(end_ns, true, end_str, NULL) != FEMU_CLOCK_OK) memcpy(end_str, "1970-01-01T00:00:00Z", 21U);
  if (femu_format_rfc3339(snap_ns, true, snap_str, NULL) != FEMU_CLOCK_OK) memcpy(snap_str, "1970-01-01T00:00:00Z", 21U);

  /* Prepare operation ID, JSON payloads, heap copies, and op-array capacity BEFORE publishing any state. */
  char seed[256];
  (void)snprintf(seed, sizeof(seed), "%.*s/%.*s/BulkDeleteDocuments/%llu", (int)project.len, (const char *)project.ptr,
                 (int)database.len, (const char *)database.ptr, (unsigned long long)c->a->op_ordinal);
  char op_id[96];
  fsa_opaque_id(seed, 88U, op_id);

  char op_name[320];
  (void)snprintf(op_name, sizeof(op_name), "projects/%.*s/databases/%.*s/operations/%s", (int)project.len,
                 (const char *)project.ptr, (int)database.len, (const char *)database.ptr, op_id);

  femu_sbuf_t b_init, b_done;
  femu_sbuf_init(&b_init, c->arena, 512U);
  (void)femu_sbuf_puts(&b_init, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_init, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.BulkDeleteDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_init, ",\"operationState\":\"PROCESSING\"");
  if (col_count > 0U) {
    (void)femu_sbuf_puts(&b_init, ",\"collectionIds\":");
    fsa_put_str_array(&b_init, cols, col_count);
  }
  if (ns_count > 0U) {
    (void)femu_sbuf_puts(&b_init, ",\"namespaceIds\":");
    fsa_put_str_array(&b_init, nss, ns_count);
  }
  (void)femu_sbuf_puts(&b_init, ",\"snapshotTime\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(snap_str));
  (void)femu_sbuf_puts(&b_init, "}}");

  femu_sbuf_init(&b_done, c->arena, 640U);
  (void)femu_sbuf_puts(&b_done, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_done, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.BulkDeleteDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_done, ",\"endTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(end_str));
  (void)femu_sbuf_puts(&b_done, ",\"operationState\":\"SUCCESSFUL\"");
  if (deleted_docs > 0ULL) {
    char pbuf[96];
    (void)snprintf(pbuf, sizeof(pbuf), ",\"progressDocuments\":{\"completedWork\":\"%" PRIu64 "\"}", deleted_docs);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressDocuments\":{}");
  }
  if (deleted_bytes > 0ULL) {
    char pbuf[96];
    (void)snprintf(pbuf, sizeof(pbuf), ",\"progressBytes\":{\"completedWork\":\"%" PRIu64 "\"}", deleted_bytes);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressBytes\":{}");
  }
  if (col_count > 0U) {
    (void)femu_sbuf_puts(&b_done, ",\"collectionIds\":");
    fsa_put_str_array(&b_done, cols, col_count);
  }
  if (ns_count > 0U) {
    (void)femu_sbuf_puts(&b_done, ",\"namespaceIds\":");
    fsa_put_str_array(&b_done, nss, ns_count);
  }
  (void)femu_sbuf_puts(&b_done, ",\"snapshotTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(snap_str));
  (void)femu_sbuf_puts(&b_done, "},\"done\":true,\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.BulkDeleteDocumentsResponse\"}}");

  femu_slice_t init_s = femu_slice_from_bytes(NULL, 0U), done_s = femu_slice_from_bytes(NULL, 0U);
  bool init_ok = femu_sbuf_finish_arena(&b_init, &init_s);
  bool done_ok = femu_sbuf_finish_arena(&b_done, &done_s);
  char *init_dup = init_ok ? fsa_strdup_slice(init_s) : NULL;
  char *done_dup = done_ok ? fsa_strdup_slice(done_s) : NULL;
  bool cap_ok = (init_dup != NULL && done_dup != NULL) &&
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), FSA_MAX_OPERATIONS);
  bool accepted = cap_ok && c->precommit && c->precommit(c->precommit_ctx, init_s);
  uint32_t publish = femu_fs_batch_publish(cap_ok, c->precommit != NULL, accepted, has_staged);
  if (publish < 2U) {
    free(init_dup);
    free(done_dup);
    if (has_staged) femu_fs_managed_abort_delete(c->svc, &staged);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  /* All fallible allocations (including gRPC protobuf/frame encoding) succeeded: commit atomically. */
  c->a->op_ordinal++;
  if (publish == 3U) {
    femu_fs_managed_commit_delete(c->svc, project, database, &staged, commit_ns);
    if (c->mutated != NULL) *c->mutated = true;
  }
  fsa_op_t *op = fsa_push_op(c->a, project, database);
  if (op == NULL) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }
  op->kind = FSA_OP_BULK_DELETE;
  memcpy(op->id, op_id, strlen(op_id) + 1U);
  op->initial = init_dup;
  op->current = done_dup;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, init_s.ptr, init_s.len);
}

static femu_slice_t fsa_join_prefix(femu_arena_t *arena, femu_slice_t prefix, femu_slice_t rel) {
  if (prefix.len == 0U) return rel;
  size_t size = femu_fs_catalog_echo_size(prefix.len, rel.len, 1U, SIZE_MAX);
  if (!size) return femu_slice_from_bytes(NULL, 0U);
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, size);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  size_t total = femu_fs_batch_join(buf, prefix.ptr, prefix.len, rel.len ? rel.ptr : (const uint8_t *)"", rel.len);
  return femu_slice_from_bytes(buf, total);
}

/* A project's default bucket name: `<id>.appspot.com` or `<id>.firebasestorage.app`. */
static const uint8_t k_fsa_appspot[] = ".appspot.com";
static const uint8_t k_fsa_storage_app[] = ".firebasestorage.app";
#define FSA_DEFAULT_BUCKET(b)                                                                    \
  (femu_fs_proper_suffix((b).ptr, (b).len, k_fsa_appspot, sizeof(k_fsa_appspot) - 1U) ||          \
   femu_fs_proper_suffix((b).ptr, (b).len, k_fsa_storage_app, sizeof(k_fsa_storage_app) - 1U))

static bool fsa_bucket_owner_permits(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t bucket) {
  if (FSA_DEFAULT_BUCKET(bucket)) {
    /* Only its own project may use a default bucket; to any other it answers as absent (reference
     * managed_storage.rs `BucketOwners::permits`). */
    size_t suffix = femu_fs_proper_suffix(bucket.ptr, bucket.len, k_fsa_appspot, sizeof(k_fsa_appspot) - 1U)
                        ? sizeof(k_fsa_appspot) - 1U
                        : sizeof(k_fsa_storage_app) - 1U;
    return femu_slice_eq(project, femu_slice_from_bytes(bucket.ptr, bucket.len - suffix));
  }
  for (size_t i = 0U; i < a->bucket_owner_count; i++) {
    if (femu_slice_eq(bucket, femu_slice_from_cstr(a->bucket_owners[i].bucket))) {
      return femu_slice_eq(project, femu_slice_from_cstr(a->bucket_owners[i].project));
    }
  }
  return true;
}

static bool fsa_bucket_owner_claim(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t bucket) {
  uint32_t action = femu_fs_batch_bucket(FSA_DEFAULT_BUCKET(bucket), bucket.len, project.len);
  if (action != 2U) return action == 1U;
  for (size_t i = 0U; i < a->bucket_owner_count; i++) {
    if (femu_slice_eq(bucket, femu_slice_from_cstr(a->bucket_owners[i].bucket))) {
      return femu_slice_eq(project, femu_slice_from_cstr(a->bucket_owners[i].project));
    }
  }
  if (!fsa_grow((void **)&a->bucket_owners, &a->bucket_owner_cap, a->bucket_owner_count,
                sizeof(*a->bucket_owners), 1U << 20)) {
    return false;
  }
  memcpy(a->bucket_owners[a->bucket_owner_count].bucket, bucket.ptr, bucket.len);
  a->bucket_owners[a->bucket_owner_count].bucket[bucket.len] = '\0';
  memcpy(a->bucket_owners[a->bucket_owner_count].project, project.ptr, project.len);
  a->bucket_owners[a->bucket_owner_count].project[project.len] = '\0';
  a->bucket_owner_count++;
  return true;
}

static bool fsa_export_documents(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  static const char k_gcs_fmt[] =
      "Google Cloud Storage resource path must be in format: gs://<bucket-name> or: gs://<bucket-name>/<object-name>";
  femu_slice_t admit_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t admit_err = femu_fs_managed_admit_database(c->svc, project, database, false, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, false, false);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  const femu_json_val_t *juri = fsa_member(c, "outputUriPrefix");
  if (juri == NULL || juri->kind != FEMU_JSON_STRING || juri->u.str_val.len == 0U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "Missing required field: output_uri_prefix");
  }
  femu_slice_t uri = juri->u.str_val;
  size_t bo = 0U, bl = 0U, po = 0U, pl = 0U;
  if (!femu_fs_managed_parse_gcs(uri.ptr, uri.len, &bo, &bl, &po, &pl)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", k_gcs_fmt);
  }
  femu_slice_t bucket = femu_slice_from_bytes(uri.ptr + bo, bl);
  femu_slice_t prefix = femu_slice_from_bytes(uri.ptr + po, pl);

  const femu_json_val_t *jcols = fsa_member(c, "collectionIds");
  const femu_json_val_t *jnss = fsa_member(c, "namespaceIds");
  if (jcols != NULL && jcols->kind == FEMU_JSON_ARRAY &&
      !femu_fs_managed_collection_limit_ok(jcols->u.array_val.count)) {
    char msg[128];
    snprintf(msg, sizeof(msg), "collection_ids: at most %u collection IDs per request, got %zu",
             (unsigned)FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS, jcols->u.array_val.count);
    return fsa_error(&c->r, "INVALID_ARGUMENT", msg);
  }
  if (!fsa_bucket_owner_permits(c->a, project, bucket) ||
      !femu_storage_managed_bucket_exists(c->svc, project, bucket, c->arena)) {
    return fsa_errorf(&c->r, "NOT_FOUND", "Google Cloud Storage bucket does not exist: %.*s", (int)bucket.len,
                      (const char *)bucket.ptr);
  }
  admit_err = femu_fs_managed_admit_database(c->svc, project, database, true, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, false, true);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  femu_slice_t *cols = NULL, *nss = NULL;
  size_t col_count = 0U, ns_count = 0U;
  for (unsigned which = 0U; which < 2U; which++) {
    const femu_json_val_t *filter = which ? jnss : jcols;
    bool array = filter && filter->kind == FEMU_JSON_ARRAY;
    size_t length = array ? filter->u.array_val.count : 0U;
    uint32_t action = femu_fs_batch_filter(true, !filter || filter->kind == FEMU_JSON_NULL, array, length);
    if (action == 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", which ? "namespaceIds must be an array of strings" : "collectionIds must be an array of strings");
    if (action != 2U) continue;
    size_t bytes = femu_fs_batch_bytes(length, sizeof(femu_slice_t), SIZE_MAX);
    femu_slice_t *values = bytes ? (femu_slice_t *)femu_arena_alloc(c->arena, bytes) : NULL;
    if (!values) return fsa_error(&c->r, "INTERNAL", "out of memory");
    size_t kept = 0U;
    for (size_t i = 0U; i < length; i++) {
      const femu_json_val_t *v = &filter->u.array_val.items[i];
      size_t slot;
      uint32_t item = femu_fs_batch_filter_item(true, v->kind == FEMU_JSON_STRING, i, length, &kept, &slot);
      if (item == 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", which ? "namespaceIds elements must be strings" : "collectionIds elements must be strings");
      if (item == 2U) values[slot] = v->u.str_val;
    }
    if (which) {
      nss = values;
      ns_count = kept;
    } else {
      cols = values;
      col_count = kept;
    }
  }

  /* Every one of them becomes a part of an object name. */
  bool control = femu_wire_has_strict_ctl(prefix.ptr, prefix.len);
  for (size_t i = 0U; i < col_count && !control; i++) control = femu_wire_has_strict_ctl(cols[i].ptr, cols[i].len);
  for (size_t i = 0U; i < ns_count && !control; i++) control = femu_wire_has_strict_ctl(nss[i].ptr, nss[i].len);
  if (control) {
    return fsa_error(&c->r, "INVALID_ARGUMENT",
                     "output_uri_prefix, collection_ids and namespace_ids must not contain control characters");
  }

  char lo[200] = {0}, hi[200] = {0};
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  fsa_kv_list_t all_kv;
  memset(&all_kv, 0, sizeof(all_kv));
  all_kv.arena = c->arena;
  all_kv.prefix_len = n;
  all_kv.all = true;
  if (n > 0U && c->svc->firestore_store != NULL) {
    femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
    femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
    (void)femu_btree_range_scan(c->svc->firestore_store, blo, bhi, false, 0U, SIZE_MAX, fsa_collect_kv, &all_kv);
    if (all_kv.oom) return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  size_t doc_bytes = femu_fs_batch_bytes(all_kv.count, sizeof(femu_fs_managed_doc_t), SIZE_MAX);
  femu_fs_managed_doc_t *docs = doc_bytes ? (femu_fs_managed_doc_t *)femu_arena_alloc(c->arena, doc_bytes) : NULL;
  if (all_kv.count > 0U && docs == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
  for (size_t i = 0U; i < all_kv.count; i++) {
    docs[i].project = project;
    docs[i].database = database;
    docs[i].rel_path = femu_slice_from_bytes(all_kv.keys[i].ptr + n, all_kv.keys[i].len - n);
    if (!femu_fs_managed_decode_doc(all_kv.keys[i], all_kv.vals[i], c->arena, &docs[i].fields_map)) {
      return fsa_error(&c->r, "INTERNAL", "out of memory");
    }
  }

  femu_i128_t start_ns = c->now;
  femu_i128_t end_ns = fsa_add_ns(start_ns, 1000000);
  uint64_t start_us = femu_fs_batch_export_micros(start_ns.hi, start_ns.lo);
  uint64_t end_us = femu_fs_batch_export_micros(end_ns.hi, end_ns.lo);

  femu_fs_managed_file_t *files = NULL;
  size_t file_count = 0U;
  uint64_t exp_docs = 0ULL, exp_bytes = 0ULL;
  size_t last = femu_fs_last_segment_start(prefix.ptr, prefix.len);
  if (!femu_fs_managed_encode_export(femu_slice_from_bytes(prefix.ptr + last, prefix.len - last), database, cols, col_count, nss, ns_count, start_us,
                                     end_us, docs, all_kv.count, false, c->arena, &files, &file_count, &exp_docs,
                                     &exp_bytes)) {
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  char start_str[FEMU_RFC3339_MAX_BYTES], end_str[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(start_ns, true, start_str, NULL) != FEMU_CLOCK_OK) memcpy(start_str, "1970-01-01T00:00:00Z", 21U);
  if (femu_format_rfc3339(end_ns, true, end_str, NULL) != FEMU_CLOCK_OK) memcpy(end_str, "1970-01-01T00:00:00Z", 21U);

  char seed[256], op_id[96], op_name[320];
  snprintf(seed, sizeof(seed), "%.*s/%.*s/ExportDocuments/%llu", (int)project.len, (const char *)project.ptr,
           (int)database.len, (const char *)database.ptr, (unsigned long long)c->a->op_ordinal);
  fsa_opaque_id(seed, 88U, op_id);
  snprintf(op_name, sizeof(op_name), "projects/%.*s/databases/%.*s/operations/%s", (int)project.len,
           (const char *)project.ptr, (int)database.len, (const char *)database.ptr, op_id);

  femu_sbuf_t b_init, b_done;
  femu_sbuf_init(&b_init, c->arena, 512U);
  (void)femu_sbuf_puts(&b_init, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_init, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.ExportDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_init, ",\"operationState\":\"PROCESSING\"");
  if (col_count > 0U) { (void)femu_sbuf_puts(&b_init, ",\"collectionIds\":"); fsa_put_str_array(&b_init, cols, col_count); }
  if (ns_count > 0U) { (void)femu_sbuf_puts(&b_init, ",\"namespaceIds\":"); fsa_put_str_array(&b_init, nss, ns_count); }
  (void)femu_sbuf_puts(&b_init, ",\"outputUriPrefix\":");
  (void)femu_sbuf_put_json_str(&b_init, uri);
  (void)femu_sbuf_puts(&b_init, "}}");

  femu_sbuf_init(&b_done, c->arena, 640U);
  (void)femu_sbuf_puts(&b_done, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_done, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.ExportDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_done, ",\"endTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(end_str));
  (void)femu_sbuf_puts(&b_done, ",\"operationState\":\"SUCCESSFUL\"");
  if (exp_docs > 0ULL) {
    char pbuf[96];
    snprintf(pbuf, sizeof(pbuf), ",\"progressDocuments\":{\"completedWork\":\"%" PRIu64 "\"}", exp_docs);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressDocuments\":{}");
  }
  if (exp_bytes > 0ULL) {
    char pbuf[96];
    snprintf(pbuf, sizeof(pbuf), ",\"progressBytes\":{\"completedWork\":\"%" PRIu64 "\"}", exp_bytes);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressBytes\":{}");
  }
  if (col_count > 0U) { (void)femu_sbuf_puts(&b_done, ",\"collectionIds\":"); fsa_put_str_array(&b_done, cols, col_count); }
  if (ns_count > 0U) { (void)femu_sbuf_puts(&b_done, ",\"namespaceIds\":"); fsa_put_str_array(&b_done, nss, ns_count); }
  (void)femu_sbuf_puts(&b_done, ",\"outputUriPrefix\":");
  (void)femu_sbuf_put_json_str(&b_done, uri);
  (void)femu_sbuf_puts(&b_done, "},\"done\":true,\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.ExportDocumentsResponse\",\"outputUriPrefix\":");
  (void)femu_sbuf_put_json_str(&b_done, uri);
  (void)femu_sbuf_puts(&b_done, "}}");

  femu_slice_t init_s = {0}, done_s = {0};
  bool init_ok = femu_sbuf_finish_arena(&b_init, &init_s);
  bool done_ok = femu_sbuf_finish_arena(&b_done, &done_s);
  char *init_dup = init_ok ? fsa_strdup_slice(init_s) : NULL;
  char *done_dup = done_ok ? fsa_strdup_slice(done_s) : NULL;
  bool cap_ok = (init_dup != NULL && done_dup != NULL) &&
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), FSA_MAX_OPERATIONS);
  bool accepted = cap_ok && c->precommit && c->precommit(c->precommit_ctx, init_s);
  uint32_t publish = femu_fs_batch_publish(cap_ok, c->precommit != NULL, accepted, false);
  if (publish < 2U) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  size_t list_bytes = femu_fs_batch_bytes(file_count, sizeof(femu_slice_t), SIZE_MAX);
  femu_slice_t *obj_names = list_bytes ? (femu_slice_t *)femu_arena_alloc(c->arena, list_bytes) : NULL;
  femu_slice_t *obj_bodies = list_bytes ? (femu_slice_t *)femu_arena_alloc(c->arena, list_bytes) : NULL;
  bool prep_ok = (obj_names != NULL && obj_bodies != NULL);
  for (size_t i = 0U; prep_ok && i < file_count; i++) {
    obj_names[i] = fsa_join_prefix(c->arena, prefix, files[i].name);
    obj_bodies[i] = files[i].bytes;
    if (obj_names[i].ptr == NULL) prep_ok = false;
  }
  /* Pre-reserve bucket_owners slot so claim cannot fail after atomic Storage adopt. */
  if (prep_ok) {
    uint32_t action = femu_fs_batch_bucket(FSA_DEFAULT_BUCKET(bucket), bucket.len, project.len);
    prep_ok = action == 1U || (action == 2U && fsa_grow((void **)&c->a->bucket_owners, &c->a->bucket_owner_cap,
                            c->a->bucket_owner_count, sizeof(*c->a->bucket_owners), 1U << 20));
  }
  if (!prep_ok) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }
  if (!femu_storage_managed_put_batch(c->svc, project, bucket, obj_names, obj_bodies, file_count, c->now, c->arena)) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "failed to write export object to Cloud Storage");
  }
  (void)fsa_bucket_owner_claim(c->a, project, bucket);

  c->a->op_ordinal++;
  fsa_op_t *op = fsa_push_op(c->a, project, database);
  if (op == NULL) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }
  op->kind = FSA_OP_EXPORT;
  memcpy(op->id, op_id, strlen(op_id) + 1U);
  op->initial = init_dup;
  op->current = done_dup;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, init_s.ptr, init_s.len);
}

static bool fsa_import_documents(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  static const char k_gcs_fmt[] =
      "Google Cloud Storage resource path must be in format: gs://<bucket-name> or: gs://<bucket-name>/<object-name>";
  femu_slice_t admit_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t admit_err = femu_fs_managed_admit_database(c->svc, project, database, false, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, false, false);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  const femu_json_val_t *juri = fsa_member(c, "inputUriPrefix");
  if (juri == NULL || juri->kind != FEMU_JSON_STRING || juri->u.str_val.len == 0U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "Missing required field: input_uri_prefix");
  }
  femu_slice_t uri = juri->u.str_val;
  size_t bo = 0U, bl = 0U, po = 0U, pl = 0U;
  if (!femu_fs_managed_parse_gcs(uri.ptr, uri.len, &bo, &bl, &po, &pl)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", k_gcs_fmt);
  }
  femu_slice_t bucket = femu_slice_from_bytes(uri.ptr + bo, bl);
  femu_slice_t prefix = femu_slice_from_bytes(uri.ptr + po, pl);

  const femu_json_val_t *jcols = fsa_member(c, "collectionIds");
  const femu_json_val_t *jnss = fsa_member(c, "namespaceIds");
  if (jcols != NULL && jcols->kind == FEMU_JSON_ARRAY &&
      !femu_fs_managed_collection_limit_ok(jcols->u.array_val.count)) {
    char msg[128];
    snprintf(msg, sizeof(msg), "collection_ids: at most %u collection IDs per request, got %zu",
             (unsigned)FEMU_FS_MANAGED_MAX_COLLECTION_FILTERS, jcols->u.array_val.count);
    return fsa_error(&c->r, "INVALID_ARGUMENT", msg);
  }

  femu_slice_t *cols = NULL, *nss = NULL;
  size_t col_count = 0U, ns_count = 0U;
  for (unsigned which = 0U; which < 2U; which++) {
    const femu_json_val_t *filter = which ? jnss : jcols;
    bool array = filter && filter->kind == FEMU_JSON_ARRAY;
    size_t length = array ? filter->u.array_val.count : 0U;
    uint32_t action = femu_fs_batch_filter(true, !filter || filter->kind == FEMU_JSON_NULL, array, length);
    if (action == 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", which ? "namespaceIds must be an array of strings" : "collectionIds must be an array of strings");
    if (action != 2U) continue;
    size_t bytes = femu_fs_batch_bytes(length, sizeof(femu_slice_t), SIZE_MAX);
    femu_slice_t *values = bytes ? (femu_slice_t *)femu_arena_alloc(c->arena, bytes) : NULL;
    if (!values) return fsa_error(&c->r, "INTERNAL", "out of memory");
    size_t kept = 0U;
    for (size_t i = 0U; i < length; i++) {
      const femu_json_val_t *v = &filter->u.array_val.items[i];
      size_t slot;
      uint32_t item = femu_fs_batch_filter_item(true, v->kind == FEMU_JSON_STRING, i, length, &kept, &slot);
      if (item == 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", which ? "namespaceIds elements must be strings" : "collectionIds elements must be strings");
      if (item == 2U) values[slot] = v->u.str_val;
    }
    if (which) {
      nss = values;
      ns_count = kept;
    } else {
      cols = values;
      col_count = kept;
    }
  }

  size_t last = femu_fs_last_segment_start(prefix.ptr, prefix.len);
  femu_slice_t exp_name = femu_slice_from_bytes(prefix.ptr + last, prefix.len - last);
  static const char k_overall_suffix[] = ".overall_export_metadata";
  size_t bytes = femu_fs_catalog_echo_size(exp_name.len, 0U, sizeof(k_overall_suffix) - 1U, SIZE_MAX);
  if (!bytes) return fsa_error(&c->r, "INTERNAL", "out of memory");
  size_t orel_len = bytes - 1U;
  uint8_t *orel_buf = (uint8_t *)femu_arena_alloc(c->arena, bytes);
  if (orel_buf == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
  memcpy(orel_buf, exp_name.ptr, exp_name.len);
  memcpy(orel_buf + exp_name.len, k_overall_suffix, sizeof(k_overall_suffix));
  femu_slice_t overall_obj = fsa_join_prefix(c->arena, prefix, femu_slice_from_bytes(orel_buf, orel_len));
  femu_slice_t overall_bytes = {0};
  bool overall_found = false;
  if (overall_obj.ptr == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
  if (fsa_bucket_owner_permits(c->a, project, bucket)) {
    if (!femu_storage_managed_get(c->svc, project, bucket, overall_obj, 0U, c->arena, &overall_bytes, &overall_found,
                                  NULL)) {
      return fsa_error(&c->r, "INTERNAL", "out of memory");
    }
  }
  if (!overall_found) {
    return fsa_errorf(&c->r, "NOT_FOUND", "Google Cloud Storage file does not exist: /%.*s/%.*s", (int)bucket.len,
                      (const char *)bucket.ptr, (int)overall_obj.len, (const char *)overall_obj.ptr);
  }

  femu_fs_overall_entry_t *entries = NULL;
  size_t entry_count = 0U;
  const char *parse_err = "malformed export metadata";
  femu_fs_import_err_t oerr = femu_fs_managed_read_overall(overall_bytes, c->arena, &entries, &entry_count, &parse_err);
  if (oerr != FEMU_FS_IMP_OK) {
    return fsa_error(&c->r, oerr == FEMU_FS_IMP_OOM ? "INTERNAL" : "INVALID_ARGUMENT", parse_err);
  }

  /* Exact Rust `managed_storage.rs:301-313` partition matching:
   * - If neither collectionIds nor namespaceIds is given, select every partition in the export.
   * - Otherwise, every requested partition must be present in `entries` or return KindsUnavailable. */
  bool namespaces = ns_count != 0U;
  const femu_slice_t *requested = namespaces ? nss : cols;
  size_t requested_count = namespaces ? ns_count : col_count;
  for (size_t i = 0U; i < requested_count; i++) {
    bool found = false;
    for (size_t ei = 0U; ei < entry_count && !found; ei++) {
      found = femu_fs_batch_match(namespaces, requested[i].len, entries[ei].kind,
                                  femu_slice_eq(entries[ei].value, requested[i]));
    }
    if (!found) return fsa_error(&c->r, "INVALID_ARGUMENT", "The requested kinds/namespaces are not available");
  }

  femu_fs_managed_doc_t *all_docs = NULL;
  size_t all_doc_count = 0U, all_doc_cap = 0U;
  uint64_t total_entity_bytes = 0ULL;
  uint64_t total_read_bytes = 0ULL;
  femu_slice_t *seen_outputs = NULL;
  size_t seen_output_count = 0U, seen_output_cap = 0U;

  for (size_t ei = 0U; ei < entry_count; ei++) {
    bool matched = false;
    for (size_t i = 0U; i < requested_count && !matched; i++) {
      matched = femu_fs_batch_match(namespaces, requested[i].len, entries[ei].kind,
                                    femu_slice_eq(entries[ei].value, requested[i]));
    }
    if (!femu_fs_batch_load(requested_count, matched, entries[ei].kind)) continue;

    femu_slice_t pm_obj = fsa_join_prefix(c->arena, prefix, entries[ei].metadata_file);
    femu_slice_t pm_bytes = {0};
    bool pm_found = false;
    if (pm_obj.ptr == NULL ||
        !femu_storage_managed_get(c->svc, project, bucket, pm_obj, 0U, c->arena, &pm_bytes, &pm_found, NULL)) {
      return fsa_error(&c->r, "INTERNAL", "out of memory");
    }
    if (!pm_found) return fsa_error(&c->r, "INVALID_ARGUMENT", "partition metadata file is missing");
    femu_slice_t *out_files = NULL;
    size_t out_file_count = 0U;
    oerr = femu_fs_managed_read_partition_outputs(pm_bytes, c->arena, &out_files, &out_file_count, &parse_err);
    if (oerr != FEMU_FS_IMP_OK) {
      return fsa_error(&c->r, oerr == FEMU_FS_IMP_OOM ? "INTERNAL" : "INVALID_ARGUMENT", parse_err);
    }

    femu_slice_t mf = entries[ei].metadata_file;
    size_t leaf = femu_fs_last_segment_start(mf.ptr, mf.len);
    size_t dlen = leaf ? leaf - 1U : 0U;
    femu_slice_t pdir = femu_slice_from_bytes(mf.ptr, dlen);

    for (size_t fi = 0U; fi < out_file_count; fi++) {
      femu_slice_t rel_out = fsa_join_prefix(c->arena, pdir, out_files[fi]);
      if (rel_out.ptr == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      femu_slice_t out_obj = fsa_join_prefix(c->arena, prefix, rel_out);
      if (out_obj.ptr == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      /* M5: Reject duplicate output object across partitions (ImportBudget::admit). */
      for (size_t si = 0U; si < seen_output_count; si++) {
        if (femu_slice_eq(seen_outputs[si], out_obj)) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "export output file is named by more than one partition");
        }
      }
      if (seen_output_count == seen_output_cap) {
        size_t ncap = femu_fs_record_capacity(seen_output_cap, 16U, SIZE_MAX / sizeof(femu_slice_t));
        if (!ncap) return fsa_error(&c->r, "INTERNAL", "out of memory");
        femu_slice_t *ns = (femu_slice_t *)femu_arena_alloc(c->arena, ncap * sizeof(*ns));
        if (ns == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
        if (seen_output_count > 0U) memcpy(ns, seen_outputs, seen_output_count * sizeof(*ns));
        seen_outputs = ns;
        seen_output_cap = ncap;
      }
      seen_outputs[seen_output_count++] = out_obj;

      femu_slice_t out_bytes = {0};
      bool out_found = false;
      bool out_too_large = false;
      /* M5: Enforce Rust ImportBudget (1 GiB output bytes, 1,000,000 documents) BEFORE reading/decoding. */
      uint64_t limit = femu_fs_batch_read_limit(total_read_bytes);
      if (!femu_storage_managed_get(c->svc, project, bucket, out_obj, limit, c->arena,
                                    &out_bytes, &out_found, &out_too_large)) {
        return fsa_error(&c->r, "INTERNAL", "out of memory");
      }
      uint32_t issue = femu_fs_batch_read(&total_read_bytes, out_found, out_too_large, (uint64_t)out_bytes.len);
      if (issue == 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", "partition output file is missing");
      if (issue == 2U) {
        return fsa_error(&c->r, "INVALID_ARGUMENT", "the export's outputs exceed the 1073741824 bytes one import reads");
      }
      femu_fs_managed_doc_t *pdocs = NULL;
      size_t pdoc_count = 0U;
      uint64_t pbytes = 0ULL;
      size_t rem_docs = femu_fs_batch_document_room(all_doc_count, 1000000U);
      oerr = femu_fs_managed_read_output(out_bytes, rem_docs, c->arena, &pdocs, &pdoc_count, &pbytes, &parse_err);
      if (oerr != FEMU_FS_IMP_OK) {
        return fsa_error(&c->r, oerr == FEMU_FS_IMP_OOM ? "INTERNAL" : "INVALID_ARGUMENT", parse_err);
      }
      for (size_t di = 0U; di < pdoc_count; di++) {
        if (all_doc_count == all_doc_cap) {
          size_t ncap = femu_fs_record_capacity(all_doc_cap, 16U, SIZE_MAX / sizeof(femu_fs_managed_doc_t));
          if (!ncap) return fsa_error(&c->r, "INTERNAL", "out of memory");
          femu_fs_managed_doc_t *nd = (femu_fs_managed_doc_t *)femu_arena_alloc(c->arena, ncap * sizeof(*nd));
          if (nd == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
          if (all_doc_count > 0U) memcpy(nd, all_docs, all_doc_count * sizeof(*nd));
          all_docs = nd;
          all_doc_cap = ncap;
        }
        all_docs[all_doc_count++] = pdocs[di];
      }
      total_entity_bytes += pbytes;
    }
  }

  admit_err = femu_fs_managed_admit_database(c->svc, project, database, true, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = femu_fs_batch_admission(admit_err, false, true);
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_i128_t commit_ns = c->now;
  bool has_staged = false;
  if (all_doc_count > 0U) {
    size_t slices = femu_fs_batch_bytes(all_doc_count, sizeof(femu_slice_t), SIZE_MAX);
    size_t values = femu_fs_batch_bytes(all_doc_count, sizeof(femu_value_t), SIZE_MAX);
    if (!slices || !values) return fsa_error(&c->r, "INTERNAL", "out of memory");
    femu_slice_t *src_projs = (femu_slice_t *)femu_arena_alloc(c->arena, slices);
    femu_slice_t *src_dbs = (femu_slice_t *)femu_arena_alloc(c->arena, slices);
    femu_slice_t *rel_paths = (femu_slice_t *)femu_arena_alloc(c->arena, slices);
    femu_value_t *fmaps = (femu_value_t *)femu_arena_alloc(c->arena, values);
    if (src_projs == NULL || src_dbs == NULL || rel_paths == NULL || fmaps == NULL) {
      return fsa_error(&c->r, "INTERNAL", "out of memory");
    }
    for (size_t i = 0U; i < all_doc_count; i++) {
      src_projs[i] = all_docs[i].project;
      src_dbs[i] = all_docs[i].database;
      rel_paths[i] = all_docs[i].rel_path;
      fmaps[i] = all_docs[i].fields_map;
    }
    femu_slice_t imp_msg = {0};
    femu_svc_err_t ierr = femu_fs_managed_stage_import(c->svc, project, database, src_projs, src_dbs, rel_paths, fmaps,
                                                       all_doc_count, c->now, c->arena, &staged, &commit_ns, &imp_msg);
    if (ierr != FEMU_SVC_OK) {
      const char *code = femu_fs_batch_stage_error(ierr);
      const char *msg = imp_msg.len ? (const char *)imp_msg.ptr : femu_fs_batch_stage_message(ierr, true);
      return fsa_error(&c->r, code, msg);
    }
    has_staged = true;
  }

  femu_i128_t start_ns = c->now;
  femu_i128_t end_ns = fsa_add_ns(start_ns, 1000000);
  char start_str[FEMU_RFC3339_MAX_BYTES], end_str[FEMU_RFC3339_MAX_BYTES];
  if (femu_format_rfc3339(start_ns, true, start_str, NULL) != FEMU_CLOCK_OK) memcpy(start_str, "1970-01-01T00:00:00Z", 21U);
  if (femu_format_rfc3339(end_ns, true, end_str, NULL) != FEMU_CLOCK_OK) memcpy(end_str, "1970-01-01T00:00:00Z", 21U);

  char seed[256], op_id[96], op_name[320];
  snprintf(seed, sizeof(seed), "%.*s/%.*s/ImportDocuments/%llu", (int)project.len, (const char *)project.ptr,
           (int)database.len, (const char *)database.ptr, (unsigned long long)c->a->op_ordinal);
  fsa_opaque_id(seed, 88U, op_id);
  snprintf(op_name, sizeof(op_name), "projects/%.*s/databases/%.*s/operations/%s", (int)project.len,
           (const char *)project.ptr, (int)database.len, (const char *)database.ptr, op_id);

  femu_sbuf_t b_init, b_done;
  femu_sbuf_init(&b_init, c->arena, 512U);
  (void)femu_sbuf_puts(&b_init, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_init, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.ImportDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_init, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_init, ",\"operationState\":\"PROCESSING\"");
  if (col_count > 0U) { (void)femu_sbuf_puts(&b_init, ",\"collectionIds\":"); fsa_put_str_array(&b_init, cols, col_count); }
  if (ns_count > 0U) { (void)femu_sbuf_puts(&b_init, ",\"namespaceIds\":"); fsa_put_str_array(&b_init, nss, ns_count); }
  (void)femu_sbuf_puts(&b_init, ",\"inputUriPrefix\":");
  (void)femu_sbuf_put_json_str(&b_init, uri);
  (void)femu_sbuf_puts(&b_init, "}}");

  femu_sbuf_init(&b_done, c->arena, 640U);
  (void)femu_sbuf_puts(&b_done, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(op_name));
  (void)femu_sbuf_puts(&b_done, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.ImportDocumentsMetadata\",\"startTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(start_str));
  (void)femu_sbuf_puts(&b_done, ",\"endTime\":");
  (void)femu_sbuf_put_json_str(&b_done, femu_slice_from_cstr(end_str));
  (void)femu_sbuf_puts(&b_done, ",\"operationState\":\"SUCCESSFUL\"");
  if (all_doc_count > 0U) {
    char pbuf[128];
    snprintf(pbuf, sizeof(pbuf), ",\"progressDocuments\":{\"estimatedWork\":\"%zu\",\"completedWork\":\"%zu\"}",
             all_doc_count, all_doc_count);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressDocuments\":{}");
  }
  if (total_entity_bytes > 0ULL) {
    char pbuf[128];
    snprintf(pbuf, sizeof(pbuf), ",\"progressBytes\":{\"estimatedWork\":\"%" PRIu64 "\",\"completedWork\":\"%" PRIu64 "\"}",
             total_entity_bytes, total_entity_bytes);
    (void)femu_sbuf_puts(&b_done, pbuf);
  } else {
    (void)femu_sbuf_puts(&b_done, ",\"progressBytes\":{}");
  }
  if (col_count > 0U) { (void)femu_sbuf_puts(&b_done, ",\"collectionIds\":"); fsa_put_str_array(&b_done, cols, col_count); }
  if (ns_count > 0U) { (void)femu_sbuf_puts(&b_done, ",\"namespaceIds\":"); fsa_put_str_array(&b_done, nss, ns_count); }
  (void)femu_sbuf_puts(&b_done, ",\"inputUriPrefix\":");
  (void)femu_sbuf_put_json_str(&b_done, uri);
  (void)femu_sbuf_puts(&b_done, "},\"done\":true,\"response\":{\"@type\":\"type.googleapis.com/google.protobuf.Empty\"}}");

  femu_slice_t init_s = {0}, done_s = {0};
  bool init_ok = femu_sbuf_finish_arena(&b_init, &init_s);
  bool done_ok = femu_sbuf_finish_arena(&b_done, &done_s);
  char *init_dup = init_ok ? fsa_strdup_slice(init_s) : NULL;
  char *done_dup = done_ok ? fsa_strdup_slice(done_s) : NULL;
  bool cap_ok = (init_dup != NULL && done_dup != NULL) &&
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), FSA_MAX_OPERATIONS);
  bool accepted = cap_ok && c->precommit && c->precommit(c->precommit_ctx, init_s);
  uint32_t publish = femu_fs_batch_publish(cap_ok, c->precommit != NULL, accepted, has_staged);
  if (publish < 2U || !fsa_bucket_owner_claim(c->a, project, bucket)) {
    free(init_dup);
    free(done_dup);
    if (has_staged) femu_fs_managed_abort_delete(c->svc, &staged);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  c->a->op_ordinal++;
  if (publish == 3U) {
    femu_fs_managed_commit_delete(c->svc, project, database, &staged, commit_ns);
    if (c->mutated != NULL) *c->mutated = true;
  }
  fsa_op_t *op = fsa_push_op(c->a, project, database);
  if (op == NULL) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }
  op->kind = FSA_OP_IMPORT;
  memcpy(op->id, op_id, strlen(op_id) + 1U);
  op->initial = init_dup;
  op->current = done_dup;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, init_s.ptr, init_s.len);
}


static const femu_fs_ttl_catalog_t *fsa_policies(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  for (const femu_fs_ttl_catalog_t *p = a->ttl; p; p = p->next)
    if (fsa_eq(p->project, project) && fsa_eq(p->database, database)) return p;
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  return cfg && !fsa_listed(a->dropped, a->dropped_count, project, database, NULL) ? &cfg->shared_ttl : NULL;
}

/* Scan an immutable view and publish one managed delete per database, preserving history and triggers. */
bool femu_fs_admin_sweep_database(femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                  femu_i128_t now, size_t *deleted) {
  size_t budget = femu_fs_sweep_remaining(svc->fs_admin != NULL, svc->fs_admin ? *deleted : 0U);
  if (!budget) return true;
  const femu_fs_ttl_catalog_t *catalog = fsa_policies(svc->fs_admin, project, database);
  if (!catalog || !catalog->count) return true;
  char lo[200] = {0}, hi[200] = {0};
  size_t n;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  if (!n) return false;
  femu_arena_t arena, scratch;
  if (!femu_arena_init(&arena, 65536U)) return false;
  if (!femu_arena_init(&scratch, 65536U)) {
    femu_arena_destroy(&arena);
    return false;
  }
  femu_slice_t groups[FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE];
  for (size_t i = 0; i < catalog->count; ++i) groups[i] = femu_slice_from_cstr(catalog->fields[i].group);
  fsa_kv_list_t matches = {.arena = &arena, .prefix_len = n, .cols = groups, .col_count = catalog->count,
                           .policies = catalog, .now = now, .scratch = &scratch, .budget = budget};
  femu_range_bound_t lower = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
  femu_range_bound_t upper = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
  (void)femu_btree_range_scan(svc->firestore_store, lower, upper, false, 0, SIZE_MAX, fsa_collect_kv, &matches);
  femu_arena_destroy(&scratch);
  size_t next;
  uint32_t result = femu_fs_sweep_result(matches.oom, *deleted, matches.count, &next);
  bool ok = result != 0U;
  if (result == 2U) {
    femu_cow_btree_t staged;
    uint64_t bytes;
    femu_i128_t commit;
    ok = femu_fs_managed_stage_delete(svc, project, database, matches.keys, matches.vals, matches.count,
                                      now, &arena, &staged, &bytes, &commit, NULL) == FEMU_SVC_OK;
    if (ok) {
      femu_fs_managed_commit_delete(svc, project, database, &staged, commit);
      *deleted = next;
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

static bool fsa_ttl_set(femu_fs_ttl_catalog_t *catalog, femu_slice_t group, femu_slice_t field,
                        const char *offset, bool enable) {
  size_t i = 0U;
  while (i < catalog->count && femu_slice_cmp(femu_slice_from_cstr(catalog->fields[i].group), group) < 0) ++i;
  bool same_group = i < catalog->count && fsa_eq(catalog->fields[i].group, group);
  size_t move;
  uint32_t edit = femu_fs_ttl_edit(catalog->count, i, same_group, same_group && fsa_eq(catalog->fields[i].field, field),
                                   enable, enable && fsa_eq("__name__", field), &move);
  if (edit <= 1U) return edit == 1U;
  femu_fs_ttl_field_t *item = &catalog->fields[i];
  if (edit == 2U) {
    free(item->group);
    free(item->field);
    memmove(item, item + 1, move * sizeof(*item));
    --catalog->count;
    return true;
  }
  if (edit == 3U) {
    snprintf(item->offset, sizeof(item->offset), "%s", offset);
    return true;
  }
  char *g = fsa_strdup_slice(group);
  char *f = fsa_strdup_slice(field);
  if (!g || !f) { free(g); free(f); return false; }
  memmove(item + 1, item, move * sizeof(*item));
  *item = (femu_fs_ttl_field_t){.group = g, .field = f};
  snprintf(item->offset, sizeof(item->offset), "%s", offset);
  ++catalog->count;
  return true;
}

static const char *fsa_ttl_offset(const femu_json_val_t *offset, char out[16]) {
  static const char invalid[] = "ttlConfig.expirationOffset must be a duration in seconds, such as \"604800s\"";
  if (!offset || offset->kind == FEMU_JSON_NULL) return NULL;
  if (offset->kind != FEMU_JSON_STRING) return invalid;
  femu_slice_t value = offset->u.str_val;
  uint64_t seconds;
  uint32_t result = femu_fs_admin_offset(value.len ? value.ptr : (const uint8_t *)"", value.len, &seconds);
  if (result == 1U) return invalid;
  if (result == 2U) return "ttlConfig.expirationOffset values more precise than seconds are rejected";
  if (result == 3U) return "ttlConfig.expirationOffset seconds must be between 0 and 2147483647 inclusive";
  snprintf(out, 16, "%us", (unsigned)seconds);
  return NULL;
}

typedef struct {
  femu_slice_t project, database, group;
  const femu_fs_ttl_field_t *ttl;
  femu_fs_index_set_t set;
} fsa_fields_t;

static const femu_fs_sf_mode_t fsa_builtin[] = {
    {false, FEMU_FS_INDEX_ASCENDING, 0}, {false, FEMU_FS_INDEX_DESCENDING, 0}, {false, FEMU_FS_INDEX_CONTAINS, 0}};

/* Keep pending modes visible to Admin reads while the planner uses only applied changes. */
static bool fsa_overlay(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, femu_i128_t now,
                        bool pending, femu_arena_t *arena, femu_fs_index_set_t *set) {
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  if (cfg && !fsa_listed(a->dropped, a->dropped_count, project, database, NULL)) {
    set->overrides = cfg->overrides;
    set->override_count = cfg->override_count;
  }
  size_t count = 0;
  for (const fsa_override_t *p = a->fields; p; p = p->next)
    if (fsa_eq(p->project, project) && fsa_eq(p->database, database)) ++count;
  if (!count) return true;
  size_t slots = femu_fs_admin_view_capacity(set->override_count, count - 1U, SIZE_MAX / sizeof(femu_fs_field_override_t));
  if (!slots) return false;
  femu_fs_field_override_t *items = femu_arena_alloc(arena, slots * sizeof(*items));
  if (!items) return false;
  if (set->override_count) memcpy(items, set->overrides, set->override_count * sizeof(*items));
  for (const fsa_override_t *p = a->fields; p; p = p->next) {
    if (!fsa_eq(p->project, project) || !fsa_eq(p->database, database)) continue;
    bool ready = !pending && femu_fs_catalog_ready(p->start, p->mono, now, p->mono ? fsa_mono_ns() : 0U, true);
    uint32_t action = femu_fs_field_overlay(pending, ready, p->enabled, p->previous_enabled, p->previous.field != NULL);
    if (action >= 2U) {
      items[set->override_count++] = action == 3U ? p->value : p->previous;
    } else if (action == 1U) {
      size_t kept = 0U;
      for (size_t i = 0U; i < set->override_count; ++i) {
        size_t target;
        if (femu_fs_admin_compact_index(!strcmp(items[i].collection_group, p->value.collection_group),
                                        !strcmp(items[i].field, p->value.field), i, set->override_count, &kept, &target))
          items[target] = items[i];
      }
      set->override_count = kept;
    }
  }
  set->overrides = items;
  return true;
}

static femu_fs_field_override_t fsa_modes(const fsa_fields_t *f, const char *path, bool *ancestor) {
  femu_fs_field_override_t result = {.modes = fsa_builtin, .mode_count = 3};
  *ancestor = !fsa_eq("__default__", f->group);
  size_t best = 0, len = strlen(path);
  for (size_t i = 0; i < f->set.override_count; ++i) {
    const femu_fs_field_override_t *v = &f->set.overrides[i];
    if (!fsa_eq(v->collection_group, f->group)) continue;
    size_t n = strlen(v->field);
    if (femu_fs_admin_mode_choice((const uint8_t *)path, len, (const uint8_t *)v->field, n, &best, ancestor)) result = *v;
  }
  return result;
}

static void fsa_mode(femu_sbuf_t *b, const char *path, femu_fs_sf_mode_t m, const char *state) {
  femu_sbuf_puts(b, m.group ? "{\"queryScope\":\"COLLECTION_GROUP\",\"fields\":[" : "{\"queryScope\":\"COLLECTION\",\"fields\":[");
  femu_fs_index_field_t field = {.mode = m.mode, .dimension = m.dimension};
  fsa_put_field(b, path, &field);
  femu_sbuf_puts(b, "]");
  if (state) {
    femu_sbuf_puts(b, ",\"state\":");
    femu_sbuf_put_json_str(b, femu_slice_from_cstr(state));
  }
  femu_sbuf_puts(b, "}");
}

static void fsa_field_name(femu_sbuf_t *b, const fsa_fields_t *f, const char *path, bool ancestor) {
  femu_sbuf_t name;
  femu_sbuf_init(&name, b->arena, 128);
  femu_sbuf_puts(&name, "projects/");
  femu_sbuf_put(&name, f->project.ptr, f->project.len);
  femu_sbuf_puts(&name, "/databases/");
  femu_sbuf_put(&name, f->database.ptr, f->database.len);
  femu_sbuf_puts(&name, "/collectionGroups/");
  if (ancestor) femu_sbuf_puts(&name, "__default__");
  else femu_sbuf_put(&name, f->group.ptr, f->group.len);
  femu_sbuf_puts(&name, "/fields/");
  femu_sbuf_puts(&name, path);
  femu_slice_t value;
  if (!femu_sbuf_finish_arena(&name, &value)) b->oom = true;
  else femu_sbuf_put_json_str(b, value);
}

static void fsa_index_config(femu_sbuf_t *b, const fsa_fields_t *f, const char *path, femu_fs_field_override_t v,
                             bool ancestor, const femu_fs_field_override_t *before) {
  femu_sbuf_puts(b, ",\"indexConfig\":{");
  if (v.mode_count) {
    femu_sbuf_puts(b, "\"indexes\":[");
    for (size_t i = 0; i < v.mode_count; ++i) {
      if (i) femu_sbuf_puts(b, ",");
      bool added = before && (!before->mode_count || !fsa_has_mode(before->modes, before->mode_count, v.modes[i]));
      fsa_mode(b, path, v.modes[i], added ? "CREATING" : "READY");
    }
    femu_sbuf_puts(b, "]");
  }
  if (!fsa_eq("__default__", f->group)) {
    if (v.mode_count) femu_sbuf_puts(b, ",");
    femu_sbuf_puts(b, "\"ancestorField\":");
    fsa_field_name(b, f, "*", true);
    if (ancestor) femu_sbuf_puts(b, ",\"usesAncestorConfig\":true");
  }
  femu_sbuf_puts(b, "}");
}

static void fsa_ttl_json(femu_sbuf_t *b, const char *duration, bool ready) {
  femu_sbuf_puts(b, ready ? ",\"ttlConfig\":{\"state\":\"ACTIVE\"" : ",\"ttlConfig\":{\"state\":\"CREATING\"");
  if (*duration) {
    femu_sbuf_puts(b, ",\"expirationOffset\":");
    femu_sbuf_put_json_str(b, femu_slice_from_cstr(duration));
  }
  femu_sbuf_puts(b, "}");
}

static fsa_override_t **fsa_override_slot(femu_fs_admin_t *a, const fsa_fields_t *f, const char *path) {
  fsa_override_t **slot = &a->fields;
  while (*slot) {
    fsa_override_t *p = *slot;
    if (fsa_eq(p->project, f->project) && fsa_eq(p->database, f->database) &&
        fsa_eq(p->value.collection_group, f->group) && !strcmp(p->value.field, path)) break;
    slot = &p->next;
  }
  return slot;
}

static void fsa_field_json(fsa_ctx_t *c, femu_sbuf_t *b, const fsa_fields_t *f, const char *path) {
  femu_sbuf_puts(b, "{\"name\":");
  fsa_field_name(b, f, path, false);
  bool ancestor;
  femu_fs_field_override_t modes = fsa_modes(f, path, &ancestor);
  const fsa_override_t *p = *fsa_override_slot(c->a, f, path);
  /* Only the latest pending patch on a field contributes a CREATING state. */
  bool has_ttl = f->ttl && !strcmp(f->ttl->field, path);
  bool latest_index = femu_fs_field_latest(p != NULL, has_ttl, p ? p->mono : 0U, has_ttl ? f->ttl->mono : 0U) == 2U;
  uint64_t mono = fsa_mono_ns();
  bool creating = latest_index && p->enabled && !femu_fs_catalog_ready(p->start, p->mono, c->now, p->mono ? mono : 0U, true);
  fsa_index_config(b, f, path, modes, ancestor, creating ? &p->before : NULL);
  if (has_ttl)
    fsa_ttl_json(b, f->ttl->offset, (latest_index && p->mono > f->ttl->mono) ||
                 femu_fs_catalog_ready(f->ttl->start, f->ttl->mono, c->now, f->ttl->mono ? mono : 0U, true));
  femu_sbuf_puts(b, "}");
}

typedef struct {
  const char *group, *path;
} fsa_field_name_t;

static int fsa_name_cmp(const void *a, const void *b) {
  const fsa_field_name_t *left = a, *right = b;
  int order = strcmp(left->group, right->group);
  return order ? order : strcmp(left->path, right->path);
}

static bool fsa_list_fields(fsa_ctx_t *c, const fsa_fields_t *f) {
  femu_slice_t filter = {0}, raw;
  (void)femu_svc_get_qparam(&c->qp, "filter", &filter);
#define FSA_TTL "ttlConfig:*"
#define FSA_INDEX "indexConfig.usesAncestorConfig"
  uint32_t source = femu_fs_field_filter(fsa_eq(FSA_TTL, filter), fsa_eq(FSA_INDEX ":false", filter), fsa_eq(FSA_INDEX "=false", filter),
      fsa_eq(FSA_TTL " OR " FSA_INDEX ":false", filter), fsa_eq(FSA_TTL " OR " FSA_INDEX "=false", filter),
      fsa_eq(FSA_INDEX ":false OR " FSA_TTL, filter), fsa_eq(FSA_INDEX "=false OR " FSA_TTL, filter));
#undef FSA_INDEX
#undef FSA_TTL
  if (!source)
    return fsa_error(&c->r, "INVALID_ARGUMENT", "ListFieldsRequest.filter must include at least fields that do not use their ancestor configuration, or fields with TTLs.");
  uint64_t size = 100;
  if (femu_svc_get_qparam(&c->qp, "pageSize", &raw) && !femu_svc_parse_u64_strict(raw, &size))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "pageSize must be a non-negative integer");
  femu_sha256_ctx_t sha;
  femu_sha256_init(&sha);
  const char tag[] = "fireemu:field-listing:";
  femu_sha256_update(&sha, (const uint8_t *)tag, sizeof(tag) - 1);
  femu_slice_t parts[] = {f->project, f->database, f->group, filter};
  for (size_t i = 0; i < 4; ++i) {
    femu_sha256_update(&sha, parts[i].ptr, parts[i].len);
    femu_sha256_update(&sha, (const uint8_t *)"\x1f", 1);
  }
  uint8_t digest[32];
  femu_sha256_final(&sha, digest);
  uint32_t offset = 0;
  if (femu_svc_get_qparam(&c->qp, "pageToken", &raw) && raw.len) {
    bool valid = raw.len == 20;
    for (size_t i = 0; valid && i < 20; ++i) {
      int d = femu_svc_hex_nibble(raw.ptr[i]);
      valid = femu_fs_field_token_digit(i, d, i < 12U ? digest[i / 2U] : 0U, &offset);
    }
    if (!valid) return fsa_error(&c->r, "INVALID_ARGUMENT", "pageToken is not a page of this listing");
  }
  const femu_fs_ttl_catalog_t *catalog = fsa_policies(c->a, f->project, f->database);
  size_t policies = catalog ? catalog->count : 0U;
  /* view_capacity reserves one extra slot for the implicit default field. */
  size_t slots = femu_fs_admin_view_capacity(f->set.override_count, policies, SIZE_MAX / sizeof(fsa_field_name_t));
  fsa_field_name_t *names = slots ? femu_arena_alloc(c->arena, slots * sizeof(*names)) : NULL;
  if (!names) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  bool all = fsa_eq("-", f->group);
  size_t n = 0;
  if (source & 1U) {
    for (size_t i = 0; i < policies; ++i) {
      const femu_fs_ttl_field_t *v = &catalog->fields[i];
      if (all || fsa_eq(v->group, f->group)) names[n++] = (fsa_field_name_t){v->group, v->field};
    }
  }
  if (source & 2U) {
    if (all) names[n++] = (fsa_field_name_t){"__default__", "*"};
    for (size_t i = 0; i < f->set.override_count; ++i) {
      const femu_fs_field_override_t *v = &f->set.overrides[i];
      if (all || fsa_eq(v->collection_group, f->group))
        names[n++] = (fsa_field_name_t){v->collection_group, *v->field ? v->field : "*"};
    }
  }
  qsort(names, n, sizeof(*names), fsa_name_cmp);
  size_t unique = 0;
  for (size_t i = 0; i < n; ++i)
    if (!unique || fsa_name_cmp(&names[i], &names[unique - 1])) names[unique++] = names[i];
  n = unique;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512);
  femu_sbuf_puts(&b, "{\"fields\":[");
  size_t i = offset;
  size_t end = femu_fs_field_page_end(n, i, size);
  for (; i < end; ++i) {
    if (i != offset) femu_sbuf_puts(&b, ",");
    fsa_fields_t row = *f;
    row.group = femu_slice_from_cstr(names[i].group);
    row.ttl = NULL;
    for (size_t j = 0; j < policies; ++j)
      if (fsa_eq(catalog->fields[j].group, row.group)) row.ttl = &catalog->fields[j];
    fsa_field_json(c, &b, &row, names[i].path);
  }
  femu_sbuf_puts(&b, "]");
  if (i < n) {
    char token[64];
    snprintf(token, sizeof(token), ",\"nextPageToken\":\"%02x%02x%02x%02x%02x%02x%08x\"",
             digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], (unsigned)i);
    femu_sbuf_puts(&b, token);
  }
  femu_sbuf_puts(&b, "}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
}

static const char *fsa_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out);

static bool fsa_parse_modes(const femu_json_val_t *cfg, femu_fs_field_override_t *v, femu_fs_sf_mode_t modes[6], femu_slice_t *bad_scope) {
  v->modes = modes;
  const femu_json_val_t *list = femu_json_object_get(cfg, femu_slice_from_cstr("indexes"));
  if (!list || list->kind != FEMU_JSON_ARRAY) return true;
  for (size_t i = 0; i < list->u.array_val.count; ++i) {
    const femu_json_val_t *ix = &list->u.array_val.items[i];
    femu_slice_t scope;
    bool present = fsa_str_member(ix, "queryScope", &scope) != NULL;
    uint32_t target = femu_fs_mode_scope(present, present && fsa_eq("COLLECTION", scope), present && fsa_eq("COLLECTION_GROUP", scope));
    if (!target) {
      *bad_scope = scope;
      return false;
    }
    const femu_json_val_t *fields = femu_json_object_get(ix, femu_slice_from_cstr("fields"));
    if (!fields || fields->kind != FEMU_JSON_ARRAY) continue;
    for (size_t j = 0; j < fields->u.array_val.count; ++j) {
      const femu_json_val_t *field = &fields->u.array_val.items[j];
      femu_slice_t order, array;
      bool ordered = fsa_str_member(field, "order", &order) != NULL;
      bool contains = fsa_str_member(field, "arrayConfig", &array) != NULL;
      uint32_t value = femu_fs_mode_value(ordered, contains, ordered && fsa_eq("ASCENDING", order),
                                           ordered && fsa_eq("DESCENDING", order), contains && fsa_eq("CONTAINS", array));
      if (!value) return false;
      femu_fs_sf_mode_t mode = {.group = target == 2U, .mode = (femu_fs_index_mode_t)value};
      size_t slot;
      uint32_t insert = femu_fs_mode_insert(fsa_has_mode(modes, v->mode_count, mode), &v->mode_count, &slot);
      if (!insert) return false;
      if (insert == 2U) modes[slot] = mode;
    }
  }
  return true;
}

static fsa_override_t *fsa_prepare_override(const fsa_fields_t *f, const char *path, const fsa_override_t *old,
                                             femu_fs_field_override_t before, femu_fs_field_override_t target,
                                             bool enabled, femu_i128_t now, uint64_t mono) {
  bool ready = old && femu_fs_catalog_ready(old->start, old->mono, now, old->mono ? mono : 0U, true);
  femu_fs_field_override_t prev = {0};
  if (old) prev = ready ? old->value : old->previous;
  size_t prior = femu_fs_batch_bytes(before.mode_count, sizeof(*before.modes), SIZE_MAX);
  if (!prior && before.mode_count) return NULL;
  size_t bytes = femu_fs_field_storage(target.mode_count, prev.mode_count, prior, sizeof(fsa_override_t), SIZE_MAX);
  if (!bytes) return NULL;
  fsa_override_t *p = calloc(1U, bytes);
  if (!p) return NULL;
  p->value.collection_group = fsa_strdup_slice(f->group);
  p->value.field = strdup(path);
  if (!p->value.collection_group || !p->value.field) {
    fsa_override_free(p);
    return NULL;
  }
  femu_svc_copy_text((uint8_t *)p->project, FSA_ID_MAX, f->project.ptr, f->project.len);
  femu_svc_copy_text((uint8_t *)p->database, FSA_ID_MAX, f->database.ptr, f->database.len);
  p->start = now;
  p->mono = mono;
  p->enabled = enabled;
  p->value.mode_count = target.mode_count;
  p->value.modes = p->modes;
  if (target.mode_count) memcpy(p->modes, target.modes, target.mode_count * sizeof(*p->modes));
  p->before.mode_count = before.mode_count;
  p->before.modes = p->prior;
  if (prior) memcpy(p->prior, before.modes, prior);
  if (old) {
    p->previous_enabled = ready ? old->enabled : old->previous_enabled;
    if (ready || old->previous.field) p->previous = p->value;
    p->previous.mode_count = prev.mode_count;
    p->previous.modes = p->applied;
    if (prev.mode_count) memcpy(p->applied, prev.modes, prev.mode_count * sizeof(*p->applied));
    p->next = old->next;
  }
  return p;
}

static void fsa_deltas(femu_sbuf_t *b, const char *path, femu_fs_field_override_t before, femu_fs_field_override_t after) {
  femu_sbuf_puts(b, ",\"indexConfigDeltas\":[");
  bool first = true;
  for (int add = 0; add < 2; ++add) {
    femu_fs_field_override_t source = add ? after : before;
    femu_fs_field_override_t other = add ? before : after;
    for (size_t i = 0; i < source.mode_count; ++i) {
      if (other.mode_count && fsa_has_mode(other.modes, other.mode_count, source.modes[i])) continue;
      if (!first) femu_sbuf_puts(b, ",");
      first = false;
      femu_sbuf_puts(b, add ? "{\"changeType\":\"ADD\",\"index\":" : "{\"changeType\":\"REMOVE\",\"index\":");
      fsa_mode(b, path, source.modes[i], NULL);
      femu_sbuf_puts(b, "}");
    }
  }
  femu_sbuf_puts(b, "]");
}

static bool fsa_store_ttl(fsa_ctx_t *c, const fsa_fields_t *f, femu_slice_t field, const char *duration, bool enable, uint64_t mono) {
  femu_fs_ttl_catalog_t **link = &c->a->ttl;
  uint32_t position = 2U;
  while (*link) {
    int project = femu_slice_cmp(femu_slice_from_cstr((*link)->project), f->project);
    int database = project ? 0 : femu_slice_cmp(femu_slice_from_cstr((*link)->database), f->database);
    position = femu_fs_ttl_position(project, database);
    if (position) break;
    link = &(*link)->next;
  }
  femu_fs_ttl_catalog_t *catalog = *link;
  if (position != 1U) {
    const femu_fs_ttl_catalog_t *shared = fsa_policies(c->a, f->project, f->database);
    catalog = calloc(1, sizeof(*catalog));
    if (!catalog) return false;
    femu_svc_copy_text((uint8_t *)catalog->project, FSA_ID_MAX, f->project.ptr, f->project.len);
    femu_svc_copy_text((uint8_t *)catalog->database, FSA_ID_MAX, f->database.ptr, f->database.len);
    for (size_t i = 0; shared && i < shared->count; ++i) {
      const femu_fs_ttl_field_t *v = &shared->fields[i];
      if (!fsa_ttl_set(catalog, femu_slice_from_cstr(v->group), femu_slice_from_cstr(v->field), v->offset, true))
        goto fail;
    }
  }
  if (!fsa_ttl_set(catalog, f->group, field, duration, enable)) goto fail;
  if (enable) {
    for (size_t i = 0; i < catalog->count; ++i) {
      if (!fsa_eq(catalog->fields[i].group, f->group)) continue;
      catalog->fields[i].start = c->now;
      catalog->fields[i].mono = mono;
    }
  }
  if (catalog != *link) {
    catalog->next = *link;
    *link = catalog;
  }
  return true;
fail:
  if (catalog != *link) {
    fsa_ttl_clear(catalog);
    free(catalog);
  }
  return false;
}

static bool fsa_patch_field(fsa_ctx_t *c, const fsa_fields_t *f, const char *path, bool enterprise) {
  bool index = false, ttl = false;
  femu_slice_t mask;
  if (femu_svc_get_qparam(&c->qp, "updateMask", &mask)) {
    size_t start = 0U;
    while (start < mask.len) {
      size_t end;
      size_t next = femu_svc_split_next(mask.ptr, start, mask.len, ',', &end);
      femu_slice_t part = femu_text_trim(femu_slice_from_bytes(mask.ptr + start, end - start));
      if (!femu_fs_field_mask(!part.len, fsa_eq("indexConfig", part), fsa_eq("ttlConfig", part), &index, &ttl))
        return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Invalid update field mask: paths: \t \"", part, "\"\n");
      start = next;
    }
  }
  bool body = c->body && (c->body->kind == FEMU_JSON_OBJECT || c->body->kind == FEMU_JSON_NULL);
  const femu_json_val_t *ic = fsa_member(c, "indexConfig"), *tc = fsa_member(c, "ttlConfig");
  uint32_t target = femu_fs_field_target(body, !strcmp(path, "*"), index, ttl,
                                        ic && (ic->kind != FEMU_JSON_NULL || !tc),
                                        tc && (tc->kind != FEMU_JSON_NULL || !ic));
  if (target == 1U)
    return fsa_error(&c->r, "INVALID_ARGUMENT", "the request body must be a Field resource");
  if (target == 2U)
    return fsa_error(&c->r, "INVALID_ARGUMENT", "the wildcard field names a collection group's default settings and cannot carry a TTL policy or a single-field index override");
  if (target == 3U)
    return fsa_error(&c->r, "INVALID_ARGUMENT", "updateMask must name ttlConfig or indexConfig");
  index = target == 4U || target == 6U;
  ttl = target == 5U || target == 6U;
  if (!femu_fs_field_supported(false, enterprise, true, index))
    return fsa_error(&c->r, "UNIMPLEMENTED", "single-field index configuration is supported only for Standard Native databases");
  uint32_t iv = femu_fs_field_value(ic != NULL, ic && ic->kind == FEMU_JSON_NULL, ic && ic->kind == FEMU_JSON_OBJECT, true);
  uint32_t tv = femu_fs_field_value(tc != NULL, tc && tc->kind == FEMU_JSON_NULL, tc && tc->kind == FEMU_JSON_OBJECT, false);
  if (index && iv == 2U) return fsa_error(&c->r, "INVALID_ARGUMENT", "Invalid field configuration");
  if (ttl && tv == 3U) return fsa_error(&c->r, "INVALID_ARGUMENT",
      "ttlConfig must be a TtlConfig object; an empty object enables the policy and a null or absent value disables it");
  bool enable = iv == 1U, enable_ttl = ttl && tv == 1U;
  femu_slice_t field = femu_slice_from_cstr(path);
  femu_fs_field_override_t before = {0}, after = {0};
  femu_fs_sf_mode_t modes[6];
  fsa_override_t **slot = fsa_override_slot(c->a, f, path), *patch = NULL;
  char duration[16] = "";
  uint64_t mono = fsa_mono_ns();
  if (enable_ttl) {
    if (fsa_eq("__name__", field)) return fsa_error(&c->r, "INVALID_ARGUMENT", "__name__ is the document name and can never hold a timestamp");
    for (size_t i = 0; i < tc->u.object_val.count; ++i) {
      femu_slice_t key = tc->u.object_val.members[i].key;
      if (!fsa_eq("state", key) && !fsa_eq("expirationOffset", key))
        return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "ttlConfig has no field named ", key, "");
    }
    const femu_json_val_t *offset = femu_json_object_get(tc, femu_slice_from_cstr("expirationOffset"));
    const char *error = fsa_ttl_offset(offset, duration);
    if (error) return fsa_error(&c->r, "INVALID_ARGUMENT", error);
    const femu_fs_ttl_catalog_t *catalog = fsa_policies(c->a, f->project, f->database);
    uint32_t admission = femu_fs_ttl_admit(f->ttl != NULL, f->ttl && !strcmp(f->ttl->field, path), catalog ? catalog->count : 0U);
    if (admission == 1U) {
      char message[3400];
      snprintf(message, sizeof(message), "The collection group '%.*s' can only have at most '1' field(s) marked with TTL but already has TTL configurations set on path '%s'. Please delete at least one and try again.",
               (int)f->group.len, f->group.ptr, path);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", message);
    }
    if (admission == 2U)
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "this database already has 64 TTL policies, which is the local maximum");
  }
  if (index) {
    bool ancestor;
    before = fsa_modes(f, path, &ancestor);
    femu_slice_t bad_scope = {0};
    if (enable && !fsa_parse_modes(ic, &after, modes, &bad_scope)) {
      if (bad_scope.ptr) {
        femu_slice_t message = femu_google_description(c->arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("field.index_config.indexes.query_scope"),
                                                       (femu_slice_t){0}, FEMU_GOOGLE_RAW, bad_scope);
        if (!message.ptr) return fsa_error(&c->r, "INTERNAL", "Out of memory");
        return fsa_error(&c->r, "INVALID_ARGUMENT", (const char *)message.ptr);
      }
      return fsa_error(&c->r, "INVALID_ARGUMENT", "index field value_mode must be specified.");
    }
    patch = fsa_prepare_override(f, path, *slot, before, after, enable, c->now, mono);
    if (!patch) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    if (!enable) {
      fsa_fields_t base = *f;
      femu_fs_field_override_t *kept = NULL;
      size_t kept_count = 0U;
      if (f->set.override_count > 0U) {
        size_t bytes = femu_fs_batch_bytes(f->set.override_count, sizeof(*kept), SIZE_MAX);
        kept = bytes ? femu_arena_alloc(c->arena, bytes) : NULL;
        if (!kept) {
          fsa_override_free(patch);
          return fsa_error(&c->r, "INTERNAL", "Out of memory");
        }
        for (size_t i = 0U; i < f->set.override_count; ++i) {
          const femu_fs_field_override_t *v = &f->set.overrides[i];
          size_t to;
          if (femu_fs_admin_compact_index(fsa_eq(v->collection_group, f->group), !strcmp(v->field, path),
                                          i, f->set.override_count, &kept_count, &to)) kept[to] = *v;
        }
      }
      base.set.overrides = kept;
      base.set.override_count = kept_count;
      after = fsa_modes(&base, path, &ancestor);
    }
  }
  char seed[256], id[96], name[320];
  snprintf(seed, sizeof(seed), "%.*s/%.*s/reserved/%llu", (int)f->project.len, f->project.ptr,
           (int)f->database.len, f->database.ptr, (unsigned long long)c->a->op_ordinal);
  fsa_opaque_id(seed, 88, id);
  snprintf(name, sizeof(name), "projects/%.*s/databases/%.*s/operations/%s", (int)f->project.len, f->project.ptr,
           (int)f->database.len, f->database.ptr, id);
  femu_slice_t replies[2];
  fsa_op_t op = {.kind = FSA_OP_FIELD, .start = c->now, .mono = mono};
  for (int done = 0; done < 2; ++done) {
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 512);
    femu_sbuf_puts(&b, "{\"name\":");
    femu_sbuf_put_json_str(&b, femu_slice_from_cstr(name));
    femu_sbuf_puts(&b, ",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.FieldOperationMetadata\",\"field\":");
    fsa_field_name(&b, f, path, false);
    femu_sbuf_puts(&b, ",\"startTime\":");
    fsa_put_time(&b, c->now);
    if (index) fsa_deltas(&b, path, before, after);
    if (ttl) femu_sbuf_puts(&b, enable_ttl ? ",\"ttlConfigDelta\":{\"changeType\":\"ADD\"}" : ",\"ttlConfigDelta\":{\"changeType\":\"REMOVE\"}");
    if (done) {
      femu_sbuf_puts(&b, ",\"state\":\"SUCCESSFUL\",\"endTime\":");
      fsa_put_time(&b, fsa_add_ns(c->now, 1000000));
      op.progress_at = b.len;
      femu_sbuf_puts(&b, "},\"done\":true,\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Field\",\"name\":");
      fsa_field_name(&b, f, path, false);
      /* Production's settled LRO response omits usesAncestorConfig even on revert (recorded in FS-CONFIG-LIFECYCLE). */
      if (index) fsa_index_config(&b, f, path, after, false, NULL);
      if (enable_ttl) fsa_ttl_json(&b, duration, true);
    } else femu_sbuf_puts(&b, ",\"state\":\"INITIALIZING\"");
    femu_sbuf_puts(&b, "}}");
    if (!femu_sbuf_finish_arena(&b, &replies[done])) goto fail;
  }
  op.field_group = fsa_strdup_slice(f->group);
  op.initial = fsa_strdup_slice(replies[0]);
  op.current = fsa_strdup_slice(replies[1]);
  if (!op.field_group || !op.initial || !op.current || !fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(op), FSA_MAX_OPERATIONS) ||
      (c->precommit && !c->precommit(c->precommit_ctx, replies[0]))) goto fail;
  if (ttl && !fsa_store_ttl(c, f, field, duration, enable_ttl, mono)) goto fail;
  if (index) {
    fsa_override_free(*slot);
    *slot = patch;
  }
  fsa_op_t *stored = fsa_push_op(c->a, f->project, f->database);
  femu_svc_copy_text((uint8_t *)op.project, FSA_ID_MAX, f->project.ptr, f->project.len);
  femu_svc_copy_text((uint8_t *)op.database, FSA_ID_MAX, f->database.ptr, f->database.len);
  strcpy(op.id, id);
  *stored = op;
  ++c->a->op_ordinal;
  *c->mutated = true;
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, replies[0].ptr, replies[0].len);
fail:
  fsa_override_free(patch);
  fsa_op_free(&op);
  return fsa_error(&c->r, "INTERNAL", "Out of memory");
}

static bool fsa_fields(fsa_ctx_t *c, femu_slice_t method, femu_slice_t project, femu_slice_t database,
                       femu_slice_t group, femu_slice_t path) {
  const fsa_db_t *db = fsa_get(c->svc, c->a, project, database);
  if (!db) return fsa_missing_database(c, project, database);
  bool enterprise = c->svc->profile.firestore_enterprise || db->edition == FSA_ENTERPRISE;
  if (!femu_fs_field_supported(db->type == FSA_DATASTORE, enterprise, path.len != 0U, false))
    return fsa_error(&c->r, "UNIMPLEMENTED", "field configuration is supported only for Standard Native databases");
  bool patch = fsa_eq("PATCH", method);
  uint32_t route = femu_fs_field_method(patch, fsa_eq("GET", method), path.len);
  if (!route) return fsa_not_found_text(c->r.status, &c->r.body->ptr, &c->r.body->len);
  for (size_t i = 0; i < c->qp.count; ++i) {
    femu_slice_t key = c->qp.keys[i];
    bool unique = femu_fs_field_unique(route, fsa_eq("updateMask", key), fsa_eq("filter", key),
                                        fsa_eq("pageSize", key), fsa_eq("pageToken", key));
    if (!unique) continue;
    for (size_t j = 0; j < i; ++j)
      if (femu_slice_eq(key, c->qp.keys[j]))
        return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "", key, " must be specified at most once");
  }
  bool wildcard = fsa_eq("*", path);
  bool valid = femu_fs_collection_group_id(group.ptr, group.len, femu_utf8_validate(group.ptr, group.len));
  if (!femu_fs_field_resource(project.len, database.len, valid, wildcard, patch, fsa_eq("__default__", group)))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "Invalid field resource");
  fsa_fields_t f = {.project = project, .database = database, .group = group};
  if (!fsa_overlay(c->a, project, database, c->now, true, c->arena, &f.set))
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  const femu_fs_ttl_catalog_t *catalog = fsa_policies(c->a, project, database);
  for (size_t i = 0; catalog && i < catalog->count; ++i)
    if (fsa_eq(catalog->fields[i].group, group)) f.ttl = &catalog->fields[i];
  if (route == 1U) return fsa_list_fields(c, &f);
  femu_slice_t field = path;
  if (!wildcard && !femu_services_canonical_field_path(path, c->arena, &field)) {
    const char *error = femu_fs_admin_field_error(c->arena, path);
    return error ? fsa_error(&c->r, "INVALID_ARGUMENT", error) : fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  size_t bytes = femu_fs_catalog_echo_size(0U, field.len, 0U, SIZE_MAX);
  char *text = bytes ? femu_arena_alloc(c->arena, bytes) : NULL;
  if (!text) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  memcpy(text, field.ptr, field.len);
  text[field.len] = 0;
  if (route == 3U) return fsa_patch_field(c, &f, text, enterprise);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512);
  fsa_field_json(c, &b, &f, text);
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  return fsa_ok(c->r.status, &c->r.body->ptr, &c->r.body->len, out.ptr, out.len);
}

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
                            bool *out_mutated) {
  *out_mutated = false;
  static const char k_prefix[] = "/v1/projects/";
  if (path_raw.len <= sizeof(k_prefix) - 1U || memcmp(path_raw.ptr, k_prefix, sizeof(k_prefix) - 1U) != 0) return false;
  /* The resource and its `:action` (an action never holds a `/`). */
  femu_slice_t rest = femu_slice_from_bytes(path_raw.ptr + sizeof(k_prefix) - 1U, path_raw.len - sizeof(k_prefix) + 1U);
  femu_slice_t resource = rest, action = femu_slice_from_bytes(NULL, 0U);
  size_t at = femu_fs_admin_separator(rest.ptr, rest.len);
  if (at && rest.ptr[at - 1U] == ':') {
    resource = femu_slice_from_bytes(rest.ptr, at - 1U);
    action = femu_slice_from_bytes(rest.ptr + at, rest.len - at);
  }
  femu_slice_t raw_seg[8];
  size_t nseg = 0U, start = 0U;
  for (;;) {
    if (nseg == 8U) return false;
    size_t end;
    size_t next = femu_svc_split_next(resource.ptr, start, resource.len, '/', &end);
    raw_seg[nseg++] = femu_slice_from_bytes(resource.ptr + start, end - start);
    if (end == resource.len) break;
    start = next;
  }
  uint32_t suffix = femu_fs_admin_action(!action.len, fsa_eq("restore", action) || fsa_eq("clone", action),
                                          fsa_eq("bulkDeleteDocuments", action), fsa_eq("exportDocuments", action),
                                          fsa_eq("importDocuments", action), fsa_eq("cancel", action));
  femu_slice_t category = nseg > 1U ? raw_seg[1] : (femu_slice_t){0};
  femu_slice_t child = nseg > 3U ? raw_seg[3] : (femu_slice_t){0};
  femu_slice_t leaf = nseg > 5U ? raw_seg[5] : (femu_slice_t){0};
  uint32_t route = femu_fs_admin_route(nseg, suffix, fsa_eq("databases", category), fsa_eq("locations", category),
      fsa_eq("backupSchedules", child), fsa_eq("backups", child), fsa_eq("operations", child),
      fsa_eq("changeStreams", child) || fsa_eq("userCreds", child), fsa_eq("collectionGroups", child),
      fsa_eq("fields", leaf), fsa_eq("indexes", leaf));
  if (!route) return false;

  fsa_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.now = now;
  c.arena = arena;
  c.r.arena = arena;
  c.r.status = out_status;
  c.r.body = out_body;
  c.mutated = out_mutated;
  c.precommit = precommit;
  c.precommit_ctx = precommit_ctx;
  if (body.len > 0U) {
    const char *unused_reason = NULL;
    const char *unused_ct = NULL;
    femu_fs_json_syntax_status_t bst = femu_fs_json_syntax_parse_rest_body(
        path_raw, body, svc->profile.kind == FEMU_PROFILE_STRICT, arena, &c.body_val,
        out_status, &unused_reason, &unused_ct, out_body);
    if (bst == FEMU_FS_JSON_SYNTAX_ERR_OOM) return fsa_error(&c.r, "INTERNAL", "Out of memory");
    if (bst != FEMU_FS_JSON_SYNTAX_OK) return true;
    c.body = &c.body_val;
  }
  uint32_t access = femu_fs_admin_access(route, fsa_eq("Bearer owner", authorization));
  if (access == 1U) {
    return fsa_error(&c.r, "UNIMPLEMENTED",
                     "fireemu does not serve backups, backup schedules, restore, clone or point-in-time recovery "
                     "(FS-CONFIG-LIFECYCLE scope decision C1)");
  }
  if (access >= 2U) {
    return fsa_error(&c.r, "PERMISSION_DENIED", access == 2U ? "Admin field configuration requires owner credentials" : "Admin database inventory requires owner credentials");
  }
  for (size_t i = 0U; i < nseg; i++) {
    if (raw_seg[i].len == 0U) {
      return fsa_error(&c.r, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}");
    }
  }
  femu_slice_t seg[8];
  for (size_t i = 0U; i < nseg; i++) {
    if (!femu_svc_percent_decode_ex(raw_seg[i], false, arena, &seg[i]) ||
        femu_wire_has_strict_ctl(seg[i].ptr, seg[i].len) ||
        memchr(seg[i].ptr, '/', seg[i].len) != NULL ||
        (i < 2U && (memchr(seg[i].ptr, '"', seg[i].len) != NULL ||
                    memchr(seg[i].ptr, '\\', seg[i].len) != NULL))) {
      return fsa_error(&c.r, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}");
    }
  }
  if (seg[0].len >= FSA_ID_MAX) {
    return fsa_error(&c.r, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}");
  }
  c.a = fsa_of(svc);
  if (c.a == NULL) return fsa_error(&c.r, "INTERNAL", "Out of memory");
  femu_i128_t created = svc->has_grpc_fs_created_ns ? svc->grpc_fs_created_ns : now;
  femu_fs_catalog_start(&c.a->started, &c.a->created_at.hi, &c.a->created_at.lo, created.hi, created.lo);
  femu_svc_parse_qparams(query_raw, arena, &c.qp);
  femu_slice_t project = seg[0];
  /* Production's refusal of another project when only the daemon's exists (scope decision C11). */
  if (svc->profile.kind == FEMU_PROFILE_STRICT && svc->profile.refuse_unknown_projects && svc->project_id.len > 0U &&
      !femu_slice_eq(project, svc->project_id)) {
    char details[1024];
    (void)snprintf(details, sizeof(details),
                   "[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"googleapis.com\",\"metadata\":"
                   "{\"consumer\":\"projects/%.*s\",\"containerInfo\":\"%.*s\",\"service\":\"firestore.googleapis.com\"},"
                   "\"reason\":\"CONSUMER_INVALID\"},{\"@type\":\"type.googleapis.com/google.rpc.LocalizedMessage\","
                   "\"locale\":\"en-US\",\"message\":\"Permission denied on resource project %.*s.\"},{\"@type\":"
                   "\"type.googleapis.com/google.rpc.Help\",\"links\":[{\"description\":\"Google developers console\","
                   "\"url\":\"https://console.developers.google.com\"}]}]",
                   (int)project.len, (const char *)project.ptr, (int)project.len, (const char *)project.ptr,
                   (int)project.len, (const char *)project.ptr);
    char msg[160];
    (void)snprintf(msg, sizeof(msg), "Permission denied on resource project %.*s.", (int)project.len, (const char *)project.ptr);
    return fsa_error_details(&c.r, "PERMISSION_DENIED", msg, details);
  }
  bool is_get = femu_slice_eq(method, femu_slice_from_cstr("GET"));
  if (route == 2U) {
    if (!is_get) return fsa_not_found_text(c.r.status, &c.r.body->ptr, &c.r.body->len);
    bool list = nseg == 2U;
    if (!list && !fsa_location_exists(seg[2]))
      return fsa_error(&c.r, "NOT_FOUND", "Requested entity was not found.");
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, list ? 16384U : 512U);
    if (list) (void)femu_sbuf_puts(&b, "{\"locations\":[");
    for (size_t i = 0U; i < sizeof(k_locations) / sizeof(k_locations[0]); ++i) {
      if (!list && !fsa_eq(k_locations[i].id, seg[2])) continue;
      if (list && i) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_puts(&b, "{\"name\":\"projects/");
      (void)femu_sbuf_put(&b, project.ptr, project.len);
      (void)femu_sbuf_puts(&b, "/locations/");
      (void)femu_sbuf_puts(&b, k_locations[i].id);
      (void)femu_sbuf_puts(&b, "\",\"metadata\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.LocationMetadata\"},");
      (void)femu_sbuf_puts(&b, k_locations[i].fields);
      (void)femu_sbuf_put_byte(&b, '}');
    }
    if (list) (void)femu_sbuf_puts(&b, "]}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c.r, "INTERNAL", "Out of memory");
    return fsa_ok(c.r.status, &c.r.body->ptr, &c.r.body->len, out.ptr, out.len);
  }
  if (route == 3U) {
    uint32_t call = femu_fs_admin_database_method(nseg, suffix, is_get, fsa_eq("POST", method),
                                                  fsa_eq("PATCH", method), fsa_eq("DELETE", method));
    if (call == 1U) return fsa_list_databases(&c, project);
    if (call == 2U) return fsa_create_database(&c, project);
    if (nseg == 2U) return fsa_not_found_text(c.r.status, &c.r.body->ptr, &c.r.body->len);
    femu_slice_t database = seg[2];
    if (database.len >= FSA_ID_MAX) return fsa_missing_database(&c, project, database);
    if (call == 3U) return fsa_get_database(&c, project, database);
    if (call == 4U) return fsa_patch_database(&c, project, database);
    if (call == 5U) return fsa_delete_database(&c, project, database);
    if (call == 6U) return fsa_bulk_delete_documents(&c, project, database);
    if (call == 7U) return fsa_export_documents(&c, project, database);
    if (call == 8U) return fsa_import_documents(&c, project, database);
    return fsa_not_found_text(c.r.status, &c.r.body->ptr, &c.r.body->len);
  }
  femu_slice_t database = seg[2];
  if (database.len >= FSA_ID_MAX) return fsa_missing_database(&c, project, database);
  if (route == 5U) {
    if (fsa_get(svc, c.a, project, database) == NULL) return fsa_missing_database(&c, project, database);
    return fsa_error(&c.r, "FAILED_PRECONDITION", "This operation requires an Enterprise database.");
  }
  if (route == 4U) {
    if (fsa_operations(&c, method, project, database, nseg - 4U, nseg == 5U ? seg[4] : femu_slice_from_bytes(NULL, 0U), action)) {
      return true;
    }
    return fsa_not_found_text(c.r.status, &c.r.body->ptr, &c.r.body->len);
  }
  if (route == 6U) return fsa_fields(&c, method, project, database, seg[4], nseg == 7 ? seg[6] : (femu_slice_t){0});
  if (fsa_indexes(&c, method, project, database, seg[4], nseg - 6U, nseg == 7U ? seg[6] : femu_slice_from_bytes(NULL, 0U))) {
    return true;
  }
  return fsa_not_found_text(c.r.status, &c.r.body->ptr, &c.r.body->len);
}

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
                         bool *out_mutated) {
  return femu_fs_admin_http1_ex(svc, method, path_raw, query_raw, body, authorization, now, arena, NULL, NULL,
                                out_status, out_body, out_mutated);
}

void femu_fs_admin_set_deleted_id_cooldown(femu_services_t *svc, int64_t seconds) {
  femu_fs_admin_t *a = fsa_of(svc);
  if (a != NULL) a->cooldown_seconds = femu_fs_cooldown_seconds(seconds, FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS);
}

/* --- Configured indexes (`firestore.indexes.json`) --- */

/* The refusal in the caller's buffer, when it gave one. Always false. */
#define fsa_cfg_fail(err, cap, ...) (femu_format_bounded((err), (err) != NULL ? (cap) : 0U, __VA_ARGS__), false)

static const char *fsa_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = obj->kind == FEMU_JSON_OBJECT ? femu_json_object_get(obj, femu_slice_from_cstr(key)) : NULL;
  if (v == NULL || v->kind != FEMU_JSON_STRING) return NULL;
  *out = v->u.str_val;
  return key;
}

/* One index field of the file under the emulator profile's reading (`parse_index_field`, emulator checks): the first
 * truthy mode wins; `mode` (v1beta1) stands for `order` or `arrayConfig`; a `searchConfig` field makes a search
 * index, which ordinary planning does not use (`*search`). */
static bool fsa_cfg_field(const femu_json_val_t *f, femu_arena_t *arena, femu_fs_index_def_t *d, bool *search, char *err,
                          size_t cap) {
  femu_slice_t path;
  if (fsa_str_member(f, "fieldPath", &path) == NULL) return fsa_cfg_fail(err, cap, "index field without fieldPath");
  static const char *const k_keys[] = {"order", "arrayConfig", "vectorConfig", "searchConfig", "mode"};
  size_t chosen = 5U;
  const femu_json_val_t *value = NULL;
  for (size_t k = 0U; k < 5U && !value; k++) {
    const femu_json_val_t *v = femu_json_object_get(f, femu_slice_from_cstr(k_keys[k]));
    if (v != NULL && fsa_json_truthy(v)) {
      chosen = k;
      value = v;
    }
  }
  femu_slice_t canonical;
  if (!femu_services_canonical_field_path(path, arena, &canonical)) {
    return fsa_cfg_fail(err, cap, "Invalid field path: %.*s", (int)(path.len > 400U ? 400U : path.len), (const char *)path.ptr);
  }
  if (!value) return fsa_cfg_fail(err, cap, "index field %.*s has no mode", (int)canonical.len, (const char *)canonical.ptr);
  femu_slice_t s = value->kind == FEMU_JSON_STRING ? value->u.str_val : (femu_slice_t){0};
  uint32_t kind = femu_fs_config_field(chosen, fsa_eq("ASCENDING", s), fsa_eq("DESCENDING", s),
                                       fsa_eq("CONTAINS", s), fsa_eq("ARRAY_CONTAINS", s));
  if (!kind) return fsa_cfg_fail(err, cap, "index field %.*s: unsupported %s", (int)canonical.len, (const char *)canonical.ptr, k_keys[chosen]);
  if (kind == 5U) {
    *search = true;
    return true;
  }
  femu_fs_index_mode_t mode = (femu_fs_index_mode_t)kind;
  uint32_t dim = mode == FEMU_FS_INDEX_VECTOR ? fsa_dimension(value) : 0U;
  if (!fsa_def_add_field(d, canonical, mode, dim)) return fsa_cfg_fail(err, cap, "out of memory");
  return true;
}

/* The where of a deploy refusal: `<file>: fieldOverrides[<entry>] (<collection>.<path>)`. */
typedef struct {
  const char *file;
  size_t entry;
  femu_slice_t collection;
} fsa_ov_at_t;

/* Keep the cause if the CLI has to fall back to a small buffer. */
static bool fsa_override_problem(char *err, size_t cap, const fsa_ov_at_t *at, femu_slice_t path, bool deploy,
                                 const char *problem) {
  if (!err || !cap) return false;
  if (!at)
    femu_format_bounded(err, cap, "field override %.*s: %s", (int)path.len, (const char *)path.ptr, problem);
  else if (deploy)
    femu_format_bounded(err, cap, "%s: fieldOverrides[%zu] (%.*s.%.*s): %s", at->file, at->entry,
                        (int)at->collection.len, (const char *)at->collection.ptr, (int)path.len, (const char *)path.ptr, problem);
  else
    femu_format_bounded(err, cap, "%s: fieldOverride %.*s.%.*s: %s", at->file, (int)at->collection.len,
                        (const char *)at->collection.ptr, (int)path.len, (const char *)path.ptr, problem);
  if (!femu_fs_proper_suffix((const uint8_t *)err, strlen(err), (const uint8_t *)problem, strlen(problem))) {
    femu_format_bounded(err, cap, "fieldOverride ...: %s", problem);
  }
  return false;
}

/* The mode of one index of a field override (`parse_field_overrides`): `deploy` is the strict profile's reading
 * (`IndexFileChecks::Deploy`, what `firebase deploy` checks), otherwise the emulator's. `false` with `err` set. */
static bool fsa_cfg_override_mode(const femu_json_val_t *index, femu_slice_t path, bool deploy, const fsa_ov_at_t *at,
                                  femu_fs_sf_mode_t *out, char *err, size_t cap) {
  const femu_json_val_t *order0 = femu_json_object_get(index, femu_slice_from_cstr("order"));
  const femu_json_val_t *array0 = femu_json_object_get(index, femu_slice_from_cstr("arrayConfig"));
  if (femu_fs_override_missing_mode(deploy, order0 != NULL, array0 != NULL)) {
    return fsa_override_problem(err, cap, at, path, true,
                                "Must contain exactly one of \"arrayConfig,order\" in each of its indexes");
  }
  femu_slice_t scope = femu_slice_from_cstr("COLLECTION");
  const femu_json_val_t *qs = femu_json_object_get(index, femu_slice_from_cstr("queryScope"));
  if (qs != NULL && qs->kind == FEMU_JSON_STRING) scope = qs->u.str_val;
  uint32_t scope_kind = femu_fs_mode_scope(true, fsa_eq("COLLECTION", scope), fsa_eq("COLLECTION_GROUP", scope));
  if (!scope_kind) {
    return fsa_cfg_fail(err, cap, "unsupported queryScope %.*s", (int)scope.len,
                        (const char *)scope.ptr);
  }
  out->group = scope_kind == 2U;
  const femu_json_val_t *order = order0;
  const femu_json_val_t *array = array0;
  const femu_json_val_t *vector = femu_json_object_get(index, femu_slice_from_cstr("vectorConfig"));
  const femu_json_val_t *search = femu_json_object_get(index, femu_slice_from_cstr("searchConfig"));
  bool order_str = order != NULL && order->kind == FEMU_JSON_STRING;
  bool array_str = array != NULL && array->kind == FEMU_JSON_STRING;
  bool searching = search != NULL && search->kind != FEMU_JSON_NULL;
  bool truthy = searching && ((order && !order_str && fsa_json_truthy(order)) || (array && !array_str && fsa_json_truthy(array)));
  uint32_t refusal = femu_fs_config_search(deploy, searching, truthy, order_str, array_str);
  if (refusal == 1U) return fsa_override_problem(err, cap, NULL, path, false, "invalid order or arrayConfig");
  if (refusal == 2U)
    return fsa_override_problem(err, cap, NULL, path, false, "searchConfig is only accepted in a composite index (indexes[].fields), not in a field override");
  uint32_t mode = femu_fs_mode_value(order_str, array_str, order_str && fsa_eq("ASCENDING", order->u.str_val),
                                     order_str && fsa_eq("DESCENDING", order->u.str_val), array_str && fsa_eq("CONTAINS", array->u.str_val));
  out->dimension = 0U;
  if (mode && !vector) {
    out->mode = (femu_fs_index_mode_t)mode;
    return true;
  }
  uint32_t dim = vector && !order_str && !array_str ? fsa_dimension(vector) : 0U;
  const femu_json_val_t *flat = dim && vector && vector->kind == FEMU_JSON_OBJECT ? femu_json_object_get(vector, femu_slice_from_cstr("flat")) : NULL;
  uint32_t result = femu_fs_config_vector(order_str, array_str, vector != NULL, dim, flat && flat->kind == FEMU_JSON_OBJECT);
  if (!result) return fsa_override_problem(err, cap, NULL, path, false, "exactly one order, arrayConfig, or vectorConfig is required");
  if (result == 1U) return fsa_override_problem(err, cap, NULL, path, false, "vectorConfig.dimension must be an integer from 1 through 2048");
  if (result == 2U) return fsa_override_problem(err, cap, NULL, path, false, "vectorConfig.flat is required");
  out->mode = FEMU_FS_INDEX_VECTOR;
  out->dimension = dim;
  return true;
}

static const char *fsa_cfg_group_error(femu_slice_t group, char reason[128]) {
  if (group.len <= FEMU_MAX_ID_UTF8_BYTES && femu_svc_find(group.ptr, 0U, group.len, '/') < group.len) return "identifier contains '/'";
  return femu_fs_identifier_problem(group, reason);
}

/* All override keys, types and index modes have been checked before the TTL pass. */
static bool fsa_cfg_ttl(const femu_json_val_t *list, const char *file, femu_arena_t *arena,
                        femu_fs_ttl_catalog_t *policies, char *err, size_t cap) {
  for (size_t i = 0; i < list->u.array_val.count; ++i) {
    const femu_json_val_t *ov = &list->u.array_val.items[i];
    const femu_json_val_t *ttl = femu_json_object_get(ov, femu_slice_from_cstr("ttl"));
    if (!ttl || !ttl->u.bool_val) continue;
    femu_slice_t group = femu_json_object_get(ov, femu_slice_from_cstr("collectionGroup"))->u.str_val;
    femu_slice_t path = femu_json_object_get(ov, femu_slice_from_cstr("fieldPath"))->u.str_val;
    if (fsa_eq("*", path))
      return fsa_cfg_fail(err, cap, "%s: the wildcard field cannot carry a TTL policy (collection group %.*s)",
                          file, (int)group.len, (const char *)group.ptr);
    char reason[128] = {0};
    femu_slice_t field;
    const char *problem = fsa_cfg_group_error(group, reason);
    if (!problem) {
      if (!femu_services_config_field_path(path, arena, &field, reason, sizeof(reason))) problem = reason;
      else if (fsa_eq("__name__", field)) problem = "__name__ is the document name and can never hold a timestamp";
      else if (!fsa_ttl_set(policies, group, field, "", true)) {
        size_t j = 0U;
        while (j < policies->count && !fsa_eq(policies->fields[j].group, group)) ++j;
        uint32_t cause = femu_fs_config_ttl_error(policies->count, j);
        if (cause == 1U)
          return fsa_cfg_fail(err, cap, "%s: fieldOverride %.*s.%.*s: collection group %s already has a TTL policy on field %s; a collection group may have at most one TTL field",
                              file, (int)group.len, (const char *)group.ptr, (int)path.len, (const char *)path.ptr,
                              policies->fields[j].group, policies->fields[j].field);
        if (cause == 3U) return fsa_cfg_fail(err, cap, "out of memory");
        snprintf(reason, sizeof(reason), "this database already has %u TTL policies, which is the local maximum",
                 (unsigned)FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE);
        problem = reason;
      }
    }
    if (problem) {
      fsa_ov_at_t at = {file, i, group};
      return fsa_override_problem(err, cap, &at, path, false, problem);
    }
  }
  return true;
}

/* The `fieldOverrides` of an index file (`parse_field_overrides`; `deploy` under the strict profile): heap entries in
 * `*out`. */
static bool fsa_cfg_overrides(const femu_json_val_t *root, const char *file, bool deploy, femu_arena_t *arena,
                              femu_fs_field_override_t **out, size_t *count, femu_fs_ttl_catalog_t *policies, char *err, size_t cap) {
  *out = NULL;
  *count = 0U;
  const femu_json_val_t *list = femu_json_object_get(root, femu_slice_from_cstr("fieldOverrides"));
  if (list == NULL || list->kind != FEMU_JSON_ARRAY || list->u.array_val.count == 0U) return true;
  size_t n = list->u.array_val.count;
  femu_fs_field_override_t *o = (femu_fs_field_override_t *)calloc(n, sizeof(*o));
  if (o == NULL) return fsa_cfg_fail(err, cap, "out of memory");
  size_t m = 0U;
  bool ok = true;
  for (size_t i = 0U; ok && i < n; i++) {
    const femu_json_val_t *ov = &list->u.array_val.items[i];
    femu_slice_t group, path;
    if (ov->kind != FEMU_JSON_OBJECT || fsa_str_member(ov, "collectionGroup", &group) == NULL) {
      ok = fsa_cfg_fail(err, cap, "fieldOverride without collectionGroup");
      break;
    }
    if (fsa_str_member(ov, "fieldPath", &path) == NULL) {
      ok = fsa_cfg_fail(err, cap, "fieldOverride without fieldPath");
      break;
    }
    const femu_json_val_t *ttl = femu_json_object_get(ov, femu_slice_from_cstr("ttl"));
    const femu_json_val_t *indexes = femu_json_object_get(ov, femu_slice_from_cstr("indexes"));
    uint32_t action = femu_fs_config_override(ttl != NULL, ttl && ttl->kind == FEMU_JSON_BOOL,
                                              deploy, indexes && indexes->kind == FEMU_JSON_ARRAY);
    if (action == 1U) {
      ok = fsa_override_problem(err, cap, NULL, path, false, "ttl must be a boolean");
      break;
    }
    fsa_ov_at_t at = {file, i, group};
    if (action == 2U) {
      ok = fsa_override_problem(err, cap, &at, path, true,
                                "Must contain \"indexes\" (an array, empty for a TTL-only override)");
      break;
    }
    if (!action) continue;
    size_t k = indexes->u.array_val.count;
    femu_fs_sf_mode_t *modes = (femu_fs_sf_mode_t *)calloc(k > 0U ? k : 1U, sizeof(*modes));
    if (modes == NULL) {
      ok = fsa_cfg_fail(err, cap, "out of memory");
      break;
    }
    size_t nm = 0U;
    for (size_t j = 0U; ok && j < k; j++) {
      femu_fs_sf_mode_t mode;
      const femu_json_val_t *ix = &indexes->u.array_val.items[j];
      ok = fsa_cfg_override_mode(ix, path, deploy, &at, &mode, err, cap);
      if (ok && !fsa_has_mode(modes, nm, mode)) modes[nm++] = mode;
    }
    femu_slice_t canonical = femu_slice_from_cstr("");
    if (ok && ttl && ttl->u.bool_val) {
      char reason[128] = {0};
      const char *problem = fsa_cfg_group_error(group, reason);
      if (problem) ok = fsa_cfg_fail(err, cap, "%s", problem);
      else if (!fsa_eq("*", path) && !femu_services_config_field_path(path, arena, &canonical, reason, sizeof(reason)))
        ok = fsa_cfg_fail(err, cap, "%s", reason);
    } else if (ok) {
      if (!femu_fs_collection_group_id(group.ptr, group.len, femu_utf8_validate(group.ptr, group.len))) ok = fsa_cfg_fail(err, cap, "Invalid collection group id.");
      else if (!fsa_eq("*", path) && !femu_services_canonical_field_path(path, arena, &canonical))
        ok = fsa_cfg_fail(err, cap, "Invalid field path: %.*s", (int)(path.len > 400U ? 400U : path.len), (const char *)path.ptr);
    }
    if (!ok) {
      free(modes);
      break;
    }
    o[m].collection_group = fsa_strdup_slice(group);
    o[m].field = fsa_strdup_slice(canonical);
    o[m].modes = modes;
    o[m].mode_count = nm;
    m++;
    if (o[m - 1U].collection_group == NULL || o[m - 1U].field == NULL) ok = fsa_cfg_fail(err, cap, "out of memory");
  }
  if (ok) ok = fsa_cfg_ttl(list, file, arena, policies, err, cap);
  if (!ok) {
    fsa_overrides_free(o, m);
    return false;
  }
  *out = o;
  *count = m;
  return true;
}

bool femu_fs_admin_configure_indexes(femu_services_t *svc,
                                     femu_slice_t database,
                                     femu_slice_t text,
                                     const char *path,
                                     char *err,
                                     size_t err_cap) {
  return femu_fs_admin_configure_indexes_counted(svc, database, text, path, err, err_cap, NULL);
}

bool femu_fs_admin_configure_indexes_counted(femu_services_t *svc,
                                     femu_slice_t database,
                                     femu_slice_t text,
                                     const char *path,
                                     char *err,
                                     size_t err_cap, size_t *search_count) {
  femu_fs_admin_t *a = fsa_of(svc);
  if (a == NULL) return fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
  if (database.len >= FSA_ID_MAX) return fsa_cfg_fail(err, err_cap, "%s: the database id is too long", path);
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 65536U)) return fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
  femu_json_val_t root;
  femu_json_parse_opts_t opts = {64U, false};
  bool ok = true;
  femu_fs_index_def_t *defs = NULL;
  size_t count = 0U;
  size_t offset = 0;
  femu_json_err_t rc = femu_json_parse_ex(text, &arena, opts, &root, &offset);
  if (rc != FEMU_JSON_OK) {
    size_t line = 1U + femu_gson_newlines(text.ptr, 0U, offset < text.len ? offset : text.len);
    ok = fsa_cfg_fail(err, err_cap, "%s: the file does not parse as JSON at line %zu; %s", path, line,
                      (rc == FEMU_JSON_ERR_SYNTAX || rc == FEMU_JSON_ERR_TRAILING_BYTES) &&
                              femu_json_comment_at(text.ptr, text.len, offset)
                          ? "comments are not allowed in JSON" : "check commas, quotes and comments");
  } else if (root.kind != FEMU_JSON_OBJECT) {
    ok = fsa_cfg_fail(err, err_cap, "%s: the file must hold a JSON object", path);
  }
  static const char *const k_lists[] = {"indexes", "fieldOverrides"};
  for (size_t k = 0U; ok && k < 2U; k++) {
    const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr(k_lists[k]));
    if (list == NULL || list->kind != FEMU_JSON_ARRAY) continue;
    if (list->u.array_val.count > FEMU_FS_MAX_COMPOSITE_INDEXES) {
      ok = fsa_cfg_fail(err, err_cap, "%s: %s exceeds the %u configuration limit", path, k_lists[k], FEMU_FS_MAX_COMPOSITE_INDEXES);
    }
  }
  const femu_json_val_t *list = ok ? femu_json_object_get(&root, femu_slice_from_cstr("indexes")) : NULL;
  size_t n = list != NULL && list->kind == FEMU_JSON_ARRAY ? list->u.array_val.count : 0U;
  if (ok && n > 0U) {
    defs = (femu_fs_index_def_t *)calloc(n, sizeof(femu_fs_index_def_t));
    if (defs == NULL) ok = fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
  }
  for (size_t i = 0U; ok && i < n; i++) {
    const femu_json_val_t *idx = &list->u.array_val.items[i];
    femu_slice_t group = femu_slice_from_bytes(NULL, 0U);
    if ((fsa_str_member(idx, "collectionGroup", &group) == NULL || group.len == 0U) &&
        (fsa_str_member(idx, "collectionId", &group) == NULL || group.len == 0U)) {
      ok = fsa_cfg_fail(err, err_cap, "index without collectionGroup");
      break;
    }
    femu_slice_t scope = femu_slice_from_cstr("COLLECTION");
    femu_slice_t given;
    if (fsa_str_member(idx, "queryScope", &given) != NULL && given.len > 0U) scope = given;
    femu_fs_index_def_t d;
    memset(&d, 0, sizeof(d));
    uint32_t scope_kind = femu_fs_mode_scope(true, fsa_eq("COLLECTION", scope), fsa_eq("COLLECTION_GROUP", scope));
    d.collection_group_scope = scope_kind == 2U;
    if (!scope_kind) {
      ok = fsa_cfg_fail(err, err_cap, "unsupported queryScope %.*s", (int)scope.len,
                        (const char *)scope.ptr);
      break;
    }
    const femu_json_val_t *fields = femu_json_object_get(idx, femu_slice_from_cstr("fields"));
    bool search = false;
    if (!fields || fields->kind != FEMU_JSON_ARRAY) {
      ok = fsa_cfg_fail(err, err_cap, "%s: indexes[%zu]: Must contain \"fields\"", path, i);
      break;
    }
    size_t fn = fields->u.array_val.count;
    for (size_t k = 0U; ok && k < fn; k++) {
      const femu_json_val_t *f = &fields->u.array_val.items[k];
      if (f->kind != FEMU_JSON_OBJECT) {
        ok = fsa_cfg_fail(err, err_cap, "index field without fieldPath");
      } else {
        ok = fsa_cfg_field(f, &arena, &d, &search, err, err_cap);
      }
    }
    if (ok && !femu_fs_collection_group_id(group.ptr, group.len, femu_utf8_validate(group.ptr, group.len))) ok = fsa_cfg_fail(err, err_cap, "Invalid collection group id.");
    if (ok && !search) {
      d.collection_group = fsa_strdup_slice(group);
      if (d.collection_group == NULL) ok = fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
      const char *shape = ok ? fsa_shape_refusal(&d, svc->profile.kind == FEMU_PROFILE_STRICT) : NULL;
      if (shape != NULL) ok = fsa_cfg_fail(err, err_cap, "%s: %s", path, shape);
    }
    size_t destination;
    if (ok && femu_fs_config_definition(search, n, &count, &destination)) {
      defs[destination] = d;
    } else {
      fsa_def_free(&d);
    }
  }
  femu_fs_field_override_t *overrides = NULL;
  size_t override_count = 0U;
  femu_fs_ttl_catalog_t policies = {0};
  if (ok) {
    ok = fsa_cfg_overrides(&root, path, svc->profile.kind == FEMU_PROFILE_STRICT, &arena, &overrides, &override_count, &policies, err,
                           err_cap);
  }
  femu_arena_destroy(&arena);
  if (!ok) {
    fsa_ttl_clear(&policies);
    for (size_t i = 0U; i < count; i++) fsa_def_free(&defs[i]);
    free(defs);
    return false;
  }
  fsa_configured_t *slot = NULL;
  for (size_t i = 0U; i < a->configured_count; i++) {
    if (fsa_eq(a->configured[i].database, database)) slot = &a->configured[i];
  }
  size_t destination;
  size_t next_count = a->configured_count;
  uint32_t action = femu_fs_config_slot(slot != NULL, &next_count, &destination);
  if (action != 1U) {
    if (!action || !fsa_grow((void **)&a->configured, &a->configured_capacity, destination, sizeof(*a->configured),
                             FSA_MAX_CONFIGURED_FILES)) {
      for (size_t i = 0U; i < count; i++) fsa_def_free(&defs[i]);
      free(defs);
      fsa_overrides_free(overrides, override_count);
      fsa_ttl_clear(&policies);
      if (action) return fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
      return fsa_cfg_fail(err, err_cap, "%s: more index files than femu_cli holds", path);
    }
    a->configured_count = next_count;
    slot = &a->configured[destination];
    memset(slot, 0, sizeof(*slot));
    (void)femu_svc_copy_text((uint8_t *)slot->database, FSA_ID_MAX, database.ptr, database.len);
  } else {
    for (size_t i = 0U; i < slot->count; i++) fsa_def_free(&slot->defs[i]);
    free(slot->defs);
    fsa_overrides_free(slot->overrides, slot->override_count);
  }
  fsa_ttl_clear(&slot->shared_ttl);
  slot->shared_ttl = policies;
  slot->defs = defs;
  slot->count = count;
  slot->overrides = overrides;
  slot->override_count = override_count;
  if (search_count) *search_count = n - count;
  return true;
}

size_t femu_fs_admin_configured_indexes(const femu_services_t *svc, femu_slice_t database, const femu_fs_index_def_t **out) {
  const fsa_configured_t *cfg = fsa_configured_of(svc->fs_admin, database);
  *out = cfg != NULL ? cfg->defs : NULL;
  return cfg != NULL ? cfg->count : 0U;
}

_Static_assert(FEMU_FS_ADMIN_DB_UNKNOWN == 0 && FEMU_FS_ADMIN_DB_LIVE == 1 && FEMU_FS_ADMIN_DB_DELETED == 2 &&
                   FEMU_FS_ADMIN_DB_DATASTORE == 3 && FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS == 4 &&
                   FEMU_FS_ADMIN_DB_REALTIME_DISABLED == 5, "database states");

bool femu_fs_admin_optimistic(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  const fsa_db_t *d = svc->fs_admin ? fsa_live(svc->fs_admin, project, database) : NULL;
  if (d) return d->concurrency != FSA_PESSIMISTIC;
  return svc->profile.firestore_enterprise && femu_slice_eq(database, femu_slice_from_cstr("(default)"));
}

femu_fs_admin_db_state_t femu_fs_admin_database_state(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return FEMU_FS_ADMIN_DB_UNKNOWN;
  const fsa_db_t *d = fsa_live(a, project, database);
  bool live = d != NULL;
  return (femu_fs_admin_db_state_t)femu_fs_database_state(live, live && d->type == FSA_DATASTORE, live && d->native_data_access,
                                                          !live && fsa_was_deleted(a, project, database),
                                                          live && d->realtime_updates_mode == FSA_REALTIME_DISABLED);
}

/* --- The data port's extra HTTP/1 route (`femu_server.h` "Extra Routes") --- */

bool femu_fs_admin_data_route(femu_server_t *srv,
                              const femu_http1_req_t *req,
                              bool control_token_ok,
                              femu_i128_t now,
                              femu_server_route_reply_t *reply) {
  (void)control_token_ok;
  femu_slice_t auth = femu_slice_from_bytes(NULL, 0U);
  (void)femu_http1_get_header(req, "authorization", &auth);
  uint16_t status = 500U;
  femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
  bool mutated = false;
  if (!femu_fs_admin_http1(&srv->services, req->method, req->path_raw, req->query_raw, req->body, auth, now,
                           &srv->scratch_arena, &status, &body, &mutated)) {
    return false;
  }
  reply->status = status;
  reply->reason = fsa_reason(status);
  /* The reference answers an unknown method on an Admin path with its plain-text 404 (`not_found_text`). */
  bool text = femu_fs_admin_text_reply(status, body.len, status == 404U && body.len ? body.ptr[0] : 0U);
  reply->content_type = text ? "text/plain; charset=utf-8" : "application/json";
  reply->body = body;
  reply->notify_listeners = mutated;
  return true;
}

/* --- The planner's catalog (`local.rs` `planning_indexes`, `IndexRegistry::overlay` / `building` / `deleted`) --- */

bool femu_fs_admin_planning_set(const femu_services_t *svc,
                                femu_slice_t project,
                                femu_slice_t database,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                femu_fs_index_set_t *out) {
  memset(out, 0, sizeof(*out));
  femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return true;
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  size_t cap = femu_fs_admin_view_capacity(cfg ? cfg->count : 0U, a->index_count, SIZE_MAX / sizeof(const femu_fs_index_def_t *));
  if (!cap) return false;
  const femu_fs_index_def_t **comp = (const femu_fs_index_def_t **)femu_arena_alloc(arena, cap * sizeof(*comp));
  if (comp == NULL) return false;
  size_t n = 0U;
  bool dropped = fsa_listed(a->dropped, a->dropped_count, project, database, NULL);
  if (cfg != NULL && !dropped) {
    for (size_t i = 0U; i < cfg->count; i++) {
      char id[16];
      fsa_configured_id(&cfg->defs[i], id);
      bool withdrawn = fsa_listed(a->withdrawn, a->withdrawn_count, project, database, id);
      if (femu_fs_admin_configured_index(withdrawn, true, false)) comp[n++] = &cfg->defs[i];
    }
  }
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (!femu_fs_admin_runtime_index(ix->deleted, fsa_eq(ix->project, project), fsa_eq(ix->database, database)) ||
        !femu_fs_catalog_ready(ix->start_time, ix->started_mono_ns, now, fsa_mono_ns(), false)) continue;
    bool present = false;
    for (size_t i = 0U; i < n && !present; i++) present = fsa_def_eq(comp[i], &ix->def);
    if (!present) comp[n++] = &ix->def;
  }
  out->composites = comp;
  out->composite_count = n;
  return fsa_overlay(a, project, database, now, false, arena, out);
}

bool femu_fs_admin_building_index(const femu_services_t *svc,
                                  femu_slice_t project,
                                  femu_slice_t database,
                                  const femu_fs_index_def_t *requirement,
                                  size_t prefix,
                                  femu_i128_t now,
                                  char id[16]) {
  const femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return false;
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (!femu_fs_admin_runtime_index(ix->deleted, fsa_eq(ix->project, project), fsa_eq(ix->database, database)) ||
        femu_fs_catalog_ready(ix->start_time, ix->started_mono_ns, now, fsa_mono_ns(), false)) continue;
    if (femu_fs_index_answers(&ix->def, requirement, prefix)) {
      memcpy(id, ix->id, 16U);
      return true;
    }
  }
  return false;
}

bool femu_fs_admin_deleted_index(const femu_services_t *svc,
                                 femu_slice_t project,
                                 femu_slice_t database,
                                 const femu_fs_index_def_t *requirement,
                                 size_t prefix,
                                 char id[16]) {
  const femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return false;
  uint64_t best = 0U;
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (!femu_fs_admin_latest_index(ix->deleted, fsa_eq(ix->project, project), fsa_eq(ix->database, database),
                                    ix->deleted_seq, best)) continue;
    if (femu_fs_index_answers(&ix->def, requirement, prefix)) {
      best = ix->deleted_seq;
      memcpy(id, ix->id, 16U);
    }
  }
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  for (size_t w = 0U; cfg != NULL && w < a->withdrawn_count; w++) {
    const fsa_withdrawn_t *wd = &a->withdrawn[w];
    if (!femu_fs_admin_latest_index(true, fsa_eq(wd->project, project), fsa_eq(wd->database, database), wd->seq, best)) continue;
    for (size_t i = 0U; i < cfg->count; i++) {
      char cid[16];
      fsa_configured_id(&cfg->defs[i], cid);
      if (strcmp(cid, wd->id) == 0 && femu_fs_index_answers(&cfg->defs[i], requirement, prefix)) {
        best = wd->seq;
        memcpy(id, wd->id, 16U);
      }
    }
  }
  return best > 0U;
}
