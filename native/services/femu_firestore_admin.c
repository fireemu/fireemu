#include "femu_firestore_admin.h"
#include "femu_google_json.h"
#include "femu_fs_bulk_delete.h"
#include "femu_fs_managed_export.h"
#include "femu_fs_managed_export_codec.h"
#include "femu_fs_index.h"
#include "femu_fs_json_syntax.h"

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
#define FSA_INDEX_BUILD_NANOS 1500000000LL
#define FSA_OPERATIONS_PER_DATABASE 128U
/* Local bounds the reference does not have: what one daemon keeps. */
#define FSA_MAX_DATABASES 1024U
#define FSA_MAX_DELETED 4096U
#define FSA_MAX_INDEXES 8192U
#define FSA_MAX_CONFIGURED_FILES 17U

typedef enum { FSA_NATIVE = 0, FSA_DATASTORE = 1 } fsa_type_t;
typedef enum { FSA_STANDARD = 0, FSA_ENTERPRISE = 1 } fsa_edition_t;
typedef enum { FSA_PESSIMISTIC = 0, FSA_OPTIMISTIC = 1, FSA_OPTIMISTIC_EG = 2 } fsa_concurrency_t;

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
  bool native_data_access;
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
  fsa_configured_t configured[FSA_MAX_CONFIGURED_FILES];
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
  size_t next = *cap == 0U ? 8U : *cap * 2U;
  if (next > max) next = max;
  void *p = realloc(*items, next * size);
  if (p == NULL) return false;
  *items = p;
  *cap = next;
  return true;
}

static bool fsa_copy_id(char out[FSA_ID_MAX], femu_slice_t s) {
  if (s.len >= FSA_ID_MAX) return false;
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return true;
}

static bool fsa_eq(const char *a, femu_slice_t b) {
  size_t n = strlen(a);
  return n == b.len && (n == 0U || memcmp(a, b.ptr, n) == 0);
}

static femu_i128_t fsa_from_native(__int128 v) {
  unsigned __int128 u;
  memcpy(&u, &v, sizeof(u));
  femu_i128_t r;
  r.hi = (int64_t)(uint64_t)(u >> 64);
  r.lo = (uint64_t)u;
  return r;
}

static femu_i128_t fsa_add_ns(femu_i128_t t, int64_t ns) {
  return fsa_from_native(femu_i128_to_native(t) + (__int128)ns);
}

static uint64_t fsa_mono_ns(void) {
  struct timespec ts;
  (void)clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void fsa_def_free(femu_fs_index_def_t *d) {
  for (size_t i = 0U; i < d->field_count; i++) free(d->fields[i].path);
  free(d->fields);
  free(d->collection_group);
  memset(d, 0, sizeof(*d));
}

static bool fsa_def_eq(const femu_fs_index_def_t *a, const femu_fs_index_def_t *b) {
  if (strcmp(a->collection_group, b->collection_group) != 0 || a->collection_group_scope != b->collection_group_scope ||
      a->field_count != b->field_count) {
    return false;
  }
  for (size_t i = 0U; i < a->field_count; i++) {
    if (a->fields[i].mode != b->fields[i].mode || a->fields[i].dimension != b->fields[i].dimension ||
        strcmp(a->fields[i].path, b->fields[i].path) != 0) {
      return false;
    }
  }
  return true;
}

bool femu_fs_database_id_creatable(femu_slice_t id) {
  if (femu_slice_eq(id, femu_slice_from_cstr("(default)"))) return true;
  if (id.len < 4U || id.len > 63U) return false;
  if (!(id.ptr[0] >= 'a' && id.ptr[0] <= 'z') || id.ptr[id.len - 1U] == '-') return false;
  for (size_t i = 0U; i < id.len; i++) {
    uint8_t ch = id.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
  }
  return true;
}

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
  if (*cursor < live) {
    *database = femu_slice_from_cstr(admin->dbs[(*cursor)++].database);
    return true;
  }
  while (*cursor - live < svc->fs_declared_db_count) {
    size_t idx = (*cursor)++ - live;
    femu_slice_t declared = femu_slice_from_bytes((const uint8_t *)svc->fs_declared_db[idx],
                                                  svc->fs_declared_db_len[idx]);
    if (admin && fsa_was_deleted(admin, svc->project_id, declared)) continue;
    *database = declared;
    return true;
  }
  return false;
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

void femu_fs_admin_reset(femu_fs_admin_t *a) {
  if (a == NULL) return;
  for (size_t i = 0U; i < a->op_count; i++) fsa_op_free(&a->ops[i]);
  for (size_t i = 0U; i < a->index_count; i++) fsa_def_free(&a->indexes[i].def);
  while (a->fields) {
    fsa_override_t *p = a->fields;
    a->fields = p->next;
    fsa_override_free(p);
  }
  while (a->ttl) fsa_ttl_drop(&a->ttl);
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
  femu_fs_admin_reset(a);
  for (size_t i = 0U; i < a->configured_count; i++) {
    for (size_t k = 0U; k < a->configured[i].count; k++) fsa_def_free(&a->configured[i].defs[k]);
    free(a->configured[i].defs);
    fsa_ttl_clear(&a->configured[i].shared_ttl);
    fsa_overrides_free(a->configured[i].overrides, a->configured[i].override_count);
  }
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

/* The catalog's creation instant: the first instant it saw (reference `with_created_at`: the daemon's start). */
static void fsa_start(femu_fs_admin_t *a, femu_i128_t now) {
  if (!a->started) {
    a->started = true;
    a->created_at = now;
  }
}

/* `next_uid` (`catalog.rs`): a version-4 UUID drawn from a SplitMix64 sequence. */
static uint64_t fsa_splitmix(uint64_t *seed) {
  *seed += 0x9e3779b97f4a7c15ULL;
  uint64_t z = *seed;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static void fsa_next_uid(femu_fs_admin_t *a, char out[FSA_UID_LEN + 1U]) {
  uint64_t high = fsa_splitmix(&a->uid_seed);
  uint64_t low = fsa_splitmix(&a->uid_seed);
  high = (high & 0xffffffffffff0fffULL) | 0x0000000000004000ULL;
  low = (low & 0x3fffffffffffffffULL) | 0x8000000000000000ULL;
  (void)snprintf(out, FSA_UID_LEN + 1U, "%08llx-%04llx-%04llx-%04llx-%012llx", (unsigned long long)(high >> 32),
                 (unsigned long long)((high >> 16) & 0xffffU), (unsigned long long)(high & 0xffffU),
                 (unsigned long long)(low >> 48), (unsigned long long)(low & 0xffffffffffffULL));
}

/* `encode_index_id` (`indexes.rs`): a varint-framed id, URL-safe base64 without padding (12 characters). */
static void fsa_encode_index_id(uint64_t seed, char out[16]) {
  uint64_t z = seed;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  z ^= z >> 31;
  uint64_t value = (z & 0x00ffffffffffffffULL) | (1ULL << 49);
  value &= (1ULL << 56) - 1ULL;
  uint8_t bytes[12];
  size_t n = 0U;
  bytes[n++] = 0x08U;
  for (;;) {
    uint8_t byte = (uint8_t)(value & 0x7fU);
    value >>= 7;
    if (value == 0U) {
      bytes[n++] = byte;
      break;
    }
    bytes[n++] = (uint8_t)(byte | 0x80U);
  }
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t o = 0U;
  for (size_t i = 0U; i < n; i += 3U) {
    uint32_t chunk = (uint32_t)bytes[i] << 16;
    if (i + 1U < n) chunk |= (uint32_t)bytes[i + 1U] << 8;
    if (i + 2U < n) chunk |= bytes[i + 2U];
    out[o++] = k_b64[(chunk >> 18) & 63U];
    out[o++] = k_b64[(chunk >> 12) & 63U];
    if (i + 1U < n) out[o++] = k_b64[(chunk >> 6) & 63U];
    if (i + 2U < n) out[o++] = k_b64[chunk & 63U];
  }
  out[o] = '\0';
}

/* `is_index_id`: URL-safe base64 of `0x08` and a terminated varint. */
static bool fsa_is_index_id(femu_slice_t id) {
  if (id.len == 0U) return false;
  uint8_t first = 0U, last = 0U;
  size_t n = 0U;
  uint32_t acc = 0U;
  unsigned bits = 0U;
  for (size_t i = 0U; i < id.len; i++) {
    uint8_t ch = id.ptr[i];
    int v;
    if (ch >= 'A' && ch <= 'Z') {
      v = ch - 'A';
    } else if (ch >= 'a' && ch <= 'z') {
      v = ch - 'a' + 26;
    } else if (ch >= '0' && ch <= '9') {
      v = ch - '0' + 52;
    } else if (ch == '-') {
      v = 62;
    } else if (ch == '_') {
      v = 63;
    } else {
      return false;
    }
    acc = (acc << 6) | (uint32_t)v;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      last = (uint8_t)(acc >> bits);
      if (n == 0U) first = last;
      n++;
      acc &= (1U << bits) - 1U;
    }
  }
  if (id.len % 4U == 1U) return false;
  return n >= 2U && first == 0x08U && (last & 0x80U) == 0U;
}

/* `opaque_id` (`operations.rs`): URL-safe base64 of SHA-256 digests of the seed and a counter, cut to `length`. */
static void fsa_opaque_id(const char *seed, size_t length, char *out) {
  static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t o = 0U;
  for (uint32_t counter = 0U; o < length; counter++) {
    femu_sha256_ctx_t ctx;
    femu_sha256_init(&ctx);
    static const char k_tag[] = "fireemu:admin-operation:";
    femu_sha256_update(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1U);
    femu_sha256_update(&ctx, (const uint8_t *)seed, strlen(seed));
    uint8_t be[4] = {(uint8_t)(counter >> 24), (uint8_t)(counter >> 16), (uint8_t)(counter >> 8), (uint8_t)counter};
    femu_sha256_update(&ctx, be, 4U);
    uint8_t d[FEMU_SHA256_DIGEST_BYTES];
    femu_sha256_final(&ctx, d);
    /* 32 bytes: ten full groups and two trailing bytes (three characters, padding trimmed). */
    for (size_t i = 0U; i < 32U && o < length; i += 3U) {
      uint32_t chunk = (uint32_t)d[i] << 16;
      if (i + 1U < 32U) chunk |= (uint32_t)d[i + 1U] << 8;
      if (i + 2U < 32U) chunk |= d[i + 2U];
      size_t chars = i + 2U < 32U ? 4U : 3U;
      for (size_t k = 0U; k < chars && o < length; k++) out[o++] = k_b64[(chunk >> (18U - 6U * k)) & 63U];
    }
  }
  out[o] = '\0';
}

/* --- Locations (`locations.json`: the regions and multi-regions Firestore offers) --- */

static const char *const k_locations[] = {
    "africa-south1", "asia-east1", "asia-east2", "asia-northeast1", "asia-northeast2", "asia-northeast3",
    "asia-south1", "asia-south2", "asia-southeast1", "asia-southeast2", "australia-southeast1",
    "australia-southeast2", "eur3", "europe-central2", "europe-north1", "europe-north2", "europe-southwest1",
    "europe-west1", "europe-west10", "europe-west12", "europe-west2", "europe-west3", "europe-west4",
    "europe-west6", "europe-west8", "europe-west9", "me-central1", "me-central2", "me-west1", "nam5", "nam7",
    "northamerica-northeast1", "northamerica-northeast2", "northamerica-south1", "southamerica-east1",
    "southamerica-west1", "us-central1", "us-east1", "us-east4", "us-east5", "us-south1", "us-west1", "us-west2",
    "us-west3", "us-west4"};

static bool fsa_location_exists(femu_slice_t location) {
  for (size_t i = 0U; i < sizeof(k_locations) / sizeof(k_locations[0]); i++) {
    if (fsa_eq(k_locations[i], location)) return true;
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
  static const struct {
    const char *name;
    uint16_t http;
  } k_codes[] = {{"INVALID_ARGUMENT", 400U}, {"FAILED_PRECONDITION", 400U}, {"PERMISSION_DENIED", 403U},
                 {"NOT_FOUND", 404U},        {"ALREADY_EXISTS", 409U},      {"ABORTED", 409U},
                 {"RESOURCE_EXHAUSTED", 429U}, {"INTERNAL", 500U},          {"UNIMPLEMENTED", 501U}};
  for (size_t i = 0U; i < sizeof(k_codes) / sizeof(k_codes[0]); i++) {
    if (strcmp(k_codes[i].name, code) == 0) return k_codes[i].http;
  }
  return 500U;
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
  femu_sbuf_init(&m, r->arena, strlen(before) + value.len + strlen(after) + 1U);
  (void)femu_sbuf_puts(&m, before);
  if (value.len > 0U) (void)femu_sbuf_put(&m, value.ptr, value.len);
  (void)femu_sbuf_puts(&m, after);
  (void)femu_sbuf_put_byte(&m, '\0');
  femu_slice_t text;
  if (!femu_sbuf_finish_arena(&m, &text)) return fsa_error(r, "INTERNAL", "Out of memory");
  return fsa_error(r, code, (const char *)text.ptr);
}

/* `str::trim` for the ASCII whitespace a query parameter can carry. */
static femu_slice_t fsa_trim(femu_slice_t s) {
  size_t a = 0U, z = s.len;
  while (a < z && strchr(" \t\n\v\f\r", s.ptr[a]) != NULL && s.ptr[a] != '\0') a++;
  while (z > a && strchr(" \t\n\v\f\r", s.ptr[z - 1U]) != NULL && s.ptr[z - 1U] != '\0') z--;
  return femu_slice_from_bytes(s.ptr + a, z - a);
}

static bool fsa_errorf(fsa_reply_t *r, const char *code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static bool fsa_errorf(fsa_reply_t *r, const char *code, const char *fmt, ...) {
  char text[2048];
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(text, sizeof(text), fmt, ap);
  va_end(ap);
  return fsa_error(r, code, text);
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

static bool fsa_ok(fsa_reply_t *r, femu_slice_t json) {
  *r->status = 200U;
  *r->body = json;
  return true;
}

static bool fsa_ok_cstr(fsa_reply_t *r, const char *json) {
  return fsa_ok(r, femu_svc_arena_dup(r->arena, femu_slice_from_cstr(json)));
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
  if (femu_json_write(v, arena, &text) != FEMU_JSON_OK || text.len >= cap) return false;
  memcpy(out, text.ptr, text.len);
  out[text.len] = '\0';
  return true;
}

/* --- Databases --- */

static const char *fsa_type_name(fsa_type_t t) { return t == FSA_DATASTORE ? "DATASTORE_MODE" : "FIRESTORE_NATIVE"; }
static const char *fsa_edition_name(fsa_edition_t e) { return e == FSA_ENTERPRISE ? "ENTERPRISE" : "STANDARD"; }
static const char *fsa_concurrency_name(fsa_concurrency_t c) {
  return c == FSA_OPTIMISTIC ? "OPTIMISTIC" : c == FSA_OPTIMISTIC_EG ? "OPTIMISTIC_WITH_ENTITY_GROUPS" : "PESSIMISTIC";
}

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
  femu_i128_t earliest = d->delete_time;
  if (!deleted) {
    femu_i128_t window = fsa_add_ns(now, -(int64_t)FSA_VERSION_RETENTION_SECONDS * 1000000000LL);
    earliest = femu_i128_cmp(d->create_time, window) > 0 ? d->create_time : window;
  }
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
  bool native = d->type == FSA_NATIVE && d->edition == FSA_STANDARD;
  (void)femu_sbuf_puts(&r, native ? ",\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\""
                                  : ",\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_DISABLED\"");
  if (d->edition == FSA_ENTERPRISE) {
    (void)femu_sbuf_puts(&r, d->native_data_access ? ",\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\","
                                                     "\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\""
                                                   : ",\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\","
                                                     "\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\"");
  }
  (void)femu_sbuf_puts(&r, ",\"enhancedTextSearchQueryMode\":\"ENHANCED_QUERY_MODE_ENABLED\"");
  femu_slice_t resource;
  if (!femu_sbuf_finish_arena(&r, &resource)) return false;
  femu_sha256_ctx_t ctx;
  femu_sha256_init(&ctx);
  static const char k_tag[] = "fireemu:database-etag:";
  femu_sha256_update(&ctx, (const uint8_t *)k_tag, sizeof(k_tag) - 1U);
  femu_sha256_update(&ctx, resource.ptr, resource.len);
  uint8_t be[16];
  __int128 nn = femu_i128_to_native(now);
  for (size_t i = 0U; i < 16U; i++) be[i] = (uint8_t)((unsigned __int128)nn >> (8U * (15U - i)));
  femu_sha256_update(&ctx, be, sizeof(be));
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

/* Whether `db` exists without a create (reference `rest.rs` `unprompted_databases`): `(default)` or declared. */
static bool fsa_unprompted(const femu_services_t *svc, femu_slice_t db) {
  if (femu_slice_eq(db, femu_slice_from_cstr("(default)"))) return true;
  for (size_t i = 0U; i < svc->fs_declared_db_count; i++) {
    if (femu_slice_eq(femu_slice_from_bytes((const uint8_t *)svc->fs_declared_db[i], svc->fs_declared_db_len[i]), db)) {
      return true;
    }
  }
  return false;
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

/* `AdminCatalog::get`: a record, made on first sight for a database that exists without a create and was never
 * deleted. NULL: none (or out of room). */
static fsa_db_t *fsa_get(femu_services_t *svc, femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  fsa_db_t *d = fsa_live(a, project, database);
  if (d != NULL) return d;
  if (!fsa_unprompted(svc, database) || fsa_was_deleted(a, project, database)) return NULL;
  fsa_db_t rec;
  memset(&rec, 0, sizeof(rec));
  if (!fsa_copy_id(rec.project, project) || !fsa_copy_id(rec.database, database)) return NULL;
  fsa_next_uid(a, rec.uid);
  rec.create_time = a->created_at;
  rec.update_time = a->created_at;
  memcpy(rec.location, "us-central1", sizeof("us-central1"));
  rec.native_data_access = true;
  rec.free_tier = femu_slice_eq(database, femu_slice_from_cstr("(default)"));
  return fsa_insert_db(a, &rec);
}

/* --- Operations --- */

static fsa_op_t *fsa_push_op(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  /* At most 128 per database: the oldest goes first. */
  size_t held = 0U, oldest = SIZE_MAX;
  for (size_t i = 0U; i < a->op_count; i++) {
    if (!a->ops[i].deleted && fsa_eq(a->ops[i].project, project) && fsa_eq(a->ops[i].database, database)) {
      held++;
      if (oldest == SIZE_MAX) oldest = i;
    }
  }
  if (held >= FSA_OPERATIONS_PER_DATABASE && oldest != SIZE_MAX) {
    fsa_op_free(&a->ops[oldest]);
    memmove(&a->ops[oldest], &a->ops[oldest + 1U], (a->op_count - oldest - 1U) * sizeof(fsa_op_t));
    a->op_count--;
  }
  if (!fsa_grow((void **)&a->ops, &a->op_cap, a->op_count, sizeof(fsa_op_t), 1U << 20)) return NULL;
  fsa_op_t *op = &a->ops[a->op_count++];
  memset(op, 0, sizeof(*op));
  (void)fsa_copy_id(op->project, project);
  (void)fsa_copy_id(op->database, database);
  return op;
}

static fsa_op_t *fsa_find_op(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, femu_slice_t id,
                             bool include_deleted) {
  for (size_t i = 0U; i < a->op_count; i++) {
    fsa_op_t *op = &a->ops[i];
    if (op->deleted && !include_deleted) continue;
    if (fsa_eq(op->project, project) && fsa_eq(op->database, database) &&
        (fsa_eq(op->id, id) || (op->alias[0] != '\0' && fsa_eq(op->alias, id)))) {
      return op;
    }
  }
  return NULL;
}

static char *fsa_strdup_slice(femu_slice_t s) {
  char *p = (char *)malloc(s.len + 1U);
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
  fsa_opaque_id(seed, kind == FSA_OP_CREATE_DB ? 62U : 24U, op->id);
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, response.len + 512U);
  char prefix[200];
  (void)snprintf(prefix, sizeof(prefix), "projects/%.*s/databases/%.*s/operations/", (int)project.len,
                 (const char *)project.ptr, (int)database.len, (const char *)database.ptr);
  char meta[160];
  (void)snprintf(meta, sizeof(meta), "{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.%s\"}", metadata_type);
  if (kind == FSA_OP_DELETE_DB) {
    char tail[32], long_seed[300];
    (void)snprintf(long_seed, sizeof(long_seed), "%s/long", seed);
    fsa_opaque_id(long_seed, 18U, tail);
    memcpy(op->alias, op->id, 24U); /* Delete IDs have 24 characters. */
    memcpy(op->alias + 24U, tail, 19U);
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
  if (copy.ptr == NULL) {
    k->oom = true;
    return false;
  }
  k->keys[k->count++] = copy;
  return k->count < 64U;
}

static void fsa_db_prefix(femu_slice_t project, femu_slice_t database, char *lo, char *hi, size_t cap, size_t *len) {
  int n = snprintf(lo, cap, "projects/%.*s/databases/%.*s/documents/", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr);
  *len = n > 0 && (size_t)n < cap ? (size_t)n : 0U;
  memcpy(hi, lo, *len + 1U);
  if (*len > 0U) hi[*len - 1U] = '0'; /* '/' + 1 */
}

/* The first document key of a database (`managed.rs` `first_document_key`: `/c/d[/c2/d2...]`), or empty. */
static bool fsa_first_document(femu_services_t *svc, femu_slice_t project, femu_slice_t database, femu_arena_t *arena,
                               femu_slice_t *out) {
  char lo[200], hi[200];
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
    *out = femu_slice_from_bytes(k.ptr + n - 1U, k.len - n + 1U);
  }
  return true;
}

/* Removes every document of the database (`LocalBackend::delete_database`), staged on a fork so a failure leaves the
 * store as it was (the server's `clear_scoped_documents`). */
static bool fsa_drop_documents(femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  char lo[200], hi[200];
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
    if (keys.count == 0U) break;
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

static const char *fsa_mode_json(const femu_fs_index_field_t *f, char *buf, size_t cap) {
  switch (f->mode) {
    case FEMU_FS_INDEX_DESCENDING:
      return "\"order\":\"DESCENDING\"";
    case FEMU_FS_INDEX_CONTAINS:
      return "\"arrayConfig\":\"CONTAINS\"";
    case FEMU_FS_INDEX_VECTOR:
      (void)snprintf(buf, cap, "\"vectorConfig\":{\"dimension\":%u,\"flat\":{}}", (unsigned)f->dimension);
      return buf;
    case FEMU_FS_INDEX_ASCENDING:
      break;
  }
  return "\"order\":\"ASCENDING\"";
}

static void fsa_put_field(femu_sbuf_t *b, const char *path, const femu_fs_index_field_t *f) {
  char buf[96];
  (void)femu_sbuf_puts(b, "{\"fieldPath\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(path));
  (void)femu_sbuf_put_byte(b, ',');
  (void)femu_sbuf_puts(b, fsa_mode_json(f, buf, sizeof(buf)));
  (void)femu_sbuf_put_byte(b, '}');
}

/* The fields as shown, with the implied `__name__` (`with_implied_name`): before the vector field, else last, in the
 * direction of the last field. */
static void fsa_put_fields(femu_sbuf_t *b, const femu_fs_index_def_t *d) {
  bool names_document = false;
  size_t vector = SIZE_MAX;
  for (size_t i = 0U; i < d->field_count; i++) {
    if (strcmp(d->fields[i].path, "__name__") == 0) names_document = true;
    if (d->fields[i].mode == FEMU_FS_INDEX_VECTOR && vector == SIZE_MAX) vector = i;
  }
  femu_fs_index_field_t implied = {NULL, FEMU_FS_INDEX_ASCENDING, 0U};
  if (vector == SIZE_MAX && d->field_count > 0U && d->fields[d->field_count - 1U].mode == FEMU_FS_INDEX_DESCENDING) {
    implied.mode = FEMU_FS_INDEX_DESCENDING;
  }
  (void)femu_sbuf_put_byte(b, '[');
  bool first = true;
  for (size_t i = 0U; i <= d->field_count; i++) {
    bool put_name = !names_document && ((vector != SIZE_MAX && i == vector) || (vector == SIZE_MAX && i == d->field_count));
    if (put_name) {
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
  (void)femu_sbuf_puts(b, "projects/");
  (void)femu_sbuf_puts(b, project);
  (void)femu_sbuf_puts(b, "/databases/");
  (void)femu_sbuf_puts(b, database);
  (void)femu_sbuf_puts(b, "/collectionGroups/");
  (void)femu_sbuf_puts(b, d->collection_group);
  (void)femu_sbuf_puts(b, "/indexes/");
  (void)femu_sbuf_puts(b, id);
}

static void fsa_put_index(femu_sbuf_t *b, const char *project, const char *database, const femu_fs_index_def_t *d,
                          const char *id, bool ready, bool with_type) {
  (void)femu_sbuf_puts(b, with_type ? "{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Index\",\"name\":\""
                                    : "{\"name\":\"");
  fsa_put_index_name(b, project, database, d, id);
  (void)femu_sbuf_puts(b, d->collection_group_scope ? "\",\"queryScope\":\"COLLECTION_GROUP\",\"fields\":"
                                                    : "\",\"queryScope\":\"COLLECTION\",\"fields\":");
  fsa_put_fields(b, d);
  (void)femu_sbuf_puts(b, ready ? ",\"state\":\"READY\",\"density\":\"SPARSE_ALL\"}"
                                : ",\"state\":\"CREATING\",\"density\":\"SPARSE_ALL\"}");
}

static bool fsa_index_ready(const fsa_index_t *ix, femu_i128_t now) {
  if (fsa_mono_ns() - ix->started_mono_ns >= (uint64_t)FSA_INDEX_BUILD_NANOS) return true;
  return femu_i128_to_native(now) - femu_i128_to_native(ix->start_time) >= (__int128)FSA_INDEX_BUILD_NANOS;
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
    uint8_t m[5] = {(uint8_t)d->fields[i].mode, (uint8_t)(d->fields[i].dimension >> 24), (uint8_t)(d->fields[i].dimension >> 16),
                    (uint8_t)(d->fields[i].dimension >> 8), (uint8_t)d->fields[i].dimension};
    femu_sha256_update(&ctx, m, sizeof(m));
  }
  uint8_t digest[FEMU_SHA256_DIGEST_BYTES];
  femu_sha256_final(&ctx, digest);
  uint64_t word = 0U;
  for (size_t i = 0U; i < 8U; i++) word = (word << 8) | digest[i];
  fsa_encode_index_id(word, out);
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
    if (fsa_eq(items[i].project, project) && fsa_eq(items[i].database, database) &&
        (id == NULL || strcmp(items[i].id, id) == 0)) {
      return true;
    }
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
  if (ix->deleted || !fsa_eq(ix->project, project) || !fsa_eq(ix->database, database)) return NULL;
  return ix;
}

/* The indexes of a database, configured ones first (`IndexRegistry::view`); `count` is set; heap array. */
static fsa_view_t *fsa_view(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database, size_t *count) {
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  size_t cap = (cfg != NULL ? cfg->count : 0U) + a->index_count + 1U;
  fsa_view_t *out = (fsa_view_t *)calloc(cap, sizeof(fsa_view_t));
  *count = 0U;
  if (out == NULL) return NULL;
  if (cfg != NULL && !fsa_listed(a->dropped, a->dropped_count, project, database, NULL)) {
    for (size_t i = 0U; i < cfg->count; i++) {
      char id[16];
      fsa_configured_id(&cfg->defs[i], id);
      if (fsa_listed(a->withdrawn, a->withdrawn_count, project, database, id)) continue;
      bool shadowed = false;
      for (size_t k = 0U; k < a->index_count; k++) {
        const fsa_index_t *ix = fsa_live_index(a, k, project, database);
        if (ix != NULL && fsa_def_eq(&ix->def, &cfg->defs[i])) shadowed = true;
      }
      if (shadowed) continue;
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

/* A collection id production accepts (`CollectionId::try_new`): 1..1500 bytes, no `/`, not `.` or `..`, not
 * `__.*__`. */
static bool fsa_collection_id_ok(femu_slice_t id) {
  if (id.len == 0U || id.len > 1500U) return false;
  if (memchr(id.ptr, '/', id.len) != NULL) return false;
  if ((id.len == 1U && id.ptr[0] == '.') || (id.len == 2U && id.ptr[0] == '.' && id.ptr[1] == '.')) return false;
  if (id.len >= 4U && id.ptr[0] == '_' && id.ptr[1] == '_' && id.ptr[id.len - 2U] == '_' && id.ptr[id.len - 1U] == '_') {
    return false;
  }
  return femu_utf8_validate(id.ptr, id.len);
}

/* The shape checks every profile applies (`check_capacity`), then `check_necessary` when asked. NULL: fine. */
static const char *fsa_shape_refusal(const femu_fs_index_def_t *d, bool necessary) {
  if (d->field_count > FEMU_FS_INDEX_MAX_FIELDS) return "FS-LIMIT-FIELDS-PER-COMPOSITE-INDEX: maximum 100 fields";
  size_t arrays = 0U;
  bool names_document = false, vector = false;
  for (size_t i = 0U; i < d->field_count; i++) {
    if (d->fields[i].mode == FEMU_FS_INDEX_CONTAINS) arrays++;
    if (d->fields[i].mode == FEMU_FS_INDEX_VECTOR) vector = true;
    if (strcmp(d->fields[i].path, "__name__") == 0) names_document = true;
  }
  if (arrays > 1U) return "a composite index may contain only one array field";
  if (necessary && d->field_count < 2U && !names_document && !vector) {
    return "this index is not necessary, configure using single field index controls";
  }
  return NULL;
}

static bool fsa_def_add_field(femu_fs_index_def_t *d, femu_slice_t canonical, femu_fs_index_mode_t mode, uint32_t dim) {
  if (d->field_count > FEMU_FS_INDEX_MAX_FIELDS) return true; /* counted, refused by the shape check */
  femu_fs_index_field_t *f = (femu_fs_index_field_t *)realloc(d->fields, (d->field_count + 1U) * sizeof(*f));
  if (f == NULL) return false;
  d->fields = f;
  f[d->field_count].path = fsa_strdup_slice(canonical);
  f[d->field_count].mode = mode;
  f[d->field_count].dimension = dim;
  if (f[d->field_count].path == NULL) return false;
  d->field_count++;
  return true;
}

static bool fsa_json_truthy(const femu_json_val_t *v) {
  switch (v->kind) {
    case FEMU_JSON_NULL:
      return false;
    case FEMU_JSON_BOOL:
      return v->u.bool_val;
    case FEMU_JSON_INT64:
      return v->u.int64_val != 0;
    case FEMU_JSON_UINT64:
      return v->u.uint64_val != 0U;
    case FEMU_JSON_DOUBLE:
      return v->u.double_val != 0.0;
    case FEMU_JSON_STRING:
      return v->u.str_val.len > 0U;
    case FEMU_JSON_ARRAY:
    case FEMU_JSON_OBJECT:
      break;
  }
  return true;
}

static uint32_t fsa_dimension(const femu_json_val_t *config) {
  const femu_json_val_t *d = config->kind == FEMU_JSON_OBJECT ? femu_json_object_get(config, femu_slice_from_cstr("dimension")) : NULL;
  if (d == NULL) return 0U;
  if (d->kind == FEMU_JSON_INT64 && d->u.int64_val >= 0 && d->u.int64_val <= (int64_t)UINT32_MAX) return (uint32_t)d->u.int64_val;
  if (d->kind == FEMU_JSON_STRING) {
    uint64_t v = 0U;
    if (femu_svc_parse_u64_strict(d->u.str_val, &v) && v <= UINT32_MAX) return (uint32_t)v;
  }
  return 0U;
}

/* `parse_index` (`index_rest.rs`), production's order. On refusal the reply is written and `false` returned. */
static bool fsa_parse_index(femu_slice_t group, const femu_json_val_t *body, femu_arena_t *arena, femu_fs_index_def_t *d,
                            fsa_reply_t *r, bool *refused) {
  memset(d, 0, sizeof(*d));
  *refused = true;
  const femu_json_val_t *scope = body->kind == FEMU_JSON_OBJECT ? femu_json_object_get(body, femu_slice_from_cstr("queryScope")) : NULL;
  if (scope == NULL || scope->kind != FEMU_JSON_STRING ||
      femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("QUERY_SCOPE_UNSPECIFIED"))) {
    if (scope != NULL && scope->kind != FEMU_JSON_STRING && scope->kind != FEMU_JSON_NULL) {
      char v[256];
      if (!fsa_value_text(scope, arena, v, sizeof(v))) v[0] = '\0';
      char msg[400];
      femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_INVALID, "index.query_scope",
                         "type.googleapis.com/google.firestore.admin.v1.Index.QueryScope", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(v));
      return fsa_violation(r, "index.query_scope", msg) && false;
    }
    return fsa_error(r, "INVALID_ARGUMENT", "query_scope must be specified.") && false;
  }
  if (femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("COLLECTION"))) {
    d->collection_group_scope = false;
  } else if (femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("COLLECTION_GROUP"))) {
    d->collection_group_scope = true;
  } else {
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
    const char *names[3];
    size_t n_set = 0U;
    for (size_t k = 0U; k < 3U; k++) {
      const femu_json_val_t *v = f->kind == FEMU_JSON_OBJECT ? femu_json_object_get(f, femu_slice_from_cstr(k_modes[k])) : NULL;
      set[k] = v;
      if (v != NULL && v->kind != FEMU_JSON_NULL) names[n_set++] = k_modes[k];
    }
    if (n_set > 1U) {
      char field[40], msg[200];
      femu_google_indexed(field, sizeof(field), "index.fields", i, false, NULL);
      femu_google_format(msg, sizeof(msg), FEMU_GOOGLE_ONEOF, field, "value_mode", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(names[1]));
      fsa_def_free(d);
      return fsa_violation(r, field, msg) && false;
    }
    const femu_json_val_t *path = f->kind == FEMU_JSON_OBJECT ? femu_json_object_get(f, femu_slice_from_cstr("fieldPath")) : NULL;
    femu_slice_t path_text = path != NULL && path->kind == FEMU_JSON_STRING ? path->u.str_val : femu_slice_from_bytes(NULL, 0U);
    femu_fs_index_mode_t mode;
    uint32_t dim = 0U;
    if (set[0] != NULL && set[0]->kind == FEMU_JSON_STRING && femu_slice_eq(set[0]->u.str_val, femu_slice_from_cstr("ASCENDING"))) {
      mode = FEMU_FS_INDEX_ASCENDING;
    } else if (set[0] != NULL && set[0]->kind == FEMU_JSON_STRING &&
               femu_slice_eq(set[0]->u.str_val, femu_slice_from_cstr("DESCENDING"))) {
      mode = FEMU_FS_INDEX_DESCENDING;
    } else if (set[1] != NULL && set[1]->kind == FEMU_JSON_STRING &&
               femu_slice_eq(set[1]->u.str_val, femu_slice_from_cstr("CONTAINS"))) {
      mode = FEMU_FS_INDEX_CONTAINS;
    } else if (set[2] != NULL && set[2]->kind != FEMU_JSON_NULL) {
      mode = FEMU_FS_INDEX_VECTOR;
      dim = fsa_dimension(set[2]);
    } else {
      fsa_def_free(d);
      return fsa_error(r, "INVALID_ARGUMENT", "index field value_mode must be specified.") && false;
    }
    femu_slice_t canonical;
    if (!femu_services_canonical_field_path(path_text, arena, &canonical)) {
      char msg[600];
      (void)snprintf(msg, sizeof(msg), "Invalid field path: %.*s", (int)(path_text.len > 400U ? 400U : path_text.len),
                     (const char *)path_text.ptr);
      fsa_def_free(d);
      return fsa_error(r, "INVALID_ARGUMENT", msg) && false;
    }
    if (!fsa_def_add_field(d, canonical, mode, dim)) {
      fsa_def_free(d);
      return fsa_error(r, "INTERNAL", "Out of memory") && false;
    }
  }
  if (!fsa_collection_id_ok(group)) {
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
                                    const femu_fs_index_def_t *d, const char *index_id, femu_i128_t start, bool ready) {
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
  (void)femu_sbuf_puts(b, ",\"index\":\"");
  fsa_put_index_name(b, project, database, d, index_id);
  if (!ready) {
    (void)femu_sbuf_puts(b, "\",\"state\":\"INITIALIZING\"}}");
    return;
  }
  (void)femu_sbuf_puts(b, "\",\"state\":\"SUCCESSFUL\",\"progressDocuments\":{}},\"done\":true,\"response\":");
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

static bool fsa_param(const fsa_ctx_t *c, const char *name, femu_slice_t *out) {
  return femu_svc_get_qparam(&c->qp, name, out);
}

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
  if (v->kind == FEMU_JSON_STRING) {
    for (size_t i = 0U; i < count; i++) {
      if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr(values[i].name))) {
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
static const fsa_enum_t k_protection[] = {
    {"DELETE_PROTECTION_STATE_UNSPECIFIED", -1}, {"DELETE_PROTECTION_DISABLED", 0}, {"DELETE_PROTECTION_ENABLED", 1}};

#define FSA_ENUM(c, key, field, type, values, out, refused) \
  fsa_parse_enum((c), (key), (field), (type), (values), sizeof(values) / sizeof((values)[0]), (out), (refused))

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
  return fsa_ok(&c->r, out);
}

static bool fsa_list_databases(fsa_ctx_t *c, femu_slice_t project) {
  femu_slice_t v;
  size_t show_count = 0U;
  bool show_deleted = false;
  for (size_t i = 0U; i < c->qp.count; i++) {
    if (!femu_slice_eq(c->qp.keys[i], femu_slice_from_cstr("showDeleted"))) continue;
    show_count++;
    v = c->qp.vals[i];
    if (femu_slice_eq(v, femu_slice_from_cstr("true"))) {
      show_deleted = true;
    } else if (!femu_slice_eq(v, femu_slice_from_cstr("false"))) {
      show_count = 2U;
    }
  }
  if (show_count > 1U) return fsa_error(&c->r, "INVALID_ARGUMENT", "showDeleted must be true or false");
  if (fsa_param(c, "pageSize", &v) || fsa_param(c, "pageToken", &v)) {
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
    any = fsa_database_json(&b, &c->a->dbs[i], c->now, false, false) || any;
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
  return any ? fsa_ok(&c->r, out) : fsa_ok_cstr(&c->r, "{}");
}

static bool fsa_get_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  if (d != NULL) return fsa_reply_database(c, d);
  if (fsa_was_deleted(c->a, project, database)) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  return fsa_missing_database(c, project, database);
}

static bool fsa_create_database(fsa_ctx_t *c, femu_slice_t project) {
  femu_slice_t database = femu_slice_from_bytes(NULL, 0U);
  (void)fsa_param(c, "databaseId", &database);
  if (!femu_fs_database_id_creatable(database)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", FEMU_FS_DATABASE_ID_RULE);
  }
  int type = -1, edition = -1, concurrency = -1, protection = -1;
  bool refused = false;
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
  const femu_json_val_t *loc = fsa_member(c, "locationId");
  if (loc == NULL || loc->kind != FEMU_JSON_STRING || loc->u.str_val.len == 0U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", "location_id must be specified when creating a database.");
  }
  if (type < 0) return fsa_error(&c->r, "INVALID_ARGUMENT", "database type must be set.");
  if (!fsa_location_exists(loc->u.str_val)) {
    return fsa_error_echo(&c->r, "PERMISSION_DENIED", "Permission denied on 'locations/", loc->u.str_val,
                          "' (or it may not exist).");
  }
  const femu_json_val_t *cmek = fsa_member(c, "cmekConfig");
  if (cmek != NULL && cmek->kind != FEMU_JSON_NULL) {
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
  const femu_json_val_t *tags = fsa_member(c, "tags");
  if (tags != NULL && tags->kind == FEMU_JSON_OBJECT && tags->u.object_val.count > 0U) {
    return fsa_error(&c->r, "INVALID_ARGUMENT",
                     "INVALID_ARGUMENT: field [tags.tagKey] has issue [Invalid tag key specified. Please specify a valid "
                     "tag key in the format <tag namespace>/<tag key name> where the tag namespace is the ID of the "
                     "organization or name of the project that the tag key is defined in or tagKeys/<tag_key_id>. For "
                     "example: \"123/environment\", or \"my-project/env\", or \"tagKeys/123\".]\nfield [tags.tagValue] "
                     "has issue [Invalid tag value specified. Please specify a valid tag value. This must be the name of "
                     "the value created under the specified tag key. For example: \"production\", or \"tagValues/456\".]");
  }
  /* `AdminCatalog::create`. */
  bool unprompted = fsa_unprompted(c->svc, database);
  bool deleted = fsa_was_deleted(c->a, project, database) && fsa_live(c->a, project, database) == NULL;
  if (fsa_live(c->a, project, database) != NULL || (unprompted && !deleted)) {
    return fsa_error(&c->r, "ALREADY_EXISTS", "Database already exists. Please use another database_id");
  }
  __int128 last = 0;
  bool has_last = false;
  for (size_t i = 0U; i < c->a->deleted_count; i++) {
    if (!fsa_eq(c->a->deleted[i].project, project) || !fsa_eq(c->a->deleted[i].database, database)) continue;
    __int128 t = femu_i128_to_native(c->a->deleted[i].delete_time);
    if (!has_last || t > last) last = t;
    has_last = true;
  }
  if (has_last) {
    __int128 left = last + (__int128)c->a->cooldown_seconds * 1000000000 - femu_i128_to_native(c->now);
    if (left > 0) {
      return fsa_errorf(&c->r, "FAILED_PRECONDITION",
                        "Database ID '%.*s' is not available in project '%.*s'. Please retry in %lld seconds.",
                        (int)database.len, (const char *)database.ptr, (int)project.len, (const char *)project.ptr,
                        (long long)(left / 1000000000));
    }
  }
  fsa_db_t rec;
  memset(&rec, 0, sizeof(rec));
  if (!fsa_copy_id(rec.project, project) || !fsa_copy_id(rec.database, database) ||
      loc->u.str_val.len >= sizeof(rec.location)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT", FEMU_FS_DATABASE_ID_RULE);
  }
  memcpy(rec.location, loc->u.str_val.ptr, loc->u.str_val.len);
  fsa_next_uid(c->a, rec.uid);
  rec.create_time = c->now;
  rec.update_time = c->now;
  rec.type = (fsa_type_t)type;
  rec.edition = edition == FSA_ENTERPRISE ? FSA_ENTERPRISE : FSA_STANDARD;
  rec.native_data_access = rec.edition == FSA_STANDARD;
  rec.concurrency = concurrency >= 0 ? (fsa_concurrency_t)concurrency
                                     : (rec.edition == FSA_ENTERPRISE ? FSA_OPTIMISTIC : FSA_PESSIMISTIC);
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
  return fsa_ok(&c->r, op);
}

static bool fsa_patch_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
  (void)fsa_param(c, "updateMask", &raw);
  /* The paths named (all of them when the mask names none). */
  bool any_path = false, want_protection = false, want_concurrency = false, want_type = false;
  for (size_t i = 0U; i <= raw.len && raw.len > 0U;) {
    size_t st = i;
    while (i < raw.len && raw.ptr[i] != ',') i++;
    femu_slice_t p = fsa_trim(femu_slice_from_bytes(raw.ptr + st, i - st));
    if (p.len > 0U) {
      bool protection = fsa_eq("deleteProtectionState", p) || fsa_eq("delete_protection_state", p);
      bool concurrency = fsa_eq("concurrencyMode", p) || fsa_eq("concurrency_mode", p);
      bool type_path = fsa_eq("type", p);
      if (!protection && !concurrency && !type_path) {
        if (fsa_eq("pointInTimeRecoveryEnablement", p) || fsa_eq("point_in_time_recovery_enablement", p)) {
          return fsa_error(&c->r, "UNIMPLEMENTED",
                           "fireemu does not serve backups, backup schedules, restore, clone or point-in-time recovery "
                           "(FS-CONFIG-LIFECYCLE scope decision C1)");
        }
        if (fsa_eq("locationId", p) || fsa_eq("location_id", p)) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "Changing database location is not supported.");
        }
        if (fsa_eq("databaseEdition", p) || fsa_eq("database_edition", p)) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "Changing the edition of a database is not supported.");
        }
        return fsa_error(&c->r, "INVALID_ARGUMENT", "Invalid updateMask for database proto.");
      }
      any_path = true;
      want_protection = want_protection || protection;
      want_concurrency = want_concurrency || concurrency;
      want_type = want_type || type_path;
    }
    i++;
  }
  if (!any_path) want_protection = want_concurrency = want_type = true;
  int concurrency = -1, protection = -1, type = -1;
  bool refused = false;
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
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  if (type >= 0 && want_type && d != NULL) {
    femu_slice_t key;
    if (!fsa_first_document(c->svc, project, database, c->arena, &key)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    if (key.len > 0U) {
      return fsa_error_echo(&c->r, "FAILED_PRECONDITION", "A document with key '", key,
                            "' exists in the database. The database must be empty to make this change. Delete this "
                            "document and try again.");
    }
  }
  if (d == NULL) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  if (want_concurrency && concurrency >= 0) {
    d->concurrency = (fsa_concurrency_t)concurrency;
  }
  if (want_protection && protection >= 0) {
    d->delete_protection = protection == 1;
  }
  if (want_type && type >= 0) d->type = (fsa_type_t)type;
  d->update_time = c->now;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  (void)fsa_database_json(&b, d, c->now, false, true);
  femu_slice_t resource, op;
  if (!femu_sbuf_finish_arena(&b, &resource) ||
      !fsa_record_db_op(c->a, project, database, FSA_OP_UPDATE_DB, "UpdateDatabaseMetadata", resource, c->arena, &op)) {
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  *c->mutated = true;
  return fsa_ok(&c->r, op);
}

static bool fsa_base64_ok(femu_slice_t s) {
  if (s.len == 0U || s.len % 4U != 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' ||
              ch == '=' || ch == '-' || ch == '_';
    if (!ok) return false;
  }
  return true;
}

/* `IndexRegistry::drop_database` and `FieldRegistry::forget`: a database created again starts without them. */
static void fsa_drop_indexes(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  size_t w = 0U;
  for (size_t i = 0U; i < a->index_count; i++) {
    if (fsa_eq(a->indexes[i].project, project) && fsa_eq(a->indexes[i].database, database)) {
      fsa_def_free(&a->indexes[i].def);
      continue;
    }
    a->indexes[w++] = a->indexes[i];
  }
  a->index_count = w;
  w = 0U;
  for (size_t i = 0U; i < a->withdrawn_count; i++) {
    if (fsa_eq(a->withdrawn[i].project, project) && fsa_eq(a->withdrawn[i].database, database)) continue;
    a->withdrawn[w++] = a->withdrawn[i];
  }
  a->withdrawn_count = w;
  if (!fsa_listed(a->dropped, a->dropped_count, project, database, NULL) &&
      fsa_grow((void **)&a->dropped, &a->dropped_cap, a->dropped_count, sizeof(fsa_withdrawn_t), FSA_MAX_DELETED)) {
    fsa_withdrawn_t *d = &a->dropped[a->dropped_count++];
    memset(d, 0, sizeof(*d));
    (void)fsa_copy_id(d->project, project);
    (void)fsa_copy_id(d->database, database);
  }
}

static bool fsa_delete_database(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  femu_slice_t etag;
  fsa_db_t *d = fsa_get(c->svc, c->a, project, database);
  if (fsa_param(c, "etag", &etag)) {
    /* Production answers INTERNAL for an etag it cannot parse and ABORTED for a stale one. */
    if (!fsa_base64_ok(etag)) return fsa_error(&c->r, "INTERNAL", "Internal error encountered.");
    if (d != NULL) return fsa_error(&c->r, "ABORTED", "There are concurrent database changes, please try again.");
  }
  if (d == NULL) return fsa_error(&c->r, "NOT_FOUND", "Requested database was not found.");
  if (d->delete_protection) {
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
  memmove(&c->a->dbs[at], &c->a->dbs[at + 1U], (c->a->db_count - at - 1U) * sizeof(fsa_db_t));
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
  femu_services_forget_database_rules(c->svc, database);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 1024U);
  (void)fsa_database_json(&b, &tomb, c->now, true, true);
  femu_slice_t resource, op;
  if (!femu_sbuf_finish_arena(&b, &resource) ||
      !fsa_record_db_op(c->a, project, database, FSA_OP_DELETE_DB, "DeleteDatabaseMetadata", resource, c->arena, &op)) {
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  *c->mutated = true;
  return fsa_ok(&c->r, op);
}

/* --- Index routes --- */

static bool fsa_indexes(fsa_ctx_t *c, femu_slice_t method, femu_slice_t project, femu_slice_t database, femu_slice_t group,
                        size_t rest_count, femu_slice_t id) {
  if (fsa_get(c->svc, c->a, project, database) == NULL) return fsa_missing_database(c, project, database);
  bool any_group = femu_slice_eq(group, femu_slice_from_cstr("-"));
  if (femu_slice_eq(method, femu_slice_from_cstr("POST")) && rest_count == 0U) {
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
    for (size_t i = 0U; i < n; i++) {
      if (fsa_def_eq(view[i].def, &def)) {
        char msg[64];
        (void)snprintf(msg, sizeof(msg), "index already exists with index ID = %s", view[i].id);
        free(view);
        fsa_def_free(&def);
        return fsa_error(&c->r, "ALREADY_EXISTS", msg);
      }
    }
    free(view);
    if (n >= FEMU_FS_MAX_COMPOSITE_INDEXES) {
      fsa_def_free(&def);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "Maximum number of composite indexes for a database: 200");
    }
    if (!fsa_grow((void **)&c->a->indexes, &c->a->index_cap, c->a->index_count, sizeof(fsa_index_t), FSA_MAX_INDEXES)) {
      fsa_def_free(&def);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "Maximum number of composite indexes for a database: 200");
    }
    fsa_index_t *ix = &c->a->indexes[c->a->index_count];
    memset(ix, 0, sizeof(*ix));
    (void)fsa_copy_id(ix->project, project);
    (void)fsa_copy_id(ix->database, database);
    char seed[200];
    (void)snprintf(seed, sizeof(seed), "%.*s/%.*s/reserved/%llu", (int)project.len, (const char *)project.ptr,
                   (int)database.len, (const char *)database.ptr, (unsigned long long)c->a->op_ordinal++);
    fsa_opaque_id(seed, 88U, ix->operation);
    c->a->index_seed += 0x9e3779b97f4a7c15ULL;
    fsa_encode_index_id(c->a->index_seed, ix->id);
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
    fsa_put_index_operation(&b, ix->project, ix->database, ix->operation, &ix->def, ix->id, ix->start_time, false);
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    op->initial = fsa_strdup_slice(out);
    *c->mutated = true;
    return fsa_ok(&c->r, out);
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("GET")) && rest_count == 0U) {
    size_t n = 0U;
    fsa_view_t *view = fsa_view(c->a, project, database, &n);
    if (view == NULL) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 1024U);
    (void)femu_sbuf_puts(&b, "{\"indexes\":[");
    bool any = false;
    char project_c[FSA_ID_MAX], database_c[FSA_ID_MAX];
    (void)fsa_copy_id(project_c, project);
    (void)fsa_copy_id(database_c, database);
    for (size_t i = 0U; i < n; i++) {
      if (!any_group && !fsa_eq(view[i].def->collection_group, group)) continue;
      if (any) (void)femu_sbuf_put_byte(&b, ',');
      bool ready = view[i].runtime == NULL || fsa_index_ready(view[i].runtime, c->now);
      fsa_put_index(&b, project_c, database_c, view[i].def, view[i].id, ready, false);
      any = true;
    }
    free(view);
    (void)femu_sbuf_puts(&b, "]}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return any ? fsa_ok(&c->r, out) : fsa_ok_cstr(&c->r, "{}");
  }
  if (rest_count == 1U && femu_slice_eq(method, femu_slice_from_cstr("GET"))) {
    if (!fsa_is_index_id(id)) {
      return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Invalid index resource id \"", id, "\".");
    }
    size_t n = 0U;
    fsa_view_t *view = fsa_view(c->a, project, database, &n);
    if (view == NULL) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    for (size_t i = 0U; i < n; i++) {
      if (!fsa_eq(view[i].id, id)) continue;
      if (!any_group && !fsa_eq(view[i].def->collection_group, group)) break;
      char project_c[FSA_ID_MAX], database_c[FSA_ID_MAX];
      (void)fsa_copy_id(project_c, project);
      (void)fsa_copy_id(database_c, database);
      femu_sbuf_t b;
      femu_sbuf_init(&b, c->arena, 512U);
      bool ready = view[i].runtime == NULL || fsa_index_ready(view[i].runtime, c->now);
      fsa_put_index(&b, project_c, database_c, view[i].def, view[i].id, ready, false);
      free(view);
      femu_slice_t out;
      if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
      return fsa_ok(&c->r, out);
    }
    free(view);
    return fsa_error(&c->r, "NOT_FOUND", "index not found.");
  }
  if (rest_count == 1U && femu_slice_eq(method, femu_slice_from_cstr("DELETE"))) {
    bool removed = false;
    for (size_t i = 0U; i < c->a->index_count && !removed; i++) {
      fsa_index_t *ix = fsa_live_index(c->a, i, project, database);
      if (ix != NULL && fsa_eq(ix->id, id)) {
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
            fsa_grow((void **)&c->a->withdrawn, &c->a->withdrawn_cap, c->a->withdrawn_count, sizeof(fsa_withdrawn_t),
                     FSA_MAX_INDEXES)) {
          fsa_withdrawn_t *w = &c->a->withdrawn[c->a->withdrawn_count++];
          memset(w, 0, sizeof(*w));
          (void)fsa_copy_id(w->project, project);
          (void)fsa_copy_id(w->database, database);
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

static bool fsa_field_ready(femu_i128_t start, uint64_t mono, femu_i128_t now);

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
  if (!fsa_field_ready(op->start, op->mono, c->now)) return femu_sbuf_puts(b, op->initial);
  fsa_progress_t progress = {.group = op->field_group};
  char lo[200], hi[200];
  fsa_db_prefix(femu_slice_from_cstr(op->project), femu_slice_from_cstr(op->database), lo, hi, sizeof(lo), &progress.prefix_len);
  if (progress.prefix_len && c->svc->firestore_store) {
    femu_range_bound_t lower = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, progress.prefix_len)};
    femu_range_bound_t upper = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, progress.prefix_len)};
    (void)femu_btree_range_scan(c->svc->firestore_store, lower, upper, false, 0, SIZE_MAX, fsa_count_group, &progress);
  }
  if (!progress.count) return femu_sbuf_puts(b, op->current);
  char json[128];
  snprintf(json, sizeof(json), ",\"progressDocuments\":{\"estimatedWork\":\"%zu\",\"completedWork\":\"%zu\"}",
           progress.count, progress.count);
  return femu_sbuf_put(b, op->current, op->progress_at) && femu_sbuf_puts(b, json) &&
         femu_sbuf_puts(b, op->current + op->progress_at);
}

static bool fsa_put_operation(fsa_ctx_t *c, femu_sbuf_t *b, const fsa_op_t *op) {
  if (op->kind == FSA_OP_FIELD) return fsa_put_field_operation(c, b, op);
  if (op->kind != FSA_OP_INDEX) return femu_sbuf_puts(b, op->current != NULL ? op->current : "{}");
  femu_slice_t project = femu_slice_from_cstr(op->project), database = femu_slice_from_cstr(op->database);
  for (size_t i = 0U; i < c->a->index_count; i++) {
    const fsa_index_t *ix = &c->a->indexes[i];
    if (!ix->deleted && fsa_eq(ix->project, project) && fsa_eq(ix->database, database) && strcmp(ix->id, op->index_id) == 0) {
      fsa_put_index_operation(b, ix->project, ix->database, op->id, &ix->def, ix->id, ix->start_time,
                              fsa_index_ready(ix, c->now));
      return true;
    }
  }
  return femu_sbuf_puts(b, op->initial != NULL ? op->initial : "{}");
}

static bool fsa_operation_done(fsa_ctx_t *c, const fsa_op_t *op) {
  if (op->kind == FSA_OP_FIELD) return fsa_field_ready(op->start, op->mono, c->now);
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
  bool get = femu_slice_eq(method, femu_slice_from_cstr("GET"));
  if (get && rest_count == 0U && action.len == 0U) {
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
      f = fsa_trim(f);
      filter = -1;
      if (f.len > 0U) {
        const uint8_t *eq = (const uint8_t *)memchr(f.ptr, '=', f.len);
        if (eq == NULL) {
          return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Error evaluating filter: Filtering does not support GLOBAL comparator ",
                                f, ".");
        }
        femu_slice_t field = fsa_trim(femu_slice_from_bytes(f.ptr, (size_t)(eq - f.ptr)));
        femu_slice_t value = fsa_trim(femu_slice_from_bytes(eq + 1, f.len - (size_t)(eq - f.ptr) - 1U));
        if (femu_slice_eq(field, femu_slice_from_cstr("done")) && femu_slice_eq(value, femu_slice_from_cstr("true"))) {
          filter = 1;
        } else if (femu_slice_eq(field, femu_slice_from_cstr("done")) && femu_slice_eq(value, femu_slice_from_cstr("false"))) {
          filter = 0;
        } else {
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
      if (op->deleted || !fsa_eq(op->project, project) || !fsa_eq(op->database, database) ||
          (op->kind != FSA_OP_FIELD && op->kind != FSA_OP_INDEX && op->kind != FSA_OP_BULK_DELETE && op->kind != FSA_OP_EXPORT &&
           op->kind != FSA_OP_IMPORT)) continue;
      if (filter >= 0 && fsa_operation_done(c, op) != (filter == 1)) continue;
      if (any) (void)femu_sbuf_put_byte(&b, ',');
      (void)fsa_put_operation(c, &b, op);
      any = true;
    }
    (void)femu_sbuf_puts(&b, "]}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return any ? fsa_ok(&c->r, out) : fsa_ok_cstr(&c->r, "{}");
  }
  if (rest_count != 1U) return false;
  fsa_op_t *op = fsa_find_op(c->a, project, database, id, false);
  if (get && action.len == 0U) {
    if (op == NULL) {
      if (fsa_find_op(c->a, project, database, id, true) != NULL) {
        return fsa_error(&c->r, "NOT_FOUND", "Requested entity was not found.");
      }
      return fsa_error(&c->r, "NOT_FOUND", "Operation does not exist");
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 1024U);
    (void)fsa_put_operation(c, &b, op);
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    return fsa_ok(&c->r, out);
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("DELETE")) && action.len == 0U) {
    if (op == NULL) return fsa_error(&c->r, "NOT_FOUND", "Operation does not exist");
    if (!fsa_operation_done(c, op)) return fsa_error(&c->r, "FAILED_PRECONDITION", "Precondition check failed.");
    op->deleted = true;
    *c->mutated = true;
    return fsa_ok_cstr(&c->r, "{}");
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("POST")) && femu_slice_eq(action, femu_slice_from_cstr("cancel"))) {
    if (op == NULL) return fsa_error(&c->r, "NOT_FOUND", "Operation does not exist");
    if (op->kind == FSA_OP_INDEX) {
      return fsa_error(&c->r, "INVALID_ARGUMENT", "CancelOperation is not supported for operation type BUILD_INDEX.");
    }
    return fsa_error(&c->r, "FAILED_PRECONDITION", "Precondition check failed.");
  }
  return false;
}

/* --- Routing --- */

static bool fsa_not_found_text(fsa_ctx_t *c) {
  *c->r.status = 404U;
  *c->r.body = femu_slice_from_cstr("Not Found\n");
  return true;
}

typedef struct {
  femu_arena_t *arena;
  size_t prefix_len;
  const femu_slice_t *cols;
  size_t col_count;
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
  if (l->count == l->cap) {
    size_t ncap = l->cap == 0U ? 16U : l->cap * 2U;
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
  l->keys[l->count] = femu_slice_from_bytes(kp, key.len);
  l->vals[l->count] = femu_slice_from_bytes(vp, val.len);
  l->count++;
  return !l->budget || l->count < l->budget;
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
  const femu_json_val_t *jcols =
      (c->body != NULL && c->body->kind == FEMU_JSON_OBJECT)
          ? femu_json_object_get(c->body, femu_slice_from_cstr("collectionIds"))
          : NULL;
  const femu_json_val_t *jnss =
      (c->body != NULL && c->body->kind == FEMU_JSON_OBJECT)
          ? femu_json_object_get(c->body, femu_slice_from_cstr("namespaceIds"))
          : NULL;
  size_t col_count = 0U, ns_count = 0U;
  femu_slice_t *cols = NULL, *nss = NULL;
  if (jcols != NULL && jcols->kind == FEMU_JSON_ARRAY && jcols->u.array_val.count > 0U) {
    cols = (femu_slice_t *)femu_arena_alloc(c->arena, jcols->u.array_val.count * sizeof(*cols));
    if (cols == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
    for (size_t i = 0U; i < jcols->u.array_val.count; i++) {
      if (jcols->u.array_val.items[i].kind == FEMU_JSON_STRING) {
        cols[col_count++] = jcols->u.array_val.items[i].u.str_val;
      }
    }
  }
  if (jnss != NULL && jnss->kind == FEMU_JSON_ARRAY && jnss->u.array_val.count > 0U) {
    nss = (femu_slice_t *)femu_arena_alloc(c->arena, jnss->u.array_val.count * sizeof(*nss));
    if (nss == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
    for (size_t i = 0U; i < jnss->u.array_val.count; i++) {
      if (jnss->u.array_val.items[i].kind == FEMU_JSON_STRING) {
        nss[ns_count++] = jnss->u.array_val.items[i].u.str_val;
      }
    }
  }
  /* Match Rust precedence: (1) project/DB existence, (2) empty filter, (3) DB data-plane mode refusal. */
  femu_slice_t admit_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t admit_err = femu_fs_managed_admit_database(c->svc, project, database, false, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED"
                     : admit_err == FEMU_SVC_ERR_INVALID_ARGUMENT ? "INVALID_ARGUMENT"
                     : "INTERNAL";
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }
  if (!femu_fs_bulk_delete_filter_valid(col_count, ns_count)) {
    return fsa_error(&c->r, "INVALID_ARGUMENT",
                     "Empty entity filter. To delete all entities, Use database deletion instead.");
  }
  admit_err = femu_fs_managed_admit_database(c->svc, project, database, true, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED"
                     : admit_err == FEMU_SVC_ERR_FAILED_PRECONDITION ? "FAILED_PRECONDITION"
                     : admit_err == FEMU_SVC_ERR_INVALID_ARGUMENT ? "INVALID_ARGUMENT"
                     : "INTERNAL";
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  /* Intentional atomicity note: Rust commits in 500-doc chunks; fireemu-fstar stages the full bulk delete in a single
   * CoW B-tree commit so OOM, lock contention, or gRPC frame failure never leaves a partial-delete state. */
  char lo[200], hi[200];
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  uint64_t deleted_docs = 0ULL;
  uint64_t deleted_bytes = 0ULL;
  femu_i128_t commit_ns = c->now;
  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  bool has_staged = false;
  if (ns_count == 0U && col_count > 0U && n > 0U && c->svc->firestore_store != NULL) {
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
        bool contention = (serr == FEMU_SVC_ERR_ABORTED || serr == FEMU_SVC_ERR_CONTENTION ||
                           serr == FEMU_SVC_ERR_DEADLOCK);
        const char *code = serr == FEMU_SVC_ERR_RESOURCE_EXHAUSTED ? "RESOURCE_EXHAUSTED"
                         : serr == FEMU_SVC_ERR_INVALID_ARGUMENT ? "INVALID_ARGUMENT"
                         : contention ? "ABORTED"
                         : "INTERNAL";
        const char *msg = stage_err_msg.len > 0U ? (const char *)stage_err_msg.ptr
                        : serr == FEMU_SVC_ERR_RESOURCE_EXHAUSTED ? "event queue exhausted"
                        : serr == FEMU_SVC_ERR_INVALID_ARGUMENT ? "Transaction too big. Decrease transaction size."
                        : contention ? "Aborted due to cross-transaction contention."
                        : "out of memory";
        return fsa_error(&c->r, code, msg);
      }
      deleted_docs = (uint64_t)matched.count;
      has_staged = true;
    }
  }

  femu_i128_t start_ns = c->now;
  const __int128 minute_ns = (__int128)60000000000LL;
  __int128 s_native = femu_i128_to_native(start_ns);
  __int128 snap_native = (s_native / minute_ns + 1) * minute_ns;
  __int128 end_native = s_native + 1000000;
  femu_i128_t snap_ns = {.hi = (int64_t)((unsigned __int128)snap_native >> 64), .lo = (uint64_t)(unsigned __int128)snap_native};
  femu_i128_t end_ns = {.hi = (int64_t)((unsigned __int128)end_native >> 64), .lo = (uint64_t)(unsigned __int128)end_native};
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
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), 1U << 20);
  if (cap_ok && c->precommit != NULL && !c->precommit(c->precommit_ctx, init_s)) {
    cap_ok = false;
  }
  if (!cap_ok) {
    free(init_dup);
    free(done_dup);
    if (has_staged) femu_fs_managed_abort_delete(c->svc, &staged);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  /* All fallible allocations (including gRPC protobuf/frame encoding) succeeded: commit atomically. */
  c->a->op_ordinal++;
  if (has_staged) {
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
  return fsa_ok(&c->r, init_s);
}

static bool fsa_collect_all_kv(femu_slice_t key, femu_slice_t val, void *ctx) {
  fsa_kv_list_t *l = (fsa_kv_list_t *)ctx;
  if (key.len <= l->prefix_len) return true;
  if (l->count == l->cap) {
    size_t ncap = l->cap == 0U ? 16U : l->cap * 2U;
    femu_slice_t *nk = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nk));
    femu_slice_t *nv = (femu_slice_t *)femu_arena_alloc(l->arena, ncap * sizeof(*nv));
    if (nk == NULL || nv == NULL) { l->oom = true; return false; }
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
  if ((key.len > 0U && kp == NULL) || (val.len > 0U && vp == NULL)) { l->oom = true; return false; }
  if (key.len > 0U) memcpy(kp, key.ptr, key.len);
  if (val.len > 0U) memcpy(vp, val.ptr, val.len);
  l->keys[l->count] = femu_slice_from_bytes(kp, key.len);
  l->vals[l->count] = femu_slice_from_bytes(vp, val.len);
  l->count++;
  return true;
}

static femu_slice_t fsa_export_last_seg(femu_slice_t prefix) {
  size_t pos = prefix.len;
  while (pos > 0U && prefix.ptr[pos - 1U] != (uint8_t)'/') pos--;
  return femu_slice_from_bytes(prefix.ptr + pos, prefix.len - pos);
}

static femu_slice_t fsa_join_prefix(femu_arena_t *arena, femu_slice_t prefix, femu_slice_t rel) {
  if (prefix.len == 0U) return rel;
  size_t total = prefix.len + 1U + rel.len;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, total + 1U);
  if (buf == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(buf, prefix.ptr, prefix.len);
  buf[prefix.len] = (uint8_t)'/';
  memcpy(buf + prefix.len + 1U, rel.ptr, rel.len);
  buf[total] = '\0';
  return femu_slice_from_bytes(buf, total);
}

static bool fsa_is_default_bucket_name(femu_slice_t bucket) {
  static const char k_appspot[] = ".appspot.com";
  static const char k_app[] = ".firebasestorage.app";
  return (bucket.len > sizeof(k_appspot) - 1U &&
          memcmp(bucket.ptr + bucket.len - (sizeof(k_appspot) - 1U), k_appspot, sizeof(k_appspot) - 1U) == 0) ||
         (bucket.len > sizeof(k_app) - 1U &&
          memcmp(bucket.ptr + bucket.len - (sizeof(k_app) - 1U), k_app, sizeof(k_app) - 1U) == 0);
}

static bool fsa_bucket_owner_permits(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t bucket) {
  if (fsa_is_default_bucket_name(bucket)) return true; /* default buckets are checked by femu_storage_managed_* */
  for (size_t i = 0U; i < a->bucket_owner_count; i++) {
    if (femu_slice_eq(bucket, femu_slice_from_cstr(a->bucket_owners[i].bucket))) {
      return femu_slice_eq(project, femu_slice_from_cstr(a->bucket_owners[i].project));
    }
  }
  return true;
}

static bool fsa_bucket_owner_claim(femu_fs_admin_t *a, femu_slice_t project, femu_slice_t bucket) {
  if (fsa_is_default_bucket_name(bucket)) return true;
  if (bucket.len >= 256U || project.len >= FSA_ID_MAX) return false;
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
    return fsa_error(&c->r, admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED" : "INTERNAL",
                     admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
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
    char msg[320];
    snprintf(msg, sizeof(msg), "Google Cloud Storage bucket does not exist: %.*s", (int)bucket.len,
             (const char *)bucket.ptr);
    return fsa_error(&c->r, "NOT_FOUND", msg);
  }
  admit_err = femu_fs_managed_admit_database(c->svc, project, database, true, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    const char *code = admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED"
                     : admit_err == FEMU_SVC_ERR_FAILED_PRECONDITION ? "FAILED_PRECONDITION"
                     : "INTERNAL";
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  femu_slice_t *cols = NULL, *nss = NULL;
  size_t col_count = 0U, ns_count = 0U;
  if (jcols != NULL && jcols->kind != FEMU_JSON_NULL) {
    if (jcols->kind != FEMU_JSON_ARRAY) return fsa_error(&c->r, "INVALID_ARGUMENT", "collectionIds must be an array of strings");
    if (jcols->u.array_val.count > 0U) {
      cols = (femu_slice_t *)femu_arena_alloc(c->arena, jcols->u.array_val.count * sizeof(*cols));
      if (cols == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      for (size_t i = 0U; i < jcols->u.array_val.count; i++) {
        if (jcols->u.array_val.items[i].kind != FEMU_JSON_STRING) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "collectionIds elements must be strings");
        }
        cols[col_count++] = jcols->u.array_val.items[i].u.str_val;
      }
    }
  }
  if (jnss != NULL && jnss->kind != FEMU_JSON_NULL) {
    if (jnss->kind != FEMU_JSON_ARRAY) return fsa_error(&c->r, "INVALID_ARGUMENT", "namespaceIds must be an array of strings");
    if (jnss->u.array_val.count > 0U) {
      nss = (femu_slice_t *)femu_arena_alloc(c->arena, jnss->u.array_val.count * sizeof(*nss));
      if (nss == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      for (size_t i = 0U; i < jnss->u.array_val.count; i++) {
        if (jnss->u.array_val.items[i].kind != FEMU_JSON_STRING) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "namespaceIds elements must be strings");
        }
        nss[ns_count++] = jnss->u.array_val.items[i].u.str_val;
      }
    }
  }

  char lo[200], hi[200];
  size_t n = 0U;
  fsa_db_prefix(project, database, lo, hi, sizeof(lo), &n);
  fsa_kv_list_t all_kv;
  memset(&all_kv, 0, sizeof(all_kv));
  all_kv.arena = c->arena;
  all_kv.prefix_len = n;
  if (n > 0U && c->svc->firestore_store != NULL) {
    femu_range_bound_t blo = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
    femu_range_bound_t bhi = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
    (void)femu_btree_range_scan(c->svc->firestore_store, blo, bhi, false, 0U, SIZE_MAX, fsa_collect_all_kv, &all_kv);
    if (all_kv.oom) return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  femu_fs_managed_doc_t *docs = all_kv.count > 0U
      ? (femu_fs_managed_doc_t *)femu_arena_alloc(c->arena, all_kv.count * sizeof(*docs))
      : NULL;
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
  __int128 s_native = femu_i128_to_native(start_ns);
  __int128 end_native = s_native + 1000000;
  femu_i128_t end_ns = {.hi = (int64_t)((unsigned __int128)end_native >> 64), .lo = (uint64_t)(unsigned __int128)end_native};
  uint64_t start_us = s_native > 0 ? (uint64_t)(s_native / 1000) : 0ULL;
  uint64_t end_us = end_native > 0 ? (uint64_t)(end_native / 1000) : 0ULL;

  femu_fs_managed_file_t *files = NULL;
  size_t file_count = 0U;
  uint64_t exp_docs = 0ULL, exp_bytes = 0ULL;
  if (!femu_fs_managed_encode_export(fsa_export_last_seg(prefix), database, cols, col_count, nss, ns_count, start_us,
                                     end_us, docs, all_kv.count, c->arena, &files, &file_count, &exp_docs,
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
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), 1U << 20);
  if (cap_ok && c->precommit != NULL && !c->precommit(c->precommit_ctx, init_s)) cap_ok = false;
  if (!cap_ok) {
    free(init_dup);
    free(done_dup);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  femu_slice_t *obj_names = (femu_slice_t *)femu_arena_alloc(c->arena, file_count * sizeof(*obj_names));
  femu_slice_t *obj_bodies = (femu_slice_t *)femu_arena_alloc(c->arena, file_count * sizeof(*obj_bodies));
  bool prep_ok = (obj_names != NULL && obj_bodies != NULL);
  for (size_t i = 0U; prep_ok && i < file_count; i++) {
    obj_names[i] = fsa_join_prefix(c->arena, prefix, files[i].name);
    obj_bodies[i] = files[i].bytes;
    if (obj_names[i].ptr == NULL) prep_ok = false;
  }
  /* Pre-reserve bucket_owners slot so claim cannot fail after atomic Storage adopt. */
  if (prep_ok && !fsa_is_default_bucket_name(bucket)) {
    if (bucket.len >= 256U || project.len >= FSA_ID_MAX ||
        !fsa_grow((void **)&c->a->bucket_owners, &c->a->bucket_owner_cap, c->a->bucket_owner_count,
                  sizeof(*c->a->bucket_owners), 1U << 20)) {
      prep_ok = false;
    }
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
  return fsa_ok(&c->r, init_s);
}

static bool fsa_import_documents(fsa_ctx_t *c, femu_slice_t project, femu_slice_t database) {
  static const char k_gcs_fmt[] =
      "Google Cloud Storage resource path must be in format: gs://<bucket-name> or: gs://<bucket-name>/<object-name>";
  femu_slice_t admit_msg = femu_slice_from_bytes(NULL, 0U);
  femu_svc_err_t admit_err = femu_fs_managed_admit_database(c->svc, project, database, false, c->arena, &admit_msg);
  if (admit_err != FEMU_SVC_OK) {
    if (admit_err == FEMU_SVC_ERR_NOT_FOUND) return fsa_missing_database(c, project, database);
    return fsa_error(&c->r, admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED" : "INTERNAL",
                     admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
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
  if (jcols != NULL && jcols->kind != FEMU_JSON_NULL) {
    if (jcols->kind != FEMU_JSON_ARRAY) return fsa_error(&c->r, "INVALID_ARGUMENT", "collectionIds must be an array of strings");
    if (jcols->u.array_val.count > 0U) {
      cols = (femu_slice_t *)femu_arena_alloc(c->arena, jcols->u.array_val.count * sizeof(*cols));
      if (cols == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      for (size_t i = 0U; i < jcols->u.array_val.count; i++) {
        if (jcols->u.array_val.items[i].kind != FEMU_JSON_STRING) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "collectionIds elements must be strings");
        }
        cols[col_count++] = jcols->u.array_val.items[i].u.str_val;
      }
    }
  }
  if (jnss != NULL && jnss->kind != FEMU_JSON_NULL) {
    if (jnss->kind != FEMU_JSON_ARRAY) return fsa_error(&c->r, "INVALID_ARGUMENT", "namespaceIds must be an array of strings");
    if (jnss->u.array_val.count > 0U) {
      nss = (femu_slice_t *)femu_arena_alloc(c->arena, jnss->u.array_val.count * sizeof(*nss));
      if (nss == NULL) return fsa_error(&c->r, "INTERNAL", "out of memory");
      for (size_t i = 0U; i < jnss->u.array_val.count; i++) {
        if (jnss->u.array_val.items[i].kind != FEMU_JSON_STRING) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "namespaceIds elements must be strings");
        }
        nss[ns_count++] = jnss->u.array_val.items[i].u.str_val;
      }
    }
  }

  femu_slice_t exp_name = fsa_export_last_seg(prefix);
  static const char k_overall_suffix[] = ".overall_export_metadata";
  size_t orel_len = exp_name.len + sizeof(k_overall_suffix) - 1U;
  uint8_t *orel_buf = (uint8_t *)femu_arena_alloc(c->arena, orel_len + 1U);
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
    char msg[512];
    snprintf(msg, sizeof(msg), "Google Cloud Storage file does not exist: /%.*s/%.*s", (int)bucket.len,
             (const char *)bucket.ptr, (int)overall_obj.len, (const char *)overall_obj.ptr);
    return fsa_error(&c->r, "NOT_FOUND", msg);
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
  bool requested_all = (col_count == 0U && ns_count == 0U);
  if (!requested_all) {
    if (ns_count > 0U) {
      for (size_t ni = 0U; ni < ns_count; ni++) {
        bool found = false;
        for (size_t ei = 0U; ei < entry_count; ei++) {
          if ((nss[ni].len == 0U && entries[ei].kind == FEMU_FS_PART_ALL_KINDS) ||
              (nss[ni].len > 0U && entries[ei].kind == FEMU_FS_PART_NAMESPACE &&
               femu_slice_eq(entries[ei].value, nss[ni]))) {
            found = true;
            break;
          }
        }
        if (!found) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "The requested kinds/namespaces are not available");
        }
      }
    } else {
      for (size_t ci = 0U; ci < col_count; ci++) {
        bool found = false;
        for (size_t ei = 0U; ei < entry_count; ei++) {
          if (entries[ei].kind == FEMU_FS_PART_KIND && femu_slice_eq(entries[ei].value, cols[ci])) {
            found = true;
            break;
          }
        }
        if (!found) {
          return fsa_error(&c->r, "INVALID_ARGUMENT", "The requested kinds/namespaces are not available");
        }
      }
    }
  }

  femu_fs_managed_doc_t *all_docs = NULL;
  size_t all_doc_count = 0U, all_doc_cap = 0U;
  uint64_t total_entity_bytes = 0ULL;
  uint64_t total_read_bytes = 0ULL;
  femu_slice_t *seen_outputs = NULL;
  size_t seen_output_count = 0U, seen_output_cap = 0U;

  for (size_t ei = 0U; ei < entry_count; ei++) {
    bool take = requested_all;
    if (!requested_all) {
      if (ns_count > 0U) {
        for (size_t ni = 0U; ni < ns_count; ni++) {
          if ((nss[ni].len == 0U && entries[ei].kind == FEMU_FS_PART_ALL_KINDS) ||
              (nss[ni].len > 0U && entries[ei].kind == FEMU_FS_PART_NAMESPACE &&
               femu_slice_eq(entries[ei].value, nss[ni]))) {
            take = true;
            break;
          }
        }
      } else if (entries[ei].kind == FEMU_FS_PART_KIND) {
        for (size_t ci = 0U; ci < col_count; ci++) {
          if (femu_slice_eq(entries[ei].value, cols[ci])) { take = true; break; }
        }
      }
    }
    if (!take || entries[ei].kind == FEMU_FS_PART_NAMESPACE) continue;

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
    size_t dlen = mf.len;
    while (dlen > 0U && mf.ptr[dlen - 1U] != (uint8_t)'/') dlen--;
    if (dlen > 0U) dlen--;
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
        size_t ncap = seen_output_cap == 0U ? 16U : seen_output_cap * 2U;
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
      uint64_t rem_bytes = total_read_bytes <= (1ULL << 30) ? (1ULL << 30) - total_read_bytes : 0ULL;
      if (!femu_storage_managed_get(c->svc, project, bucket, out_obj, rem_bytes == 0ULL ? 1ULL : rem_bytes, c->arena,
                                    &out_bytes, &out_found, &out_too_large)) {
        return fsa_error(&c->r, "INTERNAL", "out of memory");
      }
      if (!out_found) return fsa_error(&c->r, "INVALID_ARGUMENT", "partition output file is missing");
      if (out_too_large || (uint64_t)out_bytes.len > rem_bytes) {
        return fsa_error(&c->r, "INVALID_ARGUMENT", "the export's outputs exceed the 1073741824 bytes one import reads");
      }
      total_read_bytes += (uint64_t)out_bytes.len;
      femu_fs_managed_doc_t *pdocs = NULL;
      size_t pdoc_count = 0U;
      uint64_t pbytes = 0ULL;
      size_t rem_docs = all_doc_count <= 1000000U ? 1000000U - all_doc_count : 0U;
      oerr = femu_fs_managed_read_output(out_bytes, rem_docs, c->arena, &pdocs, &pdoc_count, &pbytes, &parse_err);
      if (oerr != FEMU_FS_IMP_OK) {
        return fsa_error(&c->r, oerr == FEMU_FS_IMP_OOM ? "INTERNAL" : "INVALID_ARGUMENT", parse_err);
      }
      for (size_t di = 0U; di < pdoc_count; di++) {
        if (all_doc_count == all_doc_cap) {
          size_t ncap = all_doc_cap == 0U ? 16U : all_doc_cap * 2U;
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
    const char *code = admit_err == FEMU_SVC_ERR_PERMISSION_DENIED ? "PERMISSION_DENIED"
                     : admit_err == FEMU_SVC_ERR_FAILED_PRECONDITION ? "FAILED_PRECONDITION"
                     : "INTERNAL";
    return fsa_error(&c->r, code, admit_msg.len > 0U ? (const char *)admit_msg.ptr : "Database operation refused.");
  }

  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_i128_t commit_ns = c->now;
  bool has_staged = false;
  if (all_doc_count > 0U) {
    femu_slice_t *src_projs = (femu_slice_t *)femu_arena_alloc(c->arena, all_doc_count * sizeof(*src_projs));
    femu_slice_t *src_dbs = (femu_slice_t *)femu_arena_alloc(c->arena, all_doc_count * sizeof(*src_dbs));
    femu_slice_t *rel_paths = (femu_slice_t *)femu_arena_alloc(c->arena, all_doc_count * sizeof(*rel_paths));
    femu_value_t *fmaps = (femu_value_t *)femu_arena_alloc(c->arena, all_doc_count * sizeof(*fmaps));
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
      bool contention = (ierr == FEMU_SVC_ERR_ABORTED || ierr == FEMU_SVC_ERR_CONTENTION ||
                         ierr == FEMU_SVC_ERR_DEADLOCK);
      const char *code = ierr == FEMU_SVC_ERR_RESOURCE_EXHAUSTED ? "RESOURCE_EXHAUSTED"
                       : ierr == FEMU_SVC_ERR_INVALID_ARGUMENT ? "INVALID_ARGUMENT"
                       : contention ? "ABORTED"
                       : "INTERNAL";
      const char *msg = imp_msg.len > 0U ? (const char *)imp_msg.ptr
                      : contention ? "Aborted due to cross-transaction contention."
                      : ierr == FEMU_SVC_ERR_INVALID_ARGUMENT ? "Invalid document in export."
                      : ierr == FEMU_SVC_ERR_RESOURCE_EXHAUSTED ? "Resource exhausted."
                      : "out of memory";
      return fsa_error(&c->r, code, msg);
    }
    has_staged = true;
  }

  femu_i128_t start_ns = c->now;
  __int128 s_native = femu_i128_to_native(start_ns);
  __int128 end_native = s_native + 1000000;
  femu_i128_t end_ns = {.hi = (int64_t)((unsigned __int128)end_native >> 64), .lo = (uint64_t)(unsigned __int128)end_native};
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
                fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(fsa_op_t), 1U << 20);
  if (cap_ok && c->precommit != NULL && !c->precommit(c->precommit_ctx, init_s)) cap_ok = false;
  if (!cap_ok || !fsa_bucket_owner_claim(c->a, project, bucket)) {
    free(init_dup);
    free(done_dup);
    if (has_staged) femu_fs_managed_abort_delete(c->svc, &staged);
    return fsa_error(&c->r, "INTERNAL", "out of memory");
  }

  c->a->op_ordinal++;
  if (has_staged) {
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
  return fsa_ok(&c->r, init_s);
}

static char *fsa_strdup_cstr(const char *s, size_t n);

static const femu_fs_ttl_catalog_t *fsa_policies(const femu_fs_admin_t *a, femu_slice_t project, femu_slice_t database) {
  for (const femu_fs_ttl_catalog_t *p = a->ttl; p; p = p->next)
    if (fsa_eq(p->project, project) && fsa_eq(p->database, database)) return p;
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  return cfg && !fsa_listed(a->dropped, a->dropped_count, project, database, NULL) ? &cfg->shared_ttl : NULL;
}

/* Scan an immutable view and publish one managed delete per database, preserving history and triggers. */
bool femu_fs_admin_sweep_database(femu_services_t *svc, femu_slice_t project, femu_slice_t database,
                                  femu_i128_t now, size_t *deleted) {
  if (!svc->fs_admin || *deleted >= FEMU_FS_MAX_SWEEP_DELETES) return true;
  const femu_fs_ttl_catalog_t *catalog = fsa_policies(svc->fs_admin, project, database);
  if (!catalog || !catalog->count) return true;
  char lo[200], hi[200];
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
                           .policies = catalog, .now = now, .scratch = &scratch, .budget = FEMU_FS_MAX_SWEEP_DELETES - *deleted};
  femu_range_bound_t lower = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes((const uint8_t *)lo, n)};
  femu_range_bound_t upper = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes((const uint8_t *)hi, n)};
  (void)femu_btree_range_scan(svc->firestore_store, lower, upper, false, 0, SIZE_MAX, fsa_collect_kv, &matches);
  femu_arena_destroy(&scratch);
  bool ok = !matches.oom;
  if (ok && matches.count) {
    femu_cow_btree_t staged;
    uint64_t bytes;
    femu_i128_t commit;
    ok = femu_fs_managed_stage_delete(svc, project, database, matches.keys, matches.vals, matches.count,
                                      now, &arena, &staged, &bytes, &commit, NULL) == FEMU_SVC_OK;
    if (ok) {
      femu_fs_managed_commit_delete(svc, project, database, &staged, commit);
      *deleted += matches.count;
    }
  }
  femu_arena_destroy(&arena);
  return ok;
}

static bool fsa_ttl_set(femu_fs_ttl_catalog_t *catalog, femu_slice_t group, femu_slice_t field,
                        const char *offset, bool enable) {
  if (enable && fsa_eq("__name__", field)) return false;
  size_t i = 0;
  while (i < catalog->count && femu_slice_cmp(femu_slice_from_cstr(catalog->fields[i].group), group) < 0) ++i;
  femu_fs_ttl_field_t *item = &catalog->fields[i];
  if (i < catalog->count && fsa_eq(item->group, group)) {
    if (!fsa_eq(item->field, field)) return !enable;
    if (!enable) {
      free(item->group);
      free(item->field);
      memmove(item, item + 1, (catalog->count - i - 1) * sizeof(*item));
      --catalog->count;
    } else snprintf(item->offset, sizeof(item->offset), "%s", offset);
    return true;
  }
  if (!enable) return true;
  if (catalog->count == FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE) return false;
  char *g = fsa_strdup_cstr((const char *)group.ptr, group.len);
  char *f = fsa_strdup_cstr((const char *)field.ptr, field.len);
  if (!g || !f) { free(g); free(f); return false; }
  memmove(item + 1, item, (catalog->count - i) * sizeof(*item));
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
  if (value.len < 2 || value.ptr[value.len - 1] != 's') return invalid;
  size_t i = value.ptr[0] == '-' ? 1 : 0, start = i;
  uint64_t seconds = 0;
  for (; i < value.len - 1 && value.ptr[i] >= '0' && value.ptr[i] <= '9'; ++i)
    if (seconds <= INT32_MAX) seconds = seconds * 10 + value.ptr[i] - '0';
  if (i == start) return invalid;
  if (i < value.len - 1) {
    if (value.ptr[i++] != '.' || i == value.len - 1 || value.len - 1 - i > 9) return invalid;
    bool fractional = false;
    for (; i < value.len - 1; ++i) {
      if (value.ptr[i] < '0' || value.ptr[i] > '9') return invalid;
      if (value.ptr[i] != '0') fractional = true;
    }
    if (fractional) return "ttlConfig.expirationOffset values more precise than seconds are rejected";
  }
  if ((start && seconds) || seconds > INT32_MAX)
    return "ttlConfig.expirationOffset seconds must be between 0 and 2147483647 inclusive";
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

static bool fsa_field_ready(femu_i128_t start, uint64_t mono, femu_i128_t now) {
  return !mono || fsa_mono_ns() - mono >= FSA_INDEX_BUILD_NANOS ||
         femu_i128_to_native(now) - femu_i128_to_native(start) >= FSA_INDEX_BUILD_NANOS;
}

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
  femu_fs_field_override_t *items = femu_arena_alloc(arena, (set->override_count + count) * sizeof(*items));
  if (!items) return false;
  if (set->override_count) memcpy(items, set->overrides, set->override_count * sizeof(*items));
  for (const fsa_override_t *p = a->fields; p; p = p->next) {
    if (!fsa_eq(p->project, project) || !fsa_eq(p->database, database)) continue;
    bool latest = pending || fsa_field_ready(p->start, p->mono, now);
    if (latest ? p->enabled : p->previous_enabled) {
      items[set->override_count++] = latest ? p->value : p->previous;
    } else if (latest || p->previous.field) {
      size_t kept = 0;
      for (size_t i = 0; i < set->override_count; ++i)
        if (strcmp(items[i].collection_group, p->value.collection_group) || strcmp(items[i].field, p->value.field))
          items[kept++] = items[i];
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
    if (n < best || n > len || (n && (memcmp(v->field, path, n) || (n != len && path[n] != '.')))) continue;
    best = n;
    result = *v;
    *ancestor = n != len && strcmp(path, "*") != 0;
  }
  return result;
}

static bool fsa_has_mode(femu_fs_field_override_t v, femu_fs_sf_mode_t m) {
  for (size_t i = 0; i < v.mode_count; ++i)
    if (v.modes[i].mode == m.mode && v.modes[i].group == m.group && v.modes[i].dimension == m.dimension) return true;
  return false;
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
      fsa_mode(b, path, v.modes[i], before && !fsa_has_mode(*before, v.modes[i]) ? "CREATING" : "READY");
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
  bool latest_index = p && (!has_ttl || p->mono >= f->ttl->mono);
  bool creating = latest_index && p->enabled && !fsa_field_ready(p->start, p->mono, c->now);
  fsa_index_config(b, f, path, modes, ancestor, creating ? &p->before : NULL);
  if (has_ttl)
    fsa_ttl_json(b, f->ttl->offset, latest_index || fsa_field_ready(f->ttl->start, f->ttl->mono, c->now));
  femu_sbuf_puts(b, "}");
}

static int fsa_name_cmp(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static bool fsa_list_fields(fsa_ctx_t *c, const fsa_fields_t *f) {
  femu_slice_t filter, raw;
  if (!fsa_param(c, "filter", &filter) || (!fsa_eq("ttlConfig:*", filter) && !fsa_eq("indexConfig.usesAncestorConfig:false", filter)))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "ListFieldsRequest.filter must include at least fields that do not use their ancestor configuration, or fields with TTLs.");
  uint64_t size = 100;
  if (fsa_param(c, "pageSize", &raw) && !femu_svc_parse_u64_strict(raw, &size))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "pageSize must be a non-negative integer");
  if (!size || size > 100) size = 100;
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
  if (fsa_param(c, "pageToken", &raw) && raw.len) {
    bool valid = raw.len == 20;
    for (size_t i = 0; valid && i < 20; ++i) {
      int d = femu_svc_hex_nibble(raw.ptr[i]);
      if (d < 0) valid = false;
      else if (i < 12) valid = d == ((digest[i / 2] >> (i % 2 ? 0 : 4)) & 15);
      else offset = offset * 16 + (unsigned)d;
    }
    if (!valid) return fsa_error(&c->r, "INVALID_ARGUMENT", "pageToken is not a page of this listing");
  }
  const char **names = femu_arena_alloc(c->arena, (1 + f->set.override_count) * sizeof(*names));
  if (!names) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  size_t n = 0;
  if (fsa_eq("ttlConfig:*", filter)) {
    if (f->ttl) names[n++] = f->ttl->field;
  } else {
    for (size_t i = 0; i < f->set.override_count; ++i) {
      const femu_fs_field_override_t *v = &f->set.overrides[i];
      if (fsa_eq(v->collection_group, f->group)) names[n++] = *v->field ? v->field : "*";
    }
    qsort(names, n, sizeof(*names), fsa_name_cmp);
    size_t unique = 0;
    for (size_t i = 0; i < n; ++i)
      if (!unique || strcmp(names[i], names[unique - 1])) names[unique++] = names[i];
    n = unique;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512);
  femu_sbuf_puts(&b, "{\"fields\":[");
  size_t i = offset;
  for (; i < n && i - offset < size; ++i) {
    if (i != offset) femu_sbuf_puts(&b, ",");
    fsa_field_json(c, &b, f, names[i]);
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
  return fsa_ok(&c->r, out);
}

static const char *fsa_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out);

static bool fsa_parse_modes(const femu_json_val_t *cfg, femu_fs_field_override_t *v, femu_fs_sf_mode_t modes[6], femu_slice_t *bad_scope) {
  v->modes = modes;
  const femu_json_val_t *list = femu_json_object_get(cfg, femu_slice_from_cstr("indexes"));
  if (!list || list->kind != FEMU_JSON_ARRAY) return true;
  for (size_t i = 0; i < list->u.array_val.count; ++i) {
    const femu_json_val_t *ix = &list->u.array_val.items[i];
    femu_slice_t scope;
    bool group = false;
    if (fsa_str_member(ix, "queryScope", &scope)) {
      group = fsa_eq("COLLECTION_GROUP", scope);
      if (!group && !fsa_eq("COLLECTION", scope)) {
        *bad_scope = scope;
        return false;
      }
    }
    const femu_json_val_t *fields = femu_json_object_get(ix, femu_slice_from_cstr("fields"));
    if (!fields || fields->kind != FEMU_JSON_ARRAY) continue;
    for (size_t j = 0; j < fields->u.array_val.count; ++j) {
      const femu_json_val_t *field = &fields->u.array_val.items[j];
      femu_slice_t order, array;
      bool ordered = fsa_str_member(field, "order", &order) != NULL;
      bool contains = fsa_str_member(field, "arrayConfig", &array) != NULL;
      femu_fs_sf_mode_t mode = {.group = group};
      if (ordered == contains) return false;
      if (ordered && fsa_eq("ASCENDING", order)) mode.mode = FEMU_FS_INDEX_ASCENDING;
      else if (ordered && fsa_eq("DESCENDING", order)) mode.mode = FEMU_FS_INDEX_DESCENDING;
      else if (contains && fsa_eq("CONTAINS", array)) mode.mode = FEMU_FS_INDEX_CONTAINS;
      else return false;
      if (!fsa_has_mode(*v, mode)) modes[v->mode_count++] = mode;
    }
  }
  return true;
}

static fsa_override_t *fsa_prepare_override(const fsa_fields_t *f, const char *path, const fsa_override_t *old,
                                             femu_fs_field_override_t before, femu_fs_field_override_t target,
                                             bool enabled, femu_i128_t now) {
  fsa_override_t *p = calloc(1, sizeof(*p) + before.mode_count * sizeof(*before.modes));
  if (!p) return NULL;
  p->value.collection_group = fsa_strdup_slice(f->group);
  p->value.field = strdup(path);
  if (!p->value.collection_group || !p->value.field) {
    fsa_override_free(p);
    return NULL;
  }
  fsa_copy_id(p->project, f->project);
  fsa_copy_id(p->database, f->database);
  p->start = now;
  p->mono = fsa_mono_ns();
  p->enabled = enabled;
  p->value.mode_count = target.mode_count;
  p->value.modes = p->modes;
  if (target.mode_count) memcpy(p->modes, target.modes, target.mode_count * sizeof(*p->modes));
  p->before.mode_count = before.mode_count;
  p->before.modes = p->prior;
  if (before.mode_count) memcpy(p->prior, before.modes, before.mode_count * sizeof(*p->prior));
  if (old) {
    bool ready = fsa_field_ready(old->start, old->mono, now);
    p->previous_enabled = ready ? old->enabled : old->previous_enabled;
    femu_fs_field_override_t prev = ready ? old->value : old->previous;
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
    for (size_t i = 0; i < source.mode_count; ++i) {
      if (fsa_has_mode(add ? before : after, source.modes[i])) continue;
      if (!first) femu_sbuf_puts(b, ",");
      first = false;
      femu_sbuf_puts(b, add ? "{\"changeType\":\"ADD\",\"index\":" : "{\"changeType\":\"REMOVE\",\"index\":");
      fsa_mode(b, path, source.modes[i], NULL);
      femu_sbuf_puts(b, "}");
    }
  }
  femu_sbuf_puts(b, "]");
}

static bool fsa_store_ttl(fsa_ctx_t *c, const fsa_fields_t *f, femu_slice_t field, const char *duration, bool enable) {
  femu_fs_ttl_catalog_t **link = &c->a->ttl;
  int cmp = 1;
  while (*link) {
    cmp = femu_slice_cmp(femu_slice_from_cstr((*link)->project), f->project);
    if (!cmp) cmp = femu_slice_cmp(femu_slice_from_cstr((*link)->database), f->database);
    if (cmp >= 0) break;
    link = &(*link)->next;
  }
  femu_fs_ttl_catalog_t *catalog = *link;
  if (!catalog || cmp) {
    const femu_fs_ttl_catalog_t *shared = fsa_policies(c->a, f->project, f->database);
    catalog = calloc(1, sizeof(*catalog));
    if (!catalog) return false;
    fsa_copy_id(catalog->project, f->project);
    fsa_copy_id(catalog->database, f->database);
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
      catalog->fields[i].mono = fsa_mono_ns();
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

static bool fsa_patch_field(fsa_ctx_t *c, const fsa_fields_t *f, const char *path) {
  bool index = false, ttl = false;
  femu_slice_t mask;
  if (fsa_param(c, "updateMask", &mask)) {
    for (size_t start = 0, i = 0; i <= mask.len; ++i) {
      if (i != mask.len && mask.ptr[i] != ',') continue;
      femu_slice_t part = fsa_trim(femu_slice_from_bytes(mask.ptr + start, i - start));
      start = i + 1;
      if (fsa_eq("indexConfig", part)) index = true;
      else if (fsa_eq("ttlConfig", part)) ttl = true;
      else if (part.len) return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "Invalid update field mask: paths: \t \"", part, "\"\n");
    }
  }
  if (!index && !ttl) {
    index = fsa_member(c, "indexConfig") != NULL;
    ttl = fsa_member(c, "ttlConfig") != NULL;
  }
  if (!c->body || (c->body->kind != FEMU_JSON_OBJECT && c->body->kind != FEMU_JSON_NULL))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "the request body must be a Field resource");
  if (!strcmp(path, "*"))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "the wildcard field names a collection group's default settings and cannot carry a TTL policy or a single-field index override");
  if (!index && !ttl)
    return fsa_error(&c->r, "INVALID_ARGUMENT", "updateMask must name ttlConfig or indexConfig");
  /* Rust gives indexConfig precedence when both paths are present. */
  const femu_json_val_t *cfg = fsa_member(c, index ? "indexConfig" : "ttlConfig");
  bool enable = cfg && cfg->kind != FEMU_JSON_NULL;
  if (enable && cfg->kind != FEMU_JSON_OBJECT) return fsa_error(&c->r, "INVALID_ARGUMENT", index ? "Invalid field configuration" :
      "ttlConfig must be a TtlConfig object; an empty object enables the policy and a null or absent value disables it");
  femu_slice_t field = femu_slice_from_cstr(path);
  femu_fs_field_override_t before = {0}, after = {0};
  femu_fs_sf_mode_t modes[6];
  fsa_override_t **slot = fsa_override_slot(c->a, f, path), *patch = NULL;
  char duration[16] = "";
  bool after_ancestor = false;
  if (index) {
    bool ancestor;
    before = fsa_modes(f, path, &ancestor);
    femu_slice_t bad_scope = {0};
    if (enable && !fsa_parse_modes(cfg, &after, modes, &bad_scope)) {
      if (bad_scope.ptr) {
        femu_slice_t message = femu_google_description(c->arena, FEMU_GOOGLE_INVALID, femu_slice_from_cstr("field.index_config.indexes.query_scope"),
                                                       (femu_slice_t){0}, FEMU_GOOGLE_RAW, bad_scope);
        if (!message.ptr) return fsa_error(&c->r, "INTERNAL", "Out of memory");
        return fsa_error(&c->r, "INVALID_ARGUMENT", (const char *)message.ptr);
      }
      return fsa_error(&c->r, "INVALID_ARGUMENT", "index field value_mode must be specified.");
    }
    patch = fsa_prepare_override(f, path, *slot, before, after, enable, c->now);
    if (!patch) return fsa_error(&c->r, "INTERNAL", "Out of memory");
    if (!enable) {
      fsa_fields_t base = *f;
      femu_fs_field_override_t *kept = NULL;
      size_t kept_count = 0U;
      if (f->set.override_count > 0U) {
        kept = femu_arena_alloc(c->arena, f->set.override_count * sizeof(*kept));
        if (!kept) {
          fsa_override_free(patch);
          return fsa_error(&c->r, "INTERNAL", "Out of memory");
        }
        for (size_t i = 0U; i < f->set.override_count; ++i) {
          const femu_fs_field_override_t *v = &f->set.overrides[i];
          if (fsa_eq(v->collection_group, f->group) && strcmp(v->field, path) == 0) continue;
          kept[kept_count++] = *v;
        }
      }
      base.set.overrides = kept;
      base.set.override_count = kept_count;
      after = fsa_modes(&base, path, &after_ancestor);
    }
  } else if (enable) {
    if (fsa_eq("__name__", field)) return fsa_error(&c->r, "INVALID_ARGUMENT", "__name__ is the document name and can never hold a timestamp");
    for (size_t i = 0; i < cfg->u.object_val.count; ++i) {
      femu_slice_t key = cfg->u.object_val.members[i].key;
      if (!fsa_eq("state", key) && !fsa_eq("expirationOffset", key))
        return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "ttlConfig has no field named ", key, "");
    }
    const femu_json_val_t *offset = femu_json_object_get(cfg, femu_slice_from_cstr("expirationOffset"));
    const char *error = fsa_ttl_offset(offset, duration);
    if (error) return fsa_error(&c->r, "INVALID_ARGUMENT", error);
    if (f->ttl && strcmp(f->ttl->field, path)) {
      char message[3400];
      snprintf(message, sizeof(message), "The collection group '%.*s' can only have at most '1' field(s) marked with TTL but already has TTL configurations set on path '%s'. Please delete at least one and try again.",
               (int)f->group.len, f->group.ptr, path);
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", message);
    }
    const femu_fs_ttl_catalog_t *catalog = fsa_policies(c->a, f->project, f->database);
    if (!f->ttl && catalog && catalog->count >= FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE)
      return fsa_error(&c->r, "RESOURCE_EXHAUSTED", "this database already has 64 TTL policies, which is the local maximum");
  }
  char seed[256], id[96], name[320];
  snprintf(seed, sizeof(seed), "%.*s/%.*s/reserved/%llu", (int)f->project.len, f->project.ptr,
           (int)f->database.len, f->database.ptr, (unsigned long long)c->a->op_ordinal);
  fsa_opaque_id(seed, 88, id);
  snprintf(name, sizeof(name), "projects/%.*s/databases/%.*s/operations/%s", (int)f->project.len, f->project.ptr,
           (int)f->database.len, f->database.ptr, id);
  femu_slice_t replies[2];
  fsa_op_t op = {.kind = FSA_OP_FIELD, .start = c->now, .mono = fsa_mono_ns()};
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
    else femu_sbuf_puts(&b, enable ? ",\"ttlConfigDelta\":{\"changeType\":\"ADD\"}" : ",\"ttlConfigDelta\":{\"changeType\":\"REMOVE\"}");
    if (done) {
      femu_sbuf_puts(&b, ",\"state\":\"SUCCESSFUL\",\"endTime\":");
      fsa_put_time(&b, fsa_add_ns(c->now, 1000000));
      op.progress_at = b.len;
      femu_sbuf_puts(&b, "},\"done\":true,\"response\":{\"@type\":\"type.googleapis.com/google.firestore.admin.v1.Field\",\"name\":");
      fsa_field_name(&b, f, path, false);
      if (index) fsa_index_config(&b, f, path, after, after_ancestor, NULL);
      else if (enable) fsa_ttl_json(&b, duration, true);
    } else femu_sbuf_puts(&b, ",\"state\":\"INITIALIZING\"");
    femu_sbuf_puts(&b, "}}");
    if (!femu_sbuf_finish_arena(&b, &replies[done])) goto fail;
  }
  op.field_group = fsa_strdup_slice(f->group);
  op.initial = fsa_strdup_slice(replies[0]);
  op.current = fsa_strdup_slice(replies[1]);
  if (!op.field_group || !op.initial || !op.current || !fsa_grow((void **)&c->a->ops, &c->a->op_cap, c->a->op_count, sizeof(op), 1U << 20) ||
      (c->precommit && !c->precommit(c->precommit_ctx, replies[0]))) goto fail;
  if (index) {
    fsa_override_free(*slot);
    *slot = patch;
  } else if (!fsa_store_ttl(c, f, field, duration, enable)) goto fail;
  fsa_op_t *stored = fsa_push_op(c->a, f->project, f->database);
  fsa_copy_id(op.project, f->project);
  fsa_copy_id(op.database, f->database);
  strcpy(op.id, id);
  *stored = op;
  ++c->a->op_ordinal;
  *c->mutated = true;
  return fsa_ok(&c->r, replies[0]);
fail:
  fsa_override_free(patch);
  fsa_op_free(&op);
  return fsa_error(&c->r, "INTERNAL", "Out of memory");
}

static bool fsa_fields(fsa_ctx_t *c, femu_slice_t method, femu_slice_t project, femu_slice_t database,
                       femu_slice_t group, femu_slice_t path) {
  if (c->svc->profile.firestore_enterprise)
    return fsa_error(&c->r, "UNIMPLEMENTED", "field configuration is supported only for Standard Native databases");
  const fsa_db_t *db = fsa_get(c->svc, c->a, project, database);
  if (!db) return fsa_missing_database(c, project, database);
  if (db->edition == FSA_ENTERPRISE || db->type == FSA_DATASTORE)
    return fsa_error(&c->r, "UNIMPLEMENTED", "field configuration is supported only for Standard Native databases");
  bool patch = fsa_eq("PATCH", method);
  if ((!patch && !fsa_eq("GET", method)) || (patch && !path.len)) return fsa_not_found_text(c);
  for (size_t i = 0; i < c->qp.count; ++i) {
    femu_slice_t key = c->qp.keys[i];
    bool unique = patch ? fsa_eq("updateMask", key) :
                  !path.len && (fsa_eq("filter", key) || fsa_eq("pageSize", key) || fsa_eq("pageToken", key));
    if (!unique) continue;
    for (size_t j = 0; j < i; ++j)
      if (femu_slice_eq(key, c->qp.keys[j]))
        return fsa_error_echo(&c->r, "INVALID_ARGUMENT", "", key, " must be specified at most once");
  }
  bool wildcard = fsa_eq("*", path);
  if (project.len >= FSA_ID_MAX || database.len >= FSA_ID_MAX ||
      (!fsa_collection_id_ok(group) && !(wildcard && !patch && fsa_eq("__default__", group))))
    return fsa_error(&c->r, "INVALID_ARGUMENT", "Invalid field resource");
  fsa_fields_t f = {.project = project, .database = database, .group = group};
  if (!fsa_overlay(c->a, project, database, c->now, true, c->arena, &f.set))
    return fsa_error(&c->r, "INTERNAL", "Out of memory");
  const femu_fs_ttl_catalog_t *catalog = fsa_policies(c->a, project, database);
  for (size_t i = 0; catalog && i < catalog->count; ++i)
    if (fsa_eq(catalog->fields[i].group, group)) f.ttl = &catalog->fields[i];
  if (!path.len) return fsa_list_fields(c, &f);
  femu_slice_t field = path;
  if (!wildcard && !femu_services_canonical_field_path(path, c->arena, &field)) {
    const char *error = femu_fs_admin_field_error(c->arena, path);
    return error ? fsa_error(&c->r, "INVALID_ARGUMENT", error) : fsa_error(&c->r, "INTERNAL", "Out of memory");
  }
  char *text = femu_arena_alloc(c->arena, field.len + 1);
  if (!text) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  memcpy(text, field.ptr, field.len);
  text[field.len] = 0;
  if (patch) return fsa_patch_field(c, &f, text);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512);
  fsa_field_json(c, &b, &f, text);
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c->r, "INTERNAL", "Out of memory");
  return fsa_ok(&c->r, out);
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
  for (size_t i = rest.len; i > 0U; i--) {
    if (rest.ptr[i - 1U] == '/') break;
    if (rest.ptr[i - 1U] == ':') {
      resource = femu_slice_from_bytes(rest.ptr, i - 1U);
      action = femu_slice_from_bytes(rest.ptr + i, rest.len - i);
      break;
    }
  }
  femu_slice_t raw_seg[8];
  size_t nseg = 0U;
  size_t st = 0U;
  for (size_t i = 0U; i <= resource.len; i++) {
    if (i == resource.len || resource.ptr[i] == '/') {
      if (nseg == 8U) return false;
      raw_seg[nseg++] = femu_slice_from_bytes(resource.ptr + st, i - st);
      st = i + 1U;
    }
  }
#define SEG_IS(k, s) (nseg > (k) && femu_slice_eq(raw_seg[k], femu_slice_from_cstr(s)))
  bool databases = SEG_IS(1, "databases"), locations = SEG_IS(1, "locations");
  /* `managed_infrastructure`. */
  bool managed = (databases && nseg == 2U &&
                  (femu_slice_eq(action, femu_slice_from_cstr("restore")) || femu_slice_eq(action, femu_slice_from_cstr("clone")))) ||
                 (databases && nseg >= 4U && SEG_IS(3, "backupSchedules")) || (locations && nseg >= 4U && SEG_IS(3, "backups"));
  /* `is_admin_path`. */
  bool fields = databases && (nseg == 6 || nseg == 7) && !action.len && SEG_IS(3, "collectionGroups") && SEG_IS(5, "fields");
  bool admin = fields;
  if ((databases || locations) && (nseg == 2U || nseg == 3U) && action.len == 0U) admin = true;
  if (databases && nseg == 3U &&
      (femu_slice_eq(action, femu_slice_from_cstr("exportDocuments")) ||
       femu_slice_eq(action, femu_slice_from_cstr("importDocuments")) ||
       femu_slice_eq(action, femu_slice_from_cstr("bulkDeleteDocuments")))) {
    admin = true;
  }
  if (databases && (nseg == 4U || nseg == 5U) && action.len == 0U &&
      (SEG_IS(3, "operations") || SEG_IS(3, "changeStreams") || SEG_IS(3, "userCreds"))) {
    admin = true;
  }
  if (databases && (nseg == 6U || nseg == 7U) && action.len == 0U && SEG_IS(3, "collectionGroups") && SEG_IS(5, "indexes")) {
    admin = true;
  }
  if (databases && nseg == 5U && femu_slice_eq(action, femu_slice_from_cstr("cancel")) && SEG_IS(3, "operations")) admin = true;
#undef SEG_IS
  if (!managed && !admin) return false;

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
  if (managed) {
    return fsa_error(&c.r, "UNIMPLEMENTED",
                     "fireemu does not serve backups, backup schedules, restore, clone or point-in-time recovery "
                     "(FS-CONFIG-LIFECYCLE scope decision C1)");
  }
  if (!femu_slice_eq(authorization, femu_slice_from_cstr("Bearer owner"))) {
    return fsa_error(&c.r, "PERMISSION_DENIED", fields ? "Admin field configuration requires owner credentials" : "Admin database inventory requires owner credentials");
  }
  for (size_t i = 0U; i < nseg; i++) {
    if (raw_seg[i].len == 0U) {
      return fsa_error(&c.r, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}");
    }
  }
  femu_slice_t seg[8];
  for (size_t i = 0U; i < nseg; i++) {
    if (!femu_svc_percent_decode_ex(raw_seg[i], false, arena, &seg[i]) || femu_wire_has_strict_ctl(seg[i].ptr, seg[i].len)) {
      return fsa_error(&c.r, "INVALID_ARGUMENT", "database resource must be projects/{project}/databases/{database}");
    }
  }
  c.a = fsa_of(svc);
  if (c.a == NULL) return fsa_error(&c.r, "INTERNAL", "Out of memory");
  fsa_start(c.a, now);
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
  if (locations) {
    if (!is_get) return fsa_not_found_text(&c);
    if (nseg == 2U) {
      femu_sbuf_t b;
      femu_sbuf_init(&b, arena, 4096U);
      femu_slice_t page;
      uint64_t size = 0U;
      bool paged = fsa_param(&c, "pageSize", &page) && femu_svc_parse_u64_strict(page, &size) && size > 0U;
      (void)femu_sbuf_puts(&b, "{\"locations\":[");
      size_t total = sizeof(k_locations) / sizeof(k_locations[0]);
      size_t shown = paged && size < total ? (size_t)size : total;
      for (size_t i = 0U; i < shown; i++) {
        char item[300];
        (void)snprintf(item, sizeof(item), "%s{\"name\":\"projects/%.*s/locations/%s\",\"locationId\":\"%s\"}", i > 0U ? "," : "",
                       (int)project.len, (const char *)project.ptr, k_locations[i], k_locations[i]);
        (void)femu_sbuf_puts(&b, item);
      }
      (void)femu_sbuf_puts(&b, "]}");
      femu_slice_t out;
      if (!femu_sbuf_finish_arena(&b, &out)) return fsa_error(&c.r, "INTERNAL", "Out of memory");
      return fsa_ok(&c.r, out);
    }
    if (!fsa_location_exists(seg[2])) return fsa_error(&c.r, "NOT_FOUND", "Location not found.");
    char item[300];
    (void)snprintf(item, sizeof(item), "{\"name\":\"projects/%.*s/locations/%.*s\",\"locationId\":\"%.*s\"}", (int)project.len,
                   (const char *)project.ptr, (int)seg[2].len, (const char *)seg[2].ptr, (int)seg[2].len,
                   (const char *)seg[2].ptr);
    return fsa_ok_cstr(&c.r, item);
  }
  if (nseg == 2U) {
    if (is_get) return fsa_list_databases(&c, project);
    if (femu_slice_eq(method, femu_slice_from_cstr("POST"))) return fsa_create_database(&c, project);
    return fsa_not_found_text(&c);
  }
  femu_slice_t database = seg[2];
  if (nseg == 3U && action.len == 0U) {
    if (database.len >= FSA_ID_MAX) return fsa_missing_database(&c, project, database);
    if (is_get) return fsa_get_database(&c, project, database);
    if (femu_slice_eq(method, femu_slice_from_cstr("PATCH"))) return fsa_patch_database(&c, project, database);
    if (femu_slice_eq(method, femu_slice_from_cstr("DELETE"))) return fsa_delete_database(&c, project, database);
    return fsa_not_found_text(&c);
  }
  if (database.len >= FSA_ID_MAX) return fsa_missing_database(&c, project, database);
  if (nseg == 3U) {
    if (!femu_slice_eq(method, femu_slice_from_cstr("POST"))) return fsa_not_found_text(&c);
    if (femu_slice_eq(action, femu_slice_from_cstr("bulkDeleteDocuments"))) {
      return fsa_bulk_delete_documents(&c, project, database);
    }
    if (femu_slice_eq(action, femu_slice_from_cstr("exportDocuments"))) {
      return fsa_export_documents(&c, project, database);
    }
    if (femu_slice_eq(action, femu_slice_from_cstr("importDocuments"))) {
      return fsa_import_documents(&c, project, database);
    }
    return fsa_not_found_text(&c);
  }
  if (femu_slice_eq(seg[3], femu_slice_from_cstr("changeStreams")) || femu_slice_eq(seg[3], femu_slice_from_cstr("userCreds"))) {
    if (fsa_get(svc, c.a, project, database) == NULL) return fsa_missing_database(&c, project, database);
    return fsa_error(&c.r, "FAILED_PRECONDITION", "This operation requires an Enterprise database.");
  }
  if (femu_slice_eq(seg[3], femu_slice_from_cstr("operations"))) {
    if (fsa_operations(&c, method, project, database, nseg - 4U, nseg == 5U ? seg[4] : femu_slice_from_bytes(NULL, 0U), action)) {
      return true;
    }
    return fsa_not_found_text(&c);
  }
  if (fields) return fsa_fields(&c, method, project, database, seg[4], nseg == 7 ? seg[6] : (femu_slice_t){0});
  if (fsa_indexes(&c, method, project, database, seg[4], nseg - 6U, nseg == 7U ? seg[6] : femu_slice_from_bytes(NULL, 0U))) {
    return true;
  }
  return fsa_not_found_text(&c);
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
  if (a != NULL) a->cooldown_seconds = seconds < 0 ? 0 : (seconds > FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS ? FEMU_FS_ADMIN_DEFAULT_DELETE_COOLDOWN_SECONDS : seconds);
}

/* --- Configured indexes (`firestore.indexes.json`) --- */

static bool fsa_cfg_fail(char *err, size_t cap, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static bool fsa_cfg_fail(char *err, size_t cap, const char *fmt, ...) {
  if (err != NULL && cap > 0U) {
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(err, cap, fmt, ap);
    va_end(ap);
  }
  return false;
}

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
  const char *chosen = NULL;
  const femu_json_val_t *value = NULL;
  for (size_t k = 0U; k < 5U && chosen == NULL; k++) {
    const femu_json_val_t *v = femu_json_object_get(f, femu_slice_from_cstr(k_keys[k]));
    if (v != NULL && fsa_json_truthy(v)) {
      chosen = k_keys[k];
      value = v;
    }
  }
  femu_slice_t canonical;
  if (!femu_services_canonical_field_path(path, arena, &canonical)) {
    return fsa_cfg_fail(err, cap, "Invalid field path: %.*s", (int)(path.len > 400U ? 400U : path.len), (const char *)path.ptr);
  }
  femu_fs_index_mode_t mode;
  uint32_t dim = 0U;
  if (chosen == NULL) return fsa_cfg_fail(err, cap, "index field %.*s has no mode", (int)canonical.len, (const char *)canonical.ptr);
  if (strcmp(chosen, "searchConfig") == 0) {
    *search = true;
    return true;
  }
  femu_slice_t s = value->kind == FEMU_JSON_STRING ? value->u.str_val : femu_slice_from_bytes(NULL, 0U);
  if ((strcmp(chosen, "order") == 0 || strcmp(chosen, "mode") == 0) && femu_slice_eq(s, femu_slice_from_cstr("ASCENDING"))) {
    mode = FEMU_FS_INDEX_ASCENDING;
  } else if ((strcmp(chosen, "order") == 0 || strcmp(chosen, "mode") == 0) &&
             femu_slice_eq(s, femu_slice_from_cstr("DESCENDING"))) {
    mode = FEMU_FS_INDEX_DESCENDING;
  } else if ((strcmp(chosen, "arrayConfig") == 0 && femu_slice_eq(s, femu_slice_from_cstr("CONTAINS"))) ||
             (strcmp(chosen, "mode") == 0 && femu_slice_eq(s, femu_slice_from_cstr("ARRAY_CONTAINS")))) {
    mode = FEMU_FS_INDEX_CONTAINS;
  } else if (strcmp(chosen, "vectorConfig") == 0) {
    mode = FEMU_FS_INDEX_VECTOR;
    dim = fsa_dimension(value);
  } else {
    return fsa_cfg_fail(err, cap, "index field %.*s: unsupported %s", (int)canonical.len, (const char *)canonical.ptr, chosen);
  }
  if (!fsa_def_add_field(d, canonical, mode, dim)) return fsa_cfg_fail(err, cap, "out of memory");
  return true;
}

static char *fsa_strdup_cstr(const char *s, size_t n) {
  char *d = (char *)malloc(n + 1U);
  if (d != NULL) {
    memcpy(d, s, n);
    d[n] = '\0';
  }
  return d;
}

/* The where of a deploy refusal: `<file>: fieldOverrides[<entry>] (<collection>.<path>)`. */
typedef struct {
  const char *file;
  size_t entry;
  femu_slice_t collection;
} fsa_ov_at_t;

/* The mode of one index of a field override (`parse_field_overrides`): `deploy` is the strict profile's reading
 * (`IndexFileChecks::Deploy`, what `firebase deploy` checks), otherwise the emulator's. `false` with `err` set. */
static bool fsa_cfg_override_mode(const femu_json_val_t *index, femu_slice_t path, bool deploy, const fsa_ov_at_t *at,
                                  femu_fs_sf_mode_t *out, char *err, size_t cap) {
  int fp = (int)(path.len > 200U ? 200U : path.len);
  const femu_json_val_t *order0 = femu_json_object_get(index, femu_slice_from_cstr("order"));
  const femu_json_val_t *array0 = femu_json_object_get(index, femu_slice_from_cstr("arrayConfig"));
  if (deploy && (order0 == NULL) == (array0 == NULL)) {
    return fsa_cfg_fail(err, cap,
                        "%s: fieldOverrides[%zu] (%.*s.%.*s): Must contain exactly one of \"arrayConfig,order\" in each of "
                        "its indexes",
                        at->file, at->entry, (int)(at->collection.len > 200U ? 200U : at->collection.len),
                        (const char *)at->collection.ptr, fp, (const char *)path.ptr);
  }
  femu_slice_t scope = femu_slice_from_cstr("COLLECTION");
  const femu_json_val_t *qs = femu_json_object_get(index, femu_slice_from_cstr("queryScope"));
  if (qs != NULL && qs->kind == FEMU_JSON_STRING) scope = qs->u.str_val;
  if (femu_slice_eq(scope, femu_slice_from_cstr("COLLECTION_GROUP"))) {
    out->group = true;
  } else if (femu_slice_eq(scope, femu_slice_from_cstr("COLLECTION"))) {
    out->group = false;
  } else {
    return fsa_cfg_fail(err, cap, "unsupported queryScope %.*s", (int)(scope.len > 200U ? 200U : scope.len),
                        (const char *)scope.ptr);
  }
  const femu_json_val_t *order = femu_json_object_get(index, femu_slice_from_cstr("order"));
  const femu_json_val_t *array = femu_json_object_get(index, femu_slice_from_cstr("arrayConfig"));
  const femu_json_val_t *vector = femu_json_object_get(index, femu_slice_from_cstr("vectorConfig"));
  const femu_json_val_t *search = femu_json_object_get(index, femu_slice_from_cstr("searchConfig"));
  bool order_str = order != NULL && order->kind == FEMU_JSON_STRING;
  bool array_str = array != NULL && array->kind == FEMU_JSON_STRING;
  if (search != NULL && search->kind != FEMU_JSON_NULL) {
    bool truthy = (order != NULL && order->kind != FEMU_JSON_STRING && fsa_json_truthy(order)) ||
                  (array != NULL && array->kind != FEMU_JSON_STRING && fsa_json_truthy(array));
    if (!deploy && truthy) {
      return fsa_cfg_fail(err, cap, "field override %.*s: invalid order or arrayConfig", fp, (const char *)path.ptr);
    }
    if (deploy || (!order_str && !array_str)) {
      return fsa_cfg_fail(err, cap,
                          "field override %.*s: searchConfig is only accepted in a composite index (indexes[].fields), not "
                          "in a field override",
                          fp, (const char *)path.ptr);
    }
  }
  out->dimension = 0U;
  if (order_str && !array_str && vector == NULL && femu_slice_eq(order->u.str_val, femu_slice_from_cstr("ASCENDING"))) {
    out->mode = FEMU_FS_INDEX_ASCENDING;
  } else if (order_str && !array_str && vector == NULL && femu_slice_eq(order->u.str_val, femu_slice_from_cstr("DESCENDING"))) {
    out->mode = FEMU_FS_INDEX_DESCENDING;
  } else if (!order_str && array_str && vector == NULL && femu_slice_eq(array->u.str_val, femu_slice_from_cstr("CONTAINS"))) {
    out->mode = FEMU_FS_INDEX_CONTAINS;
  } else if (!order_str && !array_str && vector != NULL) {
    uint32_t dim = fsa_dimension(vector);
    if (dim < 1U || dim > 2048U) {
      return fsa_cfg_fail(err, cap, "field override %.*s: vectorConfig.dimension must be an integer from 1 through 2048", fp,
                          (const char *)path.ptr);
    }
    const femu_json_val_t *flat = vector->kind == FEMU_JSON_OBJECT ? femu_json_object_get(vector, femu_slice_from_cstr("flat")) : NULL;
    if (flat == NULL || flat->kind != FEMU_JSON_OBJECT) {
      return fsa_cfg_fail(err, cap, "field override %.*s: vectorConfig.flat is required", fp, (const char *)path.ptr);
    }
    out->mode = FEMU_FS_INDEX_VECTOR;
    out->dimension = dim;
  } else {
    return fsa_cfg_fail(err, cap, "field override %.*s: exactly one order, arrayConfig, or vectorConfig is required", fp,
                        (const char *)path.ptr);
  }
  return true;
}

static const char *fsa_cfg_group_error(femu_slice_t group, char reason[128]) {
  if (group.len && group.len <= FEMU_MAX_ID_UTF8_BYTES && memchr(group.ptr, '/', group.len)) return "identifier contains '/'";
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
        for (size_t j = 0; j < policies->count; ++j) {
          if (fsa_eq(policies->fields[j].group, group))
            return fsa_cfg_fail(err, cap, "%s: fieldOverride %.*s.%.*s: collection group %s already has a TTL policy on field %s; a collection group may have at most one TTL field",
                                file, (int)group.len, (const char *)group.ptr, (int)path.len, (const char *)path.ptr,
                                policies->fields[j].group, policies->fields[j].field);
        }
        if (policies->count != FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE) return fsa_cfg_fail(err, cap, "out of memory");
        snprintf(reason, sizeof(reason), "this database already has %u TTL policies, which is the local maximum",
                 (unsigned)FEMU_FS_MAX_TTL_FIELDS_PER_DATABASE);
        problem = reason;
      }
    }
    if (problem)
      return fsa_cfg_fail(err, cap, "%s: fieldOverride %.*s.%.*s: %s", file, (int)group.len, (const char *)group.ptr,
                          (int)path.len, (const char *)path.ptr, problem);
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
    if (ttl != NULL && ttl->kind != FEMU_JSON_BOOL) {
      ok = fsa_cfg_fail(err, cap, "field override %.*s: ttl must be a boolean", (int)path.len,
                        (const char *)path.ptr);
      break;
    }
    const femu_json_val_t *indexes = femu_json_object_get(ov, femu_slice_from_cstr("indexes"));
    fsa_ov_at_t at = {file, i, group};
    if (deploy && (indexes == NULL || indexes->kind != FEMU_JSON_ARRAY)) {
      ok = fsa_cfg_fail(err, cap,
                        "%s: fieldOverrides[%zu] (%.*s.%.*s): Must contain \"indexes\" (an array, empty for a TTL-only "
                        "override)",
                        file, i, (int)(group.len > 200U ? 200U : group.len), (const char *)group.ptr,
                        (int)(path.len > 200U ? 200U : path.len), (const char *)path.ptr);
      break;
    }
    if (indexes == NULL || indexes->kind != FEMU_JSON_ARRAY) continue;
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
      if (ix->kind != FEMU_JSON_OBJECT) {
        ok = fsa_cfg_fail(err, cap, "field override %.*s: exactly one order, arrayConfig, or vectorConfig is required",
                          (int)(path.len > 200U ? 200U : path.len), (const char *)path.ptr);
        break;
      }
      ok = fsa_cfg_override_mode(ix, path, deploy, &at, &mode, err, cap);
      bool dup = false;
      for (size_t q = 0U; ok && q < nm; q++) {
        dup |= modes[q].group == mode.group && modes[q].mode == mode.mode && modes[q].dimension == mode.dimension;
      }
      if (ok && !dup) modes[nm++] = mode;
    }
    femu_slice_t canonical = femu_slice_from_cstr("");
    if (ok && ttl && ttl->u.bool_val) {
      char reason[128] = {0};
      const char *problem = fsa_cfg_group_error(group, reason);
      if (problem) ok = fsa_cfg_fail(err, cap, "%s", problem);
      else if (!fsa_eq("*", path) && !femu_services_config_field_path(path, arena, &canonical, reason, sizeof(reason)))
        ok = fsa_cfg_fail(err, cap, "%s", reason);
    } else if (ok) {
      if (!fsa_collection_id_ok(group)) ok = fsa_cfg_fail(err, cap, "Invalid collection group id.");
      else if (!fsa_eq("*", path) && !femu_services_canonical_field_path(path, arena, &canonical))
        ok = fsa_cfg_fail(err, cap, "Invalid field path: %.*s", (int)(path.len > 400U ? 400U : path.len), (const char *)path.ptr);
    }
    if (!ok) {
      free(modes);
      break;
    }
    o[m].collection_group = fsa_strdup_cstr((const char *)group.ptr, group.len);
    o[m].field = fsa_strdup_cstr((const char *)canonical.ptr, canonical.len);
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
  if (femu_json_parse_ex(text, &arena, opts, &root, NULL) != FEMU_JSON_OK) {
    ok = fsa_cfg_fail(err, err_cap, "%s: the file does not parse as JSON", path);
  } else if (root.kind != FEMU_JSON_OBJECT) {
    ok = fsa_cfg_fail(err, err_cap, "%s: the file must hold a JSON object", path);
  }
  static const char *const k_lists[] = {"indexes", "fieldOverrides"};
  for (size_t k = 0U; ok && k < 2U; k++) {
    const femu_json_val_t *list = femu_json_object_get(&root, femu_slice_from_cstr(k_lists[k]));
    if (list != NULL && list->kind == FEMU_JSON_ARRAY && list->u.array_val.count > FEMU_FS_MAX_COMPOSITE_INDEXES) {
      ok = fsa_cfg_fail(err, err_cap, "%s: %s exceeds the 200 configuration limit for the supported billing-disabled plan",
                        path, k_lists[k]);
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
    if (femu_slice_eq(scope, femu_slice_from_cstr("COLLECTION_GROUP"))) {
      d.collection_group_scope = true;
    } else if (!femu_slice_eq(scope, femu_slice_from_cstr("COLLECTION"))) {
      ok = fsa_cfg_fail(err, err_cap, "unsupported queryScope %.*s", (int)(scope.len > 200U ? 200U : scope.len),
                        (const char *)scope.ptr);
      break;
    }
    const femu_json_val_t *fields = femu_json_object_get(idx, femu_slice_from_cstr("fields"));
    bool search = false;
    size_t fn = fields != NULL && fields->kind == FEMU_JSON_ARRAY ? fields->u.array_val.count : 0U;
    for (size_t k = 0U; ok && k < fn; k++) {
      const femu_json_val_t *f = &fields->u.array_val.items[k];
      if (f->kind != FEMU_JSON_OBJECT) {
        ok = fsa_cfg_fail(err, err_cap, "index field without fieldPath");
      } else {
        ok = fsa_cfg_field(f, &arena, &d, &search, err, err_cap);
      }
    }
    if (ok && !fsa_collection_id_ok(group)) ok = fsa_cfg_fail(err, err_cap, "Invalid collection group id.");
    if (ok && !search) {
      d.collection_group = fsa_strdup_slice(group);
      if (d.collection_group == NULL) ok = fsa_cfg_fail(err, err_cap, "%s: out of memory", path);
      const char *shape = ok ? fsa_shape_refusal(&d, false) : NULL;
      if (shape != NULL) ok = fsa_cfg_fail(err, err_cap, "%s: %s", path, shape);
    }
    if (ok && !search) {
      defs[count++] = d;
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
  if (slot == NULL) {
    if (a->configured_count >= FSA_MAX_CONFIGURED_FILES) {
      for (size_t i = 0U; i < count; i++) fsa_def_free(&defs[i]);
      free(defs);
      fsa_overrides_free(overrides, override_count);
      fsa_ttl_clear(&policies);
      return fsa_cfg_fail(err, err_cap, "%s: more index files than femu_cli holds", path);
    }
    slot = &a->configured[a->configured_count++];
    memset(slot, 0, sizeof(*slot));
    (void)fsa_copy_id(slot->database, database);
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

femu_fs_admin_db_state_t femu_fs_admin_database_state(const femu_services_t *svc, femu_slice_t project, femu_slice_t database) {
  femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return FEMU_FS_ADMIN_DB_UNKNOWN;
  const fsa_db_t *d = fsa_live(a, project, database);
  if (d != NULL) {
    if (d->type == FSA_DATASTORE) return FEMU_FS_ADMIN_DB_DATASTORE;
    if (!d->native_data_access) return FEMU_FS_ADMIN_DB_NO_NATIVE_ACCESS;
    return FEMU_FS_ADMIN_DB_LIVE;
  }
  return fsa_was_deleted(a, project, database) ? FEMU_FS_ADMIN_DB_DELETED : FEMU_FS_ADMIN_DB_UNKNOWN;
}

/* --- The data port's extra HTTP/1 route (`femu_server.h` "Extra Routes") --- */

static const char *fsa_reason(uint16_t status) {
  switch (status) {
    case 200U:
      return "OK";
    case 400U:
      return "Bad Request";
    case 403U:
      return "Forbidden";
    case 404U:
      return "Not Found";
    case 409U:
      return "Conflict";
    case 429U:
      return "Too Many Requests";
    case 501U:
      return "Not Implemented";
    default:
      break;
  }
  return "Internal Server Error";
}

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
  bool text = status == 404U && body.len > 0U && body.ptr[0] != '{';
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
  size_t cap = (cfg != NULL ? cfg->count : 0U) + a->index_count + 1U;
  const femu_fs_index_def_t **comp = (const femu_fs_index_def_t **)femu_arena_alloc(arena, cap * sizeof(*comp));
  if (comp == NULL) return false;
  size_t n = 0U;
  bool dropped = fsa_listed(a->dropped, a->dropped_count, project, database, NULL);
  if (cfg != NULL && !dropped) {
    for (size_t i = 0U; i < cfg->count; i++) {
      char id[16];
      fsa_configured_id(&cfg->defs[i], id);
      if (fsa_listed(a->withdrawn, a->withdrawn_count, project, database, id)) continue;
      comp[n++] = &cfg->defs[i];
    }
  }
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (ix->deleted || !fsa_eq(ix->project, project) || !fsa_eq(ix->database, database) || !fsa_index_ready(ix, now)) continue;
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
                                  femu_i128_t now,
                                  char id[16]) {
  const femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return false;
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (ix->deleted || !fsa_eq(ix->project, project) || !fsa_eq(ix->database, database) || fsa_index_ready(ix, now)) continue;
    if (femu_fs_index_same_with_implied_name(&ix->def, requirement)) {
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
                                 char id[16]) {
  const femu_fs_admin_t *a = svc->fs_admin;
  if (a == NULL) return false;
  uint64_t best = 0U;
  for (size_t k = 0U; k < a->index_count; k++) {
    const fsa_index_t *ix = &a->indexes[k];
    if (!ix->deleted || ix->deleted_seq <= best || !fsa_eq(ix->project, project) || !fsa_eq(ix->database, database)) continue;
    if (femu_fs_index_same_with_implied_name(&ix->def, requirement)) {
      best = ix->deleted_seq;
      memcpy(id, ix->id, 16U);
    }
  }
  const fsa_configured_t *cfg = fsa_configured_of(a, database);
  for (size_t w = 0U; cfg != NULL && w < a->withdrawn_count; w++) {
    const fsa_withdrawn_t *wd = &a->withdrawn[w];
    if (wd->seq <= best || !fsa_eq(wd->project, project) || !fsa_eq(wd->database, database)) continue;
    for (size_t i = 0U; i < cfg->count; i++) {
      char cid[16];
      fsa_configured_id(&cfg->defs[i], cid);
      if (strcmp(cid, wd->id) == 0 && femu_fs_index_same_with_implied_name(&cfg->defs[i], requirement)) {
        best = wd->seq;
        memcpy(id, wd->id, 16U);
      }
    }
  }
  return best > 0U;
}
