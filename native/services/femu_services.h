#ifndef FEMU_SERVICES_H
#define FEMU_SERVICES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_clock.h"
#include "femu_cow_btree.h"
#include "femu_json.h"
#include "femu_order_key.h"
#include "femu_slice.h"
#include "femu_wire.h"

typedef bool (*femu_csprng_fn_t)(uint8_t *out, size_t len);

typedef enum {
  FEMU_SVC_OK = 0,
  FEMU_SVC_ERR_OOM,
  FEMU_SVC_ERR_INVALID_ARGUMENT,
  FEMU_SVC_ERR_NOT_FOUND,
  FEMU_SVC_ERR_ALREADY_EXISTS,
  FEMU_SVC_ERR_FAILED_PRECONDITION,
  FEMU_SVC_ERR_PERMISSION_DENIED,
  FEMU_SVC_ERR_UNAUTHENTICATED,
  FEMU_SVC_ERR_RESOURCE_EXHAUSTED,
  FEMU_SVC_ERR_UNIMPLEMENTED
} femu_svc_err_t;

typedef struct {
  bool has_exists;
  bool exists;
  bool has_update_time;
  femu_timestamp_t update_time;
} femu_fs_precond_t;

typedef struct {
  const femu_slice_t *field_paths;
  size_t count;
} femu_fs_mask_t;

typedef struct {
  femu_slice_t name;       /* Full `projects/{p}/databases/{db}/documents/{col}/{id}` */
  femu_value_t fields_map; /* `FEMU_VAL_MAP` */
  femu_timestamp_t create_time;
  femu_timestamp_t update_time;
} femu_fs_doc_t;

/* --- StructuredQuery AST (REST JSON & Protobuf shared representation) --- */

typedef enum {
  FEMU_QOP_LESS_THAN = 1,
  FEMU_QOP_LESS_THAN_OR_EQUAL = 2,
  FEMU_QOP_GREATER_THAN = 3,
  FEMU_QOP_GREATER_THAN_OR_EQUAL = 4,
  FEMU_QOP_EQUAL = 5,
  FEMU_QOP_NOT_EQUAL = 6,
  FEMU_QOP_ARRAY_CONTAINS = 7,
  FEMU_QOP_IN = 8,
  FEMU_QOP_ARRAY_CONTAINS_ANY = 9,
  FEMU_QOP_NOT_IN = 10
} femu_query_fop_t;

typedef enum {
  FEMU_UOP_IS_NAN = 2,
  FEMU_UOP_IS_NULL = 3,
  FEMU_UOP_IS_NOT_NAN = 4,
  FEMU_UOP_IS_NOT_NULL = 5
} femu_query_uop_t;

typedef enum {
  FEMU_FILTER_FIELD = 0,
  FEMU_FILTER_UNARY,
  FEMU_FILTER_AND,
  FEMU_FILTER_OR
} femu_filter_kind_t;

typedef struct femu_query_filter femu_query_filter_t;

struct femu_query_filter {
  femu_filter_kind_t kind;
  femu_slice_t field_path;
  femu_query_fop_t fop;
  femu_query_uop_t uop;
  femu_value_t value;
  const femu_query_filter_t *subfilters;
  size_t sub_count;
};

typedef struct {
  femu_slice_t field_path;
  bool descending;
} femu_query_order_t;

typedef struct {
  bool present;
  bool before; /* `startAt.before = true` => inclusive; `endAt.before = false` => inclusive */
  const femu_value_t *values;
  size_t value_count;
} femu_query_cursor_t;

typedef struct {
  femu_slice_t parent_doc;    /* Empty for root, or relative doc path e.g. `"users/u1"` */
  femu_slice_t collection_id; /* e.g. `"users"` or `"posts"` */
  bool all_descendants;       /* Collection-group query when `true` */
  const femu_query_filter_t *where;
  const femu_query_order_t *order_by;
  size_t order_count;
  femu_query_cursor_t start_at;
  femu_query_cursor_t end_at;
  uint32_t offset;
  bool has_limit;
  uint32_t limit;
  femu_fs_mask_t select_mask;
} femu_structured_query_t;

/* --- Unified Stateful Services Container (CoW B+Tree backed for O(1) Snapshots) --- */

typedef struct {
  femu_cow_btree_t *firestore_store; /* Borrows `srv->store` (or standalone tree) */
  femu_cow_btree_t auth_store;       /* Users indexed by `"uid/{uid}"` & `"email/{lower_email}"` */
  femu_cow_btree_t storage_store;    /* Objects indexed by `"obj/{bucket}/{name}"` */
  uint64_t next_uid_seq;
  uint64_t next_storage_gen;
  bool has_last_commit_ns;
  femu_i128_t last_commit_ns;
  bool snap_valid[FEMU_BTREE_MAX_SNAPSHOTS];
  uint8_t snap_name_len[FEMU_BTREE_MAX_SNAPSHOTS];
  char snap_name[FEMU_BTREE_MAX_SNAPSHOTS][FEMU_BTREE_MAX_SNAP_NAME_LEN];
  uint64_t snap_uid_seq[FEMU_BTREE_MAX_SNAPSHOTS];
  uint64_t snap_storage_gen[FEMU_BTREE_MAX_SNAPSHOTS];
  bool snap_has_last_commit_ns[FEMU_BTREE_MAX_SNAPSHOTS];
  femu_i128_t snap_last_commit_ns[FEMU_BTREE_MAX_SNAPSHOTS];
  uint8_t jwt_secret_buf[32];
  femu_slice_t jwt_secret;           /* Per-session 32-byte CSPRNG HS256 signing secret */
  bool allow_unsigned_tokens;        /* Opt-in (`false` by default) for `alg:"none"` mock rules tokens */
  femu_cel_ruleset_t *active_rules;  /* Optional loaded Firestore + Storage Security Rules */
  char *active_rules_source;
  size_t active_rules_source_len;
} femu_services_t;

bool femu_services_init_with_csprng(femu_services_t *svc,
                                    femu_cow_btree_t *firestore_store,
                                    femu_csprng_fn_t rng_fn);
bool femu_services_init(femu_services_t *svc, femu_cow_btree_t *firestore_store);
void femu_services_destroy(femu_services_t *svc);

/* Coordinate `TestWorld` O(1) snapshot lifecycle across Auth & Storage CoW B+Trees */
femu_store_err_t femu_services_checkpoint(femu_services_t *svc, femu_slice_t name);
femu_store_err_t femu_services_restore(femu_services_t *svc, femu_slice_t name);
femu_store_err_t femu_services_delete_checkpoint(femu_services_t *svc, femu_slice_t name);
void femu_services_reset_all(femu_services_t *svc);

/* Hot-reload Security Rules (`rules_version = '1' | '2'`, `cloud.firestore` & `firebase.storage`) */
femu_cel_err_t femu_services_set_rules(femu_services_t *svc,
                                       femu_slice_t rules_source,
                                       uint32_t *out_line,
                                       uint32_t *out_col);

/* Privileged HTTP `PUT /v1/rules` & `PUT /emulator/v1/projects/{project}:securityRules` body loader
 * (caller enforces control-plane token / browser privileged-route guard first). */
bool femu_services_handle_put_rules(femu_services_t *svc,
                                    femu_slice_t body,
                                    femu_arena_t *arena,
                                    uint16_t *out_status,
                                    const char **out_reason,
                                    const char **out_content_type,
                                    femu_slice_t *out_body);

/* --- Firestore JSON & Protobuf Value / Document Codecs --- */

bool femu_fs_json_to_value(const femu_json_val_t *jv, femu_arena_t *arena, femu_value_t *out_val);
bool femu_fs_value_to_json(const femu_value_t *fv, femu_arena_t *arena, femu_slice_t *out_json);
bool femu_fs_doc_to_json(const femu_fs_doc_t *doc,
                         const femu_fs_mask_t *mask,
                         femu_arena_t *arena,
                         femu_slice_t *out_json);
bool femu_fs_doc_to_pb(const femu_fs_doc_t *doc,
                       const femu_fs_mask_t *mask,
                       femu_arena_t *arena,
                       femu_slice_t *out_pb);
bool femu_fs_pb_to_doc_fields(femu_slice_t doc_pb,
                              femu_arena_t *arena,
                              femu_slice_t *out_name,
                              femu_value_t *out_fields_map);

/* --- Programmatic Firestore CRUD & StructuredQuery API --- */

femu_svc_err_t femu_fs_get_doc(femu_services_t *svc,
                               femu_slice_t doc_name,
                               const femu_cel_auth_t *auth,
                               bool bypass_rules,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_create_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_update_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_value_t *fields_map,
                                  const femu_fs_mask_t *update_mask,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  femu_fs_doc_t *out_doc);

femu_svc_err_t femu_fs_delete_doc(femu_services_t *svc,
                                  femu_slice_t doc_name,
                                  const femu_fs_precond_t *precond,
                                  const femu_cel_auth_t *auth,
                                  bool bypass_rules,
                                  femu_i128_t now,
                                  femu_arena_t *arena);

femu_svc_err_t femu_fs_run_query(femu_services_t *svc,
                                 femu_slice_t project_id,
                                 femu_slice_t database_id,
                                 const femu_structured_query_t *query,
                                 const femu_cel_auth_t *auth,
                                 bool bypass_rules,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 femu_fs_doc_t **out_docs,
                                 size_t *out_count);

/* --- Auth & Storage Programmatic Helpers + HTTP/1.1 & gRPC Dispatchers --- */

/* Verify `Authorization: Bearer <jwt_or_owner>` header into `femu_cel_auth_t` (`*out_is_admin_bypass = true` for `"Bearer owner"`) */
bool femu_auth_extract_bearer(const femu_services_t *svc,
                              femu_slice_t auth_header,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              femu_cel_auth_t *out_auth,
                              bool *out_is_admin_bypass);

/* Returns `true` if `req` matched an Auth, Storage, Rules, or Firestore v1 REST route and wrote response out */
bool femu_services_dispatch_http1(femu_services_t *svc,
                                  const femu_http1_req_t *req,
                                  femu_slice_t default_project_id,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_content_type,
                                  femu_http_header_t *out_extra_hdrs,
                                  size_t *out_extra_hdr_count,
                                  femu_slice_t *out_body);

/* Returns `true` if `grpc_path` matched a `google.firestore.v1.Firestore/<Method>` unary RPC */
bool femu_services_dispatch_grpc_unary(femu_services_t *svc,
                                       femu_slice_t grpc_path,
                                       femu_slice_t auth_header,
                                       femu_slice_t pb_req,
                                       femu_i128_t now,
                                       femu_arena_t *arena,
                                       uint32_t *out_grpc_status,
                                       const char **out_grpc_msg,
                                       femu_slice_t *out_pb_resp);

#endif
