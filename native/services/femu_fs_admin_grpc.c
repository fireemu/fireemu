/* The gRPC `google.firestore.admin.v1.FirestoreAdmin` and `google.longrunning.Operations` services (reference
 * `fireemu-adapter-grpc/src/admin/grpc.rs`, scope decision C7).
 *
 * Each call is answered by the REST Admin core (`femu_fs_admin_http1`): the request is rendered as the REST request
 * it corresponds to, and the JSON answer is read back into the protobuf message, so the two transports cannot
 * disagree. A request's resource name is checked against the kind of resource the method takes before it is routed,
 * so a name of another kind never reaches another method's REST route. */
#include "femu_firestore_admin.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FemuPbWire.h"
#include "femu_clock.h"
#include "femu_json.h"
#include "femu_server.h"
#include "femu_services_internal.h"
#include "femu_wire.h"

#ifndef C2PULSE

/* --- A growable byte buffer (`malloc`ed) --- */

typedef struct {
  uint8_t *p;
  size_t len, cap;
  bool oom;
} ga_buf_t;

static void ga_free(ga_buf_t *b) {
  free(b->p);
  memset(b, 0, sizeof(*b));
}

static void ga_put(ga_buf_t *b, const void *src, size_t n) {
  if (b->oom || n == 0U) return;
  if (b->len + n > b->cap) {
    size_t cap = b->cap < 64U ? 64U : b->cap;
    while (cap < b->len + n) cap *= 2U;
    uint8_t *np = (uint8_t *)realloc(b->p, cap);
    if (np == NULL) {
      b->oom = true;
      return;
    }
    b->p = np;
    b->cap = cap;
  }
  memcpy(b->p + b->len, src, n);
  b->len += n;
}

static void ga_puts(ga_buf_t *b, const char *s) { ga_put(b, s, strlen(s)); }

static void ga_byte(ga_buf_t *b, uint8_t c) { ga_put(b, &c, 1U); }

static void ga_varint(ga_buf_t *b, uint64_t v) {
  uint8_t tmp[10];
  size_t n = 0U;
  do {
    uint8_t c = (uint8_t)(v & 0x7FU);
    v >>= 7;
    if (v != 0U) c |= 0x80U;
    tmp[n++] = c;
  } while (v != 0U);
  ga_put(b, tmp, n);
}

static void ga_tag(ga_buf_t *b, uint32_t no, uint32_t wt) { ga_varint(b, ((uint64_t)no << 3) | wt); }

static void ga_len_field(ga_buf_t *b, uint32_t no, const void *data, size_t n) {
  ga_tag(b, no, 2U);
  ga_varint(b, n);
  ga_put(b, data, n);
}

/* `inner` as the length-delimited field `no` of `b`; `inner` is freed. */
static void ga_msg_field(ga_buf_t *b, uint32_t no, ga_buf_t *inner) {
  if (inner->oom) b->oom = true;
  ga_len_field(b, no, inner->p, inner->len);
  ga_free(inner);
}

/* A JSON string literal of `s`; `false` when `s` is not UTF-8. Control characters are escaped. */
static bool ga_json_str(ga_buf_t *b, femu_slice_t s) {
  if (!femu_utf8_validate(s.ptr, s.len)) return false;
  ga_byte(b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c == '"' || c == '\\') {
      ga_byte(b, '\\');
      ga_byte(b, c);
    } else if (c < 0x20U) {
      char tmp[8];
      (void)snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)c);
      ga_puts(b, tmp);
    } else {
      ga_byte(b, c);
    }
  }
  ga_byte(b, '"');
  return true;
}

/* --- The messages, as the REST JSON names them --- */

typedef enum {
  GA_STR,
  GA_BOOL,     /* omitted when false, unless `optional` */
  GA_INT32,    /* a JSON number */
  GA_INT64,    /* a JSON string */
  GA_ENUM,     /* a JSON string naming the value */
  GA_MSG,
  GA_TS,       /* `google.protobuf.Timestamp`, an RFC 3339 string */
  GA_DUR,      /* `google.protobuf.Duration`, `"<s>[.<f>]s"` */
  GA_ANY,      /* `google.protobuf.Any`, `{"@type": ..., fields}` */
  GA_MASK      /* `google.protobuf.FieldMask` (`1: repeated paths`); requests only */
} ga_kind_t;

typedef struct ga_msg ga_msg_t;

typedef struct {
  const char *json;
  uint32_t no;
  ga_kind_t kind;
  bool repeated;
  bool optional;
  const ga_msg_t *msg;
  const char *const *names; /* GA_ENUM: by number */
  size_t name_count;
} ga_field_t;

struct ga_msg {
  const char *type_url;
  const ga_field_t *fields;
  size_t count;
};

#define GA_N(a) (sizeof(a) / sizeof((a)[0]))
#define GA_F(json, no, kind) {json, no, kind, false, false, NULL, NULL, 0U}
#define GA_R(json, no, kind) {json, no, kind, true, false, NULL, NULL, 0U}
#define GA_M(json, no, m) {json, no, GA_MSG, false, false, &m, NULL, 0U}
#define GA_RM(json, no, m) {json, no, GA_MSG, true, false, &m, NULL, 0U}
#define GA_E(json, no, e) {json, no, GA_ENUM, false, false, NULL, e, GA_N(e)}
#define GA_MSG_DEF(name, url, fields) static const ga_msg_t name = {url, fields, GA_N(fields)}
#define GA_URL "type.googleapis.com/google.firestore.admin.v1."

static const char *const k_ga_operation_state[] = {"OPERATION_STATE_UNSPECIFIED", "INITIALIZING", "PROCESSING",
                                                   "CANCELLING", "FINALIZING", "SUCCESSFUL", "FAILED", "CANCELLED"};
static const char *const k_ga_db_type[] = {"DATABASE_TYPE_UNSPECIFIED", "FIRESTORE_NATIVE", "DATASTORE_MODE"};
static const char *const k_ga_concurrency[] = {"CONCURRENCY_MODE_UNSPECIFIED", "OPTIMISTIC", "PESSIMISTIC",
                                               "OPTIMISTIC_WITH_ENTITY_GROUPS"};
static const char *const k_ga_pitr[] = {"POINT_IN_TIME_RECOVERY_ENABLEMENT_UNSPECIFIED", "POINT_IN_TIME_RECOVERY_ENABLED",
                                        "POINT_IN_TIME_RECOVERY_DISABLED"};
static const char *const k_ga_app_engine[] = {"APP_ENGINE_INTEGRATION_MODE_UNSPECIFIED", "ENABLED", "DISABLED"};
static const char *const k_ga_delete_protection[] = {"DELETE_PROTECTION_STATE_UNSPECIFIED", "DELETE_PROTECTION_DISABLED",
                                                     "DELETE_PROTECTION_ENABLED"};
static const char *const k_ga_edition[] = {"DATABASE_EDITION_UNSPECIFIED", "STANDARD", "ENTERPRISE"};
static const char *const k_ga_realtime[] = {"REALTIME_UPDATES_MODE_UNSPECIFIED", "REALTIME_UPDATES_MODE_ENABLED",
                                            "REALTIME_UPDATES_MODE_DISABLED"};
static const char *const k_ga_access[] = {"DATA_ACCESS_MODE_UNSPECIFIED", "DATA_ACCESS_MODE_ENABLED",
                                          "DATA_ACCESS_MODE_DISABLED"};
static const char *const k_ga_order[] = {"ORDER_UNSPECIFIED", "ASCENDING", "DESCENDING"};
static const char *const k_ga_array_config[] = {"ARRAY_CONFIG_UNSPECIFIED", "CONTAINS"};
static const char *const k_ga_query_scope[] = {"QUERY_SCOPE_UNSPECIFIED", "COLLECTION", "COLLECTION_GROUP",
                                               "COLLECTION_RECURSIVE"};
static const char *const k_ga_api_scope[] = {"ANY_API", "DATASTORE_MODE_API", "MONGODB_COMPATIBLE_API"};
static const char *const k_ga_index_state[] = {"STATE_UNSPECIFIED", "CREATING", "READY", "NEEDS_REPAIR"};
static const char *const k_ga_density[] = {"DENSITY_UNSPECIFIED", "SPARSE_ALL", "SPARSE_ANY", "DENSE"};
static const char *const k_ga_ttl_state[] = {"STATE_UNSPECIFIED", "CREATING", "ACTIVE", "NEEDS_REPAIR"};
static const char *const k_ga_change_type[] = {"CHANGE_TYPE_UNSPECIFIED", "ADD", "REMOVE"};
static const char *const k_ga_text_index_type[] = {"TEXT_INDEX_TYPE_UNSPECIFIED", "TOKENIZED"};
static const char *const k_ga_text_match_type[] = {"TEXT_MATCH_TYPE_UNSPECIFIED", "MATCH_GLOBALLY"};

static const ga_field_t k_ga_progress_f[] = {GA_F("estimatedWork", 1U, GA_INT64), GA_F("completedWork", 2U, GA_INT64)};
GA_MSG_DEF(k_ga_progress, GA_URL "Progress", k_ga_progress_f);

static const ga_field_t k_ga_database_f[] = {
    GA_F("name", 1U, GA_STR),
    GA_F("uid", 3U, GA_STR),
    GA_F("createTime", 5U, GA_TS),
    GA_F("updateTime", 6U, GA_TS),
    GA_F("deleteTime", 7U, GA_TS),
    GA_F("locationId", 9U, GA_STR),
    GA_E("type", 10U, k_ga_db_type),
    GA_E("concurrencyMode", 15U, k_ga_concurrency),
    GA_F("versionRetentionPeriod", 17U, GA_DUR),
    GA_F("earliestVersionTime", 18U, GA_TS),
    GA_E("appEngineIntegrationMode", 19U, k_ga_app_engine),
    GA_F("keyPrefix", 20U, GA_STR),
    GA_E("pointInTimeRecoveryEnablement", 21U, k_ga_pitr),
    GA_E("deleteProtectionState", 22U, k_ga_delete_protection),
    GA_F("previousId", 25U, GA_STR),
    GA_E("databaseEdition", 28U, k_ga_edition),
    {"freeTier", 30U, GA_BOOL, false, true, NULL, NULL, 0U},
    GA_E("realtimeUpdatesMode", 31U, k_ga_realtime),
    GA_E("firestoreDataAccessMode", 33U, k_ga_access),
    GA_E("mongodbCompatibleDataAccessMode", 34U, k_ga_access),
    GA_F("etag", 99U, GA_STR),
};
GA_MSG_DEF(k_ga_database, GA_URL "Database", k_ga_database_f);

static const ga_msg_t k_ga_empty = {"type.googleapis.com/google.protobuf.Empty", NULL, 0U};
static const ga_field_t k_ga_vector_f[] = {GA_F("dimension", 1U, GA_INT32), GA_M("flat", 2U, k_ga_empty)};
GA_MSG_DEF(k_ga_vector, GA_URL "Index.IndexField.VectorConfig", k_ga_vector_f);
static const ga_field_t k_ga_text_index_spec_f[] = {GA_E("indexType", 1U, k_ga_text_index_type),
                                                    GA_E("matchType", 2U, k_ga_text_match_type)};
GA_MSG_DEF(k_ga_text_index_spec, GA_URL "Index.IndexField.SearchConfig.SearchTextIndexSpec", k_ga_text_index_spec_f);
static const ga_field_t k_ga_text_spec_f[] = {GA_RM("indexSpecs", 1U, k_ga_text_index_spec)};
GA_MSG_DEF(k_ga_text_spec, GA_URL "Index.IndexField.SearchConfig.SearchTextSpec", k_ga_text_spec_f);
static const ga_field_t k_ga_geo_spec_f[] = {GA_F("geoJsonIndexingDisabled", 1U, GA_BOOL)};
GA_MSG_DEF(k_ga_geo_spec, GA_URL "Index.IndexField.SearchConfig.SearchGeoSpec", k_ga_geo_spec_f);
static const ga_field_t k_ga_search_f[] = {GA_M("textSpec", 1U, k_ga_text_spec), GA_M("geoSpec", 2U, k_ga_geo_spec)};
GA_MSG_DEF(k_ga_search, GA_URL "Index.IndexField.SearchConfig", k_ga_search_f);
static const ga_field_t k_ga_index_field_f[] = {
    GA_F("fieldPath", 1U, GA_STR),
    GA_E("order", 2U, k_ga_order),
    GA_E("arrayConfig", 3U, k_ga_array_config),
    GA_M("vectorConfig", 4U, k_ga_vector),
    GA_M("searchConfig", 5U, k_ga_search),
};
GA_MSG_DEF(k_ga_index_field, GA_URL "Index.IndexField", k_ga_index_field_f);
static const ga_field_t k_ga_search_options_f[] = {GA_F("textLanguage", 1U, GA_STR),
                                                   GA_F("textLanguageOverrideFieldPath", 2U, GA_STR)};
GA_MSG_DEF(k_ga_search_options, GA_URL "Index.SearchIndexOptions", k_ga_search_options_f);
static const ga_field_t k_ga_index_f[] = {
    GA_F("name", 1U, GA_STR),
    GA_E("queryScope", 2U, k_ga_query_scope),
    GA_RM("fields", 3U, k_ga_index_field),
    GA_E("state", 4U, k_ga_index_state),
    GA_E("apiScope", 5U, k_ga_api_scope),
    GA_E("density", 6U, k_ga_density),
    GA_F("multikey", 7U, GA_BOOL),
    GA_F("shardCount", 8U, GA_INT32),
    GA_M("searchIndexOptions", 9U, k_ga_search_options),
    GA_F("unique", 10U, GA_BOOL),
};
GA_MSG_DEF(k_ga_index, GA_URL "Index", k_ga_index_f);

static const ga_field_t k_ga_index_config_f[] = {GA_RM("indexes", 1U, k_ga_index), GA_F("usesAncestorConfig", 2U, GA_BOOL),
                                                 GA_F("ancestorField", 3U, GA_STR), GA_F("reverting", 4U, GA_BOOL)};
GA_MSG_DEF(k_ga_index_config, GA_URL "Field.IndexConfig", k_ga_index_config_f);
static const ga_field_t k_ga_ttl_config_f[] = {GA_E("state", 1U, k_ga_ttl_state), GA_F("expirationOffset", 3U, GA_DUR)};
GA_MSG_DEF(k_ga_ttl_config, GA_URL "Field.TtlConfig", k_ga_ttl_config_f);
static const ga_field_t k_ga_field_f[] = {GA_F("name", 1U, GA_STR), GA_M("indexConfig", 2U, k_ga_index_config),
                                          GA_M("ttlConfig", 3U, k_ga_ttl_config)};
GA_MSG_DEF(k_ga_field, GA_URL "Field", k_ga_field_f);

/* The reference field_body forwards TTL presence only, even when the wire message carries an offset. */
static const ga_field_t k_ga_field_patch_f[] = {GA_F("name", 1U, GA_STR), GA_M("indexConfig", 2U, k_ga_index_config),
                                                GA_M("ttlConfig", 3U, k_ga_empty)};
GA_MSG_DEF(k_ga_field_patch, GA_URL "Field", k_ga_field_patch_f);

static const ga_field_t k_ga_index_delta_f[] = {GA_E("changeType", 1U, k_ga_change_type), GA_M("index", 2U, k_ga_index)};
GA_MSG_DEF(k_ga_index_delta, GA_URL "FieldOperationMetadata.IndexConfigDelta", k_ga_index_delta_f);
static const ga_field_t k_ga_ttl_delta_f[] = {GA_E("changeType", 1U, k_ga_change_type),
                                              GA_F("expirationOffset", 3U, GA_DUR)};
GA_MSG_DEF(k_ga_ttl_delta, GA_URL "FieldOperationMetadata.TtlConfigDelta", k_ga_ttl_delta_f);
static const ga_field_t k_ga_field_op_f[] = {
    GA_F("startTime", 1U, GA_TS),          GA_F("endTime", 2U, GA_TS),
    GA_F("field", 3U, GA_STR),             GA_RM("indexConfigDeltas", 4U, k_ga_index_delta),
    GA_E("state", 5U, k_ga_operation_state), GA_M("progressDocuments", 6U, k_ga_progress),
    GA_M("progressBytes", 7U, k_ga_progress), GA_M("ttlConfigDelta", 8U, k_ga_ttl_delta),
};
GA_MSG_DEF(k_ga_field_op, GA_URL "FieldOperationMetadata", k_ga_field_op_f);
static const ga_field_t k_ga_index_op_f[] = {
    GA_F("startTime", 1U, GA_TS),          GA_F("endTime", 2U, GA_TS),
    GA_F("index", 3U, GA_STR),             GA_E("state", 4U, k_ga_operation_state),
    GA_M("progressDocuments", 5U, k_ga_progress), GA_M("progressBytes", 6U, k_ga_progress),
};
GA_MSG_DEF(k_ga_index_op, GA_URL "IndexOperationMetadata", k_ga_index_op_f);
static const ga_field_t k_ga_export_op_f[] = {
    GA_F("startTime", 1U, GA_TS),           GA_F("endTime", 2U, GA_TS),
    GA_E("operationState", 3U, k_ga_operation_state), GA_M("progressDocuments", 4U, k_ga_progress),
    GA_M("progressBytes", 5U, k_ga_progress), GA_R("collectionIds", 6U, GA_STR),
    GA_F("outputUriPrefix", 7U, GA_STR),    GA_R("namespaceIds", 8U, GA_STR),
    GA_F("snapshotTime", 9U, GA_TS),
};
GA_MSG_DEF(k_ga_export_op, GA_URL "ExportDocumentsMetadata", k_ga_export_op_f);
static const ga_field_t k_ga_import_op_f[] = {
    GA_F("startTime", 1U, GA_TS),           GA_F("endTime", 2U, GA_TS),
    GA_E("operationState", 3U, k_ga_operation_state), GA_M("progressDocuments", 4U, k_ga_progress),
    GA_M("progressBytes", 5U, k_ga_progress), GA_R("collectionIds", 6U, GA_STR),
    GA_F("inputUriPrefix", 7U, GA_STR),     GA_R("namespaceIds", 8U, GA_STR),
};
GA_MSG_DEF(k_ga_import_op, GA_URL "ImportDocumentsMetadata", k_ga_import_op_f);
static const ga_field_t k_ga_bulk_delete_op_f[] = {
    GA_F("startTime", 1U, GA_TS),           GA_F("endTime", 2U, GA_TS),
    GA_E("operationState", 3U, k_ga_operation_state), GA_M("progressDocuments", 4U, k_ga_progress),
    GA_M("progressBytes", 5U, k_ga_progress), GA_R("collectionIds", 6U, GA_STR),
    GA_R("namespaceIds", 7U, GA_STR),       GA_F("snapshotTime", 8U, GA_TS),
};
GA_MSG_DEF(k_ga_bulk_delete_op, GA_URL "BulkDeleteDocumentsMetadata", k_ga_bulk_delete_op_f);
static const ga_field_t k_ga_export_response_f[] = {GA_F("outputUriPrefix", 1U, GA_STR)};
GA_MSG_DEF(k_ga_export_response, GA_URL "ExportDocumentsResponse", k_ga_export_response_f);
static const ga_msg_t k_ga_empty_any[] = {
    {GA_URL "BulkDeleteDocumentsResponse", NULL, 0U},
    {GA_URL "CreateDatabaseMetadata", NULL, 0U},
    {GA_URL "UpdateDatabaseMetadata", NULL, 0U},
    {GA_URL "DeleteDatabaseMetadata", NULL, 0U},
};

/* The messages an `Any` may carry (`pack`). */
static const ga_msg_t *const k_ga_any_types[] = {
    &k_ga_database,   &k_ga_index,      &k_ga_field,        &k_ga_field_op,       &k_ga_index_op,
    &k_ga_export_op,  &k_ga_import_op,  &k_ga_bulk_delete_op, &k_ga_export_response, &k_ga_empty,
    &k_ga_empty_any[0], &k_ga_empty_any[1], &k_ga_empty_any[2], &k_ga_empty_any[3],
};

static const ga_field_t k_ga_status_f[] = {GA_F("code", 1U, GA_INT32), GA_F("message", 2U, GA_STR)};
GA_MSG_DEF(k_ga_status, "type.googleapis.com/google.rpc.Status", k_ga_status_f);
static const ga_field_t k_ga_operation_f[] = {GA_F("name", 1U, GA_STR), GA_F("metadata", 2U, GA_ANY),
                                              GA_F("done", 3U, GA_BOOL), GA_M("error", 4U, k_ga_status),
                                              GA_F("response", 5U, GA_ANY)};
GA_MSG_DEF(k_ga_operation, "type.googleapis.com/google.longrunning.Operation", k_ga_operation_f);

static const ga_field_t k_ga_list_databases_f[] = {GA_RM("databases", 1U, k_ga_database), GA_R("unreachable", 3U, GA_STR)};
GA_MSG_DEF(k_ga_list_databases, GA_URL "ListDatabasesResponse", k_ga_list_databases_f);
static const ga_field_t k_ga_list_indexes_f[] = {GA_RM("indexes", 1U, k_ga_index), GA_F("nextPageToken", 2U, GA_STR)};
GA_MSG_DEF(k_ga_list_indexes, GA_URL "ListIndexesResponse", k_ga_list_indexes_f);
static const ga_field_t k_ga_list_fields_f[] = {GA_RM("fields", 1U, k_ga_field), GA_F("nextPageToken", 2U, GA_STR)};
GA_MSG_DEF(k_ga_list_fields, GA_URL "ListFieldsResponse", k_ga_list_fields_f);
static const ga_field_t k_ga_list_operations_f[] = {GA_RM("operations", 1U, k_ga_operation),
                                                    GA_F("nextPageToken", 2U, GA_STR)};
GA_MSG_DEF(k_ga_list_operations, "type.googleapis.com/google.longrunning.ListOperationsResponse", k_ga_list_operations_f);

/* The bodies of the requests that carry one (`ExportDocumentsRequest` and the like, without their name). */
static const ga_field_t k_ga_export_req_f[] = {GA_R("collectionIds", 2U, GA_STR), GA_F("outputUriPrefix", 3U, GA_STR),
                                               GA_R("namespaceIds", 4U, GA_STR), GA_F("snapshotTime", 5U, GA_TS)};
GA_MSG_DEF(k_ga_export_req, GA_URL "ExportDocumentsRequest", k_ga_export_req_f);
static const ga_field_t k_ga_import_req_f[] = {GA_R("collectionIds", 2U, GA_STR), GA_F("inputUriPrefix", 3U, GA_STR),
                                               GA_R("namespaceIds", 4U, GA_STR)};
GA_MSG_DEF(k_ga_import_req, GA_URL "ImportDocumentsRequest", k_ga_import_req_f);
static const ga_field_t k_ga_bulk_delete_req_f[] = {GA_R("collectionIds", 2U, GA_STR), GA_R("namespaceIds", 3U, GA_STR)};
GA_MSG_DEF(k_ga_bulk_delete_req, GA_URL "BulkDeleteDocumentsRequest", k_ga_bulk_delete_req_f);

/* --- JSON -> protobuf (the answers) --- */

static bool ga_encode(const ga_msg_t *m, const femu_json_val_t *obj, ga_buf_t *out, uint32_t depth);

static long ga_enum_number(const ga_field_t *f, const femu_json_val_t *v) {
  if (v->kind == FEMU_JSON_INT64) return v->u.int64_val >= 0 && v->u.int64_val <= INT32_MAX ? (long)v->u.int64_val : 0L;
  if (v->kind != FEMU_JSON_STRING) return 0L;
  for (size_t i = 0U; i < f->name_count; i++) {
    if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr(f->names[i]))) return (long)i;
  }
  return 0L;
}

/* An int64 written as a JSON string (or a number). */
static bool ga_json_int64(const femu_json_val_t *v, int64_t *out) {
  if (v->kind == FEMU_JSON_INT64) {
    *out = v->u.int64_val;
    return true;
  }
  if (v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U || v->u.str_val.len > 20U) return false;
  char tmp[24];
  memcpy(tmp, v->u.str_val.ptr, v->u.str_val.len);
  tmp[v->u.str_val.len] = '\0';
  char *end = NULL;
  long long n = strtoll(tmp, &end, 10);
  if (end == NULL || *end != '\0') return false;
  *out = (int64_t)n;
  return true;
}

static void ga_put_seconds_nanos(ga_buf_t *b, uint32_t no, int64_t seconds, int32_t nanos) {
  ga_buf_t m = {0};
  if (seconds != 0) {
    ga_tag(&m, 1U, 0U);
    ga_varint(&m, (uint64_t)seconds);
  }
  if (nanos != 0) {
    ga_tag(&m, 2U, 0U);
    ga_varint(&m, (uint64_t)(int64_t)nanos);
  }
  ga_msg_field(b, no, &m);
}

/* `"<s>[.<f>]s"` -> seconds and nanos. */
static bool ga_parse_duration(femu_slice_t s, int64_t *seconds, int32_t *nanos) {
  size_t i = 0U;
  bool neg = false;
  if (i < s.len && s.ptr[i] == '-') {
    neg = true;
    i++;
  }
  int64_t sec = 0;
  size_t digits = 0U;
  while (i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9' && digits < 12U) {
    sec = sec * 10 + (s.ptr[i++] - '0');
    digits++;
  }
  if (digits == 0U) return false;
  int32_t ns = 0;
  if (i < s.len && s.ptr[i] == '.') {
    i++;
    size_t f = 0U;
    while (i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9' && f < 9U) {
      ns = ns * 10 + (s.ptr[i++] - '0');
      f++;
    }
    if (f == 0U) return false;
    while (f++ < 9U) ns *= 10;
  }
  if (i + 1U != s.len || s.ptr[i] != 's') return false;
  *seconds = neg ? -sec : sec;
  *nanos = neg ? -ns : ns;
  return true;
}

static bool ga_encode_value(const ga_field_t *f, const femu_json_val_t *v, ga_buf_t *out, uint32_t depth) {
  switch (f->kind) {
    case GA_STR:
      if (v->kind == FEMU_JSON_STRING && v->u.str_val.len > 0U) ga_len_field(out, f->no, v->u.str_val.ptr, v->u.str_val.len);
      return true;
    case GA_BOOL:
      if (v->kind == FEMU_JSON_BOOL && (v->u.bool_val || f->optional)) {
        ga_tag(out, f->no, 0U);
        ga_varint(out, v->u.bool_val ? 1U : 0U);
      }
      return true;
    case GA_INT32:
      if (v->kind == FEMU_JSON_INT64 && v->u.int64_val != 0) {
        ga_tag(out, f->no, 0U);
        ga_varint(out, (uint64_t)v->u.int64_val);
      }
      return true;
    case GA_INT64: {
      int64_t n = 0;
      if (ga_json_int64(v, &n) && n != 0) {
        ga_tag(out, f->no, 0U);
        ga_varint(out, (uint64_t)n);
      }
      return true;
    }
    case GA_ENUM: {
      long n = ga_enum_number(f, v);
      if (n != 0L) {
        ga_tag(out, f->no, 0U);
        ga_varint(out, (uint64_t)n);
      }
      return true;
    }
    case GA_MSG: {
      if (v->kind != FEMU_JSON_OBJECT) return true;
      ga_buf_t m = {0};
      bool ok = ga_encode(f->msg, v, &m, depth + 1U);
      ga_msg_field(out, f->no, &m);
      return ok;
    }
    case GA_TS: {
      if (v->kind != FEMU_JSON_STRING) return true;
      femu_i128_t at;
      if (femu_parse_rfc3339(v->u.str_val, &at, NULL) != FEMU_CLOCK_OK) return true;
      __int128 raw = femu_i128_to_native(at);
      __int128 q = raw / 1000000000, r = raw % 1000000000;
      if (r < 0) {
        r += 1000000000;
        q -= 1;
      }
      ga_put_seconds_nanos(out, f->no, (int64_t)q, (int32_t)r);
      return true;
    }
    case GA_DUR: {
      int64_t s = 0;
      int32_t ns = 0;
      if (v->kind == FEMU_JSON_STRING && ga_parse_duration(v->u.str_val, &s, &ns)) ga_put_seconds_nanos(out, f->no, s, ns);
      return true;
    }
    case GA_ANY: {
      if (v->kind != FEMU_JSON_OBJECT) return true;
      const femu_json_val_t *t = femu_json_object_get(v, femu_slice_from_cstr("@type"));
      if (t == NULL || t->kind != FEMU_JSON_STRING) return true;
      const ga_msg_t *m = NULL;
      for (size_t i = 0U; i < GA_N(k_ga_any_types); i++) {
        if (femu_slice_eq(t->u.str_val, femu_slice_from_cstr(k_ga_any_types[i]->type_url))) m = k_ga_any_types[i];
      }
      if (m == NULL) return true;
      ga_buf_t value = {0}, any = {0};
      bool ok = ga_encode(m, v, &value, depth + 1U);
      ga_len_field(&any, 1U, t->u.str_val.ptr, t->u.str_val.len);
      ga_msg_field(&any, 2U, &value);
      ga_msg_field(out, f->no, &any);
      return ok;
    }
    case GA_MASK:
      return true;
  }
  return true;
}

static bool ga_encode(const ga_msg_t *m, const femu_json_val_t *obj, ga_buf_t *out, uint32_t depth) {
  if (depth > 16U || obj->kind != FEMU_JSON_OBJECT) return depth <= 16U;
  for (size_t i = 0U; i < m->count; i++) {
    const ga_field_t *f = &m->fields[i];
    const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(f->json));
    if (v == NULL) continue;
    if (f->repeated) {
      if (v->kind != FEMU_JSON_ARRAY) continue;
      for (size_t k = 0U; k < v->u.array_val.count; k++) {
        const femu_json_val_t *item = &v->u.array_val.items[k];
        /* A repeated string keeps an empty element (it is a position, not an absent value). */
        if (f->kind == GA_STR && item->kind == FEMU_JSON_STRING && item->u.str_val.len == 0U) {
          ga_len_field(out, f->no, "", 0U);
        } else if (!ga_encode_value(f, item, out, depth)) {
          return false;
        }
      }
    } else if (!ga_encode_value(f, v, out, depth)) {
      return false;
    }
  }
  return !out->oom;
}

/* --- protobuf -> JSON (the requests' bodies) --- */

/* One occurrence of a field: its wire type and its varint or its bytes. */
typedef struct {
  uint32_t wt;
  uint64_t varint;
  femu_slice_t bytes;
} ga_wire_t;

/* The next occurrence of field `no` in `pb` at or after `*pos`; `*pos` moves past it. */
static int ga_next(femu_slice_t pb, uint32_t no, uint32_t *pos, ga_wire_t *out) {
  uint8_t *buf = (uint8_t *)(uintptr_t)pb.ptr;
  uint32_t lim = (uint32_t)pb.len;
  while (*pos < lim) {
    uint32_t fno = 0U, next = 0U;
    uint8_t wt = 0U;
    if (FemuPbWire_pb_read_tag(buf, lim, *pos, lim, &fno, &wt, &next) != 0U) return -1;
    uint32_t p = next;
    if (wt == 2U) {
      uint32_t s = 0U, e = 0U;
      if (FemuPbWire_pb_read_len_delim(buf, lim, p, lim, &s, &e) != 0U) return -1;
      *pos = e;
      if (fno == no) {
        out->wt = 2U;
        out->bytes = femu_slice_from_bytes(pb.ptr + s, (size_t)(e - s));
        return 1;
      }
    } else if (wt == 0U) {
      uint64_t v = 0U;
      uint32_t e = 0U;
      if (FemuPbWire_pb_read_varint64(buf, lim, p, lim, &v, &e) != 0U) return -1;
      *pos = e;
      if (fno == no) {
        out->wt = 0U;
        out->varint = v;
        return 1;
      }
    } else {
      uint32_t e = 0U;
      if (FemuPbWire_pb_skip_payload(buf, lim, wt, p, lim, &e) != 0U) return -1;
      *pos = e;
      if (fno == no) return -1; /* no field here has a fixed-width wire type */
    }
  }
  return 0;
}

/* Whether `pb` is well-formed protobuf at its top level. */
static bool ga_well_formed(femu_slice_t pb) {
  uint32_t pos = 0U;
  ga_wire_t w;
  return ga_next(pb, 0U, &pos, &w) == 0; /* field 0 never occurs */
}

static bool ga_decode(const ga_msg_t *m, femu_slice_t pb, ga_buf_t *out, uint32_t depth);

static bool ga_decode_value(const ga_field_t *f, const ga_wire_t *w, ga_buf_t *out, uint32_t depth) {
  char tmp[64];
  bool varint = w->wt == 0U;
  switch (f->kind) {
    case GA_STR:
      return !varint && ga_json_str(out, w->bytes);
    case GA_BOOL:
      if (!varint) return false;
      ga_puts(out, w->varint != 0U ? "true" : "false");
      return true;
    case GA_INT32:
      if (!varint) return false;
      (void)snprintf(tmp, sizeof(tmp), "%" PRId32, (int32_t)(uint32_t)w->varint);
      ga_puts(out, tmp);
      return true;
    case GA_INT64:
      if (!varint) return false;
      (void)snprintf(tmp, sizeof(tmp), "\"%" PRId64 "\"", (int64_t)w->varint);
      ga_puts(out, tmp);
      return true;
    case GA_ENUM:
      if (!varint) return false;
      if (w->varint < f->name_count) {
        ga_byte(out, '"');
        ga_puts(out, f->names[w->varint]);
        ga_byte(out, '"');
      } else {
        (void)snprintf(tmp, sizeof(tmp), "%" PRId32, (int32_t)(uint32_t)w->varint);
        ga_puts(out, tmp);
      }
      return true;
    case GA_MSG:
      return !varint && ga_decode(f->msg, w->bytes, out, depth + 1U);
    case GA_TS:
    case GA_DUR: {
      if (varint) return false;
      uint32_t pos = 0U;
      ga_wire_t s = {0U, 0U, {NULL, 0U}}, n = {0U, 0U, {NULL, 0U}};
      int64_t seconds = 0;
      int32_t nanos = 0;
      int rc;
      while ((rc = ga_next(w->bytes, 1U, &pos, &s)) == 1) seconds = (int64_t)s.varint;
      if (rc < 0 || s.wt != 0U) return false;
      pos = 0U;
      while ((rc = ga_next(w->bytes, 2U, &pos, &n)) == 1) nanos = (int32_t)(uint32_t)n.varint;
      if (rc < 0 || n.wt != 0U) return false;
      if (f->kind == GA_TS) {
        if (nanos < 0 || nanos > 999999999) return false;
        char ts[FEMU_RFC3339_MAX_BYTES];
        if (femu_format_rfc3339(femu_i128_from_sec_nanos(seconds, (uint32_t)nanos), true, ts, NULL) != FEMU_CLOCK_OK) {
          return false;
        }
        ga_byte(out, '"');
        ga_puts(out, ts);
        ga_byte(out, '"');
      } else {
        if (nanos <= -1000000000 || nanos >= 1000000000 || (seconds < 0 && nanos > 0) || (seconds > 0 && nanos < 0)) {
          return false;
        }
        bool neg = seconds < 0 || nanos < 0;
        uint64_t s_abs = seconds < 0 ? (uint64_t)0 - (uint64_t)seconds : (uint64_t)seconds;
        uint32_t n_abs = (uint32_t)(nanos < 0 ? -nanos : nanos);
        if (n_abs == 0U) {
          (void)snprintf(tmp, sizeof(tmp), "\"%s%" PRIu64 "s\"", neg ? "-" : "", s_abs);
        } else {
          (void)snprintf(tmp, sizeof(tmp), "\"%s%" PRIu64 ".%09" PRIu32 "s\"", neg ? "-" : "", s_abs, n_abs);
        }
        ga_puts(out, tmp);
      }
      return true;
    }
    case GA_ANY:
    case GA_MASK:
      return false;
  }
  return false;
}

static bool ga_decode(const ga_msg_t *m, femu_slice_t pb, ga_buf_t *out, uint32_t depth) {
  if (depth > 16U || !ga_well_formed(pb)) return false;
  ga_byte(out, '{');
  bool first = true;
  for (size_t i = 0U; i < m->count; i++) {
    const ga_field_t *f = &m->fields[i];
    uint32_t pos = 0U;
    ga_wire_t w;
    int rc;
    size_t seen = 0U;
    if (f->repeated) {
      while ((rc = ga_next(pb, f->no, &pos, &w)) == 1) {
        if (seen == 0U) {
          if (!first) ga_byte(out, ',');
          ga_json_str(out, femu_slice_from_cstr(f->json));
          ga_puts(out, ":[");
        } else {
          ga_byte(out, ',');
        }
        if (!ga_decode_value(f, &w, out, depth)) return false;
        seen++;
      }
      if (rc < 0) return false;
      if (seen > 0U) {
        ga_byte(out, ']');
        first = false;
      }
    } else {
      /* The last occurrence wins. */
      ga_wire_t last;
      while ((rc = ga_next(pb, f->no, &pos, &w)) == 1) {
        last = w;
        seen++;
      }
      if (rc < 0) return false;
      if (seen > 0U) {
        if (!first) ga_byte(out, ',');
        ga_json_str(out, femu_slice_from_cstr(f->json));
        ga_byte(out, ':');
        if (!ga_decode_value(f, &last, out, depth)) return false;
        first = false;
      }
    }
  }
  ga_byte(out, '}');
  return !out->oom;
}

/* --- The methods --- */

typedef enum { GA_PROJECT, GA_DATABASE, GA_COLLECTION_GROUP, GA_INDEX, GA_FIELD, GA_USER_CREDS, GA_OPERATION } ga_resource_t;

typedef enum {
  GA_BODY_NONE,
  GA_BODY_FIELD, /* the message in `body_field` (`body_msg`) */
  GA_BODY_REST,  /* the request without its name (`body_msg`) */
  GA_BODY_EMPTY  /* `{}` */
} ga_body_t;

typedef struct {
  const char *param;
  uint32_t no;
  ga_kind_t kind; /* GA_STR, GA_INT32, GA_BOOL or GA_MASK */
  bool always;    /* written even when empty or zero (`ListIndexes` `pageSize`) */
} ga_query_t;

typedef struct {
  const char *service;
  const char *rpc;
  const char *http;
  uint32_t name_holder; /* 0, or the field holding the message whose field 1 is the name */
  uint32_t name_no;
  ga_resource_t resource;
  const char *suffix;
  ga_body_t body;
  uint32_t body_field;
  const ga_msg_t *body_msg;
  ga_query_t query[3];
  const ga_msg_t *response; /* NULL: `google.protobuf.Empty` */
} ga_method_t;

#define GA_ADMIN "google.firestore.admin.v1.FirestoreAdmin"
#define GA_LRO "google.longrunning.Operations"
#define GA_Q_NONE {{NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}
#define GA_Q_LIST(f, s, t, always)                                                                                    \
  {{"filter", f, GA_STR, false}, {"pageToken", t, GA_STR, false}, {(always) ? "pageSize" : NULL, s, GA_INT32, true}}

/* UserCreds requests share the collection's refusal, even when the RPC names an individual credential. */
#define GA_CREDS(rpc, kind) {GA_ADMIN, rpc, "GET", 0U, 1U, kind, "/userCreds", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, NULL}

static const ga_method_t k_ga_methods[] = {
    {GA_ADMIN, "CreateIndex", "POST", 0U, 1U, GA_COLLECTION_GROUP, "/indexes", GA_BODY_FIELD, 2U, &k_ga_index, GA_Q_NONE,
     &k_ga_operation},
    {GA_ADMIN, "ListIndexes", "GET", 0U, 1U, GA_COLLECTION_GROUP, "/indexes", GA_BODY_NONE, 0U, NULL,
     GA_Q_LIST(2U, 3U, 4U, true), &k_ga_list_indexes},
    {GA_ADMIN, "GetIndex", "GET", 0U, 1U, GA_INDEX, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, &k_ga_index},
    {GA_ADMIN, "DeleteIndex", "DELETE", 0U, 1U, GA_INDEX, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, NULL},
    {GA_ADMIN, "GetField", "GET", 0U, 1U, GA_FIELD, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, &k_ga_field},
    {GA_ADMIN, "UpdateField", "PATCH", 1U, 1U, GA_FIELD, "", GA_BODY_FIELD, 1U, &k_ga_field_patch,
     {{"updateMask", 2U, GA_MASK, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}, &k_ga_operation},
    {GA_ADMIN, "ListFields", "GET", 0U, 1U, GA_COLLECTION_GROUP, "/fields", GA_BODY_NONE, 0U, NULL,
     GA_Q_LIST(2U, 3U, 4U, false), &k_ga_list_fields},
    {GA_ADMIN, "ExportDocuments", "POST", 0U, 1U, GA_DATABASE, ":exportDocuments", GA_BODY_REST, 0U, &k_ga_export_req,
     GA_Q_NONE, &k_ga_operation},
    {GA_ADMIN, "ImportDocuments", "POST", 0U, 1U, GA_DATABASE, ":importDocuments", GA_BODY_REST, 0U, &k_ga_import_req,
     GA_Q_NONE, &k_ga_operation},
    {GA_ADMIN, "BulkDeleteDocuments", "POST", 0U, 1U, GA_DATABASE, ":bulkDeleteDocuments", GA_BODY_REST, 0U,
     &k_ga_bulk_delete_req, GA_Q_NONE, &k_ga_operation},
    {GA_ADMIN, "CreateDatabase", "POST", 0U, 1U, GA_PROJECT, "/databases", GA_BODY_FIELD, 2U, &k_ga_database,
     {{"databaseId", 3U, GA_STR, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}, &k_ga_operation},
    {GA_ADMIN, "GetDatabase", "GET", 0U, 1U, GA_DATABASE, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, &k_ga_database},
    {GA_ADMIN, "ListDatabases", "GET", 0U, 1U, GA_PROJECT, "/databases", GA_BODY_NONE, 0U, NULL,
     {{"showDeleted", 4U, GA_BOOL, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}, &k_ga_list_databases},
    {GA_ADMIN, "UpdateDatabase", "PATCH", 1U, 1U, GA_DATABASE, "", GA_BODY_FIELD, 1U, &k_ga_database,
     {{"updateMask", 2U, GA_MASK, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}, &k_ga_operation},
    {GA_ADMIN, "DeleteDatabase", "DELETE", 0U, 1U, GA_DATABASE, "", GA_BODY_NONE, 0U, NULL,
     {{"etag", 3U, GA_STR, false}, {NULL, 0U, GA_STR, false}, {NULL, 0U, GA_STR, false}}, &k_ga_operation},
    GA_CREDS("CreateUserCreds", GA_DATABASE),
    GA_CREDS("GetUserCreds", GA_USER_CREDS),
    GA_CREDS("ListUserCreds", GA_DATABASE),
    GA_CREDS("EnableUserCreds", GA_USER_CREDS),
    GA_CREDS("DisableUserCreds", GA_USER_CREDS),
    GA_CREDS("ResetUserPassword", GA_USER_CREDS),
    GA_CREDS("DeleteUserCreds", GA_USER_CREDS),
    {GA_LRO, "ListOperations", "GET", 0U, 4U, GA_DATABASE, "/operations", GA_BODY_NONE, 0U, NULL,
     GA_Q_LIST(1U, 2U, 3U, false), &k_ga_list_operations},
    {GA_LRO, "GetOperation", "GET", 0U, 1U, GA_OPERATION, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, &k_ga_operation},
    {GA_LRO, "DeleteOperation", "DELETE", 0U, 1U, GA_OPERATION, "", GA_BODY_NONE, 0U, NULL, GA_Q_NONE, NULL},
    {GA_LRO, "CancelOperation", "POST", 0U, 1U, GA_OPERATION, ":cancel", GA_BODY_EMPTY, 0U, NULL, GA_Q_NONE, NULL},
};

/* The segments of each kind of name: a literal collection, or NULL for an id (`Kind::shape`). */
static const char *const k_ga_shape_project[] = {"projects", NULL};
static const char *const k_ga_shape_database[] = {"projects", NULL, "databases", NULL};
static const char *const k_ga_shape_group[] = {"projects", NULL, "databases", NULL, "collectionGroups", NULL};
static const char *const k_ga_shape_index[] = {"projects", NULL, "databases", NULL, "collectionGroups", NULL, "indexes", NULL};
static const char *const k_ga_shape_field[] = {"projects", NULL, "databases", NULL, "collectionGroups", NULL, "fields", NULL};
static const char *const k_ga_shape_creds[] = {"projects", NULL, "databases", NULL, "userCreds", NULL};
static const char *const k_ga_shape_operation[] = {"projects", NULL, "databases", NULL, "operations", NULL};

static const char *ga_noun(ga_resource_t r, const char *const **shape, size_t *count) {
  switch (r) {
    case GA_PROJECT:
      *shape = k_ga_shape_project;
      *count = GA_N(k_ga_shape_project);
      return "project";
    case GA_DATABASE:
      *shape = k_ga_shape_database;
      *count = GA_N(k_ga_shape_database);
      return "database";
    case GA_COLLECTION_GROUP:
      *shape = k_ga_shape_group;
      *count = GA_N(k_ga_shape_group);
      return "collection group";
    case GA_INDEX:
      *shape = k_ga_shape_index;
      *count = GA_N(k_ga_shape_index);
      return "index";
    case GA_FIELD:
      *shape = k_ga_shape_field;
      *count = GA_N(k_ga_shape_field);
      return "field";
    case GA_USER_CREDS:
      *shape = k_ga_shape_creds;
      *count = GA_N(k_ga_shape_creds);
      return "user credentials";
    case GA_OPERATION:
      break;
  }
  *shape = k_ga_shape_operation;
  *count = GA_N(k_ga_shape_operation);
  return "operation";
}

/* Whether the id segment `s` is non-empty and free of control characters (C0, DEL and the C1 range). */
static bool ga_id_ok(femu_slice_t s) {
  if (s.len == 0U) return false;
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c < 0x20U || c == 0x7FU) return false;
    if (c == 0xC2U && i + 1U < s.len && s.ptr[i + 1U] >= 0x80U && s.ptr[i + 1U] <= 0x9FU) return false;
  }
  return true;
}

/* Appends `s` with what would change a REST route (`%?#:\` and space) percent-encoded (`routing_safe`). */
static void ga_routing_safe(ga_buf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c == '%' || c == '?' || c == '#' || c == ':' || c == '\\' || c == ' ') {
      char tmp[4];
      (void)snprintf(tmp, sizeof(tmp), "%%%02X", (unsigned)c);
      ga_puts(b, tmp);
    } else {
      ga_byte(b, c);
    }
  }
}

/* The REST path (`/v1/<name>`) of `name` when it is a name of `kind` (`resource`); else the refusal's text. */
static bool ga_resource_path(femu_slice_t name, ga_resource_t kind, ga_buf_t *path, ga_buf_t *err) {
  const char *const *shape;
  size_t count;
  const char *noun = ga_noun(kind, &shape, &count);
  bool fits = femu_utf8_validate(name.ptr, name.len);
  size_t start = 0U, seg = 0U;
  ga_puts(path, "/v1/");
  for (size_t i = 0U; fits && i <= name.len; i++) {
    if (i < name.len && name.ptr[i] != '/') continue;
    femu_slice_t s = femu_slice_from_bytes(name.ptr + start, i - start);
    if (seg >= count) {
      fits = false;
      break;
    }
    if (shape[seg] != NULL) {
      fits = femu_slice_eq(s, femu_slice_from_cstr(shape[seg]));
    } else {
      fits = ga_id_ok(s);
    }
    /* Validate the entire credential name, but route only its database prefix. */
    if (kind != GA_USER_CREDS || seg < GA_N(k_ga_shape_database)) {
      if (seg > 0U) ga_byte(path, '/');
      ga_routing_safe(path, s);
    }
    seg++;
    start = i + 1U;
  }
  if (fits && seg == count) return true;
  /* `"{name:?} is not a valid {noun} name."` */
  if (!ga_json_str(err, name)) {
    ga_free(err);
    ga_puts(err, "The name");
  }
  ga_puts(err, " is not a valid ");
  ga_puts(err, noun);
  ga_puts(err, " name.");
  return false;
}

static void ga_percent(ga_buf_t *b, femu_slice_t v) {
  for (size_t i = 0U; i < v.len; i++) {
    uint8_t c = v.ptr[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
        c == '.' || c == '~') {
      ga_byte(b, c);
    } else {
      char tmp[4];
      (void)snprintf(tmp, sizeof(tmp), "%%%02X", (unsigned)c);
      ga_puts(b, tmp);
    }
  }
}

/* The last occurrence of field `no` of `pb` (`present` false when absent); `false` on malformed input. */
static bool ga_last(femu_slice_t pb, uint32_t no, ga_wire_t *out, bool *present) {
  uint32_t pos = 0U;
  ga_wire_t w;
  int rc;
  *present = false;
  while ((rc = ga_next(pb, no, &pos, &w)) == 1) {
    *out = w;
    *present = true;
  }
  return rc == 0;
}

/* `update_mask`: the paths camel-cased and joined with commas. */
static bool ga_mask_value(femu_slice_t mask, ga_buf_t *out) {
  uint32_t pos = 0U;
  ga_wire_t w;
  int rc;
  bool first = true;
  while ((rc = ga_next(mask, 1U, &pos, &w)) == 1) {
    if (w.wt != 2U || !femu_utf8_validate(w.bytes.ptr, w.bytes.len)) return false;
    if (!first) ga_byte(out, ',');
    first = false;
    bool upper = false;
    for (size_t i = 0U; i < w.bytes.len; i++) {
      uint8_t c = w.bytes.ptr[i];
      if (c == '_') {
        upper = true;
      } else {
        ga_byte(out, upper && c >= 'a' && c <= 'z' ? (uint8_t)(c - 'a' + 'A') : c);
        upper = false;
      }
    }
  }
  return rc == 0;
}

/* The query of `m` from `pb`. */
static bool ga_query(const ga_method_t *m, femu_slice_t pb, ga_buf_t *q) {
  for (size_t i = 0U; i < GA_N(m->query); i++) {
    const ga_query_t *p = &m->query[i];
    if (p->param == NULL) continue;
    ga_wire_t w = {0U, 0U, {NULL, 0U}};
    bool present = false;
    if (!ga_last(pb, p->no, &w, &present)) return false;
    ga_buf_t v = {0};
    if (present) {
      if ((p->kind == GA_STR || p->kind == GA_MASK) && w.wt != 2U) return false;
      if ((p->kind == GA_INT32 || p->kind == GA_BOOL) && w.wt != 0U) return false;
    }
    if (p->kind == GA_STR && present) {
      if (!femu_utf8_validate(w.bytes.ptr, w.bytes.len)) return false;
      ga_put(&v, w.bytes.ptr, w.bytes.len);
    } else if (p->kind == GA_MASK && present) {
      if (!ga_mask_value(w.bytes, &v)) {
        ga_free(&v);
        return false;
      }
    } else if (p->kind == GA_INT32 && (present || p->always)) {
      char tmp[16];
      (void)snprintf(tmp, sizeof(tmp), "%" PRId32, present ? (int32_t)(uint32_t)w.varint : 0);
      ga_puts(&v, tmp);
    } else if (p->kind == GA_BOOL && present && w.varint != 0U) {
      ga_puts(&v, "true");
    }
    if (v.len > 0U) {
      if (q->len > 0U) ga_byte(q, '&');
      ga_puts(q, p->param);
      ga_byte(q, '=');
      ga_percent(q, femu_slice_from_bytes(v.p, v.len));
    }
    bool oom = v.oom;
    ga_free(&v);
    if (oom) q->oom = true;
  }
  return true;
}

static uint32_t ga_code_of(femu_slice_t status) {
  static const struct {
    const char *name;
    uint32_t code;
  } k_codes[] = {{"CANCELLED", 1U},          {"UNKNOWN", 2U},           {"INVALID_ARGUMENT", 3U},   {"DEADLINE_EXCEEDED", 4U},
                 {"NOT_FOUND", 5U},          {"ALREADY_EXISTS", 6U},    {"PERMISSION_DENIED", 7U},  {"RESOURCE_EXHAUSTED", 8U},
                 {"FAILED_PRECONDITION", 9U}, {"ABORTED", 10U},         {"OUT_OF_RANGE", 11U},      {"UNIMPLEMENTED", 12U},
                 {"INTERNAL", 13U},          {"UNAVAILABLE", 14U},      {"UNAUTHENTICATED", 16U}};
  for (size_t i = 0U; i < GA_N(k_codes); i++) {
    if (femu_slice_eq(status, femu_slice_from_cstr(k_codes[i].name))) return k_codes[i].code;
  }
  return 2U;
}

/* `text` NUL-terminated in `arena`. */
static const char *ga_arena_text(femu_arena_t *arena, const void *text, size_t n) {
  char *s = (char *)femu_arena_alloc(arena, n + 1U);
  if (s == NULL) return "Out of memory";
  if (n > 0U) memcpy(s, text, n);
  s[n] = '\0';
  return s;
}

static bool ga_refuse(uint32_t code, const char *message, uint32_t *out_status, const char **out_message) {
  *out_status = code;
  *out_message = message;
  return true;
}

/* The REST request of one gRPC Admin request. */
typedef struct {
  const ga_method_t *m;
  ga_buf_t path, query, body;
} ga_request_t;

static void ga_request_free(ga_request_t *r) {
  ga_free(&r->path);
  ga_free(&r->query);
  ga_free(&r->body);
}

/* `r` from the request `pb` to `path`: `false` for another service; else `*out_status` 0 with `r` filled, or the
 * refusal. */
static bool ga_request(bool grpc,
                       femu_slice_t path,
                       femu_slice_t pb,
                       femu_arena_t *arena,
                       ga_request_t *r,
                       uint32_t *out_status,
                       const char **out_message) {
  memset(r, 0, sizeof(*r));
  if (path.len < 2U || path.ptr[0] != '/') return false;
  const uint8_t *slash = memchr(path.ptr + 1U, '/', path.len - 1U);
  if (slash == NULL) return false;
  femu_slice_t service = femu_slice_from_bytes(path.ptr + 1U, (size_t)(slash - path.ptr - 1U));
  femu_slice_t rpc = femu_slice_from_bytes(slash + 1U, path.len - (size_t)(slash + 1U - path.ptr));
  bool admin = femu_slice_eq(service, femu_slice_from_cstr(GA_ADMIN));
  if (!admin && !femu_slice_eq(service, femu_slice_from_cstr(GA_LRO))) return false;
  const ga_method_t *m = NULL;
  for (size_t i = 0U; i < GA_N(k_ga_methods); i++) {
    if (femu_slice_eq(service, femu_slice_from_cstr(k_ga_methods[i].service)) &&
        femu_slice_eq(rpc, femu_slice_from_cstr(k_ga_methods[i].rpc))) {
      m = &k_ga_methods[i];
    }
  }
  /* The managed infrastructure (backups, ...) and `WaitOperation` are not served. */
  if (m == NULL) return ga_refuse(FEMU_GRPC_UNIMPLEMENTED, "Method not implemented", out_status, out_message);
  if (grpc && femu_grpc_invalid_string(path, pb, arena, out_status, out_message)) return true;
  if (!ga_well_formed(pb)) return ga_refuse(FEMU_GRPC_INVALID_ARGUMENT, "Malformed request", out_status, out_message);

  /* The resource name. */
  femu_slice_t holder = pb;
  ga_wire_t w = {0U, 0U, {NULL, 0U}};
  bool present = false;
  if (m->name_holder != 0U) {
    if (!ga_last(pb, m->name_holder, &w, &present) || (present && w.wt != 2U) || (present && !ga_well_formed(w.bytes))) {
      return ga_refuse(FEMU_GRPC_INVALID_ARGUMENT, "Malformed request", out_status, out_message);
    }
    if (!present && m->body_msg == &k_ga_field_patch) return ga_refuse(FEMU_GRPC_INVALID_ARGUMENT, "field is required.", out_status, out_message);
    holder = present ? w.bytes : femu_slice_from_bytes(NULL, 0U);
  }
  femu_slice_t name = femu_slice_from_bytes(NULL, 0U);
  if (!ga_last(holder, m->name_no, &w, &present) || (present && w.wt != 2U)) {
    return ga_refuse(FEMU_GRPC_INVALID_ARGUMENT, "Malformed request", out_status, out_message);
  }
  if (present) name = w.bytes;

  r->m = m;
  ga_buf_t err = {0};
  uint32_t code = FEMU_GRPC_INVALID_ARGUMENT;
  const char *message = "Malformed request";
  bool ok = false;
  if (!ga_resource_path(name, m->resource, &r->path, &err)) {
    message = ga_arena_text(arena, err.p, err.len);
    goto refused;
  }
  ga_puts(&r->path, m->suffix);
  if (!ga_query(m, pb, &r->query)) goto refused;
  if (m->body == GA_BODY_FIELD) {
    if (!ga_last(pb, m->body_field, &w, &present) || (present && w.wt != 2U)) goto refused;
    if (!ga_decode(m->body_msg, present ? w.bytes : femu_slice_from_bytes(NULL, 0U), &r->body, 0U)) goto refused;
  } else if (m->body == GA_BODY_REST) {
    if (!ga_decode(m->body_msg, pb, &r->body, 0U)) goto refused;
  } else if (m->body == GA_BODY_EMPTY) {
    ga_puts(&r->body, "{}");
  }
  if (r->path.oom || r->query.oom || r->body.oom) {
    code = FEMU_GRPC_INTERNAL;
    message = "Out of memory";
    goto refused;
  }
  code = FEMU_GRPC_OK;
  message = "";
  ok = true;
refused:
  ga_free(&err);
  if (!ok) ga_request_free(r);
  return ga_refuse(code, message, out_status, out_message);
}

bool femu_fs_admin_grpc_rest_request(femu_slice_t path,
                                     femu_slice_t pb,
                                     femu_arena_t *arena,
                                     uint32_t *out_status,
                                     const char **out_message,
                                     const char **out_method,
                                     const char **out_path,
                                     const char **out_query,
                                     const char **out_body) {
  ga_request_t r;
  *out_method = *out_path = *out_query = *out_body = NULL;
  if (!ga_request(false, path, pb, arena, &r, out_status, out_message)) return false;
  if (*out_status == FEMU_GRPC_OK) {
    *out_method = r.m->http;
    *out_path = ga_arena_text(arena, r.path.p, r.path.len);
    *out_query = ga_arena_text(arena, r.query.p, r.query.len);
    *out_body = ga_arena_text(arena, r.body.p, r.body.len);
  }
  ga_request_free(&r);
  return true;
}

/* Every message by its type URL: the `Any` payloads, the request bodies and the answers. */
static const ga_msg_t *ga_msg_of(const char *type_url) {
  static const ga_msg_t *const k_more[] = {&k_ga_export_req,     &k_ga_import_req,    &k_ga_bulk_delete_req,
                                           &k_ga_list_databases, &k_ga_list_indexes,  &k_ga_list_fields,
                                           &k_ga_list_operations, &k_ga_operation,    &k_ga_status,
                                           &k_ga_progress,       &k_ga_index_field,   &k_ga_ttl_config};
  if (type_url == NULL) return NULL;
  for (size_t i = 0U; i < GA_N(k_ga_any_types); i++) {
    if (strcmp(type_url, k_ga_any_types[i]->type_url) == 0) return k_ga_any_types[i];
  }
  for (size_t i = 0U; i < GA_N(k_more); i++) {
    if (strcmp(type_url, k_more[i]->type_url) == 0) return k_more[i];
  }
  return NULL;
}

const char *femu_fs_admin_grpc_pb_to_json(const char *type_url, femu_slice_t pb, femu_arena_t *arena) {
  const ga_msg_t *m = ga_msg_of(type_url);
  if (m == NULL) return NULL;
  ga_buf_t out = {0};
  const char *json = ga_decode(m, pb, &out, 0U) ? ga_arena_text(arena, out.p, out.len) : NULL;
  ga_free(&out);
  return json;
}

bool femu_fs_admin_grpc_json_to_pb(const char *type_url, femu_slice_t json, femu_arena_t *arena, femu_slice_t *out_pb) {
  const ga_msg_t *m = ga_msg_of(type_url);
  femu_json_val_t root;
  *out_pb = femu_slice_from_bytes(NULL, 0U);
  if (m == NULL || femu_json_parse(json, arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) return false;
  ga_buf_t out = {0};
  bool ok = ga_encode(m, &root, &out, 0U);
  if (ok) {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, out.len + 1U);
    ok = copy != NULL;
    if (ok) {
      if (out.len > 0U) memcpy(copy, out.p, out.len);
      *out_pb = femu_slice_from_bytes(copy, out.len);
    }
  }
  ga_free(&out);
  return ok;
}

typedef struct {
  const ga_method_t *m;
  femu_arena_t *arena;
  ga_buf_t framed;
  bool encoded;
  bool encode_err;
} ga_precommit_ctx_t;

static bool ga_precommit_encode(void *vctx, femu_slice_t json_reply) {
  ga_precommit_ctx_t *p = (ga_precommit_ctx_t *)vctx;
  femu_json_val_t root;
  bool parsed = json_reply.len > 0U && femu_json_parse(json_reply, p->arena, &root) == FEMU_JSON_OK;
  ga_buf_t reply = {0};
  if (p->m->response != NULL && (!parsed || !ga_encode(p->m->response, &root, &reply, 0U))) {
    ga_free(&reply);
    p->encode_err = true;
    return false;
  }
  uint8_t head[5] = {0U, (uint8_t)(reply.len >> 24), (uint8_t)(reply.len >> 16), (uint8_t)(reply.len >> 8),
                     (uint8_t)reply.len};
  ga_put(&p->framed, head, sizeof(head));
  ga_put(&p->framed, reply.p, reply.len);
  bool oom = p->framed.oom || reply.oom;
  ga_free(&reply);
  if (oom) {
    ga_free(&p->framed);
    return false;
  }
  p->encoded = true;
  return true;
}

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
                        bool *out_mutated) {
  *out_framed = NULL;
  *out_framed_len = 0U;
  if (out_mutated != NULL) *out_mutated = false;
  ga_request_t r;
  if (!ga_request(true, path, pb, arena, &r, out_status, out_message)) return false;
  if (*out_status != FEMU_GRPC_OK) return true;
  const ga_method_t *m = r.m;
  uint32_t code = FEMU_GRPC_INTERNAL;
  const char *message = "Admin request failed";
  uint16_t status = 500U;
  femu_slice_t answer = femu_slice_from_bytes(NULL, 0U);
  bool mutated = false;
  ga_precommit_ctx_t pre = {0};
  pre.m = m;
  pre.arena = arena;
  if (!femu_fs_admin_http1_ex(svc, femu_slice_from_cstr(m->http), femu_slice_from_bytes(r.path.p, r.path.len),
                              femu_slice_from_bytes(r.query.p, r.query.len), femu_slice_from_bytes(r.body.p, r.body.len),
                              authorization, now, arena, ga_precommit_encode, &pre, &status, &answer, &mutated)) {
    ga_free(&pre.framed);
    code = FEMU_GRPC_UNIMPLEMENTED;
    message = "Method not implemented";
    goto done;
  }
  if (out_mutated != NULL) *out_mutated = mutated;
  if (status != 200U) {
    ga_free(&pre.framed);
    femu_json_val_t root;
    bool parsed = answer.len > 0U && femu_json_parse(answer, arena, &root) == FEMU_JSON_OK;
    /* The REST error (`{"error": {"code", "message", "status"}}`) as the gRPC status. */
    code = FEMU_GRPC_INTERNAL;
    message = pre.encode_err ? "Admin answer could not be encoded" : "Admin request failed";
    const femu_json_val_t *e = parsed ? femu_json_object_get(&root, femu_slice_from_cstr("error")) : NULL;
    const femu_json_val_t *st = e != NULL ? femu_json_object_get(e, femu_slice_from_cstr("status")) : NULL;
    const femu_json_val_t *msg = e != NULL ? femu_json_object_get(e, femu_slice_from_cstr("message")) : NULL;
    if (st != NULL && st->kind == FEMU_JSON_STRING) code = ga_code_of(st->u.str_val);
    if (msg != NULL && msg->kind == FEMU_JSON_STRING && !pre.encode_err) {
      message = ga_arena_text(arena, msg->u.str_val.ptr, msg->u.str_val.len);
    }
    goto done;
  }
  if (strcmp(m->suffix, "/userCreds") == 0) {
    ga_free(&pre.framed);
    message = "user credentials are not served";
    goto done;
  }
  if (pre.encoded) {
    *out_framed = pre.framed.p;
    *out_framed_len = pre.framed.len;
    code = FEMU_GRPC_OK;
    message = "";
    goto done;
  }
  femu_json_val_t root;
  bool parsed = answer.len > 0U && femu_json_parse(answer, arena, &root) == FEMU_JSON_OK;
  ga_buf_t reply = {0};
  if (m->response != NULL && (!parsed || !ga_encode(m->response, &root, &reply, 0U))) {
    ga_free(&reply);
    code = FEMU_GRPC_INTERNAL;
    message = "Admin answer could not be encoded";
    goto done;
  }
  /* One gRPC frame: an uncompressed flag and the big-endian length. */
  ga_buf_t framed = {0};
  uint8_t head[5] = {0U, (uint8_t)(reply.len >> 24), (uint8_t)(reply.len >> 16), (uint8_t)(reply.len >> 8),
                     (uint8_t)reply.len};
  ga_put(&framed, head, sizeof(head));
  ga_put(&framed, reply.p, reply.len);
  bool oom = framed.oom || reply.oom;
  ga_free(&reply);
  if (oom) {
    ga_free(&framed);
    code = FEMU_GRPC_INTERNAL;
    message = "Out of memory";
    goto done;
  }
  *out_framed = framed.p;
  *out_framed_len = framed.len;
  code = FEMU_GRPC_OK;
  message = "";
done:
  ga_request_free(&r);
  return ga_refuse(code, message, out_status, out_message);
}

bool femu_fs_admin_grpc_route(femu_server_t *srv,
                              femu_slice_t path,
                              femu_slice_t auth_hdr,
                              femu_slice_t pb_msg,
                              femu_i128_t now,
                              uint32_t *out_status,
                              const char **out_message,
                              uint8_t **out_framed,
                              size_t *out_framed_len,
                              bool *out_mutated) {
  return femu_fs_admin_grpc(&srv->services, path, auth_hdr, pb_msg, now, &srv->scratch_arena, out_status, out_message,
                            out_framed, out_framed_len, out_mutated);
}

#endif /* C2PULSE */
