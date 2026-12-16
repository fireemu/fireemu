#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_services_internal.h"
#include "femu_fault_plan.h"
#include "femu_appcheck.h"
#include "femu_bearer.h"
#include "femu_session_scope.h"
#include "femu_storage_production.h"
#include "femu_serde_json.h"
#include "femu_json_esf.h"
#include "femu_storage_quota.h"
#include "femu_storage_config.h"
#include "femu_storage_xml.h"
#include "femu_storage_disposition.h"
#include "femu_storage_versions.h"
#include "femu_storage_glob.h"
#include "femu_storage_pal.h"
#include "femu_storage_glob_cursor.h"
#include "femu_storage_marker_pal.h"
#include "femu_storage_upload_type.h"
#include "femu_storage_event.h"
#include "femu_storage_version_target.h"
#include "femu_storage_shared_put.h"
#include "femu_storage_entry.h"
#include "femu_storage_copy_empty.h"
#include "femu_storage_optional_text.h"
#include "femu_storage_list_cursor.h"
#include "femu_storage_form.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>

typedef femu_storage_blob_t se_blob_t;

static void se_session_release_spill(femu_services_t *svc, femu_storage_upload_t *u);

/* --- Storage Session Cleanup --- */

static void storage_release_upload_buf(femu_services_t *svc, femu_storage_upload_t *u) {
  se_session_release_spill(svc, u);
  size_t rel = u->cap + u->meta_json_len;
  if (rel > 0U) {
    if (svc->retained_upload_bytes >= rel) {
      svc->retained_upload_bytes -= rel;
    } else {
      svc->retained_upload_bytes = 0U;
    }
  }
  free(u->buf);
  u->buf = NULL;
  u->cap = 0U;
  free(u->meta_json);
  u->meta_json = NULL;
  u->meta_json_len = 0U;
}

static void storage_free_upload_slot(femu_services_t *svc, femu_storage_upload_t *u) {
  storage_release_upload_buf(svc, u);
  free(u->starter_auth_hdr);
  free(u->final_resp_json);
  memset(u, 0, sizeof(*u));
}

void femu_storage_clear_uploads(femu_services_t *svc) {
  if (svc == NULL) return;
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    storage_free_upload_slot(svc, &svc->uploads[i]);
  }
  svc->retained_upload_bytes = 0U;
  svc->retained_upload_spill_bytes = 0U;
}

/* --- Error Envelope Helpers (Firebase `/v0` vs GCS JSON API) --- */

static bool reply_storage_err(bool is_gcs,
                              femu_arena_t *arena,
                              uint16_t code,
                              const char *http_reason,
                              const char *gcs_reason,
                              const char *msg,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_ct,
                              femu_slice_t *out_body) {
  *out_status = code;
  *out_reason = http_reason;
  *out_ct = "application/json";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
  if (is_gcs) {
    (void)femu_sbuf_puts(&b, ",\"errors\":[{\"domain\":\"global\",\"reason\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(gcs_reason));
    (void)femu_sbuf_puts(&b, ",\"message\":");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
    (void)femu_sbuf_puts(&b, "}]");
  }
  (void)femu_sbuf_puts(&b, "}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) {
    *out_status = 500U;
    *out_reason = "Internal Server Error";
    *out_body = femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"Out of memory\"}}");
  }
  return true;
}

/* --- Path & Header Validation Helpers --- */

typedef enum {
  ST_PATH_NONE = 0,
  ST_PATH_FB_ROOT,
  ST_PATH_FB_V0,
  ST_PATH_GCS_OBJ,
  ST_PATH_GCS_UPLOAD,
  ST_PATH_GCS_DOWNLOAD,
  ST_PATH_BAD_ENCODING
} st_path_kind_t;

static st_path_kind_t classify_storage_path(femu_slice_t path_raw,
                                            femu_arena_t *arena,
                                            femu_slice_t *out_bucket,
                                            femu_slice_t *out_obj_name) {
  *out_bucket = femu_slice_from_cstr("");
  *out_obj_name = femu_slice_from_cstr("");
  if (femu_slice_eq(path_raw, femu_slice_from_cstr("/v0")) ||
      femu_slice_eq(path_raw, femu_slice_from_cstr("/v0/"))) {
    return ST_PATH_FB_ROOT;
  }
  static const struct {
    const char *pfx;
    st_path_kind_t kind;
  } k_routes[] = {
      {"/v0/b/", ST_PATH_FB_V0},
      {"/upload/storage/v1/b/", ST_PATH_GCS_UPLOAD},
      {"/download/storage/v1/b/", ST_PATH_GCS_DOWNLOAD},
      {"/storage/v1/b/", ST_PATH_GCS_OBJ},
      {"/b/", ST_PATH_GCS_OBJ},
  };
  for (size_t k = 0U; k < sizeof(k_routes) / sizeof(k_routes[0]); k++) {
    size_t pl = strlen(k_routes[k].pfx);
    if (path_raw.len <= pl || memcmp(path_raw.ptr, k_routes[k].pfx, pl) != 0) continue;
    size_t b_start = pl;
    size_t b_end = b_start;
    while (b_end < path_raw.len && path_raw.ptr[b_end] != '/') b_end++;
    if (b_end == b_start || b_end + 2U > path_raw.len ||
        path_raw.ptr[b_end] != '/' || path_raw.ptr[b_end + 1U] != 'o') {
      continue;
    }
    if (b_end + 2U < path_raw.len && path_raw.ptr[b_end + 2U] != '/') {
      continue;
    }
    *out_bucket = femu_slice_from_bytes(path_raw.ptr + b_start, b_end - b_start);
    if (b_end + 2U == path_raw.len) {
      *out_obj_name = femu_slice_from_cstr("");
      return k_routes[k].kind;
    }
    femu_slice_t enc_obj = femu_slice_from_bytes(path_raw.ptr + b_end + 3U, path_raw.len - (b_end + 3U));
    if (!femu_svc_percent_decode_ex(enc_obj, false, arena, out_obj_name)) {
      return ST_PATH_BAD_ENCODING;
    }
    return k_routes[k].kind;
  }
  return ST_PATH_NONE;
}

static bool valid_bucket_name(femu_slice_t bucket) {
  if (bucket.len == 0U || bucket.len > 222U) return false;
  for (size_t i = 0U; i < bucket.len; i++) {
    uint8_t c = bucket.ptr[i];
    if (c == '/' || c <= 0x20U || c == 0x7FU) return false;
  }
  return true;
}

static bool valid_object_name(femu_slice_t obj) {
  if (obj.len == 0U || obj.len > 1024U) return false;
  if (obj.ptr[0] == '/' || obj.ptr[obj.len - 1U] == '/') return false;
  if (!femu_utf8_validate(obj.ptr, obj.len)) return false;
  for (size_t i = 0U; i < obj.len; i++) {
    uint8_t c = obj.ptr[i];
    if (c < 0x20U || c == 0x7FU) return false;
    if (c == '/' && i + 1U < obj.len && obj.ptr[i + 1U] == '/') return false;
  }
  return true;
}

static bool valid_header_meta_value(femu_slice_t v) {
  for (size_t i = 0U; i < v.len; i++) {
    uint8_t c = v.ptr[i];
    if ((c < 0x20U && c != '\t') || c == 0x7FU) return false;
  }
  return true;
}

/* A metadata string from a JSON body: the reference's `header_safe` refuses any char::is_control, so a tab and the
 * C1 controls (U+0080..U+009F) are refused too, unlike a value taken from an HTTP header. */
static bool valid_json_meta_value(femu_slice_t v) {
  return !femu_utf8_has_control_char(v);
}

static femu_slice_t trim_ascii_ws(femu_slice_t s) {
  size_t a = 0U, b = s.len;
  while (a < b && (s.ptr[a] == ' ' || s.ptr[a] == '\t')) a++;
  while (b > a && (s.ptr[b - 1U] == ' ' || s.ptr[b - 1U] == '\t')) b--;
  return femu_slice_from_bytes(s.ptr + a, b - a);
}

static bool ascii_ieq_cstr(femu_slice_t s, const char *lit) {
  size_t n = strlen(lit);
  if (s.len != n) return false;
  for (size_t i = 0U; i < n; i++) {
    uint8_t a = s.ptr[i];
    uint8_t b = (uint8_t)lit[i];
    if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32U);
    if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32U);
    if (a != b) return false;
  }
  return true;
}

static bool ascii_istarts_with(femu_slice_t s, const char *pfx) {
  size_t n = strlen(pfx);
  if (s.len < n) return false;
  return ascii_ieq_cstr(femu_slice_from_bytes(s.ptr, n), pfx);
}

/* --- Preconditions Parser & Evaluator --- */

typedef struct {
  bool has_gm, has_mm, has_gnm, has_mnm;
  uint64_t gm, mm, gnm, mnm;
} st_precond_t;

static bool parse_storage_preconds(const femu_qparams_t *qp, st_precond_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t v;
  if (femu_svc_get_qparam(qp, "ifGenerationMatch", &v)) {
    if (!femu_svc_parse_u64_strict(v, &out->gm)) return false;
    out->has_gm = true;
  }
  if (femu_svc_get_qparam(qp, "ifMetagenerationMatch", &v)) {
    if (!femu_svc_parse_u64_strict(v, &out->mm)) return false;
    out->has_mm = true;
  }
  if (femu_svc_get_qparam(qp, "ifGenerationNotMatch", &v)) {
    if (!femu_svc_parse_u64_strict(v, &out->gnm)) return false;
    out->has_gnm = true;
  }
  if (femu_svc_get_qparam(qp, "ifMetagenerationNotMatch", &v)) {
    if (!femu_svc_parse_u64_strict(v, &out->mnm)) return false;
    out->has_mnm = true;
  }
  return true;
}

/* --- Stored Object Metadata Representation & Rules Resource Builder --- */

typedef struct {
  femu_slice_t bucket;
  femu_slice_t name;
  uint64_t generation;
  uint64_t metageneration;
  uint64_t size;
  femu_slice_t content_type;
  femu_slice_t content_disposition;
  bool empty_content_disposition;
  bool multipart;
  femu_slice_t storage_class;
  bool event_cache_present;
  bool event_encoding_present;
  bool event_language_present;
  femu_slice_t content_encoding;
  femu_slice_t content_language;
  femu_slice_t cache_control;
  femu_slice_t crc32c_b64;
  uint32_t crc32c_u32;
  femu_slice_t etag;
  femu_slice_t time_created;
  femu_slice_t updated;
  femu_slice_t download_tokens;
  bool has_custom_meta;
  const femu_json_member_t *custom_members;
  size_t custom_count;
  femu_slice_t data_b64;
} st_obj_meta_t;

static bool se_load_str(const femu_json_val_t *jobj, const char *key, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(jobj, femu_slice_from_cstr(key));
  if (v == NULL || v->kind != FEMU_JSON_STRING) return false;
  *out = v->u.str_val;
  return true;
}

static bool se_load_flag(const femu_json_val_t *jobj, const char *key) {
  const femu_json_val_t *v = femu_json_object_get(jobj, femu_slice_from_cstr(key));
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val;
}

static void se_load_content_type(const femu_json_val_t *jobj, femu_slice_t *out) {
  femu_slice_t ct = femu_slice_from_cstr("");
  se_load_str(jobj, "contentType", &ct);
  bool marked_empty = se_load_flag(jobj, "gcsEmptyContentType");
  if (!femu_storage_default_content_type(marked_empty, ct.len)) {
    /* Earlier GCS patches persisted the default type alongside the marker. */
    *out = marked_empty ? femu_slice_from_cstr("") : ct;
  }
}

static void extract_stored_obj_meta(femu_slice_t bucket,
                                    femu_slice_t name,
                                    const femu_json_val_t *jobj,
                                    st_obj_meta_t *out) {
  memset(out, 0, sizeof(*out));
  out->bucket = bucket;
  out->name = name;
  out->generation = 1ULL;
  out->metageneration = 1ULL;
  out->content_type = femu_slice_from_cstr("application/octet-stream");

  if (jobj == NULL || jobj->kind != FEMU_JSON_OBJECT) return;
  const femu_json_val_t *jg = femu_json_object_get(jobj, femu_slice_from_cstr("generation"));
  if (jg != NULL && jg->kind == FEMU_JSON_STRING) (void)femu_svc_parse_u64_strict(jg->u.str_val, &out->generation);
  const femu_json_val_t *jmg = femu_json_object_get(jobj, femu_slice_from_cstr("metageneration"));
  if (jmg != NULL && jmg->kind == FEMU_JSON_STRING) (void)femu_svc_parse_u64_strict(jmg->u.str_val, &out->metageneration);
  const femu_json_val_t *jsz = femu_json_object_get(jobj, femu_slice_from_cstr("size"));
  if (jsz != NULL && jsz->kind == FEMU_JSON_STRING) (void)femu_svc_parse_u64_strict(jsz->u.str_val, &out->size);

  const femu_json_val_t *v;
  se_load_content_type(jobj, &out->content_type);
  se_load_str(jobj, "contentDisposition", &out->content_disposition);
  out->empty_content_disposition = se_load_flag(jobj, "gcsEmptyContentDisposition");
  femu_slice_t tag;
  out->multipart = se_load_str(jobj, "multipartTag", &tag) && tag.len != 0;
  se_load_str(jobj, "storageClass", &out->storage_class);
  out->event_encoding_present = se_load_str(jobj, "contentEncoding", &out->content_encoding);
  out->event_language_present = se_load_str(jobj, "contentLanguage", &out->content_language);
  se_load_str(jobj, "cacheControl", &out->cache_control);
  out->event_cache_present = se_load_flag(jobj, "gcsEmptyCacheControl");
  v = femu_json_object_get(jobj, femu_slice_from_cstr("crc32c"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->crc32c_b64 = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("etag"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->etag = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("timeCreated"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->time_created = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("updated"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->updated = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("downloadTokens"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->download_tokens = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("dataB64"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->data_b64 = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("metadata"));
  if (v != NULL && v->kind == FEMU_JSON_OBJECT) {
    out->has_custom_meta = true;
    out->custom_members = v->u.object_val.members;
    out->custom_count = v->u.object_val.count;
  }
}

static bool build_storage_cel_resource(const st_obj_meta_t *m,
                                       femu_arena_t *arena,
                                       femu_cel_val_t *out_map) {
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, 13U * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vs = (femu_cel_val_t *)femu_arena_alloc(arena, 13U * sizeof(femu_cel_val_t));
  if (ents == NULL || vs == NULL) return false;
  memset(vs, 0, 13U * sizeof(femu_cel_val_t));

  vs[0].kind = FEMU_CEL_VAL_STRING; vs[0].u.slice_v = m->name;
  vs[1].kind = FEMU_CEL_VAL_STRING; vs[1].u.slice_v = m->bucket;
  vs[2].kind = FEMU_CEL_VAL_INT;    vs[2].u.int_v = (int64_t)m->generation;
  vs[3].kind = FEMU_CEL_VAL_INT;    vs[3].u.int_v = (int64_t)m->metageneration;
  vs[4].kind = FEMU_CEL_VAL_INT;    vs[4].u.int_v = (int64_t)m->size;
  vs[5].kind = FEMU_CEL_VAL_STRING; vs[5].u.slice_v = m->content_type;
  vs[6].kind = FEMU_CEL_VAL_STRING; vs[6].u.slice_v = m->crc32c_b64;
  vs[7].kind = FEMU_CEL_VAL_STRING; vs[7].u.slice_v = m->etag;
  if (m->content_disposition.len > 0U) {
    vs[8].kind = FEMU_CEL_VAL_STRING; vs[8].u.slice_v = m->content_disposition;
  } else vs[8].kind = FEMU_CEL_VAL_NULL;
  if (m->content_encoding.len > 0U) {
    vs[9].kind = FEMU_CEL_VAL_STRING; vs[9].u.slice_v = m->content_encoding;
  } else vs[9].kind = FEMU_CEL_VAL_NULL;
  if (m->content_language.len > 0U) {
    vs[10].kind = FEMU_CEL_VAL_STRING; vs[10].u.slice_v = m->content_language;
  } else vs[10].kind = FEMU_CEL_VAL_NULL;
  if (m->cache_control.len > 0U) {
    vs[11].kind = FEMU_CEL_VAL_STRING; vs[11].u.slice_v = m->cache_control;
  } else vs[11].kind = FEMU_CEL_VAL_NULL;

  if (m->has_custom_meta && m->custom_count > 0U) {
    femu_cel_kv_t *ments = (femu_cel_kv_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_kv_t));
    femu_cel_val_t *mvs = (femu_cel_val_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_val_t));
    if (ments == NULL || mvs == NULL) return false;
    memset(mvs, 0, m->custom_count * sizeof(femu_cel_val_t));
    size_t mc = 0U;
    for (size_t i = 0U; i < m->custom_count; i++) {
      if (femu_slice_eq(m->custom_members[i].key, femu_slice_from_cstr("firebaseStorageDownloadTokens"))) {
        continue;
      }
      if (m->custom_members[i].value->kind != FEMU_JSON_STRING) continue;
      mvs[mc].kind = FEMU_CEL_VAL_STRING;
      mvs[mc].u.slice_v = m->custom_members[i].value->u.str_val;
      ments[mc].key = m->custom_members[i].key;
      ments[mc].val = &mvs[mc];
      mc++;
    }
    vs[12].kind = FEMU_CEL_VAL_MAP;
    vs[12].u.map_v.entries = ments;
    vs[12].u.map_v.count = mc;
  } else if (m->has_custom_meta) {
    vs[12].kind = FEMU_CEL_VAL_MAP;
    vs[12].u.map_v.entries = NULL;
    vs[12].u.map_v.count = 0U;
  } else {
    vs[12].kind = FEMU_CEL_VAL_NULL;
  }

  ents[0] = (femu_cel_kv_t){femu_slice_from_cstr("name"), &vs[0]};
  ents[1] = (femu_cel_kv_t){femu_slice_from_cstr("bucket"), &vs[1]};
  ents[2] = (femu_cel_kv_t){femu_slice_from_cstr("generation"), &vs[2]};
  ents[3] = (femu_cel_kv_t){femu_slice_from_cstr("metageneration"), &vs[3]};
  ents[4] = (femu_cel_kv_t){femu_slice_from_cstr("size"), &vs[4]};
  ents[5] = (femu_cel_kv_t){femu_slice_from_cstr("contentType"), &vs[5]};
  ents[6] = (femu_cel_kv_t){femu_slice_from_cstr("crc32c"), &vs[6]};
  ents[7] = (femu_cel_kv_t){femu_slice_from_cstr("etag"), &vs[7]};
  ents[8] = (femu_cel_kv_t){femu_slice_from_cstr("contentDisposition"), &vs[8]};
  ents[9] = (femu_cel_kv_t){femu_slice_from_cstr("contentEncoding"), &vs[9]};
  ents[10] = (femu_cel_kv_t){femu_slice_from_cstr("contentLanguage"), &vs[10]};
  ents[11] = (femu_cel_kv_t){femu_slice_from_cstr("cacheControl"), &vs[11]};
  ents[12] = (femu_cel_kv_t){femu_slice_from_cstr("metadata"), &vs[12]};

  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_CEL_VAL_MAP;
  out_map->u.map_v.entries = ents;
  out_map->u.map_v.count = 13U;
  return true;
}

static bool serialize_storage_obj_json(const st_obj_meta_t *m,
                                       bool include_data_b64,
                                       bool is_gcs_kind,
                                       femu_arena_t *arena,
                                       femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 320U + (include_data_b64 ? m->data_b64.len : 0U));
  (void)femu_sbuf_put_byte(&b, '{');
  if (is_gcs_kind) {
    (void)femu_sbuf_puts(&b, "\"kind\":\"storage#object\",");
  }
  (void)femu_sbuf_puts(&b, "\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  (void)femu_sbuf_puts(&b, ",\"bucket\":");
  (void)femu_sbuf_put_json_str(&b, m->bucket);
  char nums[160];
  int nn = snprintf(nums,
                    sizeof(nums),
                    ",\"generation\":\"%" PRIu64 "\",\"metageneration\":\"%" PRIu64 "\",\"size\":\"%" PRIu64 "\"",
                    m->generation,
                    m->metageneration,
                    m->size);
  (void)femu_sbuf_put(&b, nums, (size_t)nn);
  (void)femu_sbuf_puts(&b, ",\"contentType\":");
  (void)femu_sbuf_put_json_str(&b, m->content_type);
  if (femu_storage_event_text(m->empty_content_disposition, m->content_disposition.len)) {
    (void)femu_sbuf_puts(&b, ",\"contentDisposition\":");
    (void)femu_sbuf_put_json_str(&b, m->content_disposition);
  }
  if (femu_storage_event_text(m->event_encoding_present, m->content_encoding.len)) {
    (void)femu_sbuf_puts(&b, ",\"contentEncoding\":");
    (void)femu_sbuf_put_json_str(&b, m->content_encoding);
  } else if (femu_storage_public_firebase(include_data_b64, is_gcs_kind)) {
    (void)femu_sbuf_puts(&b, ",\"contentEncoding\":\"identity\"");
  }
  if (femu_storage_event_text(m->event_language_present, m->content_language.len)) {
    (void)femu_sbuf_puts(&b, ",\"contentLanguage\":");
    (void)femu_sbuf_put_json_str(&b, m->content_language);
  }
  if (femu_storage_event_text(m->event_cache_present, m->cache_control.len)) {
    (void)femu_sbuf_puts(&b, ",\"cacheControl\":");
    (void)femu_sbuf_put_json_str(&b, m->cache_control);
  }
  if (m->time_created.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"timeCreated\":");
    (void)femu_sbuf_put_json_str(&b, m->time_created);
  }
  if (m->updated.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"updated\":");
    (void)femu_sbuf_put_json_str(&b, m->updated);
  }
  if (m->etag.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"etag\":");
    (void)femu_sbuf_put_json_str(&b, m->etag);
  }
  if (m->crc32c_b64.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"crc32c\":");
    (void)femu_sbuf_put_json_str(&b, m->crc32c_b64);
  }
  if (m->has_custom_meta) {
    (void)femu_sbuf_puts(&b, ",\"metadata\":{");
    size_t em = 0U;
    for (size_t i = 0U; i < m->custom_count; i++) {
      if (m->custom_members[i].value->kind != FEMU_JSON_STRING) continue;
      if (em > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put_json_str(&b, m->custom_members[i].key);
      (void)femu_sbuf_put_byte(&b, ':');
      (void)femu_sbuf_put_json_str(&b, m->custom_members[i].value->u.str_val);
      em++;
    }
    (void)femu_sbuf_put_byte(&b, '}');
  }
  if (m->download_tokens.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"downloadTokens\":");
    (void)femu_sbuf_put_json_str(&b, m->download_tokens);
  }
  if (include_data_b64) {
    if (m->content_type.len == 0U) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentType\":true");
    if (m->empty_content_disposition) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentDisposition\":true");
    if (m->event_cache_present) (void)femu_sbuf_puts(&b, ",\"gcsEmptyCacheControl\":true");
    (void)femu_sbuf_puts(&b, ",\"dataB64\":");
    (void)femu_sbuf_put_json_str(&b, m->data_b64);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

static void st_md5_init(uint32_t st[4]) {
  st[0] = 0x67452301U;
  st[1] = 0xefcdab89U;
  st[2] = 0x98badcfeU;
  st[3] = 0x10325476U;
}

/* Folds one 64-byte block into the MD5 state. */
static void st_md5_block(uint32_t st[4], const uint8_t block[64]) {
  static const uint32_t k_s[64] = {
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
  static const uint32_t k_t[64] = {
      0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU, 0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
      0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU, 0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
      0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU, 0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
      0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU, 0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
      0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU, 0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
      0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U, 0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
      0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U, 0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
      0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U, 0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U};
  uint32_t m32[16];
  for (size_t j = 0U; j < 16U; j++) {
    m32[j] = (uint32_t)block[j * 4U] | ((uint32_t)block[j * 4U + 1U] << 8U) |
             ((uint32_t)block[j * 4U + 2U] << 16U) | ((uint32_t)block[j * 4U + 3U] << 24U);
  }
  uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
  /* Constant round indices let Clang emit immediate rotates and fixed message loads. */
#if defined(__clang__)
#pragma clang loop unroll(full)
#endif
  for (uint32_t i = 0U; i < 64U; i++) {
    uint32_t f, g;
    if (i < 16U) {
      f = (b & c) | ((~b) & d);
      g = i;
    } else if (i < 32U) {
      f = (d & b) | ((~d) & c);
      g = (5U * i + 1U) & 15U;
    } else if (i < 48U) {
      f = b ^ c ^ d;
      g = (3U * i + 5U) & 15U;
    } else {
      f = c ^ (b | (~d));
      g = (7U * i) & 15U;
    }
    uint32_t tmp = d;
    d = c;
    c = b;
    uint32_t x = a + f + k_t[i] + m32[g];
    uint32_t s = k_s[i];
    b = b + ((x << s) | (x >> (32U - s)));
    a = tmp;
  }
  st[0] += a;
  st[1] += b;
  st[2] += c;
  st[3] += d;
}

/* The digest of a message of `total_len` bytes whose leading whole blocks are folded into `st` and whose last
 * `tail_len` bytes (fewer than 64) are `tail`. `st` is left as it was, so more bytes may follow. */
static void st_md5_finish(const uint32_t st[4], const uint8_t *tail, size_t tail_len, uint64_t total_len,
                          uint8_t out16[16]) {
  uint32_t fin[4] = {st[0], st[1], st[2], st[3]};
  uint8_t pad[128];
  memset(pad, 0, sizeof(pad));
  if (tail_len > 0U) memcpy(pad, tail, tail_len);
  pad[tail_len] = 0x80U;
  /* The length takes the last eight bytes of a block: a tail of 56 bytes or more needs a second one. */
  size_t padded = tail_len < 56U ? 64U : 128U;
  uint64_t bit_len = total_len * 8ULL;
  for (size_t j = 0U; j < 8U; j++) pad[padded - 8U + j] = (uint8_t)((bit_len >> (j * 8U)) & 0xFFU);
  st_md5_block(fin, pad);
  if (padded == 128U) st_md5_block(fin, pad + 64U);
  for (size_t i = 0U; i < 4U; i++) {
    out16[i * 4U] = (uint8_t)(fin[i] & 0xFFU);
    out16[i * 4U + 1U] = (uint8_t)((fin[i] >> 8U) & 0xFFU);
    out16[i * 4U + 2U] = (uint8_t)((fin[i] >> 16U) & 0xFFU);
    out16[i * 4U + 3U] = (uint8_t)((fin[i] >> 24U) & 0xFFU);
  }
}

static void st_md5_digest(const uint8_t *msg, size_t len, uint8_t out16[16]) {
  uint32_t st[4];
  st_md5_init(st);
  size_t whole = len - (len % 64U);
  for (size_t off = 0U; off < whole; off += 64U) st_md5_block(st, msg + off);
  st_md5_finish(st, len > whole ? msg + whole : NULL, len - whole, (uint64_t)len, out16);
}

static void st_sbuf_put_pct_enc(femu_sbuf_t *b, femu_slice_t s) {
  static const char k_hex[] = "0123456789ABCDEF";
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        ch == '-' || ch == '_' || ch == '.' || ch == '~') {
      (void)femu_sbuf_put_byte(b, ch);
    } else {
      char esc[3] = {'%', k_hex[(ch >> 4U) & 0x0FU], k_hex[ch & 0x0FU]};
      (void)femu_sbuf_put(b, esc, 3U);
    }
  }
}

static void se_time_ms(femu_slice_t ts, char out[40]);

static bool serialize_storage_event_obj_json(const st_obj_meta_t *m,
                                             femu_slice_t md5_b64,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  if (!m->multipart && md5_b64.len == 0U) {
    femu_slice_t raw_bytes = femu_slice_from_bytes(NULL, 0U);
    if (m->data_b64.len > 0U && femu_base64_std_decode(m->data_b64, arena, &raw_bytes) != FEMU_CRYPTO_OK) {
      return false;
    }
    uint8_t md5_raw[16];
    st_md5_digest(raw_bytes.ptr, raw_bytes.len, md5_raw);
    if (femu_base64_std_encode(femu_slice_from_bytes(md5_raw, sizeof(md5_raw)), arena, &md5_b64) != FEMU_CRYPTO_OK) {
      return false;
    }
  }

  char tc_ms[40], up_ms[40], gen_buf[32], mgen_buf[32], sz_buf[32];
  femu_slice_t updated = m->updated.len > 0U ? m->updated : m->time_created;
  se_time_ms(m->time_created, tc_ms);
  se_time_ms(updated, up_ms);
  char etag[40];
  size_t etag_len = femu_storage_production_etag(m->generation, m->metageneration, etag, sizeof(etag));
  snprintf(gen_buf, sizeof(gen_buf), "%" PRIu64, m->generation);
  snprintf(mgen_buf, sizeof(mgen_buf), "%" PRIu64, m->metageneration);
  snprintf(sz_buf, sizeof(sz_buf), "%" PRIu64, m->size);

  femu_sbuf_t id_sb, self_sb, media_sb;
  femu_sbuf_init(&id_sb, arena, m->bucket.len + m->name.len + 32U);
  (void)femu_sbuf_put(&id_sb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_put_byte(&id_sb, '/');
  (void)femu_sbuf_put(&id_sb, m->name.ptr, m->name.len);
  (void)femu_sbuf_put_byte(&id_sb, '/');
  (void)femu_sbuf_puts(&id_sb, gen_buf);
  femu_slice_t id_sl;
  if (!femu_sbuf_finish_arena(&id_sb, &id_sl)) return false;

  femu_sbuf_init(&self_sb, arena, m->bucket.len + m->name.len * 3U + 64U);
  (void)femu_sbuf_puts(&self_sb, "https://www.googleapis.com/storage/v1/b/");
  (void)femu_sbuf_put(&self_sb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&self_sb, "/o/");
  st_sbuf_put_pct_enc(&self_sb, m->name);
  femu_slice_t self_sl;
  if (!femu_sbuf_finish_arena(&self_sb, &self_sl)) return false;

  femu_sbuf_init(&media_sb, arena, m->bucket.len + m->name.len * 3U + 96U);
  (void)femu_sbuf_puts(&media_sb, "https://storage.googleapis.com/download/storage/v1/b/");
  (void)femu_sbuf_put(&media_sb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&media_sb, "/o/");
  st_sbuf_put_pct_enc(&media_sb, m->name);
  (void)femu_sbuf_puts(&media_sb, "?generation=");
  (void)femu_sbuf_puts(&media_sb, gen_buf);
  (void)femu_sbuf_puts(&media_sb, "&alt=media");
  femu_slice_t media_sl;
  if (!femu_sbuf_finish_arena(&media_sb, &media_sl)) return false;

  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 768U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#object\",\"id\":");
  (void)femu_sbuf_put_json_str(&b, id_sl);
  (void)femu_sbuf_puts(&b, ",\"selfLink\":");
  (void)femu_sbuf_put_json_str(&b, self_sl);
  (void)femu_sbuf_puts(&b, ",\"mediaLink\":");
  (void)femu_sbuf_put_json_str(&b, media_sl);
  (void)femu_sbuf_puts(&b, ",\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  (void)femu_sbuf_puts(&b, ",\"bucket\":");
  (void)femu_sbuf_put_json_str(&b, m->bucket);
  (void)femu_sbuf_puts(&b, ",\"generation\":\"");
  (void)femu_sbuf_puts(&b, gen_buf);
  (void)femu_sbuf_puts(&b, "\",\"metageneration\":\"");
  (void)femu_sbuf_puts(&b, mgen_buf);
  (void)femu_sbuf_puts(&b, "\",\"contentType\":");
  (void)femu_sbuf_put_json_str(&b, m->content_type);
  (void)femu_sbuf_puts(&b, ",\"storageClass\":");
  (void)femu_sbuf_put_json_str(&b, m->storage_class.len ? m->storage_class : femu_slice_from_cstr("STANDARD"));
  (void)femu_sbuf_puts(&b, ",\"size\":\"");
  (void)femu_sbuf_puts(&b, sz_buf);
  (void)femu_sbuf_put_byte(&b, '"');
  if (!m->multipart) {
    (void)femu_sbuf_puts(&b, ",\"md5Hash\":");
    (void)femu_sbuf_put_json_str(&b, md5_b64);
  }
  (void)femu_sbuf_puts(&b, ",\"crc32c\":");
  (void)femu_sbuf_put_json_str(&b, m->crc32c_b64);
  (void)femu_sbuf_puts(&b, ",\"etag\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_bytes((const uint8_t *)etag, etag_len));
  (void)femu_sbuf_puts(&b, ",\"timeCreated\":\"");
  (void)femu_sbuf_puts(&b, tc_ms);
  (void)femu_sbuf_puts(&b, "\",\"updated\":\"");
  (void)femu_sbuf_puts(&b, up_ms);
  (void)femu_sbuf_puts(&b, "\",\"timeStorageClassUpdated\":\"");
  (void)femu_sbuf_puts(&b, tc_ms);
  (void)femu_sbuf_put_byte(&b, '"');

  size_t custom_str_cnt = 0U;
  if (m->has_custom_meta) {
    for (size_t i = 0U; i < m->custom_count; i++) {
      if (m->custom_members[i].value->kind == FEMU_JSON_STRING) custom_str_cnt++;
    }
  }
  if (custom_str_cnt > 0U || m->download_tokens.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"metadata\":{");
    size_t em = 0U;
    if (m->has_custom_meta) {
      for (size_t i = 0U; i < m->custom_count; i++) {
        if (m->custom_members[i].value->kind != FEMU_JSON_STRING) continue;
        if (em > 0U) (void)femu_sbuf_put_byte(&b, ',');
        (void)femu_sbuf_put_json_str(&b, m->custom_members[i].key);
        (void)femu_sbuf_put_byte(&b, ':');
        (void)femu_sbuf_put_json_str(&b, m->custom_members[i].value->u.str_val);
        em++;
      }
    }
    if (m->download_tokens.len > 0U) {
      if (em > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_puts(&b, "\"firebaseStorageDownloadTokens\":");
      (void)femu_sbuf_put_json_str(&b, m->download_tokens);
    }
    (void)femu_sbuf_put_byte(&b, '}');
  }
  if (femu_storage_event_text(m->event_cache_present, m->cache_control.len)) {
    (void)femu_sbuf_puts(&b, ",\"cacheControl\":");
    (void)femu_sbuf_put_json_str(&b, m->cache_control);
  }
  if (m->content_disposition.len > 0U || m->empty_content_disposition) {
    (void)femu_sbuf_puts(&b, ",\"contentDisposition\":");
    (void)femu_sbuf_put_json_str(&b, m->content_disposition);
  }
  if (femu_storage_event_text(m->event_encoding_present, m->content_encoding.len)) {
    (void)femu_sbuf_puts(&b, ",\"contentEncoding\":");
    (void)femu_sbuf_put_json_str(&b, m->content_encoding);
  }
  if (femu_storage_event_text(m->event_language_present, m->content_language.len)) {
    (void)femu_sbuf_puts(&b, ",\"contentLanguage\":");
    (void)femu_sbuf_put_json_str(&b, m->content_language);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

static bool build_storage_key(femu_slice_t bucket, femu_slice_t obj_name, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 8U + bucket.len + obj_name.len);
  (void)femu_sbuf_puts(&b, "obj/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '/');
  (void)femu_sbuf_put(&b, obj_name.ptr, obj_name.len);
  return femu_sbuf_finish_arena(&b, out);
}

/* Shared listener: only demo projects under the emulator profile may omit an unmatched target's release. */
static bool storage_requires_rules(const femu_services_t *svc, femu_slice_t project, femu_slice_t bucket) {
  if (femu_services_storage_ruleset(svc, bucket) != NULL) return true;
  return svc->storage_targets != NULL &&
         (svc->profile.kind == FEMU_PROFILE_STRICT || project.len < 5U || memcmp(project.ptr, "demo-", 5U) != 0);
}

static bool build_storage_rules_segs(femu_slice_t bucket,
                                     femu_slice_t path_str,
                                     femu_slice_t opt_tail,
                                     femu_slice_t out_segs[130],
                                     size_t *out_cnt) {
  size_t c = 0U;
  out_segs[c++] = femu_slice_from_cstr("b");
  out_segs[c++] = bucket;
  out_segs[c++] = femu_slice_from_cstr("o");
  size_t p = 0U;
  while (p < path_str.len) {
    while (p < path_str.len && path_str.ptr[p] == '/') p++;
    if (p >= path_str.len) break;
    if (c >= 129U) return false;
    size_t st = p;
    while (p < path_str.len && path_str.ptr[p] != '/') p++;
    out_segs[c++] = femu_slice_from_bytes(path_str.ptr + st, p - st);
  }
  if (opt_tail.len > 0U) {
    if (c >= 130U) return false;
    out_segs[c++] = opt_tail;
  }
  *out_cnt = c;
  return true;
}

static bool list_contains_trimmed_token(femu_slice_t csv, femu_slice_t tok) {
  if (tok.len == 0U || csv.len == 0U) return false;
  size_t p = 0U;
  while (p < csv.len) {
    size_t st = p;
    while (p < csv.len && csv.ptr[p] != ',') p++;
    femu_slice_t item = trim_ascii_ws(femu_slice_from_bytes(csv.ptr + st, p - st));
    if (femu_slice_eq(item, tok)) return true;
    if (p < csv.len && csv.ptr[p] == ',') p++;
  }
  return false;
}

static bool merge_download_tokens_csv(femu_slice_t existing,
                                      femu_slice_t incoming,
                                      femu_arena_t *arena,
                                      femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, existing.len + incoming.len + 4U);
  size_t count = 0U;
  femu_slice_t sources[2] = {existing, incoming};
  for (size_t s = 0U; s < 2U; s++) {
    femu_slice_t csv = sources[s];
    size_t p = 0U;
    while (p < csv.len) {
      size_t st = p;
      while (p < csv.len && csv.ptr[p] != ',') p++;
      femu_slice_t tok = trim_ascii_ws(femu_slice_from_bytes(csv.ptr + st, p - st));
      if (p < csv.len && csv.ptr[p] == ',') p++;
      if (tok.len == 0U) continue;
      femu_slice_t cur = femu_slice_from_bytes(b.buf, b.len);
      if (list_contains_trimmed_token(cur, tok)) continue;
      if (count > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put(&b, tok.ptr, tok.len);
      count++;
    }
  }
  return femu_sbuf_finish_arena(&b, out);
}

/* Omitted PATCH fields inherit their old values. A JSON null clears both the value and its empty marker. */
static bool st_read_optional_header(const femu_json_val_t *doc, const char *key, bool preserve_empty,
                                    femu_slice_t *value, bool *empty) {
  const femu_json_val_t *field = femu_json_object_get(doc, femu_slice_from_cstr(key));
  if (field == NULL) return true;
  bool text = field->kind == FEMU_JSON_STRING;
  if (!text && field->kind != FEMU_JSON_NULL) return false;
  *value = text ? field->u.str_val : femu_slice_from_cstr("");
  *empty = femu_storage_empty_header(false, preserve_empty, text, value->len);
  return valid_json_meta_value(*value);
}

static bool st_read_optional_headers(const femu_json_val_t *doc, bool preserve_empty, st_obj_meta_t *m) {
  return st_read_optional_header(doc, "contentDisposition", preserve_empty, &m->content_disposition, &m->empty_content_disposition) &&
         st_read_optional_header(doc, "contentEncoding", preserve_empty, &m->content_encoding, &m->event_encoding_present) &&
         st_read_optional_header(doc, "contentLanguage", preserve_empty, &m->content_language, &m->event_language_present) &&
         st_read_optional_header(doc, "cacheControl", preserve_empty, &m->cache_control, &m->event_cache_present);
}

static bool parse_incoming_meta_json(const femu_json_val_t *jin,
                                     femu_slice_t fallback_ct,
                                     femu_arena_t *arena,
                                     st_obj_meta_t *io_meta,
                                     femu_slice_t *out_name_from_json) {
  if (out_name_from_json != NULL) *out_name_from_json = femu_slice_from_cstr("");
  io_meta->content_type = fallback_ct.len > 0U ? fallback_ct : femu_slice_from_cstr("application/octet-stream");
  if (!valid_header_meta_value(io_meta->content_type)) return false;
  if (jin == NULL) return true;
  if (jin->kind != FEMU_JSON_OBJECT) return false;

  const femu_json_val_t *jn = femu_json_object_get(jin, femu_slice_from_cstr("name"));
  if (jn != NULL && jn->kind != FEMU_JSON_NULL) {
    if (jn->kind != FEMU_JSON_STRING) return false;
    if (out_name_from_json != NULL) *out_name_from_json = jn->u.str_val;
  }
  const femu_json_val_t *jct = femu_json_object_get(jin, femu_slice_from_cstr("contentType"));
  if (jct != NULL) {
    if (jct->kind == FEMU_JSON_NULL) {
      io_meta->content_type = femu_slice_from_cstr("application/octet-stream");
    } else if (jct->kind == FEMU_JSON_STRING && valid_json_meta_value(jct->u.str_val)) {
      io_meta->content_type = jct->u.str_val;
    } else {
      return false;
    }
  }
  if (!st_read_optional_headers(jin, true, io_meta)) return false;
  const femu_json_val_t *jm = femu_json_object_get(jin, femu_slice_from_cstr("metadata"));
  if (jm != NULL) {
    if (jm->kind == FEMU_JSON_NULL) {
      io_meta->has_custom_meta = false;
      io_meta->custom_members = NULL;
      io_meta->custom_count = 0U;
    } else if (jm->kind == FEMU_JSON_OBJECT) {
      femu_json_member_t *arr = NULL;
      size_t cnt = 0U;
      if (jm->u.object_val.count > 0U) {
        arr = (femu_json_member_t *)femu_arena_alloc(
            arena, jm->u.object_val.count * sizeof(femu_json_member_t));
        if (arr == NULL) return false;
      }
      for (size_t i = 0U; i < jm->u.object_val.count; i++) {
        femu_slice_t mk = jm->u.object_val.members[i].key;
        const femu_json_val_t *mv = jm->u.object_val.members[i].value;
        if (mv->kind == FEMU_JSON_NULL) continue;
        if (mv->kind != FEMU_JSON_STRING) return false;
        if (femu_slice_eq(mk, femu_slice_from_cstr("firebaseStorageDownloadTokens"))) {
          if (!merge_download_tokens_csv(io_meta->download_tokens, mv->u.str_val, arena, &io_meta->download_tokens)) {
            return false;
          }
          continue;
        }
        arr[cnt++] = jm->u.object_val.members[i];
      }
      io_meta->has_custom_meta = true;
      io_meta->custom_members = arr;
      io_meta->custom_count = cnt;
    } else {
      return false;
    }
  }
  return true;
}

/* --- Multipart `multipart/related` 2-Part Parser (`RFC 2046`, `MAX_MULTIPART_BOUNDARY_LEN = 70`) --- */

static bool extract_multipart_boundary(femu_slice_t ct_hdr, femu_slice_t *out_boundary) {
  size_t semi = 0U;
  while (semi < ct_hdr.len && ct_hdr.ptr[semi] != ';') semi++;
  femu_slice_t mtype = trim_ascii_ws(femu_slice_from_bytes(ct_hdr.ptr, semi));
  if (!ascii_istarts_with(mtype, "multipart/")) return false;
  size_t p = semi < ct_hdr.len ? semi + 1U : ct_hdr.len;
  while (p < ct_hdr.len) {
    size_t st = p;
    bool in_q = false;
    while (p < ct_hdr.len && (in_q || ct_hdr.ptr[p] != ';')) {
      if (ct_hdr.ptr[p] == '"') in_q = !in_q;
      p++;
    }
    femu_slice_t param = trim_ascii_ws(femu_slice_from_bytes(ct_hdr.ptr + st, p - st));
    if (p < ct_hdr.len && ct_hdr.ptr[p] == ';') p++;
    size_t eq = 0U;
    while (eq < param.len && param.ptr[eq] != '=') eq++;
    if (eq < param.len) {
      femu_slice_t pk = trim_ascii_ws(femu_slice_from_bytes(param.ptr, eq));
      femu_slice_t pv = trim_ascii_ws(femu_slice_from_bytes(param.ptr + eq + 1U, param.len - eq - 1U));
      if (ascii_ieq_cstr(pk, "boundary")) {
        if (pv.len >= 2U && pv.ptr[0] == '"' && pv.ptr[pv.len - 1U] == '"') {
          pv = femu_slice_from_bytes(pv.ptr + 1U, pv.len - 2U);
        }
        if (!femu_storage_boundary_len_valid((uint64_t)pv.len)) return false;
        for (size_t k = 0U; k < pv.len; k++) {
          uint8_t c = pv.ptr[k];
          if (c < 0x20U || c >= 0x7FU) return false;
        }
        *out_boundary = pv;
        return true;
      }
    }
  }
  return false;
}

static const char k_storage_missing_part_type[] = "Failed to parse multipart request body part. Missing content type.";

static bool parse_multipart_two_parts(femu_slice_t body,
                                      femu_slice_t boundary,
                                      femu_slice_t *out_meta_body,
                                      femu_slice_t *out_part1_ct,
                                      femu_slice_t *out_media_body,
                                      bool *out_typed) {
  *out_meta_body = femu_slice_from_cstr("");
  *out_part1_ct = femu_slice_from_cstr("");
  *out_media_body = femu_slice_from_bytes((const uint8_t *)"", 0U);

  uint8_t delim[80];
  delim[0] = '-';
  delim[1] = '-';
  memcpy(delim + 2U, boundary.ptr, boundary.len);
  size_t dlen = 2U + boundary.len;

  /* Locate up to 3 boundary lines (Part 0 start, Part 1 start, closing `--boundary--`) in O(N) */
  size_t bpos[4];
  size_t after_line[4];
  bool is_closing[4];
  size_t bcnt = 0U;

  size_t i = 0U;
  while (i + dlen <= body.len) {
    bool at_line_start = (i == 0U) || (body.ptr[i - 1U] == '\n');
    if (at_line_start && memcmp(body.ptr + i, delim, dlen) == 0) {
      size_t q = i + dlen;
      bool close_mark = false;
      if (q + 2U <= body.len && body.ptr[q] == '-' && body.ptr[q + 1U] == '-') {
        close_mark = true;
        q += 2U;
      }
      while (q < body.len && (body.ptr[q] == ' ' || body.ptr[q] == '\t')) q++;
      bool line_ok = (q == body.len) || (body.ptr[q] == '\n') ||
                     (q + 1U < body.len && body.ptr[q] == '\r' && body.ptr[q + 1U] == '\n');
      if (line_ok) {
        if (bcnt >= 4U) return false;
        if (q < body.len && body.ptr[q] == '\r') q += 2U;
        else if (q < body.len && body.ptr[q] == '\n') q += 1U;
        bpos[bcnt] = i;
        after_line[bcnt] = q;
        is_closing[bcnt] = close_mark;
        bcnt++;
        if (close_mark) break;
        i = q;
        continue;
      }
    }
    i++;
  }
  if (bcnt != 3U || is_closing[0] || is_closing[1] || !is_closing[2]) return false;

  femu_slice_t raw_parts[2];
  for (size_t pk = 0U; pk < 2U; pk++) {
    size_t ps = after_line[pk];
    size_t pe = bpos[pk + 1U];
    if (pe < ps) return false;
    /* Strip mandatory CRLF (or LF) preceding the next `--boundary` */
    if (pe >= ps + 2U && body.ptr[pe - 2U] == '\r' && body.ptr[pe - 1U] == '\n') pe -= 2U;
    else if (pe >= ps + 1U && body.ptr[pe - 1U] == '\n') pe -= 1U;
    else return false;
    raw_parts[pk] = femu_slice_from_bytes(body.ptr + ps, pe - ps);
  }

  bool typed[2] = {false, false};
  for (size_t pk = 0U; pk < 2U; pk++) {
    femu_slice_t rp = raw_parts[pk];
    size_t hend = 0U, bstart = 0U;
    bool found_sep = false;
    if (rp.len >= 2U && rp.ptr[0] == '\r' && rp.ptr[1] == '\n') {
      hend = 0U; bstart = 2U; found_sep = true;
    } else if (rp.len >= 1U && rp.ptr[0] == '\n') {
      hend = 0U; bstart = 1U; found_sep = true;
    } else {
      for (size_t h = 0U; h < rp.len; h++) {
        if (h + 4U <= rp.len && memcmp(rp.ptr + h, "\r\n\r\n", 4U) == 0) {
          hend = h + 2U; bstart = h + 4U; found_sep = true; break;
        }
        if (h + 2U <= rp.len && memcmp(rp.ptr + h, "\n\n", 2U) == 0) {
          hend = h + 1U; bstart = h + 2U; found_sep = true; break;
        }
      }
    }
    if (!found_sep) return false;
    /* Scan part headers for `Content-Type` */
    size_t hp = 0U;
    while (hp < hend) {
      size_t ls = hp;
      while (hp < hend && rp.ptr[hp] != '\n') hp++;
      size_t le = hp;
      if (le > ls && rp.ptr[le - 1U] == '\r') le--;
      if (hp < hend && rp.ptr[hp] == '\n') hp++;
      size_t col = ls;
      while (col < le && rp.ptr[col] != ':') col++;
      if (col < le) {
        femu_slice_t hn = trim_ascii_ws(femu_slice_from_bytes(rp.ptr + ls, col - ls));
        femu_slice_t hv = trim_ascii_ws(femu_slice_from_bytes(rp.ptr + col + 1U, le - col - 1U));
        if (ascii_ieq_cstr(hn, "content-type")) {
          typed[pk] = true;
          if (pk == 1U) *out_part1_ct = hv;
        }
      }
    }
    if (pk == 0U) *out_meta_body = femu_slice_from_bytes(rp.ptr + bstart, rp.len - bstart);
    else *out_media_body = femu_slice_from_bytes(rp.ptr + bstart, rp.len - bstart);
  }
  if (out_typed != NULL) *out_typed = femu_storage_multipart_typed(typed[0], typed[1]);
  return true;
}

/* A configured logical limit can lower the native transport and store ceiling. */
static uint64_t storage_upload_object_limit(const femu_services_t *svc) {
  uint64_t configured = svc->profile.storage_max_object_bytes;
  return configured != 0U && configured < FEMU_MAX_STORAGE_OBJ_BYTES ? configured : FEMU_MAX_STORAGE_OBJ_BYTES;
}

/* --- Commit Object Helper (Shared by Raw, Multipart, & Resumable Finalize) --- */


static bool commit_storage_object(femu_services_t *svc,
                                  bool is_gcs,
                                  femu_slice_t default_project_id,
                                  femu_slice_t bucket,
                                  femu_slice_t obj_name,
                                  femu_slice_t media_bytes,
                                  const st_obj_meta_t *incoming_meta,
                                  femu_slice_t explicit_dl_tok,
                                  const st_precond_t *precond,
                                  bool enforce_rules,
                                  const femu_cel_auth_t *auth,
                                  femu_i128_t now,
                                  femu_arena_t *arena,
                                  char **out_retained_resp_copy,
                                  uint16_t *out_status,
                                  const char **out_reason,
                                  const char **out_ct,
                                  femu_slice_t *out_body) {
  if (out_retained_resp_copy != NULL) *out_retained_resp_copy = NULL;
  if ((uint64_t)media_bytes.len > storage_upload_object_limit(svc)) {
    return reply_storage_err(is_gcs, arena, 413U, "Payload Too Large", "uploadTooLarge",
                             "Object too large", out_status, out_reason, out_ct, out_body);
  }
  femu_slice_t skey;
  if (!build_storage_key(bucket, obj_name, arena, &skey)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  femu_slice_t ex_ref;
  bool ex_found = femu_btree_get(&svc->storage_store, skey, &ex_ref);
  femu_json_val_t ex_json;
  st_obj_meta_t ex_meta;
  memset(&ex_json, 0, sizeof(ex_json));
  memset(&ex_meta, 0, sizeof(ex_meta));
  femu_cel_val_t ex_cel;
  memset(&ex_cel, 0, sizeof(ex_cel));
  if (ex_found) {
    femu_slice_t ex_copy = femu_svc_arena_dup(arena, ex_ref);
    if ((ex_ref.len > 0U && ex_copy.ptr == NULL) ||
        femu_json_parse(ex_copy, arena, &ex_json) != FEMU_JSON_OK) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    extract_stored_obj_meta(bucket, obj_name, &ex_json, &ex_meta);
    if (!build_storage_cel_resource(&ex_meta, arena, &ex_cel)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
  }

  if (precond != NULL) {
    uint8_t prc = FemuStorageAuthSpec_st_check_precond(ex_found,
                                                       ex_meta.generation,
                                                       ex_meta.metageneration,
                                                       precond->has_gm,
                                                       precond->gm,
                                                       precond->has_mm,
                                                       precond->mm,
                                                       precond->has_gnm,
                                                       precond->gnm,
                                                       precond->has_mnm,
                                                       precond->mnm);
    if (prc == 1U) {
      return reply_storage_err(is_gcs, arena, 412U, "Precondition Failed", "conditionNotMet",
                               "At least one of the pre-conditions you specified did not hold.",
                               out_status, out_reason, out_ct, out_body);
    }
    if (prc == 2U) {
      *out_status = 304U;
      *out_reason = "Not Modified";
      *out_ct = "application/json";
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }
  }

  uint32_t crc = femu_crc32c(media_bytes);
  uint8_t crc_be[4] = {(uint8_t)(crc >> 24U), (uint8_t)(crc >> 16U), (uint8_t)(crc >> 8U), (uint8_t)crc};
  femu_slice_t crc_b64, data_b64;
  if (femu_base64_std_encode(femu_slice_from_bytes(crc_be, 4U), arena, &crc_b64) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(media_bytes, arena, &data_b64) != FEMU_CRYPTO_OK) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  uint64_t next_gen = svc->next_storage_gen;
  char rfc_now[FEMU_RFC3339_MAX_BYTES];
  (void)femu_format_rfc3339(now, true, rfc_now, NULL);
  char etag_buf[64];
  int etn = snprintf(etag_buf, sizeof(etag_buf), "\"%" PRIu64 "-1\"", next_gen);

  st_obj_meta_t next_m = *incoming_meta;
  next_m.bucket = bucket;
  next_m.name = obj_name;
  next_m.generation = next_gen;
  next_m.metageneration = 1ULL;
  next_m.size = (uint64_t)media_bytes.len;
  next_m.crc32c_b64 = crc_b64;
  next_m.crc32c_u32 = crc;
  next_m.etag = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)etag_buf, (size_t)etn));
  next_m.time_created = femu_svc_arena_dup(arena, femu_slice_from_cstr(rfc_now));
  next_m.updated = next_m.time_created;
  next_m.data_b64 = data_b64;

  if (explicit_dl_tok.len > 0U) {
    next_m.download_tokens = explicit_dl_tok;
  } else if (!is_gcs && next_m.download_tokens.len == 0U) {
    if (!femu_services_mint_uuid_v4(arena, &next_m.download_tokens)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
  }

  if (enforce_rules) {
    femu_slice_t segs[130];
    size_t scnt = 0U;
    femu_cel_val_t rq_cel;
    if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt)) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Object path exceeds maximum segment depth",
                               out_status, out_reason, out_ct, out_body);
    }
    if (!build_storage_cel_resource(&next_m, arena, &rq_cel)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    bool allowed = false;
    if (!femu_services_eval_storage_rules(svc,
                                          femu_services_storage_ruleset(svc, bucket),
                                          default_project_id,
                                          FEMU_CEL_METHOD_CREATE,
                                          segs,
                                          scnt,
                                          false,
                                          auth,
                                          now,
                                          ex_found,
                                          ex_found ? &ex_cel : NULL,
                                          true,
                                          true,
                                          &rq_cel,
                                          arena,
                                          &allowed)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    if (!allowed) {
      return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                               "Permission denied. No WRITE permission.",
                               out_status, out_reason, out_ct, out_body);
    }
  }

  if (!is_gcs && femu_storage_event_default_disposition(next_m.empty_content_disposition, next_m.content_disposition.len)) {
    next_m.content_disposition = femu_storage_default_disposition(arena, obj_name);
    if (next_m.content_disposition.len == 0U) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
  }

  /* `storage.maxStoredBytes` holds on this port too: the store is the same. The object replaced is freed. */
  uint64_t stored_limit = svc->profile.storage_max_stored_bytes;
  if (stored_limit > 0U &&
      !femu_storage_quota_admits(stored_limit, femu_storage_quota_stored_bytes(&svc->storage_store),
                                 femu_storage_quota_key_size(&svc->storage_store, skey), (uint64_t)media_bytes.len)) {
    return reply_storage_err(is_gcs, arena, 402U, "Payment Required", FEMU_STORAGE_QUOTA_REASON,
                             FEMU_STORAGE_QUOTA_MESSAGE, out_status, out_reason, out_ct, out_body);
  }

  femu_slice_t ex_event_json = femu_slice_from_bytes(NULL, 0U);
  if (ex_found && svc->on_st_stage_event != NULL &&
      !serialize_storage_event_obj_json(&ex_meta, femu_slice_from_bytes(NULL, 0U), arena, &ex_event_json)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  femu_slice_t stored_json, pub_json, ev_pub_json;
  if (!serialize_storage_obj_json(&next_m, true, false, arena, &stored_json) ||
      !serialize_storage_obj_json(&next_m, false, is_gcs, arena, &pub_json) ||
      (svc->on_st_stage_event != NULL &&
       !serialize_storage_event_obj_json(&next_m, femu_slice_from_bytes(NULL, 0U), arena, &ev_pub_json))) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  if (svc->on_st_stage_event != NULL) {
    if (ex_found) {
      femu_i128_t ex_tc = now;
      (void)femu_parse_rfc3339(ex_meta.time_created, &ex_tc, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 1U, bucket, obj_name, ex_event_json, ex_tc, false, femu_i128_zero(), now, false)) {
        if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_ct, out_body);
      }
    }
    if (!svc->on_st_stage_event(
            svc->trigger_ctx, 0U, bucket, obj_name, ev_pub_json, now, false, femu_i128_zero(), now, false)) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return femu_services_reply_svc_err(
          FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_ct, out_body);
    }
  }

  char *resp_copy = NULL;
  if (out_retained_resp_copy != NULL && pub_json.len > 0U) {
    resp_copy = (char *)malloc(pub_json.len);
    if (resp_copy == NULL) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    memcpy(resp_copy, pub_json.ptr, pub_json.len);
  }

  if (femu_btree_upsert(&svc->storage_store, skey, stored_json, NULL) != FEMU_STORE_OK) {
    free(resp_copy);
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  svc->next_storage_gen = next_gen + 1ULL;
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (out_retained_resp_copy != NULL) *out_retained_resp_copy = resp_copy;
  *out_status = 200U;
  *out_reason = "OK";
  *out_ct = "application/json";
  *out_body = pub_json;
  return true;
}

/* --- Object Listing B+Tree Range-Scan Collector --- */

typedef struct {
  femu_arena_t *arena;
  femu_slice_t key_prefix; /* `"obj/{bucket}/"` */
  femu_slice_t prefix;
  femu_slice_t start_off;
  bool has_start_off;
  femu_slice_t end_off;
  bool has_end_off;
  bool hide_empty_segs;
  femu_slice_t *names;
  size_t count;
  size_t cap;
  bool oom;
} st_list_scan_t;

static bool st_list_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx_raw) {
  (void)val;
  st_list_scan_t *ctx = (st_list_scan_t *)ctx_raw;
  if (key.len <= ctx->key_prefix.len ||
      memcmp(key.ptr, ctx->key_prefix.ptr, ctx->key_prefix.len) != 0) {
    return false;
  }
  femu_slice_t oname = femu_slice_from_bytes(key.ptr + ctx->key_prefix.len, key.len - ctx->key_prefix.len);
  if (ctx->prefix.len > 0U) {
    if (oname.len < ctx->prefix.len || memcmp(oname.ptr, ctx->prefix.ptr, ctx->prefix.len) != 0) {
      return true;
    }
  }
  if (ctx->hide_empty_segs) {
    if (oname.len == 0U || oname.ptr[0] == '/' || oname.ptr[oname.len - 1U] == '/') return true;
    for (size_t i = 0U; i + 1U < oname.len; i++) {
      if (oname.ptr[i] == '/' && oname.ptr[i + 1U] == '/') return true;
    }
  }
  if (ctx->has_start_off && femu_slice_cmp(oname, ctx->start_off) < 0) return true;
  if (ctx->has_end_off && femu_slice_cmp(oname, ctx->end_off) >= 0) return true;

  if (ctx->count >= ctx->cap) {
    size_t ncap = ctx->cap == 0U ? 32U : ctx->cap * 2U;
    femu_slice_t *nn = (femu_slice_t *)femu_arena_alloc(ctx->arena, ncap * sizeof(femu_slice_t));
    if (nn == NULL) {
      ctx->oom = true;
      return false;
    }
    if (ctx->count > 0U) {
      memcpy(nn, ctx->names, ctx->count * sizeof(femu_slice_t));
    }
    ctx->names = nn;
    ctx->cap = ncap;
  }
  ctx->names[ctx->count] = femu_svc_arena_dup(ctx->arena, oname);
  if (oname.len > 0U && ctx->names[ctx->count].ptr == NULL) {
    ctx->oom = true;
    return false;
  }
  ctx->count++;
  return true;
}

typedef struct {
  femu_slice_t key;
  bool is_prefix;
} st_list_entry_t;

static int cmp_list_entries(const void *a, const void *b) {
  const st_list_entry_t *ea = (const st_list_entry_t *)a;
  const st_list_entry_t *eb = (const st_list_entry_t *)b;
  int c = femu_slice_cmp(ea->key, eb->key);
  if (c != 0) return c;
  return (int)ea->is_prefix - (int)eb->is_prefix;
}

static bool handle_storage_list(femu_services_t *svc,
                                bool is_gcs,
                                const femu_qparams_t *qp,
                                femu_slice_t default_project_id,
                                femu_slice_t bucket,
                                bool enforce_rules,
                                const femu_cel_auth_t *auth,
                                femu_i128_t now,
                                femu_arena_t *arena,
                                uint16_t *out_status,
                                const char **out_reason,
                                const char **out_ct,
                                femu_slice_t *out_body) {
  femu_slice_t prefix = femu_slice_from_cstr("");
  femu_slice_t delimiter = femu_slice_from_cstr("");
  (void)femu_svc_get_qparam(qp, "prefix", &prefix);
  (void)femu_svc_get_qparam(qp, "delimiter", &delimiter);

  if (!is_gcs) {
    if (prefix.len > 1024U || !femu_storage_fb_prefix_valid(prefix.ptr, (uint32_t)prefix.len)) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "The prefix parameter is required to be empty or ends with a single / character.",
                               out_status, out_reason, out_ct, out_body);
    }
  }

  femu_slice_t max_sl = femu_slice_from_cstr("");
  bool has_max = femu_svc_get_qparam(qp, "maxResults", &max_sl);
  uint64_t raw_max = 1000ULL;
  if (has_max && !femu_svc_parse_u64_strict(max_sl, &raw_max)) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Expect maxResults to be a positive number.",
                             out_status, out_reason, out_ct, out_body);
  }
  uint64_t clamped_max = FemuStorageAuthSpec_st_clamp_page_max(has_max, raw_max, 1000ULL);
  if (!is_gcs && clamped_max == 0ULL) {
    /* `/v0` validates `pageToken` & authorization before `maxResults=0`, or refuses `maxResults=0` with `400` */
    if (!enforce_rules) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Expect maxResults to be a positive number.",
                               out_status, out_reason, out_ct, out_body);
    }
  }

  femu_slice_t ptok_sl = femu_slice_from_cstr("");
  bool has_ptok = femu_svc_get_qparam(qp, "pageToken", &ptok_sl) && ptok_sl.len > 0U;
  femu_slice_t after_cursor = femu_slice_from_cstr("");
  if (has_ptok) {
    if (is_gcs) {
      after_cursor = ptok_sl;
    } else {
      /* Standard Base64 never contains spaces; restore `' '` -> `'+'` if unescaped `+` was passed in query */
      uint8_t *norm = (uint8_t *)femu_arena_alloc(arena, ptok_sl.len);
      if (norm == NULL) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
      }
      for (size_t i = 0U; i < ptok_sl.len; i++) norm[i] = (ptok_sl.ptr[i] == ' ') ? '+' : ptok_sl.ptr[i];
      if (femu_base64_std_decode(femu_slice_from_bytes(norm, ptok_sl.len), arena, &after_cursor) !=
              FEMU_CRYPTO_OK ||
          (after_cursor.len > 0U && !femu_utf8_validate(after_cursor.ptr, after_cursor.len))) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Invalid pageToken.", out_status, out_reason, out_ct, out_body);
      }
    }
  }

  if (enforce_rules) {
    if (!femu_storage_rules_list_version_ok(femu_cel_get_rules_version(femu_services_storage_ruleset(svc, bucket)))) {
      return reply_storage_err(
          false, arena, 400U, "Bad Request", "invalid",
          "Listing objects in a bucket is disallowed for rules_version = \"1\".\nPlease update storage security rules to rules_version = \"2\" to use list.",
          out_status, out_reason, out_ct, out_body);
    }
    femu_slice_t tail = femu_slice_eq(delimiter, femu_slice_from_cstr("/"))
                            ? femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT)
                            : (delimiter.len == 0U ? femu_slice_from_cstr(FEMU_CEL_ABSTRACT_LIST_PREFIX)
                                                   : femu_slice_from_cstr(FEMU_CEL_ABSTRACT_PREFIX));
    femu_slice_t trimmed_pfx =
        (prefix.len > 0U && prefix.ptr[prefix.len - 1U] == '/')
            ? femu_slice_from_bytes(prefix.ptr, prefix.len - 1U)
            : prefix;
    femu_slice_t segs[130];
    size_t scnt = 0U;
    if (!build_storage_rules_segs(bucket, trimmed_pfx, tail, segs, &scnt)) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Prefix exceeds maximum segment depth",
                               out_status, out_reason, out_ct, out_body);
    }
    bool allowed = false;
    if (!femu_services_eval_storage_rules(svc,
                                          femu_services_storage_ruleset(svc, bucket),
                                          default_project_id,
                                          FEMU_CEL_METHOD_LIST,
                                          segs,
                                          scnt,
                                          true,
                                          auth,
                                          now,
                                          false,
                                          NULL,
                                          false,
                                          false,
                                          NULL,
                                          arena,
                                          &allowed)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    if (!allowed) {
      return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                               "Permission denied. No LIST permission.",
                               out_status, out_reason, out_ct, out_body);
    }
    if (clamped_max == 0ULL) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Expect maxResults to be a positive number.",
                               out_status, out_reason, out_ct, out_body);
    }
  }

  if (is_gcs && clamped_max == 0ULL) {
    *out_status = 200U;
    *out_reason = "OK";
    *out_ct = "application/json";
    *out_body = femu_slice_from_cstr("{\"kind\":\"storage#objects\"}");
    return true;
  }

  femu_sbuf_t lo_b, hi_b;
  femu_sbuf_init(&lo_b, arena, 16U + bucket.len);
  femu_sbuf_init(&hi_b, arena, 16U + bucket.len);
  (void)femu_sbuf_puts(&lo_b, "obj/");
  (void)femu_sbuf_put(&lo_b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&lo_b, '/');
  (void)femu_sbuf_puts(&hi_b, "obj/");
  (void)femu_sbuf_put(&hi_b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&hi_b, '0');
  femu_slice_t lo_k, hi_k;
  bool ok_lo = femu_sbuf_finish_arena(&lo_b, &lo_k);
  bool ok_hi = femu_sbuf_finish_arena(&hi_b, &hi_k);
  if (!ok_lo || !ok_hi) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  st_list_scan_t scan;
  memset(&scan, 0, sizeof(scan));
  scan.arena = arena;
  scan.key_prefix = lo_k;
  scan.prefix = prefix;
  scan.hide_empty_segs = !is_gcs;
  if (is_gcs) {
    scan.has_start_off = femu_svc_get_qparam(qp, "startOffset", &scan.start_off) && scan.start_off.len > 0U;
    scan.has_end_off = femu_svc_get_qparam(qp, "endOffset", &scan.end_off) && scan.end_off.len > 0U;
  }
  (void)femu_btree_range_scan(&svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo_k},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi_k},
                              false, 0U, 0U, st_list_scan_cb, &scan);
  if (scan.oom) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  st_list_entry_t *entries = NULL;
  size_t ecnt = 0U;
  if (scan.count > 0U) {
    entries = (st_list_entry_t *)femu_arena_alloc(arena, scan.count * sizeof(st_list_entry_t));
    if (entries == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    for (size_t i = 0U; i < scan.count; i++) {
      femu_slice_t nm = scan.names[i];
      bool folded = false;
      if (delimiter.len > 0U && nm.len >= prefix.len + delimiter.len) {
        for (size_t p = prefix.len; p + delimiter.len <= nm.len; p++) {
          if (memcmp(nm.ptr + p, delimiter.ptr, delimiter.len) == 0) {
            femu_slice_t cp = femu_slice_from_bytes(nm.ptr, p + delimiter.len);
            entries[ecnt].key = cp;
            entries[ecnt].is_prefix = true;
            ecnt++;
            folded = true;
            break;
          }
        }
      }
      if (!folded) {
        entries[ecnt].key = nm;
        entries[ecnt].is_prefix = false;
        ecnt++;
      }
    }
    qsort(entries, ecnt, sizeof(st_list_entry_t), cmp_list_entries);
    /* Deduplicate identical folded `prefixes` */
    size_t w = 0U;
    for (size_t r = 0U; r < ecnt; r++) {
      if (w > 0U && entries[r].is_prefix && entries[w - 1U].is_prefix &&
          femu_slice_eq(entries[r].key, entries[w - 1U].key)) {
        continue;
      }
      entries[w++] = entries[r];
    }
    ecnt = w;
  }

  /* Apply `pageToken` cursor and `clamped_max` merged page window:
   * - Firebase `/v0` (`storage.rs:4745-4766`): token is Base64 of LAST returned entry (`> after_cursor`).
   * - GCS JSON API (`store.rs:3165-3192`): token is raw UTF-8 of FIRST unreturned entry (`>= after_cursor`, when starting with `prefix`). */
  size_t start_idx = 0U;
  if (has_ptok) {
    if (is_gcs) {
      bool cursor_in_pfx = (prefix.len == 0U ||
                            (after_cursor.len >= prefix.len &&
                             memcmp(after_cursor.ptr, prefix.ptr, prefix.len) == 0));
      if (cursor_in_pfx) {
        while (start_idx < ecnt && femu_slice_cmp(entries[start_idx].key, after_cursor) < 0) {
          start_idx++;
        }
      }
    } else {
      while (start_idx < ecnt && femu_slice_cmp(entries[start_idx].key, after_cursor) <= 0) {
        start_idx++;
      }
    }
  }
  size_t avail = ecnt > start_idx ? (ecnt - start_idx) : 0U;
  size_t page_n = avail > (size_t)clamped_max ? (size_t)clamped_max : avail;
  bool has_more = avail > page_n;

  femu_sbuf_t pfx_b, itm_b;
  femu_sbuf_init(&pfx_b, arena, 128U);
  femu_sbuf_init(&itm_b, arena, 256U);
  size_t npfx = 0U, nitm = 0U;
  for (size_t k = 0U; k < page_n; k++) {
    const st_list_entry_t *e = &entries[start_idx + k];
    if (e->is_prefix) {
      if (npfx > 0U) (void)femu_sbuf_put_byte(&pfx_b, ',');
      (void)femu_sbuf_put_json_str(&pfx_b, e->key);
      npfx++;
    } else {
      if (nitm > 0U) (void)femu_sbuf_put_byte(&itm_b, ',');
      if (!is_gcs) {
        (void)femu_sbuf_puts(&itm_b, "{\"name\":");
        (void)femu_sbuf_put_json_str(&itm_b, e->key);
        (void)femu_sbuf_puts(&itm_b, ",\"bucket\":");
        (void)femu_sbuf_put_json_str(&itm_b, bucket);
        (void)femu_sbuf_put_byte(&itm_b, '}');
      } else {
        femu_slice_t skey, raw_ref, raw_copy;
        femu_json_val_t ej;
        st_obj_meta_t em;
        femu_slice_t pub_j;
        if (!build_storage_key(bucket, e->key, arena, &skey) ||
            !femu_btree_get(&svc->storage_store, skey, &raw_ref)) {
          pfx_b.oom = true;
          break;
        }
        raw_copy = femu_svc_arena_dup(arena, raw_ref);
        if ((raw_ref.len > 0U && raw_copy.ptr == NULL) ||
            femu_json_parse(raw_copy, arena, &ej) != FEMU_JSON_OK) {
          pfx_b.oom = true;
          break;
        }
        extract_stored_obj_meta(bucket, e->key, &ej, &em);
        if (!serialize_storage_obj_json(&em, false, true, arena, &pub_j)) {
          pfx_b.oom = true;
          break;
        }
        (void)femu_sbuf_put(&itm_b, pub_j.ptr, pub_j.len);
      }
      nitm++;
    }
  }
  femu_slice_t pfx_sl, itm_sl;
  bool ok_pfx = femu_sbuf_finish_arena(&pfx_b, &pfx_sl);
  bool ok_itm = femu_sbuf_finish_arena(&itm_b, &itm_sl);
  if (!ok_pfx || !ok_itm) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  femu_slice_t next_tok = femu_slice_from_cstr("");
  if (has_more && page_n > 0U) {
    if (is_gcs) {
      next_tok = entries[start_idx + page_n].key;
    } else {
      femu_slice_t last_key = entries[start_idx + page_n - 1U].key;
      if (femu_base64_std_encode(last_key, arena, &next_tok) != FEMU_CRYPTO_OK) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
      }
    }
  }

  femu_sbuf_t out_b;
  femu_sbuf_init(&out_b, arena, 128U + pfx_sl.len + itm_sl.len + next_tok.len);
  if (!is_gcs) {
    (void)femu_sbuf_puts(&out_b, "{\"prefixes\":[");
    (void)femu_sbuf_put(&out_b, pfx_sl.ptr, pfx_sl.len);
    (void)femu_sbuf_puts(&out_b, "],\"items\":[");
    (void)femu_sbuf_put(&out_b, itm_sl.ptr, itm_sl.len);
    (void)femu_sbuf_put_byte(&out_b, ']');
    if (has_more) {
      (void)femu_sbuf_puts(&out_b, ",\"nextPageToken\":");
      (void)femu_sbuf_put_json_str(&out_b, next_tok);
    }
    (void)femu_sbuf_put_byte(&out_b, '}');
  } else {
    (void)femu_sbuf_puts(&out_b, "{\"kind\":\"storage#objects\"");
    if (has_more) {
      (void)femu_sbuf_puts(&out_b, ",\"nextPageToken\":");
      (void)femu_sbuf_put_json_str(&out_b, next_tok);
    }
    if (npfx > 0U) {
      (void)femu_sbuf_puts(&out_b, ",\"prefixes\":[");
      (void)femu_sbuf_put(&out_b, pfx_sl.ptr, pfx_sl.len);
      (void)femu_sbuf_put_byte(&out_b, ']');
    }
    if (nitm > 0U) {
      (void)femu_sbuf_puts(&out_b, ",\"items\":[");
      (void)femu_sbuf_put(&out_b, itm_sl.ptr, itm_sl.len);
      (void)femu_sbuf_put_byte(&out_b, ']');
    }
    (void)femu_sbuf_put_byte(&out_b, '}');
  }
  if (!femu_sbuf_finish_arena(&out_b, out_body)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  *out_status = 200U;
  *out_reason = "OK";
  *out_ct = "application/json";
  return true;
}

/* --- Resumable Upload Helpers (`/v0` `X-Goog-Upload-*` & GCS `Content-Range`) --- */

static femu_storage_upload_t *alloc_upload_slot(femu_services_t *svc, bool is_gcs) {
  femu_storage_upload_t *slot = NULL;
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    if (svc->uploads[i].state == FEMU_ST_UPLOAD_FREE) {
      slot = &svc->uploads[i];
      break;
    }
  }
  if (slot == NULL) {
    /* Reclaim a finalized or cancelled slot if all 32 slots are occupied */
    for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
      if (svc->uploads[i].state != FEMU_ST_UPLOAD_ACTIVE) {
        storage_free_upload_slot(svc, &svc->uploads[i]);
        slot = &svc->uploads[i];
        break;
      }
    }
  }
  if (slot == NULL) return NULL;
  memset(slot, 0, sizeof(*slot));
  uint64_t seq = svc->next_upload_seq++;
  uint8_t msg[21] = {'s', 't', 'u', 'p', (uint8_t)(is_gcs ? 1 : 0)};
  femu_tx_pack_u64_be(msg + 5U, svc->db_incarnation);
  femu_tx_pack_u64_be(msg + 13U, seq);
  uint8_t mac[32];
  femu_hmac_sha256(svc->jwt_secret, femu_slice_from_bytes(msg, sizeof(msg)), mac);
  int n = snprintf(slot->upload_id,
                   sizeof(slot->upload_id),
                   "up-%" PRIu64 "-%02x%02x%02x%02x%02x%02x%02x%02x",
                   seq,
                   mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]);
  slot->upload_id_len = (size_t)n;
  slot->state = FEMU_ST_UPLOAD_ACTIVE;
  slot->is_gcs = is_gcs;
  return slot;
}

static femu_storage_upload_t *find_upload_slot(femu_services_t *svc, bool is_gcs, femu_slice_t id, femu_slice_t bucket) {
  if (id.len == 0U) return NULL;
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &svc->uploads[i];
    if (u->upload_id[0] != 'x' && u->state != FEMU_ST_UPLOAD_FREE && u->is_gcs == is_gcs &&
        u->upload_id_len == id.len &&
        femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id) &&
        u->bucket_len == bucket.len && memcmp(u->bucket, bucket.ptr, bucket.len) == 0) {
      return u;
    }
  }
  return NULL;
}

typedef enum { UPLOAD_APPENDED, UPLOAD_TOO_LARGE, UPLOAD_BUDGET_EXHAUSTED,
               UPLOAD_ALLOCATION_FAILED, UPLOAD_SPILL_FAILED } upload_append_result_t;

static upload_append_result_t upload_append_bytes(femu_services_t *svc, femu_storage_upload_t *u, femu_slice_t chunk,
                                                   uint64_t object_limit) {
  if (chunk.len == 0U) return UPLOAD_APPENDED;
  uint64_t next_received = 0U;
  if (FemuStorageAuthSpec_st_resumable_chunk_step((uint64_t)u->received, (uint64_t)u->received, (uint64_t)chunk.len,
                                                 object_limit, &next_received) != 0U) {
    return UPLOAD_TOO_LARGE;
  }
  const size_t max_capacity = (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES;
  if (next_received > max_capacity) return UPLOAD_BUDGET_EXHAUSTED;
  size_t need = (size_t)next_received;
  if (need > u->cap) {
    size_t ncap = u->cap == 0U ? 4096U : u->cap;
    while (ncap < need) {
      if (ncap > max_capacity / 2U) {
        ncap = max_capacity;
        break;
      }
      ncap *= 2U;
    }
    size_t delta = ncap - u->cap;
    if (delta > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
      return UPLOAD_BUDGET_EXHAUSTED;
    }
    uint8_t *nb = (uint8_t *)realloc(u->buf, ncap);
    if (nb == NULL) return UPLOAD_ALLOCATION_FAILED;
    u->buf = nb;
    u->cap = ncap;
    svc->retained_upload_bytes += delta;
  }
  memcpy(u->buf + u->received, chunk.ptr, chunk.len);
  u->received += chunk.len;
  return UPLOAD_APPENDED;
}

static bool build_final_upload_media(const femu_services_t *svc,
                                     const femu_storage_upload_t *u,
                                     femu_slice_t chunk,
                                     femu_arena_t *arena,
                                     femu_slice_t *out_media,
                                     bool *out_over_budget) {
  *out_over_budget = false;
  if (u->received == 0U) {
    *out_media = chunk;
    return true;
  }
  if (chunk.len == 0U) {
    *out_media = femu_slice_from_bytes(u->buf, u->received);
    return true;
  }
  if (chunk.len > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
    *out_over_budget = true;
    return false;
  }
  size_t total = u->received + chunk.len;
  uint8_t *combined = (uint8_t *)femu_arena_alloc(arena, total);
  if (combined == NULL) return false;
  memcpy(combined, u->buf, u->received);
  memcpy(combined + u->received, chunk.ptr, chunk.len);
  *out_media = femu_slice_from_bytes(combined, total);
  return true;
}

static void push_extra_hdr(femu_http_header_t *hdrs, size_t *cnt, const char *name_cstr, femu_slice_t val) {
  hdrs[*cnt].name = femu_slice_from_cstr(name_cstr);
  hdrs[*cnt].value = val;
  (*cnt)++;
}

static bool parse_gcs_content_range(femu_slice_t cr,
                                    bool *out_is_probe,
                                    bool *out_is_star_zero,
                                    uint64_t *out_start,
                                    uint64_t *out_end,
                                    bool *out_has_total,
                                    uint64_t *out_total) {
  *out_is_probe = false;
  *out_is_star_zero = false;
  *out_start = 0ULL;
  *out_end = 0ULL;
  *out_has_total = false;
  *out_total = 0ULL;

  cr = trim_ascii_ws(cr);
  if (cr.len < 7U || !ascii_istarts_with(cr, "bytes ")) return false;
  femu_slice_t rest = trim_ascii_ws(femu_slice_from_bytes(cr.ptr + 6U, cr.len - 6U));
  size_t sl = 0U;
  while (sl < rest.len && rest.ptr[sl] != '/') sl++;
  if (sl == 0U || sl + 1U >= rest.len) return false;
  femu_slice_t lhs = femu_slice_from_bytes(rest.ptr, sl);
  femu_slice_t rhs = femu_slice_from_bytes(rest.ptr + sl + 1U, rest.len - sl - 1U);

  if (!femu_slice_eq(rhs, femu_slice_from_cstr("*"))) {
    if (!femu_svc_parse_u64_strict(rhs, out_total)) return false;
    *out_has_total = true;
  }
  if (femu_slice_eq(lhs, femu_slice_from_cstr("*"))) {
    if (*out_has_total && *out_total == 0ULL) {
      *out_is_star_zero = true;
    } else {
      *out_is_probe = true;
    }
    return true;
  }
  size_t dash = 0U;
  while (dash < lhs.len && lhs.ptr[dash] != '-') dash++;
  if (dash == 0U || dash + 1U >= lhs.len) return false;
  return femu_svc_parse_u64_strict(femu_slice_from_bytes(lhs.ptr, dash), out_start) &&
         femu_svc_parse_u64_strict(femu_slice_from_bytes(lhs.ptr + dash + 1U, lhs.len - dash - 1U), out_end);
}

/* `bytes START-*`/`*` or `bytes START-*`/`TOTAL`: a span with no stated end, which carries the rest of the object. */
static bool parse_gcs_open_ended_range(femu_slice_t cr, uint64_t *out_start, bool *out_has_total,
                                       uint64_t *out_total) {
  cr = trim_ascii_ws(cr);
  if (cr.len < 7U || memcmp(cr.ptr, "bytes ", 6U) != 0) return false;
  const uint8_t *p = cr.ptr + 6U;
  size_t n = cr.len - 6U, slash = 0U;
  while (slash < n && p[slash] != '/') slash++;
  if (slash < 3U || slash + 1U >= n || p[slash - 1U] != '*' || p[slash - 2U] != '-') return false;
  uint64_t start = 0ULL, total = 0ULL;
  if (!femu_svc_parse_u64_strict(trim_ascii_ws(femu_slice_from_bytes(p, slash - 2U)), &start)) return false;
  femu_slice_t rhs = femu_slice_from_bytes(p + slash + 1U, n - slash - 1U);
  bool has_total = !femu_slice_eq(rhs, femu_slice_from_cstr("*"));
  if (has_total && !femu_svc_parse_u64_strict(trim_ascii_ws(rhs), &total)) return false;
  *out_start = start;
  *out_has_total = has_total;
  *out_total = total;
  return true;
}

static bool token_matches_comma_list(femu_slice_t csv, femu_slice_t tok) {
  if (tok.len == 0U || csv.len == 0U) return false;
  size_t p = 0U;
  while (p < csv.len) {
    size_t st = p;
    while (p < csv.len && csv.ptr[p] != ',') p++;
    femu_slice_t item = femu_slice_from_bytes(csv.ptr + st, p - st);
    if (femu_ct_slice_eq(item, tok)) return true;
    if (p < csv.len && csv.ptr[p] == ',') p++;
  }
  return false;
}

/* --- Public Storage HTTP/1.1 Dispatcher --- */

bool femu_storage_dispatch_http1(femu_services_t *svc,
                                 const femu_http1_req_t *req,
                                 const femu_qparams_t *qp,
                                 femu_slice_t default_project_id,
                                 const femu_cel_auth_t *auth,
                                 bool admin_bypass,
                                 femu_slice_t raw_auth_hdr,
                                 femu_i128_t now,
                                 femu_arena_t *arena,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_http_header_t *out_extra_hdrs,
                                 size_t *out_extra_hdr_count,
                                 femu_slice_t *out_body) {
  femu_slice_t bucket, obj_name;
  st_path_kind_t pkind = classify_storage_path(req->path_raw, arena, &bucket, &obj_name);
  if (pkind == ST_PATH_NONE) return false;
  if (svc->storage_disabled) {
    /* The Firestore listener checks a supplied JSON body before reporting an unrecognized route. */
    femu_json_val_t ignored;
    femu_json_err_t parsed = req->body.len == 0U ? FEMU_JSON_OK : femu_json_parse(req->body, arena, &ignored);
    if (parsed != FEMU_JSON_OK) {
      femu_svc_err_t err = parsed == FEMU_JSON_ERR_OOM ? FEMU_SVC_ERR_OOM : FEMU_SVC_ERR_INVALID_ARGUMENT;
      return femu_services_reply_svc_err(err, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 404U;
    *out_reason = "Not Found";
    *out_content_type = "text/plain; charset=utf-8";
    *out_body = femu_slice_from_cstr("Not Found\n");
    return true;
  }

  if (pkind == ST_PATH_FB_ROOT) {
    if (!femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Unsupported method", out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{\"emulator\":\"storage\"}");
    return true;
  }

  bool is_gcs = (pkind != ST_PATH_FB_V0);
  if (pkind == ST_PATH_BAD_ENCODING) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Invalid percent-encoding or UTF-8 in object name",
                             out_status, out_reason, out_content_type, out_body);
  }
  /* App Check before the rules and any mutation. What it admitted is kept: this dispatcher shares the resumable
   * session table with the Storage port, so a session bound to one app is continued here by that app only. */
  femu_appcheck_storage_request_t ac_request = {is_gcs, is_gcs, admin_bypass, false, req->method,
                                                svc->current_remote_peer};
  femu_appcheck_storage_admission_t admitted;
  if (!femu_appcheck_gate_storage_request(svc->appcheck, req, default_project_id, &ac_request, now, arena, &admitted,
                                          out_status, out_reason, out_content_type, out_body)) {
    return true;
  }
  if (is_gcs && !admin_bypass) {
    return femu_services_reply_svc_err(
        FEMU_SVC_ERR_PERMISSION_DENIED, arena, out_status, out_reason, out_content_type, out_body);
  }
  if (!valid_bucket_name(bucket)) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Invalid bucket name", out_status, out_reason, out_content_type, out_body);
  }

  if (obj_name.len == 0U) {
    (void)femu_svc_get_qparam(qp, "name", &obj_name);
  }
  femu_slice_t upload_type = femu_slice_from_cstr("");
  femu_slice_t upload_id = femu_slice_from_cstr("");
  femu_slice_t upload_proto = femu_slice_from_cstr("");
  femu_slice_t upload_cmd = femu_slice_from_cstr("");
  (void)femu_svc_get_qparam(qp, "uploadType", &upload_type);
  (void)femu_svc_get_qparam(qp, "upload_id", &upload_id);
  if (!femu_http1_get_header(req, "x-goog-upload-protocol", &upload_proto)) {
    (void)femu_svc_get_qparam(qp, "upload_protocol", &upload_proto);
  }
  (void)femu_http1_get_header(req, "x-goog-upload-command", &upload_cmd);
  upload_proto = trim_ascii_ws(upload_proto);
  upload_cmd = trim_ascii_ws(upload_cmd);

  st_precond_t precond;
  if (!parse_storage_preconds(qp, &precond)) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Invalid generation or metageneration precondition",
                             out_status, out_reason, out_content_type, out_body);
  }

  bool enforce_st_rules = !is_gcs && !admin_bypass && storage_requires_rules(svc, default_project_id, bucket);
  femu_slice_t host_hdr = femu_slice_from_cstr("localhost");
  if (femu_http1_get_header(req, "host", &host_hdr)) host_hdr = trim_ascii_ws(host_hdr);
  if (host_hdr.len == 0U) host_hdr = femu_slice_from_cstr("localhost");

  /* =========================================================================
   * 1. Object Listing (`GET /v0/b/{bucket}/o` & `GET [/storage/v1]/b/{bucket}/o`)
   * ========================================================================= */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("GET")) &&
      obj_name.len == 0U && upload_id.len == 0U && pkind != ST_PATH_GCS_UPLOAD) {
    return handle_storage_list(svc, is_gcs, qp, default_project_id, bucket, enforce_st_rules,
                               auth, now, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* =========================================================================
   * 2. Firebase `/v0` Resumable Upload (`X-Goog-Upload-Protocol: resumable`)
   * ========================================================================= */
  if (!is_gcs && (ascii_ieq_cstr(upload_proto, "resumable") || upload_cmd.len > 0U || upload_id.len > 0U)) {
    bool c_start = false, c_upload = false, c_final = false, c_query = false, c_cancel = false;
    if (upload_cmd.len == 0U) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Missing X-Goog-Upload-Command header",
                               out_status, out_reason, out_content_type, out_body);
    }
    size_t cp = 0U;
    while (cp < upload_cmd.len) {
      size_t cs = cp;
      while (cp < upload_cmd.len && upload_cmd.ptr[cp] != ',') cp++;
      femu_slice_t tok = trim_ascii_ws(femu_slice_from_bytes(upload_cmd.ptr + cs, cp - cs));
      if (cp < upload_cmd.len && upload_cmd.ptr[cp] == ',') cp++;
      if (ascii_ieq_cstr(tok, "start")) c_start = true;
      else if (ascii_ieq_cstr(tok, "upload")) c_upload = true;
      else if (ascii_ieq_cstr(tok, "finalize")) c_final = true;
      else if (ascii_ieq_cstr(tok, "query")) c_query = true;
      else if (ascii_ieq_cstr(tok, "cancel")) c_cancel = true;
      else {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Invalid X-Goog-Upload-Command",
                                 out_status, out_reason, out_content_type, out_body);
      }
    }
    int exclusive = (c_start ? 1 : 0) + ((c_upload || c_final) ? 1 : 0) + (c_query ? 1 : 0) + (c_cancel ? 1 : 0);
    if (exclusive != 1) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Conflicting X-Goog-Upload-Command tokens",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (c_start) {
      if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST")) &&
          !femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Resumable start requires POST or PUT",
                                 out_status, out_reason, out_content_type, out_body);
      }
      bool has_decl_len = false;
      uint64_t decl_len = 0ULL;
      femu_slice_t h_cl = femu_slice_from_cstr("");
      if (femu_http1_get_header(req, "x-goog-upload-header-content-length", &h_cl)) {
        h_cl = trim_ascii_ws(h_cl);
        if (!femu_svc_parse_u64_strict(h_cl, &decl_len)) {
          return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                   "Invalid X-Goog-Upload-Header-Content-Length",
                                   out_status, out_reason, out_content_type, out_body);
        }
        if (decl_len > storage_upload_object_limit(svc)) {
          return reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                   "Declared upload exceeds object size limit",
                                   out_status, out_reason, out_content_type, out_body);
        }
        has_decl_len = true;
      }
      femu_slice_t h_ct = femu_slice_from_cstr("");
      if (femu_http1_get_header(req, "x-goog-upload-header-content-type", &h_ct)) {
        h_ct = trim_ascii_ws(h_ct);
      }
      femu_json_val_t jmeta;
      const femu_json_val_t *jmeta_ptr = NULL;
      if (req->body.len > 0U) {
        if ((uint64_t)req->body.len > FEMU_MAX_STORAGE_META_JSON_BYTES) {
          return reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                   "Resumable metadata JSON exceeds 64 KiB limit",
                                   out_status, out_reason, out_content_type, out_body);
        }
        if (femu_json_parse(req->body, arena, &jmeta) != FEMU_JSON_OK || jmeta.kind != FEMU_JSON_OBJECT) {
          return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                   "Invalid resumable metadata JSON",
                                   out_status, out_reason, out_content_type, out_body);
        }
        jmeta_ptr = &jmeta;
      }
      st_obj_meta_t tmp_m;
      memset(&tmp_m, 0, sizeof(tmp_m));
      femu_slice_t json_name;
      if (!parse_incoming_meta_json(jmeta_ptr, h_ct, arena, &tmp_m, &json_name)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Invalid object metadata",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (h_ct.len > 0U) {
        if (!valid_header_meta_value(h_ct) || h_ct.len >= sizeof(((femu_storage_upload_t *)0)->content_type)) {
          return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                   "Invalid X-Goog-Upload-Header-Content-Type",
                                   out_status, out_reason, out_content_type, out_body);
        }
        tmp_m.content_type = h_ct;
      }
      if (obj_name.len == 0U) obj_name = json_name;
      if (!valid_object_name(obj_name)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Invalid object name",
                                 out_status, out_reason, out_content_type, out_body);
      }

      femu_storage_upload_t *u = alloc_upload_slot(svc, false);
      if (u == NULL) {
        return reply_storage_err(false, arena, 429U, "Too Many Requests", "rateLimitExceeded",
                                 "Too many active resumable upload sessions",
                                 out_status, out_reason, out_content_type, out_body);
      }
      memcpy(u->bucket, bucket.ptr, bucket.len);
      u->bucket_len = bucket.len;
      memcpy(u->obj_name, obj_name.ptr, obj_name.len);
      u->obj_name_len = obj_name.len;
      if (tmp_m.content_type.len < sizeof(u->content_type)) {
        memcpy(u->content_type, tmp_m.content_type.ptr, tmp_m.content_type.len);
        u->content_type_len = tmp_m.content_type.len;
      }
      femu_slice_t q_dl = femu_slice_from_cstr("");
      if (femu_svc_get_qparam(qp, "downloadTokens", &q_dl) && q_dl.len < sizeof(u->dl_token)) {
        memcpy(u->dl_token, q_dl.ptr, q_dl.len);
        u->dl_token_len = q_dl.len;
      }
      if (req->body.len > 0U) {
        if (req->body.len > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
          storage_free_upload_slot(svc, u);
          return reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                   "Upload capacity exceeded",
                                   out_status, out_reason, out_content_type, out_body);
        }
        u->meta_json = (char *)malloc(req->body.len);
        if (u->meta_json == NULL) {
          storage_free_upload_slot(svc, u);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        memcpy(u->meta_json, req->body.ptr, req->body.len);
        u->meta_json_len = req->body.len;
        svc->retained_upload_bytes += req->body.len;
      }
      u->has_declared_total = has_decl_len;
      u->declared_total = decl_len;
      u->starter_admin_bypass = admin_bypass;
      if (raw_auth_hdr.len > 0U) {
        u->starter_auth_hdr = (char *)malloc(raw_auth_hdr.len);
        if (u->starter_auth_hdr == NULL) {
          storage_free_upload_slot(svc, u);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        memcpy(u->starter_auth_hdr, raw_auth_hdr.ptr, raw_auth_hdr.len);
        u->starter_auth_hdr_len = raw_auth_hdr.len;
      }

      femu_slice_t enc_name;
      if (!femu_svc_percent_encode(obj_name, arena, &enc_name)) {
        storage_free_upload_slot(svc, u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_sbuf_t ub;
      femu_sbuf_init(&ub, arena, 192U + enc_name.len);
      (void)femu_sbuf_puts(&ub, "http://");
      (void)femu_sbuf_put(&ub, host_hdr.ptr, host_hdr.len);
      (void)femu_sbuf_puts(&ub, "/v0/b/");
      (void)femu_sbuf_put(&ub, bucket.ptr, bucket.len);
      (void)femu_sbuf_puts(&ub, "/o?name=");
      (void)femu_sbuf_put(&ub, enc_name.ptr, enc_name.len);
      (void)femu_sbuf_puts(&ub, "&upload_id=");
      (void)femu_sbuf_put(&ub, u->upload_id, u->upload_id_len);
      (void)femu_sbuf_puts(&ub, "&upload_protocol=resumable");
      femu_slice_t up_url;
      if (!femu_sbuf_finish_arena(&ub, &up_url)) {
        storage_free_upload_slot(svc, u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }

      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-url", up_url);
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("active"));
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    femu_storage_upload_t *u = find_upload_slot(svc, false, upload_id, bucket);
    /* The compatibility dispatcher holds in-memory sessions. File sessions use the Storage listener. */
    if (u == NULL || u->spill != NULL) {
      return reply_storage_err(false, arena, 404U, "Not Found", "notFound",
                               "Upload session not found",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (!femu_appcheck_storage_may_continue(&admitted, u->ac_bound, u->ac_app_id, u->ac_epoch)) {
      return femu_appcheck_storage_foreign_session(false, arena, out_status, out_reason, out_content_type, out_body) ||
             true;
    }

    /* Verify or recover starter principal bound at `start` */
    femu_cel_auth_t eff_auth = *auth;
    bool eff_admin = admin_bypass;
    femu_slice_t saved_hdr = femu_slice_from_bytes((const uint8_t *)u->starter_auth_hdr, u->starter_auth_hdr_len);
    if (raw_auth_hdr.len > 0U) {
      if (raw_auth_hdr.len != saved_hdr.len || !femu_ct_slice_eq(raw_auth_hdr, saved_hdr)) {
        return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                                 "Upload session principal mismatch",
                                 out_status, out_reason, out_content_type, out_body);
      }
    } else if (saved_hdr.len > 0U) {
      if (!femu_auth_extract_bearer(svc, saved_hdr, now, arena, &eff_auth, &eff_admin)) {
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_UNAUTHENTICATED, arena, out_status, out_reason, out_content_type, out_body);
      }
    } else {
      eff_admin = u->starter_admin_bypass;
    }

    if (c_query) {
      const char *st_str =
          (u->state == FEMU_ST_UPLOAD_ACTIVE)
              ? "active"
              : ((u->state == FEMU_ST_UPLOAD_FINAL || u->state == FEMU_ST_UPLOAD_DENIED) ? "final" : "cancelled");
      char rcv_buf[32];
      int rn = snprintf(rcv_buf, sizeof(rcv_buf), "%zu", u->received);
      femu_slice_t rcv_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rcv_buf, (size_t)rn));
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr(st_str));
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-size-received", rcv_sl);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    if (c_cancel) {
      if (u->state == FEMU_ST_UPLOAD_FINAL || u->state == FEMU_ST_UPLOAD_DENIED) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload already finalized",
                                 out_status, out_reason, out_content_type, out_body);
      }
      u->state = FEMU_ST_UPLOAD_CANCELLED;
      storage_release_upload_buf(svc, u);
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("cancelled"));
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_cstr("Upload was cancelled");
      return true;
    }

    if (u->state == FEMU_ST_UPLOAD_DENIED && !c_upload && c_final && req->body.len == 0U) {
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("final"));
      return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                               "Permission denied. No WRITE permission.",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (u->state != FEMU_ST_UPLOAD_ACTIVE) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Upload session is no longer active",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (c_upload) {
      femu_slice_t off_sl = femu_slice_from_cstr("");
      uint64_t off_val = 0ULL;
      if (!femu_http1_get_header(req, "x-goog-upload-offset", &off_sl) ||
          !femu_svc_parse_u64_strict(trim_ascii_ws(off_sl), &off_val)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Missing or invalid X-Goog-Upload-Offset",
                                 out_status, out_reason, out_content_type, out_body);
      }
      uint64_t next_rec = 0ULL;
      uint8_t step_rc = FemuStorageAuthSpec_st_resumable_chunk_step(
          (uint64_t)u->received, off_val, (uint64_t)req->body.len, storage_upload_object_limit(svc), &next_rec);
      if (step_rc == 1U) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload offset mismatch",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (step_rc == 2U) {
        return reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (u->has_declared_total && next_rec > u->declared_total) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload exceeds declared X-Goog-Upload-Header-Content-Length",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (!c_final) {
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, storage_upload_object_limit(svc));
        if (appended != UPLOAD_APPENDED) {
          return appended != UPLOAD_ALLOCATION_FAILED ? reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                            "Upload capacity exceeded", out_status, out_reason, out_content_type, out_body)
                        : femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      }
    } else if (req->body.len > 0U) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Finalize without upload command must have empty body",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (!c_final) {
      char rcv_buf[32];
      int rn = snprintf(rcv_buf, sizeof(rcv_buf), "%zu", u->received);
      femu_slice_t rcv_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rcv_buf, (size_t)rn));
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("active"));
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-size-received", rcv_sl);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    femu_slice_t fin_chunk = c_upload ? req->body : femu_slice_from_bytes(NULL, 0U);
    size_t final_len = u->received + fin_chunk.len;
    if (u->has_declared_total && (uint64_t)final_len != u->declared_total) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Finalized upload size does not match declared X-Goog-Upload-Header-Content-Length",
                               out_status, out_reason, out_content_type, out_body);
    }

    /* Finalize `/v0` upload without growing `u->buf` / `retained_upload_bytes`, so any `500` OOM
     * leaves `u->received`, `u->cap`, and `svc->retained_upload_bytes` 100% untouched! */
    femu_slice_t final_media;
    bool over_fin = false;
    if (!build_final_upload_media(svc, u, fin_chunk, arena, &final_media, &over_fin)) {
      return over_fin
                 ? reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                     "Upload capacity exceeded", out_status, out_reason, out_content_type, out_body)
                 : femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    st_obj_meta_t in_meta;
    memset(&in_meta, 0, sizeof(in_meta));
    femu_json_val_t jm;
    const femu_json_val_t *jm_ptr = NULL;
    if (u->meta_json_len > 0U) {
      if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)u->meta_json, u->meta_json_len), arena, &jm) !=
          FEMU_JSON_OK) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      jm_ptr = &jm;
    }
    femu_slice_t saved_ct = femu_slice_from_bytes((const uint8_t *)u->content_type, u->content_type_len);
    if (!parse_incoming_meta_json(jm_ptr, saved_ct, arena, &in_meta, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (saved_ct.len > 0U) in_meta.content_type = saved_ct;

    femu_slice_t final_bucket = femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len);
    bool enf_final = !eff_admin && storage_requires_rules(svc, default_project_id, final_bucket);
    bool ok = commit_storage_object(
        svc,
        false,
        default_project_id,
        final_bucket,
        femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len),
        final_media,
        &in_meta,
        femu_slice_from_bytes((const uint8_t *)u->dl_token, u->dl_token_len),
        NULL,
        enf_final,
        &eff_auth,
        now,
        arena,
        NULL,
        out_status,
        out_reason,
        out_content_type,
        out_body);
    /* The bound's refusal (402) leaves the session as it was, so it can finish once there is room. */
    if (*out_status >= 500U || *out_status == 429U || *out_status == 402U) {
      return ok;
    }
    if (*out_status == 200U) {
      u->received = final_len;
      u->state = FEMU_ST_UPLOAD_FINAL;
      storage_release_upload_buf(svc, u);
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("final"));
    } else if (*out_status == 403U) {
      u->received = final_len;
      u->state = FEMU_ST_UPLOAD_DENIED;
      storage_release_upload_buf(svc, u);
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "x-goog-upload-status", femu_slice_from_cstr("final"));
    } else {
      u->state = FEMU_ST_UPLOAD_CANCELLED;
      storage_release_upload_buf(svc, u);
    }
    return ok;
  }

  /* =========================================================================
   * 3. GCS Resumable Upload (`/upload/storage/v1/b/{bucket}/o?uploadType=resumable` & `?upload_id=...`)
   * ========================================================================= */
  if (is_gcs && pkind == ST_PATH_GCS_UPLOAD &&
      (femu_slice_eq(upload_type, femu_slice_from_cstr("resumable")) || upload_id.len > 0U)) {
    if (upload_id.len == 0U) {
      if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "GCS resumable initiation requires POST",
                                 out_status, out_reason, out_content_type, out_body);
      }
      femu_json_val_t jm;
      const femu_json_val_t *jm_ptr = NULL;
      if (req->body.len > 0U) {
        if ((uint64_t)req->body.len > FEMU_MAX_STORAGE_META_JSON_BYTES) {
          return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                   "Resumable metadata JSON exceeds 64 KiB limit",
                                   out_status, out_reason, out_content_type, out_body);
        }
        if (femu_json_parse(req->body, arena, &jm) != FEMU_JSON_OK || jm.kind != FEMU_JSON_OBJECT) {
          return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                   "Invalid JSON body", out_status, out_reason, out_content_type, out_body);
        }
        jm_ptr = &jm;
      }
      st_obj_meta_t tmp_m;
      memset(&tmp_m, 0, sizeof(tmp_m));
      femu_slice_t q_ct = femu_slice_from_cstr("");
      (void)femu_svc_get_qparam(qp, "contentType", &q_ct);
      femu_slice_t json_name;
      if (!parse_incoming_meta_json(jm_ptr, q_ct, arena, &tmp_m, &json_name)) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Invalid object metadata", out_status, out_reason, out_content_type, out_body);
      }
      if (obj_name.len == 0U) obj_name = json_name;
      if (!valid_object_name(obj_name)) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Invalid object name", out_status, out_reason, out_content_type, out_body);
      }

      /* Check preconditions upfront at GCS resumable `start` */
      femu_slice_t skey;
      if (!build_storage_key(bucket, obj_name, arena, &skey)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_slice_t ex_ref;
      bool ex_found = femu_btree_get(&svc->storage_store, skey, &ex_ref);
      st_obj_meta_t ex_m;
      memset(&ex_m, 0, sizeof(ex_m));
      if (ex_found) {
        femu_json_val_t ej;
        femu_slice_t ec = femu_svc_arena_dup(arena, ex_ref);
        if (femu_json_parse(ec, arena, &ej) == FEMU_JSON_OK) extract_stored_obj_meta(bucket, obj_name, &ej, &ex_m);
      }
      uint8_t prc = FemuStorageAuthSpec_st_check_precond(ex_found, ex_m.generation, ex_m.metageneration,
                                                         precond.has_gm, precond.gm, precond.has_mm, precond.mm,
                                                         precond.has_gnm, precond.gnm, precond.has_mnm, precond.mnm);
      if (prc == 1U) {
        return reply_storage_err(true, arena, 412U, "Precondition Failed", "conditionNotMet",
                                 "At least one of the pre-conditions you specified did not hold.",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (prc == 2U) {
        *out_status = 304U;
        *out_reason = "Not Modified";
        *out_content_type = "application/json";
        *out_body = femu_slice_from_bytes(NULL, 0U);
        return true;
      }

      femu_storage_upload_t *u = alloc_upload_slot(svc, true);
      if (u == NULL) {
        return reply_storage_err(true, arena, 429U, "Too Many Requests", "rateLimitExceeded",
                                 "Too many active upload sessions",
                                 out_status, out_reason, out_content_type, out_body);
      }
      memcpy(u->bucket, bucket.ptr, bucket.len);
      u->bucket_len = bucket.len;
      memcpy(u->obj_name, obj_name.ptr, obj_name.len);
      u->obj_name_len = obj_name.len;
      if (tmp_m.content_type.len < sizeof(u->content_type)) {
        memcpy(u->content_type, tmp_m.content_type.ptr, tmp_m.content_type.len);
        u->content_type_len = tmp_m.content_type.len;
      }
      u->has_gm = precond.has_gm; u->gm = precond.gm;
      u->has_mm = precond.has_mm; u->mm = precond.mm;
      u->has_gnm = precond.has_gnm; u->gnm = precond.gnm;
      u->has_mnm = precond.has_mnm; u->mnm = precond.mnm;
      if (req->body.len > 0U) {
        if (req->body.len > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
          storage_free_upload_slot(svc, u);
          return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                   "Upload capacity exceeded",
                                   out_status, out_reason, out_content_type, out_body);
        }
        u->meta_json = (char *)malloc(req->body.len);
        if (u->meta_json == NULL) {
          storage_free_upload_slot(svc, u);
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        memcpy(u->meta_json, req->body.ptr, req->body.len);
        u->meta_json_len = req->body.len;
        svc->retained_upload_bytes += req->body.len;
      }

      femu_sbuf_t lb;
      femu_sbuf_init(&lb, arena, 192U);
      (void)femu_sbuf_puts(&lb, "http://");
      (void)femu_sbuf_put(&lb, host_hdr.ptr, host_hdr.len);
      (void)femu_sbuf_puts(&lb, "/upload/storage/v1/b/");
      (void)femu_sbuf_put(&lb, bucket.ptr, bucket.len);
      (void)femu_sbuf_puts(&lb, "/o?uploadType=resumable&upload_id=");
      (void)femu_sbuf_put(&lb, u->upload_id, u->upload_id_len);
      femu_slice_t loc;
      if (!femu_sbuf_finish_arena(&lb, &loc)) {
        storage_free_upload_slot(svc, u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "Location", loc);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    femu_storage_upload_t *u = find_upload_slot(svc, true, upload_id, bucket);
    /* The compatibility dispatcher holds in-memory sessions. File sessions use the Storage listener. */
    if (u == NULL || u->spill != NULL) {
      return reply_storage_err(true, arena, 404U, "Not Found", "notFound",
                               "Upload session not found",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (!femu_appcheck_storage_may_continue(&admitted, u->ac_bound, u->ac_app_id, u->ac_epoch)) {
      return femu_appcheck_storage_foreign_session(true, arena, out_status, out_reason, out_content_type, out_body) ||
             true;
    }

    if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
      if (u->state == FEMU_ST_UPLOAD_FINAL) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Upload already finalized",
                                 out_status, out_reason, out_content_type, out_body);
      }
      u->state = FEMU_ST_UPLOAD_CANCELLED;
      storage_release_upload_buf(svc, u);
      *out_status = 499U;
      *out_reason = "Client Closed Request";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_cstr("Upload was cancelled");
      return true;
    }

    if (!femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "GCS resumable continuation requires PUT or DELETE",
                               out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t cr_hdr = femu_slice_from_cstr("");
    bool has_cr = femu_http1_get_header(req, "content-range", &cr_hdr);
    bool is_probe = false, is_star_zero = false, has_tot = false;
    uint64_t so = 0ULL, eo = 0ULL, tot = 0ULL;
    if (has_cr && !parse_gcs_content_range(cr_hdr, &is_probe, &is_star_zero, &so, &eo, &has_tot, &tot)) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Invalid Content-Range header",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (has_cr && is_probe) {
      if (req->body.len != 0U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Status probe must have empty body",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (u->state == FEMU_ST_UPLOAD_CANCELLED) {
        *out_status = 499U;
        *out_reason = "Client Closed Request";
        *out_content_type = "text/plain; charset=utf-8";
        *out_body = femu_slice_from_cstr("Upload was cancelled");
        return true;
      }
      if (u->state == FEMU_ST_UPLOAD_FINAL) {
        *out_status = 200U;
        *out_reason = "OK";
        *out_content_type = "application/json";
        *out_body = u->final_resp_json != NULL
                        ? femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)u->final_resp_json, u->final_resp_json_len))
                        : femu_slice_from_cstr("{}");
        return true;
      }
      if (u->received > 0U) {
        char rng[48];
        int rn = snprintf(rng, sizeof(rng), "bytes=0-%zu", u->received - 1U);
        push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "Range",
                       femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rng, (size_t)rn)));
      }
      *out_status = 308U;
      *out_reason = "Resume Incomplete";
      *out_content_type = NULL;
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }

    if (u->state == FEMU_ST_UPLOAD_CANCELLED) {
      *out_status = 499U;
      *out_reason = "Client Closed Request";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_cstr("Upload was cancelled");
      return true;
    }
    if (u->state != FEMU_ST_UPLOAD_ACTIVE) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Upload already finalized",
                               out_status, out_reason, out_content_type, out_body);
    }

    bool do_finalize = false;
    if (!has_cr || is_star_zero) {
      if ((is_star_zero && (req->body.len != 0U || u->received != 0U)) ||
          (!has_cr && u->received != 0U)) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Upload offset mismatch",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if ((uint64_t)req->body.len > storage_upload_object_limit(svc)) {
        return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (u->has_declared_total && (uint64_t)req->body.len != u->declared_total) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Payload size does not match declared Content-Range total",
                                 out_status, out_reason, out_content_type, out_body);
      }
      do_finalize = true;
    } else {
      if (has_tot && u->has_declared_total && u->declared_total != tot) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Conflicting Content-Range total size",
                                 out_status, out_reason, out_content_type, out_body);
      }
      uint64_t next_rec = 0ULL;
      bool is_fin = false;
      uint8_t grc = FemuStorageAuthSpec_st_gcs_range_step(
          (uint64_t)u->received, so, eo, (uint64_t)req->body.len, has_tot, tot,
          storage_upload_object_limit(svc), &next_rec, &is_fin);
      if (grc == 1U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Content-Range does not match received offset or payload size",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (grc == 2U) {
        return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (!has_tot && u->has_declared_total && next_rec > u->declared_total) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Chunk exceeds previously declared Content-Range total",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (is_fin && u->has_declared_total && next_rec != u->declared_total) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Finalized upload size does not match declared Content-Range total",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (!is_fin) {
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, storage_upload_object_limit(svc));
        if (appended != UPLOAD_APPENDED) {
          return appended != UPLOAD_ALLOCATION_FAILED ? reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                            "Upload capacity exceeded", out_status, out_reason, out_content_type, out_body)
                        : femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        if (has_tot) {
          u->has_declared_total = true;
          u->declared_total = tot;
        }
      }
      do_finalize = is_fin;
    }

    if (!do_finalize) {
      char rng[48];
      int rn = snprintf(rng, sizeof(rng), "bytes=0-%zu", u->received - 1U);
      push_extra_hdr(out_extra_hdrs, out_extra_hdr_count, "Range",
                     femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rng, (size_t)rn)));
      *out_status = 308U;
      *out_reason = "Resume Incomplete";
      *out_content_type = NULL;
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }

    size_t final_len = u->received + req->body.len;
    if ((u->has_declared_total && (uint64_t)final_len != u->declared_total) ||
        (has_tot && (uint64_t)final_len != tot)) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Finalized upload size does not match declared Content-Range total",
                               out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t final_media;
    bool over_fin = false;
    if (!build_final_upload_media(svc, u, req->body, arena, &final_media, &over_fin)) {
      return over_fin
                 ? reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                     "Upload capacity exceeded", out_status, out_reason, out_content_type, out_body)
                 : femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }

    st_obj_meta_t in_meta;
    memset(&in_meta, 0, sizeof(in_meta));
    femu_json_val_t jm;
    const femu_json_val_t *jm_ptr = NULL;
    if (u->meta_json_len > 0U) {
      if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)u->meta_json, u->meta_json_len), arena, &jm) !=
          FEMU_JSON_OK) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      jm_ptr = &jm;
    }
    femu_slice_t saved_ct = femu_slice_from_bytes((const uint8_t *)u->content_type, u->content_type_len);
    if (!parse_incoming_meta_json(jm_ptr, saved_ct, arena, &in_meta, NULL)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    st_precond_t saved_pre = {u->has_gm, u->has_mm, u->has_gnm, u->has_mnm, u->gm, u->mm, u->gnm, u->mnm};

    char *resp_copy = NULL;
    bool ok = commit_storage_object(
        svc,
        true,
        default_project_id,
        femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len),
        femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len),
        final_media,
        &in_meta,
        femu_slice_from_cstr(""),
        &saved_pre,
        false,
        auth,
        now,
        arena,
        &resp_copy,
        out_status,
        out_reason,
        out_content_type,
        out_body);
    /* The bound's refusal (402) leaves the session as it was, so it can finish once there is room. */
    if (*out_status >= 500U || *out_status == 429U || *out_status == 402U) {
      free(resp_copy);
      return ok;
    }
    if (ok && *out_status == 200U) {
      u->received = final_len;
      if (has_tot || is_star_zero) {
        u->has_declared_total = true;
        u->declared_total = is_star_zero ? 0ULL : tot;
      }
      u->final_resp_json = resp_copy;
      u->final_resp_json_len = out_body->len;
      u->state = FEMU_ST_UPLOAD_FINAL;
      storage_release_upload_buf(svc, u);
      return ok;
    }
    free(resp_copy);
    u->state = FEMU_ST_UPLOAD_CANCELLED;
    storage_release_upload_buf(svc, u);
    return ok;
  }

  /* =========================================================================
   * 4. Multipart Upload (`uploadType=multipart` or `X-Goog-Upload-Protocol: multipart`)
   * ========================================================================= */
  if ((femu_slice_eq(req->method, femu_slice_from_cstr("POST")) ||
       femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) &&
      (femu_slice_eq(upload_type, femu_slice_from_cstr("multipart")) ||
       ascii_ieq_cstr(upload_proto, "multipart"))) {
    femu_slice_t ct_hdr = femu_slice_from_cstr("");
    femu_slice_t boundary;
    if (!femu_http1_get_header(req, "content-type", &ct_hdr) ||
        !extract_multipart_boundary(ct_hdr, &boundary)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Invalid or missing multipart/related boundary",
                               out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t meta_part, part1_ct, media_part;
    if (!parse_multipart_two_parts(req->body, boundary, &meta_part, &part1_ct, &media_part, NULL)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Malformed multipart/related payload",
                               out_status, out_reason, out_content_type, out_body);
    }
    femu_json_val_t jmeta;
    const femu_json_val_t *jmeta_ptr = NULL;
    if (trim_ascii_ws(meta_part).len > 0U) {
      if (femu_json_parse(meta_part, arena, &jmeta) != FEMU_JSON_OK || jmeta.kind != FEMU_JSON_OBJECT) {
        return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                 "Invalid multipart JSON metadata part",
                                 out_status, out_reason, out_content_type, out_body);
      }
      jmeta_ptr = &jmeta;
    }
    st_obj_meta_t in_meta;
    memset(&in_meta, 0, sizeof(in_meta));
    femu_slice_t json_name;
    if (!parse_incoming_meta_json(jmeta_ptr, part1_ct, arena, &in_meta, &json_name)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Invalid object metadata",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (obj_name.len == 0U) obj_name = json_name;
    if (!valid_object_name(obj_name)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Invalid object name",
                               out_status, out_reason, out_content_type, out_body);
    }
    femu_slice_t dl_tok = femu_slice_from_cstr("");
    (void)femu_svc_get_qparam(qp, "downloadTokens", &dl_tok);
    return commit_storage_object(svc, is_gcs, default_project_id, bucket, obj_name, media_part,
                                 &in_meta, dl_tok, &precond, enforce_st_rules, auth, now, arena,
                                 NULL, out_status, out_reason, out_content_type, out_body);
  }

  /* =========================================================================
   * 5. Object-Scoped Endpoints (`obj_name` required: Raw Upload, Metadata PATCH, GET, DELETE)
   * ========================================================================= */
  if (!valid_object_name(obj_name)) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Invalid object name",
                             out_status, out_reason, out_content_type, out_body);
  }

  /* 5a. Raw Media Upload (`POST` / `PUT`) */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("POST")) ||
      femu_slice_eq(req->method, femu_slice_from_cstr("PUT"))) {
    femu_slice_t ct = femu_slice_from_cstr("application/octet-stream");
    if (!femu_http1_get_header(req, "content-type", &ct) || trim_ascii_ws(ct).len == 0U) {
      ct = femu_slice_from_cstr("application/octet-stream");
    } else {
      ct = trim_ascii_ws(ct);
    }
    if (!valid_header_meta_value(ct)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Invalid Content-Type",
                               out_status, out_reason, out_content_type, out_body);
    }
    st_obj_meta_t in_meta;
    memset(&in_meta, 0, sizeof(in_meta));
    in_meta.content_type = ct;
    femu_slice_t dl_tok = femu_slice_from_cstr("");
    (void)femu_svc_get_qparam(qp, "downloadTokens", &dl_tok);
    return commit_storage_object(svc, is_gcs, default_project_id, bucket, obj_name, req->body,
                                 &in_meta, dl_tok, &precond, enforce_st_rules, auth, now, arena,
                                 NULL, out_status, out_reason, out_content_type, out_body);
  }

  femu_slice_t skey;
  if (!build_storage_key(bucket, obj_name, arena, &skey)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
  }
  femu_slice_t ex_ref;
  bool ex_found = femu_btree_get(&svc->storage_store, skey, &ex_ref);
  femu_json_val_t ex_json;
  st_obj_meta_t ex_meta;
  femu_cel_val_t ex_cel;
  memset(&ex_json, 0, sizeof(ex_json));
  memset(&ex_meta, 0, sizeof(ex_meta));
  memset(&ex_cel, 0, sizeof(ex_cel));
  if (ex_found) {
    femu_slice_t ex_copy = femu_svc_arena_dup(arena, ex_ref);
    if ((ex_ref.len > 0U && ex_copy.ptr == NULL) ||
        femu_json_parse(ex_copy, arena, &ex_json) != FEMU_JSON_OK) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    extract_stored_obj_meta(bucket, obj_name, &ex_json, &ex_meta);
    if (!build_storage_cel_resource(&ex_meta, arena, &ex_cel)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
  }

  /* 5b. Metadata `PATCH` (`/v0` -> `403` on missing; GCS -> `404` on missing + `412`/`304` preconditions) */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("PATCH"))) {
    femu_json_val_t jpatch;
    if (req->body.len == 0U || femu_json_parse(req->body, arena, &jpatch) != FEMU_JSON_OK ||
        jpatch.kind != FEMU_JSON_OBJECT) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Malformed metadata PATCH JSON",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (!ex_found) {
      if (!is_gcs) {
        return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                                 "Permission denied. No WRITE permission.",
                                 out_status, out_reason, out_content_type, out_body);
      }
      return reply_storage_err(true, arena, 404U, "Not Found", "notFound",
                               "Not Found. Could not get object",
                               out_status, out_reason, out_content_type, out_body);
    }
    uint8_t prc = FemuStorageAuthSpec_st_check_precond(true, ex_meta.generation, ex_meta.metageneration,
                                                       precond.has_gm, precond.gm, precond.has_mm, precond.mm,
                                                       precond.has_gnm, precond.gnm, precond.has_mnm, precond.mnm);
    if (prc == 1U) {
      return reply_storage_err(is_gcs, arena, 412U, "Precondition Failed", "conditionNotMet",
                               "At least one of the pre-conditions you specified did not hold.",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (prc == 2U) {
      *out_status = 304U;
      *out_reason = "Not Modified";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }

    uint64_t next_mg = 1ULL;
    if (!femu_storage_next_metageneration(ex_meta.metageneration, &next_mg)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    st_obj_meta_t patched = ex_meta;
    patched.metageneration = next_mg;

    const femu_json_val_t *jct = femu_json_object_get(&jpatch, femu_slice_from_cstr("contentType"));
    if (jct != NULL) {
      if (jct->kind == FEMU_JSON_NULL) {
        patched.content_type = femu_slice_from_cstr("application/octet-stream");
      } else if (jct->kind == FEMU_JSON_STRING && valid_json_meta_value(jct->u.str_val)) {
        patched.content_type = jct->u.str_val;
      } else {
        return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                 "Invalid contentType", out_status, out_reason, out_content_type, out_body);
      }
    }
    if (!st_read_optional_headers(&jpatch, is_gcs, &patched)) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Invalid header metadata value", out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jm = femu_json_object_get(&jpatch, femu_slice_from_cstr("metadata"));
    if (jm != NULL) {
      if (jm->kind == FEMU_JSON_NULL) {
        patched.has_custom_meta = false;
        patched.custom_members = NULL;
        patched.custom_count = 0U;
      } else if (jm->kind == FEMU_JSON_OBJECT) {
        size_t max_m = ex_meta.custom_count + jm->u.object_val.count;
        femu_json_member_t *merged =
            max_m > 0U ? (femu_json_member_t *)femu_arena_alloc(arena, max_m * sizeof(femu_json_member_t)) : NULL;
        if (max_m > 0U && merged == NULL) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
        size_t mcnt = 0U;
        for (size_t i = 0U; i < ex_meta.custom_count; i++) {
          const femu_json_val_t *ov = femu_json_object_get(jm, ex_meta.custom_members[i].key);
          if (ov != NULL) continue; /* Overridden or deleted by `jm` */
          merged[mcnt++] = ex_meta.custom_members[i];
        }
        for (size_t i = 0U; i < jm->u.object_val.count; i++) {
          femu_slice_t mk = jm->u.object_val.members[i].key;
          const femu_json_val_t *mv = jm->u.object_val.members[i].value;
          if (mv->kind == FEMU_JSON_NULL) {
            continue;
          }
          if (mv->kind != FEMU_JSON_STRING) {
            return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                     "Custom metadata values must be strings or null",
                                     out_status, out_reason, out_content_type, out_body);
          }
          if (femu_slice_eq(mk, femu_slice_from_cstr("firebaseStorageDownloadTokens"))) {
            if (!merge_download_tokens_csv(
                    patched.download_tokens, mv->u.str_val, arena, &patched.download_tokens)) {
              return femu_services_reply_svc_err(
                  FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
            }
            continue;
          }
          merged[mcnt++] = jm->u.object_val.members[i];
        }
        patched.has_custom_meta = true;
        patched.custom_members = merged;
        patched.custom_count = mcnt;
      } else {
        return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                 "metadata must be an object or null",
                                 out_status, out_reason, out_content_type, out_body);
      }
    }

    char rfc_now[FEMU_RFC3339_MAX_BYTES];
    (void)femu_format_rfc3339(now, true, rfc_now, NULL);
    char etag_buf[64];
    int etn = snprintf(etag_buf, sizeof(etag_buf), "\"%" PRIu64 "-%" PRIu64 "\"", patched.generation, patched.metageneration);
    patched.updated = femu_svc_arena_dup(arena, femu_slice_from_cstr(rfc_now));
    patched.etag = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)etag_buf, (size_t)etn));

    if (enforce_st_rules) {
      femu_slice_t segs[130];
      size_t scnt = 0U;
      femu_cel_val_t rq_cel;
      if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt) ||
          !build_storage_cel_resource(&patched, arena, &rq_cel)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool allowed = false;
      if (!femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                            FEMU_CEL_METHOD_UPDATE,
                                            segs, scnt, false, auth, now, true, &ex_cel,
                                            true, true, &rq_cel, arena, &allowed)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!allowed) {
        return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                                 "Permission denied. No WRITE permission.",
                                 out_status, out_reason, out_content_type, out_body);
      }
    }

    femu_slice_t stored_json, pub_json, ev_pub_json;
    if (!serialize_storage_obj_json(&patched, true, false, arena, &stored_json) ||
        !serialize_storage_obj_json(&patched, false, is_gcs, arena, &pub_json) ||
        (svc->on_st_stage_event != NULL &&
         !serialize_storage_event_obj_json(&patched, femu_slice_from_bytes(NULL, 0U), arena, &ev_pub_json))) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (svc->on_st_stage_event != NULL) {
      femu_i128_t tc_ns = now;
      (void)femu_parse_rfc3339(patched.time_created, &tc_ns, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 2U, bucket, obj_name, ev_pub_json, tc_ns, false, femu_i128_zero(), now, false)) {
        if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (femu_btree_upsert(&svc->storage_store, skey, stored_json, NULL) != FEMU_STORE_OK) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = pub_json;
    return true;
  }

  /* 5c. Object `GET` (Metadata or `?alt=media`) */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("GET"))) {
    femu_slice_t alt = femu_slice_from_cstr("");
    femu_slice_t q_tok = femu_slice_from_cstr("");
    (void)femu_svc_get_qparam(qp, "alt", &alt);
    (void)femu_svc_get_qparam(qp, "token", &q_tok);
    bool is_media = femu_slice_eq(alt, femu_slice_from_cstr("media")) || (pkind == ST_PATH_GCS_DOWNLOAD);

    bool tok_bypass = ex_found && token_matches_comma_list(ex_meta.download_tokens, q_tok);
    if (enforce_st_rules && !tok_bypass) {
      femu_slice_t segs[130];
      size_t scnt = 0U;
      if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Object path exceeds maximum segment depth",
                                 out_status, out_reason, out_content_type, out_body);
      }
      bool allowed = false;
      if (!femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                            FEMU_CEL_METHOD_GET,
                                            segs, scnt, false, auth, now, ex_found,
                                            ex_found ? &ex_cel : NULL, false, false, NULL, arena, &allowed)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!allowed) {
        return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                                 "Permission denied. No READ permission.",
                                 out_status, out_reason, out_content_type, out_body);
      }
    }

    if (!ex_found) {
      return reply_storage_err(is_gcs, arena, 404U, "Not Found", "notFound",
                               "Not Found. Could not get object",
                               out_status, out_reason, out_content_type, out_body);
    }

    uint8_t prc = FemuStorageAuthSpec_st_check_precond(true, ex_meta.generation, ex_meta.metageneration,
                                                       precond.has_gm, precond.gm, precond.has_mm, precond.mm,
                                                       precond.has_gnm, precond.gnm, precond.has_mnm, precond.mnm);
    if (prc == 1U) {
      return reply_storage_err(is_gcs, arena, 412U, "Precondition Failed", "conditionNotMet",
                               "At least one of the pre-conditions you specified did not hold.",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (prc == 2U) {
      *out_status = 304U;
      *out_reason = "Not Modified";
      *out_content_type = is_media ? "application/octet-stream" : "application/json";
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }

    if (is_media) {
      femu_slice_t raw_bytes = femu_slice_from_bytes((const uint8_t *)"", 0U);
      if (ex_meta.data_b64.len > 0U &&
          femu_base64_std_decode(ex_meta.data_b64, arena, &raw_bytes) != FEMU_CRYPTO_OK) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      const char *ct_cstr = "application/octet-stream";
      if (ex_meta.content_type.len > 0U) {
        char *tmp_ct = (char *)femu_arena_alloc(arena, ex_meta.content_type.len + 1U);
        if (tmp_ct != NULL) {
          memcpy(tmp_ct, ex_meta.content_type.ptr, ex_meta.content_type.len);
          tmp_ct[ex_meta.content_type.len] = '\0';
          ct_cstr = tmp_ct;
        }
      }
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = ct_cstr;
      *out_body = raw_bytes;
      return true;
    }

    if (!serialize_storage_obj_json(&ex_meta, false, is_gcs, arena, out_body)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    return true;
  }

  /* 5d. Object `DELETE` */
  if (femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"))) {
    if (enforce_st_rules) {
      femu_slice_t segs[130];
      size_t scnt = 0U;
      if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Object path exceeds maximum segment depth",
                                 out_status, out_reason, out_content_type, out_body);
      }
      bool allowed = false;
      if (!femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                            FEMU_CEL_METHOD_DELETE,
                                            segs, scnt, false, auth, now, ex_found,
                                            ex_found ? &ex_cel : NULL, false, false, NULL, arena, &allowed)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (!allowed) {
        return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                                 "Permission denied. No WRITE permission.",
                                 out_status, out_reason, out_content_type, out_body);
      }
    }
    if (!ex_found) {
      return reply_storage_err(is_gcs, arena, 404U, "Not Found", "notFound",
                               "Not Found. Could not get object",
                               out_status, out_reason, out_content_type, out_body);
    }
    uint8_t prc = FemuStorageAuthSpec_st_check_precond(true, ex_meta.generation, ex_meta.metageneration,
                                                       precond.has_gm, precond.gm, precond.has_mm, precond.mm,
                                                       precond.has_gnm, precond.gnm, precond.has_mnm, precond.mnm);
    if (prc == 1U) {
      return reply_storage_err(is_gcs, arena, 412U, "Precondition Failed", "conditionNotMet",
                               "At least one of the pre-conditions you specified did not hold.",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (prc == 2U) {
      *out_status = 304U;
      *out_reason = "Not Modified";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }
    femu_slice_t del_ev_json = femu_slice_from_bytes(NULL, 0U);
    if (svc->on_st_stage_event != NULL) {
      if (!serialize_storage_event_obj_json(&ex_meta, femu_slice_from_bytes(NULL, 0U), arena, &del_ev_json)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_i128_t tc_ns = now;
      (void)femu_parse_rfc3339(ex_meta.time_created, &tc_ns, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 1U, bucket, obj_name, del_ev_json, tc_ns, false, femu_i128_zero(), now, false)) {
        if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_content_type, out_body);
      }
    }
    if (femu_btree_remove(&svc->storage_store, skey, NULL) != FEMU_STORE_OK) {
      if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
    *out_status = 204U;
    *out_reason = "No Content";
    *out_content_type = NULL;
    *out_body = femu_slice_from_bytes(NULL, 0U);
    return true;
  }

  return false;
}

/* ============================================================================================
 * The dedicated Storage port (`--storage-port`): the reference emulator's `profile: emulator`
 * surface. The handlers above keep serving the shared data port.
 * ============================================================================================ */

/* --- Request Context & Response Writers ---
 *
 * The response shapes follow the reference emulator's `profile: emulator` answers: Express-style
 * `sendStatus` plain text, `text/html` for bare strings, the minimal Firebase error envelope, the
 * JSON API envelope with its `errors` array, and the Google-fronted pretty-printed errors. */

#define SE_CT_JSON "application/json; charset=utf-8"
#define SE_CT_JSON_GOOGLE "application/json; charset=UTF-8"
#define SE_CT_PLAIN "text/plain; charset=utf-8"
#define SE_CT_HTML "text/html; charset=utf-8"
#define SE_TOKENS_KEY "firebaseStorageDownloadTokens"
#define SE_MAX_DOWNLOAD_TOKENS 32U
#define SE_MAX_DOWNLOAD_TOKEN_LEN 128U
#define SE_MAX_CUSTOM_METADATA_BYTES 8192U
#define SE_MAX_OBJECT_NAME_BYTES 1024U
#define SE_MAX_RULES_SOURCE_BYTES (1024U * 1024U)

typedef struct {
  femu_services_t *svc;
  const femu_http1_req_t *req;
  const femu_qparams_t *qp;
  femu_slice_t project;
  femu_slice_t host;
  femu_i128_t now;
  femu_arena_t *arena;
  /* `true` on the dedicated Storage port: the reference's emulator profile (JSON API callers act
   * as the owner, preconditions are not evaluated, unsigned mock tokens are admitted). `false` on
   * the shared data port, which keeps owner-only JSON API access and evaluated preconditions. */
  bool emu;
  /* The strict profile (`svc->profile.kind`): answers as production does where the official emulator differs. */
  bool strict;
  /* The Firebase dialect (`/v0`): `production_framing` treats only the JSON API's answers further. */
  bool fb_dialect;
  bool gcs_upload_event;
  /* What the strict framing needs from the request (`production_shape`); `wire` stays NONE for an uncovered shape. */
  femu_st_shape_t shape;
  /* The buckets the route names, for the strict bucket checks after App Check (`invalid_bucket_refusal`,
   * `missing_bucket_refusal`, `unknown_bucket_written`): the answer shape, the bucket (and a copy's destination),
   * whether the request writes an object there, and whether it continues a session that checked its bucket. */
  int gate_surface;
  femu_slice_t gate_bucket, gate_dst;
  bool gate_writes, gate_continuation, invalid_bucket_refused;
  /* A bucket nothing declared that this request writes to, noted once the write succeeded. */
  femu_slice_t note_bucket;
  /* App Check (reference `handle_request`): the route as the reference classifies it (a Cloud Storage JSON API route,
   * the JSON API dialect, the operation label, a Firebase object read that may carry a download token), whether the
   * admission already ran, and what it admitted (a resumable session's binding). */
  bool ac_done, ac_denied, ac_json_route, ac_gcs, ac_fb_object;
  const char *ac_operation;
  femu_slice_t ac_bucket, ac_name;
  femu_appcheck_storage_admission_t ac;
  /* The origin that started the cancelled session a 499 answers for (strict; empty: none). */
  femu_slice_t session_origin;
  bool owner;
  femu_cel_auth_t auth;
  femu_slice_t raw_auth;
  uint16_t *status;
  const char **reason;
  const char **ct;
  femu_http_header_t *hdrs;
  size_t *hdr_cnt;
  size_t hdr_cap;
  femu_slice_t *body;
} se_ctx_t;

static const char *se_reason_phrase(uint16_t status) {
  switch (status) {
    case 200U: return "OK";
    case 204U: return "No Content";
    case 206U: return "Partial Content";
    case 304U: return "Not Modified";
    case 308U: return "Resume Incomplete";
    case 400U: return "Bad Request";
    case 401U: return "Unauthorized";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 412U: return "Precondition Failed";
    case 413U: return "Payload Too Large";
    case 429U: return "Too Many Requests";
    case 499U: return "Client Closed Request";
    case 501U: return "Not Implemented";
    default: return "Internal Server Error";
  }
}

static bool se_reply(se_ctx_t *c, uint16_t status, const char *ct, femu_slice_t body) {
  *c->status = status;
  *c->reason = se_reason_phrase(status);
  *c->ct = ct;
  *c->body = body;
  return true;
}

static void se_hdr_out(se_ctx_t *c, const char *name_cstr, femu_slice_t val) {
  if (*c->hdr_cnt >= c->hdr_cap) return;
  c->hdrs[*c->hdr_cnt].name = femu_slice_from_cstr(name_cstr);
  c->hdrs[*c->hdr_cnt].value = val;
  (*c->hdr_cnt)++;
}

static bool se_oom(se_ctx_t *c) {
  *c->hdr_cnt = 0U;
  return se_reply(c, 500U, SE_CT_JSON,
                  femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"Out of memory\"}}"));
}

static femu_slice_t se_fmt(se_ctx_t *c, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  va_list ap2;
  va_copy(ap2, ap);
  int n = vsnprintf(NULL, 0U, fmt, ap);
  va_end(ap);
  if (n < 0) {
    va_end(ap2);
    return femu_slice_from_cstr("");
  }
  char *buf = (char *)femu_arena_alloc(c->arena, (size_t)n + 1U);
  if (buf == NULL) {
    va_end(ap2);
    return femu_slice_from_cstr("");
  }
  (void)vsnprintf(buf, (size_t)n + 1U, fmt, ap2);
  va_end(ap2);
  return femu_slice_from_bytes((const uint8_t *)buf, (size_t)n);
}

/* `res.sendStatus(status)`: the status text as plain text. */
static bool se_plain_status(se_ctx_t *c, uint16_t status) {
  const char *text = "";
  if (status == 200U || status == 400U || status == 403U || status == 404U || status == 501U) {
    text = se_reason_phrase(status);
  }
  return se_reply(c, status, SE_CT_PLAIN, femu_slice_from_cstr(text));
}

static bool se_plain_text(se_ctx_t *c, uint16_t status, const char *text) {
  return se_reply(c, status, SE_CT_PLAIN, femu_slice_from_cstr(text));
}

/* `res.status(status).send(text)`: Express types a bare string as HTML. */
static bool se_html_text(se_ctx_t *c, uint16_t status, femu_slice_t text) {
  return se_reply(c, status, SE_CT_HTML, text);
}

/* The Firebase dialect's envelope: `{"error":{"code","message"}}`. */
static bool se_fb_err(se_ctx_t *c, uint16_t status, femu_slice_t msg) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 96U + msg.len);
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* The google.rpc envelope used where no official response shape exists. */
static bool se_rpc_err(se_ctx_t *c, uint16_t status, femu_slice_t msg, const char *status_name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 128U + msg.len);
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\"status\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(status_name));
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* Match serde_json key order. Strict framing rearranges the fields for the Google JSON layout. */
static bool se_gcs_err(se_ctx_t *c, uint16_t status, femu_slice_t msg, const char *gcs_reason) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 160U + msg.len * 2U);
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u", (unsigned)status);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_puts(&b, ",\"errors\":[{\"domain\":\"global\",\"message\":");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\"reason\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(gcs_reason));
  (void)femu_sbuf_puts(&b, "}],\"message\":");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* A Google-fronted error: two-space pretty JSON and an upper-case charset. */
static bool se_prod_err(se_ctx_t *c, uint16_t status, const char *msg) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 96U + strlen(msg));
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(msg));
  (void)femu_sbuf_puts(&b, "\n  }\n}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON_GOOGLE, out);
}

/* A Google-fronted JSON API error with one `errors` entry, ending in a line feed. */
static bool se_prod_gcs_err(se_ctx_t *c,
                            uint16_t status,
                            femu_slice_t msg,
                            const char *gcs_reason,
                            const char *location_type,
                            const char *location) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 256U + msg.len * 2U);
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\n    \"errors\": [\n      {\n        \"message\": ");
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, ",\n        \"domain\": \"global\",\n        \"reason\": ");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(gcs_reason));
  if (location_type != NULL) {
    (void)femu_sbuf_puts(&b, ",\n        \"locationType\": ");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(location_type));
    (void)femu_sbuf_puts(&b, ",\n        \"location\": ");
    (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(location));
  }
  (void)femu_sbuf_puts(&b, "\n      }\n    ]\n  }\n}\n");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON_GOOGLE, out);
}

static bool se_client_closed_request(se_ctx_t *c) {
  return se_prod_gcs_err(c, 499U, femu_slice_from_cstr("clientClosedRequest"), "clientClosedRequest", NULL, NULL);
}

static bool se_fb_object_not_found(se_ctx_t *c) {
  return se_prod_err(c, 404U, "Not Found.");
}

static bool se_fb_empty_path_segment(se_ctx_t *c) {
  return se_prod_err(c, 400U, "The path may not end with '/' or contain two consecutive '/'s");
}

static bool se_gcs_no_such_object(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool media) {
  femu_slice_t msg = se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                            (int)name.len, (const char *)name.ptr);
  return media ? se_html_text(c, 404U, msg) : se_gcs_err(c, 404U, msg, "notFound");
}

static bool se_fb_denied(se_ctx_t *c, femu_cel_method_t method) {
  if (c->strict) return se_prod_err(c, 403U, "Permission denied.");
  const char *msg = "Permission denied. No WRITE permission.";
  if (method == FEMU_CEL_METHOD_GET) msg = "Permission denied. No READ permission.";
  if (method == FEMU_CEL_METHOD_LIST) msg = "Permission denied. No LIST permission.";
  return se_fb_err(c, 403U, femu_slice_from_cstr(msg));
}

/* --- Name Validation --- */

/* Mirrors the reference's `ObjectName::try_new`, and additionally refuses every C0 control
 * character, DEL and malformed UTF-8 (the reference refuses CR, LF and NUL only). */
static const char *se_object_name_violation(femu_slice_t name) {
  if (name.len == 0U) return "name is empty";
  if (name.len > SE_MAX_OBJECT_NAME_BYTES) return "name is too long";
  if (!femu_utf8_validate(name.ptr, name.len)) return "name contains a control character";
  for (size_t i = 0U; i < name.len; i++) {
    uint8_t ch = name.ptr[i];
    if (ch < 0x20U || ch == 0x7FU) return "name contains a control character";
  }
  if (femu_slice_eq(name, femu_slice_from_cstr(".")) || femu_slice_eq(name, femu_slice_from_cstr(".."))) {
    return "name is '.' or '..'";
  }
  static const char k_reserved[] = ".well-known/acme-challenge/";
  if (name.len >= sizeof(k_reserved) - 1U && memcmp(name.ptr, k_reserved, sizeof(k_reserved) - 1U) == 0) {
    return "name uses the reserved .well-known/acme-challenge/ prefix";
  }
  return NULL;
}

static bool se_has_empty_path_segment(femu_slice_t path) {
  if (path.len == 0U) return false;
  if (path.ptr[0] == '/' || path.ptr[path.len - 1U] == '/') return true;
  for (size_t i = 0U; i + 1U < path.len; i++) {
    if (path.ptr[i] == '/' && path.ptr[i + 1U] == '/') return true;
  }
  return false;
}

/* A name no stored object can have, so a read of it is answered as an absent object. */
static bool se_is_unreadable_name(femu_slice_t name) {
  if (name.len > SE_MAX_OBJECT_NAME_BYTES) return true;
  for (size_t i = 0U; i < name.len; i++) {
    if (name.ptr[i] == '\n') return true;
  }
  return false;
}

static bool se_header_safe(femu_slice_t v) {
  for (size_t i = 0U; i < v.len; i++) {
    uint8_t ch = v.ptr[i];
    if ((ch < 0x20U && ch != '\t') || ch == 0x7FU) return false;
  }
  return true;
}

/* `HeaderValue::to_str`: visible ASCII and tab only. A value that is not text is left out, as the reference does. */
static bool se_header_text(femu_slice_t v) {
  return femu_storage_header_text(v.ptr, v.len, true);
}

/* Returns `false` (after writing the 400) when the bucket or the object name is refused. */
static bool se_names_ok(se_ctx_t *c, femu_slice_t bucket, const femu_slice_t *opt_name) {
  const char *bv = femu_storage_bucket_violation(bucket);
  if (bv != NULL) {
    (void)se_gcs_err(c, 400U, se_fmt(c, "invalid bucket name: %s", bv), "invalid");
    return false;
  }
  if (opt_name != NULL) {
    const char *ov = se_object_name_violation(*opt_name);
    if (ov != NULL) {
      (void)se_gcs_err(c, 400U, se_fmt(c, "invalid object name: %s", ov), "invalid");
      return false;
    }
  }
  return true;
}

/* The name of an upload. Under strict, production refuses a name on the Firebase dialect with the bare `Bad Request.`
 * (reference `fb_upload_object_name`) and on the JSON API with its recorded words, a JSON error served as `text/html`
 * (`upload_object_name`, `production_name_refusal`, `production_name_error`): a line feed or carriage return is
 * "Disallowed unicode characters", a name over 1,024 UTF-16 units names its length and its first 77 characters.
 * `false` after writing the refusal. */
static bool se_upload_name_ok(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool firebase) {
  if (!c->strict) return se_names_ok(c, bucket, &name);
  if (!se_names_ok(c, bucket, NULL)) return false;
  if (firebase) {
    if (se_object_name_violation(name) == NULL) return true;
    (void)se_fb_err(c, 400U, femu_slice_from_cstr("Bad Request."));
    return false;
  }
  femu_slice_t msg = femu_slice_from_cstr("");
  size_t units = 0U;
  bool utf8 = femu_utf8_utf16_units(name.ptr, name.len, &units);
  if (memchr(name.ptr, '\n', name.len) != NULL || memchr(name.ptr, '\r', name.len) != NULL) {
    msg = se_fmt(c, "Disallowed unicode characters present in object name '%.*s'", (int)name.len,
                 (const char *)name.ptr);
  } else if (utf8 && units > SE_MAX_OBJECT_NAME_BYTES) {
    /* The first 77 characters (Unicode scalar values), then an ellipsis. */
    size_t cut = 0U, chars = 0U;
    while (cut < name.len && chars < 77U) {
      cut++;
      while (cut < name.len && (name.ptr[cut] & 0xC0U) == 0x80U) cut++;
      chars++;
    }
    msg = se_fmt(c, "The maximum object length is 1024 characters, but got a name with %zu characters: '%.*s...'",
                 units, (int)cut, (const char *)name.ptr);
  }
  if (msg.len == 0U) return se_names_ok(c, bucket, &name);
  (void)se_prod_gcs_err(c, 400U, msg, "invalid", NULL, NULL);
  *c->ct = "text/html; charset=UTF-8";
  return false;
}

struct femu_storage_blob {
  femu_btree_attachment_t attachment;
  size_t references;
  int fd;
  size_t len;
  char path[];
};

static void se_blob_retain(femu_btree_attachment_t *a) {
  ((se_blob_t *)a)->references++;
}

static void se_blob_release(femu_btree_attachment_t *a) {
  se_blob_t *blob = (se_blob_t *)a;
  if (--blob->references != 0U) return;
  (void)close(blob->fd);
  (void)unlink(blob->path);
  free(blob);
}

static void se_session_release_spill(femu_services_t *svc, femu_storage_upload_t *u) {
  if (u->spill == NULL) return;
  svc->retained_upload_spill_bytes -= (uint64_t)u->spill->len;
  se_blob_release(&u->spill->attachment);
  u->spill = NULL;
}

static se_blob_t *se_blob_open(void) {
  const char *root = getenv("TMPDIR");
  if (root == NULL || root[0] == '\0') root = "/tmp";
  const char suffix[] = "/femu-storage-blob.XXXXXX";
  size_t len = strlen(root);
  if (len > SIZE_MAX - sizeof(se_blob_t) - sizeof(suffix)) return NULL;
  se_blob_t *blob = malloc(sizeof(*blob) + len + sizeof(suffix));
  if (blob == NULL) return NULL;
  memcpy(blob->path, root, len);
  memcpy(blob->path + len, suffix, sizeof(suffix));
  blob->fd = mkstemp(blob->path);
  if (blob->fd < 0) {
    free(blob);
    return NULL;
  }
  blob->references = 1U;
  blob->len = 0U;
  blob->attachment = (femu_btree_attachment_t){se_blob_retain, se_blob_release, 0U};
  if (fcntl(blob->fd, F_SETFD, FD_CLOEXEC) == 0) return blob;
  se_blob_release(&blob->attachment);
  return NULL;
}

/* A short failed write may leave uncommitted bytes past len. The next append overwrites them. */
static bool se_blob_append(se_blob_t *blob, femu_slice_t bytes) {
  _Static_assert(sizeof(off_t) >= sizeof(int64_t), "Storage uses signed 64-bit file offsets");
  if (!femu_storage_spill_range_ok((uint64_t)blob->len, (uint64_t)bytes.len) || bytes.len > SIZE_MAX - blob->len) {
    return false;
  }
  for (size_t done = 0U; done < bytes.len;) {
    ssize_t n = pwrite(blob->fd, bytes.ptr + done, bytes.len - done, (off_t)(blob->len + done));
    if (n > 0) done += (size_t)n;
    else if (n == 0 || errno != EINTR) return false;
  }
  blob->len += bytes.len;
  blob->attachment.retained_bytes = (uint64_t)blob->len;
  return true;
}

static se_blob_t *se_blob_write(femu_slice_t bytes) {
  se_blob_t *blob = se_blob_open();
  if (blob == NULL) return NULL;
  if (se_blob_append(blob, bytes)) return blob;
  se_blob_release(&blob->attachment);
  return NULL;
}

static bool se_blob_read(const se_blob_t *blob, size_t offset, size_t length, femu_arena_t *arena, femu_slice_t *out) {
  if (offset > blob->len || length > blob->len - offset) return false;
  if (length == 0U) {
    *out = femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  uint8_t *bytes = femu_arena_alloc(arena, length);
  if (bytes == NULL) return false;
  for (size_t done = 0U; done < length;) {
    ssize_t n = pread(blob->fd, bytes + done, length - done, (off_t)(offset + done));
    if (n > 0) done += (size_t)n;
    else if (n == 0 || errno != EINTR) return false;
  }
  *out = femu_slice_from_bytes(bytes, length);
  return true;
}

/* --- Stored Object Metadata --- */

typedef struct {
  femu_slice_t key;
  femu_slice_t val;
} se_kv_t;

/* An explicit empty content type is distinct from the default on both Storage APIs. */
typedef struct {
  femu_slice_t bucket;
  femu_slice_t name;
  uint64_t generation;
  uint64_t metageneration;
  uint64_t size;
  femu_slice_t content_type;
  femu_slice_t content_disposition;
  bool empty_content_disposition;
  femu_slice_t content_encoding;
  femu_slice_t content_language;
  bool has_content_encoding;
  bool has_content_language;
  femu_slice_t cache_control;
  femu_slice_t crc32c_b64;
  femu_slice_t md5_b64;
  femu_slice_t mpu_tag;
  femu_slice_t storage_class;
  femu_slice_t time_created;
  femu_slice_t updated;
  femu_slice_t download_tokens; /* Comma-separated */
  bool custom_defined;
  bool gcs_empty_cache_control;
  se_kv_t *custom;
  size_t custom_count;
  femu_slice_t data_b64;
  se_blob_t *blob;
  femu_slice_t spill_bytes;
  femu_slice_t time_deleted; /* A noncurrent generation's archive time; empty for the live object */
  bool public_read;          /* Strict: an `allUsers` `READER` ACL entry grants anonymous reads of this generation */
} se_obj_meta_t;


static bool se_custom_reserve(femu_arena_t *arena, se_obj_meta_t *m, size_t extra) {
  se_kv_t *grown = (se_kv_t *)femu_arena_alloc(arena, (m->custom_count + extra + 1U) * sizeof(se_kv_t));
  if (grown == NULL) return false;
  if (m->custom_count > 0U) memcpy(grown, m->custom, m->custom_count * sizeof(se_kv_t));
  m->custom = grown;
  return true;
}

static se_kv_t *se_custom_find(const se_obj_meta_t *m, femu_slice_t key) {
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (femu_slice_eq(m->custom[i].key, key)) return &m->custom[i];
  }
  return NULL;
}

static void se_custom_remove(se_obj_meta_t *m, femu_slice_t key) {
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (femu_slice_eq(m->custom[i].key, key)) {
      for (size_t k = i + 1U; k < m->custom_count; k++) m->custom[k - 1U] = m->custom[k];
      m->custom_count--;
      return;
    }
  }
}

/* The caller reserved room with `se_custom_reserve`. */
static void se_custom_set(se_obj_meta_t *m, femu_slice_t key, femu_slice_t val) {
  se_kv_t *hit = se_custom_find(m, key);
  if (hit != NULL) {
    hit->val = val;
    return;
  }
  m->custom[m->custom_count].key = key;
  m->custom[m->custom_count].val = val;
  m->custom_count++;
}

static size_t se_metadata_budget_size(const se_obj_meta_t *m) {
  size_t total = m->download_tokens.len;
  for (size_t i = 0U; i < m->custom_count; i++) total += m->custom[i].key.len + m->custom[i].val.len;
  return total;
}

static bool se_csv_contains(femu_slice_t csv, femu_slice_t tok, bool constant_time) {
  if (tok.len == 0U || csv.len == 0U) return false;
  bool matched = false;
  size_t p = 0U;
  while (p <= csv.len) {
    size_t st = p;
    while (p < csv.len && csv.ptr[p] != ',') p++;
    femu_slice_t item = femu_slice_from_bytes(csv.ptr + st, p - st);
    if (constant_time) {
      if (item.len == tok.len && femu_ct_slice_eq(item, tok)) matched = true;
    } else if (femu_slice_eq(item, tok)) {
      return true;
    }
    p++;
  }
  return matched;
}

static size_t se_csv_count(femu_slice_t csv) {
  if (csv.len == 0U) return 0U;
  size_t n = 1U;
  for (size_t i = 0U; i < csv.len; i++) {
    if (csv.ptr[i] == ',') n++;
  }
  return n;
}

/* Moves the reserved download-token key out of the custom metadata into the token list: empty and
 * over-long entries are dropped, duplicates collapse and at most 32 tokens are kept. */
static bool se_extract_download_tokens(femu_arena_t *arena, se_obj_meta_t *m) {
  se_kv_t *hit = se_custom_find(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  if (hit == NULL) return true;
  femu_slice_t joined = hit->val;
  se_custom_remove(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, m->download_tokens.len + joined.len + 2U);
  (void)femu_sbuf_put(&b, m->download_tokens.ptr, m->download_tokens.len);
  size_t count = se_csv_count(m->download_tokens);
  size_t p = 0U;
  while (p <= joined.len) {
    size_t st = p;
    while (p < joined.len && joined.ptr[p] != ',') p++;
    femu_slice_t tok = femu_slice_from_bytes(joined.ptr + st, p - st);
    p++;
    if (tok.len == 0U || tok.len > SE_MAX_DOWNLOAD_TOKEN_LEN) continue;
    if (count >= SE_MAX_DOWNLOAD_TOKENS) break;
    if (se_csv_contains(femu_slice_from_bytes(b.buf, b.len), tok, false)) continue;
    if (count > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_put(&b, tok.ptr, tok.len);
    count++;
  }
  return femu_sbuf_finish_arena(&b, &m->download_tokens);
}

static bool se_extract_stored_meta(femu_slice_t bucket,
                                   femu_slice_t name,
                                   const femu_json_val_t *jobj,
                                   femu_arena_t *arena,
                                   se_obj_meta_t *out) {
  memset(out, 0, sizeof(*out));
  out->bucket = bucket;
  out->name = name;
  out->generation = 1ULL;
  out->metageneration = 1ULL;
  out->content_type = femu_slice_from_cstr("application/octet-stream");
  if (jobj == NULL || jobj->kind != FEMU_JSON_OBJECT) return true;

  femu_slice_t num = femu_slice_from_cstr("");
  se_load_str(jobj, "generation", &num);
  (void)femu_svc_parse_u64_strict(num, &out->generation);
  num = femu_slice_from_cstr("");
  se_load_str(jobj, "metageneration", &num);
  (void)femu_svc_parse_u64_strict(num, &out->metageneration);
  num = femu_slice_from_cstr("");
  se_load_str(jobj, "size", &num);
  (void)femu_svc_parse_u64_strict(num, &out->size);

  se_load_content_type(jobj, &out->content_type);
  se_load_str(jobj, "contentDisposition", &out->content_disposition);
  out->has_content_encoding = se_load_str(jobj, "contentEncoding", &out->content_encoding);
  out->has_content_language = se_load_str(jobj, "contentLanguage", &out->content_language);
  se_load_str(jobj, "cacheControl", &out->cache_control);
  out->empty_content_disposition = se_load_flag(jobj, "gcsEmptyContentDisposition");
  out->gcs_empty_cache_control = se_load_flag(jobj, "gcsEmptyCacheControl");
  se_load_str(jobj, "crc32c", &out->crc32c_b64);
  se_load_str(jobj, "multipartTag", &out->mpu_tag);
  se_load_str(jobj, "storageClass", &out->storage_class);
  se_load_str(jobj, "md5Hash", &out->md5_b64);
  se_load_str(jobj, "timeCreated", &out->time_created);
  se_load_str(jobj, "updated", &out->updated);
  se_load_str(jobj, "downloadTokens", &out->download_tokens);
  se_load_str(jobj, "dataB64", &out->data_b64);
  se_load_str(jobj, "timeDeleted", &out->time_deleted);
  out->public_read = se_load_flag(jobj, "publicRead");

  const femu_json_val_t *jm = femu_json_object_get(jobj, femu_slice_from_cstr("metadata"));
  if (jm != NULL && jm->kind == FEMU_JSON_OBJECT) {
    out->custom_defined = true;
    if (!se_custom_reserve(arena, out, jm->u.object_val.count)) return false;
    for (size_t i = 0U; i < jm->u.object_val.count; i++) {
      const femu_json_member_t *mem = &jm->u.object_val.members[i];
      if (mem->value->kind != FEMU_JSON_STRING) continue;
      se_custom_set(out, mem->key, mem->value->u.str_val);
    }
  }
  if (out->md5_b64.len == 0U) {
    /* Objects stored before the digest was recorded: derive it from the bytes. */
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    if (out->data_b64.len > 0U && femu_base64_std_decode(out->data_b64, arena, &raw) != FEMU_CRYPTO_OK) {
      return false;
    }
    uint8_t digest[16];
    st_md5_digest(raw.ptr, raw.len, digest);
    if (femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), arena, &out->md5_b64) != FEMU_CRYPTO_OK) {
      return false;
    }
  }
  return true;
}

static void se_time_ms(femu_slice_t ts, char out[40]);

static femu_slice_t se_storage_class(const se_obj_meta_t *m) {
  return m->storage_class.len ? m->storage_class : femu_slice_from_cstr("STANDARD");
}

static femu_slice_t se_etag(femu_arena_t *arena, const se_obj_meta_t *m) {
  char buf[64];
  int n = snprintf(buf, sizeof(buf), "\"%" PRIu64 "-%" PRIu64 "\"", m->generation, m->metageneration);
  return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, (size_t)n));
}

static void se_put_field(femu_sbuf_t *b, const char *key, femu_slice_t val) {
  (void)femu_sbuf_puts(b, ",\"");
  (void)femu_sbuf_puts(b, key);
  (void)femu_sbuf_puts(b, "\":");
  (void)femu_sbuf_put_json_str(b, val);
}

static void se_put_u64_field(femu_sbuf_t *b, const char *key, uint64_t val) {
  char buf[32];
  int n = snprintf(buf, sizeof(buf), "%" PRIu64, val);
  se_put_field(b, key, femu_slice_from_bytes((const uint8_t *)buf, (size_t)n));
}

static void se_put_opt_field(femu_sbuf_t *b, const char *key, femu_slice_t val) {
  if (val.len > 0U) se_put_field(b, key, val);
}

static void se_put_time_field(femu_sbuf_t *b, const char *key, femu_slice_t rfc3339) {
  char ms[40];
  se_time_ms(rfc3339, ms);
  se_put_field(b, key, femu_slice_from_cstr(ms));
}

/* Writes `,"metadata":{...}` when there is a key to show; the token list joins it on request. */
static void se_put_custom(femu_sbuf_t *b, const se_obj_meta_t *m, bool with_tokens) {
  bool tokens = with_tokens && m->download_tokens.len > 0U;
  if (m->custom_count == 0U && !tokens) return;
  (void)femu_sbuf_puts(b, ",\"metadata\":{");
  size_t emitted = 0U;
  for (size_t i = 0U; i < m->custom_count; i++) {
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_put_json_str(b, m->custom[i].key);
    (void)femu_sbuf_put_byte(b, ':');
    (void)femu_sbuf_put_json_str(b, m->custom[i].val);
    emitted++;
  }
  if (tokens) {
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, "\"" SE_TOKENS_KEY "\":");
    (void)femu_sbuf_put_json_str(b, m->download_tokens);
  }
  (void)femu_sbuf_put_byte(b, '}');
}

/* The record kept in the object tree (never served as is: it carries the bytes). */
static bool se_serialize_stored(const se_obj_meta_t *m, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 384U + m->data_b64.len);
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_u64_field(&b, "size", m->size);
  se_put_field(&b, "contentType", m->content_type);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  se_put_opt_field(&b, "cacheControl", m->cache_control);
  /* Keep the historical marker name so old snapshots and newly written records have the same format. */
  if (m->content_type.len == 0U) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentType\":true");
  if (m->empty_content_disposition) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentDisposition\":true");
  if (m->gcs_empty_cache_control) (void)femu_sbuf_puts(&b, ",\"gcsEmptyCacheControl\":true");
  se_put_field(&b, "timeCreated", m->time_created);
  se_put_field(&b, "updated", m->updated);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_opt_field(&b, "multipartTag", m->mpu_tag);
  se_put_opt_field(&b, "storageClass", m->storage_class);
  se_put_field(&b, "md5Hash", m->md5_b64);
  if (m->custom_defined && m->custom_count == 0U) {
    (void)femu_sbuf_puts(&b, ",\"metadata\":{}");
  } else {
    se_put_custom(&b, m, false);
  }
  se_put_opt_field(&b, "downloadTokens", m->download_tokens);
  se_put_field(&b, "dataB64", m->data_b64);
  se_put_opt_field(&b, "timeDeleted", m->time_deleted);
  if (m->public_read) (void)femu_sbuf_puts(&b, ",\"publicRead\":true");
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* The Firebase dialect's object resource. */
static bool se_firebase_json(const se_obj_meta_t *m, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_field(&b, "contentType", m->content_type);
  se_put_time_field(&b, "timeCreated", m->time_created);
  se_put_time_field(&b, "updated", m->updated);
  se_put_field(&b, "storageClass", se_storage_class(m));
  se_put_u64_field(&b, "size", m->size);
  if (!m->mpu_tag.len) se_put_field(&b, "md5Hash", m->md5_b64);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_field(&b, "contentEncoding",
               m->has_content_encoding ? m->content_encoding : femu_slice_from_cstr("identity"));
  se_put_opt_field(&b, "downloadTokens", m->download_tokens);
  se_put_custom(&b, m, false);
  if (m->gcs_empty_cache_control || m->cache_control.len > 0U) se_put_field(&b, "cacheControl", m->cache_control);
  if (m->empty_content_disposition || m->content_disposition.len > 0U) se_put_field(&b, "contentDisposition", m->content_disposition);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}


/* The JSON API's object resource. `host` is the request's authority; the trigger payload passes
 * an empty one and gets the production hosts. */
static bool se_gcs_json(const se_obj_meta_t *m, femu_slice_t host, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 768U + m->name.len * 8U);
  char gen[32];
  int gn = snprintf(gen, sizeof(gen), "/%" PRIu64, m->generation);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#object\",\"id\":\"");
  b.len -= 1U; /* The id is written as one quoted string below. */
  {
    femu_sbuf_t idb;
    femu_slice_t id;
    femu_sbuf_init(&idb, arena, m->bucket.len + m->name.len + 32U);
    (void)femu_sbuf_put(&idb, m->bucket.ptr, m->bucket.len);
    (void)femu_sbuf_put_byte(&idb, '/');
    (void)femu_sbuf_put(&idb, m->name.ptr, m->name.len);
    (void)femu_sbuf_put(&idb, gen, (size_t)gn);
    if (!femu_sbuf_finish_arena(&idb, &id)) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, id);
  }

  femu_sbuf_t lb;
  femu_slice_t link;
  femu_sbuf_init(&lb, arena, 96U + host.len + m->bucket.len + m->name.len * 3U);
  if (host.len > 0U) {
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host.ptr, host.len);
  } else {
    (void)femu_sbuf_puts(&lb, "https://www.googleapis.com");
  }
  (void)femu_sbuf_puts(&lb, "/storage/v1/b/");
  (void)femu_sbuf_put(&lb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&lb, "/o/");
  st_sbuf_put_pct_enc(&lb, m->name);
  if (!femu_sbuf_finish_arena(&lb, &link)) {
    femu_sbuf_free(&b);
    return false;
  }
  se_put_field(&b, "selfLink", link);

  femu_sbuf_init(&lb, arena, 128U + host.len + m->bucket.len + m->name.len * 3U);
  if (host.len > 0U) {
    (void)femu_sbuf_puts(&lb, "http://");
    (void)femu_sbuf_put(&lb, host.ptr, host.len);
  } else {
    (void)femu_sbuf_puts(&lb, "https://storage.googleapis.com");
  }
  (void)femu_sbuf_puts(&lb, "/download/storage/v1/b/");
  (void)femu_sbuf_put(&lb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&lb, "/o/");
  st_sbuf_put_pct_enc(&lb, m->name);
  (void)femu_sbuf_puts(&lb, "?generation=");
  (void)femu_sbuf_put(&lb, gen + 1, (size_t)gn - 1U);
  (void)femu_sbuf_puts(&lb, "&alt=media");
  if (!femu_sbuf_finish_arena(&lb, &link)) {
    femu_sbuf_free(&b);
    return false;
  }
  se_put_field(&b, "mediaLink", link);

  se_put_field(&b, "name", m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_field(&b, "contentType", m->content_type);
  se_put_field(&b, "storageClass", se_storage_class(m));
  se_put_u64_field(&b, "size", m->size);
  if (!m->mpu_tag.len) se_put_field(&b, "md5Hash", m->md5_b64);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_time_field(&b, "timeCreated", m->time_created);
  se_put_time_field(&b, "updated", m->updated);
  se_put_time_field(&b, "timeStorageClassUpdated", m->time_created);
  se_put_time_field(&b, "timeFinalized", m->time_created);
  /* `gcs_json_version`: a noncurrent generation carries its archive time. */
  if (m->time_deleted.len > 0U) se_put_time_field(&b, "timeDeleted", m->time_deleted);
  se_put_custom(&b, m, true);
  if (m->gcs_empty_cache_control || m->cache_control.len > 0U) se_put_field(&b, "cacheControl", m->cache_control);
  if (m->empty_content_disposition || m->content_disposition.len > 0U) se_put_field(&b, "contentDisposition", m->content_disposition);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* --- Rules Values --- */

static void se_cel_str(femu_cel_val_t *v, femu_slice_t s) {
  v->kind = FEMU_CEL_VAL_STRING;
  v->u.slice_v = s;
}

static void se_cel_opt_str(femu_cel_val_t *v, femu_slice_t s) {
  if (s.len > 0U) {
    se_cel_str(v, s);
  } else {
    v->kind = FEMU_CEL_VAL_NULL;
  }
}

static void se_cel_time(femu_cel_val_t *v, femu_slice_t rfc3339) {
  femu_i128_t inst = femu_i128_zero();
  (void)femu_parse_rfc3339(rfc3339, &inst, NULL);
  v->kind = FEMU_CEL_VAL_TIMESTAMP;
  v->u.time_ns = inst;
}

/* `resource` / `request.resource` as the reference hands them to the rules runtime: `crc32c` is
 * the decimal checksum, `metadata` never shows the download tokens. `metadata` is a map, except that
 * `null_empty_metadata` makes an empty one `null` (reference `incoming_rules_value`: production's shape for an upload
 * without custom metadata under strict, recorded stage 3 v9 `incoming-upload-simple-metadata-true`). */
static bool se_cel_resource(const se_obj_meta_t *m, bool null_empty_metadata, femu_arena_t *arena,
                            femu_cel_val_t *out_map) {
  enum { K_FIELDS = 16 };
  femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, K_FIELDS * sizeof(femu_cel_kv_t));
  femu_cel_val_t *vs = (femu_cel_val_t *)femu_arena_alloc(arena, K_FIELDS * sizeof(femu_cel_val_t));
  if (ents == NULL || vs == NULL) return false;
  memset(vs, 0, K_FIELDS * sizeof(femu_cel_val_t));

  uint32_t crc = 0U;
  femu_slice_t crc_raw = femu_slice_from_bytes(NULL, 0U);
  if (m->crc32c_b64.len > 0U && femu_base64_std_decode(m->crc32c_b64, arena, &crc_raw) == FEMU_CRYPTO_OK &&
      crc_raw.len == 4U) {
    crc = ((uint32_t)crc_raw.ptr[0] << 24U) | ((uint32_t)crc_raw.ptr[1] << 16U) |
          ((uint32_t)crc_raw.ptr[2] << 8U) | (uint32_t)crc_raw.ptr[3];
  }
  char crc_dec[16];
  int cn = snprintf(crc_dec, sizeof(crc_dec), "%" PRIu32, crc);
  femu_slice_t crc_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)crc_dec, (size_t)cn));
  femu_slice_t etag = se_etag(arena, m);
  if (crc_sl.ptr == NULL || etag.ptr == NULL) return false;

  se_cel_str(&vs[0], m->name);
  se_cel_str(&vs[1], m->bucket);
  vs[2].kind = FEMU_CEL_VAL_INT;
  vs[2].u.int_v = m->generation > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)m->generation;
  vs[3].kind = FEMU_CEL_VAL_INT;
  vs[3].u.int_v = m->metageneration > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)m->metageneration;
  vs[4].kind = FEMU_CEL_VAL_INT;
  vs[4].u.int_v = m->size > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)m->size;
  se_cel_time(&vs[5], m->time_created);
  se_cel_time(&vs[6], m->updated);
  se_cel_str(&vs[7], m->md5_b64);
  se_cel_str(&vs[8], crc_sl);
  se_cel_str(&vs[9], etag);
  se_cel_str(&vs[10], m->content_type);
  se_cel_opt_str(&vs[11], m->cache_control);
  se_cel_opt_str(&vs[12], m->content_disposition);
  se_cel_opt_str(&vs[13], m->content_encoding);
  se_cel_opt_str(&vs[14], m->content_language);

  femu_cel_kv_t *ments = NULL;
  size_t mc = 0U;
  if (m->custom_count > 0U) {
    ments = (femu_cel_kv_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_kv_t));
    femu_cel_val_t *mvs = (femu_cel_val_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_val_t));
    if (ments == NULL || mvs == NULL) return false;
    memset(mvs, 0, m->custom_count * sizeof(femu_cel_val_t));
    for (size_t i = 0U; i < m->custom_count; i++) {
      if (femu_slice_eq(m->custom[i].key, femu_slice_from_cstr(SE_TOKENS_KEY))) continue;
      se_cel_str(&mvs[mc], m->custom[i].val);
      ments[mc].key = m->custom[i].key;
      ments[mc].val = &mvs[mc];
      mc++;
    }
  }
  if (null_empty_metadata && mc == 0U) {
    vs[15].kind = FEMU_CEL_VAL_NULL;
  } else {
    vs[15].kind = FEMU_CEL_VAL_MAP;
    vs[15].u.map_v.entries = ments;
    vs[15].u.map_v.count = mc;
  }

  static const char *const k_names[K_FIELDS] = {
      "name", "bucket", "generation", "metageneration", "size", "timeCreated", "updated", "md5Hash",
      "crc32c", "etag", "contentType", "cacheControl", "contentDisposition", "contentEncoding",
      "contentLanguage", "metadata"};
  for (size_t i = 0U; i < K_FIELDS; i++) {
    ents[i].key = femu_slice_from_cstr(k_names[i]);
    ents[i].val = &vs[i];
  }
  memset(out_map, 0, sizeof(*out_map));
  out_map->kind = FEMU_CEL_VAL_MAP;
  out_map->u.map_v.entries = ents;
  out_map->u.map_v.count = K_FIELDS;
  return true;
}

/* --- Request Helpers --- */

static bool se_hdr(const se_ctx_t *c, const char *name, femu_slice_t *out) {
  for (size_t i = 0U; i < c->req->header_count; i++) {
    if (ascii_ieq_cstr(c->req->headers[i].name, name)) {
      *out = c->req->headers[i].value;
      return true;
    }
  }
  return false;
}

/* A header as the reference's Storage service sees it (`storage_server.rs` forwards a fixed set, read with `to_str`). */
static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out);

static bool se_q(const se_ctx_t *c, const char *name, femu_slice_t *out) {
  return femu_svc_get_qparam(c->qp, name, out);
}

static bool se_is(femu_slice_t s, const char *lit) {
  return femu_slice_eq(s, femu_slice_from_cstr(lit));
}

static femu_slice_t se_now_rfc3339(se_ctx_t *c) {
  char buf[FEMU_RFC3339_MAX_BYTES];
  buf[0] = '\0';
  (void)femu_format_rfc3339(c->now, true, buf, NULL);
  return femu_svc_arena_dup(c->arena, femu_slice_from_cstr(buf));
}

/* An RFC 3339 instant with exactly three fractional digits, as the reference prints object times. */
static void se_time_ms(femu_slice_t ts, char out[40]) {
  femu_i128_t inst = femu_i128_zero();
  char full[FEMU_RFC3339_MAX_BYTES + 1U];
  size_t n = 0U;
  if (ts.len == 0U || femu_parse_rfc3339(ts, &inst, NULL) != FEMU_CLOCK_OK ||
      femu_format_rfc3339(inst, false, full, &n) != FEMU_CLOCK_OK || n == 0U || n >= sizeof(full)) {
    (void)snprintf(out, 40U, "1970-01-01T00:00:00.000Z");
    return;
  }
  full[n] = '\0';
  char *zed = strchr(full, 'Z');
  if (zed != NULL) *zed = '\0';
  char frac[4] = {'0', '0', '0', '\0'};
  char *dot = strchr(full, '.');
  if (dot != NULL) {
    *dot = '\0';
    for (size_t i = 0U; i < 3U && dot[1U + i] != '\0'; i++) frac[i] = dot[1U + i];
  }
  (void)snprintf(out, 40U, "%.30s.%sZ", full, frac);
}

/* RFC 5987 `attr-char` encoding of a file name. */
static void se_put_rfc5987(femu_sbuf_t *b, femu_slice_t s) {
  static const char k_hex[] = "0123456789ABCDEF";
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    bool keep = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                (ch != 0U && strchr("-_.!~|`^", (int)ch) != NULL);
    if (keep) {
      (void)femu_sbuf_put_byte(b, ch);
    } else {
      uint8_t esc[3] = {'%', (uint8_t)k_hex[ch >> 4U], (uint8_t)k_hex[ch & 0x0FU]};
      (void)femu_sbuf_put(b, esc, 3U);
    }
  }
}

static femu_slice_t se_basename(femu_slice_t name) {
  size_t st = name.len;
  while (st > 0U && name.ptr[st - 1U] != '/') st--;
  return femu_slice_from_bytes(name.ptr + st, name.len - st);
}

femu_slice_t femu_storage_default_disposition(femu_arena_t *arena, femu_slice_t name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 32U + name.len * 3U);
  (void)femu_sbuf_puts(&b, "inline; filename*=utf-8''");
  se_put_rfc5987(&b, se_basename(name));
  femu_slice_t out = femu_slice_from_cstr("");
  (void)femu_sbuf_finish_arena(&b, &out);
  return out;
}

bool femu_storage_read_disposition(femu_arena_t *arena, bool has_stored, femu_slice_t stored, femu_slice_t name,
                                   femu_slice_t *out) {
  femu_sbuf_t d;
  femu_sbuf_init(&d, arena, 64U + stored.len + name.len * 3U);
  if (has_stored) {
    static const char k_marker[] = "; filename*=";
    size_t cut = stored.len;
    for (size_t i = 0U; i + sizeof(k_marker) - 1U <= stored.len; i++) {
      if (memcmp(stored.ptr + i, k_marker, sizeof(k_marker) - 1U) == 0) {
        cut = i;
        break;
      }
    }
    (void)femu_sbuf_put(&d, stored.ptr, cut);
  } else {
    (void)femu_sbuf_puts(&d, "attachment");
  }
  (void)femu_sbuf_puts(&d, "; filename*=");
  se_put_rfc5987(&d, se_basename(name));
  return femu_sbuf_finish_arena(&d, out);
}

static bool se_reply_json(se_ctx_t *c, uint16_t status, femu_slice_t json) {
  return se_reply(c, status, SE_CT_JSON, json);
}

/* --- Object Store Access --- */

/* `false`: out of memory. A name the store never accepts is reported as absent. */
static bool se_load(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, se_obj_meta_t *out, bool *found) {
  *found = false;
  if (femu_storage_bucket_violation(bucket) != NULL || se_object_name_violation(name) != NULL) return true;
  femu_slice_t key, ref;
  if (!build_storage_key(bucket, name, c->arena, &key)) return false;
  femu_btree_attachment_t *attachment;
  if (!femu_btree_get_attached(&c->svc->storage_store, key, &ref, &attachment)) return true;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, ref);
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
  if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK) return false;
  if (!se_extract_stored_meta(bucket, name, root, c->arena, out)) return false;
  out->blob = (se_blob_t *)attachment;
  *found = true;
  return true;
}

typedef enum { SE_EV_NONE = -1, SE_EV_FINALIZE = 0, SE_EV_DELETE = 1, SE_EV_METADATA = 2, SE_EV_ARCHIVE = 3 } se_event_t;

/* Stages one Cloud Functions storage event; `false` after aborting the trigger batch. */
static bool se_stage_event(se_ctx_t *c, se_event_t kind, const se_obj_meta_t *m, femu_slice_t stored_json) {
  femu_services_t *svc = c->svc;
  if (kind == SE_EV_NONE || svc->on_st_stage_event == NULL) return true;
  femu_json_val_t root;
  st_obj_meta_t legacy;
  femu_slice_t ev_json;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, stored_json);
  bool ok = copy.ptr != NULL && femu_json_parse(copy, c->arena, &root) == FEMU_JSON_OK;
  if (ok) {
    extract_stored_obj_meta(m->bucket, m->name, &root, &legacy);
    ok = serialize_storage_event_obj_json(&legacy, m->md5_b64, c->arena, &ev_json);
  }
  femu_i128_t created = c->now;
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  femu_i128_t deleted = femu_i128_zero();
  bool has_deleted = kind == SE_EV_ARCHIVE && m->time_deleted.len > 0U &&
                     femu_parse_rfc3339(m->time_deleted, &deleted, NULL) == FEMU_CLOCK_OK;
  if (!ok || !svc->on_st_stage_event(svc->trigger_ctx, (uint8_t)kind, m->bucket, m->name, ev_json, created,
                                     has_deleted, has_deleted ? deleted : femu_i128_zero(), c->now, c->gcs_upload_event)) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    return false;
  }
  return true;
}

static bool se_bucket_conf(se_ctx_t *c, femu_slice_t bucket, femu_st_bucket_conf_t *conf);

static bool se_spill_refusal(se_ctx_t *c) {
  const femu_slice_t message = femu_slice_from_cstr("spill storage unavailable");
  se_hdr_out(c, "retry-after", femu_slice_from_cstr("1"));
  return c->fb_dialect ? se_fb_err(c, 503U, message) : se_gcs_err(c, 503U, message, "backendError");
}

/* What a receiving session holds before a chunk is appended (`upload_checkpoint`). */
typedef struct {
  size_t received;
  uint32_t run_md5[4];
  uint8_t run_md5_tail[64];
  size_t run_md5_len;
  uint32_t run_crc32c;
  size_t run_crc_len;
} se_session_mark_t;

static se_session_mark_t se_session_mark(const femu_storage_upload_t *u) {
  se_session_mark_t mark = {.received = u->received, .run_md5_len = u->run_md5_len,
                            .run_crc32c = u->run_crc32c, .run_crc_len = u->run_crc_len};
  memcpy(mark.run_md5, u->run_md5, sizeof(mark.run_md5));
  memcpy(mark.run_md5_tail, u->run_md5_tail, sizeof(mark.run_md5_tail));
  return mark;
}

/* A quota refusal rolls back the finalizing chunk and its digests. */
static void se_session_rollback(se_ctx_t *c, femu_storage_upload_t *u, const se_session_mark_t *mark) {
  if (*c->status != 402U || u->state != FEMU_ST_UPLOAD_ACTIVE || mark->received == u->received) return;
  if (u->spill != NULL) {
    if (ftruncate(u->spill->fd, (off_t)mark->received) != 0) {
      (void)se_spill_refusal(c);
      return;
    }
    c->svc->retained_upload_spill_bytes -= (uint64_t)(u->received - mark->received);
    u->spill->len = mark->received;
    u->spill->attachment.retained_bytes = (uint64_t)mark->received;
  }
  u->received = mark->received;
  memcpy(u->run_md5, mark->run_md5, sizeof(u->run_md5));
  memcpy(u->run_md5_tail, mark->run_md5_tail, sizeof(u->run_md5_tail));
  u->run_md5_len = mark->run_md5_len;
  u->run_crc32c = mark->run_crc32c;
  u->run_crc_len = mark->run_crc_len;
}

/* `storage.maxStoredBytes` (`check_stored_bytes`): whether a new generation of `m->size` bytes at `key` fits. The
 * object it replaces is freed unless it is kept as a noncurrent generation. On refusal the 402 is written: no
 * Retry-After, the Firebase dialect's minimal envelope or the JSON API's (adapter `core_err`). */
static bool se_stored_bytes_admit(se_ctx_t *c, femu_slice_t key, uint64_t size, bool keeps_replaced) {
  const femu_cow_btree_t *store = &c->svc->storage_store;
  uint64_t limit = c->svc->profile.storage_max_stored_bytes;
  if (limit == 0U) return true;
  uint64_t freed = keeps_replaced ? 0U : femu_storage_quota_key_size(store, key);
  if (femu_storage_quota_admits(limit, femu_storage_quota_stored_bytes(store), freed, size)) return true;
  femu_slice_t msg = femu_slice_from_cstr(FEMU_STORAGE_QUOTA_MESSAGE);
  (void)(c->fb_dialect ? se_fb_err(c, 402U, msg) : se_gcs_err(c, 402U, msg, FEMU_STORAGE_QUOTA_REASON));
  return false;
}

static bool se_prepare_archive(se_ctx_t *c, const se_obj_meta_t *live, se_obj_meta_t *archived,
                               femu_slice_t *version_key, femu_slice_t *version_record) {
  *archived = *live;
  archived->time_deleted = se_now_rfc3339(c);
  return archived->time_deleted.ptr != NULL &&
         femu_st_version_key(archived->bucket, archived->name, archived->generation, c->arena, version_key) &&
         se_serialize_stored(archived, c->arena, version_record);
}

/* The live and noncurrent records share one root. Either both writes become visible or the fork is dropped. */
static femu_store_err_t se_put_value(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, se_blob_t *blob) {
  return femu_btree_upsert_attached(store, key, value, blob != NULL ? &blob->attachment : NULL, NULL);
}

static bool se_put_with_archive(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, se_blob_t *blob,
                               femu_slice_t version_key, femu_slice_t version_record, se_blob_t *archived_blob) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(store, &staged);
  if (se_put_value(&staged, key, value, blob) != FEMU_STORE_OK ||
      se_put_value(&staged, version_key, version_record, archived_blob) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(store, &staged);
  return true;
}

/* Firebase has already loaded the previous generation for authorization. Reuse it for the event batch. */
static bool se_put_materialized(se_ctx_t *c, const se_obj_meta_t *m, se_event_t kind, const se_obj_meta_t *previous) {
  femu_services_t *svc = c->svc;
  femu_slice_t key, stored;
  if (!build_storage_key(m->bucket, m->name, c->arena, &key) || !se_serialize_stored(m, c->arena, &stored)) {
    (void)se_oom(c);
    return false;
  }
  /* A new generation over a live object of a versioned bucket keeps the replaced one as noncurrent, announced after
   * the new one (reference `StorageState::put` with versioning: Finalized, then Archived). */
  se_obj_meta_t loaded;
  uint8_t action = 0U;
  femu_slice_t ref;
  femu_btree_attachment_t *attachment;
  if (kind == SE_EV_FINALIZE && femu_btree_get_attached(&svc->storage_store, key, &ref, &attachment)) {
    femu_st_bucket_conf_t conf;
    if (!se_bucket_conf(c, m->bucket, &conf)) {
      (void)se_oom(c);
      return false;
    }
    action = femu_storage_event_previous(conf.versioning > 0, svc->on_st_stage_event != NULL);
    if (action != 0U) {
      if (previous == NULL) {
        femu_slice_t copy = femu_svc_arena_dup(c->arena, ref);
        femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
        if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK ||
            !se_extract_stored_meta(m->bucket, m->name, root, c->arena, &loaded)) {
          (void)se_oom(c);
          return false;
        }
        loaded.blob = (se_blob_t *)attachment;
        previous = &loaded;
      }
      if (previous->generation == m->generation) action = 0U;
    }
  }
  bool archive = action == SE_EV_ARCHIVE;
  /* A new generation is held to the bound before anything is announced or written. */
  if (kind == SE_EV_FINALIZE && !se_stored_bytes_admit(c, key, m->size, archive)) return false;
  se_obj_meta_t archived;
  femu_slice_t version_key, version_record;
  if (archive && !se_prepare_archive(c, previous, &archived, &version_key, &version_record)) {
    (void)se_oom(c);
    return false;
  }
  if ((action == SE_EV_DELETE && !se_stage_event(c, SE_EV_DELETE, previous, ref)) ||
      !se_stage_event(c, kind, m, stored) ||
      (archive && !se_stage_event(c, SE_EV_ARCHIVE, &archived, version_record))) {
    (void)se_oom(c);
    return false;
  }
  bool written = archive ? se_put_with_archive(&svc->storage_store, key, stored, m->blob,
                                                 version_key, version_record, archived.blob)
                         : se_put_value(&svc->storage_store, key, stored, m->blob) == FEMU_STORE_OK;
  if (!written) {
    if (kind != SE_EV_NONE && svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  if (kind == SE_EV_FINALIZE) svc->next_storage_gen = m->generation + 1ULL;
  if (kind != SE_EV_NONE && svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return true;
}

static bool se_put(se_ctx_t *c, const se_obj_meta_t *m, se_event_t kind, const se_obj_meta_t *previous) {
  if (m->spill_bytes.len == 0U) return se_put_materialized(c, m, kind, previous);
  se_obj_meta_t stored = *m;
  stored.blob = se_blob_write(m->spill_bytes);
  if (stored.blob == NULL) {
    (void)se_oom(c);
    return false;
  }
  bool ok = se_put_materialized(c, &stored, kind, previous);
  se_blob_release(&stored.blob->attachment);
  return ok;
}

static bool se_remove(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_services_t *svc = c->svc;
  femu_slice_t key, stored;
  if (!build_storage_key(m->bucket, m->name, c->arena, &key) || !se_serialize_stored(m, c->arena, &stored) ||
      !se_stage_event(c, SE_EV_DELETE, m, stored)) {
    (void)se_oom(c);
    return false;
  }
  if (femu_btree_remove(&svc->storage_store, key, NULL) != FEMU_STORE_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return true;
}

/* --- Object Versioning (strict; reference `store.rs` `noncurrent`, `versioning`) --- */

/* The configuration of `bucket` (the defaults when nothing was stored). `false`: out of memory. */
static bool se_bucket_conf(se_ctx_t *c, femu_slice_t bucket, femu_st_bucket_conf_t *conf) {
  femu_slice_t key, ref;
  femu_st_bucket_conf_init(conf);
  if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return false;
  if (!femu_btree_get(&c->svc->storage_store, key, &ref)) return true;
  return femu_st_bucket_conf_parse(ref, c->arena, conf);
}

static bool se_store_bucket_conf(se_ctx_t *c, femu_slice_t bucket, const femu_st_bucket_conf_t *conf) {
  femu_slice_t key, stored;
  return femu_st_bucket_conf_key(bucket, c->arena, &key) && femu_st_bucket_conf_write(conf, c->arena, &stored) &&
         femu_btree_upsert(&c->svc->storage_store, key, stored, NULL) == FEMU_STORE_OK;
}

static bool se_versioned(se_ctx_t *c, femu_slice_t bucket) {
  femu_st_bucket_conf_t conf;
  return se_bucket_conf(c, bucket, &conf) && conf.versioning > 0;
}

/* A plain delete in a versioned bucket archives the live object. */
static bool se_archive_deleted(se_ctx_t *c, const se_obj_meta_t *live) {
  femu_services_t *svc = c->svc;
  se_obj_meta_t kept;
  femu_slice_t vkey, lkey, stored;
  if (!se_prepare_archive(c, live, &kept, &vkey, &stored) ||
      !build_storage_key(kept.bucket, kept.name, c->arena, &lkey) ||
      !se_stage_event(c, SE_EV_ARCHIVE, &kept, stored)) {
    (void)se_oom(c);
    return false;
  }
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->storage_store, &staged);
  if (se_put_value(&staged, vkey, stored, kept.blob) != FEMU_STORE_OK ||
      femu_btree_remove(&staged, lkey, NULL) != FEMU_STORE_OK) {
    femu_btree_destroy(&staged);
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  femu_btree_adopt_fork(&svc->storage_store, &staged);
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return true;
}

/* A delete of the live object without a generation: archived in a versioned bucket (no Deleted event), removed
 * otherwise. */
static bool se_remove_live(se_ctx_t *c, const se_obj_meta_t *m, bool supports_versioning) {
  if (supports_versioning && se_versioned(c, m->bucket)) return se_archive_deleted(c, m);
  return se_remove(c, m);
}

/* The generation `generation` of an object: the live one when it has that number, otherwise a noncurrent one (its
 * `time_deleted` set). `false`: out of memory. */
static bool se_load_generation(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, uint64_t generation,
                               se_obj_meta_t *out, bool *found) {
  if (!se_load(c, bucket, name, out, found)) return false;
  if (*found && out->generation == generation) return true;
  *found = false;
  if (femu_storage_bucket_violation(bucket) != NULL || se_object_name_violation(name) != NULL) return true;
  femu_slice_t key, ref;
  if (!femu_st_version_key(bucket, name, generation, c->arena, &key)) return false;
  femu_btree_attachment_t *attachment;
  if (!femu_btree_get_attached(&c->svc->storage_store, key, &ref, &attachment)) return true;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, ref);
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
  if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK) return false;
  if (!se_extract_stored_meta(bucket, name, root, c->arena, out)) return false;
  out->blob = (se_blob_t *)attachment;
  *found = true;
  return true;
}

/* Writes a noncurrent generation back (a metadata patch of it announces nothing), or removes it for good with a
 * Deleted event. On failure the 500 is written. */
static bool se_put_version(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_slice_t key, stored;
  if (!femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key) ||
      !se_serialize_stored(m, c->arena, &stored) ||
      se_put_value(&c->svc->storage_store, key, stored, m->blob) != FEMU_STORE_OK) {
    (void)se_oom(c);
    return false;
  }
  return true;
}

static bool se_remove_version(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_services_t *svc = c->svc;
  femu_slice_t key, stored;
  if (!femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key) ||
      !se_serialize_stored(m, c->arena, &stored) || !se_stage_event(c, SE_EV_DELETE, m, stored)) {
    (void)se_oom(c);
    return false;
  }
  if (femu_btree_remove(&svc->storage_store, key, NULL) != FEMU_STORE_OK) {
    if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  if (svc->on_trigger_batch_commit != NULL) svc->on_trigger_batch_commit(svc->trigger_ctx);
  return true;
}

static bool se_first_key_cb(femu_slice_t key, femu_slice_t val, void *ctx);

/* Whether `bucket` holds a noncurrent generation. */
static bool se_bucket_has_versions(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t lo, hi;
  bool any = false;
  if (!femu_st_version_range(bucket, c->arena, &lo, &hi)) return true; /* Out of memory: refuse nothing */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  return any;
}

/* Fills the server-assigned fields of a new generation holding `bytes`. */
static bool se_finish_digested(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes, se_blob_t *blob,
                               const uint8_t digest[16], const uint8_t crc_be[4]) {
  m->size = (uint64_t)(blob != NULL ? blob->len : bytes.len);
  m->generation = c->svc->next_storage_gen;
  if (c->strict) {
    /* Production draws a microsecond timestamp that never repeats or runs backwards (reference
     * `next_generation_preview` with `production_order`). */
    __int128 micros = femu_i128_to_native(c->now) / (__int128)1000;
    if (micros > 0 && (unsigned __int128)micros > (unsigned __int128)m->generation && micros <= (__int128)INT64_MAX) {
      m->generation = (uint64_t)micros;
    }
  }
  m->metageneration = 1ULL;
  m->time_created = se_now_rfc3339(c);
  m->updated = m->time_created;
  m->data_b64 = femu_slice_from_cstr("");
  m->spill_bytes = c->svc->profile.storage_spill_object_bytes != 0U &&
                   bytes.len >= c->svc->profile.storage_spill_object_bytes ? bytes : (femu_slice_t){0};
  m->blob = blob;
  return m->time_created.ptr != NULL &&
         femu_base64_std_encode(femu_slice_from_bytes(crc_be, 4U), c->arena, &m->crc32c_b64) == FEMU_CRYPTO_OK &&
         femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), c->arena, &m->md5_b64) == FEMU_CRYPTO_OK &&
         (bytes.len == 0U || m->spill_bytes.len != 0U || femu_base64_std_encode(bytes, c->arena, &m->data_b64) == FEMU_CRYPTO_OK);
}

static bool se_finish_new(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes) {
  uint32_t crc = femu_crc32c(bytes);
  uint8_t crc_be[4] = {(uint8_t)(crc >> 24U), (uint8_t)(crc >> 16U), (uint8_t)(crc >> 8U), (uint8_t)crc};
  uint8_t digest[16];
  st_md5_digest(bytes.ptr, bytes.len, digest);
  return se_finish_digested(c, m, bytes, NULL, digest, crc_be);
}

static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]);

static bool se_finish_session(se_ctx_t *c, se_obj_meta_t *m, femu_storage_upload_t *u) {
  if (u->spill == NULL) return se_finish_new(c, m, femu_slice_from_bytes(u->buf, u->received));
  if (u->received < c->svc->profile.storage_spill_object_bytes) {
    femu_slice_t bytes;
    if (!se_blob_read(u->spill, 0U, u->received, c->arena, &bytes)) {
      (void)se_spill_refusal(c);
      return false;
    }
    return se_finish_new(c, m, bytes);
  }
  uint8_t md5[16], crc[4];
  se_session_digests(u, md5, crc);
  return se_finish_digested(c, m, femu_slice_from_bytes(NULL, 0U), u->spill, md5, crc);
}

static bool se_object_bytes(se_ctx_t *c, const se_obj_meta_t *m, femu_slice_t *out) {
  *out = femu_slice_from_bytes((const uint8_t *)"", 0U);
  if (m->blob != NULL) return se_blob_read(m->blob, 0U, m->blob->len, c->arena, out);
  if (m->data_b64.len == 0U) return true;
  return femu_base64_std_decode(m->data_b64, c->arena, out) == FEMU_CRYPTO_OK;
}

/* --- Caller Identity --- */

static bool se_json_to_cel(const femu_json_val_t *j, femu_arena_t *arena, femu_cel_val_t *out, unsigned depth) {
  memset(out, 0, sizeof(*out));
  if (depth > 16U) return false;
  switch (j->kind) {
    case FEMU_JSON_NULL:
      out->kind = FEMU_CEL_VAL_NULL;
      return true;
    case FEMU_JSON_BOOL:
      out->kind = FEMU_CEL_VAL_BOOL;
      out->u.bool_v = j->u.bool_val;
      return true;
    case FEMU_JSON_INT64:
      out->kind = FEMU_CEL_VAL_INT;
      out->u.int_v = j->u.int64_val;
      return true;
    case FEMU_JSON_DOUBLE:
      out->kind = FEMU_CEL_VAL_FLOAT;
      out->u.float_v = j->u.double_val;
      return true;
    case FEMU_JSON_STRING:
      out->kind = FEMU_CEL_VAL_STRING;
      out->u.slice_v = j->u.str_val;
      return true;
    case FEMU_JSON_ARRAY: {
      size_t n = j->u.array_val.count;
      femu_cel_val_t *items = (femu_cel_val_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(femu_cel_val_t));
      if (items == NULL) return false;
      for (size_t i = 0U; i < n; i++) {
        if (!se_json_to_cel(&j->u.array_val.items[i], arena, &items[i], depth + 1U)) return false;
      }
      out->kind = FEMU_CEL_VAL_LIST;
      out->u.list_v.items = items;
      out->u.list_v.count = n;
      return true;
    }
    case FEMU_JSON_OBJECT: {
      size_t n = j->u.object_val.count;
      femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(femu_cel_kv_t));
      femu_cel_val_t *vals = (femu_cel_val_t *)femu_arena_alloc(arena, (n + 1U) * sizeof(femu_cel_val_t));
      if (ents == NULL || vals == NULL) return false;
      for (size_t i = 0U; i < n; i++) {
        if (!se_json_to_cel(j->u.object_val.members[i].value, arena, &vals[i], depth + 1U)) return false;
        ents[i].key = j->u.object_val.members[i].key;
        ents[i].val = &vals[i];
      }
      out->kind = FEMU_CEL_VAL_MAP;
      out->u.map_v.entries = ents;
      out->u.map_v.count = n;
      return true;
    }
    default:
      return false;
  }
}

/* Writes the 401 of a token that was read and refused: the reference's reason, never the token. */
static bool se_refuse_token(se_ctx_t *c, const femu_bearer_result_t *refused) {
  femu_slice_t why = femu_bearer_refusal_text(refused, c->arena);
  (void)se_rpc_err(c, 401U, se_fmt(c, "invalid ID token: %.*s", (int)why.len, (const char *)why.ptr), "UNAUTHENTICATED");
  return false;
}

/* The project that owns the request's bucket (`project_of_bucket`): the session registry's answer, or this
 * service's project when there is none. */
static femu_slice_t se_owner_project(const se_ctx_t *c) {
  const femu_services_t *svc = c->svc;
  if (svc->storage_bucket_project == NULL || c->gate_bucket.len == 0U) return svc->project_id;
  const char *owner = svc->storage_bucket_project(svc->storage_bucket_project_ctx, c->gate_bucket);
  return owner != NULL ? femu_slice_from_cstr(owner) : svc->project_id;
}

/* Whether the claims' audience is not `owner` (`foreign`; a token without a string `aud` names none). */
static bool se_foreign_audience(const femu_json_val_t *claims, femu_slice_t owner) {
  const femu_json_val_t *aud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  return aud == NULL || aud->kind != FEMU_JSON_STRING || !femu_slice_eq(aud->u.str_val, owner);
}

/* The claims as the caller of the request (`request.auth`). `false`: out of memory, or no string `sub`. */
static bool se_adopt_claims(se_ctx_t *c, const femu_json_val_t *token_claims) {
  const femu_json_val_t *sub = femu_json_object_get(token_claims, femu_slice_from_cstr("sub"));
  femu_cel_val_t *claims = (femu_cel_val_t *)femu_arena_alloc(c->arena, sizeof(femu_cel_val_t));
  if (sub == NULL || sub->kind != FEMU_JSON_STRING || claims == NULL || !se_json_to_cel(token_claims, c->arena, claims, 0U)) {
    return false;
  }
  c->auth.present = true;
  c->auth.uid = sub->u.str_val;
  c->auth.token_map = claims;
  return true;
}

/* The caller a token names where a token is verified: every session that signs its tokens
 * (`auth.idTokenSigning: session-rsa`), and the strict profile's unsigned session (reference `storage.rs`
 * `principal_or_message` 2684-2801; `jwt.rs` `verify_for_project`, `mock_fallback`), in the reference's order:
 *   1. the header and the signature (`SignatureCheckedToken::decode`): a signing session takes only a token its key
 *      signed, any other only an unsigned one. A value that does not stand is 401 under strict, except the recorded
 *      anonymous shape (the `Firebase` scheme and a non-empty value without a dot), and no caller in the emulator
 *      profile;
 *   2. another project's audience is a plain 403 under strict;
 *   3. a token that names a tenant is judged against that tenant, which must exist now (`unknown tenant`);
 *   4. the claims (issuer, audience, a named session's lifecycle epoch, expiry with no allowance, the times) and the
 *      account of that store (known, not disabled; revoked refresh tokens are honoured). Steps 3 and 4 read the store
 *      of the bucket's project (`store_for`): a named session's own, the daemon's for its own buckets;
 *   5. failing 4, an unsigned session that allows unsigned ID tokens still takes the SDK's mock token, in its exact
 *      shape only, for this project and a subject.
 * Any other refusal is 401 with the reference's reason. The token is never written to the answer.
 * Returns `false` after writing the refusal. */
static bool se_resolve_verified_principal(se_ctx_t *c, femu_slice_t tok, bool firebase_scheme) {
  const femu_services_t *svc = c->svc;
  bool signs = femu_bearer_session_signs(svc);
  femu_bearer_result_t verified;
  femu_bearer_verdict_t verdict = signs ? femu_bearer_decode(svc, tok, c->arena, &verified)
                                        : femu_bearer_decode_unsigned(tok, c->arena, &verified);
  if (verdict != FEMU_BEARER_OK) {
    bool recorded_anonymous = firebase_scheme && tok.len > 0U && memchr(tok.ptr, '.', tok.len) == NULL;
    if (!c->strict || recorded_anonymous) return true; /* Anonymous */
    return se_refuse_token(c, &verified);
  }
  femu_slice_t owner = se_owner_project(c);
  bool foreign = se_foreign_audience(&verified.claims, owner);
  if (c->strict && foreign) {
    (void)se_prod_err(c, 403U, "Permission denied.");
    return false;
  }
  /* The tenant, the claims and the account are judged against the store of the bucket's project (`store_for`): the
   * daemon's for its own buckets, a named session's own for its buckets, and none for any other project's (no token
   * is verified there: the daemon's accounts never stand in for another project's). */
  bool has_store = femu_slice_eq(owner, svc->project_id) || femu_session_is_named(svc, owner);
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, owner, c->arena, &store)) {
    verified.verdict = FEMU_BEARER_MALFORMED;
    return se_refuse_token(c, &verified);
  }
  verdict = femu_bearer_route_storage_tenant(svc, foreign, has_store, c->arena, &verified);
  if (verdict != FEMU_BEARER_OK) {
    femu_session_store_leave(scoped, &store);
    return se_refuse_token(c, &verified);
  }
  if (has_store) {
    femu_bearer_policy_t policy = {owner, femu_services_i128_to_ts(c->now).seconds, 0, c->strict};
    verdict = femu_bearer_check_claims(svc, &policy, c->arena, &verified);
    if (verdict == FEMU_BEARER_OK) verdict = femu_bearer_check_account(svc, c->arena, &verified);
  } else {
    verified.actual = owner;
    verified.verdict = FEMU_BEARER_NO_STORE;
    verdict = FEMU_BEARER_NO_STORE;
  }
  femu_session_store_leave(scoped, &store);
  bool mock = verdict != FEMU_BEARER_OK && !signs && svc->profile.auth_allow_unsigned_id_tokens &&
              femu_bearer_is_sdk_mock_token(tok, c->arena);
  if (verdict == FEMU_BEARER_OK || mock) {
    if (se_adopt_claims(c, &verified.claims)) return true;
    /* A mock token without a subject keeps the refusal of its verification (`mock_fallback`). */
    if (verdict == FEMU_BEARER_OK) verified.verdict = FEMU_BEARER_MALFORMED;
  }
  return se_refuse_token(c, &verified);
}

/* The emulator profile's unsigned session takes an unsigned token as the mock user it names
 * (`se_resolve_principal`), but routes it first as the reference does: one that names a tenant must name a tenant
 * that exists, and be of this project. `false` after writing the 401. */
static bool se_route_mock_tenant(se_ctx_t *c, femu_slice_t tok) {
  femu_bearer_result_t decoded;
  if (femu_bearer_decode_unsigned(tok, c->arena, &decoded) != FEMU_BEARER_OK) return true;
  femu_slice_t owner = se_owner_project(c);
  /* The bucket's project's tenants (`store_for`). */
  femu_services_t *scoped = (femu_services_t *)(uintptr_t)c->svc;
  femu_session_store_scope_t store;
  if (!femu_session_store_enter(scoped, owner, c->arena, &store)) {
    decoded.verdict = FEMU_BEARER_MALFORMED;
    return se_refuse_token(c, &decoded);
  }
  bool has_store = femu_slice_eq(owner, c->svc->project_id) || femu_session_is_named(c->svc, owner);
  femu_bearer_verdict_t routed =
      femu_bearer_route_storage_tenant(c->svc, se_foreign_audience(&decoded.claims, owner), has_store, c->arena, &decoded);
  femu_session_store_leave(scoped, &store);
  return routed == FEMU_BEARER_OK ? true : se_refuse_token(c, &decoded);
}

/* Resolves the caller from an `Authorization` value. `Bearer owner` is the owner; a token the Auth
 * emulator issued is its user; an unsigned (`alg: none`) token is the mock user its `sub` names, expiry
 * not checked, as the official emulator admits them, and is refused when it lacks `aud` or `sub`;
 * anything undecodable is anonymous.
 * Returns `false` after writing the 401. */
static bool se_resolve_principal(se_ctx_t *c, bool has_header, femu_slice_t header) {
  c->owner = false;
  memset(&c->auth, 0, sizeof(c->auth));
  if (!has_header) return true;
  femu_slice_t tok;
  if (header.len >= 7U && memcmp(header.ptr, "Bearer ", 7U) == 0) {
    tok = femu_slice_from_bytes(header.ptr + 7U, header.len - 7U);
  } else if (header.len >= 9U && memcmp(header.ptr, "Firebase ", 9U) == 0) {
    tok = femu_slice_from_bytes(header.ptr + 9U, header.len - 9U);
  } else {
    (void)se_rpc_err(c, 401U,
                     femu_slice_from_cstr("authorization must be 'Bearer <token>' or 'Firebase <token>'"),
                     "UNAUTHENTICATED");
    return false;
  }
  if (se_is(tok, "owner")) {
    c->owner = true;
    return true;
  }
  /* A signing session reads a token of any length as a token (and refuses a longer one); an unsigned session's
   * over-long value is no token at all, in either profile, as before. */
  if (femu_bearer_session_signs(c->svc) ||
      ((c->strict || !c->svc->profile.auth_allow_unsigned_id_tokens) && tok.len <= 8192U)) {
    return se_resolve_verified_principal(c, tok, header.ptr[0] == 'F');
  }
  if (!c->strict && !se_route_mock_tenant(c, tok)) return false;
  femu_slice_t bearer = se_fmt(c, "Bearer %.*s", (int)(tok.len > 8192U ? 0U : tok.len), (const char *)tok.ptr);
  bool admin = false;
  if (tok.len <= 8192U && femu_auth_extract_bearer(c->svc, bearer, c->now, c->arena, &c->auth, &admin) && !admin &&
      c->auth.present) {
    return true;
  }
  memset(&c->auth, 0, sizeof(c->auth));
  femu_jwt_verified_t jv;
  if (tok.len > 8192U ||
      femu_jwt_decode_and_verify(tok, c->svc->jwt_secret, true, c->arena, &jv) != FEMU_CRYPTO_OK ||
      !se_is(jv.alg, "none") || jv.payload.kind != FEMU_JSON_OBJECT) {
    return true; /* Anonymous */
  }
  /* A decoded unsigned token must name an audience (any project: the official emulator never reads which) and a
   * subject. One that does not is refused, not demoted to an anonymous caller and not read through `user_id`:
   * the reference answers 401 here, and rules written for signed-out callers must not admit it. An empty `sub`
   * is a signed-in caller whose uid is empty. */
  const femu_json_val_t *aud = femu_json_object_get(&jv.payload, femu_slice_from_cstr("aud"));
  const femu_json_val_t *sub = femu_json_object_get(&jv.payload, femu_slice_from_cstr("sub"));
  femu_cel_val_t *claims = (femu_cel_val_t *)femu_arena_alloc(c->arena, sizeof(femu_cel_val_t));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING || aud->u.str_val.len == 0U || sub == NULL ||
      sub->kind != FEMU_JSON_STRING || claims == NULL || !se_json_to_cel(&jv.payload, c->arena, claims, 0U)) {
    (void)se_rpc_err(c, 401U, femu_slice_from_cstr("invalid ID token: malformed token"), "UNAUTHENTICATED");
    return false;
  }
  c->auth.present = true;
  c->auth.uid = sub->u.str_val;
  c->auth.token_map = claims;
  return true;
}

/* Reference `looks_like_firebase_id_token`: three dot-separated parts whose middle one is unpadded Base64url of a JSON
 * object with a `firebase` object or an `iss` of Firebase Auth. */
static bool se_looks_like_id_token(se_ctx_t *c, femu_slice_t token) {
  size_t dots[3], n = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    if (token.ptr[i] != '.') continue;
    if (n == 2U) return false;
    dots[n++] = i;
  }
  if (n != 2U) return false;
  femu_slice_t b64 = femu_slice_from_bytes(token.ptr + dots[0] + 1U, dots[1] - dots[0] - 1U), raw;
  if (femu_base64url_decode_ex(b64, false, c->arena, &raw) != FEMU_CRYPTO_OK) return false;
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, raw);
  if (raw.len == 0U || copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK ||
      root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  const femu_json_val_t *fb = femu_json_object_get(&root, femu_slice_from_cstr("firebase"));
  if (fb != NULL && fb->kind == FEMU_JSON_OBJECT) return true;
  const femu_json_val_t *iss = femu_json_object_get(&root, femu_slice_from_cstr("iss"));
  static const char k_issuer[] = "https://securetoken.google.com/";
  return iss != NULL && iss->kind == FEMU_JSON_STRING && iss->u.str_val.len >= sizeof(k_issuer) - 1U &&
         memcmp(iss->u.str_val.ptr, k_issuer, sizeof(k_issuer) - 1U) == 0;
}

/* `production_invalid_credentials`: the recorded 401 of a `Bearer` that is no OAuth access token. */
static bool se_invalid_credentials(se_ctx_t *c) {
  *c->hdr_cnt = 0U;
  se_hdr_out(c, "vary", femu_slice_from_cstr("Origin"));
  se_hdr_out(c, "vary", femu_slice_from_cstr("X-Origin"));
  se_hdr_out(c, "cache-control", femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
  se_hdr_out(c, "expires", femu_slice_from_cstr("Mon, 01 Jan 1990 00:00:00 GMT"));
  return se_reply(c, 401U, SE_CT_JSON_GOOGLE,
                  femu_slice_from_cstr("{\n  \"error\": {\n    \"code\": 401,\n    \"message\": \"Invalid Credentials\",\n"
                                       "    \"errors\": [\n      {\n        \"message\": \"Invalid Credentials\",\n"
                                       "        \"domain\": \"global\",\n        \"reason\": \"authError\",\n"
                                       "        \"locationType\": \"header\",\n        \"location\": \"Authorization\"\n"
                                       "      }\n    ]\n  }\n}\n"));
}

/* Strict refuses, before App Check and anything else about the request, a `Bearer` that is not the owner credential on
 * the JSON API object PATCH (the recorded route), and a Firebase ID token presented as an OAuth bearer on every JSON
 * API route (reference `handle_request`). */
static bool se_strict_bearer_refused(se_ctx_t *c, bool owner_credential, bool has_auth, femu_slice_t presented) {
  static const char k_bearer[] = "Bearer ";
  if (!c->strict || owner_credential || !has_auth || presented.len < sizeof(k_bearer) - 1U ||
      memcmp(presented.ptr, k_bearer, sizeof(k_bearer) - 1U) != 0) {
    return false;
  }
  static const char k_v1[] = "/storage/v1/";
  bool v1 = c->req->path_raw.len >= sizeof(k_v1) - 1U && memcmp(c->req->path_raw.ptr, k_v1, sizeof(k_v1) - 1U) == 0;
  if (se_is(c->req->method, "PATCH") && v1 && c->shape.wire == FEMU_ST_WIRE_GCS) return true;
  return se_looks_like_id_token(
      c, femu_slice_from_bytes(presented.ptr + sizeof(k_bearer) - 1U, presented.len - (sizeof(k_bearer) - 1U)));
}

/* --- Strict Bucket Checks --- */

/* Rust's `usize::from_str` on a 64-bit target: an optional `+`, then at least one decimal digit, within range. */
static bool se_parse_usize(femu_slice_t s, uint64_t *out) {
  if (s.len > 1U && s.ptr[0] == '+') s = femu_slice_from_bytes(s.ptr + 1U, s.len - 1U);
  return femu_svc_parse_u64_strict(s, out);
}

enum { SE_SURFACE_NONE = 0, SE_SURFACE_FIREBASE, SE_SURFACE_JSON, SE_SURFACE_XML };

/* Records the buckets a route names for `se_bucket_gate`. */
static void se_gate(se_ctx_t *c, int surface, femu_slice_t bucket, femu_slice_t dst, bool writes) {
  c->gate_surface = surface;
  c->gate_bucket = bucket;
  c->gate_dst = dst;
  c->gate_writes = writes;
}

/* Cloud Storage's naming rules (reference `name::bucket_name_violation`): `true` when the name breaks one. */
static bool se_gcs_bucket_name_invalid(femu_slice_t name) {
  if (name.len < 3U || name.len > FEMU_STORAGE_BUCKET_BYTES) return true;
  for (size_t i = 0U; i < name.len; i++) {
    uint8_t ch = name.ptr[i];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.')) return true;
  }
  uint8_t first = name.ptr[0], last = name.ptr[name.len - 1U];
  if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) ||
      !((last >= 'a' && last <= 'z') || (last >= '0' && last <= '9'))) {
    return true;
  }
  /* Dot-separated components of 1 to 63 bytes; four components that each read as a `u8` look like an IP address. */
  size_t start = 0U, parts = 0U;
  bool all_u8 = true;
  for (size_t i = 0U; i <= name.len; i++) {
    if (i < name.len && name.ptr[i] != '.') continue;
    size_t len = i - start;
    if (len == 0U || len > 63U) return true;
    uint64_t v = 0ULL;
    if (!se_parse_usize(femu_slice_from_bytes(name.ptr + start, len), &v) || v > 255ULL) all_u8 = false;
    parts++;
    start = i + 1U;
  }
  if (name.len >= 4U && memcmp(name.ptr, "goog", 4U) == 0) return true;
  for (size_t i = 0U; i + 6U <= name.len; i++) {
    if (memcmp(name.ptr + i, "google", 6U) == 0) return true;
  }
  return parts == 4U && all_u8;
}

static bool se_first_key_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)key;
  (void)val;
  *(bool *)ctx = true;
  return false;
}

static bool se_bucket_has_objects(se_ctx_t *c, femu_slice_t bucket);

/* Reference `bucket_exists`: a default bucket of the project (under strict, the ones `storage.defaultBucket` names),
 * under strict a bucket `storage.buckets` or `storage.publicBuckets` declares, or a bucket the store holds an object
 * in. Resolved Storage rules targets declare empty buckets in either profile. */
static bool se_bucket_exists(se_ctx_t *c, femu_slice_t bucket) {
  static const char k_appspot[] = ".appspot.com", k_app[] = ".firebasestorage.app";
  const femu_slice_t p = c->project;
  const femu_storage_settings_t *settings = c->svc->storage_settings;
  femu_storage_default_buckets_t which =
      c->strict ? femu_storage_settings_default_buckets(settings) : FEMU_STORAGE_DEFAULT_BUCKETS_BOTH;
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP && bucket.len == p.len + sizeof(k_appspot) - 1U &&
      memcmp(bucket.ptr, p.ptr, p.len) == 0 && memcmp(bucket.ptr + p.len, k_appspot, sizeof(k_appspot) - 1U) == 0) {
    return true;
  }
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM && bucket.len == p.len + sizeof(k_app) - 1U &&
      memcmp(bucket.ptr, p.ptr, p.len) == 0 && memcmp(bucket.ptr + p.len, k_app, sizeof(k_app) - 1U) == 0) {
    return true;
  }
  if (c->strict && (femu_storage_settings_lists(settings, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, bucket) ||
                    femu_storage_settings_lists(settings, FEMU_STORAGE_LIST_BUCKETS, bucket))) {
    return true;
  }
  if (femu_storage_target_rules(c->svc->storage_targets, bucket) != NULL) return true;
  /* `bucket_known`: a live or noncurrent object, or a configuration (versioning, uniform access). */
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf) || femu_st_bucket_conf_known(&conf)) return true;
  return se_bucket_has_objects(c, bucket) || se_bucket_has_versions(c, bucket);
}

static bool se_bucket_has_objects(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
  femu_slice_t hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
  bool any = false;
  if (lo.len == 0U || hi.len == 0U) return true; /* Out of memory: refuse nothing on that account */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  return any;
}

/* `bucket_refusal`: a name Cloud Storage never accepts, on each surface. */
static bool se_invalid_bucket_answer(se_ctx_t *c, int surface, femu_slice_t bucket) {
  if (surface == SE_SURFACE_FIREBASE) {
    return se_prod_err(c, 404U,
                       (const char *)se_fmt(c, "Not Found. Could not access bucket %.*s", (int)bucket.len,
                                            (const char *)bucket.ptr).ptr);
  }
  if (surface == SE_SURFACE_JSON) {
    return se_gcs_err(c, 400U, se_fmt(c, "Invalid bucket name: '%.*s'", (int)bucket.len, (const char *)bucket.ptr),
                      "invalid");
  }
  return se_reply(c, 400U, "application/xml; charset=UTF-8",
                  femu_slice_from_cstr("<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidBucketName</Code>"
                                       "<Message>The specified bucket is not valid.</Message></Error>"));
}

/* `missing_bucket_response`, with the HTML sentence of a JSON API media read. */
static bool se_missing_bucket_answer(se_ctx_t *c, int surface) {
  static const char k_msg[] = "The specified bucket does not exist.";
  if (surface == SE_SURFACE_FIREBASE) return se_prod_err(c, 404U, "Not Found.");
  if (surface == SE_SURFACE_JSON) {
    if (c->shape.media) return se_html_text(c, 404U, femu_slice_from_cstr(k_msg));
    return se_gcs_err(c, 404U, femu_slice_from_cstr(k_msg), "notFound");
  }
  return se_reply(c, 404U, "application/xml; charset=UTF-8",
                  femu_slice_from_cstr("<?xml version='1.0' encoding='UTF-8'?><Error><Code>NoSuchBucket</Code>"
                                       "<Message>The specified bucket does not exist.</Message></Error>"));
}

/* Strict: a bucket name Cloud Storage never accepts is refused unless such a bucket exists; under
 * `undeclaredBuckets: "refuse"` a bucket that does not exist is production's 404; under "warn" a write to one is
 * noted once it succeeded (reference `handle_request`). `false` after writing the refusal. */
static bool se_bucket_gate(se_ctx_t *c) {
  if (!c->strict || c->gate_surface == SE_SURFACE_NONE || c->gate_continuation) return true;
  femu_slice_t named[2] = {c->gate_bucket, c->gate_dst};
  size_t count = c->gate_dst.len > 0U ? 2U : 1U;
  for (size_t i = 0U; i < count; i++) {
    /* A name the store itself refuses is answered by the handlers as before. */
    if (femu_storage_bucket_violation(named[i]) == NULL && se_gcs_bucket_name_invalid(named[i]) &&
        !se_bucket_exists(c, named[i])) {
      c->invalid_bucket_refused = true;
      (void)se_invalid_bucket_answer(c, c->gate_surface, named[i]);
      return false;
    }
  }
  femu_undeclared_buckets_t mode = c->svc->profile.undeclared_buckets;
  for (size_t i = 0U; i < count && mode == FEMU_UNDECLARED_BUCKETS_REFUSE; i++) {
    if (femu_storage_bucket_violation(named[i]) == NULL && !se_bucket_exists(c, named[i])) {
      (void)se_missing_bucket_answer(c, c->gate_surface);
      return false;
    }
  }
  femu_slice_t written = count == 2U ? c->gate_dst : c->gate_bucket;
  if (mode == FEMU_UNDECLARED_BUCKETS_WARN && c->gate_writes && femu_storage_bucket_violation(written) == NULL &&
      !se_bucket_exists(c, written)) {
    c->note_bucket = written;
  }
  return true;
}

static void se_emit_note(femu_services_t *svc, femu_slice_t line) {
  if (svc->on_storage_note != NULL) {
    svc->on_storage_note(svc->storage_note_ctx, line);
  } else {
    (void)fprintf(stderr, "%.*s\n", (int)line.len, (const char *)line.ptr);
  }
}

/* Emits the note for a bucket nothing declared, once per bucket, and past `NoticeLimit::LIMIT` buckets one line saying
 * further notes are suppressed (reference `daemon.rs` storage_unknown_bucket_note, `notice_limit.rs`). */
static void se_note_undeclared_bucket(se_ctx_t *c, femu_slice_t bucket) {
  femu_services_t *svc = c->svc;
  if (bucket.len == 0U || bucket.len >= FEMU_STORAGE_NOTED_BUCKET_CAP) return;
  size_t kept = svc->storage_noted_count < FEMU_STORAGE_MAX_NOTED_BUCKETS ? svc->storage_noted_count
                                                                          : FEMU_STORAGE_MAX_NOTED_BUCKETS;
  for (size_t i = 0U; i < kept; i++) {
    if (strlen(svc->storage_noted[i]) == bucket.len && memcmp(svc->storage_noted[i], bucket.ptr, bucket.len) == 0) {
      return;
    }
  }
  if (svc->storage_noted_count > FEMU_STORAGE_MAX_NOTED_BUCKETS) return;
  if (svc->storage_noted_count == FEMU_STORAGE_MAX_NOTED_BUCKETS) {
    svc->storage_noted_count++;
    se_emit_note(svc, se_fmt(c, "note: storage: further undeclared-bucket notes are suppressed (%u buckets were reported)",
                             (unsigned)FEMU_STORAGE_MAX_NOTED_BUCKETS));
    return;
  }
  memcpy(svc->storage_noted[svc->storage_noted_count], bucket.ptr, bucket.len);
  svc->storage_noted[svc->storage_noted_count][bucket.len] = '\0';
  svc->storage_noted_count++;
  femu_sbuf_t b;
  femu_slice_t line;
  femu_sbuf_init(&b, c->arena, 512U + bucket.len);
  (void)femu_sbuf_puts(&b, "note: storage: an object was written to bucket \"");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len); /* The bucket alphabet needs no escaping in Rust's `{:?}` */
  (void)femu_sbuf_puts(&b,
                       "\", which is not a default bucket of the project, a firebase.json storage target, imported "
                       "data or listed in storage.buckets. Production would answer 404 unless that bucket exists, so "
                       "check the name; list it in storage.buckets to silence this note, or set "
                       "storage.undeclaredBuckets to \"refuse\" to answer 404 for such a bucket as production does. "
                       "Reported once per bucket.");
  if (!femu_sbuf_finish_arena(&b, &line)) return;
  se_emit_note(svc, line);
}

/* App Check, once per request, on the route `se_ac_classify` recorded (reference `storage_bypass`,
 * `app_check_admission`): before the Auth credential, the rules and any mutation. `true` admits. */
static bool se_appcheck_admit(se_ctx_t *c) {
  if (femu_appcheck_service_mode(c->svc->appcheck, FEMU_APPCHECK_SVC_STORAGE) == FEMU_APPCHECK_MODE_OFF) return true;
  femu_appcheck_storage_request_t r;
  memset(&r, 0, sizeof(r));
  femu_slice_t presented = femu_slice_from_cstr("");
  r.json_api = c->ac_gcs;
  r.json_api_route = c->ac_json_route;
  /* A repeated `Authorization` reads as empty (reference `StorageRequest::header`): never the owner. */
  size_t auth_count = 0U;
  for (size_t i = 0U; i < c->req->header_count; i++) auth_count += ascii_ieq_cstr(c->req->headers[i].name, "authorization") ? 1U : 0U;
  r.owner = auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner");
  r.operation = femu_slice_from_cstr(c->ac_operation != NULL ? c->ac_operation : "storage.request");
  r.remote_peer = c->svc->current_remote_peer;
  /* The download-token bypass reads the object only when a policy exists: an `off` service does no work. */
  femu_slice_t token = femu_slice_from_cstr("");
  if (c->ac_fb_object && se_is(c->req->method, "GET") && se_q(c, "token", &token)) {
    se_obj_meta_t m;
    bool found = false;
    r.download_token = se_load(c, c->ac_bucket, c->ac_name, &m, &found) && found &&
                       se_csv_contains(m.download_tokens, token, true);
  }
  c->ac_denied = !femu_appcheck_gate_storage_request(c->svc->appcheck, c->req, c->project, &r, c->now, c->arena,
                                                     &c->ac, c->status, c->reason, c->ct, c->body);
  return !c->ac_denied;
}

static bool se_ac_gate(se_ctx_t *c) {
  if (c->ac_done) return true;
  c->ac_done = true;
  if (!se_appcheck_admit(c)) return false;
  femu_fault_t fault = femu_fault_decide(c->svc, se_owner_project(c), c->ac_operation, NULL, NULL);
  if (fault.http) {
    c->svc->fault_drop = fault.drop;
    femu_slice_t message = femu_slice_from_cstr(fault.message);
    if (c->ac_gcs) (void)se_gcs_err(c, fault.http, message, "backendError");
    else (void)se_fb_err(c, fault.http, message);
    return false;
  }
  return true;
}

/* The resumable session `id` of `bucket`. Under strict a session is one store's, whichever dialect started it (the
 * reference's `UploadId`: a Firebase start continues on the JSON API); the emulator profile keeps them apart. */
static femu_storage_upload_t *se_find_session(se_ctx_t *c, bool gcs, femu_slice_t id, femu_slice_t bucket) {
  femu_storage_upload_t *u = find_upload_slot(c->svc, gcs, id, bucket);
  if (u == NULL && c->strict) u = find_upload_slot(c->svc, !gcs, id, bucket);
  return u;
}

/* Whether this request may act on resumable session `u` (reference `AdmittedApp::may_continue`); otherwise the
 * refusal has been written. */
/* The session `id` whichever bucket it belongs to (the dialects kept apart as in `se_find_session`): the JSON API
 * judges a session's phase before the bucket its URL names. */
static femu_storage_upload_t *se_find_session_anywhere(se_ctx_t *c, bool gcs, femu_slice_t id) {
  if (id.len == 0U) return NULL;
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (u->upload_id[0] == 'x' || u->state == FEMU_ST_UPLOAD_FREE || (!c->strict && u->is_gcs != gcs) || u->upload_id_len != id.len) continue;
    if (femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id)) return u;
  }
  return NULL;
}

static bool se_ac_may_continue(se_ctx_t *c, const femu_storage_upload_t *u) {
  if (femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch)) return true;
  (void)femu_appcheck_storage_foreign_session(c->ac_gcs, c->arena, c->status, c->reason, c->ct, c->body);
  return false;
}

static bool se_principal(se_ctx_t *c, bool gcs) {
  /* App Check first: before the Auth credential, the rules and any mutation. */
  femu_slice_t presented = femu_slice_from_cstr("");
  bool has_auth = se_hdr(c, "authorization", &presented);
  bool owner_credential = has_auth && se_is(presented, "Bearer owner");
  if (gcs && se_strict_bearer_refused(c, owner_credential, has_auth, presented)) {
    (void)se_invalid_credentials(c);
    return false;
  }
  if (!se_ac_gate(c)) return false;
  if (!se_bucket_gate(c)) return false;
  if (gcs) {
    /* The official emulator serves the JSON API to the Admin SDK without credentials. */
    c->owner = true;
    return true;
  }
  femu_slice_t header = femu_slice_from_cstr("");
  bool has = se_hdr(c, "authorization", &header);
  return se_resolve_principal(c, has, header);
}

/* --- Rules --- */

/* `true`: allowed. Otherwise the refusal has been written. `list_delimiter` is read for LIST only. */
static bool se_authorize(se_ctx_t *c,
                         femu_cel_method_t method,
                         femu_slice_t bucket,
                         femu_slice_t path,
                         const se_obj_meta_t *existing,
                         const se_obj_meta_t *incoming,
                         femu_slice_t list_delimiter) {
  if (c->owner) return true;
  const femu_cel_ruleset_t *rules = femu_services_storage_ruleset(c->svc, bucket);
  if (rules == NULL) {
    /* Production answers a bucket without a release with 400 (`no_release_refusal`), a `demo-` project included. */
    if (c->strict) {
      femu_slice_t msg = se_fmt(c,
                                "Your bucket has not been set up properly for Firebase Storage. Please visit "
                                "'https://console.firebase.google.com/project/%.*s/storage/rules' to set up security "
                                "rules.",
                                (int)c->project.len, (const char *)c->project.ptr);
      (void)se_prod_err(c, 400U, (const char *)msg.ptr);
      return false;
    }
    /* The official emulator loads open rules for a `demo-` project and refuses to start otherwise. */
    if (c->project.len >= 5U && memcmp(c->project.ptr, "demo-", 5U) == 0) return true;
    (void)se_rpc_err(c, 403U, femu_slice_from_cstr("Permission denied. Storage Emulator has no loaded ruleset."),
                     "PERMISSION_DENIED");
    return false;
  }
  femu_slice_t tail = femu_slice_from_cstr("");
  if (method == FEMU_CEL_METHOD_LIST) {
    if (!femu_storage_rules_list_version_ok(femu_cel_get_rules_version(rules))) {
      (void)se_fb_err(c, 400U,
                      femu_slice_from_cstr("Listing objects in a bucket is disallowed for rules_version = \"1\".\n"
                                           "Please update storage security rules to rules_version = \"2\" to use "
                                           "list."));
      return false;
    }
    tail = se_is(list_delimiter, "/") ? femu_slice_from_cstr(FEMU_CEL_ABSTRACT_SEGMENT)
                                      : (list_delimiter.len == 0U ? femu_slice_from_cstr(FEMU_CEL_ABSTRACT_LIST_PREFIX)
                                                                  : femu_slice_from_cstr(FEMU_CEL_ABSTRACT_PREFIX));
  }
  femu_slice_t segs[130];
  size_t seg_count = 0U;
  femu_cel_val_t existing_cel, incoming_cel;
  bool allowed = false;
  if (!build_storage_rules_segs(bucket, path, tail, segs, &seg_count)) {
    (void)se_fb_denied(c, method);
    return false;
  }
  /* Only an upload's `request.resource` (a create) shows empty custom metadata as `null`, and only under strict. */
  bool null_empty_metadata = c->strict && method == FEMU_CEL_METHOD_CREATE;
  if ((existing != NULL && !se_cel_resource(existing, false, c->arena, &existing_cel)) ||
      (incoming != NULL && !se_cel_resource(incoming, null_empty_metadata, c->arena, &incoming_cel)) ||
      !femu_services_eval_storage_rules(c->svc, rules, c->project, method, segs, seg_count, method == FEMU_CEL_METHOD_LIST,
                                        &c->auth, c->now, existing != NULL, existing != NULL ? &existing_cel : NULL,
                                        incoming != NULL || method == FEMU_CEL_METHOD_DELETE, incoming != NULL,
                                        incoming != NULL ? &incoming_cel : NULL, c->arena, &allowed)) {
    (void)se_oom(c);
    return false;
  }
  if (!allowed) (void)se_fb_denied(c, method);
  return allowed;
}

/* --- Metadata Patches --- */

static bool se_stringify_json_scalar(se_ctx_t *c, const femu_json_val_t *v, femu_slice_t *out) {
  switch (v->kind) {
    case FEMU_JSON_STRING:
      *out = v->u.str_val;
      return true;
    case FEMU_JSON_BOOL:
      *out = femu_slice_from_cstr(v->u.bool_val ? "true" : "false");
      return true;
    default:
      /* `serde_json::Value::to_string`: numbers (shortest round-trip floats), booleans, objects and arrays. */
      return femu_json_write(v, c->arena, out) == FEMU_JSON_OK;
  }
}

static const femu_json_val_t *se_patch_text(const femu_json_val_t *obj, const char *key, bool replace,
                                            femu_slice_t *field) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  if (v == NULL) {
    if (replace) *field = femu_slice_from_cstr("");
  } else {
    *field = v->kind == FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_cstr("");
  }
  return v;
}

static femu_slice_t se_metadata_control_field(se_ctx_t *c, const femu_json_val_t *doc, femu_slice_t fallback,
                                              bool *oom);

typedef enum {
  SE_PATCH_MERGE, SE_PATCH_REPLACE, SE_PATCH_COPY, SE_PATCH_GCS, SE_PATCH_UPLOAD, SE_PATCH_RESTORE
} se_patch_kind_t;

/* Applies metadata to `m`. A PUT clears omitted optional headers, and a copy swaps the custom map when it names one. */
static const char *se_apply_patch(se_ctx_t *c,
                                  se_obj_meta_t *m,
                                  const femu_json_val_t *doc,
                                  se_patch_kind_t kind) {
  if (doc == NULL || doc->kind != FEMU_JSON_OBJECT) return NULL;
  bool replace = kind == SE_PATCH_REPLACE;
  bool gcs_patch = kind == SE_PATCH_GCS;
  bool preserve_empty = gcs_patch || kind == SE_PATCH_UPLOAD || kind == SE_PATCH_RESTORE;
  bool preserve_header = preserve_empty || replace;
  const femu_json_val_t *ct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
  if (ct != NULL) {
    m->content_type = ct->kind == FEMU_JSON_STRING ? ct->u.str_val : femu_slice_from_cstr("application/octet-stream");
  }
  const femu_json_val_t *disposition = se_patch_text(doc, "contentDisposition", replace, &m->content_disposition);
  if (disposition != NULL || replace) {
    m->empty_content_disposition = femu_storage_empty_header(
        kind == SE_PATCH_COPY, preserve_header,
        disposition != NULL && disposition->kind == FEMU_JSON_STRING, m->content_disposition.len);
  }
  const femu_json_val_t *encoding = se_patch_text(doc, "contentEncoding", replace, &m->content_encoding);
  m->has_content_encoding = femu_storage_optional_text(
      m->has_content_encoding, encoding != NULL, encoding != NULL && encoding->kind == FEMU_JSON_STRING,
      replace, preserve_empty, m->content_encoding.len);
  const femu_json_val_t *language = se_patch_text(doc, "contentLanguage", replace, &m->content_language);
  m->has_content_language = femu_storage_optional_text(
      m->has_content_language, language != NULL, language != NULL && language->kind == FEMU_JSON_STRING,
      replace, preserve_empty, m->content_language.len);
  const femu_json_val_t *cache = se_patch_text(doc, "cacheControl", replace, &m->cache_control);
  if (cache != NULL || replace) {
    m->gcs_empty_cache_control = femu_storage_empty_header(
        kind == SE_PATCH_COPY, preserve_header, cache != NULL && cache->kind == FEMU_JSON_STRING, m->cache_control.len);
  }
  /* The strings this document sets go through the reference's header_safe (char::is_control: tabs and the C1
   * controls too), custom entries first, each refusal naming its field; values kept from before were checked when
   * they were set. Restoring a saved document is not a request and is not checked again. */
  if (kind != SE_PATCH_RESTORE) {
    bool oom = false;
    femu_slice_t field = se_metadata_control_field(c, doc, femu_slice_from_cstr(""), &oom);
    if (oom) return "out of memory";
    if (field.len > 0U) {
      femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
      return message.len > 0U ? (const char *)message.ptr : "out of memory";
    }
  }
  /* A JSON type stays in the metadata document, including when the document belongs to a resumable upload. */
  if (!femu_storage_content_type_fits(true, m->content_type.len) || !se_header_safe(m->content_type) ||
      !se_header_safe(m->content_disposition) || !se_header_safe(m->content_encoding) || !se_header_safe(m->content_language) ||
      !se_header_safe(m->cache_control)) {
    return "invalid metadata: a header field holds a control character or is too long";
  }
  const char *custom_key = kind == SE_PATCH_RESTORE ? "customMetadata" : "metadata";
  const femu_json_val_t *custom = femu_json_object_get(doc, femu_slice_from_cstr(custom_key));
  if (kind == SE_PATCH_RESTORE && custom && custom->kind != FEMU_JSON_OBJECT) return "invalid custom metadata";
  if (custom != NULL && (replace || kind == SE_PATCH_COPY || custom->kind == FEMU_JSON_NULL ||
                         (!gcs_patch && custom->kind != FEMU_JSON_OBJECT))) {
    m->custom_count = 0U;
    if (gcs_patch) m->custom_defined = false;
    if (replace) m->download_tokens = femu_slice_from_cstr("");
  }
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT) {
    m->custom_defined = true;
    if (!se_custom_reserve(c->arena, m, custom->u.object_val.count)) return "out of memory";
    for (size_t i = 0U; i < custom->u.object_val.count; i++) {
      const femu_json_member_t *mem = &custom->u.object_val.members[i];
      if (mem->value->kind == FEMU_JSON_NULL) {
        se_custom_remove(m, mem->key);
        continue;
      }
      femu_slice_t text;
      if (!se_stringify_json_scalar(c, mem->value, &text)) return "out of memory";
      se_custom_set(m, mem->key, text);
    }
  }
  if (!se_extract_download_tokens(c->arena, m)) return "out of memory";
  if (!gcs_patch && se_metadata_budget_size(m) > SE_MAX_CUSTOM_METADATA_BYTES) return "custom metadata exceeds 8 KiB";
  return NULL;
}

/* Parses an optional metadata document; an empty body is `{}`. */
static bool se_parse_metadata_json(se_ctx_t *c, femu_slice_t body, bool preserve_number_kinds, const femu_json_val_t **out) {
  static const femu_json_val_t k_empty = {.kind = FEMU_JSON_OBJECT};
  *out = &k_empty;
  if (body.len == 0U) return true;
  if (body.len > (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES) return false;
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
  femu_slice_t copy = femu_svc_arena_dup(c->arena, body);
  if (root == NULL || copy.ptr == NULL) return false;
  femu_json_err_t error = preserve_number_kinds ? femu_json_parse_preserve_number_kinds(copy, c->arena, root)
                                                : femu_json_parse(copy, c->arena, root);
  if (error != FEMU_JSON_OK) return false;
  *out = root;
  return true;
}

static bool se_parse_body_json(se_ctx_t *c, femu_slice_t body, const femu_json_val_t **out) {
  /* Other routes still treat whitespace-only optional documents as absent. */
  if (trim_ascii_ws(body).len == 0U) body.len = 0U;
  return se_parse_metadata_json(c, body, false, out);
}

static void se_new_meta(se_obj_meta_t *m, femu_slice_t bucket, femu_slice_t name) {
  memset(m, 0, sizeof(*m));
  m->bucket = bucket;
  m->name = name;
  m->content_type = femu_slice_from_cstr("application/octet-stream");
}

/* --- Media --- */

/* The header set both dialects send with object metadata that carries header fields. */
static void se_object_headers(se_ctx_t *c, const se_obj_meta_t *m) {
  if (m->content_disposition.len > 0U) se_hdr_out(c, "content-disposition", m->content_disposition);
  if (m->content_encoding.len > 0U) se_hdr_out(c, "content-encoding", m->content_encoding);
  if (m->cache_control.len > 0U) se_hdr_out(c, "cache-control", m->cache_control);
  if (m->content_language.len > 0U) se_hdr_out(c, "content-language", m->content_language);
}

/* `ParsedRange`: no range to honour (several ranges, a malformed or reversed one), an unsatisfiable one, a nonzero
 * suffix of an empty object, or a window. The emulator profile serves the whole object for all but a window, as the
 * official emulator does; strict answers the unsatisfiable ones as production does (`send_file_bytes`). */
typedef enum { SE_RANGE_NONE, SE_RANGE_OK, SE_RANGE_UNSATISFIABLE, SE_RANGE_EMPTY_SUFFIX } se_range_kind_t;

static se_range_kind_t se_parse_range(femu_slice_t hdr, uint64_t len, uint64_t *out_start, uint64_t *out_end) {
  hdr = trim_ascii_ws(hdr);
  if (hdr.len < 6U || memcmp(hdr.ptr, "bytes=", 6U) != 0) return SE_RANGE_NONE;
  femu_slice_t spec = femu_slice_from_bytes(hdr.ptr + 6U, hdr.len - 6U);
  size_t dash = 0U;
  for (size_t i = 0U; i < spec.len; i++) {
    if (spec.ptr[i] == ',') return SE_RANGE_NONE;
  }
  while (dash < spec.len && spec.ptr[dash] != '-') dash++;
  if (dash >= spec.len) return SE_RANGE_NONE;
  femu_slice_t lo = trim_ascii_ws(femu_slice_from_bytes(spec.ptr, dash));
  femu_slice_t hi = trim_ascii_ws(femu_slice_from_bytes(spec.ptr + dash + 1U, spec.len - dash - 1U));
  uint64_t a = 0ULL, b = 0ULL;
  if (lo.len == 0U) {
    if (!femu_svc_parse_u64_strict(hi, &b)) return SE_RANGE_NONE;
    if (b == 0ULL) return SE_RANGE_UNSATISFIABLE;
    if (len == 0U) return SE_RANGE_EMPTY_SUFFIX;
    *out_start = b >= len ? 0ULL : len - b;
    *out_end = len - 1ULL;
    return SE_RANGE_OK;
  }
  if (!femu_svc_parse_u64_strict(lo, &a)) return SE_RANGE_NONE;
  if (hi.len > 0U && (!femu_svc_parse_u64_strict(hi, &b) || b < a)) return SE_RANGE_NONE;
  if (a >= len) return SE_RANGE_UNSATISFIABLE;
  if (hi.len == 0U) b = len - 1ULL;
  *out_start = a;
  *out_end = b >= len ? len - 1ULL : b;
  return SE_RANGE_OK;
}

/* Which dialect's production answer a media read takes under strict (`RangeStyle`); `EMULATOR` keeps the official
 * emulator's answer (the emulator profile, and the XML-style read in both profiles). */
typedef enum { SE_MEDIA_EMULATOR, SE_MEDIA_GCS, SE_MEDIA_FIREBASE } se_media_style_t;

static void se_drop_header(se_ctx_t *c, const char *name) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    if (!ascii_ieq_cstr(c->hdrs[i].name, name)) c->hdrs[kept++] = c->hdrs[i];
  }
  *c->hdr_cnt = kept;
}

/* The completion tag identifies the initial metadata revision. Later revisions have their own entity tags. */
static void se_multipart_headers(se_ctx_t *c, const se_obj_meta_t *m) {
  se_hdr_out(c, "etag", m->metageneration == 1 ? m->mpu_tag : se_etag(c->arena, m));
  se_hdr_out(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s", (int)m->crc32c_b64.len, m->crc32c_b64.ptr));
}

/* `production_media_headers`: the stored encoding and length, the metageneration, the dialect's disposition,
 * validator and checksum spelling, and on the Firebase dialect the custom metadata and the download tokens as
 * `x-goog-meta-*`. */
static void se_production_media_headers(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style) {
  static const char *const k_dropped[] = {"x-goog-metadatageneration", "content-disposition", "cache-control",
                                          "x-goog-hash", "etag"};
  for (size_t i = 0U; i < sizeof(k_dropped) / sizeof(k_dropped[0]); i++) se_drop_header(c, k_dropped[i]);
  if (m->content_encoding.len == 0U) se_drop_header(c, "content-encoding");
  if (style == SE_MEDIA_GCS) se_drop_header(c, "accept-ranges");
  if (style == SE_MEDIA_GCS) {
    se_hdr_out(c, "content-disposition", femu_slice_from_cstr("attachment"));
  } else if (m->content_disposition.len > 0U || m->empty_content_disposition) {
    se_hdr_out(c, "content-disposition", m->content_disposition); /* an empty stored value is sent empty */
  }
  se_hdr_out(c, "cache-control",
             m->cache_control.len > 0U ? m->cache_control
                                       : femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
  se_hdr_out(c, "pragma", femu_slice_from_cstr("no-cache"));
  if (m->mpu_tag.len) {
    se_multipart_headers(c, m);
  } else if (style == SE_MEDIA_FIREBASE) {
    femu_slice_t md5 = femu_slice_from_cstr("");
    femu_sbuf_t hex;
    femu_sbuf_init(&hex, c->arena, 40U);
    (void)femu_sbuf_put_byte(&hex, '"');
    if (femu_base64_std_decode(m->md5_b64, c->arena, &md5) == FEMU_CRYPTO_OK) {
      for (size_t i = 0U; i < md5.len; i++) {
        char two[3];
        (void)snprintf(two, sizeof(two), "%02x", (unsigned)md5.ptr[i]);
        (void)femu_sbuf_put(&hex, two, 2U);
      }
    }
    (void)femu_sbuf_put_byte(&hex, '"');
    femu_slice_t etag;
    if (femu_sbuf_finish_arena(&hex, &etag)) se_hdr_out(c, "etag", etag);
  } else {
    char etag[40];
    (void)femu_storage_production_etag(m->generation, m->metageneration, etag, sizeof(etag));
    se_hdr_out(c, "etag", femu_svc_arena_dup(c->arena, femu_slice_from_cstr(etag)));
  }
  femu_i128_t created = femu_i128_zero();
  char date[32];
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  femu_storage_http_date((int64_t)(femu_i128_to_native(created) / (__int128)1000000000), date);
  se_hdr_out(c, "last-modified", femu_svc_arena_dup(c->arena, femu_slice_from_cstr(date)));
  se_hdr_out(c, "x-goog-metageneration", se_fmt(c, "%" PRIu64, m->metageneration));
  se_hdr_out(c, "x-goog-stored-content-encoding",
             m->content_encoding.len > 0U ? m->content_encoding : femu_slice_from_cstr("identity"));
  se_hdr_out(c, "x-goog-stored-content-length", se_fmt(c, "%" PRIu64, m->size));
  if (!m->mpu_tag.len)
    se_hdr_out(c, "x-goog-hash",
               se_fmt(c, "crc32c=%.*s%smd5=%.*s", (int)m->crc32c_b64.len, (const char *)m->crc32c_b64.ptr,
                      style == SE_MEDIA_FIREBASE ? ", " : ",", (int)m->md5_b64.len, (const char *)m->md5_b64.ptr));
  if (style == SE_MEDIA_GCS) {
    se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
    return;
  }
  if (m->download_tokens.len > 0U) se_hdr_out(c, "x-goog-meta-firebasestoragedownloadtokens", m->download_tokens);
  for (size_t i = 0U; i < m->custom_count; i++) {
    const char *name = (const char *)se_fmt(c, "x-goog-meta-%.*s", (int)m->custom[i].key.len,
                                            (const char *)m->custom[i].key.ptr).ptr;
    if (name != NULL && se_header_safe(m->custom[i].key) && se_header_safe(m->custom[i].val)) {
      se_hdr_out(c, name, m->custom[i].val);
    }
  }
}

/* Production's Firebase-dialect 416 (`firebase_range_not_satisfiable`): an XML error naming the range asked for,
 * with the object's own headers. */
static bool se_firebase_range_not_satisfiable(se_ctx_t *c, const se_obj_meta_t *m, femu_slice_t range_hdr) {
  *c->hdr_cnt = 0U;
  se_hdr_out(c, "accept-ranges", femu_slice_from_cstr("bytes"));
  se_hdr_out(c, "x-goog-generation", se_fmt(c, "%" PRIu64, m->generation));
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m));
  se_production_media_headers(c, m, SE_MEDIA_FIREBASE);
  femu_sbuf_t b;
  femu_slice_t asked = trim_ascii_ws(range_hdr), out;
  femu_sbuf_init(&b, c->arena, 200U + asked.len * 5U);
  (void)femu_sbuf_puts(&b,
                       "<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidRange</Code><Message>The requested "
                       "range cannot be satisfied.</Message><Details>");
  for (size_t i = 0U; i < asked.len; i++) {
    uint8_t ch = asked.ptr[i];
    if (ch == '&') (void)femu_sbuf_puts(&b, "&amp;");
    else if (ch == '<') (void)femu_sbuf_puts(&b, "&lt;");
    else if (ch == '>') (void)femu_sbuf_puts(&b, "&gt;");
    else (void)femu_sbuf_put_byte(&b, ch);
  }
  (void)femu_sbuf_puts(&b, "</Details></Error>");
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, 416U, "application/xml; charset=UTF-8", out);
}

static bool se_send_media_as(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style);

static bool se_send_media(se_ctx_t *c, const se_obj_meta_t *m) {
  return se_send_media_as(c, m, SE_MEDIA_EMULATOR);
}

static bool se_send_media_as(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style) {
  femu_slice_t bytes = {0};
  if (m->blob == NULL && !se_object_bytes(c, m, &bytes)) return se_oom(c);
  const size_t total = m->blob != NULL ? m->blob->len : bytes.len;
  femu_slice_t range_hdr = femu_slice_from_cstr("");
  uint64_t start = 0ULL, end = 0ULL;
  se_range_kind_t range = se_hdr(c, "range", &range_hdr)
                              ? se_parse_range(range_hdr, (uint64_t)total, &start, &end)
                              : SE_RANGE_NONE;
  if (range == SE_RANGE_UNSATISFIABLE && style == SE_MEDIA_GCS) {
    se_hdr_out(c, "content-range", se_fmt(c, "bytes */%zu", total));
    return se_html_text(c, 416U, femu_slice_from_cstr("Request range not satisfiable"));
  }
  if (range == SE_RANGE_UNSATISFIABLE && style == SE_MEDIA_FIREBASE) {
    return se_firebase_range_not_satisfiable(c, m, range_hdr);
  }
  femu_slice_t disposition;
  if (!femu_storage_read_disposition(c->arena, m->content_disposition.len > 0U || m->empty_content_disposition,
                                     m->content_disposition, m->name, &disposition)) return se_oom(c);

  se_hdr_out(c, "accept-ranges", femu_slice_from_cstr("bytes"));
  se_hdr_out(c, "content-disposition", disposition);
  se_hdr_out(c, "content-encoding", m->content_encoding);
  if (!m->mpu_tag.len) se_hdr_out(c, "etag", se_etag(c->arena, m));
  se_hdr_out(c, "cache-control", m->cache_control);
  se_hdr_out(c, "x-goog-generation", se_fmt(c, "%" PRIu64, m->generation));
  se_hdr_out(c, "x-goog-metadatageneration", se_fmt(c, "%" PRIu64, m->metageneration));
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m));
  if (!m->mpu_tag.len)
    se_hdr_out(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s,md5=%.*s", (int)m->crc32c_b64.len,
                                        (const char *)m->crc32c_b64.ptr, (int)m->md5_b64.len,
                                        (const char *)m->md5_b64.ptr));
  const char *ct = (const char *)se_fmt(c, "%.*s", (int)m->content_type.len, (const char *)m->content_type.ptr).ptr;
  if (ct == NULL || ct[0] == '\0' || !se_header_safe(m->content_type)) ct = "application/octet-stream";
  if (style != SE_MEDIA_EMULATOR) se_production_media_headers(c, m, style);
  else if (m->mpu_tag.len) {
    se_multipart_headers(c, m);
    for (size_t i = 0; i < m->custom_count; i++) {
      femu_slice_t key = m->custom[i].key;
      if (se_header_safe(key) && se_header_safe(m->custom[i].val)) {
        const char *header = (const char *)se_fmt(c, "x-goog-meta-%.*s", (int)key.len, key.ptr).ptr;
        if (header != NULL) se_hdr_out(c, header, m->custom[i].val);
      }
    }
  }
  if (m->content_type.len == 0U) {
    /* The wire formatter omits an empty primary Content-Type. Extra headers preserve it on 200 and 206. */
    se_hdr_out(c, "Content-Type", m->content_type);
    ct = NULL;
  }
  if (range == SE_RANGE_EMPTY_SUFFIX && style == SE_MEDIA_GCS) {
    /* A nonzero suffix of an empty object: an empty 206 with the checksum of no bytes alone. */
    se_hdr_out(c, "content-range", femu_slice_from_cstr("bytes 0-0/0"));
    se_drop_header(c, "x-goog-hash");
    se_hdr_out(c, "x-goog-hash", femu_slice_from_cstr("crc32c=AAAAAA=="));
    return se_reply(c, 206U, ct, femu_slice_from_bytes(NULL, 0U));
  }
  if (range == SE_RANGE_OK) {
    /* The JSON API's partial answers carry no checksum of the whole object; the Firebase dialect keeps it. */
    if (style == SE_MEDIA_GCS) se_drop_header(c, "x-goog-hash");
    se_hdr_out(c, "content-range", se_fmt(c, "bytes %" PRIu64 "-%" PRIu64 "/%zu", start, end, total));
    size_t length = (size_t)(end - start + 1ULL);
    if (m->blob != NULL) {
      if (!se_blob_read(m->blob, (size_t)start, length, c->arena, &bytes)) return se_oom(c);
    } else {
      bytes = femu_slice_from_bytes(bytes.ptr + start, length);
    }
    return se_reply(c, 206U, ct, bytes);
  }
  if (m->blob != NULL && !se_blob_read(m->blob, 0U, total, c->arena, &bytes)) return se_oom(c);
  return se_reply(c, 200U, ct, bytes);
}

/* --- Listing --- */

typedef struct {
  femu_slice_t *entries; /* Folded: an object name, or a prefix ending in the delimiter */
  bool *is_prefix;
  size_t count;
} se_listing_t;

static bool se_collect_listing(se_ctx_t *c,
                               femu_slice_t bucket,
                               femu_slice_t prefix,
                               femu_slice_t delimiter,
                               bool hide_empty_segments,
                               se_listing_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
  femu_slice_t hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
  if (lo.len == 0U || hi.len == 0U) return false;
  st_list_scan_t scan;
  memset(&scan, 0, sizeof(scan));
  scan.arena = c->arena;
  scan.key_prefix = lo;
  scan.prefix = prefix;
  /* Firebase checks the folded entry. A hidden item can still contribute a visible prefix. */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 0U, st_list_scan_cb, &scan);
  if (scan.oom) return false;
  if (scan.count == 0U) return true;
  out->entries = (femu_slice_t *)femu_arena_alloc(c->arena, scan.count * sizeof(femu_slice_t));
  out->is_prefix = (bool *)femu_arena_alloc(c->arena, scan.count * sizeof(bool));
  if (out->entries == NULL || out->is_prefix == NULL) return false;
  for (size_t i = 0U; i < scan.count; i++) {
    femu_slice_t name = scan.names[i];
    femu_slice_t entry = name;
    bool folded = false;
    if (delimiter.len > 0U && name.len >= prefix.len + delimiter.len) {
      for (size_t p = prefix.len; p + delimiter.len <= name.len; p++) {
        if (memcmp(name.ptr + p, delimiter.ptr, delimiter.len) == 0) {
          entry = femu_slice_from_bytes(name.ptr, p + delimiter.len);
          folded = true;
          break;
        }
      }
    }
    if (hide_empty_segments) {
      bool slash = entry.len > 0U && entry.ptr[entry.len - 1U] == '/';
      size_t length = femu_storage_entry_length(entry.len, folded, slash);
      if (length == 0U || se_has_empty_path_segment(femu_slice_from_bytes(entry.ptr, length))) continue;
    }
    if (out->count > 0U && femu_slice_eq(out->entries[out->count - 1U], entry)) continue;
    out->entries[out->count] = entry;
    out->is_prefix[out->count] = folded;
    out->count++;
  }
  return true;
}

typedef struct {
  const femu_slice_t *names;
  const femu_slice_t *values;
  size_t count;
} se_list_query_t;

static bool se_list_query(const se_ctx_t *c, se_list_query_t *out) {
  /* Reuse the request parameters unless they may be truncated or a malformed escape may need the form fallback. */
  femu_slice_t raw = c->req->query_raw;
  if (c->qp->count < sizeof(c->qp->keys) / sizeof(c->qp->keys[0]) &&
      (raw.len == 0U || memchr(raw.ptr, '+', raw.len) == NULL)) {
    *out = (se_list_query_t){c->qp->keys, c->qp->vals, c->qp->count};
    return true;
  }
  femu_st_query_t all;
  if (!femu_storage_query_occurrences(raw, c->arena, &all)) return false;
  *out = (se_list_query_t){all.names, all.values, all.count};
  return true;
}

static bool se_list_param(const se_list_query_t *q, const char *name, femu_slice_t *value) {
  size_t at = femu_storage_list_last(q->names, q->count, femu_slice_from_cstr(name));
  if (at == q->count) return false;
  *value = q->values[at];
  return true;
}

static uint64_t se_page_size(const se_list_query_t *q) {
  femu_slice_t raw;
  uint64_t max = 0U;
  bool parsed = se_list_param(q, "maxResults", &raw) && se_parse_usize(raw, &max);
  return femu_storage_page_limit(parsed, max);
}

static void se_put_json_string_list(femu_sbuf_t *b, const se_listing_t *l, size_t from, size_t to, bool prefixes) {
  size_t emitted = 0U;
  for (size_t i = from; i < to; i++) {
    if (l->is_prefix[i] != prefixes) continue;
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_put_json_str(b, l->entries[i]);
    emitted++;
  }
}

/* Rust accepts both Base64 alphabets, ignores any suffix from the first '=' and requires UTF-8. */
static femu_crypto_err_t se_fb_decode_token(se_ctx_t *c, femu_slice_t token, femu_slice_t *after) {
  uint8_t *out = (uint8_t *)femu_arena_alloc(c->arena, token.len);
  if (out == NULL) return FEMU_CRYPTO_ERR_OOM;
  size_t n = 0U;
  uint32_t acc = 0U;
  unsigned bits = 0U;
  for (size_t i = 0U; i < token.len; i++) {
    uint8_t ch = token.ptr[i], v;
    if (ch >= 'A' && ch <= 'Z') v = (uint8_t)(ch - 'A');
    else if (ch >= 'a' && ch <= 'z') v = (uint8_t)(ch - 'a' + 26);
    else if (ch >= '0' && ch <= '9') v = (uint8_t)(ch - '0' + 52);
    else if (ch == '+' || ch == '-') v = 62U;
    else if (ch == '/' || ch == '_') v = 63U;
    else if (ch == '=') break;
    else return FEMU_CRYPTO_ERR_INVALID_BASE64;
    acc = (acc << 6) | v;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      out[n++] = (uint8_t)((acc >> bits) & 0xFFU);
    }
  }
  if (!femu_utf8_validate(out, n)) return FEMU_CRYPTO_ERR_INVALID_INPUT;
  *after = femu_slice_from_bytes(out, n);
  return FEMU_CRYPTO_OK;
}

static bool se_fb_list(se_ctx_t *c, femu_slice_t bucket) {
  se_list_query_t query;
  if (!se_list_query(c, &query)) return se_oom(c);
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token;
  (void)se_list_param(&query, "prefix", &prefix);
  (void)se_list_param(&query, "delimiter", &delimiter);
  if (prefix.len > 0U && prefix.ptr[prefix.len - 1U] != '/') {
    return se_fb_err(c, 400U,
                     femu_slice_from_cstr(
                         "The prefix parameter is required to be empty or ends with a single / character."));
  }
  if (prefix.len > 0U) {
    femu_slice_t inner = femu_slice_from_bytes(prefix.ptr, prefix.len - 1U);
    if (inner.len == 0U || se_has_empty_path_segment(inner)) return se_fb_empty_path_segment(c);
  }
  femu_slice_t rule_path = prefix.len > 0U ? femu_slice_from_bytes(prefix.ptr, prefix.len - 1U) : prefix;
  /* Strict refuses a page size it cannot read and a page token that is no Base64 of a name instead of listing
   * from the first page (reference `fb_list`), and production's `maxResults=0` after the rules. */
  femu_slice_t raw_max;
  uint64_t parsed_max = 0ULL;
  bool has_max = se_list_param(&query, "maxResults", &raw_max);
  bool max_ok = has_max && se_parse_usize(raw_max, &parsed_max);
  static const char k_positive[] = "Expect maxResults to be a positive number.";
  if (c->strict && has_max && !max_ok) return se_prod_err(c, 400U, k_positive);
  uint64_t max = femu_storage_page_limit(max_ok, parsed_max);
  bool has_token = se_list_param(&query, "pageToken", &token) && token.len > 0U;
  femu_slice_t after = femu_slice_from_cstr("");
  if (has_token && (c->strict || max != 0U)) {
    femu_crypto_err_t err = se_fb_decode_token(c, token, &after);
    if (err == FEMU_CRYPTO_ERR_OOM) return se_oom(c);
    if (c->strict && err != FEMU_CRYPTO_OK) return se_prod_err(c, 400U, "Invalid pageToken.");
  }
  if (!se_authorize(c, FEMU_CEL_METHOD_LIST, bucket, rule_path, NULL, NULL, delimiter)) return true;
  if (c->strict && max_ok && parsed_max == 0ULL) return se_prod_err(c, 400U, k_positive);

  se_listing_t l;
  if (!se_collect_listing(c, bucket, prefix, delimiter, true, &l)) return se_oom(c);
  size_t from = 0U;
  if (max == 0U) {
    /* Empty pages use a raw, inclusive object name and expose every folded prefix. */
    from = femu_storage_empty_start(l.entries, l.is_prefix, l.count, has_token ? token : femu_slice_from_cstr(""));
  } else if (after.len > 0U) {
    while (from < l.count && femu_slice_cmp(l.entries[from], after) <= 0) from++;
  }
  size_t to = (uint64_t)(l.count - from) > max ? from + (size_t)max : l.count;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"prefixes\":[");
  se_put_json_string_list(&b, &l, max == 0U ? 0U : from, max == 0U ? l.count : to, true);
  (void)femu_sbuf_puts(&b, "],\"items\":[");
  size_t emitted = 0U;
  for (size_t i = from; i < to; i++) {
    if (l.is_prefix[i]) continue;
    if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
    (void)femu_sbuf_puts(&b, "{\"name\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[i]);
    (void)femu_sbuf_puts(&b, ",\"bucket\":");
    (void)femu_sbuf_put_json_str(&b, bucket);
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, ']');
  if (max == 0ULL && from < l.count) {
    /* An empty page names the entry the next page starts at. */
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[from]);
  } else if (to < l.count && to > from) {
    femu_slice_t next;
    if (femu_base64_std_encode(l.entries[to - 1U], c->arena, &next) != FEMU_CRYPTO_OK) {
      femu_sbuf_free(&b);
      return se_oom(c);
    }
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, next);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- Listing under strict (reference `gcs_list`, `strict_list_options`, `list_matching_production`, `glob_page`,
 * `list_versions_page`) --- */

/* One name the strict listing found: a live object, or a noncurrent generation of a versions listing. */
typedef struct {
  femu_slice_t name;
  uint64_t generation; /* Versions listing: the generation; 0 for a live object until it is loaded */
  bool noncurrent;
} se_found_t;

typedef struct {
  se_found_t *items;
  size_t count, cap;
} se_found_list_t;

static bool se_found_push(femu_arena_t *arena, se_found_list_t *l, se_found_t f) {
  if (l->count == l->cap) {
    size_t ncap = l->cap == 0U ? 32U : l->cap * 2U;
    se_found_t *n = (se_found_t *)femu_arena_alloc(arena, ncap * sizeof(se_found_t));
    if (n == NULL) return false;
    if (l->count > 0U) memcpy(n, l->items, l->count * sizeof(se_found_t));
    l->items = n;
    l->cap = ncap;
  }
  l->items[l->count++] = f;
  return true;
}

/* The filters of a strict listing: the prefix, the offsets (`startOffset` inclusive, `endOffset` exclusive) and the
 * glob, all on object names. */
typedef struct {
  femu_slice_t prefix;
  bool has_start, has_end;
  femu_slice_t start, end;
  femu_st_glob_t *glob;
} se_list_filter_t;

static bool se_list_filter_accepts(se_list_filter_t *f, femu_slice_t name) {
  if (name.len < f->prefix.len || memcmp(name.ptr, f->prefix.ptr, f->prefix.len) != 0) return false;
  if (f->has_start && femu_slice_cmp(name, f->start) < 0) return false;
  if (f->has_end && femu_slice_cmp(name, f->end) >= 0) return false;
  return f->glob == NULL || femu_st_glob_matches(f->glob, name);
}

typedef struct {
  se_ctx_t *c;
  femu_slice_t bucket;
  se_list_filter_t *filter;
  se_found_list_t *out;
  bool versions; /* The keys are `ver/` keys */
  bool oom;
} se_found_scan_t;

static bool se_found_scan_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  se_found_scan_t *s = (se_found_scan_t *)raw;
  se_found_t f = {femu_slice_from_cstr(""), 0ULL, s->versions};
  if (s->versions) {
    if (!femu_st_version_key_split(key, s->bucket, &f.name, &f.generation)) return true;
  } else {
    size_t head = 4U + s->bucket.len + 1U; /* `obj/{bucket}/` */
    if (key.len <= head) return true;
    f.name = femu_slice_from_bytes(key.ptr + head, key.len - head);
  }
  if (!se_list_filter_accepts(s->filter, f.name)) return true;
  f.name = femu_svc_arena_dup(s->c->arena, f.name);
  if (f.name.ptr == NULL || !se_found_push(s->c->arena, s->out, f)) {
    s->oom = true;
    return false;
  }
  return true;
}

/* The names under `kind/{bucket}/` the filter accepts, in key order. */
static bool se_found_scan(se_ctx_t *c, femu_slice_t bucket, bool versions, se_list_filter_t *filter,
                          se_found_list_t *out) {
  femu_slice_t lo, hi;
  if (versions) {
    if (!femu_st_version_range(bucket, c->arena, &lo, &hi)) return false;
  } else {
    lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
    hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
    if (lo.len == 0U || hi.len == 0U) return false;
  }
  se_found_scan_t s = {c, bucket, filter, out, versions, false};
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 0U, se_found_scan_cb, &s);
  return !s.oom;
}

/* One scanned list entry: an object (a generation of one in a versions listing) or a folded prefix. */
typedef struct {
  femu_slice_t key;
  bool is_prefix;
  bool trailing_item; /* `includeTrailingDelimiter`: an object named like the prefix stands for it too */
  uint64_t generation;
  bool noncurrent;
} se_gcs_scan_entry_t;

/* The prefix `name` folds into under `delimiter` (the first delimiter after `prefix`), or an empty slice. */
static femu_slice_t se_fold(femu_slice_t name, femu_slice_t prefix, femu_slice_t delimiter) {
  if (delimiter.len > 0U && name.len >= prefix.len + delimiter.len) {
    for (size_t p = prefix.len; p + delimiter.len <= name.len; p++) {
      if (memcmp(name.ptr + p, delimiter.ptr, delimiter.len) == 0) return femu_slice_from_bytes(name.ptr, p + delimiter.len);
    }
  }
  return femu_slice_from_bytes(NULL, 0U);
}

/* Whether `(name, generation)` comes before the cursor of a versions page token (a prefix cursor is its name at
 * generation 0). */
static bool se_before_cursor(const se_found_t *f, const femu_st_version_cursor_t *cursor) {
  int order = femu_slice_cmp(f->name, cursor->name);
  if (order != 0) return order < 0;
  return !cursor->prefix && f->generation < cursor->generation;
}

/* `includeTrailingDelimiter` and `matchGlob` (`strict_list_options`): `false` after the 400. */
static bool se_strict_list_options(se_ctx_t *c, const se_list_query_t *q, femu_slice_t delimiter,
                                   bool *trailing, femu_slice_t *glob) {
  femu_slice_t raw;
  *trailing = false;
  if (se_list_param(q, "includeTrailingDelimiter", &raw) && !se_is(raw, "false")) {
    if (!se_is(raw, "true")) {
      (void)se_gcs_err(c, 400U, femu_slice_from_cstr("unsupported JSON API list parameter: includeTrailingDelimiter"),
                       "invalid");
      return false;
    }
    if (delimiter.len == 0U) {
      (void)se_gcs_err(c, 400U,
                       femu_slice_from_cstr("delimiter field required if include_trailing_delimiter field is set to true"),
                       "required");
      return false;
    }
    *trailing = true;
  }
  *glob = femu_slice_from_bytes(NULL, 0U);
  if (se_list_param(q, "matchGlob", &raw) && raw.len > 0U) {
    char msg[160];
    if (femu_st_glob_refusal(raw, msg, sizeof(msg))) {
      (void)se_gcs_err(c, 400U, femu_slice_from_cstr(msg), "invalid");
      return false;
    }
    *glob = raw;
  }
  return true;
}

/* The JSON resource of a listed generation: the live object or a noncurrent one (with its `timeDeleted`). Absent
 * (`*found` false) when it went in the meantime. */
static bool se_listed_json(se_ctx_t *c, femu_slice_t bucket, const se_gcs_scan_entry_t *e, bool versions, bool *found,
                           femu_slice_t *json) {
  se_obj_meta_t m;
  bool ok = versions ? se_load_generation(c, bucket, e->key, e->generation, &m, found)
                     : se_load(c, bucket, e->key, &m, found);
  if (!ok) return false;
  if (!*found) return true;
  return se_gcs_json(&m, c->host, c->arena, json);
}

/* A versions listing in either profile orders entries by name then generation and uses typed cursor tokens.
 * Strict filters names by offsets and glob before folding. A trailing delimiter marker shares the first slot with its prefix. */
static bool se_gcs_list_scan(se_ctx_t *c, femu_slice_t bucket, bool versions, const se_list_query_t *q) {
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token, pattern;
  (void)se_list_param(q, "prefix", &prefix);
  (void)se_list_param(q, "delimiter", &delimiter);
  bool trailing = false;
  pattern = femu_slice_from_bytes(NULL, 0U);
  if (c->strict && !se_strict_list_options(c, q, delimiter, &trailing, &pattern)) return true;
  uint64_t max = se_page_size(q);
  /* Production's `maxResults=0`: the bare kind. */
  if (max == 0ULL && c->strict) {
    return se_reply(c, 200U, SE_CT_JSON_GOOGLE, femu_slice_from_cstr("{\n  \"kind\": \"storage#objects\"\n}\n"));
  }
  bool has_token = se_list_param(q, "pageToken", &token) && token.len > 0U;
  femu_st_version_cursor_t cursor;
  if (versions && has_token && !femu_st_version_cursor_parse(token, &cursor)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid pageToken"), "invalid");
  }
  se_list_filter_t filter;
  memset(&filter, 0, sizeof(filter));
  filter.prefix = prefix;
  filter.has_start = c->strict && se_list_param(q, "startOffset", &filter.start);
  filter.has_end = c->strict && se_list_param(q, "endOffset", &filter.end);
  femu_st_glob_t glob;
  if (pattern.len > 0U) {
    if (!femu_st_glob_compile(pattern, c->arena, &glob)) return se_oom(c);
    filter.glob = &glob;
  }
  se_found_list_t live, old;
  memset(&live, 0, sizeof(live));
  memset(&old, 0, sizeof(old));
  if (!se_found_scan(c, bucket, false, &filter, &live)) return se_oom(c);
  if (versions && !se_found_scan(c, bucket, true, &filter, &old)) return se_oom(c);
  /* Merge by name; the live generation of a name is newer than every noncurrent one of it. */
  size_t total = live.count + old.count;
  se_gcs_scan_entry_t *entries = (se_gcs_scan_entry_t *)femu_arena_alloc(c->arena, (total + 1U) * sizeof(*entries));
  if (entries == NULL) return se_oom(c);
  size_t count = 0U, li = 0U, oi = 0U;
  femu_slice_t last_prefix = femu_slice_from_bytes(NULL, 0U);
  if (versions && has_token && femu_storage_marker_resume(trailing, cursor.prefix, cursor.name.len, prefix.len) &&
      femu_utf8_step(cursor.name.ptr, cursor.name.len, prefix.len) != 0U) {
    last_prefix = se_fold(cursor.name, prefix, delimiter);
  }
  bool in_prefix = has_token && token.len >= prefix.len && memcmp(token.ptr, prefix.ptr, prefix.len) == 0;
  bool by_name;
  bool resume = femu_storage_glob_cursor(versions, has_token, filter.glob != NULL, in_prefix, &by_name);
  while (li < live.count || oi < old.count) {
    se_found_t f;
    if (oi < old.count && (li >= live.count || femu_slice_cmp(old.items[oi].name, live.items[li].name) <= 0)) {
      f = old.items[oi++];
    } else {
      f = live.items[li++];
      if (versions) {
        se_obj_meta_t m;
        bool found = false;
        if (!se_load(c, bucket, f.name, &m, &found)) return se_oom(c);
        if (!found) continue;
        f.generation = m.generation;
      }
    }
    if (versions && has_token && se_before_cursor(&f, &cursor)) continue;
    femu_slice_t folded = se_fold(f.name, prefix, delimiter);
    /* Rust prepends the current request prefix to the folded cursor suffix. All candidates already carry this prefix. */
    size_t n = femu_storage_marker_span(last_prefix.len, folded.len, prefix.len);
    bool seen = n != 0U && memcmp(last_prefix.ptr + prefix.len, folded.ptr + prefix.len, n) == 0;
    bool emit_prefix, marker;
    if (!femu_storage_marker_slot(folded.ptr != NULL, trailing, f.name.len == folded.len, seen, &emit_prefix, &marker)) continue;
    se_gcs_scan_entry_t e = {folded.ptr != NULL ? folded : f.name, emit_prefix, marker, f.generation, f.noncurrent};
    /* glob_scan starts at the original name. Only accepted entries contribute to last_prefix. */
    if (resume && femu_slice_cmp(by_name ? f.name : e.key, token) < 0) continue;
    last_prefix = folded;
    entries[count++] = e;
    if ((uint64_t)count > max) break;
  }
  size_t shown = (uint64_t)count > max ? (size_t)max : count;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#objects\"");
  if (count > shown) {
    const se_gcs_scan_entry_t *next = &entries[shown];
    femu_slice_t t = next->key;
    femu_st_version_cursor_t nc = {next->is_prefix, next->key, next->generation};
    if (versions && !femu_st_version_cursor_format(&nc, c->arena, &t)) return se_oom(c);
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, t);
  }
  size_t emitted = 0U;
  for (size_t i = 0U; i < shown; i++) {
    if (!entries[i].is_prefix) continue;
    (void)femu_sbuf_puts(&b, emitted++ == 0U ? ",\"prefixes\":[" : ",");
    (void)femu_sbuf_put_json_str(&b, entries[i].key);
  }
  if (emitted > 0U) (void)femu_sbuf_put_byte(&b, ']');
  emitted = 0U;
  for (size_t i = 0U; i < shown; i++) {
    if (entries[i].is_prefix && !entries[i].trailing_item) continue;
    bool found = false;
    femu_slice_t json;
    if (!se_listed_json(c, bucket, &entries[i], versions, &found, &json)) {
      femu_sbuf_free(&b);
      return se_oom(c);
    }
    if (!found) continue;
    (void)femu_sbuf_puts(&b, emitted++ == 0U ? ",\"items\":[" : ",");
    (void)femu_sbuf_put(&b, json.ptr, json.len);
  }
  if (emitted > 0U) (void)femu_sbuf_put_byte(&b, ']');
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

static bool se_gcs_list(se_ctx_t *c, femu_slice_t bucket) {
  se_list_query_t query;
  if (!se_list_query(c, &query)) return se_oom(c);
  femu_slice_t raw;
  bool versions = se_list_param(&query, "versions", &raw) && se_is(raw, "true");
  if (c->strict || versions) return se_gcs_list_scan(c, bucket, versions, &query);
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token;
  (void)se_list_param(&query, "prefix", &prefix);
  (void)se_list_param(&query, "delimiter", &delimiter);
  se_listing_t l;
  if (!se_collect_listing(c, bucket, prefix, delimiter, false, &l)) return se_oom(c);
  uint64_t max = se_page_size(&query);
  bool zero_page = max == 0U;
  size_t from = 0U;
  if (se_list_param(&query, "pageToken", &token) && token.len > 0U) {
    while (from < l.count && femu_slice_cmp(l.entries[from], token) < 0) from++;
    /* A zero-size page accepts an object cursor. A positive page also accepts a folded prefix. */
    if (from == l.count || !femu_slice_eq(l.entries[from], token) || (zero_page && l.is_prefix[from])) from = 0U;
  }
  size_t to = (uint64_t)(l.count - from) > max ? from + (size_t)max : l.count;
  size_t next = to;
  if (zero_page && l.is_prefix != NULL) next = femu_storage_first_unfolded_index(l.is_prefix, l.count, next);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#objects\"");
  if (next < l.count) {
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[next]);
  }
  /* A zero-size page includes common prefixes from the entire listing. */
  size_t prefix_from = zero_page ? 0U : from;
  size_t prefix_to = zero_page ? l.count : to;
  size_t prefix_count = 0U;
  for (size_t i = prefix_from; i < prefix_to; i++) prefix_count += l.is_prefix[i] ? 1U : 0U;
  if (prefix_count > 0U) {
    (void)femu_sbuf_puts(&b, ",\"prefixes\":[");
    se_put_json_string_list(&b, &l, prefix_from, prefix_to, true);
    (void)femu_sbuf_put_byte(&b, ']');
  }
  if (to - from > prefix_count) {
    (void)femu_sbuf_puts(&b, ",\"items\":[");
    size_t emitted = 0U;
    for (size_t i = from; i < to; i++) {
      if (l.is_prefix[i]) continue;
      se_obj_meta_t m;
      bool found = false;
      femu_slice_t json;
      if (!se_load(c, bucket, l.entries[i], &m, &found)) {
        femu_sbuf_free(&b);
        return se_oom(c);
      }
      if (!found) continue;
      if (!se_gcs_json(&m, c->host, c->arena, &json)) {
        femu_sbuf_free(&b);
        return se_oom(c);
      }
      if (emitted++ > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put(&b, json.ptr, json.len);
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- Firebase Dialect: Objects --- */

static bool se_reply_firebase_object(se_ctx_t *c, const se_obj_meta_t *m, bool with_headers) {
  femu_slice_t json;
  if (!se_firebase_json(m, c->arena, &json)) return se_oom(c);
  if (with_headers) se_object_headers(c, m);
  return se_reply_json(c, 200U, json);
}

static bool se_reply_gcs_object(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_slice_t json;
  if (!se_gcs_json(m, c->host, c->arena, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}

static bool se_mint_token(se_ctx_t *c, se_obj_meta_t *m) {
  femu_slice_t tok;
  if (!femu_services_mint_uuid_v4(c->arena, &tok)) return false;
  if (m->download_tokens.len == 0U) {
    m->download_tokens = tok;
    return true;
  }
  if (se_csv_count(m->download_tokens) >= SE_MAX_DOWNLOAD_TOKENS) return true;
  if (c->strict) {
    /* Production lists the newest token first (reference `add_download_token` with `production_order`). */
    m->download_tokens = se_fmt(c, "%.*s,%.*s", (int)tok.len, (const char *)tok.ptr, (int)m->download_tokens.len,
                                (const char *)m->download_tokens.ptr);
    return m->download_tokens.len > 0U;
  }
  m->download_tokens = se_fmt(c, "%.*s,%.*s", (int)m->download_tokens.len, (const char *)m->download_tokens.ptr,
                              (int)tok.len, (const char *)tok.ptr);
  return m->download_tokens.len > 0U;
}

static bool se_fb_get(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  if (se_is_unreadable_name(name)) return se_fb_object_not_found(c);
  if (se_has_empty_path_segment(name)) return se_fb_empty_path_segment(c);
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  femu_slice_t token = femu_slice_from_cstr("");
  bool by_token = found && se_q(c, "token", &token) && se_csv_contains(m.download_tokens, token, true);
  if (!by_token &&
      !se_authorize(c, FEMU_CEL_METHOD_GET, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  if (!found) return se_fb_object_not_found(c);
  femu_slice_t alt;
  if (se_q(c, "alt", &alt) && se_is(alt, "media")) {
    return se_send_media_as(c, &m, c->strict ? SE_MEDIA_FIREBASE : SE_MEDIA_EMULATOR);
  }
  if (m.download_tokens.len == 0U) {
    /* Minting a token on the first metadata read publishes the same update as an explicit change. */
    if (!femu_storage_next_metageneration(m.metageneration, &m.metageneration)) return se_oom(c);
    m.updated = se_now_rfc3339(c);
    if (m.updated.ptr == NULL || !se_mint_token(c, &m)) return se_oom(c);
    if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  }
  return se_reply_firebase_object(c, &m, false);
}

static bool se_fb_patch(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  const femu_json_val_t *doc = NULL;
  if (!se_parse_metadata_json(c, c->req->body, false, &doc)) return se_prod_err(c, 400U, "Parser Error");
  se_obj_meta_t existing, patched;
  bool found = false;
  if (!se_load(c, bucket, name, &existing, &found)) return se_oom(c);
  if (!found) return se_fb_denied(c, FEMU_CEL_METHOD_UPDATE);
  patched = existing;
  // tmt:ignore[comparison-boundary] defensive copy: se_apply_patch reallocates the map before any write, and a stored map never holds the token key it removes in place
  if (existing.custom_count > 0U) {
    patched.custom = NULL;
    patched.custom_count = 0U;
    if (!se_custom_reserve(c->arena, &patched, existing.custom_count)) return se_oom(c);
    memcpy(patched.custom, existing.custom, existing.custom_count * sizeof(se_kv_t));
    patched.custom_count = existing.custom_count;
  }
  const char *refusal = se_apply_patch(c, &patched, doc, SE_PATCH_MERGE);
  if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
  patched.metageneration = existing.metageneration + 1ULL;
  patched.updated = se_now_rfc3339(c);
  if (!se_authorize(c, FEMU_CEL_METHOD_UPDATE, bucket, name, &existing, &patched, femu_slice_from_cstr(""))) {
    return true;
  }
  if (!se_put(c, &patched, SE_EV_METADATA, NULL)) return true;
  return se_reply_firebase_object(c, &patched, true);
}

static bool se_fb_delete(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!se_authorize(c, FEMU_CEL_METHOD_DELETE, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  if (!found) return se_fb_object_not_found(c);
  if (!se_remove_live(c, &m, true)) return true;
  /* Production frames the 204 with `Content-Length: 0` (recorded STORAGE-STRICTNESS-OBS ss-48adbd8e, F2; reference
   * storage.rs:10266); the official emulator sends none. */
  if (c->strict) se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

typedef enum { SE_COMMIT_OK, SE_COMMIT_DENIED, SE_COMMIT_FAILED } se_commit_t;

/* Publishes an uploaded object through the Firebase dialect: mints the download token, asks the
 * rules with the incoming object as `request.resource`, then stores it. */
static se_commit_t se_fb_commit(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes,
                                femu_storage_upload_t *u) {
  if ((uint64_t)(u == NULL ? bytes.len : u->received) > femu_storage_object_limit(&c->svc->profile)) {
    (void)se_fb_err(c, 413U, femu_slice_from_cstr("object too large"));
    return SE_COMMIT_FAILED;
  }
  if (!(u == NULL ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u)) ||
      (m->download_tokens.len == 0U && !se_mint_token(c, m))) {
    if (*c->status != 503U) (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  se_obj_meta_t existing;
  bool found = false;
  if (!se_load(c, m->bucket, m->name, &existing, &found)) {
    (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  if (!se_authorize(c, FEMU_CEL_METHOD_CREATE, m->bucket, m->name, found ? &existing : NULL, m,
                    femu_slice_from_cstr(""))) {
    if (*c->status == 403U) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return *c->status == 403U ? SE_COMMIT_DENIED : SE_COMMIT_FAILED;
  }
  if (femu_storage_event_default_disposition(m->empty_content_disposition, m->content_disposition.len)) {
    m->content_disposition = femu_storage_default_disposition(c->arena, m->name);
    if (m->content_disposition.len == 0U) {
      (void)se_oom(c);
      return SE_COMMIT_FAILED;
    }
  }
  if (!se_put(c, m, SE_EV_FINALIZE, found ? &existing : NULL)) return SE_COMMIT_FAILED;
  (void)se_reply_firebase_object(c, m, false);
  return SE_COMMIT_OK;
}

static bool se_fb_token_command(se_ctx_t *c, femu_slice_t bucket, bool has_name, femu_slice_t name) {
  femu_slice_t create = femu_slice_from_cstr(""), remove = femu_slice_from_cstr("");
  bool creating = se_q(c, "create_token", &create);
  (void)se_q(c, "delete_token", &remove);
  if (!has_name) return se_plain_status(c, 400U);
  if (!c->owner) return se_fb_err(c, 403U, femu_slice_from_cstr("Missing admin credentials."));
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_plain_status(c, 404U);
  if (creating) {
    if (!se_is(create, "true")) return se_plain_status(c, 400U);
    if (c->strict && se_csv_count(m.download_tokens) >= SE_MAX_DOWNLOAD_TOKENS) {
      return se_fb_err(c, 400U, femu_slice_from_cstr("custom metadata too large"));
    }
    m.metageneration++;
    if (!se_mint_token(c, &m)) return se_oom(c);
  } else {
    femu_sbuf_t kept;
    femu_sbuf_init(&kept, c->arena, m.download_tokens.len + 1U);
    size_t p = 0U, kept_count = 0U;
    while (p <= m.download_tokens.len && m.download_tokens.len > 0U) {
      size_t st = p;
      while (p < m.download_tokens.len && m.download_tokens.ptr[p] != ',') p++;
      femu_slice_t tok = femu_slice_from_bytes(m.download_tokens.ptr + st, p - st);
      p++;
      if (femu_slice_eq(tok, remove)) continue;
      if (kept_count++ > 0U) (void)femu_sbuf_put_byte(&kept, ',');
      (void)femu_sbuf_put(&kept, tok.ptr, tok.len);
    }
    if (!femu_sbuf_finish_arena(&kept, &m.download_tokens)) return se_oom(c);
    m.metageneration++;
    if (kept_count == 0U) {
      /* An object served through Firebase always keeps one token. */
      m.metageneration++;
      if (!se_mint_token(c, &m)) return se_oom(c);
    }
  }
  if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  return se_reply_firebase_object(c, &m, true);
}

/* --- Resumable Sessions --- */

static bool se_slot_set_text(char *dst, size_t cap, size_t *out_len, femu_slice_t src) {
  if (src.len >= cap) return false;
  memcpy(dst, src.ptr, src.len);
  dst[src.len] = '\0';
  *out_len = src.len;
  return true;
}

/* Checksums declared for a whole object (reference `declared_hashes`). */
typedef struct {
  bool has_md5, has_crc;
  uint8_t md5[16];
  uint8_t crc[4];
} se_hashes_t;

static femu_slice_t se_debug_quote(se_ctx_t *c, femu_slice_t s);
static bool se_session_metadata_ok(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, femu_slice_t fallback);
static bool se_session_declared(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, se_hashes_t *out);
static void se_session_expect(femu_storage_upload_t *u, const se_hashes_t *h);
static bool se_session_hashes_hold(se_ctx_t *c, femu_storage_upload_t *u, bool gcs);
static size_t se_multipart_part_count(femu_slice_t body, femu_slice_t boundary);

/* Opens a session holding the target, the metadata document and the starter's credentials. */
static femu_storage_upload_t *se_open_session(se_ctx_t *c,
                                              bool gcs,
                                              femu_slice_t bucket,
                                              femu_slice_t name,
                                              femu_slice_t content_type,
                                              femu_slice_t meta_json) {
  femu_services_t *svc = c->svc;
  if (meta_json.len > (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES ||
      meta_json.len > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
    return NULL;
  }
  femu_storage_upload_t *u = alloc_upload_slot(svc, gcs);
  if (u == NULL) return NULL;
  /* The session records the app App Check admitted its start for (none when privileged or not enforced). */
  if (c->ac.bound && !c->ac.privileged) {
    u->ac_bound = true;
    memcpy(u->ac_app_id, c->ac.app_id, sizeof(u->ac_app_id));
    memcpy(u->ac_epoch, c->ac.epoch, sizeof(u->ac_epoch));
  }
  femu_slice_t auth = femu_slice_from_cstr("");
  bool has_auth = se_hdr(c, "authorization", &auth);
  bool ok = se_slot_set_text(u->bucket, sizeof(u->bucket), &u->bucket_len, bucket) &&
            se_slot_set_text(u->obj_name, sizeof(u->obj_name), &u->obj_name_len, name) &&
            se_slot_set_text(u->content_type, sizeof(u->content_type), &u->content_type_len, content_type);
  if (ok && meta_json.len > 0U) {
    u->meta_json = (char *)malloc(meta_json.len);
    ok = u->meta_json != NULL;
    if (ok) {
      memcpy(u->meta_json, meta_json.ptr, meta_json.len);
      u->meta_json_len = meta_json.len;
      svc->retained_upload_bytes += meta_json.len;
    }
  }
  if (ok && has_auth && auth.len <= 8300U) {
    u->starter_auth_hdr = (char *)malloc(auth.len + 1U);
    ok = u->starter_auth_hdr != NULL;
    if (ok) {
      memcpy(u->starter_auth_hdr, auth.ptr, auth.len);
      u->starter_auth_hdr[auth.len] = '\0';
      u->starter_auth_hdr_len = auth.len;
    }
  }
  u->starter_admin_bypass = c->owner;
  if (!ok) {
    storage_free_upload_slot(svc, u);
    return NULL;
  }
  return u;
}

/* Rebuilds the object a session describes from its stored metadata document. */
static bool se_session_meta(se_ctx_t *c, const femu_storage_upload_t *u, se_obj_meta_t *m) {
  femu_slice_t bucket = femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len));
  femu_slice_t name =
      femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len));
  femu_slice_t ct =
      femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->content_type, u->content_type_len));
  if (bucket.ptr == NULL || name.ptr == NULL || ct.ptr == NULL) return false;
  se_new_meta(m, bucket, name);
  const femu_json_val_t *doc = NULL;
  if (u->meta_json_len > 0U &&
      (!se_parse_body_json(c, femu_slice_from_bytes((const uint8_t *)u->meta_json, u->meta_json_len), &doc) ||
       se_apply_patch(c, m, doc, SE_PATCH_UPLOAD) != NULL)) {
    return false;
  }
  if (ct.len > 0U) m->content_type = ct;
  return true;
}

static void se_close_session(se_ctx_t *c, femu_storage_upload_t *u, femu_st_upload_state_t state) {
  storage_release_upload_buf(c->svc, u);
  u->state = state;
}

static void se_session_digest_append(femu_storage_upload_t *u, size_t previous, femu_slice_t chunk) {
  if (previous == 0U) st_md5_init(u->run_md5);
  u->run_crc32c = femu_crc32c_update(u->run_crc32c, chunk.ptr, chunk.len);
  size_t tail = previous % 64U;
  size_t offset = 0U;
  if (tail != 0U) {
    size_t fill = (size_t)femu_storage_replay_prefix(64U, (uint64_t)tail, (uint64_t)chunk.len);
    memcpy(u->run_md5_tail + tail, chunk.ptr, fill);
    if (fill != 64U - tail) return;
    st_md5_block(u->run_md5, u->run_md5_tail);
    offset = fill;
  }
  while (chunk.len - offset >= 64U) {
    st_md5_block(u->run_md5, chunk.ptr + offset);
    offset += 64U;
  }
  if (offset < chunk.len) memcpy(u->run_md5_tail, chunk.ptr + offset, chunk.len - offset);
}

static upload_append_result_t se_session_append(se_ctx_t *c, femu_storage_upload_t *u, femu_slice_t chunk,
                                                se_session_mark_t *mark) {
  if (chunk.len == 0U) return UPLOAD_APPENDED;
  femu_services_t *svc = c->svc;
  size_t previous = u->received;
  uint64_t next;
  if (FemuStorageAuthSpec_st_resumable_chunk_step((uint64_t)previous, (uint64_t)previous, (uint64_t)chunk.len,
                                                 femu_storage_object_limit(&svc->profile), &next) != 0U) {
    return UPLOAD_TOO_LARGE;
  }
  uint64_t threshold = svc->profile.storage_spill_object_bytes;
  if (u->spill == NULL && (threshold == 0U || next < threshold)) {
    return upload_append_bytes(svc, u, chunk, femu_storage_object_limit(&svc->profile));
  }
  uint64_t additional = u->spill != NULL ? (uint64_t)chunk.len : next;
  if (!femu_storage_spill_budget_admits(svc->retained_upload_spill_bytes, additional)) return UPLOAD_BUDGET_EXHAUSTED;
  if (u->spill != NULL) {
    if (!se_blob_append(u->spill, chunk)) return UPLOAD_SPILL_FAILED;
  } else {
    se_blob_t *blob = se_blob_open();
    if (blob == NULL) return UPLOAD_SPILL_FAILED;
    if (!se_blob_append(blob, femu_slice_from_bytes(u->buf, previous)) || !se_blob_append(blob, chunk)) {
      se_blob_release(&blob->attachment);
      return UPLOAD_SPILL_FAILED;
    }
    u->spill = blob;
    u->run_crc32c = 0U;
    if (previous > 0U) se_session_digest_append(u, 0U, femu_slice_from_bytes(u->buf, previous));
    else st_md5_init(u->run_md5);
    /* A quota rollback keeps the file and the checkpoint needs its streaming digests. */
    *mark = se_session_mark(u);
    svc->retained_upload_bytes -= u->cap;
    free(u->buf);
    u->buf = NULL;
    u->cap = 0U;
  }
  svc->retained_upload_spill_bytes += additional;
  u->received = (size_t)next;
  se_session_digest_append(u, previous, chunk);
  return UPLOAD_APPENDED;
}

static bool se_append_refusal(se_ctx_t *c, femu_storage_upload_t *u, upload_append_result_t result) {
  if (result == UPLOAD_ALLOCATION_FAILED) return se_oom(c);
  if (result == UPLOAD_SPILL_FAILED) return se_spill_refusal(c);
  if (result == UPLOAD_BUDGET_EXHAUSTED) {
    femu_slice_t message = femu_slice_from_cstr("resumable upload byte budget exhausted");
    return c->fb_dialect ? se_fb_err(c, 429U, message) : se_gcs_err(c, 429U, message, "rateLimitExceeded");
  }
  /* Actual object-size overflow is terminal. The cancelled query retains the ID, not its bytes. */
  se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
  u->received = 0U;
  femu_slice_t message = femu_slice_from_cstr("object too large");
  return c->fb_dialect ? se_fb_err(c, 413U, message) : se_gcs_err(c, 413U, message, "uploadTooLarge");
}

static const char *se_fb_session_status(const femu_storage_upload_t *u) {
  if (u->state == FEMU_ST_UPLOAD_ACTIVE) return "active";
  return u->state == FEMU_ST_UPLOAD_CANCELLED ? "cancelled" : "final";
}

/* The 499 of a cancelled JSON API session, answered for the origin that started it (reference `gcs_upload`,
 * `gcs_resumable_put`: `upload_origin`; `storage_server::serve` keeps it though the request names none). */
static bool se_session_cancelled(se_ctx_t *c, const femu_storage_upload_t *u) {
  if (c->strict && u->origin_len > 0U) {
    c->session_origin = femu_slice_from_bytes((const uint8_t *)u->origin, u->origin_len);
  }
  return se_client_closed_request(c);
}

static bool se_has_command(femu_slice_t commands, const char *want) {
  size_t p = 0U;
  while (p <= commands.len) {
    size_t st = p;
    while (p < commands.len && commands.ptr[p] != ',') p++;
    if (ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(commands.ptr + st, p - st)), want)) return true;
    p++;
  }
  return false;
}

static femu_slice_t se_metadata_diagnostic(se_ctx_t *c) {
  char message[FEMU_SERDE_MESSAGE_SIZE];
  femu_serde_diag_t diag;
  if (femu_serde_json_validate(c->req->body, &diag))
    return femu_slice_from_cstr("metadata JSON: the body is not a JSON document");
  femu_json_render_serde(&diag, message, sizeof message);
  return se_fmt(c, "metadata JSON: %s", message);
}

static bool se_fb_resumable(se_ctx_t *c, femu_slice_t bucket, bool has_name, femu_slice_t name) {
  femu_slice_t command = femu_slice_from_cstr("");
  if (!se_hdr(c, "x-goog-upload-command", &command)) return se_plain_status(c, 400U);
  if (se_has_command(command, "start")) {
    if (!has_name) return se_plain_status(c, 400U);
    const femu_json_val_t *doc = NULL;
    if (!se_parse_metadata_json(c, c->req->body, false, &doc)) {
      return se_fb_err(c, 400U, se_metadata_diagnostic(c));
    }
    if (!se_upload_name_ok(c, bucket, name, true)) return true;
    femu_slice_t ct = femu_slice_from_cstr("");
    if (!se_session_metadata_ok(c, doc, false, ct)) return true;
    const femu_json_val_t *jct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    if (jct == NULL || jct->kind != FEMU_JSON_STRING) (void)se_fwd(c, "x-goog-upload-header-content-type", &ct);
    if (!se_header_safe(ct) || ct.len > 255U) ct = femu_slice_from_cstr("");
    se_hashes_t declared;
    if (!se_session_declared(c, doc, false, &declared)) return true;
    femu_storage_upload_t *u = se_open_session(c, false, bucket, name, ct, trim_ascii_ws(c->req->body));
    if (u == NULL) return se_fb_err(c, 429U, femu_slice_from_cstr("too many uploads in progress"));
    se_session_expect(u, &declared);
    femu_slice_t id = femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len));
    femu_sbuf_t url;
    femu_sbuf_init(&url, c->arena, 128U + c->host.len + bucket.len + name.len * 3U);
    (void)femu_sbuf_puts(&url, "http://");
    (void)femu_sbuf_put(&url, c->host.ptr, c->host.len);
    (void)femu_sbuf_puts(&url, "/v0/b/");
    (void)femu_sbuf_put(&url, bucket.ptr, bucket.len);
    (void)femu_sbuf_puts(&url, "/o?name=");
    st_sbuf_put_pct_enc(&url, name);
    (void)femu_sbuf_puts(&url, "&upload_id=");
    (void)femu_sbuf_put(&url, id.ptr, id.len);
    (void)femu_sbuf_puts(&url, "&upload_protocol=resumable");
    femu_slice_t url_sl;
    if (id.ptr == NULL || !femu_sbuf_finish_arena(&url, &url_sl)) return se_oom(c);
    if (c->strict) {
      /* Production's start (recorded, lean-v5; reference `fb_upload`): the granularity is 262144, the control URL
       * repeats the session URL and there is no `x-gupload-uploadid`. */
      se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
      se_hdr_out(c, "x-goog-upload-control-url", url_sl);
      se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
      se_hdr_out(c, "x-goog-upload-url", url_sl);
      return se_plain_text(c, 200U, "");
    }
    se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("10000"));
    se_hdr_out(c, "x-goog-upload-control-url", femu_slice_from_cstr(""));
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
    se_hdr_out(c, "x-gupload-uploadid", id);
    se_hdr_out(c, "x-goog-upload-url", url_sl);
    return se_plain_text(c, 200U, "");
  }

  /* A command names its session by `upload_id` alone (reference `fb_upload`); one that names none of this bucket is
   * not found. */
  femu_slice_t id = femu_slice_from_cstr("");
  if (!se_q(c, "upload_id", &id)) return se_plain_status(c, 400U);
  femu_storage_upload_t *u = se_find_session(c, false, id, bucket);
  if (u == NULL) return se_plain_status(c, 404U);
  if (!se_ac_may_continue(c, u)) return true;

  if (se_has_command(command, "query")) {
    if (c->strict) {
      /* Recorded (lean-v5; reference `fb_resumable_command`): an active session answers its granularity and the bytes
       * it holds, a cancelled one only its status, all with an empty body. */
      if (u->state == FEMU_ST_UPLOAD_ACTIVE) {
        se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
      }
      if (u->state != FEMU_ST_UPLOAD_CANCELLED) {
        se_hdr_out(c, "x-goog-upload-size-received", se_fmt(c, "%zu", u->received));
      }
      se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr(se_fb_session_status(u)));
      return se_plain_text(c, 200U, "");
    }
    se_hdr_out(c, "x-goog-upload-size-received", se_fmt(c, "%zu", u->received));
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr(se_fb_session_status(u)));
    return se_plain_status(c, 200U);
  }
  if (se_has_command(command, "cancel")) {
    /* A session that finished, one the rules refused included, says so (recorded, stage 3 v9; reference
     * `cancel_upload`); a cancelled one cancels again. */
    if (u->state == FEMU_ST_UPLOAD_FINAL || u->state == FEMU_ST_UPLOAD_DENIED) {
      return se_plain_text(c, 400U, "Upload has already been finalized.");
    }
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    if (c->strict) {
      se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("cancelled"));
      return se_plain_text(c, 200U, "");
    }
    return se_plain_status(c, 200U);
  }
  bool uploading = se_has_command(command, "upload");
  bool finalizing = se_has_command(command, "finalize");
  if (!uploading && !finalizing) return se_plain_status(c, 400U);
  se_session_mark_t mark = se_session_mark(u);
  if (uploading) {
    femu_slice_t raw_offset = femu_slice_from_cstr("0");
    uint64_t offset = 0ULL;
    if (se_hdr(c, "x-goog-upload-offset", &raw_offset) &&
        !femu_svc_parse_u64_strict(trim_ascii_ws(raw_offset), &offset)) {
      return se_fb_err(c, 400U, femu_slice_from_cstr("invalid X-Goog-Upload-Offset header"));
    }
    /* A chunk into a session that has ended is the bare 400, however it ended and whether or not the request also
     * finalizes, in both profiles (reference `append_upload_owned`: `UploadFinalized`; the official emulator's
     * `continueResumableUpload` throws `UploadNotActiveError` for a refused session too). */
    if (u->state != FEMU_ST_UPLOAD_ACTIVE) return se_plain_status(c, 400U);
    if (offset != (uint64_t)u->received) {
      /* Production (recorded, lean-v5) answers a chunk at the wrong offset with this text. */
      if (c->strict) {
        return se_reply(c, 400U, SE_CT_PLAIN,
                        se_fmt(c, "Client uploaded to the wrong offset (%llu instead of %zu).",
                               (unsigned long long)offset, u->received));
      }
      return se_fb_err(c, 400U, se_fmt(c, "upload offset mismatch, expected %zu", u->received));
    }
    upload_append_result_t appended = se_session_append(c, u, c->req->body, &mark);
    if (appended != UPLOAD_APPENDED) return se_append_refusal(c, u, appended);
  } else if (u->state == FEMU_ST_UPLOAD_DENIED) {
    /* A repeated finalize answers with the outcome of the first one. */
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return se_plain_status(c, 403U);
  } else if (u->state == FEMU_ST_UPLOAD_FINAL) {
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return se_plain_status(c, 200U);
  } else if (u->state != FEMU_ST_UPLOAD_ACTIVE) {
    return se_plain_status(c, 400U);
  }
  if (!finalizing) {
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("active"));
    /* Strict: production's empty text answer without the upload ID (reference `fb_resumable`). */
    if (c->strict) return se_plain_text(c, 200U, "");
    se_hdr_out(c, "x-gupload-uploadid", id);
    return se_plain_status(c, 200U);
  }
  /* The rules judge the upload as the caller who opened the session. */
  se_obj_meta_t m;
  if (!se_resolve_principal(c, u->starter_auth_hdr != NULL,
                            femu_slice_from_bytes((const uint8_t *)u->starter_auth_hdr, u->starter_auth_hdr_len))) {
    return true;
  }
  if (!se_session_meta(c, u, &m)) return se_oom(c);
  if (!se_session_hashes_hold(c, u, false)) return true;
  se_commit_t outcome = se_fb_commit(c, &m, femu_slice_from_bytes(NULL, 0U), u);
  if (outcome == SE_COMMIT_FAILED) {
    se_session_rollback(c, u, &mark);
    return true;
  }
  se_close_session(c, u, outcome == SE_COMMIT_OK ? FEMU_ST_UPLOAD_FINAL : FEMU_ST_UPLOAD_DENIED);
  if (outcome == SE_COMMIT_OK) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
  return true;
}

/* --- Firebase Dialect: Uploads --- */

static bool se_fb_post(se_ctx_t *c, femu_slice_t bucket, bool path_name, femu_slice_t name) {
  bool has_name = path_name;
  if (!has_name) has_name = se_q(c, "name", &name) && name.len > 0U;
  femu_slice_t ignored;
  if (se_q(c, "create_token", &ignored) || se_q(c, "delete_token", &ignored)) {
    return se_fb_token_command(c, bucket, has_name, name);
  }
  femu_slice_t protocol = femu_slice_from_cstr(""), command;
  (void)se_hdr(c, "x-goog-upload-protocol", &protocol);
  if (se_is(protocol, "resumable") || se_hdr(c, "x-goog-upload-command", &command)) {
    return se_fb_resumable(c, bucket, has_name, name);
  }
  if (!has_name) return se_plain_status(c, 400U);
  if (!se_upload_name_ok(c, bucket, name, true)) return true;
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  femu_slice_t bytes = c->req->body;
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  femu_slice_t declared = content_type.len == 0U ? m.content_type : content_type;
  if (se_is(protocol, "multipart")) {
    femu_slice_t boundary, meta_part, media_ct;
    if (!extract_multipart_boundary(content_type, &boundary)) {
      return se_html_text(c, 400U, se_fmt(c, "Bad content type. %.*s", (int)(content_type.len > 200U ? 200U : content_type.len),
                                          (const char *)content_type.ptr));
    }
    const femu_json_val_t *doc = NULL;
    bool typed;
    bool split = parse_multipart_two_parts(c->req->body, boundary, &meta_part, &media_ct, &bytes, &typed);
    if (split && !typed) return se_html_text(c, 400U, femu_slice_from_cstr(k_storage_missing_part_type));
    if (!split || meta_part.len == 0U || !se_parse_metadata_json(c, meta_part, false, &doc)) {
      if (c->strict) {
        /* Production (recorded, lean-v5; reference `fb_upload`): a body that is not two parts is a plain-text 400,
         * metadata that is not JSON is a JSON 400. */
        if (!split && se_multipart_part_count(c->req->body, boundary) != 2U) {
          return se_plain_text(c, 400U, "Multipart body does not contain 2 or 3 parts.");
        }
        if (split) return se_fb_err(c, 400U, femu_slice_from_cstr("Invalid metadata input."));
      }
      return se_html_text(c, 400U, femu_slice_from_cstr("Unexpected number of parts in request body"));
    }
    const char *refusal = se_apply_patch(c, &m, doc, SE_PATCH_UPLOAD);
    if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
    /* Production types the object by its data part when the metadata names no type (recorded, lean-v5). */
    const femu_json_val_t *named = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    declared = named != NULL && named->kind == FEMU_JSON_STRING ? named->u.str_val : media_ct;
    if (c->strict && (named == NULL || named->kind != FEMU_JSON_STRING) &&
        femu_storage_content_type_fits(true, media_ct.len) && se_header_safe(media_ct)) {
      m.content_type = media_ct;
    }
  } else if (content_type.len > 0U && content_type.len <= 255U && se_header_safe(content_type)) {
    m.content_type = content_type;
  }
  /* Resolve the one-shot upload's type before rules and finalization see the incoming object. */
  if (c->strict && se_is(declared, "application/octet-stream")) {
    size_t end = femu_storage_upload_name_end(name.ptr, name.len);
    if (femu_storage_upload_txt(name.ptr, end)) m.content_type = femu_slice_from_cstr("text/plain");
  }
  (void)se_fb_commit(c, &m, bytes, NULL);
  return true;
}

/* --- JSON API Dialect --- */

static bool se_gcs_commit(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes, femu_storage_upload_t *u) {
  femu_slice_t reply;
  if (!(u == NULL ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u))) {
    return *c->status == 503U || se_oom(c);
  }
  if (!se_gcs_json(m, c->host, c->arena, &reply)) return se_oom(c);
  c->gcs_upload_event = true;
  if (!se_put(c, m, SE_EV_FINALIZE, NULL)) return true;
  return se_reply_json(c, 200U, reply);
}

static bool se_gcs_parse_error(se_ctx_t *c) {
  return se_prod_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid",
                         NULL, NULL);
}

/* The JSON API's answer to a metadata body that is not JSON on the object and bucket routes (reference
 * `gcs_parse_error`): production's parser words the one recorded body, `{` (stage 3 v9, both profiles); other malformed bodies use serde_json diagnostics. */
static bool se_gcs_body_parse_error(se_ctx_t *c) {
  if (se_is(trim_ascii_ws(c->req->body), "{")) {
    femu_slice_t message;
    if (!femu_json_esf_render_storage_eof((femu_slice_t){0}, c->arena, &message)) return se_oom(c);
    return se_prod_gcs_err(c, 400U, message, "invalid", NULL, NULL);
  }
  return se_gcs_parse_error(c);
}

/* GCS object PATCH and PUT report the EOF position of a blank document, even beyond the JSON allocation limit. */
static bool se_gcs_object_document(se_ctx_t *c, bool patch, const femu_json_val_t **doc) {
  femu_slice_t body = c->req->body;
  uint32_t line, column;
  if (body.len < UINT32_MAX &&
      femu_storage_patch_blank_position(body.ptr, (uint32_t)body.len, &line, &column)) {
    femu_serde_diag_t diag = {FEMU_SERDE_EOF_WHILE_PARSING_VALUE, FEMU_SERDE_EOF, line, column, body.len, NULL};
    char message[FEMU_SERDE_MESSAGE_SIZE + sizeof("metadata JSON: ")] = "metadata JSON: ";
    const size_t prefix = sizeof("metadata JSON: ") - 1U;
    femu_json_render_serde(&diag, message + prefix, sizeof message - prefix);
    (void)se_prod_gcs_err(c, 400U, femu_slice_from_cstr(message), "invalid", NULL, NULL);
    return false;
  }
  if (se_parse_metadata_json(c, body, patch, doc)) return true;
  (void)se_gcs_body_parse_error(c);
  return false;
}

/* A GCS PATCH checks the merged map's budget after any applicable precondition. */
static bool se_gcs_patch_budget(se_ctx_t *c, const se_obj_meta_t *m) {
  if (se_metadata_budget_size(m) <= SE_MAX_CUSTOM_METADATA_BYTES) return true;
  (void)se_gcs_err(c, 400U, femu_slice_from_cstr("custom metadata too large"), "invalid");
  return false;
}

/* --- Multipart refusals (strict) --- */

/* The delimiter line at or after `from` that starts a line: the delimiter followed by a line break or the end, or by
 * `--`, optional blanks and a line break or the end (reference `find_delimiter`). */
static bool se_find_delimiter(femu_slice_t body, size_t from, const uint8_t *delim, size_t dlen, size_t *out_pos) {
  for (size_t pos = from; pos + dlen <= body.len; pos++) {
    if (pos != 0U && body.ptr[pos - 1U] != '\n') continue;
    if (memcmp(body.ptr + pos, delim, dlen) != 0) continue;
    size_t after = pos + dlen;
    bool line_end = after == body.len || body.ptr[after] == '\r' || body.ptr[after] == '\n';
    if (!line_end && after + 2U <= body.len && body.ptr[after] == '-' && body.ptr[after + 1U] == '-') {
      size_t q = after + 2U;
      while (q < body.len && (body.ptr[q] == ' ' || body.ptr[q] == '\t')) q++;
      line_end = q == body.len || body.ptr[q] == '\r' || body.ptr[q] == '\n';
    }
    if (line_end) {
      *out_pos = pos;
      return true;
    }
  }
  return false;
}

/* How many parts a multipart body has before its closing delimiter; 0 when the delimiters do not split it (reference
 * `split_multipart_parts`, whose failure `parse_multipart` reports as zero parts). */
static size_t se_multipart_part_count(femu_slice_t body, femu_slice_t boundary) {
  uint8_t delim[80];
  if (boundary.len > sizeof(delim) - 2U) return 0U;
  delim[0] = '-';
  delim[1] = '-';
  memcpy(delim + 2U, boundary.ptr, boundary.len);
  size_t dlen = 2U + boundary.len, cursor = 0U, count = 0U;
  if (!se_find_delimiter(body, 0U, delim, dlen, &cursor)) return 0U;
  for (;;) {
    size_t after = cursor + dlen;
    if (after + 2U <= body.len && body.ptr[after] == '-' && body.ptr[after + 1U] == '-') return count;
    if (!se_find_delimiter(body, after, delim, dlen, &cursor)) return 0U;
    count++;
  }
}

/* The text after the brace when a metadata part is `{` and one bare word (reference `bare_word_after_brace`). */
static bool se_bare_word_after_brace(femu_slice_t text, femu_slice_t *out_word) {
  text = trim_ascii_ws(text);
  if (text.len < 2U || text.ptr[0] != '{') return false;
  for (size_t i = 1U; i < text.len; i++) {
    uint8_t ch = text.ptr[i];
    bool word = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    if (!word) return false;
  }
  *out_word = femu_slice_from_bytes(text.ptr + 1U, text.len - 1U);
  return true;
}

/* --- JSON API Preconditions (strict) ---
 *
 * The write and read guards of a JSON API request as production reads them (reference `precondition_named`,
 * `parse_guard_long`, `Precondition::check`). The official emulator reads none of them, so the emulator profile parses
 * nothing and every check passes. */

typedef struct {
  bool has_gen_match, has_meta_match, has_gen_not_match, has_meta_not_match;
  uint64_t gen_match, meta_match, gen_not_match, meta_not_match;
} se_pre_t;

typedef enum { SE_PRE_OK, SE_PRE_NOT_MODIFIED, SE_PRE_FAILED } se_pre_outcome_t;

/* Rust's `i64::from_str`: an optional sign, then decimal digits, within range. */
static bool se_parse_i64(femu_slice_t s, int64_t *out) {
  size_t i = 0U;
  bool neg = false;
  if (s.len > 0U && (s.ptr[0] == '+' || s.ptr[0] == '-')) {
    neg = s.ptr[0] == '-';
    i = 1U;
  }
  if (i >= s.len) return false;
  uint64_t limit = neg ? (uint64_t)INT64_MAX + 1ULL : (uint64_t)INT64_MAX, v = 0ULL;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (v > (limit - d) / 10ULL) return false;
    v = v * 10ULL + d;
  }
  *out = neg ? (v == (uint64_t)INT64_MAX + 1ULL ? INT64_MIN : -(int64_t)v) : (int64_t)v;
  return true;
}

/* `production_invalid_long`: 400 naming the parameter. */
static bool se_invalid_long(se_ctx_t *c, const char *key, femu_slice_t value) {
  femu_slice_t msg = se_fmt(c, "Invalid long value: '%.*s'.", (int)value.len, (const char *)value.ptr);
  return se_prod_gcs_err(c, 400U, msg, "invalidParameter", "parameter", key);
}

/* One guard: `false` after writing the 400. A negative match guard never holds (`NEVER_A_GENERATION`); a negative
 * not-match guard names no generation and is dropped. */
static bool se_guard(se_ctx_t *c, const char *key, bool not_match, bool *has, uint64_t *value) {
  femu_slice_t raw;
  *has = false;
  if (!se_q(c, key, &raw)) return true;
  int64_t v = 0;
  if (!se_parse_i64(raw, &v)) {
    (void)se_invalid_long(c, key, raw);
    return false;
  }
  if (v < 0) {
    if (not_match) return true;
    *value = UINT64_MAX;
  } else {
    *value = (uint64_t)v;
  }
  *has = true;
  return true;
}

/* The guards named `{prefix}GenerationMatch` and so on; `false` after writing the refusal. */
static bool se_preconditions(se_ctx_t *c, const char *prefix, se_pre_t *out) {
  memset(out, 0, sizeof(*out));
  if (!c->strict) return true;
  char k1[48], k2[48], k3[48], k4[48];
  (void)snprintf(k1, sizeof(k1), "%sGenerationMatch", prefix);
  (void)snprintf(k2, sizeof(k2), "%sMetagenerationMatch", prefix);
  (void)snprintf(k3, sizeof(k3), "%sGenerationNotMatch", prefix);
  (void)snprintf(k4, sizeof(k4), "%sMetagenerationNotMatch", prefix);
  if (!se_guard(c, k1, false, &out->has_gen_match, &out->gen_match) ||
      !se_guard(c, k2, false, &out->has_meta_match, &out->meta_match) ||
      !se_guard(c, k3, true, &out->has_gen_not_match, &out->gen_not_match) ||
      !se_guard(c, k4, true, &out->has_meta_not_match, &out->meta_not_match)) {
    return false;
  }
  if ((out->has_gen_match && out->has_gen_not_match) || (out->has_meta_match && out->has_meta_not_match)) {
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "%s...Match and %s...NotMatch on the same field are mutually exclusive", prefix, prefix),
                     "invalid");
    return false;
  }
  return true;
}

/* `Precondition::check` against the live object, or `NULL` when there is none. */
static se_pre_outcome_t se_pre_check(const se_pre_t *p, const se_obj_meta_t *m) {
  if (m == NULL) {
    bool only_absent_ok = (!p->has_gen_match || p->gen_match == 0ULL) && !p->has_meta_match &&
                          !p->has_gen_not_match && !p->has_meta_not_match;
    return only_absent_ok ? SE_PRE_OK : SE_PRE_FAILED;
  }
  if (p->has_gen_match && m->generation != p->gen_match) return SE_PRE_FAILED;
  if (p->has_meta_match && m->metageneration != p->meta_match) return SE_PRE_FAILED;
  if (p->has_gen_not_match && m->generation == p->gen_not_match) return SE_PRE_NOT_MODIFIED;
  if (p->has_meta_not_match && m->metageneration == p->meta_not_match) return SE_PRE_NOT_MODIFIED;
  return SE_PRE_OK;
}

/* Writes the answer of a guard that did not let the request through (`gcs_core_err`; a media read answers the 304
 * as octet-stream and the 412 as an HTML sentence). */
static bool se_pre_refuse(se_ctx_t *c, se_pre_outcome_t outcome, bool media) {
  if (outcome == SE_PRE_NOT_MODIFIED) {
    return se_reply(c, 304U, media ? "application/octet-stream" : "application/json", femu_slice_from_bytes(NULL, 0U));
  }
  static const char k_msg[] = "At least one of the pre-conditions you specified did not hold.";
  if (media) return se_html_text(c, 412U, femu_slice_from_cstr(k_msg));
  return se_prod_gcs_err(c, 412U, femu_slice_from_cstr(k_msg), "conditionNotMet", "header", "If-Match");
}

/* The GCS `generation` selector. */
static bool se_generation_param(se_ctx_t *c, bool *has, uint64_t *gen) {
  femu_slice_t raw;
  *has = se_q(c, "generation", &raw);
  if (!*has || se_parse_usize(raw, gen)) return true;
  (void)se_gcs_err(c, 400U, se_fmt(c, "invalid generation: \"%.*s\"", (int)raw.len, (const char *)raw.ptr), "invalid");
  return false;
}

/* `is_recorded_text_plain`: `text/plain` exactly (any case, spaces around), with no parameter or one `charset=utf-8`. */
static bool se_is_recorded_text_plain(femu_slice_t v) {
  size_t semi = 0U;
  while (semi < v.len && v.ptr[semi] != ';') semi++;
  if (!ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr, semi)), "text/plain")) return false;
  if (semi == v.len) return true;
  femu_slice_t param = femu_slice_from_bytes(v.ptr + semi + 1U, v.len - semi - 1U);
  size_t eq = 0U;
  for (size_t i = 0U; i < param.len; i++) {
    if (param.ptr[i] == ';') return false;
  }
  while (eq < param.len && param.ptr[eq] != '=') eq++;
  if (eq == param.len) return false;
  return ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(param.ptr, eq)), "charset") &&
         ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(param.ptr + eq + 1U, param.len - eq - 1U)), "utf-8");
}

static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out);

/* --- Object ACLs and the public bit (strict; reference `gcs_acl`, `gcs_acl_entry_delete`, `apply_acl_request`,
 * `apply_predefined_acl`, `valid_acl_entity`) ---
 *
 * The one ACL entry the emulator acts on is `allUsers` `READER`: it makes the live generation of the object readable
 * by an anonymous caller of the XML API (the public URL). The bit lives in the stored object, so a new generation
 * (an overwrite, a copy) starts private, as the reference keys it by generation. The official emulator keeps no ACL,
 * so the emulator profile neither reads nor writes the bit. */

/* What a request says about the ACL of the object it writes: `param` names the predefined-ACL query parameter
 * (`publicRead` grants, any other value ends the grant; absent, it means `private` when `absent_private`), and the
 * `acl` array of `resource`, when it has one, decides instead (public iff it holds an `allUsers` `READER` entry). A
 * request that says neither leaves the bit. */
static void se_acl_request(se_ctx_t *c, se_obj_meta_t *m, const char *param, bool absent_private,
                           const femu_json_val_t *resource) {
  if (!c->strict) return;
  int pub = -1;
  femu_slice_t value;
  if (param != NULL && se_q(c, param, &value)) {
    pub = se_is(value, "publicRead") ? 1 : 0;
  } else if (absent_private) {
    pub = 0;
  }
  const femu_json_val_t *acl =
      resource != NULL && resource->kind == FEMU_JSON_OBJECT ? femu_json_object_get(resource, femu_slice_from_cstr("acl"))
                                                             : NULL;
  if (acl != NULL && acl->kind == FEMU_JSON_ARRAY) {
    pub = 0;
    for (size_t i = 0U; i < acl->u.array_val.count; i++) {
      const femu_json_val_t *entry = &acl->u.array_val.items[i];
      if (entry->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *entity = femu_json_object_get(entry, femu_slice_from_cstr("entity"));
      const femu_json_val_t *role = femu_json_object_get(entry, femu_slice_from_cstr("role"));
      if (entity != NULL && entity->kind == FEMU_JSON_STRING && se_is(entity->u.str_val, "allUsers") && role != NULL &&
          role->kind == FEMU_JSON_STRING && se_is(role->u.str_val, "READER")) {
        pub = 1;
      }
    }
  }
  if (pub >= 0) m->public_read = pub == 1;
}

/* `valid_acl_entity`: `allUsers`, `allAuthenticatedUsers`, `user-`, `group-` or `domain-` and a name, or
 * `project-{owners|editors|viewers}-` and a project. */
static bool se_valid_acl_entity(femu_slice_t e) {
  if (se_is(e, "allUsers") || se_is(e, "allAuthenticatedUsers")) return true;
  static const char *const k_prefixes[] = {"project-owners-", "project-editors-", "project-viewers-", "user-",
                                           "group-", "domain-"};
  for (size_t i = 0U; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
    size_t n = strlen(k_prefixes[i]);
    if (e.len > n && memcmp(e.ptr, k_prefixes[i], n) == 0) return true;
  }
  return false;
}

/* Whether the bucket enforces uniform bucket-level access (its `iamConfiguration`). */
static bool se_uniform_access(se_ctx_t *c, femu_slice_t bucket) {
  femu_st_bucket_conf_t conf;
  return se_bucket_conf(c, bucket, &conf) && conf.uniform_access > 0;
}

/* An ACL insert counts as an object metadata update. The Rust emulator profile echoes the submitted values. */
static bool se_gcs_acl(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  if (se_is(c->req->method, "GET")) {
    return se_gcs_err(c, 400U,
                      femu_slice_from_cstr("Cannot get legacy ACL for an object when uniform bucket-level access is "
                                           "enabled. Read more at https://cloud.google.com/storage/docs/"
                                           "uniform-bucket-level-access"),
                      "invalid");
  }
  if (!se_names_ok(c, bucket, &name)) return true;
  const femu_json_val_t *doc = NULL;
  static const femu_json_val_t k_empty = {.kind = FEMU_JSON_OBJECT};
  if (!se_parse_body_json(c, c->req->body, &doc) || doc->kind != FEMU_JSON_OBJECT) doc = &k_empty;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  const femu_json_val_t *entity = femu_json_object_get(doc, femu_slice_from_cstr("entity"));
  const femu_json_val_t *role = femu_json_object_get(doc, femu_slice_from_cstr("role"));
  bool text_entity = entity != NULL && entity->kind == FEMU_JSON_STRING;
  bool text_role = role != NULL && role->kind == FEMU_JSON_STRING;
  femu_slice_t e = text_entity ? entity->u.str_val : femu_slice_from_cstr("allUsers");
  if (c->strict) {
    if (!text_entity || !text_role) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
    femu_slice_t r = role->u.str_val;
    if (!se_valid_acl_entity(e) || !(se_is(r, "OWNER") || se_is(r, "READER"))) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument"), "invalid");
    }
    if (se_is(e, "allUsers") && se_is(r, "READER")) m.public_read = true;
  }
  static const femu_json_val_t k_null = {.kind = FEMU_JSON_NULL};
  femu_slice_t entity_json, role_json;
  if (femu_json_write(entity != NULL ? entity : &k_null, c->arena, &entity_json) != FEMU_JSON_OK ||
      femu_json_write(role != NULL ? role : &k_null, c->arena, &role_json) != FEMU_JSON_OK) return se_oom(c);
  m.metageneration++;
  m.updated = se_now_rfc3339(c);
  if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  femu_slice_t enc;
  if (!femu_svc_percent_encode(m.name, c->arena, &enc)) return se_oom(c);
  femu_sbuf_t b;
  char gen[24];
  (void)snprintf(gen, sizeof(gen), "%" PRIu64, m.generation);
  femu_sbuf_init(&b, c->arena, 256U + m.name.len * 4U);
  (void)femu_sbuf_puts(&b, "{\"bucket\":");
  (void)femu_sbuf_put_json_str(&b, m.bucket);
  (void)femu_sbuf_puts(&b, ",\"entity\":");
  (void)femu_sbuf_put(&b, entity_json.ptr, entity_json.len);
  se_put_field(&b, "etag", femu_slice_from_cstr("someEtag"));
  se_put_field(&b, "generation", femu_slice_from_cstr(gen));
  se_put_field(&b, "id", se_fmt(c, "%.*s/%.*s/%s/%.*s", (int)m.bucket.len, (const char *)m.bucket.ptr, (int)m.name.len,
                                (const char *)m.name.ptr, gen, (int)e.len, (const char *)e.ptr));
  se_put_field(&b, "kind", femu_slice_from_cstr("storage#objectAccessControl"));
  se_put_field(&b, "object", m.name);
  (void)femu_sbuf_puts(&b, ",\"role\":");
  (void)femu_sbuf_put(&b, role_json.ptr, role_json.len);
  se_put_field(&b, "selfLink", se_fmt(c, "http://%.*s/storage/v1/b/%.*s/o/%.*s/acl/%.*s", (int)c->host.len,
                                      (const char *)c->host.ptr, (int)m.bucket.len, (const char *)m.bucket.ptr,
                                      (int)enc.len, (const char *)enc.ptr, (int)e.len, (const char *)e.ptr));
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* `DELETE .../o/{object}/acl/{entity}`: only the `allUsers` entry has an effect (the object stops being public). 204,
 * or 404 for a missing object. */
static bool se_gcs_acl_entry_delete(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, femu_slice_t entity) {
  if (!se_names_ok(c, bucket, &name)) return true;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  if (se_is(entity, "allUsers") && m.public_read) {
    m.public_read = false;
    if (!se_put(c, &m, SE_EV_NONE, NULL)) return true;
  }
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

/* Whether the live generation of an object grants `allUsers` read (`is_public_read`). */
static bool se_public_read(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  se_obj_meta_t m;
  bool found = false;
  return se_load(c, bucket, name, &m, &found) && found && m.public_read;
}

/* --- Declared checksums of an upload (strict; reference `declared_hashes`, `verify_hashes`) --- */

/* Rust's lenient `base64_decode`: both alphabets, stopping at the first `=`; `false` for any other byte. */
static bool se_b64_lenient(se_ctx_t *c, femu_slice_t text, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(c->arena, text.len + 1U);
  if (buf == NULL) return false;
  size_t n = 0U;
  uint32_t acc = 0U;
  unsigned bits = 0U;
  for (size_t i = 0U; i < text.len; i++) {
    uint8_t ch = text.ptr[i], v;
    if (ch >= 'A' && ch <= 'Z') v = (uint8_t)(ch - 'A');
    else if (ch >= 'a' && ch <= 'z') v = (uint8_t)(ch - 'a' + 26);
    else if (ch >= '0' && ch <= '9') v = (uint8_t)(ch - '0' + 52);
    else if (ch == '+' || ch == '-') v = 62U;
    else if (ch == '/' || ch == '_') v = 63U;
    else if (ch == '=') break;
    else return false;
    acc = (acc << 6) | v;
    bits += 6U;
    if (bits >= 8U) {
      bits -= 8U;
      buf[n++] = (uint8_t)((acc >> bits) & 0xFFU);
    }
  }
  *out = femu_slice_from_bytes(buf, n);
  return true;
}

/* The checksums the client declared for the whole object: `X-Goog-Hash`, `Content-MD5`, then the `md5Hash` and
 * `crc32c` fields of `meta` (NULL for none). A malformed value is `false` with production's message in `*refusal`. */
static bool se_declared_hashes(se_ctx_t *c, const femu_json_val_t *meta, se_hashes_t *out, femu_slice_t *refusal) {
  memset(out, 0, sizeof(*out));
  femu_slice_t md5 = femu_slice_from_bytes(NULL, 0U), crc = femu_slice_from_bytes(NULL, 0U), h;
  bool has_md5 = false, has_crc = false;
  if (se_fwd(c, "x-goog-hash", &h)) {
    size_t p = 0U;
    while (p <= h.len) {
      size_t st = p;
      while (p < h.len && h.ptr[p] != ',') p++;
      femu_slice_t item = trim_ascii_ws(femu_slice_from_bytes(h.ptr + st, p - st));
      p++;
      size_t eq = 0U;
      while (eq < item.len && item.ptr[eq] != '=') eq++;
      if (eq == item.len) continue;
      femu_slice_t key = trim_ascii_ws(femu_slice_from_bytes(item.ptr, eq));
      femu_slice_t value = trim_ascii_ws(femu_slice_from_bytes(item.ptr + eq + 1U, item.len - eq - 1U));
      if (ascii_ieq_cstr(key, "md5")) {
        md5 = value;
        has_md5 = true;
      } else if (ascii_ieq_cstr(key, "crc32c")) {
        crc = value;
        has_crc = true;
      }
    }
  }
  if (se_fwd(c, "content-md5", &h)) {
    md5 = trim_ascii_ws(h);
    has_md5 = true;
  }
  if (meta != NULL && meta->kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *v = femu_json_object_get(meta, femu_slice_from_cstr("md5Hash"));
    if (v != NULL && v->kind == FEMU_JSON_STRING) {
      md5 = v->u.str_val;
      has_md5 = true;
    }
    v = femu_json_object_get(meta, femu_slice_from_cstr("crc32c"));
    if (v != NULL && v->kind == FEMU_JSON_STRING) {
      crc = v->u.str_val;
      has_crc = true;
    }
  }
  femu_slice_t md5_raw = femu_slice_from_bytes(NULL, 0U), crc_raw = femu_slice_from_bytes(NULL, 0U);
  if (has_md5 && (!se_b64_lenient(c, md5, &md5_raw) || md5_raw.len != 16U)) {
    *refusal = se_fmt(c, "Provided value (%.*s) is not a base64-encoded 128-bit MD5 hash.", (int)md5.len,
                      (const char *)md5.ptr);
    return false;
  }
  if (has_crc && (!se_b64_lenient(c, crc, &crc_raw) || crc_raw.len != 4U)) {
    *refusal = femu_slice_from_cstr("Invalid argument.");
    return false;
  }
  out->has_md5 = has_md5;
  out->has_crc = has_crc;
  if (has_md5) memcpy(out->md5, md5_raw.ptr, 16U);
  if (has_crc) memcpy(out->crc, crc_raw.ptr, 4U);
  return true;
}

/* The MD5 and big-endian CRC32C of `bytes`. */
static void se_digests(femu_slice_t bytes, uint8_t md5[16], uint8_t crc[4]) {
  st_md5_digest(bytes.ptr, bytes.len, md5);
  uint32_t sum = femu_crc32c(bytes);
  crc[0] = (uint8_t)(sum >> 24U);
  crc[1] = (uint8_t)(sum >> 16U);
  crc[2] = (uint8_t)(sum >> 8U);
  crc[3] = (uint8_t)sum;
}

/* The MD5 and big-endian CRC32C of the bytes a session holds (reference `upload_running_hashes`, `PendingUpload`'s
 * digests). The session keeps the MD5 state of the whole blocks and the CRC32C it has already folded, so each byte
 * is hashed once however many chunks and status queries there are; the result equals `se_digests` of the bytes.
 * A session's bytes only grow while it lives, and a reused slot starts zeroed, so the folded lengths never exceed
 * `received`. */
static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]) {
  if (u->spill == NULL) {
    if (u->run_md5_len == 0U) st_md5_init(u->run_md5);
    while (u->received - u->run_md5_len >= 64U) {
      st_md5_block(u->run_md5, u->buf + u->run_md5_len);
      u->run_md5_len += 64U;
    }
    size_t tail = u->received - u->run_md5_len;
    st_md5_finish(u->run_md5, tail > 0U ? u->buf + u->run_md5_len : NULL, tail, (uint64_t)u->received, md5);
    if (u->received > u->run_crc_len) {
      u->run_crc32c = femu_crc32c_update(u->run_crc32c, u->buf + u->run_crc_len, u->received - u->run_crc_len);
      u->run_crc_len = u->received;
    }
  } else {
    st_md5_finish(u->run_md5, u->run_md5_tail, u->received % 64U, (uint64_t)u->received, md5);
  }
  crc[0] = (uint8_t)(u->run_crc32c >> 24U);
  crc[1] = (uint8_t)(u->run_crc32c >> 16U);
  crc[2] = (uint8_t)(u->run_crc32c >> 8U);
  crc[3] = (uint8_t)u->run_crc32c;
}

/* The declared checksums (see `se_declared_hashes`) held against `bytes` (reference `verify_hashes`). `false` after
 * the 400 production answers. */
static bool se_hashes_verified(se_ctx_t *c, const femu_json_val_t *meta, femu_slice_t bytes) {
  if (!c->strict) return true;
  se_hashes_t d;
  femu_slice_t refusal = femu_slice_from_cstr("");
  if (!se_declared_hashes(c, meta, &d, &refusal)) return se_gcs_err(c, 400U, refusal, "invalid") && false;
  /* The commit computes both resource hashes even when the client supplied neither. */
  if (!d.has_md5 && !d.has_crc) return true;
  bool has_md5 = d.has_md5, has_crc = d.has_crc;
  femu_slice_t md5_raw = femu_slice_from_bytes(d.md5, 16U), crc_raw = femu_slice_from_bytes(d.crc, 4U);
  uint8_t digest[16], sum_be[4];
  se_digests(bytes, digest, sum_be);
  femu_slice_t declared, calculated;
  if (has_md5 && memcmp(md5_raw.ptr, digest, 16U) != 0) {
    if (femu_base64_std_encode(md5_raw, c->arena, &declared) != FEMU_CRYPTO_OK ||
        femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), c->arena, &calculated) != FEMU_CRYPTO_OK) {
      return se_oom(c) && false;
    }
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "Provided MD5 hash \"%.*s\" doesn't match calculated MD5 hash \"%.*s\".",
                            (int)declared.len, (const char *)declared.ptr, (int)calculated.len,
                            (const char *)calculated.ptr),
                     "invalid");
    return false;
  }
  if (has_crc && memcmp(crc_raw.ptr, sum_be, 4U) != 0) {
    if (femu_base64_std_encode(crc_raw, c->arena, &declared) != FEMU_CRYPTO_OK ||
        femu_base64_std_encode(femu_slice_from_bytes(sum_be, 4U), c->arena, &calculated) != FEMU_CRYPTO_OK) {
      return se_oom(c) && false;
    }
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "Provided CRC32C \"%.*s\" doesn't match calculated CRC32C \"%.*s\".", (int)declared.len,
                            (const char *)declared.ptr, (int)calculated.len, (const char *)calculated.ptr),
                     "invalid");
    return false;
  }
  return true;
}

/* Writes a refusal in the dialect's error shape. */
static bool se_dialect_err(se_ctx_t *c, bool gcs, femu_slice_t message) {
  return gcs ? se_gcs_err(c, 400U, message, "invalid") : se_fb_err(c, 400U, message);
}

static bool se_session_control_error(se_ctx_t *c, bool gcs, femu_slice_t field) {
  femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
  if (field.len == 0U || message.len == 0U) (void)se_oom(c);
  else (void)se_dialect_err(c, gcs, message);
  return false;
}

/* The field a metadata document names that holds a control character (`char::is_control`: C0, DEL, C1 and the tab),
 * as the reference's `checked_custom`, `new_metadata_from_json` and `patch_from_json` find it: the custom entries
 * first, in key order (serde_json's map is a `BTreeMap`; a repeated key keeps its last value), the key before its
 * value, then the five header strings in declaration order. `fallback` is the content type a header supplies when
 * the document names none. Empty when every string is clean; `*oom` when the name could not be written. */
static femu_slice_t se_metadata_control_field(se_ctx_t *c, const femu_json_val_t *doc, femu_slice_t fallback,
                                              bool *oom) {
  *oom = false;
  const femu_json_val_t *custom = doc != NULL ? femu_json_object_get(doc, femu_slice_from_cstr("metadata")) : NULL;
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT) {
    const femu_json_member_t *first = NULL;
    bool key_fault = false;
    for (size_t i = 0U; i < custom->u.object_val.count; i++) {
      const femu_json_member_t *mem = &custom->u.object_val.members[i];
      bool later = false;
      for (size_t j = i + 1U; j < custom->u.object_val.count && !later; j++) {
        later = femu_slice_eq(custom->u.object_val.members[j].key, mem->key);
      }
      if (later) continue;
      bool bad_key = femu_utf8_has_control_char(mem->key);
      bool bad_value = false;
      if (!bad_key && mem->value->kind != FEMU_JSON_NULL) {
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) {
          *oom = true;
          return femu_slice_from_cstr("");
        }
        bad_value = femu_utf8_has_control_char(text);
      }
      if ((bad_key || bad_value) && (first == NULL || femu_slice_cmp(mem->key, first->key) < 0)) {
        first = mem;
        key_fault = bad_key;
      }
    }
    if (first != NULL) {
      femu_slice_t field;
      if (key_fault) {
        femu_slice_t quoted = se_debug_quote(c, first->key);
        field = se_fmt(c, "metadata key %.*s", (int)quoted.len, (const char *)quoted.ptr);
      } else {
        field = se_fmt(c, "metadata.%.*s", (int)first->key.len, (const char *)first->key.ptr);
      }
      *oom = field.len == 0U;
      return field;
    }
  }
  static const char *const headers[] = {"contentType", "contentDisposition", "contentEncoding", "contentLanguage",
                                        "cacheControl"};
  for (size_t i = 0U; i < sizeof(headers) / sizeof(headers[0]); i++) {
    femu_slice_t key = femu_slice_from_cstr(headers[i]);
    const femu_json_val_t *v = doc != NULL ? femu_json_object_get(doc, key) : NULL;
    femu_slice_t text = v != NULL && v->kind == FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_cstr("");
    if (i == 0U && (v == NULL || v->kind != FEMU_JSON_STRING)) text = fallback;
    if (femu_utf8_has_control_char(text)) return key;
  }
  return femu_slice_from_cstr("");
}

/* Both dialects check JSON metadata before issuing a resumable URL. */
static bool se_session_metadata_ok(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, femu_slice_t fallback) {
  bool oom = false;
  femu_slice_t field = se_metadata_control_field(c, doc, fallback, &oom);
  if (oom) return se_oom(c) && false;
  if (field.len == 0U) return true;
  return se_session_control_error(c, gcs, field);
}

/* Strict: the checksums a resumable start declares (its headers and metadata `doc`), which the session is held to
 * (reference `resumable_declared_hashes`). `false` after the 400 that refuses a malformed declaration; the emulator
 * profile declares nothing. Called before the session is opened, so a refusal opens none. */
static bool se_session_declared(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, se_hashes_t *out) {
  memset(out, 0, sizeof(*out));
  if (!c->strict) return true;
  femu_slice_t refusal = femu_slice_from_cstr("");
  if (!se_declared_hashes(c, doc, out, &refusal)) return se_dialect_err(c, gcs, refusal) && false;
  return true;
}

static void se_session_expect(femu_storage_upload_t *u, const se_hashes_t *h) {
  if (h->has_md5) {
    u->has_expected_md5 = true;
    memcpy(u->expected_md5, h->md5, 16U);
  }
  if (h->has_crc) {
    u->has_expected_crc32c = true;
    memcpy(u->expected_crc32c, h->crc, 4U);
  }
}

/* Strict: the finalizing request's declared checksums join the session's, then the received bytes are held to them
 * (reference `finalize_resumable`, `commit_upload`). A malformed declaration is refused and leaves the session as it
 * was; a mismatch ends the session (the client has to start a new one). `false` after the 400. */
static bool se_session_hashes_hold(se_ctx_t *c, femu_storage_upload_t *u, bool gcs) {
  if (!c->strict) return true;
  se_hashes_t declared;
  femu_slice_t refusal = femu_slice_from_cstr("");
  if (!se_declared_hashes(c, NULL, &declared, &refusal)) {
    return se_dialect_err(c, gcs, se_fmt(c, "checksum mismatch: %.*s", (int)refusal.len, (const char *)refusal.ptr)) &&
           false;
  }
  se_session_expect(u, &declared);
  uint8_t md5[16], crc[4];
  se_session_digests(u, md5, crc);
  const char *kind = NULL;
  femu_slice_t want = femu_slice_from_bytes(NULL, 0U), got = femu_slice_from_bytes(NULL, 0U);
  if (u->has_expected_md5 && memcmp(u->expected_md5, md5, 16U) != 0) {
    kind = "md5";
    want = femu_slice_from_bytes(u->expected_md5, 16U);
    got = femu_slice_from_bytes(md5, 16U);
  } else if (u->has_expected_crc32c && memcmp(u->expected_crc32c, crc, 4U) != 0) {
    kind = "crc32c";
    want = femu_slice_from_bytes(u->expected_crc32c, 4U);
    got = femu_slice_from_bytes(crc, 4U);
  }
  if (kind == NULL) return true;
  femu_slice_t want_text, got_text;
  if (femu_base64_std_encode(want, c->arena, &want_text) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(got, c->arena, &got_text) != FEMU_CRYPTO_OK) {
    return se_oom(c) && false;
  }
  se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
  return se_dialect_err(c, gcs,
                        se_fmt(c, "checksum mismatch: %s %.*s declared, %.*s received", kind, (int)want_text.len,
                               (const char *)want_text.ptr, (int)got_text.len, (const char *)got_text.ptr)) &&
         false;
}

/* An explicit generation removes only that generation. A plain delete follows the bucket flag. */
static bool se_gcs_remove_object(se_ctx_t *c, const se_obj_meta_t *m, bool has_gen) {
  if (m->time_deleted.len > 0U) return se_remove_version(c, m);
  return has_gen ? se_remove(c, m) : se_remove_live(c, m, true);
}

static bool se_save_gcs_metadata(se_ctx_t *c, se_obj_meta_t *m) {
  if (m->time_deleted.len > 0U) {
    if (!se_put_version(c, m)) return true;
    /* Only the update response omits the archive timestamp. */
    m->time_deleted = femu_slice_from_cstr("");
  } else if (!se_put(c, m, SE_EV_METADATA, NULL)) {
    return true;
  }
  return se_reply_gcs_object(c, m);
}

static bool se_gcs_object_strict(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool media) {
  femu_slice_t method = c->req->method;
  se_obj_meta_t m;
  bool found = false, has_gen = false;
  uint64_t gen = 0ULL;
  se_pre_t pre;
  bool get = se_is(method, "GET"), del = se_is(method, "DELETE"), patch = se_is(method, "PATCH");
  if (get && se_is_unreadable_name(name)) return se_gcs_no_such_object(c, bucket, name, media);
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  const femu_json_val_t *doc = NULL;
  if (!get && !del && !se_gcs_object_document(c, patch, &doc)) return true;
  if (get) {
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    /* A generation by number may be a noncurrent one of a versioned bucket (reference `gcs_object` GET). */
    if (has_gen && !se_load_generation(c, bucket, name, gen, &m, &found)) return se_oom(c);
    if (!found) return se_gcs_no_such_object(c, bucket, name, media);
    if (!se_preconditions(c, "if", &pre)) return true;
    se_pre_outcome_t outcome = se_pre_check(&pre, &m);
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, media);
    return media ? se_send_media_as(c, &m, SE_MEDIA_GCS) : se_reply_gcs_object(c, &m);
  }
  if (!se_preconditions(c, "if", &pre)) return true;
  if (!se_generation_param(c, &has_gen, &gen)) return true;
  /* A generation names one version, live or noncurrent (`patch_target`, the DELETE selector); an unknown one is not
   * found. */
  if (has_gen && !se_load_generation(c, bucket, name, gen, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  bool noncurrent = m.time_deleted.len > 0U;
  se_pre_outcome_t outcome = se_pre_check(&pre, &m);
  if (del) {
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
    if (!se_gcs_remove_object(c, &m, has_gen)) return true;
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const char *refusal = se_apply_patch(c, &m, doc, patch ? SE_PATCH_GCS : SE_PATCH_REPLACE);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
  if (patch && !se_gcs_patch_budget(c, &m)) return true;
  m.metageneration++;
  m.updated = se_now_rfc3339(c);
  if (!noncurrent) se_acl_request(c, &m, "predefinedAcl", false, doc);
  /* A noncurrent generation changes alone and announces nothing; the live object is untouched. */
  return se_save_gcs_metadata(c, &m);
}

/* An upload's guards against the live object it would replace; `false` after writing the refusal. */
static bool se_upload_guard(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const se_pre_t *pre) {
  se_obj_meta_t live;
  bool found = false;
  if (!se_load(c, bucket, name, &live, &found)) {
    (void)se_oom(c);
    return false;
  }
  se_pre_outcome_t outcome = se_pre_check(pre, found ? &live : NULL);
  if (outcome == SE_PRE_OK) return true;
  (void)se_pre_refuse(c, outcome, false);
  return false;
}

static bool se_gcs_object(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  /* Both /storage and /download select media only with alt=media. */
  bool media = c->shape.media;
  if (c->strict) return se_gcs_object_strict(c, bucket, name, media);
  femu_slice_t method = c->req->method;
  se_obj_meta_t m;
  bool found = false;
  uint64_t gen = 0ULL;
  bool get = se_is(method, "GET");
  if (get || se_is(method, "DELETE")) {
    bool has_gen = false;
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    bool loaded = has_gen ? se_load_generation(c, bucket, name, gen, &m, &found) : se_load(c, bucket, name, &m, &found);
    if (!loaded) return se_oom(c);
    if (!found) return se_gcs_no_such_object(c, bucket, name, get && media);
    if (get) return media ? se_send_media_as(c, &m, SE_MEDIA_EMULATOR) : se_reply_gcs_object(c, &m);
    if (!se_gcs_remove_object(c, &m, has_gen)) return true;
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const femu_json_val_t *doc = NULL;
  bool patch = se_is(method, "PATCH");
  if (!se_gcs_object_document(c, patch, &doc)) return true;
  bool selected = false;
  if (!se_generation_param(c, &selected, &gen)) return true;
  if (selected && !se_load_generation(c, bucket, name, gen, &m, &found)) return se_oom(c);
  if ((!selected || femu_storage_retry_live(c->strict, selected, found)) &&
      !se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  const char *refusal = se_apply_patch(c, &m, doc, patch ? SE_PATCH_GCS : SE_PATCH_REPLACE);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  if (patch && !se_gcs_patch_budget(c, &m)) return true;
  m.metageneration++;
  m.updated = se_now_rfc3339(c);
  return se_save_gcs_metadata(c, &m);
}

/* The project that owns `bucket` (`project_of_bucket`): the session registry's answer, or this service's project. */
static femu_slice_t se_project_of_bucket(const se_ctx_t *c, femu_slice_t bucket) {
  const femu_services_t *svc = c->svc;
  if (svc->storage_bucket_project == NULL) return svc->project_id;
  const char *owner = svc->storage_bucket_project(svc->storage_bucket_project_ctx, bucket);
  return owner != NULL ? femu_slice_from_cstr(owner) : svc->project_id;
}

/* A copy into a bucket of another project crosses a tenancy boundary only with the owner credential, in both
 * profiles (reference `dispatch` 4168-4179: `json_api_authenticated`). A repeated `Authorization` reads as none. */
static bool se_copy_crosses_projects_refused(se_ctx_t *c, femu_slice_t src_bucket, femu_slice_t dst_bucket) {
  if (femu_slice_eq(se_project_of_bucket(c, src_bucket), se_project_of_bucket(c, dst_bucket))) return false;
  size_t auth_count = 0U;
  for (size_t i = 0U; i < c->req->header_count; i++) auth_count += ascii_ieq_cstr(c->req->headers[i].name, "authorization") ? 1U : 0U;
  femu_slice_t presented = femu_slice_from_cstr("");
  if (auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner")) return false;
  (void)se_gcs_err(c, 403U, femu_slice_from_cstr("the destination bucket belongs to another project"), "forbidden");
  return true;
}

/* Rust collects form-decoded pairs into a map, so the last occurrence wins in both profiles. */
static const femu_slice_t *se_copy_source_value(const femu_st_query_t *query) {
  for (size_t i = query->count; i > 0U; i--) {
    if (se_is(query->names[i - 1U], "sourceGeneration")) return &query->values[i - 1U];
  }
  return NULL;
}

static bool se_copy_source_generation(se_ctx_t *c, bool *has, uint64_t *generation) {
  *has = false;
  if (c->req->query_raw.len == 0U) return true;
  femu_st_query_t query;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &query)) return se_oom(c) && false;
  const femu_slice_t *value = se_copy_source_value(&query);
  if (value == NULL) return true;
  *has = true;
  if (se_parse_usize(*value, generation)) return true;
  femu_slice_t quoted = se_debug_quote(c, *value);
  femu_slice_t message = se_fmt(c, "invalid sourceGeneration: %.*s", (int)quoted.len, (const char *)quoted.ptr);
  (void)se_gcs_err(c, 400U, message, "invalid");
  return false;
}

static bool se_gcs_copy(se_ctx_t *c,
                        femu_slice_t src_bucket,
                        femu_slice_t src_name,
                        femu_slice_t dst_bucket,
                        femu_slice_t dst_name,
                        bool rewrite) {
  se_obj_meta_t src, dst;
  bool found = false, has_source_gen = false;
  uint64_t source_gen = 0ULL;
  femu_slice_t ct;
  if (se_copy_crosses_projects_refused(c, src_bucket, dst_bucket)) return true;
  /* Production answers a copyTo with no body and the recorded `text/plain` type 400 `Parse Error` (reference
   * `gcs_copy`, V4-MD-copy); the official emulator copies. */
  if (c->strict && !rewrite && c->req->body.len == 0U && se_fwd(c, "content-type", &ct) && se_is_recorded_text_plain(ct)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Parse Error"), "parseError");
  }
  /* Under strict the source's `ifSource*` guards and the destination's `if*` guards are read before the source
   * (reference `gcs_copy`: `precondition_named(.., "ifSource")`, `precondition`); the official emulator reads none. */
  se_pre_t source_pre, dst_pre;
  if (!se_preconditions(c, "ifSource", &source_pre) || !se_preconditions(c, "if", &dst_pre)) return true;
  if (!se_copy_source_generation(c, &has_source_gen, &source_gen)) return true;
  /* The source may be a noncurrent generation: restoring an old generation is a copy of it over the live name. */
  if (!(has_source_gen ? se_load_generation(c, src_bucket, src_name, source_gen, &src, &found)
                       : se_load(c, src_bucket, src_name, &src, &found))) {
    return se_oom(c);
  }
  if (!found) return se_gcs_no_such_object(c, src_bucket, src_name, false);
  se_pre_outcome_t source_outcome = se_pre_check(&source_pre, &src);
  if (source_outcome != SE_PRE_OK) return se_pre_refuse(c, source_outcome, false);
  src.time_deleted = femu_slice_from_cstr("");
  if (!se_names_ok(c, dst_bucket, &dst_name)) return true;
  const femu_json_val_t *doc = NULL;
  /* gcs_copy ignores malformed optional metadata. Preserve failures for valid documents
   * that could not be materialized within the request budget. */
  if (!se_parse_body_json(c, c->req->body, &doc)) {
    femu_serde_diag_t diagnostic;
    if (c->arena->allocation_failed) return se_oom(c);
    if (femu_serde_json_validate(c->req->body, &diagnostic)) return se_gcs_parse_error(c);
    doc = NULL;
  }
  dst = src;
  dst.bucket = dst_bucket;
  dst.name = dst_name;
  const femu_json_val_t *custom = femu_json_object_get(doc, femu_slice_from_cstr("metadata"));
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT && custom->u.object_val.count > 0U) {
    /* A copy that names custom metadata starts from it; the source's tokens do not follow. */
    dst.custom = NULL;
    dst.custom_count = 0U;
    dst.download_tokens = femu_slice_from_cstr("");
  }
  const char *refusal = se_apply_patch(c, &dst, doc, SE_PATCH_COPY);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  dst.public_read = false;
  se_acl_request(c, &dst, "destinationPredefinedAcl", true, doc);
  femu_slice_t bytes;
  if (!se_object_bytes(c, &src, &bytes)) return se_oom(c);
  if (!se_upload_guard(c, dst_bucket, dst.name, &dst_pre)) return true;
  if (!se_finish_new(c, &dst, bytes)) return se_oom(c);
  if (!se_put(c, &dst, SE_EV_FINALIZE, NULL)) return true;
  femu_slice_t json;
  if (!se_gcs_json(&dst, c->host, c->arena, &json)) return se_oom(c);
  /* Production names the owner of an object it copied (`copy_response`); the official emulator has no such member. */
  if (c->strict && json.len > 0U) {
    json = se_fmt(c, "%.*s,\"owner\":{\"entity\":\"user-fireemu\"}}", (int)json.len - 1, (const char *)json.ptr);
    if (json.len == 0U) return se_oom(c);
  }
  if (!rewrite) return se_reply_json(c, 200U, json);
  femu_slice_t out = se_fmt(c,
                            "{\"kind\":\"storage#rewriteResponse\",\"totalBytesRewritten\":\"%" PRIu64
                            "\",\"objectSize\":\"%" PRIu64 "\",\"done\":true,\"resource\":%.*s}",
                            dst.size, dst.size, (int)json.len, (const char *)json.ptr);
  if (out.len == 0U) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

static void se_put_bucket_stub(se_ctx_t *c, femu_sbuf_t *b, femu_slice_t bucket, const femu_st_bucket_conf_t *conf) {
  char now_ms[40];
  se_time_ms(se_now_rfc3339(c), now_ms);
  (void)femu_sbuf_puts(b, "{\"kind\":\"storage#bucket\",\"name\":");
  (void)femu_sbuf_put_json_str(b, bucket);
  se_put_field(b, "id", bucket);
  se_put_field(b, "selfLink", se_fmt(c, "http://%.*s/v1/b/%.*s", (int)c->host.len, (const char *)c->host.ptr,
                                     (int)bucket.len, (const char *)bucket.ptr));
  se_put_field(b, "timeCreated", femu_slice_from_cstr(now_ms));
  se_put_field(b, "updated", femu_slice_from_cstr(now_ms));
  se_put_field(b, "projectNumber", femu_slice_from_cstr("000000000000"));
  se_put_field(b, "metageneration", femu_slice_from_cstr("1"));
  se_put_field(b, "location", femu_slice_from_cstr("US"));
  se_put_field(b, "storageClass", femu_slice_from_cstr("STANDARD"));
  se_put_field(b, "etag", femu_slice_from_cstr("===="));
  se_put_field(b, "locationType", femu_slice_from_cstr("multi-region"));
  if (conf->versioning >= 0) {
    (void)femu_sbuf_puts(b, conf->versioning > 0 ? ",\"versioning\":{\"enabled\":true}" : ",\"versioning\":{\"enabled\":false}");
  }
  (void)femu_sbuf_put_byte(b, '}');
}

static bool se_put_bucket_resource(se_ctx_t *c, femu_sbuf_t *b, femu_slice_t bucket) {
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf)) return false;
  se_put_bucket_stub(c, b, bucket, &conf);
  return true;
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *names;
  size_t count, cap;
  bool failed;
} se_bucket_scan_t;

static bool se_collect_bucket(se_bucket_scan_t *scan, femu_slice_t bucket) {
  if (scan->names != NULL && femu_slice_eq(scan->names[scan->count - 1U], bucket)) return true;
  if (scan->count == scan->cap) {
    size_t bytes = 16U * sizeof(*scan->names);
    if (scan->names != NULL && __builtin_mul_overflow(scan->cap, 2U * sizeof(*scan->names), &bytes)) {
      scan->failed = true;
      return false;
    }
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(scan->arena, bytes);
    if (names == NULL) {
      scan->failed = true;
      return false;
    }
    if (scan->names != NULL) memcpy(names, scan->names, scan->count * sizeof(*names));
    scan->names = names;
    scan->cap = bytes / sizeof(*names);
  }
  /* These are slices of the store's keys, which remain live throughout this read-only request. */
  scan->names[scan->count++] = bucket;
  return true;
}

static bool se_bucket_object_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  if (key.len < 5U || memcmp(key.ptr, "obj/", 4U) != 0) return true;
  size_t end = 4U;
  while (end < key.len && key.ptr[end] != '/') end++;
  return se_collect_bucket((se_bucket_scan_t *)raw, femu_slice_from_bytes(key.ptr + 4U, end - 4U));
}

static bool se_bucket_config_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  se_bucket_scan_t *scan = (se_bucket_scan_t *)raw;
  femu_st_bucket_conf_t conf;
  if (!femu_st_bucket_conf_parse(val, scan->arena, &conf)) {
    scan->failed = true;
    return false;
  }
  /* The `bkt/` range supplies the name. Both true and false establish bucket presence. */
  return conf.uniform_access < 0 || se_collect_bucket(scan, femu_slice_from_bytes(key.ptr + 4U, key.len - 4U));
}

static int se_cmp_bucket_names(const void *lhs, const void *rhs) {
  return femu_slice_cmp(*(const femu_slice_t *)lhs, *(const femu_slice_t *)rhs);
}

/* `gcs_list_buckets`: the default bucket, followed by the name-sorted union of live-object buckets and buckets
 * with uniform bucket-level access configured. Under strict, configured declarations follow those store names. */
static bool se_gcs_buckets(se_ctx_t *c) {
  const femu_storage_settings_t *settings = c->svc->storage_settings;
  femu_slice_t def = se_fmt(c, "%.*s.%s", (int)c->project.len, (const char *)c->project.ptr,
                            femu_storage_default_suffix(c->strict, settings));
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#buckets\",\"items\":[");
  if (!se_put_bucket_resource(c, &b, def)) return se_oom(c);
  se_bucket_scan_t scan = {.arena = c->arena};
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("obj/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("obj0")}, false, 0U, 0U,
                              se_bucket_object_cb, &scan);
  if (scan.failed) return se_oom(c);
  (void)femu_btree_range_scan(&c->svc->storage_store,
                              (femu_range_bound_t){FEMU_BOUND_INCLUDED, femu_slice_from_cstr("bkt/")},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("bkt0")}, false, 0U, 0U,
                              se_bucket_config_cb, &scan);
  if (scan.failed) return se_oom(c);
  if (scan.names != NULL) qsort(scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names);
  femu_slice_t previous = def;
  for (size_t i = 0U; i < scan.count; i++) {
    femu_slice_t name = scan.names[i];
    if (femu_slice_eq(name, def) || femu_slice_eq(name, previous)) continue;
    previous = name;
    (void)femu_sbuf_put_byte(&b, ',');
    if (!se_put_bucket_resource(c, &b, name)) return se_oom(c);
  }
  if (c->strict && settings != NULL) {
    /* `declared_config_buckets`: both lists merged in name order, each name once. */
    femu_slice_t last = femu_slice_from_bytes(NULL, 0U);
    for (;;) {
      femu_slice_t next = femu_slice_from_bytes(NULL, 0U);
      const femu_storage_names_t *lists[2] = {&settings->buckets, &settings->public_buckets};
      for (size_t l = 0U; l < 2U; l++) {
        for (size_t i = 0U; i < lists[l]->count; i++) {
          femu_slice_t name = lists[l]->items[i];
          if (last.ptr != NULL && femu_slice_cmp(name, last) <= 0) continue;
          if (next.ptr == NULL || femu_slice_cmp(name, next) < 0) next = name;
        }
      }
      if (next.ptr == NULL) break;
      last = next;
      if (femu_slice_eq(next, def) ||
          (scan.names != NULL && bsearch(&next, scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names) != NULL)) {
        continue;
      }
      (void)femu_sbuf_put_byte(&b, ',');
      if (!se_put_bucket_resource(c, &b, next)) return se_oom(c);
    }
  }
  (void)femu_sbuf_puts(&b, "]}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* --- JSON API Dialect: the Bucket Resource (reference `gcs_bucket`, `bucket_resource`,
 * `add_recorded_bucket_members`, `gcs_bucket_delete`) --- */

/* The bucket resource: the stub the listing serves, plus the strict members production adds (`generation`, the
 * metageneration and its etag, `softDeletePolicy`, `iamConfiguration`, `satisfiesPZI`), the versioning state when it
 * was configured, and the labels. The framing orders the members as production writes them. */
static bool se_bucket_resource_json(se_ctx_t *c, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                    femu_slice_t *out) {
  if (!c->strict) {
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 512U + bucket.len * 2U);
    se_put_bucket_stub(c, &b, bucket, conf);
    return femu_sbuf_finish_arena(&b, out);
  }
  char now_ms[40], etag[24], num[32];
  femu_slice_t now = se_now_rfc3339(c);
  se_time_ms(now, now_ms);
  (void)femu_st_bucket_etag(conf->metageneration, etag, sizeof(etag));
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 768U + bucket.len * 2U);
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#bucket\",\"name\":");
  (void)femu_sbuf_put_json_str(&b, bucket);
  se_put_field(&b, "id", bucket);
  se_put_field(&b, "selfLink", se_fmt(c, "http://%.*s/v1/b/%.*s", (int)c->host.len, (const char *)c->host.ptr,
                                      (int)bucket.len, (const char *)bucket.ptr));
  se_put_field(&b, "timeCreated", femu_slice_from_cstr(now_ms));
  se_put_field(&b, "updated", femu_slice_from_cstr(now_ms));
  se_put_field(&b, "projectNumber", femu_slice_from_cstr("000000000000"));
  (void)snprintf(num, sizeof(num), "%" PRIu64, conf->metageneration);
  se_put_field(&b, "metageneration", femu_slice_from_cstr(num));
  se_put_field(&b, "location", femu_slice_from_cstr("US"));
  se_put_field(&b, "storageClass", femu_slice_from_cstr("STANDARD"));
  se_put_field(&b, "etag", femu_slice_from_cstr(etag));
  se_put_field(&b, "locationType", femu_slice_from_cstr("multi-region"));
  if (conf->versioning >= 0) {
    (void)femu_sbuf_puts(&b, conf->versioning > 0 ? ",\"versioning\":{\"enabled\":true}" : ",\"versioning\":{\"enabled\":false}");
  }
  const char *ubla = conf->uniform_access > 0 ? "true" : "false";
  (void)femu_sbuf_puts(&b, ",\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":");
  (void)femu_sbuf_puts(&b, ubla);
  (void)femu_sbuf_puts(&b, "},\"bucketPolicyOnly\":{\"enabled\":");
  (void)femu_sbuf_puts(&b, ubla);
  (void)femu_sbuf_puts(&b, "},\"publicAccessPrevention\":\"inherited\"}");
  __int128 nanos = femu_i128_to_native(c->now);
  (void)snprintf(num, sizeof(num), "%" PRIu64, (uint64_t)(nanos > 0 ? (uint64_t)nanos : 0ULL));
  se_put_field(&b, "generation", femu_slice_from_cstr(num));
  (void)femu_sbuf_puts(&b, ",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"604800\",\"effectiveTime\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(now_ms));
  (void)femu_sbuf_puts(&b, "},\"satisfiesPZI\":true");
  if (conf->label_count > 0U) {
    (void)femu_sbuf_puts(&b, ",\"labels\":{");
    for (size_t i = 0U; i < conf->label_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put_json_str(&b, conf->label_keys[i]);
      (void)femu_sbuf_put_byte(&b, ':');
      (void)femu_sbuf_put_json_str(&b, conf->label_values[i]);
    }
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return now.ptr != NULL && femu_sbuf_finish_arena(&b, out);
}

/* `parse_label_changes`: string values set a label and, in a patch, `null` removes one. `false` for any other
 * shape (the caller answers 400). */
static bool se_label_changes(se_ctx_t *c, const femu_json_val_t *v, bool patch, femu_st_bucket_conf_t *conf) {
  if (v->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_val_t *value = v->u.object_val.members[i].value;
    if (value->kind != FEMU_JSON_STRING && !(patch && value->kind == FEMU_JSON_NULL)) return false;
  }
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_member_t *m = &v->u.object_val.members[i];
    bool remove = m->value->kind == FEMU_JSON_NULL;
    if (!femu_st_bucket_conf_label(conf, m->key, remove ? femu_slice_from_cstr("") : m->value->u.str_val, remove,
                                   c->arena)) {
      return false;
    }
  }
  return true;
}

/* A `softDeletePolicy` production's provisioning sends: `{"retentionDurationSeconds": 0}` (or `"0"`) exactly. */
static bool se_zero_soft_delete(const femu_json_val_t *v) {
  if (v->kind != FEMU_JSON_OBJECT || v->u.object_val.count != 1U) return false;
  const femu_json_val_t *r = femu_json_object_get(v, femu_slice_from_cstr("retentionDurationSeconds"));
  return r != NULL && ((r->kind == FEMU_JSON_INT64 && r->u.int64_val == 0) ||
                       (r->kind == FEMU_JSON_STRING && se_is(r->u.str_val, "0")));
}

/* `buckets.delete`: 204 with an explicit zero length for a bucket that holds no object, live or noncurrent (its
 * configuration goes); 409 otherwise. A default or declared bucket still exists afterwards. */
static bool se_gcs_bucket_delete(se_ctx_t *c, femu_slice_t bucket) {
  if (se_bucket_has_objects(c, bucket) || se_bucket_has_versions(c, bucket)) {
    return se_gcs_err(c, 409U, femu_slice_from_cstr("The bucket you tried to delete is not empty."), "conflict");
  }
  femu_slice_t key;
  if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return se_oom(c);
  (void)femu_btree_remove(&c->svc->storage_store, key, NULL);
  se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

/* `GET`, `PATCH` and `DELETE /storage/v1/b/{bucket}` and `POST /storage/v1/b` (a creation, `create` true). `PATCH`
 * accepts `versioning.enabled`, `labels` and `iamConfiguration.uniformBucketLevelAccess.enabled`; any other field is
 * refused rather than ignored, so a caller never believes it configured something this store does not model.
 * `fields` narrows the answer. */
static bool se_gcs_bucket(se_ctx_t *c, femu_slice_t bucket, bool create) {
  femu_slice_t method = c->req->method;
  bool patch = se_is(method, "PATCH");
  if (!se_names_ok(c, bucket, NULL)) return true;
  if (!create && !se_bucket_exists(c, bucket)) {
    return se_gcs_err(c, 404U, femu_slice_from_cstr("The specified bucket does not exist."), "notFound");
  }
  if (se_is(method, "DELETE")) return se_gcs_bucket_delete(c, bucket);
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf)) return se_oom(c);
  if (patch || create) {
    const femu_json_val_t *doc = NULL;
    if (!se_parse_body_json(c, c->req->body, &doc)) return se_gcs_body_parse_error(c);
    if (doc->kind != FEMU_JSON_OBJECT) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid JSON payload"), "invalid");
    }
    int versioning = -1, uniform = create ? 0 : -1;
    for (size_t i = 0U; i < doc->u.object_val.count; i++) {
      femu_slice_t key = doc->u.object_val.members[i].key;
      const femu_json_val_t *value = doc->u.object_val.members[i].value;
      if (c->strict && se_is(key, "labels")) {
        if (!se_label_changes(c, value, patch, &conf)) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("labels must be an object of strings"), "invalid");
        }
        continue;
      }
      if (c->strict && se_is(key, "iamConfiguration")) {
        const femu_json_val_t *u = value->kind == FEMU_JSON_OBJECT
                                       ? femu_json_object_get(value, femu_slice_from_cstr("uniformBucketLevelAccess"))
                                       : NULL;
        const femu_json_val_t *e = u != NULL && u->kind == FEMU_JSON_OBJECT
                                       ? femu_json_object_get(u, femu_slice_from_cstr("enabled"))
                                       : NULL;
        if (e == NULL || e->kind != FEMU_JSON_BOOL) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("uniformBucketLevelAccess must have a boolean enabled"),
                            "invalid");
        }
        uniform = e->u.bool_val ? 1 : 0;
        continue;
      }
      if (create && ((se_is(key, "location") && value->kind == FEMU_JSON_STRING && se_is(value->u.str_val, "US-CENTRAL1")) ||
                     (se_is(key, "softDeletePolicy") && se_zero_soft_delete(value)) || se_is(key, "name"))) {
        continue;
      }
      if (!se_is(key, "versioning")) {
        return se_gcs_err(c, 400U, se_fmt(c, "unsupported bucket field: %.*s", (int)key.len, (const char *)key.ptr),
                          "invalid");
      }
      const femu_json_val_t *enabled =
          value->kind == FEMU_JSON_OBJECT ? femu_json_object_get(value, femu_slice_from_cstr("enabled")) : NULL;
      if (enabled == NULL || enabled->kind != FEMU_JSON_BOOL || value->u.object_val.count != 1U) {
        return se_gcs_err(c, 400U, femu_slice_from_cstr("versioning must be an object with a boolean enabled"),
                          "invalid");
      }
      versioning = enabled->u.bool_val ? 1 : 0;
    }
    if (uniform >= 0) conf.uniform_access = uniform;
    if (versioning >= 0) conf.versioning = versioning;
    if (patch && c->strict) conf.metageneration++;
    if (!se_store_bucket_conf(c, bucket, &conf)) return se_oom(c);
  }
  femu_slice_t json, fields;
  if (!se_bucket_resource_json(c, bucket, &conf, &json)) return se_oom(c);
  if (se_q(c, "fields", &fields) && !femu_st_fields_project(json, fields, c->arena, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}

/* `POST /storage/v1/b?project=...` (`buckets.insert`, strict): the body names the bucket. */
static bool se_gcs_bucket_create(se_ctx_t *c) {
  const femu_json_val_t *doc = NULL;
  if (c->req->body.len == 0U || !se_parse_metadata_json(c, c->req->body, false, &doc)) return se_gcs_body_parse_error(c);
  const femu_json_val_t *name =
      doc->kind == FEMU_JSON_OBJECT ? femu_json_object_get(doc, femu_slice_from_cstr("name")) : NULL;
  if (name == NULL || name->kind != FEMU_JSON_STRING) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
  return se_gcs_bucket(c, name->u.str_val, true);
}

/* --- JSON API Dialect: Uploads --- */

static bool se_gcs_incomplete(se_ctx_t *c, femu_storage_upload_t *u) {
  if (u->received > 0U) {
    se_hdr_out(c, "range", se_fmt(c, "bytes=0-%zu", u->received - 1U));
    /* Strict: the checksums of the bytes held (reference `running_hashes`; production sends them with every 308 that
     * names a range, lean-v5). */
    if (c->strict) {
      uint8_t md5[16], crc[4];
      se_session_digests(u, md5, crc);
      femu_slice_t crc_text;
      if (femu_base64_std_encode(femu_slice_from_bytes(crc, 4U), c->arena, &crc_text) != FEMU_CRYPTO_OK) return se_oom(c);
      se_hdr_out(c, "x-goog-running-hash", se_fmt(c, "crc32c=%.*s", (int)crc_text.len, (const char *)crc_text.ptr));
      static const char k_hex[] = "0123456789abcdef";
      char hex[33];
      for (size_t i = 0U; i < 16U; i++) {
        hex[2U * i] = k_hex[md5[i] >> 4U];
        hex[2U * i + 1U] = k_hex[md5[i] & 15U];
      }
      hex[32] = '\0';
      se_hdr_out(c, "x-range-md5", se_fmt(c, "%s", hex));
    }
  }
  return se_reply(c, 308U, SE_CT_PLAIN, femu_slice_from_bytes(NULL, 0U));
}

static bool se_gcs_resumable_put(se_ctx_t *c, femu_slice_t bucket, femu_slice_t id) {
  /* Reference `gcs_resumable_put`: the app that started the session, then the `Content-Range`, then the session's
   * phase, and only then the bucket the URL names. */
  femu_storage_upload_t *u = se_find_session(c, true, id, bucket);
  bool own_bucket = u != NULL;
  if (!own_bucket) u = se_find_session_anywhere(c, true, id);
  if (u == NULL) return se_plain_status(c, 404U);
  if (!se_ac_may_continue(c, u)) return true;
  femu_slice_t range = femu_slice_from_cstr("");
  bool has_range = se_hdr(c, "content-range", &range);
  bool probe = false, star_zero = false, has_total = false;
  uint64_t start = 0ULL, end = 0ULL, total = 0ULL;
  /* `bytes START-*`/`*` is how `@google-cloud/storage` streams an object of unknown length in one request. */
  bool open_ended = has_range && parse_gcs_open_ended_range(range, &start, &has_total, &total);
  femu_slice_t trimmed = trim_ascii_ws(range);
  if (has_range && !open_ended &&
      (trimmed.len < 6U || memcmp(trimmed.ptr, "bytes ", 6U) != 0 ||
       !parse_gcs_content_range(range, &probe, &star_zero, &start, &end, &has_total, &total) ||
       end < start || end == UINT64_MAX)) {
    femu_sbuf_t message;
    femu_sbuf_init(&message, c->arena, 128U);
    (void)femu_sbuf_puts(&message, "invalid Content-Range ");
    (void)femu_sbuf_put_json_str(&message, range);
    femu_slice_t text;
    if (!femu_sbuf_finish_arena(&message, &text)) return se_oom(c);
    return se_gcs_err(c, 400U, text, "invalid");
  }
  /* A cancelled session answers 499 to a status query and to a chunk alike (recorded); only a finalized session has
   * an object to report, and a chunk sent into any other ended session is the bare 400. */
  if (u->state == FEMU_ST_UPLOAD_CANCELLED) return se_session_cancelled(c, u);
  bool status_check = has_range && (probe || star_zero);
  if (u->state == FEMU_ST_UPLOAD_DENIED || (u->state == FEMU_ST_UPLOAD_FINAL && !status_check)) {
    return se_plain_status(c, 400U);
  }
  if (!own_bucket) return se_plain_status(c, 404U);
  if (u->state == FEMU_ST_UPLOAD_FINAL) {
    se_obj_meta_t stored;
    bool found = false;
    if (!se_load(c, bucket, femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len), &stored, &found)) {
      return se_oom(c);
    }
    return found ? se_reply_gcs_object(c, &stored) : se_plain_status(c, 404U);
  }
  if (status_check) return se_gcs_incomplete(c, u);
  bool finite_span = has_range && !open_ended;
  if (finite_span && end - start + 1ULL != (uint64_t)c->req->body.len) {
    return se_gcs_err(c, 400U, se_fmt(c, "Content-Range spans %" PRIu64 " bytes but the body has %zu",
                                    end - start + 1ULL, c->req->body.len), "invalid");
  }
  if (finite_span && has_total && end >= total) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Content-Range exceeds the declared total"), "invalid");
  }
  if (!has_range) {
    has_total = true;
    total = (uint64_t)c->req->body.len;
  }
  femu_slice_t size_mismatch = femu_slice_from_cstr("upload size mismatch");
  if (has_total) {
    if (total > femu_storage_object_limit(&c->svc->profile)) {
      return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
    }
    if (u->has_declared_total && total != u->declared_total) {
      return se_gcs_err(c, 400U, size_mismatch, "invalid");
    }
    u->has_declared_total = true;
    u->declared_total = total;
  }
  if (start > (uint64_t)u->received) {
    return se_gcs_err(c, 400U, se_fmt(c, "upload offset mismatch, expected %zu", u->received), "invalid");
  }
  bool finalize = !has_range || open_ended || (has_total && end + 1ULL == total);
  /* Retries may cover retained bytes. Only the unseen suffix can affect the object or its digests. */
  size_t overlap = (size_t)femu_storage_replay_prefix((uint64_t)u->received, start, (uint64_t)c->req->body.len);
  femu_slice_t chunk = femu_slice_from_bytes(NULL, 0U);
  if (overlap < c->req->body.len) {
    chunk = femu_slice_from_bytes(c->req->body.ptr + overlap, c->req->body.len - overlap);
  }
  uint64_t declared_next;
  if (chunk.len > 0U && u->has_declared_total &&
      FemuStorageAuthSpec_st_resumable_chunk_step((uint64_t)u->received, (uint64_t)u->received, (uint64_t)chunk.len,
                                                 u->declared_total, &declared_next) != 0U) {
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    u->received = 0U;
    return se_gcs_err(c, 400U, size_mismatch, "invalid");
  }
  se_session_mark_t mark = se_session_mark(u);
  upload_append_result_t appended = se_session_append(c, u, chunk, &mark);
  if (appended != UPLOAD_APPENDED) return se_append_refusal(c, u, appended);
  if (!finalize) return se_gcs_incomplete(c, u);
  if (u->has_declared_total && (uint64_t)u->received != u->declared_total) {
    se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    u->received = 0U;
    return se_gcs_err(c, 400U, size_mismatch, "invalid");
  }
  se_obj_meta_t m;
  if (!se_session_meta(c, u, &m)) return se_oom(c);
  /* The session URL carries the start's query, so its guards are read again at finalization. */
  se_pre_t pre;
  if (!se_preconditions(c, "if", &pre) || !se_upload_guard(c, m.bucket, m.name, &pre)) return true;
  se_acl_request(c, &m, "predefinedAcl", false, NULL);
  if (!se_session_hashes_hold(c, u, true)) return true;
  (void)se_gcs_commit(c, &m, femu_slice_from_bytes(NULL, 0U), u);
  if (*c->status == 200U) se_close_session(c, u, FEMU_ST_UPLOAD_FINAL);
  se_session_rollback(c, u, &mark);
  return true;
}

static bool se_gcs_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t method = c->req->method, id = femu_slice_from_cstr("");
  bool supplied_id = se_q(c, "upload_id", &id);
  if (se_is(method, "DELETE")) {
    if (!supplied_id) return se_plain_status(c, 400U);
    femu_storage_upload_t *u = se_find_session(c, true, id, bucket);
    if (u == NULL) return se_plain_status(c, 404U);
    if (!se_ac_may_continue(c, u)) return true;
    /* A session that finished is not cancelled (reference `cancel_upload`: `UploadFinalized`); a cancelled one
     * answers the 499 again. */
    if (u->state == FEMU_ST_UPLOAD_FINAL || u->state == FEMU_ST_UPLOAD_DENIED) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("upload already finalized"), "invalid");
    }
    if (u->state == FEMU_ST_UPLOAD_ACTIVE) se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    return se_session_cancelled(c, u);
  }
  bool has_id = supplied_id && id.len > 0U;
  if (se_is(method, "PUT") || has_id) {
    if (!has_id) return se_plain_status(c, 400U);
    return se_gcs_resumable_put(c, bucket, id);
  }
  femu_slice_t upload_type = femu_slice_from_cstr(""), name = femu_slice_from_cstr("");
  (void)se_q(c, "uploadType", &upload_type);
  bool has_name = se_q(c, "name", &name) && name.len > 0U;
  femu_slice_t content_type = femu_slice_from_cstr("");
  se_obj_meta_t m;
  femu_slice_t bytes = c->req->body;
  bool from_data_part = false;
  const femu_json_val_t *doc = NULL;
  bool resumable = se_is(upload_type, "resumable");
  if (resumable) {
    if (!se_parse_metadata_json(c, c->req->body, false, &doc))
      return c->strict ? se_gcs_parse_error(c) : se_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid");
  } else if (se_is(upload_type, "multipart")) {
    femu_slice_t boundary, meta_part, media_ct;
    (void)se_fwd(c, "content-type", &content_type);
    bool bounded = extract_multipart_boundary(content_type, &boundary);
    bool typed;
    bool split = bounded && parse_multipart_two_parts(c->req->body, boundary, &meta_part, &media_ct, &bytes, &typed);
    if (split && !typed) return se_fb_err(c, 400U, femu_slice_from_cstr(k_storage_missing_part_type));
    if (!split || meta_part.len == 0U || !se_parse_metadata_json(c, meta_part, false, &doc)) {
      if (c->strict && bounded && !split) {
        /* Production (recorded, lean-v4; reference `gcs_upload`): a body that is not two parts is
         * `invalidPayloadSize` with the part count. */
        size_t parts = se_multipart_part_count(c->req->body, boundary);
        if (parts != 2U) {
          return se_gcs_err(c, 400U, se_fmt(c, "Payload size invalid. Expected 2-3 payloads. Actual size: %zu", parts),
                            "invalidPayloadSize");
        }
      }
      femu_slice_t word;
      if (c->strict && split && se_bare_word_after_brace(meta_part, &word)) {
        /* The one malformed metadata part recorded (lean-v4, lean-v5: `{invalid-json`): the JSON API parser's
         * message, typed `text/html`, with the text after the brace and a caret under its end. */
        femu_slice_t message;
        if (!femu_json_esf_render_storage_eof(word, c->arena, &message)) return se_oom(c);
        (void)se_prod_gcs_err(c, 400U, message, "invalid", NULL, NULL);
        *c->ct = "text/html; charset=UTF-8";
        return true;
      }
      return se_fb_err(c, 400U, femu_slice_from_cstr("Unexpected number of parts in request body"));
    }
    /* Production falls back to the data part when the resource does not name a type. */
    content_type = c->strict ? media_ct : femu_slice_from_cstr("");
    from_data_part = c->strict;
  }
  if (doc != NULL && !has_name) {
    const femu_json_val_t *jname = femu_json_object_get(doc, femu_slice_from_cstr("name"));
    if (jname != NULL && jname->kind == FEMU_JSON_STRING && jname->u.str_val.len > 0U) {
      name = jname->u.str_val;
      has_name = true;
    }
  }
  if (!has_name) return se_plain_status(c, 400U);
  /* The official emulator drops one leading `/` of an uploaded name; production keeps `/x` and `x` apart (recorded,
   * STORAGE-RULES-S9; reference `gcs_upload` `strip_leading`), and so does strict. */
  if (!c->strict && name.len > 1U && name.ptr[0] == '/') name = femu_slice_from_bytes(name.ptr + 1U, name.len - 1U);
  if (!se_upload_name_ok(c, bucket, name, false)) return true;
  if (doc != NULL) {
    const femu_json_val_t *jct = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    if (jct != NULL && jct->kind == FEMU_JSON_STRING) {
      content_type = femu_slice_from_cstr("");
      from_data_part = false;
    } else if (resumable) {
      (void)se_fwd(c, "x-upload-content-type", &content_type);
    } else if (!from_data_part) {
      (void)se_fwd(c, "x-upload-content-type", &content_type);
    }
  } else {
    (void)se_fwd(c, "content-type", &content_type);
  }
  if (resumable && !se_session_metadata_ok(c, doc, true, content_type)) return true;
  se_pre_t pre;
  if (!se_preconditions(c, "if", &pre)) return true;
  if (!femu_storage_content_type_fits(from_data_part, content_type.len) || !se_header_safe(content_type)) {
    content_type = femu_slice_from_cstr("");
    from_data_part = false;
  }
  if (resumable) {
    se_hashes_t declared;
    if (!se_session_declared(c, doc, true, &declared)) return true;
    femu_storage_upload_t *u = se_open_session(c, true, bucket, name, content_type, trim_ascii_ws(c->req->body));
    if (u == NULL) return se_gcs_err(c, 429U, femu_slice_from_cstr("too many uploads in progress"), "rateLimitExceeded");
    se_session_expect(u, &declared);
    /* Strict keeps the starter's origin for the session's 499 (reference `set_upload_origin`); one that does not fit
     * is not kept. */
    femu_slice_t starter_origin = femu_slice_from_cstr("");
    if (c->strict && se_hdr(c, "origin", &starter_origin) && se_header_safe(starter_origin)) {
      (void)se_slot_set_text(u->origin, sizeof(u->origin), &u->origin_len, starter_origin);
    }
    se_hdr_out(c, "location",
               se_fmt(c, "http://%.*s/upload/storage/v1/b/%.*s/o?%.*s&upload_id=%s", (int)c->host.len,
                      (const char *)c->host.ptr, (int)bucket.len, (const char *)bucket.ptr,
                      (int)c->req->query_raw.len, (const char *)c->req->query_raw.ptr, u->upload_id));
    return se_plain_text(c, 200U, "");
  }
  se_new_meta(&m, bucket, name);
  const char *refusal = se_apply_patch(c, &m, doc, SE_PATCH_UPLOAD);
  if (refusal != NULL) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  if (content_type.len > 0U || from_data_part) m.content_type = content_type;
  if (!se_hashes_verified(c, doc, bytes)) return true;
  se_acl_request(c, &m, "predefinedAcl", false, doc);
  if ((uint64_t)bytes.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  if (!se_upload_guard(c, bucket, name, &pre)) return true;
  return se_gcs_commit(c, &m, bytes, NULL);
}

/* --- XML API: signed URLs and the anonymous read (strict) ---
 *
 * Reference `storage.rs` `xml_read_admission`, `xml_style_put`, `xml_style_delete`, `judged_signed_url`,
 * `check_signed_headers`, `check_content_length_range` and `verify_signed_url`. */

/* The headers the reference's storage server forwards to the handler (`storage_server.rs` `FORWARDED_HEADERS`, the
 * App Check header aside), plus the V4 payload hash. A header outside the list is absent to the handler. */
static const char *const k_se_forwarded[] = {
    "cache-control", "content-disposition", "content-encoding", "content-language",
    "authorization",       "content-type",           "content-range",
    "x-goog-content-length-range", "range",          "x-goog-hash",
    "content-md5",         "x-goog-upload-protocol", "x-goog-upload-command",
    "x-goog-upload-offset", "x-http-method-override", "x-goog-upload-header-content-type",
    "x-goog-upload-header-content-length", "x-upload-content-type", "x-upload-content-length",
    "origin",              "sec-fetch-site",         "sec-fetch-mode",
    "sec-fetch-dest",      "referer",                "cookie",
    "x-goog-api-client", "x-goog-content-sha256", "x-goog-storage-class"};

/* `StorageRequest::header`: a forwarded header's value; a repeated one reads as empty. A value that is not text is
 * absent, except `Authorization` and the browser metadata, which are kept as they are. */
static bool se_fwd_header(const se_ctx_t *c, femu_slice_t lower, femu_slice_t *out) {
  bool forwarded = lower.len > 12U && memcmp(lower.ptr, "x-goog-meta-", 12U) == 0;
  for (size_t i = 0U; i < sizeof(k_se_forwarded) / sizeof(k_se_forwarded[0]) && !forwarded; i++) {
    forwarded = se_is(lower, k_se_forwarded[i]);
  }
  if (!forwarded) return false;
  size_t seen = 0U;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_slice_t name = c->req->headers[i].name;
    bool same = name.len == lower.len;
    for (size_t k = 0U; same && k < name.len; k++) {
      uint8_t ch = name.ptr[k];
      if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + 32U);
      same = ch == lower.ptr[k];
    }
    if (!same) continue;
    if (seen++ == 0U) value = c->req->headers[i].value;
  }
  if (seen == 0U) return false;
  if (seen > 1U) {
    *out = femu_slice_from_cstr("");
    return true;
  }
  bool kept_raw = se_is(lower, "authorization") || se_is(lower, "origin") || se_is(lower, "sec-fetch-site") ||
                  se_is(lower, "sec-fetch-dest") || se_is(lower, "referer") || se_is(lower, "cookie");
  if (!kept_raw && !se_header_text(value)) return false;
  *out = value;
  return true;
}

static bool se_fwd(const se_ctx_t *c, const char *lower, femu_slice_t *out) {
  return se_fwd_header(c, femu_slice_from_cstr(lower), out);
}

/* The headers a V4 signature sees: the forwarded ones and `host`. */
static bool se_signed_header_value(void *ctx, femu_slice_t lower, femu_slice_t *out) {
  const se_ctx_t *c = (const se_ctx_t *)ctx;
  if (se_is(lower, "host")) return se_hdr(c, "host", out);
  return se_fwd_header(c, lower, out);
}

static bool se_sbuf_slice(femu_sbuf_t *b, femu_slice_t s) { return femu_sbuf_put(b, s.ptr, s.len); }

/* Rust's `{:?}` of a string: quoted, with `"`, `\`, NUL, tab, line feed and carriage return escaped and any other
 * control character as `\u{..}`. */
static femu_slice_t se_debug_quote(se_ctx_t *c, femu_slice_t s) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, s.len + 2U);
  (void)femu_sbuf_put_byte(&b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    char esc[12];
    if (ch == '"' || ch == '\\') {
      (void)snprintf(esc, sizeof(esc), "\\%c", (char)ch);
    } else if (ch == 0U) {
      (void)snprintf(esc, sizeof(esc), "\\0");
    } else if (ch == '\t') {
      (void)snprintf(esc, sizeof(esc), "\\t");
    } else if (ch == '\n') {
      (void)snprintf(esc, sizeof(esc), "\\n");
    } else if (ch == '\r') {
      (void)snprintf(esc, sizeof(esc), "\\r");
    } else if (ch < 0x20U || ch == 0x7FU) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else if (femu_storage_debug_c1(s.ptr, s.len, i)) {
      i++;
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)s.ptr[i]);
    } else {
      esc[0] = (char)ch;
      esc[1] = '\0';
    }
    (void)femu_sbuf_puts(&b, esc);
  }
  (void)femu_sbuf_put_byte(&b, '"');
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return femu_slice_from_cstr("\"\"");
  return out;
}

/* `xml_error`: the XML API's error document. */
static bool se_xml_error(se_ctx_t *c, uint16_t status, const char *code, const char *message, femu_slice_t details,
                         bool has_details) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 256U + details.len);
  (void)femu_sbuf_puts(&b, "<?xml version='1.0' encoding='UTF-8'?><Error><Code>");
  (void)femu_sbuf_puts(&b, code);
  (void)femu_sbuf_puts(&b, "</Code><Message>");
  (void)se_sbuf_slice(&b, femu_storage_xml_escape(femu_slice_from_cstr(message), c->arena));
  (void)femu_sbuf_puts(&b, "</Message>");
  if (has_details) {
    (void)femu_sbuf_puts(&b, "<Details>");
    (void)se_sbuf_slice(&b, femu_storage_xml_escape(details, c->arena));
    (void)femu_sbuf_puts(&b, "</Details>");
  }
  (void)femu_sbuf_puts(&b, "</Error>");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, "application/xml; charset=UTF-8", out);
}

static bool se_xml_error_text(se_ctx_t *c, uint16_t status, const char *code, const char *message, const char *details) {
  return se_xml_error(c, status, code, message, femu_slice_from_cstr(details != NULL ? details : ""), details != NULL);
}

/* An XML error document with one more element before `</Error>`. */
static bool se_xml_error_with(se_ctx_t *c, uint16_t status, const char *code, const char *message, const char *details,
                              femu_slice_t extra) {
  (void)se_xml_error_text(c, status, code, message, details);
  femu_slice_t body = *c->body;
  if (body.len < 8U) return true;
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, body.len + extra.len);
  (void)femu_sbuf_put(&b, body.ptr, body.len - 8U);
  (void)se_sbuf_slice(&b, extra);
  (void)femu_sbuf_puts(&b, "</Error>");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  *c->body = out;
  return true;
}

/* `has_bearer_credential`: an `Authorization: Bearer <token>` whose token is not blank. */
static bool se_has_bearer_credential(const se_ctx_t *c) {
  femu_slice_t v;
  if (!se_fwd(c, "authorization", &v) || v.len < 7U || memcmp(v.ptr, "Bearer ", 7U) != 0) return false;
  return trim_ascii_ws(femu_slice_from_bytes(v.ptr + 7U, v.len - 7U)).len > 0U;
}

/* `has_client_library_marker`: a Google client library's `x-goog-api-client`, not blank. */
static bool se_has_client_library_marker(const se_ctx_t *c) {
  femu_slice_t v;
  return se_fwd(c, "x-goog-api-client", &v) && trim_ascii_ws(v).len > 0U;
}

/* `refuse_conflicting_signing_parameter`. `false` after writing the refusal. */
static bool se_no_conflicting_signing_parameter(se_ctx_t *c, const femu_st_query_t *q) {
  if (!c->strict || !femu_storage_conflicting_signing_parameter(q)) return true;
  (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid argument.",
                          "A signed URL parameter is given more than once with different values.");
  return false;
}

static int64_t se_unix_seconds(femu_i128_t at) {
  __int128 n = femu_i128_to_native(at);
  __int128 s = n / (__int128)1000000000;
  if (n % (__int128)1000000000 < 0) s--;
  if (s > (__int128)INT64_MAX) return INT64_MAX;
  if (s < (__int128)INT64_MIN) return INT64_MIN;
  return (int64_t)s;
}

/* `judged_signed_url`: the verdict at the emulator clock, unless `daemon.callerTimes: clockOrWall` finds the URL valid
 * at wall time. A time-dependent refusal under `clockOrWall` carries a note naming both times. */
static femu_st_signed_url_t se_judged_signed_url(se_ctx_t *c, const femu_st_query_t *q, const char **details,
                                                 femu_slice_t *note) {
  *note = femu_slice_from_cstr("");
  femu_st_signed_url_t at_clock = femu_storage_check_signed_url(q, se_unix_seconds(c->now), details);
  if (at_clock == FEMU_ST_SIGNED_VALID || at_clock == FEMU_ST_SIGNED_ABSENT) return at_clock;
  if (c->svc->profile.caller_times_clock) return at_clock;
  int64_t wall_nanos = femu_storage_wall_nanos();
  femu_i128_t wall = femu_i128_from_sec_nanos(wall_nanos / 1000000000LL, (uint32_t)(wall_nanos % 1000000000LL));
  const char *wall_details = NULL;
  if (femu_storage_check_signed_url(q, se_unix_seconds(wall), &wall_details) == FEMU_ST_SIGNED_VALID) {
    return FEMU_ST_SIGNED_VALID;
  }
  bool time_dependent = at_clock == FEMU_ST_SIGNED_EXPIRED || strcmp(*details, FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE) == 0;
  char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
  if (time_dependent && femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
      femu_format_rfc3339(wall, false, wall_text, NULL) == FEMU_CLOCK_OK) {
    *note = se_fmt(c, " Fireemu: judged against the emulator clock (%s) and wall time (%s).", clock_text, wall_text);
  }
  return at_clock;
}

/* `with_note`: `details` followed by the clock note, when there is one. */
static femu_slice_t se_with_note(se_ctx_t *c, femu_slice_t details, femu_slice_t note) {
  if (note.len == 0U) return details;
  return se_fmt(c, "%.*s%.*s", (int)details.len, (const char *)details.ptr, (int)note.len, (const char *)note.ptr);
}

/* The time-based refusals every XML route shares (`ExpiredToken` with `expired`, `InvalidArgument` with the details).
 * `false` after writing one. */
static bool se_signed_url_refusal(se_ctx_t *c, femu_st_signed_url_t judged, const char *details, femu_slice_t note,
                                  femu_slice_t expired) {
  if (judged == FEMU_ST_SIGNED_EXPIRED) {
    (void)se_xml_error(c, 400U, "ExpiredToken", "Invalid argument.", se_with_note(c, expired, note), true);
    return false;
  }
  if (judged == FEMU_ST_SIGNED_INVALID) {
    (void)se_xml_error(c, 400U, "InvalidArgument", "Invalid argument.",
                       se_with_note(c, femu_slice_from_cstr(details), note), true);
    return false;
  }
  return true;
}

/* `verify_signed_url` (strict, with a key registered): 403 `SignatureDoesNotMatch` with the string to sign and the
 * canonical request the server calculated. `false` after writing it. */
static bool se_signature_verifies(se_ctx_t *c) {
  const femu_storage_settings_t *keys = c->svc->storage_settings;
  if (!c->strict || keys == NULL || keys->key_count == 0U) return true;
  femu_slice_t to_sign = femu_slice_from_cstr(""), canonical = femu_slice_from_cstr("");
  femu_st_verdict_t v = femu_storage_verify_v4(keys, c->req->method, c->req->path_raw, c->req->query_raw,
                                               se_signed_header_value, c, c->arena, &to_sign, &canonical);
  if (v == FEMU_ST_VERDICT_NOT_V4) return true;
  if (v == FEMU_ST_VERDICT_VALID && femu_storage_v4_body_matches(canonical, c->req->body)) return true;
  femu_slice_t s1 = femu_storage_xml_escape(to_sign, c->arena), s2 = femu_storage_xml_escape(canonical, c->arena);
  (void)se_xml_error_with(c, 403U, "SignatureDoesNotMatch", "Access denied.",
                          "The request signature we calculated does not match the signature you provided. Check your "
                          "Google secret key and signing method.",
                          se_fmt(c, "<StringToSign>%.*s</StringToSign><CanonicalRequest>%.*s</CanonicalRequest>",
                                 (int)s1.len, (const char *)s1.ptr, (int)s2.len, (const char *)s2.ptr));
  return false;
}

/* `malformed_header`. */
static bool se_malformed_header(se_ctx_t *c, const char *reason, femu_slice_t header) {
  femu_slice_t escaped = femu_storage_xml_escape(header, c->arena);
  return se_xml_error_with(c, 400U, "MalformedSecurityHeader", "Invalid argument.",
                           (const char *)se_fmt(c, "Your request has a malformed header. %s", reason).ptr,
                           se_fmt(c, "<ParameterName>%.*s</ParameterName>", (int)escaped.len, (const char *)escaped.ptr));
}

static femu_slice_t se_ascii_lower(se_ctx_t *c, femu_slice_t s) {
  uint8_t *p = (uint8_t *)femu_arena_alloc(c->arena, s.len + 1U);
  if (p == NULL) return femu_slice_from_cstr("");
  for (size_t i = 0U; i < s.len; i++) p[i] = (s.ptr[i] >= 'A' && s.ptr[i] <= 'Z') ? (uint8_t)(s.ptr[i] + 32U) : s.ptr[i];
  p[s.len] = '\0';
  return femu_slice_from_bytes(p, s.len);
}

/* `check_signed_headers` (strict: every spelling of `X-Goog-SignedHeaders`, in the byte order of the spellings and
 * the query order within one). `false` after writing the refusal. */
static bool se_signed_headers_present(se_ctx_t *c, const femu_st_query_t *q) {
  size_t order[64];
  size_t lists = 0U;
  /* The emulator profile reads the one list `query_params` keeps: the last `X-Goog-SignedHeaders`, spelt exactly
   * (reference `canonical_signed_header_list`). Strict reads every spelling and repeat (`signed_header_lists`). */
  if (!c->strict) {
    for (size_t i = q->count; i > 0U; i--) {
      if (se_is(q->names[i - 1U], "X-Goog-SignedHeaders")) {
        order[0] = i - 1U;
        lists = 1U;
        break;
      }
    }
  }
  for (size_t i = 0U; c->strict && i < q->count && lists < 64U; i++) {
    femu_slice_t n = q->names[i];
    if (n.len != 20U || !ascii_ieq_cstr(n, "x-goog-signedheaders")) continue;
    size_t at = lists++;
    while (at > 0U && femu_slice_cmp(q->names[order[at - 1U]], n) > 0) {
      order[at] = order[at - 1U];
      at--;
    }
    order[at] = i;
  }
  bool range_unsigned = false;
  for (size_t l = 0U; l < lists; l++) {
    femu_slice_t list = q->values[order[l]];
    bool names_range = false;
    size_t st = 0U;
    for (size_t k = 0U; k <= list.len; k++) {
      if (k < list.len && list.ptr[k] != ';') continue;
      femu_slice_t header = femu_slice_from_bytes(list.ptr + st, k - st);
      st = k + 1U;
      if (header.len == 0U) {
        (void)se_xml_error_text(c, 400U, "InvalidArgument", "Missing signed header.", NULL);
        return false;
      }
      femu_slice_t lower = se_ascii_lower(c, header), unused;
      names_range = names_range || se_is(lower, "x-goog-content-length-range");
      if (!se_is(header, "host") && !se_fwd_header(c, lower, &unused)) {
        (void)se_malformed_header(c, "Header was included in signedheaders, but not in the request.", lower);
        return false;
      }
    }
    range_unsigned = range_unsigned || !names_range;
  }
  femu_slice_t unused;
  /* The emulator profile keeps accepting an unsigned range header: a local run has no signature to protect. */
  if (c->strict && range_unsigned && se_fwd(c, "x-goog-content-length-range", &unused)) {
    (void)se_malformed_header(c, "Header must be signed.", femu_slice_from_cstr("x-goog-content-length-range"));
    return false;
  }
  return true;
}

/* Rust's `u64::from_str` on a trimmed text. */
static bool se_parse_u64_trimmed(femu_slice_t s, uint64_t *out) {
  s = trim_ascii_ws(s);
  size_t i = 0U;
  if (i < s.len && s.ptr[i] == '+') i++;
  if (i == s.len) return false;
  uint64_t v = 0ULL;
  for (; i < s.len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
    uint64_t d = (uint64_t)(s.ptr[i] - '0');
    if (v > (UINT64_MAX - d) / 10ULL) return false;
    v = v * 10ULL + d;
  }
  *out = v;
  return true;
}

/* `check_content_length_range`: production's Policy Document wording for a body outside the range. `false` after
 * writing the refusal. */
static bool se_content_length_in_range(se_ctx_t *c) {
  femu_slice_t range;
  if (!se_fwd(c, "x-goog-content-length-range", &range)) return true;
  const uint8_t *comma = (const uint8_t *)memchr(range.ptr, ',', range.len);
  uint64_t min = 0ULL, max = 0ULL, length = (uint64_t)c->req->body.len;
  bool parsed = comma != NULL &&
                se_parse_u64_trimmed(femu_slice_from_bytes(range.ptr, (size_t)(comma - range.ptr)), &min) &&
                se_parse_u64_trimmed(femu_slice_from_bytes(comma + 1, range.len - (size_t)(comma - range.ptr) - 1U), &max);
  if (!parsed || min > max) {
    (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid content length range.", NULL);
    return false;
  }
  if (length > max) {
    (void)se_xml_error_text(c, 400U, "EntityTooLarge",
                            "Your proposed upload is larger than the maximum object size specified in your Policy "
                            "Document.",
                            "Content-length exceeds upper bound on range");
    return false;
  }
  if (length < min) {
    (void)se_xml_error_text(c, 400U, "EntityTooSmall",
                            "Your proposed upload is smaller than the minimum object size specified in your Policy "
                            "Document.",
                            "Content-length smaller than lower bound on range");
    return false;
  }
  return true;
}

/* `xml_read_admission` (strict). `false` after writing the refusal. */
static bool se_xml_read_admitted(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c) && false;
  if (!se_no_conflicting_signing_parameter(c, &q)) return false;
  const char *details = "";
  femu_slice_t note;
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_VALID) return se_signature_verifies(c);
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return false;
  if (se_has_bearer_credential(c) || se_has_client_library_marker(c) || se_public_read(c, bucket, name) ||
      femu_storage_settings_lists(c->svc->storage_settings, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, bucket)) {
    return true;
  }
  femu_slice_t quoted = se_debug_quote(c, bucket);
  (void)se_xml_error(
      c, 403U, "AccessDenied", "Access denied.",
      se_fmt(c,
             "Anonymous caller does not have storage.objects.get access to the Google Cloud Storage object. "
             "Permission 'storage.objects.get' denied on resource (or it may not exist). Fireemu: make the object "
             "public (file.makePublic(), predefinedAcl=publicRead or an allUsers READER ACL entry) or list the bucket "
             "%.*s in storage.publicBuckets, which stands for a bucket whose IAM grants allUsers the object viewer "
             "role.",
             (int)quoted.len, (const char *)quoted.ptr),
      true);
  return false;
}

/* `GET /{bucket}/{object}`: the official emulator serves any such path as that object's bytes; strict first admits
 * the caller as production would. */
static bool se_xml_style_get(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  /* `alt=media` types a missing object's answer as the JSON API's media read does (reference `xml_style_get`). */
  femu_slice_t alt = femu_slice_from_cstr("");
  bool media = se_q(c, "alt", &alt) && se_is(alt, "media");
  if (c->strict) {
    /* A name Cloud Storage cannot hold is not found before any permission check (reference `xml_style_get`). */
    if (femu_storage_bucket_violation(bucket) != NULL || se_object_name_violation(name) != NULL) {
      return se_gcs_no_such_object(c, bucket, name, media);
    }
    if (!se_xml_read_admitted(c, bucket, name)) return true;
  }
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, media);
  return se_send_media(c, &m);
}

#include "femu_storage_mpu.h"

/* `xml_style_put`: an upload, signed under strict. */
static bool se_xml_upload(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c);
  if (!se_no_conflicting_signing_parameter(c, &q)) return true;
  const char *details = "";
  femu_slice_t note;
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_EXPIRED) {
    femu_slice_t expired = femu_storage_v4_expiry_details(&q, c->arena);
    if (expired.len == 0U) expired = femu_slice_from_cstr("The provided token has expired.");
    (void)se_signed_url_refusal(c, judged, details, note, expired);
    return true;
  }
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr(""))) return true;
  if (judged == FEMU_ST_SIGNED_ABSENT && c->strict) {
    if (femu_storage_v4_signature_missing(&q)) {
      return se_xml_error_text(c, 400U, "MissingSecurityHeader", "Invalid argument.",
                               "Your request was missing a required header. Missing headers: x-goog-signature");
    }
    return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
  }
  if (!se_signed_headers_present(c, &q) || !se_signature_verifies(c) || !se_content_length_in_range(c)) return true;
  se_list_query_t params = {q.names, q.values, q.count};
  femu_slice_t ignored;
  if (se_list_param(&params, "uploadId", &ignored) || se_list_param(&params, "partNumber", &ignored) ||
      se_list_param(&params, "uploads", &ignored))
    return mpu_dispatch(c, bucket, name, &params);
  if (!se_is(c->req->method, "PUT")) return mpu_bad(c, "InvalidArgument");
  if (!se_upload_name_ok(c, bucket, name, false)) return true;
  if ((uint64_t)c->req->body.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  femu_slice_t content_type;
  /* The header's value becomes the object's type as sent, an empty one included (`req.header("content-type")`). */
  if (se_fwd(c, "content-type", &content_type) && femu_storage_content_type_fits(true, content_type.len) &&
      se_header_safe(content_type)) {
    m.content_type = content_type;
  }
  m.custom_defined = true;
  if (!se_finish_new(c, &m, c->req->body)) return se_oom(c);
  if (!se_put(c, &m, SE_EV_FINALIZE, NULL)) return true;
  /* What production sent with the 200 (recorded 2026-11-03). */
  uint8_t digest[16];
  st_md5_digest(c->req->body.ptr, c->req->body.len, digest);
  char md5_hex[33];
  for (size_t i = 0U; i < 16U; i++) (void)snprintf(md5_hex + 2U * i, 3U, "%02x", digest[i]);
  se_hdr_out(c, "etag", se_fmt(c, "\"%s\"", md5_hex));
  se_hdr_out(c, "x-goog-generation", se_fmt(c, "%llu", (unsigned long long)m.generation));
  se_hdr_out(c, "x-goog-metageneration", se_fmt(c, "%llu", (unsigned long long)m.metageneration));
  se_hdr_out(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s, md5=%.*s", (int)m.crc32c_b64.len, (const char *)m.crc32c_b64.ptr,
                                      (int)m.md5_b64.len, (const char *)m.md5_b64.ptr));
  se_hdr_out(c, "x-goog-stored-content-encoding",
             m.content_encoding.len > 0U ? m.content_encoding : femu_slice_from_cstr("identity"));
  se_hdr_out(c, "x-goog-stored-content-length", se_fmt(c, "%llu", (unsigned long long)m.size));
  return se_reply(c, 200U, "text/html; charset=UTF-8", femu_slice_from_bytes(NULL, 0U));
}

/* `xml_style_delete` (strict): 204 with `Content-Length: 0`, or `404 NoSuchKey`. */
static bool se_xml_style_delete(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c);
  if (!se_no_conflicting_signing_parameter(c, &q)) return true;
  const char *details = "";
  femu_slice_t note;
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_VALID && !se_signature_verifies(c)) return true;
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return true;
  if (judged == FEMU_ST_SIGNED_ABSENT && !(se_has_bearer_credential(c) || se_has_client_library_marker(c))) {
    return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
  }
  se_obj_meta_t m;
  bool found = false;
  if (femu_storage_bucket_violation(bucket) == NULL && se_object_name_violation(name) == NULL &&
      !se_load(c, bucket, name, &m, &found)) {
    return se_oom(c);
  }
  if (!found) {
    return se_xml_error(c, 404U, "NoSuchKey", "The specified key does not exist.",
                        se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                               (int)name.len, (const char *)name.ptr),
                        true);
  }
  if (!se_remove_live(c, &m, c->strict)) return true;
  se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

/* --- `POST /{bucket}`: the form upload (reference `form_upload`, both profiles) ---
 *
 * A `key` field names the object, the file part carries the bytes and its Content-Type, and header-named fields set
 * the metadata (`x-goog-meta-*` the custom map). Rules never run; the answer is a bare 204. Under strict the form must
 * carry a signed policy that holds (`judged_post_policy`) and the name follows the JSON API's upload refusals. */

/* `post_policy_refusal_with_note`. */
static bool se_post_policy_refusal(se_ctx_t *c, femu_st_policy_t fault, femu_slice_t detail, femu_slice_t note) {
  switch (fault) {
    case FEMU_ST_POLICY_UNSIGNED:
      return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.",
                               "Anonymous caller does not have storage.objects.create access to the Google Cloud Storage "
                               "object. Permission 'storage.objects.create' denied on resource (or it may not exist).");
    case FEMU_ST_POLICY_MALFORMED:
      return se_xml_error(c, 400U, "InvalidPolicyDocument", "The policy document is not valid.", detail, true);
    case FEMU_ST_POLICY_EXPIRED:
      return se_xml_error(c, 400U, "ExpiredToken", "Invalid argument.",
                          se_with_note(c, femu_slice_from_cstr("Policy expired."), note), true);
    case FEMU_ST_POLICY_CONDITION:
      return se_xml_error(c, 400U, "InvalidPolicyDocument",
                          "The content of the form does not meet the conditions specified in the policy document.",
                          se_fmt(c, "Policy Condition failed: %.*s", (int)detail.len, (const char *)detail.ptr), true);
    case FEMU_ST_POLICY_TOO_LARGE:
      return se_xml_error(c, 400U, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.",
                          femu_slice_from_cstr(""), false);
    case FEMU_ST_POLICY_TOO_SMALL:
      return se_xml_error(c, 400U, "EntityTooSmall",
                          "Your proposed upload is smaller than the minimum allowed object size.",
                          femu_slice_from_cstr(""), false);
    default:
      return se_oom(c);
  }
}

/* `judged_post_policy`: the verdict at the emulator clock; an expired policy stands unless `clockOrWall` finds it
 * valid at wall time. `false` after writing the refusal. */
static bool se_judged_post_policy(se_ctx_t *c, const femu_slice_t *names, const femu_slice_t *values, size_t count,
                                  femu_slice_t bucket, uint64_t file_len) {
  femu_slice_t detail;
  femu_st_policy_t at_clock = femu_storage_check_post_policy(names, values, count, bucket, file_len,
                                                             se_unix_seconds(c->now), c->arena, &detail);
  if (at_clock == FEMU_ST_POLICY_OK) return true;
  femu_slice_t note = femu_slice_from_cstr("");
  if (at_clock == FEMU_ST_POLICY_EXPIRED && !c->svc->profile.caller_times_clock) {
    int64_t wall_nanos = femu_storage_wall_nanos();
    femu_i128_t wall = femu_i128_from_sec_nanos(wall_nanos / 1000000000LL, (uint32_t)(wall_nanos % 1000000000LL));
    femu_slice_t wall_detail;
    if (femu_storage_check_post_policy(names, values, count, bucket, file_len, se_unix_seconds(wall), c->arena,
                                       &wall_detail) == FEMU_ST_POLICY_OK) {
      return true;
    }
    char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
        femu_format_rfc3339(wall, false, wall_text, NULL) == FEMU_CLOCK_OK) {
      note = se_fmt(c, " Fireemu: judged against the emulator clock (%s) and wall time (%s).", clock_text, wall_text);
    }
  }
  (void)se_post_policy_refusal(c, at_clock, detail, note);
  return false;
}

static bool se_form_refusal(se_ctx_t *c, const char *field) {
  return se_html_text(c, 400U, se_fmt(c, "%s contains a control character", field));
}

static bool se_form_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  static const char k_form[] = "multipart/form-data";
  if (content_type.len < sizeof(k_form) - 1U || memcmp(content_type.ptr, k_form, sizeof(k_form) - 1U) != 0) {
    return se_html_text(c, 400U, femu_slice_from_cstr("Content-Type must be multipart/form-data"));
  }
  if (!se_names_ok(c, bucket, NULL)) return true;
  femu_st_form_t form;
  femu_slice_t error;
  femu_st_form_result_t parsed = femu_storage_parse_form_data(content_type, c->req->body, c->arena, &form, &error);
  if (parsed == FEMU_ST_FORM_OOM) return se_oom(c);
  if (parsed == FEMU_ST_FORM_REFUSED) return se_html_text(c, 400U, error);
  const femu_st_form_part_t *key = NULL, *file = NULL;
  size_t field_count = 0U;
  for (size_t i = 0U; i < form.count; i++) {
    const femu_st_form_part_t *part = &form.parts[i];
    if (part->file) file = part;
    else if (se_is(part->name, "key")) key = part;
    else field_count++;
  }
  if (key == NULL || file == NULL) return se_html_text(c, 400U, femu_slice_from_cstr("Missing 'key' or file."));
  /* The other fields in form order, and under strict the key last (`form.push(("key", key))`). */
  femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(c->arena, (field_count + 1U) * sizeof(femu_slice_t));
  femu_slice_t *values = (femu_slice_t *)femu_arena_alloc(c->arena, (field_count + 1U) * sizeof(femu_slice_t));
  if (names == NULL || values == NULL) return se_oom(c);
  size_t n = 0U;
  for (size_t i = 0U; i < form.count; i++) {
    const femu_st_form_part_t *part = &form.parts[i];
    if (part->file || se_is(part->name, "key")) continue;
    names[n] = part->name;
    values[n] = part->value;
    n++;
  }
  femu_slice_t name = key->value;
  if (c->strict) {
    names[n] = femu_slice_from_cstr("key");
    values[n] = name;
    if (!se_judged_post_policy(c, names, values, n + 1U, bucket, (uint64_t)file->value.len)) return true;
    if (!se_upload_name_ok(c, bucket, name, false)) return true;
  } else if (!se_names_ok(c, bucket, &name)) {
    return true;
  }
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  bool has_type = file->has_content_type;
  if (has_type) m.content_type = file->content_type;
  m.custom_defined = true;
  bool has[5] = {false, false, false, false, false};
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t lower = femu_svc_arena_dup(c->arena, names[i]);
    if (names[i].len > 0U && lower.ptr == NULL) return se_oom(c);
    for (size_t j = 0U; j < lower.len; j++) {
      uint8_t ch = lower.ptr[j];
      if (ch >= 'A' && ch <= 'Z') ((uint8_t *)lower.ptr)[j] = (uint8_t)(ch + 32U);
    }
    static const char k_meta[] = "x-goog-meta-";
    if (lower.len >= sizeof(k_meta) - 1U && memcmp(lower.ptr, k_meta, sizeof(k_meta) - 1U) == 0) {
      femu_slice_t k = femu_slice_from_bytes(lower.ptr + sizeof(k_meta) - 1U, lower.len - (sizeof(k_meta) - 1U));
      /* A `BTreeMap`: sorted by key, a repeated key keeping the last value. */
      size_t at = 0U;
      while (at < m.custom_count && femu_slice_cmp(m.custom[at].key, k) < 0) at++;
      if (at < m.custom_count && femu_slice_eq(m.custom[at].key, k)) {
        m.custom[at].val = values[i];
        continue;
      }
      if (!se_custom_reserve(c->arena, &m, 1U)) return se_oom(c);
      memmove(&m.custom[at + 1U], &m.custom[at], (m.custom_count - at) * sizeof(se_kv_t));
      m.custom[at].key = k;
      m.custom[at].val = values[i];
      m.custom_count++;
      continue;
    }
    femu_slice_t trimmed = femu_storage_form_trim(values[i]);
    if (se_is(lower, "content-type")) {
      m.content_type = trimmed;
      has_type = true;
    } else if (se_is(lower, "cache-control")) {
      m.cache_control = trimmed;
      m.gcs_empty_cache_control = trimmed.len == 0U;
      has[4] = true;
    } else if (se_is(lower, "content-disposition")) {
      m.content_disposition = trimmed;
      m.empty_content_disposition = trimmed.len == 0U;
      has[1] = true;
    } else if (se_is(lower, "content-encoding")) {
      m.content_encoding = trimmed;
      m.has_content_encoding = true;
      has[2] = true;
    } else if (se_is(lower, "content-language")) {
      m.content_language = trimmed;
      m.has_content_language = true;
      has[3] = true;
    }
  }
  has[0] = has_type;
  const femu_slice_t checked[5] = {m.content_type, m.content_disposition, m.content_encoding, m.content_language,
                                   m.cache_control};
  static const char *const k_fields[5] = {"contentType", "contentDisposition", "contentEncoding", "contentLanguage",
                                          "cacheControl"};
  for (size_t i = 0U; i < 5U; i++) {
    if (has[i] && femu_utf8_has_control_char(checked[i])) return se_form_refusal(c, k_fields[i]);
  }
  for (size_t i = 0U; i < m.custom_count; i++) {
    femu_slice_t k = m.custom[i].key;
    if (femu_utf8_has_control_char(k)) {
      femu_slice_t quoted = se_debug_quote(c, k);
      return se_html_text(c, 400U, se_fmt(c, "metadata key %.*s contains a control character", (int)quoted.len,
                                          (const char *)quoted.ptr));
    }
    if (femu_utf8_has_control_char(m.custom[i].val)) {
      return se_html_text(c, 400U, se_fmt(c, "metadata.%.*s contains a control character", (int)k.len,
                                          (const char *)k.ptr));
    }
  }
  femu_slice_t bytes = file->value;
  if ((uint64_t)bytes.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  if (se_metadata_budget_size(&m) > SE_MAX_CUSTOM_METADATA_BYTES) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("custom metadata too large"), "invalid");
  }
  if (!se_finish_new(c, &m, bytes)) return *c->status == 503U || se_oom(c);
  if (!se_put(c, &m, SE_EV_FINALIZE, NULL)) return true;
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

/* --- `PUT /internal/setRules` --- */

static bool se_message(se_ctx_t *c, uint16_t status, const char *message) {
  return se_reply_json(c, status, se_fmt(c, "{\"message\":\"%s\"}", message));
}

static bool se_set_rules(se_ctx_t *c) {
  femu_slice_t body = c->req->body;
  if (body.len > SE_MAX_RULES_SOURCE_BYTES) return se_message(c, 413U, "Request body is too large");
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, body);
  if (body.len == 0U || copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK) {
    return se_message(c, 400U, "Request body must be valid JSON");
  }
  const femu_json_val_t *rules = root.kind == FEMU_JSON_OBJECT ? femu_json_object_get(&root, femu_slice_from_cstr("rules")) : NULL;
  const femu_json_val_t *files =
      (rules != NULL && rules->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(rules, femu_slice_from_cstr("files")) : NULL;
  if (files == NULL || files->kind != FEMU_JSON_ARRAY) {
    return se_message(c, 400U, "Request body must include 'rules.files' array");
  }
  if (files->u.array_val.count != 1U) return se_message(c, 400U, "Request body must include exactly one rules file");
  const femu_json_val_t *file = &files->u.array_val.items[0];
  const femu_json_val_t *fname = file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("name")) : NULL;
  const femu_json_val_t *content =
      file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("content")) : NULL;
  if (fname == NULL || fname->kind != FEMU_JSON_STRING || content == NULL || content->kind != FEMU_JSON_STRING) {
    return se_message(c, 400U, "Each rules file must contain string 'name' and 'content' fields");
  }
  if (content->u.str_val.len == 0U ||
      femu_services_set_storage_rules(c->svc, content->u.str_val, NULL, NULL) != FEMU_CEL_OK) {
    return se_message(c, 400U, "There was an error updating rules, see logs for more details");
  }
  return se_message(c, 200U, "Rules updated successfully");
}

/* --- Routing --- */

#define SE_MAX_ROUTE_SEGMENTS 12U

typedef struct {
  femu_slice_t raw[SE_MAX_ROUTE_SEGMENTS]; /* Route literals match the original bytes. */
  femu_slice_t seg[SE_MAX_ROUTE_SEGMENTS];
  size_t count; /* Capped at SE_MAX_ROUTE_SEGMENTS + 1 when the path is longer */
  femu_slice_t rest_after_first; /* Decoded remainder of the path after the first segment */
} se_path_t;

static bool se_split_path(se_ctx_t *c, se_path_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t path = c->req->path_raw;
  size_t p = 0U;
  if (path.len > 0U && path.ptr[0] == '/') p = 1U;
  bool first = true;
  while (p < path.len) {
    size_t st = p;
    while (p < path.len && path.ptr[p] != '/') p++;
    femu_slice_t raw = femu_slice_from_bytes(path.ptr + st, p - st);
    if (p < path.len) p++;
    if (out->count < SE_MAX_ROUTE_SEGMENTS) {
      out->raw[out->count] = raw;
      if (!femu_svc_percent_decode_ex(raw, false, c->arena, &out->seg[out->count])) return false;
      out->count++;
    } else {
      out->count = SE_MAX_ROUTE_SEGMENTS + 1U;
    }
    if (first) {
      first = false;
      femu_slice_t rest = femu_slice_from_bytes(path.ptr + p, path.len - p);
      if (!femu_svc_percent_decode_ex(rest, false, c->arena, &out->rest_after_first)) return false;
    }
  }
  return true;
}

static bool se_seg_is(const se_path_t *p, size_t i, const char *lit) {
  return i < p->count && i < SE_MAX_ROUTE_SEGMENTS && se_is(p->raw[i], lit);
}

/* The catch-all: paths under the emulator's own prefixes are unimplemented surface, anything else
 * shaped `/{bucket}/{object}` is the XML-style read. */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read);

/* `fallback_route`'s reserved prefixes: a PUT or DELETE whose path, as sent (not percent-decoded) and with its leading
 * slashes trimmed, starts with `internal`, `v0`, `storage/v1` or `upload/storage/v1` (and, for DELETE,
 * `download/storage/v1`) is the 501 catch-all, never the XML API. */
static bool se_raw_reserved(femu_slice_t path_raw, bool del) {
  size_t i = 0U;
  while (i < path_raw.len && path_raw.ptr[i] == '/') i++;
  femu_slice_t seg[3];
  size_t n = 0U;
  while (n < 3U) {
    size_t start = i;
    while (i < path_raw.len && path_raw.ptr[i] != '/' && path_raw.ptr[i] != '?') i++;
    seg[n++] = femu_slice_from_bytes(path_raw.ptr + start, i - start);
    if (i >= path_raw.len || path_raw.ptr[i] != '/') break;
    i++;
  }
  for (size_t k = n; k < 3U; k++) seg[k] = femu_slice_from_bytes(NULL, 0U);
  bool storage_v1 = se_is(seg[1], "storage") && se_is(seg[2], "v1");
  if (n >= 1U && (se_is(seg[0], "internal") || se_is(seg[0], "v0"))) return true;
  if (n >= 2U && se_is(seg[0], "storage") && se_is(seg[1], "v1")) return true;
  if (n >= 3U && se_is(seg[0], "upload") && storage_v1) return true;
  return del && n >= 3U && se_is(seg[0], "download") && storage_v1;
}

static bool se_fallthrough(se_ctx_t *c, const se_path_t *p) {
  femu_slice_t method = c->req->method;
  if ((se_is(method, "PUT") && se_raw_reserved(c->req->path_raw, false)) ||
      (se_is(method, "DELETE") && se_raw_reserved(c->req->path_raw, true))) {
    if (!se_ac_gate(c)) return true;
    return se_plain_status(c, 501U);
  }
  /* Multipart requests must never fall through to an ordinary object operation. */
  if (p->count > 0U && !se_is(method, "PUT") && c->req->query_raw.len > 0U) {
    se_list_query_t params;
    femu_slice_t ignored;
    if (!se_list_query(c, &params)) return se_oom(c);
    if (se_list_param(&params, "uploadId", &ignored) || se_list_param(&params, "uploads", &ignored) ||
        se_list_param(&params, "partNumber", &ignored)) {
      se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), !se_is(method, "GET"));
      if (!se_principal(c, true)) return true;
      return se_xml_upload(c, p->seg[0], p->count > 1U ? p->rest_after_first : femu_slice_from_cstr(""));
    }
  }
  if (se_is(method, "GET") && p->count >= 2U && p->rest_after_first.len > 0U) {
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), false);
    if (!se_principal(c, true)) return true;
    return se_xml_style_get(c, p->seg[0], p->rest_after_first);
  }
  /* The XML API's upload in both profiles (reference `fallthrough`, `xml_style_put`: strict holds it to a signed URL,
   * the emulator profile also takes an unsigned one) and its delete under strict (`xml_style_delete`; the official
   * emulator has no XML DELETE route, so the emulator profile answers it with the catch-all's 501). */
  bool put = se_is(method, "PUT");
  if ((put || (c->strict && se_is(method, "DELETE"))) && p->count >= 2U && p->rest_after_first.len > 0U) {
    /* The XML DELETE is framed as production's XML API answers it (reference `production_shape`: `Wire::Xml`). */
    if (!put) se_shape(c, FEMU_ST_WIRE_XML, false, false);
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), put);
    if (!se_principal(c, true)) return true;
    return put ? se_xml_upload(c, p->seg[0], p->rest_after_first)
               : se_xml_style_delete(c, p->seg[0], p->rest_after_first);
  }
  /* A single-segment POST is the form upload (`fallthrough`: trailing empty segments do not count). */
  size_t segments = p->count;
  while (segments > 0U && segments <= SE_MAX_ROUTE_SEGMENTS && p->seg[segments - 1U].len == 0U) segments--;
  if (se_is(method, "POST") && segments == 1U) {
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), true);
    if (!se_principal(c, true)) return true;
    return se_form_upload(c, p->seg[0]);
  }
  /* The catch-all is an ordinary request for App Check (`Route::NotImplemented`). */
  if (!se_ac_gate(c)) return true;
  return se_plain_status(c, 501U);
}

/* Records the request shape the strict framing covers (`production_shape`): the wire, and whether it is a listing or
 * a read of one object (a media read when it asks `alt=media`). */
static void se_shape(se_ctx_t *c, femu_st_wire_t wire, bool list, bool object_read) {
  femu_slice_t alt = femu_slice_from_cstr(""), token, authorization = femu_slice_from_cstr("");
  c->shape.wire = wire;
  c->shape.list = list;
  c->shape.object_read = object_read;
  c->shape.media = object_read && se_q(c, "alt", &alt) && se_is(alt, "media");
  bool has_auth = se_hdr(c, "authorization", &authorization);
  c->shape.end_user_read =
      object_read && wire == FEMU_ST_WIRE_FIREBASE &&
      (se_q(c, "token", &token) || (has_auth && authorization.len >= 9U && memcmp(authorization.ptr, "Firebase ", 9U) == 0 &&
                                    !se_is(authorization, "Firebase owner")));
}

static bool se_route_object(se_ctx_t *c, const se_path_t *p, size_t base) {
  /* `base` indexes the `b` segment: b / {bucket} / o / {object} [/ ...] */
  femu_slice_t method = c->req->method, bucket = p->seg[base + 1U], name = p->seg[base + 3U];
  size_t extra = p->count - (base + 4U);
  bool object_route =
      extra == 0U && (se_is(method, "GET") || se_is(method, "PATCH") || se_is(method, "PUT") || se_is(method, "DELETE"));
  bool copy_route = extra == 5U && se_is(method, "POST") && se_seg_is(p, base + 5U, "b") &&
                    se_seg_is(p, base + 7U, "o") &&
                    (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo"));
  bool acl_insert = extra == 1U && se_is(method, "POST");
  bool acl_route = se_seg_is(p, base + 4U, "acl") &&
                   (acl_insert || (c->strict && ((extra == 1U && se_is(method, "GET") && se_uniform_access(c, bucket)) ||
                                                (extra == 2U && se_is(method, "DELETE")))));
  if (acl_route) {
    if (se_is(method, "GET")) se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
    if (!se_principal(c, true)) return true;
    return extra == 1U ? se_gcs_acl(c, bucket, name) : se_gcs_acl_entry_delete(c, bucket, name, p->seg[base + 5U]);
  }
  if (object_route || copy_route) se_shape(c, FEMU_ST_WIRE_GCS, false, object_route && se_is(method, "GET"));
  if (object_route) se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
  if (copy_route) se_gate(c, SE_SURFACE_JSON, bucket, p->seg[base + 6U], true);
  if (!se_principal(c, true)) return true;
  if (object_route) return se_gcs_object(c, bucket, name);
  if (copy_route) {
    return se_gcs_copy(c, bucket, name, p->seg[base + 6U], p->seg[base + 8U], se_seg_is(p, base + 4U, "rewriteTo"));
  }
  return se_fallthrough(c, p);
}

/* The reference's routes, as App Check reads them (`route`, `fallback_route`, `fallthrough`, the strict remappings of
 * `handle_request`, `is_json_api_route`, the operation labels and the dialect). */
typedef enum {
  SE_AC_NOT_IMPLEMENTED = 0,
  SE_AC_FB_ROOT,
  SE_AC_FB_BUCKET,
  SE_AC_FB_OBJECT,
  SE_AC_LIST_BUCKETS,
  SE_AC_LIST,
  SE_AC_BUCKET,
  SE_AC_BUCKET_SHORT,
  SE_AC_OBJECT,
  SE_AC_ACL,
  SE_AC_ACL_ENTRY,
  SE_AC_COPY,
  SE_AC_UPLOAD,
  SE_AC_XML,
  SE_AC_FORM
} se_ac_route_t;

static se_ac_route_t se_ac_route_of(se_ctx_t *c, const se_path_t *p) {
  femu_slice_t m = c->req->method;
  bool get = se_is(m, "GET"), post = se_is(m, "POST"), put = se_is(m, "PUT"), patch = se_is(m, "PATCH");
  bool del = se_is(m, "DELETE");
  size_t n = p->count;
  bool long_b = se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b");
  bool short_b = se_seg_is(p, 0U, "b");
  size_t base = long_b ? 2U : 0U, k = n - base;
  se_ac_route_t r = SE_AC_NOT_IMPLEMENTED;
  bool matched = false;
  if (se_seg_is(p, 0U, "v0")) {
    bool fb_bucket = n >= 4U && se_seg_is(p, 1U, "b") && se_seg_is(p, 3U, "o");
    if (get && n == 1U) r = SE_AC_FB_ROOT;
    else if ((get || post || put) && n == 4U && fb_bucket) r = SE_AC_FB_BUCKET;
    else if ((get || post || put || patch || del) && n == 5U && fb_bucket) r = SE_AC_FB_OBJECT;
    matched = r != SE_AC_NOT_IMPLEMENTED;
  } else if (get && n == 1U && short_b) {
    r = SE_AC_LIST_BUCKETS;
    matched = true;
  } else if (long_b || short_b) {
    bool o = k >= 3U && se_seg_is(p, base + 2U, "o");
    matched = true;
    if (get && k == 3U && o) r = SE_AC_LIST;
    else if ((get || patch) && k == 2U) r = long_b ? SE_AC_BUCKET : SE_AC_BUCKET_SHORT;
    else if ((get || patch || put || del) && k == 4U && o) r = SE_AC_OBJECT;
    else if (post && k == 5U && o && se_seg_is(p, base + 4U, "acl")) r = SE_AC_ACL;
    else if (del && k == 6U && o && se_seg_is(p, base + 4U, "acl")) r = SE_AC_ACL_ENTRY;
    else if (post && k == 9U && o && (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo")) &&
             se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o")) {
      r = SE_AC_COPY;
    } else {
      matched = false;
    }
  }
  if (!matched && get && n == 7U && se_seg_is(p, 0U, "download") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_OBJECT;
    matched = true;
  }
  if (!matched && (post || put || del) && n == 6U && se_seg_is(p, 0U, "upload") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_UPLOAD;
    matched = true;
  }
  if (!matched) {
    if ((put || del) && se_raw_reserved(c->req->path_raw, del)) r = SE_AC_NOT_IMPLEMENTED;
    else if ((get || put || del) && n >= 2U) r = SE_AC_XML;
    else if (post && n == 1U) r = SE_AC_FORM;
  }
  /* The strict remappings: the bucket creation and DELETE, and the ACL read of a uniform-access bucket. */
  if (!c->strict && del && r == SE_AC_XML) r = SE_AC_NOT_IMPLEMENTED;
  if (c->strict && post && n == 3U && long_b) r = SE_AC_LIST_BUCKETS;
  if (c->strict && del && long_b && k == 2U) r = SE_AC_BUCKET;
  if (c->strict && get && (long_b || short_b) && k == 5U && se_seg_is(p, base + 2U, "o") &&
      se_seg_is(p, base + 4U, "acl") && se_uniform_access(c, p->seg[base + 1U])) {
    r = SE_AC_ACL;
  }
  return r;
}

/* Records the App Check classification of the request (`se_ac_gate` reads it). */
static void se_ac_classify(se_ctx_t *c, const se_path_t *p) {
  se_ac_route_t r = se_ac_route_of(c, p);
  c->ac_json_route = r == SE_AC_LIST_BUCKETS || r == SE_AC_LIST || r == SE_AC_BUCKET || r == SE_AC_BUCKET_SHORT ||
                     r == SE_AC_OBJECT || r == SE_AC_ACL || r == SE_AC_ACL_ENTRY || r == SE_AC_COPY || r == SE_AC_UPLOAD;
  /* The short bucket spelling is the bucket resource under strict and the official emulator's catch-all otherwise
   * (an object read for GET); the label follows what it became. */
  if (r == SE_AC_BUCKET_SHORT) r = c->strict ? SE_AC_BUCKET : (se_is(c->req->method, "GET") ? SE_AC_XML : SE_AC_NOT_IMPLEMENTED);
  c->ac_gcs = r != SE_AC_FB_ROOT && r != SE_AC_FB_BUCKET && r != SE_AC_FB_OBJECT;
  bool get = se_is(c->req->method, "GET"), write = se_is(c->req->method, "POST") || se_is(c->req->method, "PUT");
  const char *op = "storage.request";
  if ((r == SE_AC_FB_OBJECT || r == SE_AC_OBJECT || r == SE_AC_XML) && get) op = "storage.read";
  else if ((r == SE_AC_FB_OBJECT || r == SE_AC_OBJECT) && se_is(c->req->method, "DELETE")) op = "storage.delete";
  else if (r == SE_AC_FB_OBJECT || r == SE_AC_OBJECT) op = "storage.upload";
  else if ((r == SE_AC_FB_BUCKET || r == SE_AC_UPLOAD || r == SE_AC_COPY || r == SE_AC_FORM || r == SE_AC_XML) && write) {
    op = "storage.upload";
  } else if (r == SE_AC_FB_BUCKET || r == SE_AC_LIST) {
    op = "storage.list";
  }
  c->ac_operation = op;
  c->ac_fb_object = r == SE_AC_FB_OBJECT;
  if (c->ac_fb_object) {
    c->ac_bucket = p->seg[2];
    c->ac_name = p->seg[4];
  }
}

static bool se_route(se_ctx_t *c) {
  femu_slice_t method = c->req->method;
  se_path_t p;
  if (!se_split_path(c, &p)) return se_plain_status(c, 400U);
  se_ac_classify(c, &p);
  if (p.count > SE_MAX_ROUTE_SEGMENTS) return se_fallthrough(c, &p);
  bool get = se_is(method, "GET"), post = se_is(method, "POST"), put = se_is(method, "PUT");
  bool patch = se_is(method, "PATCH"), del = se_is(method, "DELETE");

  /* The rules route is matched on the raw path, as the listener's control-token and body-size checks match it:
   * a percent-encoded or slash-padded spelling must not reach the handler past those checks. */
  if (put && se_is(c->req->path_raw, "/internal/setRules")) return se_set_rules(c);

  if (se_seg_is(&p, 0U, "v0")) {
    c->fb_dialect = true;
    if (p.count == 1U && get) {
      if (!se_ac_gate(c)) return true;
      return se_reply_json(c, 200U, femu_slice_from_cstr("{\"emulator\":\"storage\"}"));
    }
    if (p.count >= 4U && p.count <= 5U && se_seg_is(&p, 1U, "b") && se_seg_is(&p, 3U, "o")) {
      femu_slice_t bucket = p.seg[2];
      bool has_name = p.count == 5U;
      femu_slice_t name = has_name ? p.seg[4] : femu_slice_from_cstr("");
      if (has_name ? (get || post || put || patch || del) : (get || post || put)) {
        se_shape(c, FEMU_ST_WIRE_FIREBASE, !has_name && get, has_name && get);
        se_gate(c, SE_SURFACE_FIREBASE, bucket, femu_slice_from_cstr(""), post || put);
        /* A resumable continuation belongs to a session whose start checked its bucket. */
        femu_slice_t command = femu_slice_from_cstr(""), id = femu_slice_from_cstr(""), unused;
        c->gate_continuation = (post || put) && se_hdr(c, "x-goog-upload-command", &command) &&
                               !se_is(command, "start") && !se_q(c, "create_token", &unused) &&
                               !se_q(c, "delete_token", &unused) && se_q(c, "upload_id", &id) &&
                               se_find_session(c, false, id, bucket) != NULL;
        if (!se_principal(c, false)) return true;
        femu_slice_t query_name = femu_slice_from_cstr("");
        if (has_name && !get && se_has_empty_path_segment(name)) return se_fb_empty_path_segment(c);
        if (!has_name && !get && se_q(c, "name", &query_name) && se_has_empty_path_segment(query_name)) {
          return se_fb_empty_path_segment(c);
        }
        if (femu_storage_bucket_violation(bucket) != NULL) {
          (void)se_names_ok(c, bucket, NULL);
          return true;
        }
        if (!has_name) return get ? se_fb_list(c, bucket) : se_fb_post(c, bucket, false, name);
        if (get) return se_fb_get(c, bucket, name);
        if (del) return se_fb_delete(c, bucket, name);
        femu_slice_t override = femu_slice_from_cstr("");
        if (patch || (put && se_hdr(c, "x-http-method-override", &override) && ascii_ieq_cstr(override, "patch"))) {
          return se_fb_patch(c, bucket, name);
        }
        return se_fb_post(c, bucket, true, name);
      }
    }
    return se_fallthrough(c, &p);
  }

  size_t base = SIZE_MAX;
  if (se_seg_is(&p, 0U, "b")) base = 0U;
  if (se_seg_is(&p, 0U, "storage") && se_seg_is(&p, 1U, "v1") && se_seg_is(&p, 2U, "b")) base = 2U;
  if (base != SIZE_MAX) {
    size_t n = p.count - base;
    if (n == 1U && base == 0U && get) {
      if (!se_principal(c, true)) return true;
      return se_gcs_buckets(c);
    }
    /* Both profiles serve canonical bucket reads and patches. Strict also accepts the short resource spelling. */
    bool bucket_resource = n == 2U && (get || patch) && (base == 2U || c->strict);
    bool strict_bucket_write = c->strict && base == 2U && ((n == 2U && del) || (n == 1U && post));
    if (bucket_resource || strict_bucket_write) {
      se_shape(c, FEMU_ST_WIRE_GCS, false, get);
      if (!se_principal(c, true)) return true;
      return n == 1U ? se_gcs_bucket_create(c) : se_gcs_bucket(c, p.seg[base + 1U], false);
    }
    if (n == 3U && get && se_seg_is(&p, base + 2U, "o")) {
      se_shape(c, FEMU_ST_WIRE_GCS, true, false);
      se_gate(c, SE_SURFACE_JSON, p.seg[base + 1U], femu_slice_from_cstr(""), false);
      if (!se_principal(c, true)) return true;
      if (!se_names_ok(c, p.seg[base + 1U], NULL)) return true;
      return se_gcs_list(c, p.seg[base + 1U]);
    }
    if (n >= 4U && se_seg_is(&p, base + 2U, "o")) return se_route_object(c, &p, base);
    return se_fallthrough(c, &p);
  }
  if (p.count == 7U && get && se_seg_is(&p, 0U, "download") && se_seg_is(&p, 1U, "storage") &&
      se_seg_is(&p, 2U, "v1") && se_seg_is(&p, 3U, "b") && se_seg_is(&p, 5U, "o")) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, true);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), false);
    if (!se_principal(c, true)) return true;
    return se_gcs_object(c, p.seg[4], p.seg[6]);
  }
  if (p.count == 6U && (post || put || del) && se_seg_is(&p, 0U, "upload") && se_seg_is(&p, 1U, "storage") &&
      se_seg_is(&p, 2U, "v1") && se_seg_is(&p, 3U, "b") && se_seg_is(&p, 5U, "o")) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), post || put);
    femu_slice_t id = femu_slice_from_cstr("");
    c->gate_continuation =
        (put || del) && se_q(c, "upload_id", &id) && se_find_session(c, true, id, p.seg[4]) != NULL;
    if (!se_principal(c, true)) return true;
    if (!se_names_ok(c, p.seg[4], NULL)) return true;
    return se_gcs_upload(c, p.seg[4]);
  }
  return se_fallthrough(c, &p);
}

/* --- Entry Point of the Storage Port --- */

#define SE_EXPOSED_HEADERS                                                                                   \
  "content-type,x-firebase-storage-version,X-Goog-Upload-Size-Received,x-goog-upload-url,x-goog-upload-command," \
  "x-gupload-uploadid,x-goog-upload-header-content-length,x-goog-upload-header-content-type,"                \
  "x-goog-upload-protocol,x-goog-upload-status,x-goog-upload-chunk-granularity,x-goog-upload-control-url"

/* --- Strict CORS (`storage_server.rs` `respond`, `bucket_cors_for`, `configured_preflight`, `with_bucket_cors`) --- */

static bool se_is_cors_name(femu_slice_t name) {
  return name.len >= 15U && ascii_ieq_cstr(femu_slice_from_bytes(name.ptr, 15U), "access-control-");
}

/* `query_params(query).get(name)`: the last occurrence, form-decoded. */
static bool se_query_last_is(se_ctx_t *c, const char *name, const char *want) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return false;
  for (size_t i = q.count; i > 0U; i--) {
    if (se_is(q.names[i - 1U], name)) return se_is(q.values[i - 1U], want);
  }
  return false;
}

/* The bucket configuration with no rule: `unlisted_buckets_cors_none` stands for it on a bucket `storage.cors` does
 * not list. */
static const femu_storage_bucket_cors_t k_se_no_cors = {{NULL, 0U}, NULL, 0U};

/* `bucket_cors_for`: the configuration that decides an XML or Firebase media request's CORS under strict. */
static const femu_storage_bucket_cors_t *se_bucket_cors_for(se_ctx_t *c, const femu_storage_cors_route_t *r) {
  if (!c->strict || r->json_api_endpoint || !r->has_bucket || r->json_api_route) return NULL;
  if (r->firebase && !se_query_last_is(c, "alt", "media")) return NULL;
  const femu_storage_bucket_cors_t *cors = femu_storage_settings_cors(c->svc->storage_settings, r->bucket);
  if (cors == NULL && c->svc->profile.storage_cors_unlisted_none) return &k_se_no_cors;
  return cors;
}

/* Removes every answer header `drop` selects. */
static void se_drop_headers(se_ctx_t *c, bool (*drop)(femu_slice_t name)) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    if (!drop(c->hdrs[i].name)) c->hdrs[kept++] = c->hdrs[i];
  }
  *c->hdr_cnt = kept;
}

static bool se_is_vary_name(femu_slice_t name) { return ascii_ieq_cstr(name, "vary"); }

/* `with_bucket_cors`: the answer's CORS headers replaced by `matched` (none when `count` is 0); a `Vary` already
 * naming `Origin` is not repeated. */
static void se_with_bucket_cors(se_ctx_t *c, const femu_storage_cors_headers_t *matched) {
  se_drop_headers(c, se_is_cors_name);
  for (size_t i = 0U; matched != NULL && i < matched->count; i++) {
    bool repeated_vary = false;
    if (se_is(matched->name[i], "vary")) {
      for (size_t h = 0U; h < *c->hdr_cnt && !repeated_vary; h++) {
        if (!ascii_ieq_cstr(c->hdrs[h].name, "vary")) continue;
        femu_slice_t v = c->hdrs[h].value;
        size_t st = 0U;
        for (size_t k = 0U; k <= v.len && !repeated_vary; k++) {
          if (k < v.len && v.ptr[k] != ',') continue;
          size_t a = st, b = k;
          while (a < b && (v.ptr[a] == ' ' || v.ptr[a] == '\t')) a++;
          while (b > a && (v.ptr[b - 1U] == ' ' || v.ptr[b - 1U] == '\t')) b--;
          repeated_vary = b - a == 6U && memcmp(v.ptr + a, "Origin", 6U) == 0;
          st = k + 1U;
        }
      }
    }
    if (repeated_vary) continue;
    if (*c->hdr_cnt >= c->hdr_cap) return;
    c->hdrs[*c->hdr_cnt].name = matched->name[i];
    c->hdrs[*c->hdr_cnt].value = matched->value[i];
    (*c->hdr_cnt)++;
  }
}

/* The JSON API's preflight answer (strict), whatever the bucket's configuration. */
static bool se_json_api_preflight(se_ctx_t *c, bool has_origin, femu_slice_t origin) {
  se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
  se_hdr_out(c, "access-control-allow-credentials", femu_slice_from_cstr("true"));
  se_hdr_out(c, "access-control-allow-methods", femu_slice_from_cstr("DELETE,GET,HEAD,PATCH,POST,PUT"));
  se_hdr_out(c, "access-control-max-age", femu_slice_from_cstr("3600"));
  if (has_origin) se_hdr_out(c, "access-control-allow-origin", origin);
  femu_slice_t requested;
  if (se_hdr(c, "access-control-request-headers", &requested) && se_header_text(requested)) {
    /* `split(',').map(str::trim).join(",")`. */
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, requested.len + 1U);
    size_t st = 0U;
    for (size_t k = 0U; k <= requested.len; k++) {
      if (k < requested.len && requested.ptr[k] != ',') continue;
      size_t a = st, e = k;
      while (a < e && (requested.ptr[a] == ' ' || requested.ptr[a] == '\t')) a++;
      while (e > a && (requested.ptr[e - 1U] == ' ' || requested.ptr[e - 1U] == '\t')) e--;
      if (st > 0U) (void)femu_sbuf_put_byte(&b, ',');
      (void)femu_sbuf_put(&b, requested.ptr + a, e - a);
      st = k + 1U;
    }
    femu_slice_t joined;
    if (!femu_sbuf_finish_arena(&b, &joined)) return se_oom(c);
    se_hdr_out(c, "access-control-allow-headers", joined);
  }
  return se_reply(c, 200U, "application/octet-stream", femu_slice_from_bytes(NULL, 0U));
}

/* `configured_preflight`: 200 with no body, the matching rule's headers, or only `Vary: Origin` when the bucket has
 * rules and none matches. The Firebase media route keeps reflecting the requested method and headers. */
static bool se_configured_preflight(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                    femu_slice_t origin, bool firebase) {
  se_hdr_out(c, "cache-control", femu_slice_from_cstr("private, max-age=0"));
  femu_slice_t method, requested = femu_slice_from_cstr("");
  bool has_method = se_hdr(c, "access-control-request-method", &method) && se_header_text(method);
  bool has_requested = se_hdr(c, "access-control-request-headers", &requested) && se_header_text(requested);
  if (has_origin && has_method) {
    femu_storage_cors_headers_t matched;
    if (femu_storage_cors_preflight(cors, origin, method, has_requested, requested, c->arena, &matched)) {
      for (size_t i = 0U; i < matched.count; i++) {
        femu_slice_t value = matched.value[i];
        if (firebase && se_is(matched.name[i], "access-control-allow-methods")) value = method;
        if (firebase && se_is(matched.name[i], "access-control-allow-headers")) {
          /* The raw request value when it names a header, else no header at all. */
          bool names_one = false;
          for (size_t k = 0U; k < requested.len && !names_one; k++) {
            names_one = requested.ptr[k] != ',' && requested.ptr[k] != ' ' && requested.ptr[k] != '\t';
          }
          if (!has_requested || !names_one) continue;
          value = requested;
        }
        if (*c->hdr_cnt < c->hdr_cap) {
          c->hdrs[*c->hdr_cnt].name = matched.name[i];
          c->hdrs[*c->hdr_cnt].value = value;
          (*c->hdr_cnt)++;
        }
      }
    } else if (cors->rule_count > 0U && !firebase) {
      se_hdr_out(c, "vary", femu_slice_from_cstr("Origin"));
    }
  }
  return se_reply(c, 200U, "text/html; charset=UTF-8", femu_slice_from_bytes(NULL, 0U));
}

/* Whether the answer's body is a JSON object with an `etag` member. */
static bool se_body_has_etag(se_ctx_t *c) {
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(c->arena, *c->body);
  if (copy.ptr == NULL || femu_json_parse(copy, c->arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  return femu_json_object_get(&root, femu_slice_from_cstr("etag")) != NULL;
}

static bool se_answer_has(se_ctx_t *c, const char *name) {
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    if (ascii_ieq_cstr(c->hdrs[i].name, name)) return true;
  }
  return false;
}

/* The JSON API's CORS on an actual answer (strict): the origin, credentials, `Vary: Origin, X-Origin` and the headers
 * production exposes for this answer (recorded run-2: canonical spelling, alphabetical order). */
static void se_json_api_cors(se_ctx_t *c, femu_slice_t origin) {
  uint16_t status = *c->status;
  bool media = se_is(c->req->method, "GET") && status < 400U && se_query_last_is(c, "alt", "media");
  bool location = se_answer_has(c, "location");
  bool etag = se_answer_has(c, "etag") || (status == 200U && se_body_has_etag(c));
  femu_slice_t exposed;
  if (status == 499U) {
    exposed = femu_slice_from_cstr("Cache-Control, Content-Type, Date, Expires, Pragma, Vary");
  } else {
    const struct {
      const char *name;
      bool present;
    } k_list[] = {{"Cache-Control", true},
                  {"Content-Disposition", media},
                  {"Content-Length", true},
                  {"Content-Type", true},
                  {"Date", true},
                  {"ETag", etag},
                  {"Expires", true},
                  {"Last-Modified", media},
                  {"Location", location},
                  {"Pragma", media || location || status >= 400U},
                  {"Server", true},
                  {"Transfer-Encoding", true},
                  {"Vary", true},
                  {"X-GUploader-UploadID", true},
                  {"X-Goog-Gcs-Base-Ts", !location},
                  {"X-Goog-Generation", media},
                  {"X-Goog-Hash", media},
                  {"X-Goog-Metageneration", media},
                  {"X-Google-Trace", true}};
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, 320U);
    bool first = true;
    for (size_t i = 0U; i < sizeof(k_list) / sizeof(k_list[0]); i++) {
      if (!k_list[i].present) continue;
      if (!first) (void)femu_sbuf_puts(&b, ", ");
      (void)femu_sbuf_puts(&b, k_list[i].name);
      first = false;
    }
    if (!femu_sbuf_finish_arena(&b, &exposed)) exposed = femu_slice_from_cstr("");
  }
  se_drop_headers(c, se_is_vary_name);
  femu_storage_cors_headers_t h;
  memset(&h, 0, sizeof(h));
  h.name[0] = femu_slice_from_cstr("access-control-allow-origin");
  h.value[0] = origin;
  h.name[1] = femu_slice_from_cstr("access-control-allow-credentials");
  h.value[1] = femu_slice_from_cstr("true");
  h.name[2] = femu_slice_from_cstr("vary");
  h.value[2] = femu_slice_from_cstr("Origin, X-Origin");
  h.name[3] = femu_slice_from_cstr("access-control-expose-headers");
  h.value[3] = exposed;
  h.count = 4U;
  se_with_bucket_cors(c, &h);
}

/* A bucket configuration's CORS on an actual answer: the first rule matching the origin and method, else none. On the
 * XML API a wildcard expose list names the standard headers production adds (recorded C5). */
static void se_apply_bucket_cors(se_ctx_t *c, const femu_storage_bucket_cors_t *cors, bool has_origin,
                                 femu_slice_t origin, bool firebase) {
  femu_storage_cors_headers_t matched;
  bool hit = has_origin && femu_storage_cors_actual(cors, origin, c->req->method, c->arena, &matched);
  if (hit && !firebase) {
    for (size_t i = 0U; i < matched.count; i++) {
      if (se_is(matched.name[i], "access-control-expose-headers") && se_is(matched.value[i], "*")) {
        matched.value[i] = femu_slice_from_cstr(
            "*, Content-Length, Date, Server, Transfer-Encoding, X-GUploader-UploadID, X-Google-Trace");
      }
    }
  }
  se_with_bucket_cors(c, hit ? &matched : NULL);
}

/* Use the Storage handler for metadata PUT before considering upload size or spill attachments. */
bool femu_storage_request_needs_storage_handler(const femu_services_t *svc, const femu_http1_req_t *req,
                                                femu_arena_t *arena) {
  bool put = se_is(req->method, "PUT");
  bool upload = se_is(req->method, "POST") || put;
  if (!upload && !se_is(req->method, "GET") && !se_is(req->method, "PATCH") && !se_is(req->method, "DELETE")) {
    return false;
  }
  femu_slice_t bucket, name;
  st_path_kind_t path = classify_storage_path(req->path_raw, arena, &bucket, &name);
  if (femu_storage_shared_put(path == ST_PATH_GCS_OBJ, name.len, put)) return true;
  /* The upload collection's DELETE always addresses a session. The handler owns
   * the missing-ID and unknown-ID responses even when spilling is disabled. */
  if (se_is(req->method, "DELETE") && path == ST_PATH_GCS_UPLOAD && name.len == 0U) return true;
  if (upload) {
    if (path == ST_PATH_FB_V0 || (path == ST_PATH_GCS_UPLOAD && name.len == 0U)) {
      return svc->profile.storage_spill_object_bytes != 0U || req->body.len > FEMU_MAX_STORAGE_OBJ_BYTES;
    }
    if (path != ST_PATH_GCS_OBJ) return false;
  } else if (path != ST_PATH_FB_V0 && path != ST_PATH_GCS_OBJ && path != ST_PATH_GCS_DOWNLOAD) {
    return false;
  }
  if (name.len == 0U) return false;
  femu_slice_t key;
  femu_btree_attachment_t *attachment;
  const femu_cow_btree_t *store = &svc->storage_store;
  if (build_storage_key(bucket, name, arena, &key) &&
      femu_btree_get_attached(store, key, NULL, &attachment) && attachment != NULL) return true;
  if (path == ST_PATH_FB_V0 || req->query_raw.len == 0U) return false;
  femu_qparams_t query;
  femu_slice_t param;
  uint64_t generation;
  femu_svc_parse_qparams(req->query_raw, arena, &query);
  return femu_svc_get_qparam(&query, "generation", &param) &&
         femu_svc_parse_u64_strict(param, &generation) &&
         femu_st_version_key(bucket, name, generation, arena, &key) &&
         femu_btree_get_attached(store, key, NULL, &attachment) && attachment != NULL;
}

bool femu_storage_serve_http1(femu_services_t *svc,
                              const femu_http1_req_t *req,
                              femu_slice_t default_project_id,
                              femu_i128_t now,
                              femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_http_header_t *out_headers,
                              size_t out_header_cap,
                              size_t *out_header_count,
                              femu_slice_t *out_body) {
  femu_qparams_t qp;
  femu_svc_parse_qparams(req->query_raw, arena, &qp);
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.req = req;
  c.qp = &qp;
  c.project = default_project_id;
  c.now = now;
  c.arena = arena;
  c.status = out_status;
  c.reason = out_reason;
  c.ct = out_content_type;
  c.hdrs = out_headers;
  c.hdr_cnt = out_header_count;
  c.hdr_cap = out_header_cap >= 3U ? out_header_cap - 3U : 0U; /* Room for the CORS headers */
  c.body = out_body;
  *out_header_count = 0U;
  c.host = femu_slice_from_cstr("127.0.0.1");
  femu_slice_t host;
  if (se_hdr(&c, "host", &host) && host.len > 0U && host.len <= 255U && se_header_safe(host)) c.host = host;

  femu_slice_t origin = femu_slice_from_cstr("");
  bool has_origin = se_hdr(&c, "origin", &origin);
  /* A browser origin is served only when it is a loopback one, by the reference's rule (`loopback.rs`
   * `origin_is_local`), the one the server's gate applies first. Several `Origin` headers are refused outright: judging
   * one of them would let the other through unjudged. */
  size_t origin_count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (ascii_ieq_cstr(req->headers[i].name, "origin")) origin_count++;
  }
  if (origin_count > 1U || (has_origin && !femu_origin_is_loopback(origin))) {
    return se_plain_text(&c, 403U, "forbidden origin");
  }
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  /* Under strict, the JSON API's own CORS policy or the bucket's `storage.cors` decides the CORS headers. */
  femu_storage_cors_route_t cors_route;
  memset(&cors_route, 0, sizeof(cors_route));
  if (c.strict && !femu_storage_cors_route(req->method, req->path_raw, arena, &cors_route)) return se_oom(&c);
  const femu_storage_bucket_cors_t *bucket_cors = se_bucket_cors_for(&c, &cors_route);
  bool json_api_cors = c.strict && cors_route.json_api_endpoint;
  if (se_is(req->method, "OPTIONS")) {
    femu_slice_t requested;
    bool rules_route = se_is(req->path_raw, "/internal/setRules");
    c.hdr_cap = out_header_cap;
    if (json_api_cors) return se_json_api_preflight(&c, has_origin, origin);
    if (bucket_cors != NULL) return se_configured_preflight(&c, bucket_cors, has_origin, origin, cors_route.firebase);
    se_hdr_out(&c, "access-control-allow-methods",
               femu_slice_from_cstr(rules_route ? "GET,HEAD,PATCH,POST,DELETE" : "GET,HEAD,PUT,PATCH,POST,DELETE"));
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin, Access-Control-Request-Headers"));
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    if (se_hdr(&c, "access-control-request-headers", &requested) && se_header_safe(requested)) {
      se_hdr_out(&c, "access-control-allow-headers", requested);
    }
    return se_reply(&c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  c.shape.method = req->method;
  c.shape.has_origin = has_origin;
  c.shape.origin = origin;
  c.shape.now_unix_seconds = (int64_t)(femu_i128_to_native(now) / (__int128)1000000000);
  (void)se_route(&c);
  if (c.note_bucket.len > 0U && *out_status >= 200U && *out_status < 300U) se_note_undeclared_bucket(&c, c.note_bucket);
  bool framed = false;
  if (c.strict && !se_is(req->path_raw, "/internal/setRules")) {
    /* `production_framing`, then `frame` for a request shape the recordings cover. */
    femu_st_answer_t answer = {out_status, out_content_type, out_headers, out_header_count, out_header_cap, out_body};
    /* App Check and invalid bucket refusals return before production_framing but still pass through frame. */
    if (!c.ac_denied && !c.invalid_bucket_refused) femu_storage_production_charset(!c.fb_dialect, &answer, arena);
    framed = femu_storage_production_frame(&c.shape, &answer, arena);
  }
  c.hdr_cap = out_header_cap;
  /* The server's stamps on an answer not framed with production's header set (reference `storage_server::serve`,
   * `cors`). Strict stamps every such answer, `Origin` or not, with `nosniff` too; the emulator profile keeps its
   * stamps on a browser request only. */
  if (!framed && c.strict) se_hdr_out(&c, "x-content-type-options", femu_slice_from_cstr("nosniff"));
  if (!framed && (has_origin || c.strict) && bucket_cors == NULL && !(json_api_cors && has_origin)) {
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin"));
  }
  /* A cancelled session's 499 is answered for the origin that started it, whatever this request names. */
  if (json_api_cors && *c.status == 499U && c.session_origin.len > 0U) {
    se_json_api_cors(&c, c.session_origin);
  } else if (json_api_cors && has_origin) {
    se_json_api_cors(&c, origin);
  }
  if (bucket_cors != NULL) se_apply_bucket_cors(&c, bucket_cors, has_origin, origin, cors_route.firebase);
  return true;
}

/* --- Control Plane: Storage Ruleset --- */

static bool st_rules_route_reply(uint16_t status,
                                 femu_slice_t body,
                                 uint16_t *out_status,
                                 const char **out_reason,
                                 const char **out_content_type,
                                 femu_slice_t *out_body) {
  *out_status = status;
  *out_reason = status == 200U ? "OK"
                               : (status == 400U ? "Bad Request"
                                                 : (status == 404U ? "Not Found" : "Internal Server Error"));
  *out_content_type = "application/json";
  *out_body = body;
  return true;
}

bool femu_storage_handle_rules_route(femu_services_t *svc,
                                     femu_slice_t method,
                                     femu_slice_t body,
                                     femu_arena_t *arena,
                                     uint16_t *out_status,
                                     const char **out_reason,
                                     const char **out_content_type,
                                     femu_slice_t *out_body) {
#define ST_RULES_REPLY(status, lit) \
  st_rules_route_reply((status), femu_slice_from_cstr(lit), out_status, out_reason, out_content_type, out_body)
  if (femu_slice_eq(method, femu_slice_from_cstr("GET"))) {
    if (svc->storage_targets != NULL) {
      return ST_RULES_REPLY(200U, "{\"loaded\":true,\"source\":null,\"targeted\":true}");
    }
    if (svc->storage_rules == NULL) {
      return ST_RULES_REPLY(200U, "{\"loaded\":false,\"source\":null,\"targeted\":false}");
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, 64U + svc->storage_rules_source_len);
    (void)femu_sbuf_puts(&b, "{\"loaded\":true,\"source\":");
    (void)femu_sbuf_put_json_str(
        &b, femu_slice_from_bytes((const uint8_t *)svc->storage_rules_source, svc->storage_rules_source_len));
    (void)femu_sbuf_puts(&b, ",\"targeted\":false}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return ST_RULES_REPLY(500U, "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return st_rules_route_reply(200U, out, out_status, out_reason, out_content_type, out_body);
  }
  if (femu_slice_eq(method, femu_slice_from_cstr("DELETE"))) {
    (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
    return ST_RULES_REPLY(200U, "{\"loaded\":false}");
  }
  if (!femu_slice_eq(method, femu_slice_from_cstr("PUT"))) {
    return ST_RULES_REPLY(404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
  }
  femu_json_val_t root;
  const femu_json_val_t *src = NULL;
  if (femu_json_parse(body, arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
    src = femu_json_object_get(&root, femu_slice_from_cstr("source"));
  }
  if (src == NULL || src->kind != FEMU_JSON_STRING) {
    return ST_RULES_REPLY(400U, "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}");
  }
  /* An empty source is not a ruleset (DELETE unloads). */
  uint32_t line = 0U, col = 0U;
  femu_cel_err_t cerr = src->u.str_val.len == 0U
                            ? FEMU_CEL_ERR_SYNTAX
                            : femu_services_set_storage_rules(svc, src->u.str_val, &line, &col);
  if (cerr != FEMU_CEL_OK) {
    char msg[160];
    (void)snprintf(msg, sizeof(msg),
                   "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : rules do not parse: line %u, column %u\"}}", (unsigned)line,
                   (unsigned)col);
    return st_rules_route_reply(400U, femu_svc_arena_dup(arena, femu_slice_from_cstr(msg)), out_status, out_reason,
                                out_content_type, out_body);
  }
  return ST_RULES_REPLY(200U, "{\"loaded\":true}");
#undef ST_RULES_REPLY
}

static bool st_default_bucket_project(femu_slice_t bucket, femu_slice_t *out_proj) {
  static const char k_appspot[] = ".appspot.com";
  static const char k_app[] = ".firebasestorage.app";
  if (bucket.len > sizeof(k_appspot) - 1U &&
      memcmp(bucket.ptr + bucket.len - (sizeof(k_appspot) - 1U), k_appspot, sizeof(k_appspot) - 1U) == 0) {
    *out_proj = femu_slice_from_bytes(bucket.ptr, bucket.len - (sizeof(k_appspot) - 1U));
    return true;
  }
  if (bucket.len > sizeof(k_app) - 1U &&
      memcmp(bucket.ptr + bucket.len - (sizeof(k_app) - 1U), k_app, sizeof(k_app) - 1U) == 0) {
    *out_proj = femu_slice_from_bytes(bucket.ptr, bucket.len - (sizeof(k_app) - 1U));
    return true;
  }
  return false;
}

bool femu_storage_managed_bucket_exists(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                        femu_arena_t *arena) {
  femu_slice_t owner_proj;
  if (st_default_bucket_project(bucket, &owner_proj)) {
    return femu_slice_eq(owner_proj, project);
  }
  if (femu_storage_bucket_violation(bucket) != NULL) return false;
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  return se_bucket_exists(&c, bucket);
}

/* Atomic CoW-forked managed Storage batch put: validates every object against object size limit and
 * cumulative `storage.maxStoredBytes`, archives replaced live generations when bucket versioning is enabled,
 * and adopts the forked B-tree only if every object succeeds so a mid-export failure never corrupts an existing
 * backup. */
static bool se_restore_metadata(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc) {
  if (se_apply_patch(c, m, doc, SE_PATCH_RESTORE)) return false;
  const char *keys[] = {"generation", "metageneration", "size"};
  uint64_t *numbers[] = {&m->generation, &m->metageneration, &m->size};
  for (size_t i = 0; i < 3; ++i) {
    const femu_json_val_t *v = femu_json_object_get(doc, femu_slice_from_cstr(keys[i]));
    if (!v) continue;
    if (v->kind != FEMU_JSON_INT64 || v->u.int64_val < 0) return false;
    uint64_t n = (uint64_t)v->u.int64_val;
    if (i == 2 ? n != m->size : !n) return false;
    *numbers[i] = n;
  }
  se_patch_text(doc, "timeCreated", false, &m->time_created);
  se_patch_text(doc, "updated", false, &m->updated);
  const femu_json_val_t *tokens = femu_json_object_get(doc, femu_slice_from_cstr("downloadTokens"));
  if (!tokens) return true;
  if (tokens->kind != FEMU_JSON_ARRAY) return false;
  uint8_t *joined = femu_arena_alloc(c->arena, SE_MAX_CUSTOM_METADATA_BYTES);
  if (!joined) return false;
  size_t used = 0;
  for (size_t i = 0; i < tokens->u.array_val.count; ++i) {
    const femu_json_val_t *token = &tokens->u.array_val.items[i];
    if (token->kind != FEMU_JSON_STRING || !token->u.str_val.len ||
        used + (i != 0) + token->u.str_val.len > SE_MAX_CUSTOM_METADATA_BYTES) return false;
    if (i) joined[used++] = ',';
    memcpy(joined + used, token->u.str_val.ptr, token->u.str_val.len);
    used += token->u.str_val.len;
  }
  m->download_tokens = femu_slice_from_bytes(joined, used);
  return true;
}

static bool se_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena, const femu_json_val_t *metadata) {
  femu_slice_t owner_proj;
  if (st_default_bucket_project(bucket, &owner_proj) && !femu_slice_eq(owner_proj, project)) return false;
  if (femu_storage_bucket_violation(bucket) != NULL) return false;
  if (count == 0U) return true;
  uint64_t obj_limit = storage_upload_object_limit(svc);
  for (size_t i = 0U; i < count; i++) {
    if (se_object_name_violation(object_names[i]) != NULL || (uint64_t)bodies[i].len > obj_limit) return false;
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(object_names[i], object_names[j])) return false;
    }
  }
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.now = now;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;

  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(&c, bucket, &conf)) return false;

  femu_cow_btree_t staged;
  femu_btree_init(&staged);
  femu_btree_fork_view(&svc->storage_store, &staged);
  uint64_t saved_gen = svc->next_storage_gen;
  uint64_t stored_limit = svc->profile.storage_max_stored_bytes;

  for (size_t i = 0U; i < count; i++) {
    se_obj_meta_t m;
    memset(&m, 0, sizeof(m));
    m.bucket = bucket;
    m.name = object_names[i];
    m.content_type = femu_slice_from_cstr("application/octet-stream");
    if (!se_finish_new(&c, &m, bodies[i]) || (metadata && !se_restore_metadata(&c, &m, metadata))) {
      svc->next_storage_gen = saved_gen;
      femu_btree_destroy(&staged);
      return false;
    }
    femu_slice_t key, stored;
    if (!build_storage_key(m.bucket, m.name, arena, &key) || !se_serialize_stored(&m, arena, &stored)) {
      svc->next_storage_gen = saved_gen;
      femu_btree_destroy(&staged);
      return false;
    }
    bool archive = false;
    se_obj_meta_t archived;
    femu_slice_t version_key = {0}, version_record = {0};
    femu_slice_t ref;
    femu_btree_attachment_t *attachment = NULL;
    if (conf.versioning > 0 && femu_btree_get_attached(&staged, key, &ref, &attachment)) {
      femu_slice_t copy = femu_svc_arena_dup(arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(femu_json_val_t));
      se_obj_meta_t prev;
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, arena, root) != FEMU_JSON_OK ||
          !se_extract_stored_meta(m.bucket, m.name, root, arena, &prev)) {
        svc->next_storage_gen = saved_gen;
        femu_btree_destroy(&staged);
        return false;
      }
      prev.blob = (se_blob_t *)attachment;
      if (prev.generation != m.generation) {
        if (!se_prepare_archive(&c, &prev, &archived, &version_key, &version_record)) {
          svc->next_storage_gen = saved_gen;
          femu_btree_destroy(&staged);
          return false;
        }
        archive = true;
      }
    }
    if (stored_limit > 0U) {
      uint64_t freed = archive ? 0U : femu_storage_quota_key_size(&staged, key);
      if (!femu_storage_quota_admits(stored_limit, femu_storage_quota_stored_bytes(&staged), freed, m.size)) {
        svc->next_storage_gen = saved_gen;
        femu_btree_destroy(&staged);
        return false;
      }
    }
    if (m.spill_bytes.len > 0U) {
      m.blob = se_blob_write(m.spill_bytes);
      if (m.blob == NULL) {
        svc->next_storage_gen = saved_gen;
        femu_btree_destroy(&staged);
        return false;
      }
    }
    /* Write archive version BEFORE overwriting live key so archived.blob stays referenced throughout. */
    bool ok = true;
    if (archive) {
      ok = se_put_value(&staged, version_key, version_record, archived.blob) == FEMU_STORE_OK;
    }
    if (ok) {
      ok = se_put_value(&staged, key, stored, m.blob) == FEMU_STORE_OK;
    }
    if (m.blob != NULL) se_blob_release(&m.blob->attachment);
    if (!ok) {
      svc->next_storage_gen = saved_gen;
      femu_btree_destroy(&staged);
      return false;
    }
    if (m.generation >= svc->next_storage_gen) svc->next_storage_gen = m.generation + 1ULL;
  }

  femu_btree_adopt_fork(&svc->storage_store, &staged);
  return true;
}

bool femu_storage_managed_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena) {
  return se_put_batch(svc, project, bucket, object_names, bodies, count, now, arena, NULL);
}

bool femu_storage_restore_object(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                 femu_slice_t name, femu_slice_t body, const femu_json_val_t *metadata,
                                 femu_i128_t now, femu_arena_t *arena) {
  femu_slice_t key, previous;
  return build_storage_key(bucket, name, arena, &key) && !femu_btree_get(&svc->storage_store, key, &previous) &&
         se_put_batch(svc, project, bucket, &name, &body, 1, now, arena, metadata);
}

bool femu_storage_managed_get(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket, femu_slice_t object_name,
                              uint64_t max_bytes, femu_arena_t *arena, femu_slice_t *out_bytes, bool *out_found,
                              bool *out_too_large) {
  *out_bytes = femu_slice_from_bytes(NULL, 0U);
  *out_found = false;
  if (out_too_large != NULL) *out_too_large = false;
  femu_slice_t owner_proj;
  if (st_default_bucket_project(bucket, &owner_proj) && !femu_slice_eq(owner_proj, project)) {
    /* Another project's default bucket answers as absent (reference managed_storage.rs:289). */
    return true;
  }
  se_ctx_t c;
  memset(&c, 0, sizeof(c));
  c.svc = svc;
  c.arena = arena;
  c.project = project;
  c.strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(&c, bucket, object_name, &m, &found)) return false;
  if (!found) return true;
  if (max_bytes > 0U && m.size > max_bytes) {
    *out_found = true;
    if (out_too_large != NULL) *out_too_large = true;
    return true;
  }
  if (!se_object_bytes(&c, &m, out_bytes)) return false;
  *out_found = true;
  return true;
}
