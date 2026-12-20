#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "femu_storage_bucket_name.h"
#include "femu_storage_name_hash.h"
#include "femu_storage_version_rules.h"
#include "femu_format.h"
#include "femu_storage_names.h"
#include "femu_fs_admin_scalar.h"
#include "femu_fs_text_scan.h"
#include "femu_storage_routes.h"
#include "femu_storage_answers.h"
#include "femu_storage_lifecycle.h"
#include "femu_storage_checkpoint.h"
#include "femu_storage_metadata_plan.h"
#include "femu_storage_http_plan.h"
#include "femu_storage_route_plan.h"
#include "femu_storage_list_plan.h"
#include "femu_storage_store_plan.h"
#include "femu_storage_object_plan.h"
#include "femu_storage_clock_plan.h"
#include "femu_storage_xml_plan.h"
#include "femu_storage_firebase_plan.h"
#include "femu_storage_rule_values.h"
#include "femu_storage_control_plan.h"
#include "femu_storage_record.h"
#include "femu_storage_response_slot.h"
#include "femu_storage_compat_plan.h"
#include <limits.h>
#include "femu_svc_same.h"
#include "femu_md5_block.h"
#include "femu_svc_split.h"
#include "femu_services_internal.h"
#include "femu_fault_plan.h"
#include "femu_appcheck.h"
#include "femu_bearer.h"
#include "femu_session_scope.h"
#include "femu_storage_production.h"
#include "femu_serde_json.h"
#include "femu_json_esf.h"
#include "femu_storage_quota.h"
#include "femu_storage_multipart_scan.h"
#include "femu_storage_boundary_scan.h"
#include "femu_storage_path_scan.h"
#include "femu_storage_part_split.h"
#include "femu_storage_form_scan.h"
#include "femu_storage_versions_scan.h"
#include "femu_storage_md5.h"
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
#include "femu_storage_scan.h"
#include "femu_storage_conditions.h"
#include "femu_storage_base64_loose.h"
#include "femu_storage_percent.h"
#include "femu_storage_requests.h"
#include "femu_svc_text_out.h"
#include "femu_text_slice.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>

_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4 &&
               FEMU_JSON_OBJECT == 6, "Storage metadata JSON kinds");

_Static_assert(FEMU_ST_UPLOAD_FREE == 0 && FEMU_ST_UPLOAD_ACTIVE == 1 && FEMU_ST_UPLOAD_FINAL == 2 &&
               FEMU_ST_UPLOAD_CANCELLED == 3 && FEMU_ST_UPLOAD_DENIED == 4, "Storage upload state codes");

struct femu_storage_blob {
  femu_btree_attachment_t attachment;
  size_t references;
  int fd;
  size_t len;
  char path[];
};

static bool se_blob_read(const se_blob_t *blob, size_t offset, size_t length, femu_arena_t *arena, femu_slice_t *out);
static void se_session_release_spill(femu_services_t *svc, femu_storage_upload_t *u);
static bool se_slot_set_text(char *dst, size_t cap, size_t *out_len, femu_slice_t src);

/* --- Storage Session Cleanup --- */

static void storage_release_upload_buf(femu_services_t *svc, femu_storage_upload_t *u) {
  se_session_release_spill(svc, u);
  svc->retained_upload_bytes = femu_storage_remaining_memory(svc->retained_upload_bytes, u->cap, u->meta_json_len);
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
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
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
    size_t b_end;
    uint32_t form = femu_storage_bucket_path(path_raw.ptr, pl, path_raw.len, &b_end);
    if (form == 0U) continue;
    *out_bucket = femu_slice_from_bytes(path_raw.ptr + pl, b_end - pl);
    if (form == 1U) {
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

/* Valid UTF-8 is checked only for a name of an allowed length, as before the checks moved to femu_storage_scan.h. */
static bool valid_object_name(femu_slice_t obj) {
  if (obj.len == 0U || obj.len > 1024U) return false;
  return femu_storage_object_name_ok(obj.ptr, obj.len, femu_utf8_validate(obj.ptr, obj.len));
}

static femu_slice_t trim_ascii_ws(femu_slice_t s) {
  size_t a = femu_svc_blank_end(s.ptr, 0U, s.len);
  size_t b = femu_svc_blank_start(s.ptr, a, s.len);
  return femu_slice_from_bytes(s.ptr + a, b - a);
}

/* --- Preconditions Parser & Evaluator --- */

typedef struct {
  bool has_gm, has_mm, has_gnm, has_mnm;
  uint64_t gm, mm, gnm, mnm;
} st_precond_t;

static bool parse_storage_preconds(const femu_qparams_t *qp, st_precond_t *out) {
  memset(out, 0, sizeof(*out));
  femu_slice_t v = femu_slice_from_cstr("");
  bool present = femu_svc_get_qparam(qp, "ifGenerationMatch", &v);
  if (!femu_storage_condition_number(present, v.ptr, v.len, &out->has_gm, &out->gm)) return false;
  present = femu_svc_get_qparam(qp, "ifMetagenerationMatch", &v);
  if (!femu_storage_condition_number(present, v.ptr, v.len, &out->has_mm, &out->mm)) return false;
  present = femu_svc_get_qparam(qp, "ifGenerationNotMatch", &v);
  if (!femu_storage_condition_number(present, v.ptr, v.len, &out->has_gnm, &out->gnm)) return false;
  present = femu_svc_get_qparam(qp, "ifMetagenerationNotMatch", &v);
  if (!femu_storage_condition_number(present, v.ptr, v.len, &out->has_mnm, &out->mnm)) return false;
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

static bool se_load_flag(const femu_json_val_t *jobj, const char *key) {
  const femu_json_val_t *v = femu_json_object_get(jobj, femu_slice_from_cstr(key));
  return v != NULL && v->kind == FEMU_JSON_BOOL && v->u.bool_val;
}

static void se_load_content_type(const femu_json_val_t *jobj, femu_slice_t *out) {
  femu_slice_t ct = femu_slice_from_cstr("");
  st_str_member(jobj, "contentType", &ct);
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
  femu_slice_t num = femu_slice_from_cstr("");
  st_str_member(jobj, "generation", &num);
  out->generation = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "metageneration", &num);
  out->metageneration = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "size", &num);
  out->size = femu_storage_saved_number(num.ptr, num.len, 0ULL);

  se_load_content_type(jobj, &out->content_type);
  st_str_member(jobj, "contentDisposition", &out->content_disposition);
  out->empty_content_disposition = se_load_flag(jobj, "gcsEmptyContentDisposition");
  femu_slice_t tag;
  out->multipart = st_str_member(jobj, "multipartTag", &tag) && tag.len != 0;
  st_str_member(jobj, "storageClass", &out->storage_class);
  out->event_encoding_present = st_str_member(jobj, "contentEncoding", &out->content_encoding);
  out->event_language_present = st_str_member(jobj, "contentLanguage", &out->content_language);
  st_str_member(jobj, "cacheControl", &out->cache_control);
  out->event_cache_present = se_load_flag(jobj, "gcsEmptyCacheControl");
  st_str_member(jobj, "crc32c", &out->crc32c_b64);
  st_str_member(jobj, "etag", &out->etag);
  st_str_member(jobj, "timeCreated", &out->time_created);
  st_str_member(jobj, "updated", &out->updated);
  st_str_member(jobj, "downloadTokens", &out->download_tokens);
  st_str_member(jobj, "dataB64", &out->data_b64);
  const femu_json_val_t *v = femu_json_object_get(jobj, femu_slice_from_cstr("metadata"));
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

  uint32_t custom = femu_storage_cel_custom(m->has_custom_meta, m->custom_count, false);
  if (custom == 2U) {
    femu_cel_kv_t *ments = (femu_cel_kv_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_kv_t));
    femu_cel_val_t *mvs = (femu_cel_val_t *)femu_arena_alloc(arena, m->custom_count * sizeof(femu_cel_val_t));
    if (ments == NULL || mvs == NULL) return false;
    memset(mvs, 0, m->custom_count * sizeof(femu_cel_val_t));
    size_t mc = 0U;
    for (size_t i = 0U; i < m->custom_count; i++) {
      bool token = femu_slice_eq(m->custom_members[i].key, femu_slice_from_cstr("firebaseStorageDownloadTokens"));
      if (!femu_storage_event_member(token ? FEMU_JSON_NULL : m->custom_members[i].value->kind, token)) continue;
      mvs[mc].kind = FEMU_CEL_VAL_STRING;
      mvs[mc].u.slice_v = m->custom_members[i].value->u.str_val;
      ments[mc].key = m->custom_members[i].key;
      ments[mc].val = &mvs[mc];
      mc++;
    }
    vs[12].kind = FEMU_CEL_VAL_MAP;
    vs[12].u.map_v.entries = ments;
    vs[12].u.map_v.count = mc;
  } else if (custom == 1U) {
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
  femu_sbuf_init(&b, arena, femu_storage_wire_size(320U, include_data_b64 ? m->data_b64.len : 0U, 1U, SIZE_MAX));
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
  (void)femu_sbuf_put(&b, nums, femu_storage_format_length(nn, sizeof(nums)));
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


static void st_sbuf_put_pct_enc(femu_sbuf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t esc[3] = {s.ptr[i], 0U, 0U};
    bool keep = femu_storage_unreserved(s.ptr[i]);
    if (!keep) femu_storage_percent_put(s.ptr[i], esc);
    (void)femu_sbuf_put(b, esc, keep ? 1U : 3U);
  }
}

static void se_time_ms(femu_slice_t ts, char out[40]);

static bool serialize_storage_event_obj_json(const st_obj_meta_t *m,
                                             femu_slice_t md5_b64,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  uint32_t source = femu_storage_digest_source(m->multipart, md5_b64.len, m->data_b64.len);
  if (source != 0U) {
    femu_slice_t raw_bytes = femu_slice_from_bytes(NULL, 0U);
    if (source == 2U && femu_base64_std_decode(m->data_b64, arena, &raw_bytes) != FEMU_CRYPTO_OK) {
      return false;
    }
    uint8_t md5_raw[16];
    femu_md5_digest(raw_bytes.ptr, raw_bytes.len, md5_raw);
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
  femu_sbuf_init(&id_sb, arena, femu_storage_link_size(32U, m->bucket.len, m->name.len, 0U, SIZE_MAX));
  (void)femu_sbuf_put(&id_sb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_put_byte(&id_sb, '/');
  (void)femu_sbuf_put(&id_sb, m->name.ptr, m->name.len);
  (void)femu_sbuf_put_byte(&id_sb, '/');
  (void)femu_sbuf_puts(&id_sb, gen_buf);
  femu_slice_t id_sl;
  if (!femu_sbuf_finish_arena(&id_sb, &id_sl)) return false;

  femu_sbuf_init(&self_sb, arena, femu_storage_link_size(64U, 0U, m->bucket.len, m->name.len, SIZE_MAX));
  (void)femu_sbuf_puts(&self_sb, "https://www.googleapis.com/storage/v1/b/");
  (void)femu_sbuf_put(&self_sb, m->bucket.ptr, m->bucket.len);
  (void)femu_sbuf_puts(&self_sb, "/o/");
  st_sbuf_put_pct_enc(&self_sb, m->name);
  femu_slice_t self_sl;
  if (!femu_sbuf_finish_arena(&self_sb, &self_sl)) return false;

  femu_sbuf_init(&media_sb, arena, femu_storage_link_size(96U, 0U, m->bucket.len, m->name.len, SIZE_MAX));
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
  if (femu_storage_custom_wire(custom_str_cnt, true, m->download_tokens.len, false) != 0U) {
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
  femu_sbuf_init(&b, arena, femu_storage_link_size(8U, bucket.len, obj_name.len, 0U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "obj/");
  (void)femu_sbuf_put(&b, bucket.ptr, bucket.len);
  (void)femu_sbuf_put_byte(&b, '/');
  (void)femu_sbuf_put(&b, obj_name.ptr, obj_name.len);
  return femu_sbuf_finish_arena(&b, out);
}

/* Shared listener: only demo projects under the emulator profile may omit an unmatched target's release. */
static bool storage_requires_rules(const femu_services_t *svc, femu_slice_t project, femu_slice_t bucket) {
  return femu_storage_rules_apply(femu_services_storage_ruleset(svc, bucket) != NULL, svc->storage_targets != NULL,
                                  svc->profile.kind == FEMU_PROFILE_STRICT,
                                  femu_svc_prefix(project.ptr, project.len, (const uint8_t *)"demo-", 5U));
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
  for (size_t p = femu_storage_slashes_end(path_str.ptr, 0U, path_str.len); p < path_str.len;) {
    if (c >= 129U) return false;
    size_t end = femu_svc_find(path_str.ptr, p, path_str.len, 47U);
    out_segs[c++] = femu_slice_from_bytes(path_str.ptr + p, end - p);
    p = femu_storage_slashes_end(path_str.ptr, end, path_str.len);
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
    p = femu_svc_find(csv.ptr, st, csv.len, ',');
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
  femu_sbuf_init(&b, arena, femu_storage_link_size(4U, existing.len, incoming.len, 0U, SIZE_MAX));
  size_t count = 0U;
  femu_slice_t sources[2] = {existing, incoming};
  for (size_t s = 0U; s < 2U; s++) {
    femu_slice_t csv = sources[s];
    size_t p = 0U;
    while (p < csv.len) {
      size_t lo, hi;
      p = femu_storage_list_item(csv.ptr, p, csv.len, &lo, &hi);
      femu_slice_t tok = femu_slice_from_bytes(csv.ptr + lo, hi - lo);
      if (p < csv.len) p++;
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
  uint32_t action = femu_storage_declared_field(field->kind, false);
  if (action == 2U) return false;
  bool text = action == 1U;
  *value = text ? field->u.str_val : femu_slice_from_cstr("");
  *empty = femu_storage_empty_header(false, preserve_empty, text, value->len);
  return !femu_utf8_has_control_char(*value);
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
  if (!femu_storage_header_safe(io_meta->content_type.ptr, io_meta->content_type.len)) return false;
  if (jin == NULL) return true;
  if (jin->kind != FEMU_JSON_OBJECT) return false;

  const femu_json_val_t *jn = femu_json_object_get(jin, femu_slice_from_cstr("name"));
  if (jn != NULL && jn->kind != FEMU_JSON_NULL) {
    if (jn->kind != FEMU_JSON_STRING) return false;
    if (out_name_from_json != NULL) *out_name_from_json = jn->u.str_val;
  }
  const femu_json_val_t *jct = femu_json_object_get(jin, femu_slice_from_cstr("contentType"));
  if (jct != NULL) {
    bool controls = jct->kind == FEMU_JSON_STRING && femu_utf8_has_control_char(jct->u.str_val);
    uint32_t action = femu_storage_declared_field(jct->kind, controls);
    if (action == 2U) return false;
    io_meta->content_type = action == 1U ? jct->u.str_val : femu_slice_from_cstr("application/octet-stream");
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
        bool token = mv->kind == FEMU_JSON_STRING && femu_slice_eq(mk, femu_slice_from_cstr("firebaseStorageDownloadTokens"));
        uint32_t action = femu_storage_custom_action(mv->kind, token);
        if (action == 0U) continue;
        if (action == 1U) return false;
        if (action == 2U) {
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
  const uint8_t *s = ct_hdr.ptr;
  size_t len = ct_hdr.len;
  size_t semi = femu_svc_find(s, 0U, len, ';');
  size_t ta = femu_svc_blank_end(s, 0U, semi);
  size_t tb = femu_svc_blank_start(s, ta, semi);
  if (tb - ta < 10U || !femu_svc_ieq(s + ta, 10U, (const uint8_t *)"multipart/", 10U)) return false;
  size_t p = semi < len ? semi + 1U : len;
  while (p < len) {
    size_t start = p;
    p = femu_storage_param_end(s, start, len);
    size_t pa = femu_svc_blank_end(s, start, p);
    size_t pb = femu_svc_blank_start(s, pa, p);
    if (p < len) p++; /* past the `;` */
    size_t eq = femu_svc_find(s, pa, pb, '=');
    if (eq == pb) continue;
    size_t kb = femu_svc_blank_start(s, pa, eq);
    if (!femu_svc_ieq(s + pa, kb - pa, (const uint8_t *)"boundary", 8U)) continue;
    size_t va = femu_svc_blank_end(s, eq + 1U, pb);
    size_t vb = femu_svc_blank_start(s, va, pb);
    size_t lo = 0U, hi = 0U;
    if (!femu_storage_boundary_value(s, va, vb, &lo, &hi)) return false;
    *out_boundary = femu_slice_from_bytes(s + lo, hi - lo);
    return true;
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
  while (i <= body.len && dlen <= body.len - i) {
    if (!femu_storage_delim_candidate(body.ptr, body.len, i, delim, dlen)) {
      i++;
      continue;
    }
    size_t q = i + dlen;
    bool close_mark = body.len - q >= 2U && body.ptr[q] == '-' && body.ptr[q + 1U] == '-';
    q = femu_storage_mp_blank_end(body.ptr, body.len, close_mark ? q + 2U : q);
    /* The line ends here: the end of the body, or a line break. */
    uint8_t line_break = femu_storage_part_bare(body.ptr, q, body.len);
    if (q != body.len && line_break == 0U) {
      i++;
      continue;
    }
    if (bcnt >= 4U) return false;
    q += line_break == 1U ? 2U : line_break == 2U ? 1U : 0U;
    bpos[bcnt] = i;
    after_line[bcnt] = q;
    is_closing[bcnt] = close_mark;
    bcnt++;
    if (close_mark) break;
    i = q;
  }
  if (bcnt != 3U || is_closing[0] || is_closing[1] || !is_closing[2]) return false;

  femu_slice_t raw_parts[2];
  for (size_t pk = 0U; pk < 2U; pk++) {
    size_t ps = after_line[pk];
    size_t pe = bpos[pk + 1U];
    if (pe < ps) return false;
    pe = femu_storage_part_content_end(body.ptr, ps, pe, SIZE_MAX);
    if (pe == SIZE_MAX) return false;
    raw_parts[pk] = femu_slice_from_bytes(body.ptr + ps, pe - ps);
  }

  bool typed[2] = {false, false};
  for (size_t pk = 0U; pk < 2U; pk++) {
    femu_slice_t rp = raw_parts[pk];
    size_t hend = 0U, bstart = femu_storage_part_bare(rp.ptr, 0U, rp.len);
    if (bstart != 0U) {
      bstart = bstart == 1U ? 2U : 1U;
    } else {
      size_t blank = femu_storage_blank_line(rp.ptr, 0U, rp.len);
      if (blank == rp.len) return false;
      hend = rp.ptr[blank] == '\r' ? blank + 2U : blank + 1U;
      bstart = rp.ptr[blank] == '\r' ? blank + 4U : blank + 2U;
    }
    /* Scan part headers for `Content-Type` */
    size_t hp = 0U;
    while (hp < hend) {
      size_t ls = hp;
      size_t le = femu_svc_find(rp.ptr, ls, hend, '\n');
      hp = le < hend ? le + 1U : le;
      if (le > ls && rp.ptr[le - 1U] == '\r') le--;
      size_t col = femu_svc_find(rp.ptr, ls, le, ':');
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
  if ((uint64_t)media_bytes.len > femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES)) {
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
  uint8_t crc_be[4];
  femu_storage_be32_put(crc, crc_be);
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
  next_m.etag = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)etag_buf, femu_storage_format_length(etn, sizeof(etag_buf))));
  next_m.time_created = femu_svc_arena_dup(arena, femu_slice_from_cstr(rfc_now));
  next_m.updated = next_m.time_created;
  next_m.data_b64 = data_b64;

  uint32_t token = femu_storage_compat_token(is_gcs, explicit_dl_tok.len, next_m.download_tokens.len);
  if (token == 1U) {
    next_m.download_tokens = explicit_dl_tok;
  } else if (token == 2U) {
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
    bool evaluated = femu_services_eval_storage_rules(svc,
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
                                                      &allowed);
    uint32_t approval = femu_storage_compat_approval(evaluated, allowed);
    if (approval == 500U) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    if (approval == 403U) {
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
  svc->next_storage_gen = femu_storage_generation_advance(0, true, svc->next_storage_gen, next_gen);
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

/* The prefix `name` folds into under `delimiter` (the first delimiter after `prefix`), or an empty slice. */
static femu_slice_t se_fold(femu_slice_t name, femu_slice_t prefix, femu_slice_t delimiter) {
  size_t rest = femu_storage_fold_span(name.len, prefix.len, delimiter.len);
  if (rest != 0U) {
    size_t at = femu_storage_form_find(name.ptr + prefix.len, rest, delimiter.ptr, delimiter.len);
    if (at < rest) return femu_slice_from_bytes(name.ptr, prefix.len + at + delimiter.len);
  }
  return femu_slice_from_bytes(NULL, 0U);
}

static bool st_list_scan_cb(femu_slice_t key, femu_slice_t val, void *ctx_raw) {
  (void)val;
  st_list_scan_t *ctx = (st_list_scan_t *)ctx_raw;
  if (key.len <= ctx->key_prefix.len || !femu_svc_prefix(key.ptr, key.len, ctx->key_prefix.ptr, ctx->key_prefix.len)) return false;
  femu_slice_t oname = femu_slice_from_bytes(key.ptr + ctx->key_prefix.len, key.len - ctx->key_prefix.len);
  if (!femu_svc_prefix(oname.ptr, oname.len, ctx->prefix.ptr, ctx->prefix.len)) return true;
  if (ctx->hide_empty_segs && femu_storage_empty_segment(oname.ptr, oname.len)) return true;
  if (!femu_storage_in_offsets(ctx->has_start_off, ctx->has_start_off ? femu_slice_cmp(oname, ctx->start_off) : 0,
                               ctx->has_end_off, ctx->has_end_off ? femu_slice_cmp(oname, ctx->end_off) : 0)) return true;

  if (ctx->count >= ctx->cap) {
    size_t ncap = femu_storage_listing_growth(ctx->cap, 32U, SIZE_MAX / sizeof(femu_slice_t));
    if (ncap <= ctx->count) {
      ctx->oom = true;
      return false;
    }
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
  return femu_storage_entry_order(femu_slice_cmp(ea->key, eb->key), ea->is_prefix, eb->is_prefix);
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
      femu_storage_normalize_cursor(norm, ptok_sl.ptr, ptok_sl.len);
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
    bool evaluated = femu_services_eval_storage_rules(svc,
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
                                                      &allowed);
    uint32_t approval = femu_storage_compat_approval(evaluated, allowed);
    if (approval == 500U) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    if (approval == 403U) {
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
  femu_sbuf_init(&lo_b, arena, femu_storage_wire_size(16U, bucket.len, 1U, SIZE_MAX));
  femu_sbuf_init(&hi_b, arena, femu_storage_wire_size(16U, bucket.len, 1U, SIZE_MAX));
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
    if (scan.count > SIZE_MAX / sizeof(*entries)) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    entries = (st_list_entry_t *)femu_arena_alloc(arena, scan.count * sizeof(*entries));
    if (entries == NULL) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
    }
    for (size_t i = 0U; i < scan.count; i++) {
      femu_slice_t folded = se_fold(scan.names[i], prefix, delimiter);
      entries[ecnt].is_prefix = folded.ptr != NULL;
      entries[ecnt].key = folded.ptr != NULL ? folded : scan.names[i];
      ecnt++;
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
    bool matches = !is_gcs || femu_svc_prefix(after_cursor.ptr, after_cursor.len, prefix.ptr, prefix.len);
    while (start_idx < ecnt && femu_storage_cursor_skip(femu_slice_cmp(entries[start_idx].key, after_cursor), is_gcs, matches)) {
      start_idx++;
    }
  }
  size_t prefix_from, prefix_to;
  size_t end = femu_storage_page_window(ecnt, start_idx, (size_t)clamped_max, &prefix_from, &prefix_to);
  size_t page_n = end - start_idx;
  bool has_more = end < ecnt;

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
    size_t index;
    uint32_t kind = femu_storage_page_token(ecnt, start_idx, end, is_gcs, &index);
    if (kind == 1U) {
      next_tok = entries[index].key;
    } else {
      femu_slice_t last_key = entries[index].key;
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
  size_t index = FEMU_MAX_STORAGE_UPLOADS;
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_st_upload_state_t state = svc->uploads[i].state;
    index = femu_storage_slot_step(i, index, FEMU_MAX_STORAGE_UPLOADS, state);
    if (state == FEMU_ST_UPLOAD_FREE) break;
  }
  if (index == FEMU_MAX_STORAGE_UPLOADS) return NULL;
  femu_storage_upload_t *slot = &svc->uploads[index];
  if (slot->state != FEMU_ST_UPLOAD_FREE) storage_free_upload_slot(svc, slot);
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
  slot->upload_id_len = femu_storage_format_length(n, sizeof(slot->upload_id));
  slot->state = FEMU_ST_UPLOAD_ACTIVE;
  slot->is_gcs = is_gcs;
  return slot;
}

static femu_storage_upload_t *find_upload_slot(femu_services_t *svc, bool is_gcs, femu_slice_t id, femu_slice_t bucket) {
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &svc->uploads[i];
    if (femu_storage_slot_open((uint8_t)u->upload_id[0], u->state != FEMU_ST_UPLOAD_FREE, u->is_gcs == is_gcs,
                               u->upload_id_len, id.len) &&
        femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id) &&
        femu_slice_eq(femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len), bucket)) {
      return u;
    }
  }
  return NULL;
}

typedef enum { UPLOAD_APPENDED, UPLOAD_TOO_LARGE, UPLOAD_BUDGET_EXHAUSTED,
               UPLOAD_ALLOCATION_FAILED, UPLOAD_SPILL_FAILED } upload_append_result_t;

_Static_assert(UPLOAD_TOO_LARGE == 1 && UPLOAD_BUDGET_EXHAUSTED == 2 && UPLOAD_ALLOCATION_FAILED == 3 &&
               UPLOAD_SPILL_FAILED == 4, "Storage append failure codes");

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
    size_t ncap = femu_storage_upload_capacity(u->cap, need, max_capacity);
    size_t delta = ncap - u->cap;
    if (!femu_storage_span_held(svc->retained_upload_bytes, delta, max_capacity)) {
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
  const size_t budget = (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES;
  if (u->received > svc->retained_upload_bytes || svc->retained_upload_bytes > budget) {
    *out_over_budget = true;
    return false;
  }
  size_t total;
  uint32_t place = femu_storage_final_media(u->received, chunk.len, svc->retained_upload_bytes, budget, &total);
  *out_over_budget = place == 3U;
  if (*out_over_budget) return false;
  if (place == 0U) {
    *out_media = chunk;
    return true;
  }
  if (place == 1U) {
    *out_media = femu_slice_from_bytes(u->buf, total);
    return true;
  }
  uint8_t *combined = (uint8_t *)femu_arena_alloc(arena, total);
  if (combined == NULL) return false;
  memcpy(combined, u->buf, u->received);
  memcpy(combined + u->received, chunk.ptr, chunk.len);
  *out_media = femu_slice_from_bytes(combined, total);
  return true;
}

static bool token_matches_comma_list(femu_slice_t csv, femu_slice_t tok) {
  if (tok.len == 0U || csv.len == 0U) return false;
  size_t p = 0U;
  while (p < csv.len) {
    size_t st = p;
    p = femu_svc_find(csv.ptr, st, csv.len, ',');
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
  bool root = pkind == ST_PATH_FB_ROOT;
  bool root_get = root && !svc->storage_disabled && femu_slice_eq(req->method, femu_slice_from_cstr("GET"));
  uint32_t entry = femu_storage_compat_entry(svc->storage_disabled, root, root_get, pkind == ST_PATH_BAD_ENCODING);
  if (entry == 1U) {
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

  if (entry == 2U || entry == 3U) {
    if (entry == 3U) {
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
  if (entry == 4U) {
    return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                             "Invalid percent-encoding or UTF-8 in object name",
                             out_status, out_reason, out_content_type, out_body);
  }
  /* The service clears the extra header count before dispatch. A start adds three headers, a status response
   * adds at most two and all other responses add at most one. Each such branch returns immediately. */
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
  if (!femu_storage_bucket_name_ok(bucket.ptr, bucket.len)) {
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
  bool get = femu_slice_eq(req->method, femu_slice_from_cstr("GET"));
  bool firebase = !is_gcs && (ascii_ieq_cstr(upload_proto, "resumable") || upload_cmd.len > 0U);
  bool resumable = pkind == ST_PATH_GCS_UPLOAD && femu_slice_eq(upload_type, femu_slice_from_cstr("resumable"));
  uint32_t route = femu_storage_compat_route(get, obj_name.len != 0U, is_gcs, pkind == ST_PATH_GCS_UPLOAD,
                                            firebase, resumable, upload_id.len);
  if (route == 1U) {
    return handle_storage_list(svc, is_gcs, qp, default_project_id, bucket, enforce_st_rules,
                               auth, now, arena, out_status, out_reason, out_content_type, out_body);
  }

  /* =========================================================================
   * 2. Firebase `/v0` Resumable Upload (`X-Goog-Upload-Protocol: resumable`)
   * ========================================================================= */
  if (route == 2U) {
    bool c_start = false, c_upload = false, c_final = false, c_query = false, c_cancel = false;
    if (upload_cmd.len == 0U) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Missing X-Goog-Upload-Command header",
                               out_status, out_reason, out_content_type, out_body);
    }
    size_t cp = 0U;
    while (cp < upload_cmd.len) {
      size_t cs = cp, end;
      cp = femu_svc_split_next(upload_cmd.ptr, cs, upload_cmd.len, 44U, &end);
      femu_slice_t tok = trim_ascii_ws(femu_slice_from_bytes(upload_cmd.ptr + cs, end - cs));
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
    uint32_t command = femu_storage_compat_command(c_start, c_upload, c_final, c_query, c_cancel);
    if (command == 0U) {
      return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                               "Conflicting X-Goog-Upload-Command tokens",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (command == 1U) {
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
        if (!femu_svc_decimal_bounded(h_cl.ptr, 0U, h_cl.len, UINT64_MAX, &decl_len)) {
          return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                   "Invalid X-Goog-Upload-Header-Content-Length",
                                   out_status, out_reason, out_content_type, out_body);
        }
        if (decl_len > femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES)) {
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
        if (!femu_storage_header_safe(h_ct.ptr, h_ct.len) || h_ct.len >= sizeof(((femu_storage_upload_t *)0)->content_type)) {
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
      if (femu_storage_session_credential(admitted.bound, admitted.privileged)) {
        u->ac_bound = true;
        memcpy(u->ac_app_id, admitted.app_id, sizeof(u->ac_app_id));
        memcpy(u->ac_epoch, admitted.epoch, sizeof(u->ac_epoch));
      }
      if (!se_slot_set_text(u->bucket, sizeof(u->bucket), &u->bucket_len, bucket) ||
          !se_slot_set_text(u->obj_name, sizeof(u->obj_name), &u->obj_name_len, obj_name)) {
        storage_free_upload_slot(svc, u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      (void)se_slot_set_text(u->content_type, sizeof(u->content_type), &u->content_type_len, tmp_m.content_type);
      femu_slice_t q_dl = femu_slice_from_cstr("");
      if (femu_svc_get_qparam(qp, "downloadTokens", &q_dl)) {
        (void)se_slot_set_text(u->dl_token, sizeof(u->dl_token), &u->dl_token_len, q_dl);
      }
      if (req->body.len > 0U) {
        if (!femu_storage_span_held(svc->retained_upload_bytes, req->body.len, (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES)) {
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
      femu_sbuf_init(&ub, arena, femu_storage_wire_size(192U, enc_name.len, 1U, SIZE_MAX));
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

      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-url"), up_url);
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr("active"));
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-chunk-granularity"), femu_slice_from_cstr("262144"));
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
    bool same = raw_auth_hdr.len > 0U && raw_auth_hdr.len == saved_hdr.len && femu_ct_slice_eq(raw_auth_hdr, saved_hdr);
    uint32_t starter = femu_storage_compat_starter(raw_auth_hdr.len, saved_hdr.len, same);
    if (starter == 1U) {
      return reply_storage_err(false, arena, 403U, "Forbidden", "forbidden",
                               "Upload session principal mismatch",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (starter == 2U) {
      if (!femu_auth_extract_bearer(svc, saved_hdr, now, arena, &eff_auth, &eff_admin)) {
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_UNAUTHENTICATED, arena, out_status, out_reason, out_content_type, out_body);
      }
    } else if (starter == 3U) {
      eff_admin = u->starter_admin_bypass;
    }

    if (command == 3U) {
      uint32_t label = femu_storage_compat_query(u->state);
      const char *st_str = label == 1U ? "active" : label == 2U ? "final" : "cancelled";
      char rcv_buf[32];
      int rn = snprintf(rcv_buf, sizeof(rcv_buf), "%zu", u->received);
      femu_slice_t rcv_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rcv_buf, femu_storage_format_length(rn, sizeof(rcv_buf))));
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr(st_str));
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-size-received"), rcv_sl);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    if (command == 4U) {
      if (femu_storage_cancel_step(u->state) == 0U) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload already finalized",
                                 out_status, out_reason, out_content_type, out_body);
      }
      u->state = FEMU_ST_UPLOAD_CANCELLED;
      storage_release_upload_buf(svc, u);
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr("cancelled"));
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_cstr("Upload was cancelled");
      return true;
    }

    if (femu_storage_denied_replay(u->state, c_upload, c_final, req->body.len)) {
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr("final"));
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
      bool present = femu_http1_get_header(req, "x-goog-upload-offset", &off_sl);
      if (present) off_sl = trim_ascii_ws(off_sl);
      if (!present || !femu_svc_decimal_bounded(off_sl.ptr, 0U, off_sl.len, UINT64_MAX, &off_val)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Missing or invalid X-Goog-Upload-Offset",
                                 out_status, out_reason, out_content_type, out_body);
      }
      uint64_t next_rec = 0ULL;
      uint8_t step_rc = FemuStorageAuthSpec_st_resumable_chunk_step(
          (uint64_t)u->received, off_val, (uint64_t)req->body.len, femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES), &next_rec);
      uint32_t chunk = femu_storage_compat_chunk(step_rc, false, u->has_declared_total, false, next_rec, u->declared_total);
      if (chunk == 1U) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload offset mismatch",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (chunk == 2U) {
        return reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (chunk == 3U) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Upload exceeds declared X-Goog-Upload-Header-Content-Length",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (!c_final) {
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES));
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
      femu_slice_t rcv_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rcv_buf, femu_storage_format_length(rn, sizeof(rcv_buf))));
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr("active"));
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-size-received"), rcv_sl);
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_bytes((const uint8_t *)"", 0U);
      return true;
    }

    femu_slice_t fin_chunk = c_upload ? req->body : femu_slice_from_bytes(NULL, 0U);
    uint64_t final_len;
    if (!femu_storage_compat_length(u->received, fin_chunk.len, SIZE_MAX, u->has_declared_total,
                                    u->declared_total, false, 0ULL, &final_len)) {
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
    uint32_t next = femu_storage_compat_complete(false, ok, *out_status);
    if (next == FEMU_ST_UPLOAD_ACTIVE) return ok;
    bool terminal = next == FEMU_ST_UPLOAD_FINAL || next == FEMU_ST_UPLOAD_DENIED;
    if (terminal) u->received = (size_t)final_len;
    u->state = (femu_st_upload_state_t)next;
    storage_release_upload_buf(svc, u);
    if (terminal) push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("x-goog-upload-status"), femu_slice_from_cstr("final"));
    return ok;
  }

  /* =========================================================================
   * 3. GCS Resumable Upload (`/upload/storage/v1/b/{bucket}/o?uploadType=resumable` & `?upload_id=...`)
   * ========================================================================= */
  if (route == 3U) {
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
      if (femu_storage_session_credential(admitted.bound, admitted.privileged)) {
        u->ac_bound = true;
        memcpy(u->ac_app_id, admitted.app_id, sizeof(u->ac_app_id));
        memcpy(u->ac_epoch, admitted.epoch, sizeof(u->ac_epoch));
      }
      if (!se_slot_set_text(u->bucket, sizeof(u->bucket), &u->bucket_len, bucket) ||
          !se_slot_set_text(u->obj_name, sizeof(u->obj_name), &u->obj_name_len, obj_name)) {
        storage_free_upload_slot(svc, u);
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      (void)se_slot_set_text(u->content_type, sizeof(u->content_type), &u->content_type_len, tmp_m.content_type);
      u->has_gm = precond.has_gm; u->gm = precond.gm;
      u->has_mm = precond.has_mm; u->mm = precond.mm;
      u->has_gnm = precond.has_gnm; u->gnm = precond.gnm;
      u->has_mnm = precond.has_mnm; u->mnm = precond.mnm;
      if (req->body.len > 0U) {
        if (!femu_storage_span_held(svc->retained_upload_bytes, req->body.len, (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES)) {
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
      push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("Location"), loc);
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

    bool remove = femu_slice_eq(req->method, femu_slice_from_cstr("DELETE"));
    uint32_t method = femu_storage_compat_method(remove, !remove && femu_slice_eq(req->method, femu_slice_from_cstr("PUT")),
                                                u->state);
    if (method == 1U || method == 2U) {
      if (method == 1U) {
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

    if (method == 3U) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "GCS resumable continuation requires PUT or DELETE",
                               out_status, out_reason, out_content_type, out_body);
    }

    femu_slice_t cr_hdr = femu_slice_from_cstr("");
    bool has_cr = femu_http1_get_header(req, "content-range", &cr_hdr);
    bool has_tot = false;
    uint64_t so = 0ULL, eo = 0ULL, tot = 0ULL;
    uint32_t cr_form = has_cr ? femu_storage_content_range(cr_hdr.ptr, cr_hdr.len, &so, &eo, &has_tot, &tot) : 0U;
    bool is_star_zero = cr_form == 2U;
    uint32_t response = femu_storage_compat_response(has_cr, cr_form, req->body.len, u->state);
    if (response == 1U) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Invalid Content-Range header",
                               out_status, out_reason, out_content_type, out_body);
    }

    if (response == 2U) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Status probe must have empty body",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (response == 3U) {
      *out_status = 499U;
      *out_reason = "Client Closed Request";
      *out_content_type = "text/plain; charset=utf-8";
      *out_body = femu_slice_from_cstr("Upload was cancelled");
      return true;
    }
    if (response == 4U) {
      *out_status = 200U;
      *out_reason = "OK";
      *out_content_type = "application/json";
      *out_body = u->final_resp_json != NULL
                      ? femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)u->final_resp_json, u->final_resp_json_len))
                      : femu_slice_from_cstr("{}");
      return true;
    }
    if (response == 6U) {
      return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                               "Upload already finalized",
                               out_status, out_reason, out_content_type, out_body);
    }

    bool do_finalize = false;
    if (response == 5U) {
      /* An active probe reports progress without appending bytes. */
      do_finalize = false;
    } else if (!has_cr || is_star_zero) {
      uint32_t whole = femu_storage_compat_whole(is_star_zero, u->received, req->body.len,
                                                femu_storage_spool_limit(svc->profile.storage_max_object_bytes,
                                                                         FEMU_MAX_STORAGE_OBJ_BYTES),
                                                u->has_declared_total, u->declared_total);
      if (whole == 1U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Upload offset mismatch",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (whole == 2U) {
        return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (whole == 3U) {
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
          femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES), &next_rec, &is_fin);
      uint32_t chunk = femu_storage_compat_chunk(grc, has_tot, u->has_declared_total, is_fin, next_rec, u->declared_total);
      if (chunk == 1U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Content-Range does not match received offset or payload size",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (chunk == 2U) {
        return reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
                                 "Object too large",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (chunk == 3U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Chunk exceeds previously declared Content-Range total",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (chunk == 4U) {
        return reply_storage_err(true, arena, 400U, "Bad Request", "invalid",
                                 "Finalized upload size does not match declared Content-Range total",
                                 out_status, out_reason, out_content_type, out_body);
      }
      if (!is_fin) {
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES));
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
      size_t last;
      if (femu_storage_compat_progress(u->received, &last)) {
        char rng[48];
        int rn = snprintf(rng, sizeof(rng), "bytes=0-%zu", last);
        push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count, femu_slice_from_cstr("Range"),
                       femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)rng, femu_storage_format_length(rn, sizeof(rng)))));
      }
      *out_status = 308U;
      *out_reason = "Resume Incomplete";
      *out_content_type = NULL;
      *out_body = femu_slice_from_bytes(NULL, 0U);
      return true;
    }

    uint64_t final_len;
    if (!femu_storage_compat_length(u->received, req->body.len, SIZE_MAX, u->has_declared_total,
                                    u->declared_total, has_tot, tot, &final_len)) {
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
    uint32_t next = femu_storage_compat_complete(true, ok, *out_status);
    if (next == FEMU_ST_UPLOAD_ACTIVE) {
      free(resp_copy);
      return ok;
    }
    if (next == FEMU_ST_UPLOAD_FINAL) {
      u->received = (size_t)final_len;
      u->has_declared_total = femu_storage_compat_remember(is_star_zero, has_tot, tot, u->has_declared_total,
                                                          u->declared_total, &u->declared_total);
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
  bool post = femu_slice_eq(req->method, femu_slice_from_cstr("POST"));
  bool put = femu_slice_eq(req->method, femu_slice_from_cstr("PUT"));
  bool multipart = (post || put) && (femu_slice_eq(upload_type, femu_slice_from_cstr("multipart")) ||
                                     ascii_ieq_cstr(upload_proto, "multipart"));
  uint32_t upload = femu_storage_compat_upload(post, put, multipart);
  if (upload == 1U) {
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
    if (femu_svc_blank_end(meta_part.ptr, 0U, meta_part.len) < meta_part.len) {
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
  if (upload == 2U) {
    femu_slice_t ct = femu_slice_from_cstr("application/octet-stream");
    if (!femu_http1_get_header(req, "content-type", &ct) || trim_ascii_ws(ct).len == 0U) {
      ct = femu_slice_from_cstr("application/octet-stream");
    } else {
      ct = trim_ascii_ws(ct);
    }
    if (!femu_storage_header_safe(ct.ptr, ct.len)) {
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
    bool parsed = req->body.len > 0U && femu_json_parse(req->body, arena, &jpatch) == FEMU_JSON_OK;
    uint32_t refusal = femu_storage_compat_patch(parsed, parsed && jpatch.kind == FEMU_JSON_OBJECT, ex_found, is_gcs);
    if (refusal == 400U) {
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                               "Malformed metadata PATCH JSON",
                               out_status, out_reason, out_content_type, out_body);
    }
    if (refusal != 0U) {
      if (refusal == 403U) {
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
      bool controls = jct->kind == FEMU_JSON_STRING && femu_utf8_has_control_char(jct->u.str_val);
      uint32_t type = femu_storage_declared_field(jct->kind, controls);
      if (type == 0U) {
        patched.content_type = femu_slice_from_cstr("application/octet-stream");
      } else if (type == 1U) {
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
        size_t max_m;
        if (!femu_storage_compat_slots(ex_meta.custom_count, jm->u.object_val.count,
                                       SIZE_MAX / sizeof(femu_json_member_t), &max_m)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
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
          bool token = mv->kind == FEMU_JSON_STRING && femu_slice_eq(mk, femu_slice_from_cstr("firebaseStorageDownloadTokens"));
          uint32_t action = femu_storage_custom_action(mv->kind, token);
          if (action == 0U) continue;
          if (action == 1U) {
            return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                     "Custom metadata values must be strings or null",
                                     out_status, out_reason, out_content_type, out_body);
          }
          if (action == 2U) {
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
    patched.etag = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)etag_buf, femu_storage_format_length(etn, sizeof(etag_buf))));

    if (enforce_st_rules) {
      femu_slice_t segs[130];
      size_t scnt = 0U;
      femu_cel_val_t rq_cel;
      if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt) ||
          !build_storage_cel_resource(&patched, arena, &rq_cel)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      bool allowed = false;
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                                        FEMU_CEL_METHOD_UPDATE,
                                                        segs, scnt, false, auth, now, true, &ex_cel,
                                                        true, true, &rq_cel, arena, &allowed);
      uint32_t approval = femu_storage_compat_approval(evaluated, allowed);
      if (approval == 500U) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (approval == 403U) {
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
    femu_btree_attachment_t *attached = NULL;
    (void)femu_btree_get_attached(&svc->storage_store, skey, NULL, &attached);
    if (femu_btree_upsert_attached(&svc->storage_store, skey, stored_json, attached, NULL) != FEMU_STORE_OK) {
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
    bool token = ex_found && token_matches_comma_list(ex_meta.download_tokens, q_tok);
    bool rules;
    bool is_media = femu_storage_compat_media(femu_slice_eq(alt, femu_slice_from_cstr("media")),
                                              pkind == ST_PATH_GCS_DOWNLOAD, enforce_st_rules, ex_found, token, &rules);
    if (rules) {
      femu_slice_t segs[130];
      size_t scnt = 0U;
      if (!build_storage_rules_segs(bucket, obj_name, femu_slice_from_cstr(""), segs, &scnt)) {
        return reply_storage_err(false, arena, 400U, "Bad Request", "invalid",
                                 "Object path exceeds maximum segment depth",
                                 out_status, out_reason, out_content_type, out_body);
      }
      bool allowed = false;
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                                        FEMU_CEL_METHOD_GET,
                                                        segs, scnt, false, auth, now, ex_found,
                                                        ex_found ? &ex_cel : NULL, false, false, NULL, arena, &allowed);
      uint32_t approval = femu_storage_compat_approval(evaluated, allowed);
      if (approval == 500U) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (approval == 403U) {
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
      femu_btree_attachment_t *attached = NULL;
      if (femu_btree_get_attached(&svc->storage_store, skey, NULL, &attached) && attached != NULL) {
        const se_blob_t *blob = (const se_blob_t *)attached;
        if (!se_blob_read(blob, 0U, blob->len, arena, &raw_bytes)) {
          return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
        }
      } else if (ex_meta.data_b64.len > 0U &&
                 femu_base64_std_decode(ex_meta.data_b64, arena, &raw_bytes) != FEMU_CRYPTO_OK) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      const char *ct_cstr = "application/octet-stream";
      if (ex_meta.content_type.len > 0U) {
        size_t capacity = femu_storage_wire_size(1U, ex_meta.content_type.len, 1U, SIZE_MAX);
        char *tmp_ct = capacity != 0U ? (char *)femu_arena_alloc(arena, capacity) : NULL;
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
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), default_project_id,
                                                        FEMU_CEL_METHOD_DELETE,
                                                        segs, scnt, false, auth, now, ex_found,
                                                        ex_found ? &ex_cel : NULL, false, false, NULL, arena, &allowed);
      uint32_t approval = femu_storage_compat_approval(evaluated, allowed);
      if (approval == 500U) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      if (approval == 403U) {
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
#define SE_MAX_DOWNLOAD_TOKENS 32U /* also in femu_storage_token_verdict */
#define SE_MAX_CUSTOM_METADATA_BYTES 8192U
_Static_assert(SE_MAX_CUSTOM_METADATA_BYTES == 8192U, "Storage metadata budget");
#define SE_MAX_OBJECT_NAME_BYTES 1024U
_Static_assert(SE_MAX_OBJECT_NAME_BYTES == 1024U, "Storage upload name unit limit");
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

static const char *const k_se_reason_phrases[] = {
    "OK", "No Content", "Partial Content", "Not Modified", "Resume Incomplete", "Bad Request", "Unauthorized",
    "Forbidden", "Not Found", "Precondition Failed", "Payload Too Large", "Too Many Requests", "Client Closed Request",
    "Not Implemented", "Internal Server Error"};
_Static_assert(sizeof(k_se_reason_phrases) / sizeof(k_se_reason_phrases[0]) == 15U, "Storage reason phrases");

static bool se_reply(se_ctx_t *c, uint16_t status, const char *ct, femu_slice_t body) {
  *c->status = status;
  *c->reason = k_se_reason_phrases[femu_storage_reason_index(status)];
  *c->ct = ct;
  *c->body = body;
  return true;
}

static void se_hdr_out(se_ctx_t *c, const char *name_cstr, femu_slice_t val) {
  size_t at = *c->hdr_cnt;
  size_t next = femu_storage_header_next(at, c->hdr_cap);
  if (at == next) return;
  c->hdrs[at].name = femu_slice_from_cstr(name_cstr);
  c->hdrs[at].value = val;
  *c->hdr_cnt = next;
}

static bool se_oom(se_ctx_t *c) {
  *c->hdr_cnt = 0U;
  return se_reply(c, 500U, SE_CT_JSON,
                  femu_slice_from_cstr("{\"error\":{\"code\":500,\"message\":\"Out of memory\"}}"));
}

/* The exact bytes of every `%.*s`: some results are keys, and a name that differs after a NUL is another name. */
static femu_slice_t se_fmt(se_ctx_t *c, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  femu_slice_t out = femu_format(c->arena, false, fmt, ap);
  va_end(ap);
  return out.ptr != NULL ? out : femu_slice_from_cstr("");
}

/* `res.sendStatus(status)`: the status text as plain text. */
static bool se_plain_status(se_ctx_t *c, uint16_t status) {
  const char *text = "";
  if (femu_storage_status_has_text(status)) text = k_se_reason_phrases[femu_storage_reason_index(status)];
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(96U, msg.len, 1U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
  (void)femu_sbuf_put_json_str(&b, msg);
  (void)femu_sbuf_puts(&b, "}}");
  femu_slice_t out;
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, status, SE_CT_JSON, out);
}

/* The google.rpc envelope used where no official response shape exists. */
static bool se_rpc_err(se_ctx_t *c, uint16_t status, femu_slice_t msg, const char *status_name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(128U, msg.len, 1U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u,\"message\":", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(160U, msg.len, 2U, SIZE_MAX));
  char h[48];
  int hn = snprintf(h, sizeof(h), "{\"error\":{\"code\":%u", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(96U, strlen(msg), 1U, SIZE_MAX));
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, msg.len, 2U, SIZE_MAX));
  char h[64];
  int hn = snprintf(h, sizeof(h), "{\n  \"error\": {\n    \"code\": %u,\n    \"message\": ", (unsigned)status);
  (void)femu_sbuf_put(&b, h, femu_storage_format_length(hn, sizeof(h)));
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

static const char k_storage_not_found[] = "Not Found.";
static const char k_storage_empty_segment[] = "The path may not end with '/' or contain two consecutive '/'s";

static bool se_gcs_no_such_object(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, bool media) {
  femu_slice_t msg = se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                            (int)name.len, (const char *)name.ptr);
  return media ? se_html_text(c, 404U, msg) : se_gcs_err(c, 404U, msg, "notFound");
}

static bool se_fb_denied(se_ctx_t *c, femu_cel_method_t method) {
  uint32_t kind = femu_storage_denial_kind(c->strict, method == FEMU_CEL_METHOD_GET, method == FEMU_CEL_METHOD_LIST);
  if (kind == 0U) return se_prod_err(c, 403U, "Permission denied.");
  const char *msg = "Permission denied. No WRITE permission.";
  if (kind == 1U) msg = "Permission denied. No READ permission.";
  if (kind == 2U) msg = "Permission denied. No LIST permission.";
  return se_fb_err(c, 403U, femu_slice_from_cstr(msg));
}

/* --- Name Validation --- */

/* Mirrors the reference's `ObjectName::try_new` (refuses NUL, LF and CR), and additionally refuses malformed UTF-8. */
static const char *se_object_name_violation(femu_slice_t name) {
  static const char k_reserved[] = ".well-known/acme-challenge/";
  bool utf8 = name.len == 0U || name.len > SE_MAX_OBJECT_NAME_BYTES || femu_utf8_validate(name.ptr, name.len);
  switch (femu_storage_object_name_violation(name.ptr, name.len, utf8, (const uint8_t *)k_reserved,
                                             sizeof(k_reserved) - 1U)) {
    case 1U: return "name is empty";
    case 2U: return "name is too long";
    case 3U: return "name contains a control character";
    case 4U: return "name is '.' or '..'";
    case 5U: return "name uses the reserved .well-known/acme-challenge/ prefix";
    default: return NULL;
  }
}



/* `HeaderValue::to_str`: visible ASCII and tab only. A value that is not text is left out, as the reference does. */

/* Returns `false` (after writing the 400) when the bucket or the object name is refused. */
static bool se_names_ok(se_ctx_t *c, femu_slice_t bucket, const femu_slice_t *opt_name) {
  const char *bv = femu_storage_bucket_violation(bucket);
  const char *ov = bv == NULL && opt_name != NULL ? se_object_name_violation(*opt_name) : NULL;
  uint32_t fault = femu_storage_name_fault(bv != NULL, opt_name != NULL, ov != NULL);
  if (fault == 1U) {
    (void)se_gcs_err(c, 400U, se_fmt(c, "invalid bucket name: %s", bv), "invalid");
    return false;
  }
  if (fault == 2U) {
    (void)se_gcs_err(c, 400U, se_fmt(c, "invalid object name: %s", ov), "invalid");
    return false;
  }
  return true;
}

/* `se_names_ok` for a read or a delete, for the names that `femu_storage_names_refused` refuses: every other name keeps its
 * route's own answer. */
static bool se_no_control_name(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  bool get = femu_slice_eq(c->req->method, femu_slice_from_cstr("GET"));
  return !femu_storage_names_refused(bucket.ptr, bucket.len, name.ptr, name.len, get) || se_names_ok(c, bucket, &name);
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
  bool lf = femu_svc_find(name.ptr, 0U, name.len, '\n') != name.len;
  bool cr = !lf && femu_svc_find(name.ptr, 0U, name.len, '\r') != name.len;
  uint32_t fault = femu_storage_upload_fault(lf, cr, utf8, units);
  if (fault == 1U) {
    msg = se_fmt(c, "Disallowed unicode characters present in object name '%.*s'", (int)name.len,
                 (const char *)name.ptr);
  } else if (fault == 2U) {
    /* The first 77 characters (Unicode scalar values), then an ellipsis. */
    size_t cut = femu_storage_utf8_prefix(name.ptr, name.len, 77U);
    msg = se_fmt(c, "The maximum object length is 1024 characters, but got a name with %zu characters: '%.*s...'",
                 units, (int)cut, (const char *)name.ptr);
  }
  if (msg.len == 0U) return se_names_ok(c, bucket, &name);
  (void)se_prod_gcs_err(c, 400U, msg, "invalid", NULL, NULL);
  *c->ct = "text/html; charset=UTF-8";
  return false;
}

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
  size_t capacity = femu_storage_blob_capacity(len, sizeof(se_blob_t), sizeof(suffix), SIZE_MAX);
  if (capacity == 0U) return NULL;
  se_blob_t *blob = malloc(capacity);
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
  if (!femu_storage_span_held(offset, length, blob->len)) return false;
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

static bool se_custom_reserve(femu_arena_t *arena, se_obj_meta_t *m, size_t extra) {
  size_t slots = femu_storage_custom_capacity(m->custom_count, extra, SIZE_MAX / sizeof(se_kv_t));
  if (slots == 0U) return false;
  se_kv_t *grown = (se_kv_t *)femu_arena_alloc(arena, slots * sizeof(se_kv_t));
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
      size_t tail = femu_storage_custom_tail(i, m->custom_count);
      if (tail != 0U) memmove(&m->custom[i], &m->custom[i + 1U], tail * sizeof(se_kv_t));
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
  for (size_t i = 0U; i < m->custom_count; i++) {
    total = femu_storage_custom_size(total, m->custom[i].key.len, m->custom[i].val.len);
    if (total > SE_MAX_CUSTOM_METADATA_BYTES) break;
  }
  return total;
}

static bool se_csv_contains(femu_slice_t csv, femu_slice_t tok, bool constant_time) {
  if (tok.len == 0U || csv.len == 0U) return false;
  bool matched = false;
  size_t p = 0U;
  while (p <= csv.len) {
    size_t st = p;
    p = femu_svc_find(csv.ptr, st, csv.len, ',');
    femu_slice_t item = femu_slice_from_bytes(csv.ptr + st, p - st);
    if (constant_time) {
      if (item.len == tok.len && femu_ct_slice_eq(item, tok)) matched = true;
    } else if (femu_slice_eq(item, tok)) {
      return true;
    }
    if (!femu_storage_delimiter_next(p, csv.len, &p)) break;
  }
  return matched;
}


/* Moves the reserved download-token key out of the custom metadata into the token list: empty and
 * over-long entries are dropped, duplicates collapse and at most 32 tokens are kept. */
static bool se_extract_download_tokens(femu_arena_t *arena, se_obj_meta_t *m) {
  se_kv_t *hit = se_custom_find(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  if (hit == NULL) return true;
  femu_slice_t joined = hit->val;
  se_custom_remove(m, femu_slice_from_cstr(SE_TOKENS_KEY));
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_link_size(2U, m->download_tokens.len, joined.len, 0U, SIZE_MAX));
  (void)femu_sbuf_put(&b, m->download_tokens.ptr, m->download_tokens.len);
  size_t count = (size_t)femu_storage_csv_count(m->download_tokens.ptr, m->download_tokens.len);
  for (size_t p = 0U; p < joined.len;) {
    size_t st = p, end;
    p = femu_svc_split_next(joined.ptr, st, joined.len, 44U, &end);
    femu_slice_t tok = femu_slice_from_bytes(joined.ptr + st, end - st);
    uint32_t verdict = femu_storage_token_verdict(tok.len, count);
    if (verdict == 2U) break;
    if (verdict == 0U) continue;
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
  femu_storage_init_record(out, bucket, name, femu_slice_from_cstr("application/octet-stream"));
  out->generation = 1ULL;
  out->metageneration = 1ULL;
  if (jobj == NULL || jobj->kind != FEMU_JSON_OBJECT) return true;

  femu_slice_t num = femu_slice_from_cstr("");
  st_str_member(jobj, "generation", &num);
  out->generation = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "metageneration", &num);
  out->metageneration = femu_storage_saved_number(num.ptr, num.len, 1ULL);
  num = femu_slice_from_cstr("");
  st_str_member(jobj, "size", &num);
  out->size = femu_storage_saved_number(num.ptr, num.len, 0ULL);

  se_load_content_type(jobj, &out->content_type);
  st_str_member(jobj, "contentDisposition", &out->content_disposition);
  out->has_content_encoding = st_str_member(jobj, "contentEncoding", &out->content_encoding);
  out->has_content_language = st_str_member(jobj, "contentLanguage", &out->content_language);
  st_str_member(jobj, "cacheControl", &out->cache_control);
  out->empty_content_disposition = se_load_flag(jobj, "gcsEmptyContentDisposition");
  out->gcs_empty_cache_control = se_load_flag(jobj, "gcsEmptyCacheControl");
  st_str_member(jobj, "crc32c", &out->crc32c_b64);
  st_str_member(jobj, "multipartTag", &out->mpu_tag);
  st_str_member(jobj, "storageClass", &out->storage_class);
  st_str_member(jobj, "md5Hash", &out->md5_b64);
  st_str_member(jobj, "timeCreated", &out->time_created);
  st_str_member(jobj, "updated", &out->updated);
  st_str_member(jobj, "downloadTokens", &out->download_tokens);
  st_str_member(jobj, "dataB64", &out->data_b64);
  st_str_member(jobj, "timeDeleted", &out->time_deleted);
  out->public_read = se_load_flag(jobj, "publicRead");

  const femu_json_val_t *jm = femu_json_object_get(jobj, femu_slice_from_cstr("metadata"));
  if (jm != NULL && jm->kind == FEMU_JSON_OBJECT) {
    out->custom_defined = true;
    size_t jcount = jm->u.object_val.count;
    if (!se_custom_reserve(arena, out, jcount)) return false;
    if (jcount <= 16U) {
      for (size_t i = 0U; i < jcount; i++) {
        const femu_json_member_t *mem = &jm->u.object_val.members[i];
        if (mem->value->kind != FEMU_JSON_STRING) continue;
        se_custom_set(out, mem->key, mem->value->u.str_val);
      }
    } else {
      size_t nslots = 1U;
      while (nslots < jcount || (nslots / 2U) < jcount) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) return false;
        nslots *= 2U;
      }
      size_t *slots = (size_t *)femu_arena_alloc(arena, nslots * sizeof(size_t));
      if (slots == NULL) return false;
      memset(slots, 0, nslots * sizeof(size_t));
      uint8_t seed[8];
      uint64_t base = 0U;
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      size_t mask = nslots - 1U;
      for (size_t i = 0U; i < jcount; i++) {
        const femu_json_member_t *mem = &jm->u.object_val.members[i];
        if (mem->value->kind != FEMU_JSON_STRING) continue;
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(out->custom[slots[at] - 1U].key, mem->key)) at = (at + 1U) & mask;
        if (slots[at] != 0U) {
          out->custom[slots[at] - 1U].val = mem->value->u.str_val;
        } else {
          size_t idx = out->custom_count++;
          out->custom[idx].key = mem->key;
          out->custom[idx].val = mem->value->u.str_val;
          slots[at] = idx + 1U;
        }
      }
    }
  }
  uint32_t source = femu_storage_digest_source(false, out->md5_b64.len, out->data_b64.len);
  if (source != 0U) {
    /* Objects stored before the digest was recorded: derive it from the bytes. */
    femu_slice_t raw = femu_slice_from_bytes(NULL, 0U);
    if (source == 2U && femu_base64_std_decode(out->data_b64, arena, &raw) != FEMU_CRYPTO_OK) {
      return false;
    }
    uint8_t digest[16];
    femu_md5_digest(raw.ptr, raw.len, digest);
    if (femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), arena, &out->md5_b64) != FEMU_CRYPTO_OK) {
      return false;
    }
  }
  return true;
}

static void se_time_ms(femu_slice_t ts, char out[40]);

static femu_slice_t se_etag(femu_arena_t *arena, const se_obj_meta_t *m) {
  char buf[64];
  int n = snprintf(buf, sizeof(buf), "\"%" PRIu64 "-%" PRIu64 "\"", m->generation, m->metageneration);
  return femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)buf, femu_storage_format_length(n, sizeof(buf))));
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
  se_put_field(b, key, femu_slice_from_bytes((const uint8_t *)buf, femu_storage_format_length(n, sizeof(buf))));
}

static void se_put_opt_field(femu_sbuf_t *b, const char *key, femu_slice_t val, bool marked_empty) {
  if (femu_storage_event_text(marked_empty, val.len)) se_put_field(b, key, val);
}

static void se_put_time_field(femu_sbuf_t *b, const char *key, femu_slice_t rfc3339) {
  char ms[40];
  se_time_ms(rfc3339, ms);
  se_put_field(b, key, femu_slice_from_cstr(ms));
}

/* Writes `,"metadata":{...}` when there is a key to show; the token list joins it on request. */
static void se_put_custom(femu_sbuf_t *b, const se_obj_meta_t *m, bool with_tokens) {
  uint32_t form = femu_storage_custom_wire(m->custom_count, with_tokens, m->download_tokens.len, false);
  if (form == 0U) return;
  bool tokens = form == 2U;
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
  femu_sbuf_init(&b, arena, femu_storage_wire_size(384U, m->data_b64.len, 1U, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "{\"name\":");
  (void)femu_sbuf_put_json_str(&b, m->name);
  se_put_field(&b, "bucket", m->bucket);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_u64_field(&b, "generation", m->generation);
  se_put_u64_field(&b, "metageneration", m->metageneration);
  se_put_u64_field(&b, "size", m->size);
  se_put_field(&b, "contentType", m->content_type);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, false);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  se_put_opt_field(&b, "cacheControl", m->cache_control, false);
  /* Keep the historical marker name so old snapshots and newly written records have the same format. */
  if (m->content_type.len == 0U) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentType\":true");
  if (m->empty_content_disposition) (void)femu_sbuf_puts(&b, ",\"gcsEmptyContentDisposition\":true");
  if (m->gcs_empty_cache_control) (void)femu_sbuf_puts(&b, ",\"gcsEmptyCacheControl\":true");
  se_put_field(&b, "timeCreated", m->time_created);
  se_put_field(&b, "updated", m->updated);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_opt_field(&b, "multipartTag", m->mpu_tag, false);
  se_put_opt_field(&b, "storageClass", m->storage_class, false);
  se_put_field(&b, "md5Hash", m->md5_b64);
  if (femu_storage_custom_wire(m->custom_count, false, 0U, m->custom_defined) == 3U) {
    (void)femu_sbuf_puts(&b, ",\"metadata\":{}");
  } else {
    se_put_custom(&b, m, false);
  }
  se_put_opt_field(&b, "downloadTokens", m->download_tokens, false);
  se_put_field(&b, "dataB64", m->data_b64);
  se_put_opt_field(&b, "timeDeleted", m->time_deleted, false);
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
  se_put_field(&b, "storageClass", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  se_put_u64_field(&b, "size", m->size);
  if (!m->mpu_tag.len) se_put_field(&b, "md5Hash", m->md5_b64);
  se_put_field(&b, "crc32c", m->crc32c_b64);
  se_put_field(&b, "etag", se_etag(arena, m));
  se_put_field(&b, "contentEncoding",
               m->has_content_encoding ? m->content_encoding : femu_slice_from_cstr("identity"));
  se_put_opt_field(&b, "downloadTokens", m->download_tokens, false);
  se_put_custom(&b, m, false);
  se_put_opt_field(&b, "cacheControl", m->cache_control, m->gcs_empty_cache_control);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, m->empty_content_disposition);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}


/* The JSON API's object resource. `host` is the request's authority; the trigger payload passes
 * an empty one and gets the production hosts. */
static bool se_gcs_json(const se_obj_meta_t *m, femu_slice_t host, femu_arena_t *arena, femu_slice_t *out_json) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_wire_size(768U, m->name.len, 8U, SIZE_MAX));
  char gen[32];
  int printed = snprintf(gen, sizeof(gen), "/%" PRIu64, m->generation);
  size_t gn = femu_storage_format_length(printed, sizeof(gen));
  if (gn == 0U) {
    femu_sbuf_free(&b);
    return false;
  }
  (void)femu_sbuf_puts(&b, "{\"kind\":\"storage#object\",\"id\":");
  {
    femu_sbuf_t idb;
    femu_slice_t id;
    femu_sbuf_init(&idb, arena, femu_storage_link_size(32U, m->bucket.len, m->name.len, 0U, SIZE_MAX));
    (void)femu_sbuf_put(&idb, m->bucket.ptr, m->bucket.len);
    (void)femu_sbuf_put_byte(&idb, '/');
    (void)femu_sbuf_put(&idb, m->name.ptr, m->name.len);
    (void)femu_sbuf_put(&idb, gen, gn);
    if (!femu_sbuf_finish_arena(&idb, &id)) {
      femu_sbuf_free(&b);
      return false;
    }
    (void)femu_sbuf_put_json_str(&b, id);
  }

  femu_sbuf_t lb;
  femu_slice_t link;
  femu_sbuf_init(&lb, arena, femu_storage_link_size(96U, host.len, m->bucket.len, m->name.len, SIZE_MAX));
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

  femu_sbuf_init(&lb, arena, femu_storage_link_size(128U, host.len, m->bucket.len, m->name.len, SIZE_MAX));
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
  (void)femu_sbuf_put(&lb, gen + 1, gn - 1U);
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
  se_put_field(&b, "storageClass", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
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
  se_put_opt_field(&b, "cacheControl", m->cache_control, m->gcs_empty_cache_control);
  se_put_opt_field(&b, "contentDisposition", m->content_disposition, m->empty_content_disposition);
  if (m->has_content_encoding) se_put_field(&b, "contentEncoding", m->content_encoding);
  if (m->has_content_language) se_put_field(&b, "contentLanguage", m->content_language);
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

/* --- Rules Values --- */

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
    crc = femu_storage_cel_crc(crc_raw.ptr);
  }
  char crc_dec[16];
  int cn = snprintf(crc_dec, sizeof(crc_dec), "%" PRIu32, crc);
  femu_slice_t crc_sl = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)crc_dec, femu_storage_format_length(cn, sizeof(crc_dec))));
  femu_slice_t etag = se_etag(arena, m);
  if (crc_sl.ptr == NULL || etag.ptr == NULL) return false;

  se_cel_str(&vs[0], m->name);
  se_cel_str(&vs[1], m->bucket);
  vs[2].kind = FEMU_CEL_VAL_INT;
  vs[2].u.int_v = femu_storage_cel_number(m->generation);
  vs[3].kind = FEMU_CEL_VAL_INT;
  vs[3].u.int_v = femu_storage_cel_number(m->metageneration);
  vs[4].kind = FEMU_CEL_VAL_INT;
  vs[4].u.int_v = femu_storage_cel_number(m->size);
  femu_i128_t created = femu_i128_zero(), updated = femu_i128_zero();
  (void)femu_parse_rfc3339(m->time_created, &created, NULL);
  (void)femu_parse_rfc3339(m->updated, &updated, NULL);
  se_cel_time(&vs[5], created);
  se_cel_time(&vs[6], updated);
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
  if (femu_storage_cel_custom(true, mc, null_empty_metadata) == 0U) {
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

static bool se_is(femu_slice_t s, const char *lit) {
  femu_slice_t other = femu_slice_from_cstr(lit);
  return femu_svc_same(s.ptr, s.len, other.ptr, other.len);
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
  uint8_t millis[3];
  size_t zone;
  size_t seconds = femu_storage_millis((const uint8_t *)full, n, &zone, millis);
  (void)snprintf(out, 40U, "%.*s.%c%c%cZ", (int)(seconds < 30U ? seconds : 30U), full, millis[0], millis[1], millis[2]);
}

/* RFC 5987 `attr-char` encoding of a file name. */
static void se_put_rfc5987(femu_sbuf_t *b, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t esc[3] = {s.ptr[i], 0U, 0U};
    bool keep = femu_storage_rfc5987_keeps(s.ptr[i]);
    if (!keep) femu_storage_percent_put(s.ptr[i], esc);
    (void)femu_sbuf_put(b, esc, keep ? 1U : 3U);
  }
}

static femu_slice_t se_basename(femu_slice_t name) {
  size_t st = femu_svc_after_last(name.ptr, 0U, name.len, '/');
  return femu_slice_from_bytes(name.ptr + st, name.len - st);
}

femu_slice_t femu_storage_default_disposition(femu_arena_t *arena, femu_slice_t name) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, femu_storage_link_size(32U, 0U, 0U, name.len, SIZE_MAX));
  (void)femu_sbuf_puts(&b, "inline; filename*=utf-8''");
  se_put_rfc5987(&b, se_basename(name));
  femu_slice_t out = femu_slice_from_cstr("");
  (void)femu_sbuf_finish_arena(&b, &out);
  return out;
}

bool femu_storage_read_disposition(femu_arena_t *arena, bool has_stored, femu_slice_t stored, femu_slice_t name,
                                   femu_slice_t *out) {
  femu_sbuf_t d;
  femu_sbuf_init(&d, arena, femu_storage_link_size(64U, stored.len, 0U, name.len, SIZE_MAX));
  if (has_stored) {
    static const char k_marker[] = "; filename*=";
    size_t cut = femu_storage_form_find(stored.ptr, stored.len, (const uint8_t *)k_marker, sizeof(k_marker) - 1U);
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

/* Read the live record first, then try the requested archive once. Invalid names are absent and allocation failures return false. */
static bool se_load(se_ctx_t *c, bool selected, uint64_t generation, femu_slice_t bucket, femu_slice_t name,
                    se_obj_meta_t *out, bool *found) {
  *found = false;
  bool invalid_bucket = femu_storage_bucket_violation(bucket) != NULL;
  if (femu_storage_name_fault(invalid_bucket, true, !invalid_bucket && se_object_name_violation(name) != NULL) != 0U) return true;
  bool archived = false;
  for (;;) {
    femu_slice_t key, ref;
    bool valid = archived ? femu_st_version_key(bucket, name, generation, c->arena, &key)
                          : build_storage_key(bucket, name, c->arena, &key);
    if (!valid) return false;
    femu_btree_attachment_t *attachment;
    bool present = femu_btree_get_attached(&c->svc->storage_store, key, &ref, &attachment);
    if (present) {
      femu_slice_t copy = femu_svc_arena_dup(c->arena, ref);
      femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
      if (copy.ptr == NULL || root == NULL || femu_json_parse(copy, c->arena, root) != FEMU_JSON_OK) return false;
      if (!se_extract_stored_meta(bucket, name, root, c->arena, out)) return false;
      out->blob = (se_blob_t *)attachment;
    }
    if (femu_storage_record_step(selected, archived, present, present ? out->generation : 0ULL, generation) == 0U) {
      *found = present;
      return true;
    }
    archived = true;
  }
}

typedef enum { SE_EV_NONE = -1, SE_EV_FINALIZE = 0, SE_EV_DELETE = 1, SE_EV_METADATA = 2, SE_EV_ARCHIVE = 3 } se_event_t;

/* Stages one Cloud Functions storage event; `false` after aborting the trigger batch. */
static bool se_stage_event(se_ctx_t *c, se_event_t kind, const se_obj_meta_t *m, femu_slice_t stored_json) {
  femu_services_t *svc = c->svc;
  bool stamp;
  if (!femu_storage_event_metadata(kind, svc->on_st_stage_event != NULL, m->time_deleted.len, &stamp)) return true;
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
  bool has_deleted = stamp && femu_parse_rfc3339(m->time_deleted, &deleted, NULL) == FEMU_CLOCK_OK;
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
  femu_storage_checkpoint_words(mark.run_md5, u->run_md5);
  femu_storage_checkpoint_bytes(mark.run_md5_tail, u->run_md5_tail, sizeof(mark.run_md5_tail));
  return mark;
}

/* A quota refusal rolls back the finalizing chunk and its digests. */
static void se_session_rollback(se_ctx_t *c, femu_storage_upload_t *u, const se_session_mark_t *mark) {
  if (!femu_storage_rollback_due(*c->status, u->state == FEMU_ST_UPLOAD_ACTIVE, mark->received, u->received)) return;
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
  femu_storage_checkpoint_words(u->run_md5, mark->run_md5);
  femu_storage_checkpoint_bytes(u->run_md5_tail, mark->run_md5_tail, sizeof(u->run_md5_tail));
  u->run_md5_len = mark->run_md5_len;
  u->run_crc32c = mark->run_crc32c;
  u->run_crc_len = mark->run_crc_len;
}

/* `storage.maxStoredBytes` (`check_stored_bytes`): whether a new generation of `m->size` bytes at `key` fits. The
 * object it replaces is freed unless it is kept as a noncurrent generation. On refusal the 402 is written: no
 * Retry-After, the Firebase dialect's minimal envelope or the JSON API's (adapter `core_err`). */
static bool se_stored_bytes_admit(se_ctx_t *c, femu_slice_t key, uint64_t size, bool keeps_replaced, bool finalize) {
  const femu_cow_btree_t *store = &c->svc->storage_store;
  uint64_t limit = c->svc->profile.storage_max_stored_bytes;
  uint32_t mode = femu_storage_quota_mode(limit, keeps_replaced, finalize);
  if (mode == 0U) return true;
  uint64_t freed = mode == 1U ? femu_storage_quota_key_size(store, key) : 0U;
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

/* A managed batch already owns a fork. A standalone pair needs a private fork until both changes succeed. */
static bool se_put_with_archive(femu_cow_btree_t *store, femu_slice_t key, femu_slice_t value, se_blob_t *blob,
                               femu_slice_t version_key, femu_slice_t version_record, se_blob_t *archived_blob,
                               bool archive, bool managed, bool deleting) {
  uint32_t second;
  uint32_t first = femu_storage_write_order(archive, managed, deleting, &second);
  femu_cow_btree_t staged;
  bool fork = !managed && second != 0U;
  if (fork) femu_btree_fork_view(store, &staged);
  femu_cow_btree_t *target = fork ? &staged : store;
  for (size_t i = 0U; i < 2U; i++) {
    uint32_t operation = i == 0U ? first : second;
    if (operation == 0U) break;
    femu_store_err_t result;
    if (operation == 1U) result = se_put_value(target, key, value, blob);
    else if (operation == 2U) result = se_put_value(target, version_key, version_record, archived_blob);
    else result = femu_btree_remove(target, key, NULL);
    if (result != FEMU_STORE_OK) {
      if (fork) femu_btree_destroy(&staged);
      return false;
    }
  }
  if (fork) femu_btree_adopt_fork(store, &staged);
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
  uint32_t action = 0U;
  bool archive = false;
  femu_slice_t ref = {0};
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
      action = femu_storage_replaced_action(action, previous->generation, m->generation, &archive);
    }
  }
  /* A new generation is held to the bound before anything is announced or written. */
  if (!se_stored_bytes_admit(c, key, m->size, archive, kind == SE_EV_FINALIZE)) return false;
  se_obj_meta_t archived;
  femu_slice_t version_key = {0}, version_record = {0};
  if (archive && !se_prepare_archive(c, previous, &archived, &version_key, &version_record)) {
    (void)se_oom(c);
    return false;
  }
  int first, second;
  uint32_t events = femu_storage_event_slots(kind, action, &first, &second);
  for (uint32_t i = 0U; i < events; i++) {
    int event = i == 0U ? first : second;
    bool staged;
    if (action == SE_EV_DELETE && event == SE_EV_DELETE) staged = se_stage_event(c, SE_EV_DELETE, previous, ref);
    else if (archive && event == SE_EV_ARCHIVE) staged = se_stage_event(c, SE_EV_ARCHIVE, &archived, version_record);
    else staged = se_stage_event(c, kind, m, stored);
    if (!staged) {
      (void)se_oom(c);
      return false;
    }
  }
  bool written = se_put_with_archive(&svc->storage_store, key, stored, m->blob, version_key, version_record,
                                     archive ? archived.blob : NULL, archive, false, false);
  uint32_t signal = femu_storage_batch_signal(kind, written, svc->on_trigger_batch_abort != NULL, svc->on_trigger_batch_commit != NULL);
  if (!written) {
    if (signal == 1U) svc->on_trigger_batch_abort(svc->trigger_ctx);
    (void)se_oom(c);
    return false;
  }
  svc->next_storage_gen = femu_storage_generation_advance(kind, written, svc->next_storage_gen, m->generation);
  if (signal == 2U) svc->on_trigger_batch_commit(svc->trigger_ctx);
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

/* An explicit generation removes only that record. An unqualified delete can preserve the live version as an archive. */
static bool se_remove(se_ctx_t *c, const se_obj_meta_t *m, bool archived, bool selected, bool supports_versions) {
  femu_services_t *svc = c->svc;
  femu_st_bucket_conf_t conf;
  bool versioned = !archived && !selected && supports_versions && se_bucket_conf(c, m->bucket, &conf) && conf.versioning > 0;
  uint32_t action = femu_storage_delete_target(archived, selected, supports_versions, versioned);
  femu_slice_t key, stored = {0};
  bool written;
  if (action == 1U) {
    se_obj_meta_t kept;
    femu_slice_t vkey;
    if (!se_prepare_archive(c, m, &kept, &vkey, &stored) ||
        !build_storage_key(kept.bucket, kept.name, c->arena, &key) ||
        !se_stage_event(c, SE_EV_ARCHIVE, &kept, stored)) {
      (void)se_oom(c);
      return false;
    }
    written = se_put_with_archive(&svc->storage_store, key, stored, NULL, vkey, stored, kept.blob, true, false, true);
  } else {
    bool valid = action == 2U ? femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key)
                              : build_storage_key(m->bucket, m->name, c->arena, &key);
    if (!valid || !se_serialize_stored(m, c->arena, &stored) || !se_stage_event(c, SE_EV_DELETE, m, stored)) {
      (void)se_oom(c);
      return false;
    }
    written = femu_btree_remove(&svc->storage_store, key, NULL) == FEMU_STORE_OK;
  }
  uint32_t signal = femu_storage_batch_signal(action == 1U ? SE_EV_ARCHIVE : SE_EV_DELETE, written,
                                             svc->on_trigger_batch_abort != NULL, svc->on_trigger_batch_commit != NULL);
  if (signal == 1U) svc->on_trigger_batch_abort(svc->trigger_ctx);
  if (signal == 2U) svc->on_trigger_batch_commit(svc->trigger_ctx);
  if (!written) (void)se_oom(c);
  return written;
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

/* Fills the server-assigned fields of a new generation holding `bytes`. */
static bool se_finish_digested(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes, se_blob_t *blob,
                               const uint8_t digest[16], const uint8_t crc_be[4]) {
  m->size = (uint64_t)(blob != NULL ? blob->len : bytes.len);
  m->generation = c->svc->next_storage_gen;
  if (c->strict) {
    /* Production draws a microsecond timestamp that never repeats or runs backwards (reference
     * `next_generation_preview` with `production_order`). */
    __int128 micros = femu_i128_to_native(c->now) / (__int128)1000;
    bool usable = micros > 0 && micros <= (__int128)INT64_MAX;
    m->generation = femu_storage_draw_generation(m->generation, usable ? (uint64_t)micros : 0U);
  }
  m->metageneration = 1ULL;
  m->time_created = se_now_rfc3339(c);
  m->updated = m->time_created;
  m->data_b64 = femu_slice_from_cstr("");
  m->spill_bytes = femu_storage_spills(c->svc->profile.storage_spill_object_bytes, (uint64_t)bytes.len)
                       ? bytes : (femu_slice_t){0};
  m->blob = blob;
  return m->time_created.ptr != NULL &&
         femu_base64_std_encode(femu_slice_from_bytes(crc_be, 4U), c->arena, &m->crc32c_b64) == FEMU_CRYPTO_OK &&
         femu_base64_std_encode(femu_slice_from_bytes(digest, 16U), c->arena, &m->md5_b64) == FEMU_CRYPTO_OK &&
         (bytes.len == 0U || m->spill_bytes.len != 0U || femu_base64_std_encode(bytes, c->arena, &m->data_b64) == FEMU_CRYPTO_OK);
}

static bool se_finish_new(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes) {
  uint8_t crc_be[4];
  femu_storage_be32_put(femu_crc32c(bytes), crc_be);
  uint8_t digest[16];
  femu_md5_digest(bytes.ptr, bytes.len, digest);
  return se_finish_digested(c, m, bytes, NULL, digest, crc_be);
}

static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]);

static bool se_finish_session(se_ctx_t *c, se_obj_meta_t *m, femu_storage_upload_t *u) {
  uint32_t place = femu_storage_finish_place(u->spill != NULL, u->received, c->svc->profile.storage_spill_object_bytes);
  if (place == 0U) return se_finish_new(c, m, femu_slice_from_bytes(u->buf, u->received));
  if (place == 1U) {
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
  uint32_t place = femu_storage_read_place(m->blob != NULL, m->data_b64.len);
  if (place == 2U) return se_blob_read(m->blob, 0U, m->blob->len, c->arena, out);
  if (place == 0U) return true;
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
      size_t slots = femu_storage_claim_slots(n, SIZE_MAX / sizeof(femu_cel_val_t), SIZE_MAX);
      if (slots == 0U) return false;
      femu_cel_val_t *items = (femu_cel_val_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_val_t));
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
      size_t slots = femu_storage_claim_slots(n, SIZE_MAX / sizeof(femu_cel_val_t), SIZE_MAX / sizeof(femu_cel_kv_t));
      if (slots == 0U) return false;
      femu_cel_kv_t *ents = (femu_cel_kv_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_kv_t));
      femu_cel_val_t *vals = (femu_cel_val_t *)femu_arena_alloc(arena, slots * sizeof(femu_cel_val_t));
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
static femu_slice_t se_owner_project(const se_ctx_t *c, const femu_slice_t *explicit_bucket) {
  const femu_services_t *svc = c->svc;
  if (svc->storage_bucket_project == NULL || (explicit_bucket == NULL && c->gate_bucket.len == 0U)) return svc->project_id;
  femu_slice_t bucket = explicit_bucket == NULL ? c->gate_bucket : *explicit_bucket;
  const char *owner = svc->storage_bucket_project(svc->storage_bucket_project_ctx, bucket);
  return owner != NULL ? femu_slice_from_cstr(owner) : svc->project_id;
}

/* Whether the claims' audience is not `owner` (`foreign`; a token without a string `aud` names none). */
static bool se_foreign_audience(const femu_json_val_t *claims, femu_slice_t owner) {
  const femu_json_val_t *aud = femu_json_object_get(claims, femu_slice_from_cstr("aud"));
  if (aud == NULL || aud->kind != FEMU_JSON_STRING) return true;
  return !femu_svc_same(aud->u.str_val.ptr, aud->u.str_val.len, owner.ptr, owner.len);
}

/* The claims as the caller of the request (`request.auth`). `false`: out of memory, or no string `sub`. */
static bool se_adopt_claims(se_ctx_t *c, const femu_json_val_t *token_claims) {
  const femu_json_val_t *sub = femu_json_object_get(token_claims, femu_slice_from_cstr("sub"));
  femu_cel_val_t *claims = (femu_cel_val_t *)femu_arena_alloc(c->arena, sizeof(femu_cel_val_t));
  if (!femu_storage_claim_fields(false, false, 0U, sub != NULL && sub->kind == FEMU_JSON_STRING, claims != NULL) ||
      !se_json_to_cel(token_claims, c->arena, claims, 0U)) {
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
    bool has_dot = firebase_scheme && tok.len > 0U && femu_svc_find(tok.ptr, 0U, tok.len, '.') < tok.len;
    if (femu_storage_anonymous(c->strict, firebase_scheme, tok.len, has_dot)) return true;
    return se_refuse_token(c, &verified);
  }
  femu_slice_t owner = se_owner_project(c, NULL);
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
  uint32_t source = femu_storage_claim_source(verdict == FEMU_BEARER_OK, signs, svc->profile.auth_allow_unsigned_id_tokens);
  if (source == 1U || (source == 2U && femu_bearer_is_sdk_mock_token(tok, c->arena))) {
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
  femu_slice_t owner = se_owner_project(c, NULL);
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
  size_t offset = femu_storage_auth_prefix(header.ptr, header.len);
  if (offset == 0U) {
    (void)se_rpc_err(c, 401U,
                     femu_slice_from_cstr("authorization must be 'Bearer <token>' or 'Firebase <token>'"),
                     "UNAUTHENTICATED");
    return false;
  }
  femu_slice_t tok = femu_slice_from_bytes(header.ptr + offset, header.len - offset);
  if (se_is(tok, "owner")) {
    c->owner = true;
    return true;
  }
  /* A signing session reads a token of any length as a token (and refuses a longer one); an unsigned session's
   * over-long value is no token at all, in either profile, as before. */
  uint32_t path = femu_storage_token_path(femu_bearer_session_signs(c->svc), c->strict,
                                          c->svc->profile.auth_allow_unsigned_id_tokens, tok.len);
  if (path == 0U) return se_resolve_verified_principal(c, tok, offset == 9U);
  if (path == 1U && !se_route_mock_tenant(c, tok)) return false;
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
  bool audience = aud != NULL && aud->kind == FEMU_JSON_STRING;
  if (!femu_storage_claim_fields(true, audience, audience ? aud->u.str_val.len : 0U,
                                 sub != NULL && sub->kind == FEMU_JSON_STRING, claims != NULL) ||
      !se_json_to_cel(&jv.payload, c->arena, claims, 0U)) {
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
  size_t from, to;
  if (!femu_svc_token_middle(token.ptr, token.len, &from, &to)) return false;
  femu_slice_t b64 = femu_slice_from_bytes(token.ptr + from, to - from), raw;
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
  return iss != NULL && iss->kind == FEMU_JSON_STRING &&
         femu_svc_prefix(iss->u.str_val.ptr, iss->u.str_val.len, (const uint8_t *)k_issuer, sizeof(k_issuer) - 1U);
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
  bool bearer = c->strict && !owner_credential && has_auth && femu_storage_auth_prefix(presented.ptr, presented.len) == 7U;
  static const char k_v1[] = "/storage/v1/";
  bool v1 = bearer && femu_svc_prefix(c->req->path_raw.ptr, c->req->path_raw.len, (const uint8_t *)k_v1, sizeof(k_v1) - 1U);
  uint32_t check = femu_storage_bearer_check(c->strict, owner_credential, has_auth, bearer, se_is(c->req->method, "PATCH"),
                                           v1, c->shape.wire == FEMU_ST_WIRE_GCS);
  if (check != 2U) return check == 1U;
  return se_looks_like_id_token(c, femu_slice_from_bytes(presented.ptr + 7U, presented.len - 7U));
}

/* --- Strict Bucket Checks --- */

enum { SE_SURFACE_NONE = 0, SE_SURFACE_FIREBASE, SE_SURFACE_JSON, SE_SURFACE_XML };
_Static_assert(SE_SURFACE_FIREBASE == 1 && SE_SURFACE_JSON == 2 && SE_SURFACE_XML == 3, "Storage error surfaces");

/* Records the buckets a route names for `se_bucket_gate`. */
static void se_gate(se_ctx_t *c, int surface, femu_slice_t bucket, femu_slice_t dst, bool writes) {
  c->gate_surface = surface;
  c->gate_bucket = bucket;
  c->gate_dst = dst;
  c->gate_writes = writes;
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
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP &&
      femu_storage_joined(bucket.ptr, bucket.len, p.ptr, p.len, (const uint8_t *)k_appspot, sizeof(k_appspot) - 1U)) {
    return true;
  }
  if (which != FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM &&
      femu_storage_joined(bucket.ptr, bucket.len, p.ptr, p.len, (const uint8_t *)k_app, sizeof(k_app) - 1U)) {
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
  return se_bucket_has_objects(c, bucket);
}

static bool se_bucket_has_objects(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t lo = se_fmt(c, "obj/%.*s/", (int)bucket.len, (const char *)bucket.ptr);
  femu_slice_t hi = se_fmt(c, "obj/%.*s0", (int)bucket.len, (const char *)bucket.ptr);
  bool any = false;
  if (lo.len == 0U || hi.len == 0U) return true; /* Out of memory: refuse nothing on that account */
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  if (any) return true;
  if (!femu_st_version_range(bucket, c->arena, &lo, &hi)) return true;
  (void)femu_btree_range_scan(&c->svc->storage_store, (femu_range_bound_t){FEMU_BOUND_INCLUDED, lo},
                              (femu_range_bound_t){FEMU_BOUND_EXCLUDED, hi}, false, 0U, 1U, se_first_key_cb, &any);
  return any;
}

/* `bucket_refusal`: a name Cloud Storage never accepts, on each surface. */
static bool se_invalid_bucket_answer(se_ctx_t *c, int surface, femu_slice_t bucket) {
  uint32_t kind = femu_storage_bucket_answer((uint32_t)surface, true, c->shape.media);
  if (kind == 1U) {
    return se_prod_err(c, 404U,
                       (const char *)se_fmt(c, "Not Found. Could not access bucket %.*s", (int)bucket.len,
                                            (const char *)bucket.ptr).ptr);
  }
  if (kind == 2U) {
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
  uint32_t kind = femu_storage_bucket_answer((uint32_t)surface, false, c->shape.media);
  if (kind == 1U) return se_prod_err(c, 404U, "Not Found.");
  if (kind == 3U) return se_html_text(c, 404U, femu_slice_from_cstr(k_msg));
  if (kind == 2U) {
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
  size_t count = femu_storage_gate_count(c->strict, (uint32_t)c->gate_surface, c->gate_continuation, c->gate_dst.len);
  if (count == 0U) return true;
  femu_slice_t named[2] = {c->gate_bucket, c->gate_dst};
  bool acceptable[2];
  for (size_t i = 0U; i < count; i++) {
    /* A name the store itself refuses is answered by the handlers as before. */
    acceptable[i] = femu_storage_bucket_violation(named[i]) == NULL;
    bool violation = acceptable[i] && femu_storage_bucket_rule(named[i].ptr, named[i].len) != 0U;
    if (femu_storage_bucket_action(acceptable[i], violation, false, false, false) == 1U && !se_bucket_exists(c, named[i])) {
      c->invalid_bucket_refused = true;
      (void)se_invalid_bucket_answer(c, c->gate_surface, named[i]);
      return false;
    }
  }
  femu_undeclared_buckets_t mode = c->svc->profile.undeclared_buckets;
  for (size_t i = 0U; i < count; i++) {
    uint32_t action = femu_storage_bucket_action(acceptable[i], false, mode == FEMU_UNDECLARED_BUCKETS_REFUSE,
                                                mode == FEMU_UNDECLARED_BUCKETS_WARN, c->gate_writes && i + 1U == count);
    if (action == 0U || se_bucket_exists(c, named[i])) continue;
    if (action == 2U) {
      (void)se_missing_bucket_answer(c, c->gate_surface);
      return false;
    }
    c->note_bucket = named[i];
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
  size_t kept = svc->storage_noted_count < FEMU_STORAGE_MAX_NOTED_BUCKETS ? svc->storage_noted_count
                                                                          : FEMU_STORAGE_MAX_NOTED_BUCKETS;
  bool known = false;
  for (size_t i = 0U; i < kept && !known; i++) {
    known = femu_svc_same((const uint8_t *)svc->storage_noted[i], strlen(svc->storage_noted[i]), bucket.ptr, bucket.len);
  }
  uint32_t step = femu_storage_note_step(bucket.len, FEMU_STORAGE_NOTED_BUCKET_CAP, known, svc->storage_noted_count,
                                         FEMU_STORAGE_MAX_NOTED_BUCKETS);
  if (step == 0U) return;
  if (step == 2U) {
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(512U, bucket.len, 1U, SIZE_MAX));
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
  bool probe;
  bool owner = auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner");
  r.owner = femu_storage_app_evidence(auth_count, owner, c->ac_fb_object, se_is(c->req->method, "GET"), &probe);
  r.operation = femu_slice_from_cstr(c->ac_operation != NULL ? c->ac_operation : "storage.request");
  r.remote_peer = c->svc->current_remote_peer;
  /* The download-token bypass reads the object only when a policy exists: an `off` service does no work. */
  femu_slice_t token = femu_slice_from_cstr("");
  if (probe && femu_svc_get_qparam(c->qp, "token", &token)) {
    se_obj_meta_t m;
    bool found = false;
    r.download_token = se_load(c, false, 0ULL, c->ac_bucket, c->ac_name, &m, &found) && found &&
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
  femu_fault_t fault = femu_fault_decide(c->svc, se_owner_project(c, NULL), c->ac_operation, NULL, NULL);
  uint32_t reply = femu_storage_fault_reply(fault.http, c->ac_gcs);
  if (reply != 0U) {
    c->svc->fault_drop = fault.drop;
    femu_slice_t message = femu_slice_from_cstr(fault.message);
    if (reply == 2U) (void)se_gcs_err(c, fault.http, message, "backendError");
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
  for (size_t i = 0U; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (femu_storage_slot_open((uint8_t)u->upload_id[0], u->state != FEMU_ST_UPLOAD_FREE, c->strict || u->is_gcs == gcs,
                               u->upload_id_len, id.len) &&
        femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id)) {
      return u;
    }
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
  bool refused = gcs && c->emu && se_strict_bearer_refused(c, owner_credential, has_auth, presented);
  bool app = !refused && se_ac_gate(c);
  if (gcs && !c->emu && app && !owner_credential) {
    (void)femu_services_reply_svc_err(FEMU_SVC_ERR_PERMISSION_DENIED, c->arena, c->status, c->reason, c->ct, c->body);
    return false;
  }
  bool bucket = app && se_bucket_gate(c);
  uint32_t path = femu_storage_principal_path(gcs, refused, app, bucket);
  if (path == 1U) {
    (void)se_invalid_credentials(c);
    return false;
  }
  if (path == 2U) return false;
  if (path == 3U) {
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
    bool demo = !c->strict && femu_svc_prefix(c->project.ptr, c->project.len, (const uint8_t *)"demo-", 5U);
    uint32_t refusal = femu_storage_default_rules(c->strict, demo);
    if (refusal == 400U) {
      femu_slice_t msg = se_fmt(c,
                                "Your bucket has not been set up properly for Firebase Storage. Please visit "
                                "'https://console.firebase.google.com/project/%.*s/storage/rules' to set up security "
                                "rules.",
                                (int)c->project.len, (const char *)c->project.ptr);
      (void)se_prod_err(c, 400U, (const char *)msg.ptr);
      return false;
    }
    /* The official emulator loads open rules for a `demo-` project and refuses to start otherwise. */
    if (refusal == 0U) return true;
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
    uint32_t target = femu_storage_list_target(list_delimiter.len, se_is(list_delimiter, "/"));
    tail = femu_slice_from_cstr(target == 1U ? FEMU_CEL_ABSTRACT_SEGMENT :
                               target == 2U ? FEMU_CEL_ABSTRACT_LIST_PREFIX : FEMU_CEL_ABSTRACT_PREFIX);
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
  uint32_t text = femu_storage_scalar_text(v->kind, v->kind == FEMU_JSON_BOOL && v->u.bool_val);
  switch (text) {
    case 1U:
      *out = v->u.str_val;
      return true;
    case 2U:
    case 3U:
      *out = femu_slice_from_cstr(text == 2U ? "true" : "false");
      return true;
    default:
      /* `serde_json::Value::to_string`: numbers (shortest round-trip floats), booleans, objects and arrays. */
      return femu_json_write(v, c->arena, out) == FEMU_JSON_OK;
  }
}

static const femu_json_val_t *se_patch_text(const femu_json_val_t *obj, const char *key, bool replace,
                                            femu_slice_t *field) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(key));
  uint32_t action = femu_storage_patch_text_action(v != NULL, v != NULL ? v->kind : 0U, replace);
  if (action == 1U) *field = femu_slice_from_cstr("");
  if (action == 2U) *field = v->u.str_val;
  return v;
}

static femu_slice_t se_metadata_control_field(se_ctx_t *c, const femu_json_val_t *doc, femu_slice_t fallback,
                                              bool *oom);

typedef enum {
  SE_PATCH_MERGE, SE_PATCH_REPLACE, SE_PATCH_COPY, SE_PATCH_GCS, SE_PATCH_UPLOAD, SE_PATCH_RESTORE
} se_patch_kind_t;

_Static_assert(SE_PATCH_MERGE == 0 && SE_PATCH_REPLACE == 1 && SE_PATCH_COPY == 2 && SE_PATCH_GCS == 3 &&
               SE_PATCH_UPLOAD == 4 && SE_PATCH_RESTORE == 5, "Storage metadata update kinds");

/* Applies metadata to `m`. A PUT clears omitted optional headers, and a copy swaps the custom map when it names one. */
static const char *se_apply_patch(se_ctx_t *c,
                                  se_obj_meta_t *m,
                                  const femu_json_val_t *doc,
                                  se_patch_kind_t kind) {
  if (doc == NULL || doc->kind != FEMU_JSON_OBJECT) return NULL;
  bool gcs_patch, preserve_empty, preserve_header;
  bool replace = femu_storage_patch_flags(kind, &gcs_patch, &preserve_empty, &preserve_header);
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
    uint32_t fault = femu_storage_metadata_failure(oom, field.len);
    if (fault == 1U) return "out of memory";
    if (fault == 2U) {
      femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
      return message.len > 0U ? (const char *)message.ptr : "out of memory";
    }
  }
  /* A JSON type stays in the metadata document, including when the document belongs to a resumable upload. */
  if (!femu_storage_content_type_fits(true, m->content_type.len) || !femu_storage_header_safe(m->content_type.ptr, m->content_type.len) ||
      !femu_storage_header_safe(m->content_disposition.ptr, m->content_disposition.len) || !femu_storage_header_safe(m->content_encoding.ptr, m->content_encoding.len) || !femu_storage_header_safe(m->content_language.ptr, m->content_language.len) ||
      !femu_storage_header_safe(m->cache_control.ptr, m->cache_control.len)) {
    return "invalid metadata: a header field holds a control character or is too long";
  }
  const char *custom_key = kind == SE_PATCH_RESTORE ? "customMetadata" : "metadata";
  const femu_json_val_t *custom = femu_json_object_get(doc, femu_slice_from_cstr(custom_key));
  uint32_t action = femu_storage_patch_custom(kind, custom != NULL, custom != NULL ? custom->kind : 0U);
  if (action == 2U) return "invalid custom metadata";
  if (action == 1U) {
    m->custom_count = 0U;
    if (gcs_patch) m->custom_defined = false;
    if (replace) m->download_tokens = femu_slice_from_cstr("");
  }
  if (custom != NULL && custom->kind == FEMU_JSON_OBJECT) {
    m->custom_defined = true;
    size_t pcount = custom->u.object_val.count;
    size_t initial = m->custom_count;
    if (!se_custom_reserve(c->arena, m, pcount)) return "out of memory";
    if (pcount <= SIZE_MAX - initial && initial + pcount <= 16U) {
      for (size_t i = 0U; i < pcount; i++) {
        const femu_json_member_t *mem = &custom->u.object_val.members[i];
        if (mem->value->kind == FEMU_JSON_NULL) {
          se_custom_remove(m, mem->key);
          continue;
        }
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) return "out of memory";
        se_custom_set(m, mem->key, text);
      }
    } else {
      if (pcount > SIZE_MAX - initial) return "out of memory";
      size_t total = initial + pcount;
      size_t nslots = 1U;
      while (nslots < total || (nslots / 2U) < total) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) return "out of memory";
        nslots *= 2U;
      }
      size_t *slots = (size_t *)femu_arena_alloc(c->arena, nslots * sizeof(size_t));
      uint8_t *alive = (uint8_t *)femu_arena_alloc(c->arena, total);
      if (slots == NULL || alive == NULL) return "out of memory";
      memset(slots, 0, nslots * sizeof(size_t));
      memset(alive, 0, total);
      uint8_t seed[8];
      uint64_t base = 0U;
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      size_t mask = nslots - 1U;
      for (size_t i = 0U; i < initial; i++) {
        femu_slice_t key = m->custom[i].key;
        alive[i] = 1U;
        size_t at = (size_t)(key.len == 0U ? 0U : femu_storage_name_hash(base, key.ptr, key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(m->custom[slots[at] - 1U].key, key)) at = (at + 1U) & mask;
        if (slots[at] == 0U) slots[at] = i + 1U;
      }
      for (size_t i = 0U; i < pcount; i++) {
        const femu_json_member_t *mem = &custom->u.object_val.members[i];
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(m->custom[slots[at] - 1U].key, mem->key)) at = (at + 1U) & mask;
        if (mem->value->kind == FEMU_JSON_NULL) {
          if (slots[at] != 0U) alive[slots[at] - 1U] = 0U;
          continue;
        }
        femu_slice_t text;
        if (!se_stringify_json_scalar(c, mem->value, &text)) return "out of memory";
        if (slots[at] != 0U && alive[slots[at] - 1U]) {
          m->custom[slots[at] - 1U].val = text;
        } else {
          size_t idx = m->custom_count++;
          m->custom[idx].key = mem->key;
          m->custom[idx].val = text;
          alive[idx] = 1U;
          slots[at] = idx + 1U;
        }
      }
      size_t out_n = 0U;
      for (size_t i = 0U; i < m->custom_count; i++) {
        if (alive[i]) m->custom[out_n++] = m->custom[i];
      }
      m->custom_count = out_n;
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
  uint32_t action = femu_storage_document_action(body.len, (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES, preserve_number_kinds);
  if (action == 0U) return true;
  if (action == 1U) return false;
  femu_json_val_t *root = (femu_json_val_t *)femu_arena_alloc(c->arena, sizeof(femu_json_val_t));
  femu_slice_t copy = femu_svc_arena_dup(c->arena, body);
  if (root == NULL || copy.ptr == NULL) return false;
  femu_json_err_t error = action == 3U ? femu_json_parse_preserve_number_kinds(copy, c->arena, root)
                                       : femu_json_parse(copy, c->arena, root);
  if (error != FEMU_JSON_OK) return false;
  *out = root;
  return true;
}

static bool se_parse_body_json(se_ctx_t *c, femu_slice_t body, const femu_json_val_t **out) {
  /* Other routes still treat whitespace-only optional documents as absent. */
  if (femu_svc_blank_end(body.ptr, 0U, body.len) == body.len) body.len = 0U;
  return se_parse_metadata_json(c, body, false, out);
}

static void se_new_meta(se_obj_meta_t *m, femu_slice_t bucket, femu_slice_t name) {
  femu_storage_init_record(m, bucket, name, femu_slice_from_cstr("application/octet-stream"));
}

/* --- Media --- */

/* The header set both dialects send with object metadata that carries header fields. */
static void se_object_headers(se_ctx_t *c, const se_obj_meta_t *m) {
  static const char *const names[] = {"content-disposition", "content-encoding", "cache-control", "content-language"};
  const femu_slice_t values[] = {m->content_disposition, m->content_encoding, m->cache_control, m->content_language};
  _Static_assert(sizeof(names) / sizeof(names[0]) == sizeof(values) / sizeof(values[0]), "Storage object headers");
  for (size_t i = 0U; i < sizeof(values) / sizeof(values[0]); i++) {
    if (values[i].len > 0U) se_hdr_out(c, names[i], values[i]);
  }
}

/* `ParsedRange`: no range to honour (several ranges, a malformed or reversed one), an unsatisfiable one, a nonzero
 * suffix of an empty object, or a window. The emulator profile serves the whole object for all but a window, as the
 * official emulator does; strict answers the unsatisfiable ones as production does (`send_file_bytes`). */
typedef enum { SE_RANGE_NONE, SE_RANGE_OK, SE_RANGE_UNSATISFIABLE, SE_RANGE_EMPTY_SUFFIX } se_range_kind_t;

/* Which dialect's production answer a media read takes under strict (`RangeStyle`); `EMULATOR` keeps the official
 * emulator's answer (the emulator profile, and the XML-style read in both profiles). */
typedef enum { SE_MEDIA_EMULATOR, SE_MEDIA_GCS, SE_MEDIA_FIREBASE } se_media_style_t;
_Static_assert(SE_RANGE_NONE == 0 && SE_RANGE_OK == 1 && SE_RANGE_UNSATISFIABLE == 2 && SE_RANGE_EMPTY_SUFFIX == 3, "Storage media ranges");
_Static_assert(SE_MEDIA_EMULATOR == 0 && SE_MEDIA_GCS == 1 && SE_MEDIA_FIREBASE == 2, "Storage media styles");

static void se_drop_header(se_ctx_t *c, const char *name) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    bool drop = ascii_ieq_cstr(c->hdrs[i].name, name);
    size_t next = femu_storage_header_kept(kept, i, *c->hdr_cnt, drop);
    if (next != kept && kept != i) c->hdrs[kept] = c->hdrs[i];
    kept = next;
  }
  *c->hdr_cnt = kept;
}

/* The completion tag identifies the initial metadata revision. Later revisions have their own entity tags. */
static void se_multipart_headers(se_ctx_t *c, const se_obj_meta_t *m, uint32_t tag) {
  se_hdr_out(c, "etag", tag == 2U ? m->mpu_tag : se_etag(c->arena, m));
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
  uint32_t source = femu_storage_media_disposition(style, m->empty_content_disposition, m->content_disposition.len);
  if (source == 1U) {
    se_drop_header(c, "accept-ranges");
    se_hdr_out(c, "content-disposition", femu_slice_from_cstr("attachment"));
  } else if (source == 2U) {
    se_hdr_out(c, "content-disposition", m->content_disposition); /* an empty stored value is sent empty */
  }
  se_hdr_out(c, "cache-control",
             m->cache_control.len > 0U ? m->cache_control
                                       : femu_slice_from_cstr("no-cache, no-store, max-age=0, must-revalidate"));
  se_hdr_out(c, "pragma", femu_slice_from_cstr("no-cache"));
  uint32_t tag = femu_storage_media_tag(style, m->mpu_tag.len, m->metageneration);
  if (tag >= 2U) {
    se_multipart_headers(c, m, tag);
  } else if (tag == 1U) {
    femu_slice_t md5 = femu_slice_from_cstr("");
    femu_sbuf_t hex;
    femu_sbuf_init(&hex, c->arena, 40U);
    (void)femu_sbuf_put_byte(&hex, '"');
    if (femu_base64_std_decode(m->md5_b64, c->arena, &md5) == FEMU_CRYPTO_OK) {
      for (size_t i = 0U; i < md5.len; i++) {
        uint8_t two[2];
        femu_svc_hex(md5.ptr + i, 1U, two);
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
  if (tag < 2U)
    se_hdr_out(c, "x-goog-hash",
               se_fmt(c, "crc32c=%.*s%smd5=%.*s", (int)m->crc32c_b64.len, (const char *)m->crc32c_b64.ptr,
                      tag == 1U ? ", " : ",", (int)m->md5_b64.len, (const char *)m->md5_b64.ptr));
  if (style == SE_MEDIA_GCS) {
    se_hdr_out(c, "vary", femu_slice_from_cstr("Origin, X-Origin"));
    return;
  }
  if (m->download_tokens.len > 0U) se_hdr_out(c, "x-goog-meta-firebasestoragedownloadtokens", m->download_tokens);
  for (size_t i = 0U; i < m->custom_count; i++) {
    const char *name = (const char *)se_fmt(c, "x-goog-meta-%.*s", (int)m->custom[i].key.len,
                                            (const char *)m->custom[i].key.ptr).ptr;
    if (name != NULL && femu_storage_header_safe(m->custom[i].key.ptr, m->custom[i].key.len) && femu_storage_header_safe(m->custom[i].val.ptr, m->custom[i].val.len)) {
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
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  se_production_media_headers(c, m, SE_MEDIA_FIREBASE);
  femu_sbuf_t b;
  femu_slice_t asked = trim_ascii_ws(range_hdr), out;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(200U, asked.len, 5U, SIZE_MAX));
  (void)femu_sbuf_puts(&b,
                       "<?xml version='1.0' encoding='UTF-8'?><Error><Code>InvalidRange</Code><Message>The requested "
                       "range cannot be satisfied.</Message><Details>");
  for (size_t i = 0U; i < asked.len; i++) {
    uint8_t escaped[5];
    (void)femu_sbuf_put(&b, escaped, femu_storage_xml_byte(asked.ptr[i], escaped));
  }
  (void)femu_sbuf_puts(&b, "</Details></Error>");
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  return se_reply(c, 416U, "application/xml; charset=UTF-8", out);
}

static bool se_send_media_as(se_ctx_t *c, const se_obj_meta_t *m, se_media_style_t style) {
  femu_slice_t bytes = {0};
  if (m->blob == NULL && !se_object_bytes(c, m, &bytes)) return se_oom(c);
  const size_t total = m->blob != NULL ? m->blob->len : bytes.len;
  femu_slice_t range_hdr = femu_slice_from_cstr("");
  uint64_t start = 0ULL, end = 0ULL;
  se_range_kind_t range = se_hdr(c, "range", &range_hdr)
                              ? (se_range_kind_t)femu_storage_range(range_hdr.ptr, range_hdr.len, (uint64_t)total, &start, &end)
                              : SE_RANGE_NONE;
  uint32_t delivery = femu_storage_media_range(range, style);
  if (delivery == 4U) {
    se_hdr_out(c, "content-range", se_fmt(c, "bytes */%zu", total));
    return se_html_text(c, 416U, femu_slice_from_cstr("Request range not satisfiable"));
  }
  if (delivery == 5U) {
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
  se_hdr_out(c, "x-goog-storage-class", se_storage_class(m->storage_class, femu_slice_from_cstr("STANDARD")));
  if (!m->mpu_tag.len)
    se_hdr_out(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s,md5=%.*s", (int)m->crc32c_b64.len,
                                        (const char *)m->crc32c_b64.ptr, (int)m->md5_b64.len,
                                        (const char *)m->md5_b64.ptr));
  const char *ct = (const char *)se_fmt(c, "%.*s", (int)m->content_type.len, (const char *)m->content_type.ptr).ptr;
  bool formatted = ct != NULL && ct[0] != '\0';
  uint32_t type = femu_storage_media_type(m->content_type.len, formatted,
                                         formatted && femu_storage_header_safe(m->content_type.ptr, m->content_type.len));
  if (type == 1U) ct = "application/octet-stream";
  if (style != SE_MEDIA_EMULATOR) se_production_media_headers(c, m, style);
  else if (m->mpu_tag.len) {
    se_multipart_headers(c, m, femu_storage_media_tag(style, m->mpu_tag.len, m->metageneration));
    for (size_t i = 0; i < m->custom_count; i++) {
      femu_slice_t key = m->custom[i].key;
      if (femu_storage_header_safe(key.ptr, key.len) && femu_storage_header_safe(m->custom[i].val.ptr, m->custom[i].val.len)) {
        const char *header = (const char *)se_fmt(c, "x-goog-meta-%.*s", (int)key.len, key.ptr).ptr;
        if (header != NULL) se_hdr_out(c, header, m->custom[i].val);
      }
    }
  }
  if (type == 0U) {
    /* The wire formatter omits an empty primary Content-Type. Extra headers preserve it on 200 and 206. */
    se_hdr_out(c, "Content-Type", m->content_type);
    ct = NULL;
  }
  if (delivery == 3U) {
    /* A nonzero suffix of an empty object: an empty 206 with the checksum of no bytes alone. */
    se_hdr_out(c, "content-range", femu_slice_from_cstr("bytes 0-0/0"));
    se_drop_header(c, "x-goog-hash");
    se_hdr_out(c, "x-goog-hash", femu_slice_from_cstr("crc32c=AAAAAA=="));
    return se_reply(c, 206U, ct, femu_slice_from_bytes(NULL, 0U));
  }
  if (delivery == 1U || delivery == 2U) {
    /* The JSON API's partial answers carry no checksum of the whole object; the Firebase dialect keeps it. */
    if (delivery == 2U) se_drop_header(c, "x-goog-hash");
    se_hdr_out(c, "content-range", se_fmt(c, "bytes %" PRIu64 "-%" PRIu64 "/%zu", start, end, total));
    size_t length = (size_t)femu_storage_media_extent(total, start, end);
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
    femu_slice_t entry = se_fold(scan.names[i], prefix, delimiter);
    bool folded = entry.ptr != NULL;
    if (!folded) entry = scan.names[i];
    if (hide_empty_segments) {
      bool slash = entry.len > 0U && entry.ptr[entry.len - 1U] == '/';
      size_t length = femu_storage_entry_length(entry.len, folded, slash);
      if (length == 0U || femu_storage_empty_segment(entry.ptr, length)) continue;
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
  if (femu_storage_cached_query(raw.ptr, raw.len, c->qp->count, sizeof(c->qp->keys) / sizeof(c->qp->keys[0]))) {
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
  bool parsed = se_list_param(q, "maxResults", &raw) && femu_storage_plus_decimal(raw.ptr, 0U, raw.len, UINT64_MAX, &max);
  return femu_storage_page_limit(parsed, max);
}

static void se_put_json_string_list(femu_sbuf_t *b, const se_listing_t *l, size_t from, size_t to, bool prefixes) {
  size_t emitted = 0U;
  for (size_t i = from; i < to; i++) {
    i = femu_storage_list_next(l->is_prefix, i, to, prefixes);
    if (i == to) break;
    if (emitted > 0U) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_put_json_str(b, l->entries[i]);
    emitted++;
  }
}

/* Rust accepts both Base64 alphabets, ignores any suffix from the first '=' and requires UTF-8. */
static femu_crypto_err_t se_fb_decode_token(se_ctx_t *c, femu_slice_t token, femu_slice_t *after) {
  femu_slice_t raw;
  uint8_t *out = (uint8_t *)femu_arena_alloc(c->arena, token.len);
  if (out == NULL) return FEMU_CRYPTO_ERR_OOM;
  size_t end = femu_storage_loose_end(token.ptr, token.len);
  if (end < token.len && token.ptr[end] != '=') return FEMU_CRYPTO_ERR_INVALID_BASE64;
  raw = femu_slice_from_bytes(out, femu_storage_loose_decode(token.ptr, end, out));
  if (!femu_utf8_validate(raw.ptr, raw.len)) return FEMU_CRYPTO_ERR_INVALID_INPUT;
  *after = raw;
  return FEMU_CRYPTO_OK;
}

static bool se_fb_list(se_ctx_t *c, femu_slice_t bucket) {
  se_list_query_t query;
  if (!se_list_query(c, &query)) return se_oom(c);
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token;
  (void)se_list_param(&query, "prefix", &prefix);
  (void)se_list_param(&query, "delimiter", &delimiter);
  size_t path_len;
  uint32_t shape = femu_storage_prefix_shape(prefix.ptr, prefix.len, &path_len);
  if (shape == 1U) {
    return se_fb_err(c, 400U,
                     femu_slice_from_cstr(
                         "The prefix parameter is required to be empty or ends with a single / character."));
  }
  if (shape == 2U || femu_storage_empty_segment(prefix.ptr, path_len)) return se_prod_err(c, 400U, k_storage_empty_segment);
  femu_slice_t rule_path = femu_slice_from_bytes(prefix.ptr, path_len);
  /* Strict refuses a page size it cannot read and a page token that is no Base64 of a name instead of listing
   * from the first page (reference `fb_list`), and production's `maxResults=0` after the rules. */
  femu_slice_t raw_max;
  uint64_t parsed_max = 0ULL;
  bool has_max = se_list_param(&query, "maxResults", &raw_max);
  bool max_ok = has_max && femu_storage_plus_decimal(raw_max.ptr, 0U, raw_max.len, UINT64_MAX, &parsed_max);
  static const char k_positive[] = "Expect maxResults to be a positive number.";
  uint32_t limit_phase = femu_storage_list_limit_phase(c->strict, has_max, max_ok, parsed_max);
  if (limit_phase == 1U) return se_prod_err(c, 400U, k_positive);
  uint64_t max = femu_storage_page_limit(max_ok, parsed_max);
  bool has_token = se_list_param(&query, "pageToken", &token) && token.len > 0U;
  femu_slice_t after = femu_slice_from_cstr("");
  if (femu_storage_cursor_kind(has_token, false, c->strict, false, max) == 1U) {
    femu_crypto_err_t err = se_fb_decode_token(c, token, &after);
    if (err == FEMU_CRYPTO_ERR_OOM) return se_oom(c);
    if (c->strict && err != FEMU_CRYPTO_OK) return se_prod_err(c, 400U, "Invalid pageToken.");
  }
  if (!se_authorize(c, FEMU_CEL_METHOD_LIST, bucket, rule_path, NULL, NULL, delimiter)) return true;
  if (limit_phase == 2U) return se_prod_err(c, 400U, k_positive);

  se_listing_t l;
  if (!se_collect_listing(c, bucket, prefix, delimiter, true, &l)) return se_oom(c);
  size_t from = 0U;
  if (max == 0U) {
    /* Empty pages use a raw, inclusive object name and expose every folded prefix. */
    from = femu_storage_empty_start(l.entries, l.is_prefix, l.count, has_token ? token : femu_slice_from_cstr(""));
  } else if (after.len > 0U) {
    while (from < l.count && femu_slice_cmp(l.entries[from], after) <= 0) from++;
  }
  size_t prefix_from, prefix_to;
  size_t to = femu_storage_page_window(l.count, from, (size_t)max, &prefix_from, &prefix_to);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"prefixes\":[");
  se_put_json_string_list(&b, &l, prefix_from, prefix_to, true);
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
  size_t index;
  uint32_t kind = femu_storage_page_token(l.count, from, to, false, &index);
  if (kind == 1U) {
    /* An empty page names the entry the next page starts at. */
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.entries[index]);
  } else if (kind == 2U) {
    femu_slice_t next;
    if (femu_base64_std_encode(l.entries[index], c->arena, &next) != FEMU_CRYPTO_OK) {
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
    size_t ncap = femu_fs_next_capacity(l->cap, SIZE_MAX / sizeof(se_found_t));
    if (ncap == l->cap) return false;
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
  if (!femu_svc_prefix(name.ptr, name.len, f->prefix.ptr, f->prefix.len)) return false;
  if (!femu_storage_in_offsets(f->has_start, f->has_start ? femu_slice_cmp(name, f->start) : 0, f->has_end,
                               f->has_end ? femu_slice_cmp(name, f->end) : 0)) {
    return false;
  }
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
    size_t head = femu_storage_live_head(key.len, s->bucket.len);
    if (head == 0U) return true;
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

/* `includeTrailingDelimiter` and `matchGlob` (`strict_list_options`): `false` after the 400. */
static bool se_strict_list_options(se_ctx_t *c, const se_list_query_t *q, femu_slice_t delimiter,
                                   bool *trailing, femu_slice_t *glob) {
  femu_slice_t raw = femu_slice_from_cstr("");
  bool supplied = se_list_param(q, "includeTrailingDelimiter", &raw);
  uint32_t mode = femu_storage_trailing_mode(supplied, se_is(raw, "true"), se_is(raw, "false"), delimiter.len);
  *trailing = false;
  if (mode != 0U) {
    if (mode == 1U) {
      (void)se_gcs_err(c, 400U, femu_slice_from_cstr("unsupported JSON API list parameter: includeTrailingDelimiter"),
                       "invalid");
      return false;
    }
    if (mode == 2U) {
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

/* A versions listing in either profile orders entries by name then generation and uses typed cursor tokens.
 * Strict filters names by offsets and glob before folding. A trailing delimiter marker shares the first slot with its prefix. */
static bool se_gcs_list_scan(se_ctx_t *c, femu_slice_t bucket, bool versions, const se_list_query_t *q) {
  femu_slice_t prefix = femu_slice_from_cstr(""), delimiter = femu_slice_from_cstr(""), token = femu_slice_from_cstr(""), pattern;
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
  uint32_t token_kind = femu_storage_cursor_kind(has_token, true, c->strict, versions, max);
  if (token_kind == 3U && !femu_st_version_cursor_parse(token, &cursor)) {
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
  size_t slots = femu_storage_custom_capacity(live.count, old.count, SIZE_MAX / sizeof(se_gcs_scan_entry_t));
  if (slots == 0U) return se_oom(c);
  se_gcs_scan_entry_t *entries = (se_gcs_scan_entry_t *)femu_arena_alloc(c->arena, slots * sizeof(*entries));
  if (entries == NULL) return se_oom(c);
  size_t count = 0U, li = 0U, oi = 0U;
  femu_slice_t last_prefix = femu_slice_from_bytes(NULL, 0U);
  if (token_kind == 3U && femu_storage_marker_resume(trailing, cursor.prefix, cursor.name.len, prefix.len) &&
      femu_utf8_step(cursor.name.ptr, cursor.name.len, prefix.len) != 0U) {
    last_prefix = se_fold(cursor.name, prefix, delimiter);
  }
  bool in_prefix = has_token && token.len >= prefix.len && memcmp(token.ptr, prefix.ptr, prefix.len) == 0;
  bool by_name;
  bool resume = femu_storage_glob_cursor(versions, has_token, filter.glob != NULL, in_prefix, &by_name);
  while (li < live.count || oi < old.count) {
    se_found_t f;
    int order = oi < old.count && li < live.count ? femu_slice_cmp(old.items[oi].name, live.items[li].name) : 0;
    if (femu_storage_merge_source(li < live.count, oi < old.count, order) == 2U) {
      f = old.items[oi++];
    } else {
      f = live.items[li++];
      if (versions) {
        se_obj_meta_t m;
        bool found = false;
        if (!se_load(c, false, 0ULL, bucket, f.name, &m, &found)) return se_oom(c);
        if (!found) continue;
        f.generation = m.generation;
      }
    }
    if (token_kind == 3U &&
        femu_storage_before_cursor(femu_slice_cmp(f.name, cursor.name), cursor.prefix, f.generation, cursor.generation)) {
      continue;
    }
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
    /* A listed generation may have disappeared before this read. */
    const se_gcs_scan_entry_t *e = &entries[i];
    se_obj_meta_t m;
    bool ok = se_load(c, versions, e->generation, bucket, e->key, &m, &found);
    if (!ok || (found && !se_gcs_json(&m, c->host, c->arena, &json))) {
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
  femu_slice_t raw = femu_slice_from_cstr("");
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
    bool exact = from < l.count && femu_slice_eq(l.entries[from], token);
    from = femu_storage_page_restart(l.count, from, exact, zero_page, exact && l.is_prefix[from]);
  }
  size_t prefix_from, prefix_to;
  size_t to = femu_storage_page_window(l.count, from, (size_t)max, &prefix_from, &prefix_to);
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
      if (!se_load(c, false, 0ULL, bucket, l.entries[i], &m, &found)) {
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
  femu_slice_t json = {0};
  if (!se_firebase_json(m, c->arena, &json)) return se_oom(c);
  if (with_headers) se_object_headers(c, m);
  return se_reply_json(c, 200U, json);
}

static bool se_reply_gcs_object(se_ctx_t *c, const se_obj_meta_t *m) {
  femu_slice_t json = {0};
  if (!se_gcs_json(m, c->host, c->arena, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
}

_Static_assert(SE_MAX_DOWNLOAD_TOKENS == 32U, "Storage download token limit");

static bool se_mint_token(se_ctx_t *c, se_obj_meta_t *m) {
  femu_slice_t tok = {0};
  if (!femu_services_mint_uuid_v4(c->arena, &tok)) return false;
  femu_slice_t old = m->download_tokens;
  uint64_t count = old.len == 0U ? 0ULL : femu_storage_csv_count(old.ptr, old.len);
  uint32_t action = femu_storage_token_add(old.len, count, c->strict);
  if (action == 0U) return true;
  if (action == 1U) {
    m->download_tokens = tok;
    return true;
  }
  /* Production lists the newest token first (reference add_download_token with production_order). */
  femu_slice_t first = action == 2U ? tok : old;
  femu_slice_t second = action == 2U ? old : tok;
  m->download_tokens = se_fmt(c, "%.*s,%.*s", (int)first.len, (const char *)first.ptr, (int)second.len,
                              (const char *)second.ptr);
  return m->download_tokens.len > 0U;
}

static bool se_fb_get(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  bool unreadable = femu_storage_unreadable_name(name.ptr, name.len);
  uint32_t path = femu_storage_fb_read_path(unreadable, !unreadable && femu_storage_empty_segment(name.ptr, name.len));
  if (path == 404U) return se_prod_err(c, 404U, k_storage_not_found);
  if (path == 400U) return se_prod_err(c, 400U, k_storage_empty_segment);
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  femu_slice_t token = femu_slice_from_cstr("");
  bool by_token = found && femu_svc_get_qparam(c->qp, "token", &token) && se_csv_contains(m.download_tokens, token, true);
  if (!by_token &&
      !se_authorize(c, FEMU_CEL_METHOD_GET, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  femu_slice_t alt = {0};
  bool media = found && femu_svc_get_qparam(c->qp, "alt", &alt) && se_is(alt, "media");
  uint32_t reply = femu_storage_fb_read_reply(found, media, c->strict, found ? m.download_tokens.len : 0U);
  if (reply == 0U) return se_prod_err(c, 404U, k_storage_not_found);
  if (reply == 1U || reply == 2U) return se_send_media_as(c, &m, reply == 2U ? SE_MEDIA_FIREBASE : SE_MEDIA_EMULATOR);
  if (reply == 3U) {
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
  if (!se_load(c, false, 0ULL, bucket, name, &existing, &found)) return se_oom(c);
  uint32_t map = femu_storage_fb_patch_map(found, found ? existing.custom_count : 0U, SIZE_MAX / sizeof(se_kv_t));
  if (map == 0U) return se_fb_denied(c, FEMU_CEL_METHOD_UPDATE);
  if (map == 3U) return se_oom(c);
  patched = existing;
  if (map == 2U) {
    patched.custom = NULL;
    patched.custom_count = 0U;
    if (!se_custom_reserve(c->arena, &patched, existing.custom_count)) return se_oom(c);
    memcpy(patched.custom, existing.custom, existing.custom_count * sizeof(se_kv_t));
    patched.custom_count = existing.custom_count;
  }
  const char *refusal = se_apply_patch(c, &patched, doc, SE_PATCH_MERGE);
  if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
  bool unused_acl;
  patched.metageneration = femu_storage_patch_next(existing.metageneration, false, false, &unused_acl);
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
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!se_authorize(c, FEMU_CEL_METHOD_DELETE, bucket, name, found ? &m : NULL, NULL, femu_slice_from_cstr(""))) {
    return true;
  }
  uint32_t reply = femu_storage_fb_delete_reply(found, c->strict);
  if (reply == 0U) return se_prod_err(c, 404U, k_storage_not_found);
  if (!se_remove(c, &m, false, false, true)) return true;
  /* Production frames the 204 with `Content-Length: 0` (recorded STORAGE-STRICTNESS-OBS ss-48adbd8e, F2; reference
   * storage.rs:10266); the official emulator sends none. */
  if (reply == 2U) se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
  return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
}

typedef enum { SE_COMMIT_OK, SE_COMMIT_DENIED, SE_COMMIT_FAILED } se_commit_t;

/* Publishes an uploaded object through the Firebase dialect: mints the download token, asks the
 * rules with the incoming object as `request.resource`, then stores it. */
static se_commit_t se_fb_commit(se_ctx_t *c, se_obj_meta_t *m, femu_slice_t bytes,
                                femu_storage_upload_t *u) {
  uint32_t place = femu_storage_commit_place(u != NULL, bytes.len, u != NULL ? u->received : 0U,
                                             femu_storage_object_limit(&c->svc->profile));
  if (place == 0U) {
    (void)se_fb_err(c, 413U, femu_slice_from_cstr("object too large"));
    return SE_COMMIT_FAILED;
  }
  bool finished = place == 1U ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u);
  uint32_t next = femu_storage_commit_finish(finished, true, m->download_tokens.len, finished ? 0U : *c->status);
  if (next == 2U && !se_mint_token(c, m)) next = femu_storage_commit_finish(false, true, 0U, *c->status);
  if (next < 2U) {
    if (next == 0U) (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  se_obj_meta_t existing;
  bool found = false;
  if (!se_load(c, false, 0ULL, m->bucket, m->name, &existing, &found)) {
    (void)se_oom(c);
    return SE_COMMIT_FAILED;
  }
  bool allowed = se_authorize(c, FEMU_CEL_METHOD_CREATE, m->bucket, m->name, found ? &existing : NULL, m,
                              femu_slice_from_cstr(""));
  uint32_t permission = femu_storage_commit_permission(allowed, allowed ? 0U : *c->status);
  if (permission != 0U) {
    if (permission == 1U) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return permission == 1U ? SE_COMMIT_DENIED : SE_COMMIT_FAILED;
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
  bool creating = femu_svc_get_qparam(c->qp, "create_token", &create);
  (void)femu_svc_get_qparam(c->qp, "delete_token", &remove);
  if (!has_name) return se_plain_status(c, 400U);
  if (!c->owner) return se_fb_err(c, 403U, femu_slice_from_cstr("Missing admin credentials."));
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_plain_status(c, 404U);
  bool requested = creating && se_is(create, "true");
  uint64_t count = requested && c->strict ? femu_storage_csv_count(m.download_tokens.ptr, m.download_tokens.len) : 0ULL;
  uint32_t action = femu_storage_token_request(creating, requested, c->strict, count);
  if (action == 1U) return se_plain_status(c, 400U);
  if (action == 2U) return se_fb_err(c, 400U, femu_slice_from_cstr("custom metadata too large"));
  size_t kept_count = 0U;
  if (action == 0U) {
    femu_sbuf_t kept;
    femu_sbuf_init(&kept, c->arena, femu_storage_wire_size(1U, m.download_tokens.len, 1U, SIZE_MAX));
    size_t p = 0U;
    for (bool more = m.download_tokens.len > 0U; more;) {
      size_t st = p, end;
      p = femu_svc_split_next(m.download_tokens.ptr, st, m.download_tokens.len, 44U, &end);
      more = end < m.download_tokens.len;
      femu_slice_t tok = femu_slice_from_bytes(m.download_tokens.ptr + st, end - st);
      if (femu_slice_eq(tok, remove)) continue;
      if (kept_count++ > 0U) (void)femu_sbuf_put_byte(&kept, ',');
      (void)femu_sbuf_put(&kept, tok.ptr, tok.len);
    }
    if (!femu_sbuf_finish_arena(&kept, &m.download_tokens)) return se_oom(c);
  }
  /* An object served through Firebase always keeps one token. */
  bool mint;
  m.metageneration = femu_storage_token_change(m.metageneration, creating, kept_count, &mint);
  if (mint && !se_mint_token(c, &m)) return se_oom(c);
  if (!se_put(c, &m, SE_EV_METADATA, NULL)) return true;
  return se_reply_firebase_object(c, &m, true);
}

/* --- Resumable Sessions --- */

static bool se_slot_set_text(char *dst, size_t cap, size_t *out_len, femu_slice_t src) {
  if (!femu_svc_copy_text((uint8_t *)dst, cap, src.ptr, src.len)) return false;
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
  if (femu_storage_start_budget(meta_json.len, svc->retained_upload_bytes, (size_t)FEMU_MAX_STORAGE_META_JSON_BYTES,
                                (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES) != 0U) {
    return NULL;
  }
  femu_storage_upload_t *u = alloc_upload_slot(svc, gcs);
  if (u == NULL) return NULL;
  /* The session records the app App Check admitted its start for (none when privileged or not enforced). */
  if (femu_storage_session_credential(c->ac.bound, c->ac.privileged)) {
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
  size_t starter_bytes = femu_storage_starter_bytes(ok, has_auth, auth.len);
  if (starter_bytes != 0U) {
    u->starter_auth_hdr = (char *)malloc(starter_bytes);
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
  _Static_assert(sizeof(u->bucket) == 224U && sizeof(u->obj_name) == 1025U && sizeof(u->content_type) == 256U,
                 "Storage upload slot dimensions");
  if (!femu_storage_session_fields(u->bucket_len, u->obj_name_len, u->content_type_len, u->meta_json_len,
                                   u->meta_json != NULL)) return false;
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
    femu_md5_block(u->run_md5, u->run_md5_tail);
    offset = fill;
  }
  size_t blocks, remaining;
  size_t end = femu_storage_digest_progress(offset, chunk.len, &blocks, &remaining);
  femu_md5_blocks(u->run_md5, chunk.ptr + offset, blocks);
  if (remaining > 0U) memcpy(u->run_md5_tail, chunk.ptr + end, remaining);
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
  uint64_t additional;
  uint32_t place = femu_storage_append_place(u->spill != NULL, svc->profile.storage_spill_object_bytes,
                                             (uint64_t)chunk.len, next, &additional);
  if (place == 0U) return upload_append_bytes(svc, u, chunk, femu_storage_object_limit(&svc->profile));
  if (!femu_storage_spill_budget_admits(svc->retained_upload_spill_bytes, additional)) return UPLOAD_BUDGET_EXHAUSTED;
  if (place == 2U) {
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
  uint32_t status = femu_storage_append_status(result);
  if (status == 500U) return se_oom(c);
  if (status == 503U) return se_spill_refusal(c);
  if (status == 429U) {
    femu_slice_t message = femu_slice_from_cstr("resumable upload byte budget exhausted");
    return c->fb_dialect ? se_fb_err(c, 429U, message) : se_gcs_err(c, 429U, message, "rateLimitExceeded");
  }
  /* Actual object-size overflow is terminal. The cancelled query retains the ID, not its bytes. */
  se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
  u->received = 0U;
  femu_slice_t message = femu_slice_from_cstr("object too large");
  return c->fb_dialect ? se_fb_err(c, 413U, message) : se_gcs_err(c, 413U, message, "uploadTooLarge");
}

/* The 499 of a cancelled JSON API session, answered for the origin that started it (reference `gcs_upload`,
 * `gcs_resumable_put`: `upload_origin`; `storage_server::serve` keeps it though the request names none). */
static bool se_session_cancelled(se_ctx_t *c, const femu_storage_upload_t *u) {
  if (femu_storage_cancel_origin(c->strict, u->origin_len)) {
    c->session_origin = femu_slice_from_bytes((const uint8_t *)u->origin, u->origin_len);
  }
  return se_prod_gcs_err(c, 499U, femu_slice_from_cstr("clientClosedRequest"), "clientClosedRequest", NULL, NULL);
}

static bool se_has_command(femu_slice_t commands, const char *want) {
  size_t p = 0U;
  while (p <= commands.len) {
    size_t end = femu_svc_find(commands.ptr, p, commands.len, ',');
    if (ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(commands.ptr + p, end - p)), want)) return true;
    if (!femu_storage_delimiter_next(end, commands.len, &p)) break;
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
    if (!femu_storage_header_safe(ct.ptr, ct.len) || ct.len > 255U) ct = femu_slice_from_cstr("");
    se_hashes_t declared;
    if (!se_session_declared(c, doc, false, &declared)) return true;
    femu_storage_upload_t *u = se_open_session(c, false, bucket, name, ct, trim_ascii_ws(c->req->body));
    if (u == NULL) return se_fb_err(c, 429U, femu_slice_from_cstr("too many uploads in progress"));
    se_session_expect(u, &declared);
    femu_slice_t id = femu_svc_arena_dup(c->arena, femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len));
    femu_sbuf_t url;
    femu_sbuf_init(&url, c->arena, femu_storage_link_size(128U, c->host.len, bucket.len, name.len, SIZE_MAX));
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
  if (!femu_svc_get_qparam(c->qp, "upload_id", &id)) return se_plain_status(c, 400U);
  femu_storage_upload_t *u = se_find_session(c, false, id, bucket);
  if (u == NULL) return se_plain_status(c, 404U);
  if (!se_ac_may_continue(c, u)) return true;

  if (se_has_command(command, "query")) {
    bool granularity, size;
    uint32_t phase = femu_storage_query_headers(u->state, c->strict, &granularity, &size);
    static const char *const labels[] = {"active", "cancelled", "final"};
    if (granularity) se_hdr_out(c, "x-goog-upload-chunk-granularity", femu_slice_from_cstr("262144"));
    if (size) se_hdr_out(c, "x-goog-upload-size-received", se_fmt(c, "%zu", u->received));
    se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr(labels[phase]));
    return c->strict ? se_plain_text(c, 200U, "") : se_plain_status(c, 200U);
  }
  if (se_has_command(command, "cancel")) {
    /* A session that finished, one the rules refused included, says so (recorded, stage 3 v9; reference
     * `cancel_upload`); a cancelled one cancels again. */
    if (femu_storage_cancel_step(u->state) == 0U) {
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
  uint32_t replay = femu_storage_fb_resume(u->state, uploading, finalizing);
  if (replay != 0U) {
    if (replay != 400U) se_hdr_out(c, "x-goog-upload-status", femu_slice_from_cstr("final"));
    return se_plain_status(c, (uint16_t)replay);
  }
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
    uint32_t refusal = femu_storage_fb_chunk(u->state, offset, u->received);
    if (refusal == 1U) return se_plain_status(c, 400U);
    if (refusal == 2U) {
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
  if (!has_name) has_name = femu_svc_get_qparam(c->qp, "name", &name) && name.len > 0U;
  femu_slice_t ignored;
  bool token = femu_svc_get_qparam(c->qp, "create_token", &ignored) || femu_svc_get_qparam(c->qp, "delete_token", &ignored);
  femu_slice_t protocol = femu_slice_from_cstr(""), command;
  if (!token) (void)se_hdr(c, "x-goog-upload-protocol", &protocol);
  bool resumable = !token && se_is(protocol, "resumable");
  bool supplied = !token && !resumable && se_hdr(c, "x-goog-upload-command", &command);
  uint32_t route = femu_storage_fb_post_route(token, resumable, supplied, has_name, se_is(protocol, "multipart"));
  if (route == 1U) return se_fb_token_command(c, bucket, has_name, name);
  if (route == 2U) return se_fb_resumable(c, bucket, has_name, name);
  if (route == 0U) return se_plain_status(c, 400U);
  if (!se_upload_name_ok(c, bucket, name, true)) return true;
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  femu_slice_t bytes = c->req->body;
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  femu_slice_t declared = content_type.len == 0U ? m.content_type : content_type;
  if (route == 3U) {
    femu_slice_t boundary, meta_part, media_ct;
    if (!extract_multipart_boundary(content_type, &boundary)) {
      return se_html_text(c, 400U, se_fmt(c, "Bad content type. %.*s", (int)(content_type.len > 200U ? 200U : content_type.len),
                                          (const char *)content_type.ptr));
    }
    const femu_json_val_t *doc = NULL;
    bool typed = false;
    bool split = parse_multipart_two_parts(c->req->body, boundary, &meta_part, &media_ct, &bytes, &typed);
    bool valid = split && typed && meta_part.len > 0U && se_parse_metadata_json(c, meta_part, false, &doc);
    size_t count = !split && c->strict ? se_multipart_part_count(c->req->body, boundary) : 0U;
    uint32_t fault = femu_storage_fb_multipart(split, typed, valid, c->strict, count);
    if (fault == 1U) return se_html_text(c, 400U, femu_slice_from_cstr(k_storage_missing_part_type));
    /* Production distinguishes a wrong part count from invalid metadata (recorded, lean-v5, reference fb_upload). */
    if (fault == 2U) return se_plain_text(c, 400U, "Multipart body does not contain 2 or 3 parts.");
    if (fault == 3U) return se_fb_err(c, 400U, femu_slice_from_cstr("Invalid metadata input."));
    if (fault == 4U) return se_html_text(c, 400U, femu_slice_from_cstr("Unexpected number of parts in request body"));
    const char *refusal = se_apply_patch(c, &m, doc, SE_PATCH_UPLOAD);
    if (refusal != NULL) return se_fb_err(c, 400U, femu_slice_from_cstr(refusal));
    /* Production types the object by its data part when the metadata names no type (recorded, lean-v5). */
    const femu_json_val_t *named = femu_json_object_get(doc, femu_slice_from_cstr("contentType"));
    uint32_t type = femu_storage_fb_type_source(true, named != NULL && named->kind == FEMU_JSON_STRING, c->strict,
                                                media_ct.len);
    declared = type == 1U ? named->u.str_val : media_ct;
    if (type == 2U && femu_storage_header_safe(media_ct.ptr, media_ct.len)) m.content_type = media_ct;
  } else if (femu_storage_fb_type_source(false, false, c->strict, content_type.len) == 2U &&
             femu_storage_header_safe(content_type.ptr, content_type.len)) {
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
  femu_slice_t reply = {0};
  bool finished = u == NULL ? se_finish_new(c, m, bytes) : se_finish_session(c, m, u);
  uint32_t next = femu_storage_commit_finish(finished, false, 0U, finished ? 0U : *c->status);
  if (next < 2U) return next == 1U || se_oom(c);
  if (!se_gcs_json(m, c->host, c->arena, &reply)) return se_oom(c);
  c->gcs_upload_event = true;
  if (!se_put(c, m, SE_EV_FINALIZE, NULL)) return true;
  return se_reply_json(c, 200U, reply);
}

/* The JSON API's answer to a metadata body that is not JSON on the object and bucket routes (reference
 * `gcs_parse_error`): production's parser words the one recorded body, `{` (stage 3 v9, both profiles); other malformed bodies use serde_json diagnostics. */
static bool se_gcs_parse_error(se_ctx_t *c, bool object_or_bucket) {
  if (object_or_bucket && se_is(trim_ascii_ws(c->req->body), "{")) {
    femu_slice_t message = {0};
    if (!femu_json_esf_render_storage_eof((femu_slice_t){0}, c->arena, &message)) return se_oom(c);
    return se_prod_gcs_err(c, 400U, message, "invalid", NULL, NULL);
  }
  return se_prod_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid", NULL, NULL);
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
  (void)se_gcs_parse_error(c, true);
  return false;
}

/* --- Multipart refusals (strict) --- */

/* The delimiter line at or after `from` that starts a line: the delimiter followed by a line break or the end, or by
 * `--`, optional blanks and a line break or the end (reference `find_delimiter`). */
static bool se_find_delimiter(femu_slice_t body, size_t from, const uint8_t *delim, size_t dlen, size_t *out_pos) {
  if (from > body.len) return false;
  for (size_t pos = from; pos <= body.len && dlen <= body.len - pos; pos++) {
    if (!femu_storage_delim_candidate(body.ptr, body.len, pos, delim, dlen)) continue;
    if (femu_storage_delim_tail(body.ptr, body.len, pos + dlen)) {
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
    if (femu_storage_closing_delimiter(body.ptr, after, body.len)) return count;
    if (!se_find_delimiter(body, after, delim, dlen, &cursor)) return 0U;
    count++;
  }
}

/* The text after the brace when a metadata part is `{` and one bare word (reference `bare_word_after_brace`). */
static bool se_bare_word_after_brace(femu_slice_t text, femu_slice_t *out_word) {
  text = trim_ascii_ws(text);
  if (text.len < 2U || text.ptr[0] != '{' || !femu_storage_bare_word(text.ptr, 1U, text.len)) return false;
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

_Static_assert(SE_PRE_OK == 0 && SE_PRE_NOT_MODIFIED == 1 && SE_PRE_FAILED == 2, "Storage guard outcomes");

/* One guard: `false` after writing the 400. A negative match guard never holds (`NEVER_A_GENERATION`); a negative
 * not-match guard names no generation and is dropped. */
static bool se_guard(se_ctx_t *c, const char *key, bool not_match, bool *has, uint64_t *value) {
  femu_slice_t raw = {0};
  bool supplied = femu_svc_get_qparam(c->qp, key, &raw);
  int64_t number = 0;
  bool parsed = supplied && femu_svc_decimal_i64(raw.ptr, 0U, raw.len, &number);
  uint64_t bound;
  uint32_t action = femu_storage_guard_kind(supplied, parsed, number, not_match, &bound);
  *has = action == 2U;
  if (action == 1U) {
    femu_slice_t msg = se_fmt(c, "Invalid long value: '%.*s'.", (int)raw.len, (const char *)raw.ptr);
    (void)se_prod_gcs_err(c, 400U, msg, "invalidParameter", "parameter", key);
    return false;
  }
  if (*has) *value = bound;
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
  if (femu_storage_guards_conflict(out->has_gen_match, out->has_gen_not_match, out->has_meta_match, out->has_meta_not_match)) {
    (void)se_gcs_err(c, 400U,
                     se_fmt(c, "%s...Match and %s...NotMatch on the same field are mutually exclusive", prefix, prefix),
                     "invalid");
    return false;
  }
  return true;
}

/* `Precondition::check` against the live object, or `NULL` when there is none. */
static se_pre_outcome_t se_pre_check(const se_pre_t *p, const se_obj_meta_t *m) {
  return (se_pre_outcome_t)femu_storage_precondition(
      m != NULL, m != NULL ? m->generation : 0U, m != NULL ? m->metageneration : 0U, p->has_gen_match, p->gen_match,
      p->has_meta_match, p->meta_match, p->has_gen_not_match, p->gen_not_match, p->has_meta_not_match, p->meta_not_match);
}

/* Writes the answer of a guard that did not let the request through (`gcs_core_err`; a media read answers the 304
 * as octet-stream and the 412 as an HTML sentence). */
static bool se_pre_refuse(se_ctx_t *c, se_pre_outcome_t outcome, bool media) {
  uint32_t reply = femu_storage_guard_reply(outcome, media);
  if (reply <= 2U) {
    return se_reply(c, 304U, reply == 1U ? "application/octet-stream" : "application/json", femu_slice_from_bytes(NULL, 0U));
  }
  static const char k_msg[] = "At least one of the pre-conditions you specified did not hold.";
  if (reply == 3U) return se_html_text(c, 412U, femu_slice_from_cstr(k_msg));
  return se_prod_gcs_err(c, 412U, femu_slice_from_cstr(k_msg), "conditionNotMet", "header", "If-Match");
}

/* The GCS `generation` selector. */
static bool se_generation_param(se_ctx_t *c, bool *has, uint64_t *gen) {
  femu_slice_t raw;
  *has = femu_svc_get_qparam(c->qp, "generation", &raw);
  if (!*has || femu_storage_plus_decimal(raw.ptr, 0U, raw.len, UINT64_MAX, gen)) return true;
  (void)se_gcs_err(c, 400U, se_fmt(c, "invalid generation: \"%.*s\"", (int)raw.len, (const char *)raw.ptr), "invalid");
  return false;
}

/* `is_recorded_text_plain`: `text/plain` exactly (any case, spaces around), with no parameter or one `charset=utf-8`. */
static bool se_is_recorded_text_plain(femu_slice_t v) {
  size_t semi = femu_svc_find(v.ptr, 0U, v.len, ';');
  if (!ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr, semi)), "text/plain")) return false;
  if (semi == v.len) return true;
  /* One parameter: no second `;`, and `charset` = `utf-8` around its `=`. */
  if (femu_svc_find(v.ptr, semi + 1U, v.len, ';') != v.len) return false;
  size_t eq = femu_svc_find(v.ptr, semi + 1U, v.len, '=');
  if (eq == v.len) return false;
  return ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr + semi + 1U, eq - semi - 1U)), "charset") &&
         ascii_ieq_cstr(trim_ascii_ws(femu_slice_from_bytes(v.ptr + eq + 1U, v.len - eq - 1U)), "utf-8");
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
  femu_slice_t value = {0};
  bool supplied = param != NULL && femu_svc_get_qparam(c->qp, param, &value);
  bool grants = false;
  const femu_json_val_t *acl =
      resource != NULL && resource->kind == FEMU_JSON_OBJECT ? femu_json_object_get(resource, femu_slice_from_cstr("acl"))
                                                             : NULL;
  bool array = acl != NULL && acl->kind == FEMU_JSON_ARRAY;
  if (array) {
    for (size_t i = 0U; i < acl->u.array_val.count; i++) {
      const femu_json_val_t *entry = &acl->u.array_val.items[i];
      if (entry->kind != FEMU_JSON_OBJECT) continue;
      const femu_json_val_t *entity = femu_json_object_get(entry, femu_slice_from_cstr("entity"));
      const femu_json_val_t *role = femu_json_object_get(entry, femu_slice_from_cstr("role"));
      if (entity != NULL && entity->kind == FEMU_JSON_STRING && se_is(entity->u.str_val, "allUsers") && role != NULL &&
          role->kind == FEMU_JSON_STRING && se_is(role->u.str_val, "READER")) {
        grants = true;
      }
    }
  }
  m->public_read = femu_storage_acl_public(m->public_read, supplied, supplied && se_is(value, "publicRead"), absent_private, array, grants);
}

/* `valid_acl_entity`: `allUsers`, `allAuthenticatedUsers`, `user-`, `group-` or `domain-` and a name, or
 * `project-{owners|editors|viewers}-` and a project. */
static bool se_valid_acl_entity(femu_slice_t e) {
  if (se_is(e, "allUsers") || se_is(e, "allAuthenticatedUsers")) return true;
  static const char *const k_prefixes[] = {"project-owners-", "project-editors-", "project-viewers-", "user-",
                                           "group-", "domain-"};
  for (size_t i = 0U; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); i++) {
    size_t n = strlen(k_prefixes[i]);
    if (e.len > n && femu_svc_prefix(e.ptr, e.len, (const uint8_t *)k_prefixes[i], n)) return true;
  }
  return false;
}

/* Whether the bucket enforces uniform bucket-level access (its `iamConfiguration`). */
static bool se_uniform_access(se_ctx_t *c, femu_slice_t bucket) {
  femu_st_bucket_conf_t conf;
  return se_bucket_conf(c, bucket, &conf) && conf.uniform_access > 0;
}

/* An ACL insert counts as an object metadata update. The Rust emulator profile echoes the submitted values. */
static bool se_gcs_acl(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const femu_slice_t *remove) {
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
  if (remove == NULL && (!se_parse_body_json(c, c->req->body, &doc) || doc->kind != FEMU_JSON_OBJECT)) doc = &k_empty;
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  if (remove != NULL) {
    if (femu_storage_acl_mutation(true, se_is(*remove, "allUsers"), m.public_read, false, &m.public_read) &&
        !se_put(c, &m, SE_EV_NONE, NULL)) return true;
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const femu_json_val_t *entity = femu_json_object_get(doc, femu_slice_from_cstr("entity"));
  const femu_json_val_t *role = femu_json_object_get(doc, femu_slice_from_cstr("role"));
  bool text_entity = entity != NULL && entity->kind == FEMU_JSON_STRING;
  bool text_role = role != NULL && role->kind == FEMU_JSON_STRING;
  femu_slice_t e = text_entity ? entity->u.str_val : femu_slice_from_cstr("allUsers");
  bool everyone = se_is(e, "allUsers");
  uint32_t verdict = femu_storage_acl_verdict(c->strict, text_entity, text_role,
                                              c->strict && text_entity && text_role && se_valid_acl_entity(e),
                                              text_role && se_is(role->u.str_val, "OWNER"),
                                              text_role && se_is(role->u.str_val, "READER"), everyone);
  if (verdict == 1U) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
  if (verdict == 2U) return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid argument"), "invalid");
  (void)femu_storage_acl_mutation(false, everyone, m.public_read, verdict == 3U, &m.public_read);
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, m.name.len, 4U, SIZE_MAX));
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

/* --- Declared checksums of an upload (strict; reference `declared_hashes`, `verify_hashes`) --- */

/* Rust's lenient `base64_decode`: both alphabets, stopping at the first `=`; `false` for any other byte. */
static bool se_b64_lenient(se_ctx_t *c, femu_slice_t text, femu_slice_t *out) {
  uint8_t *buf = (uint8_t *)femu_arena_alloc(c->arena, text.len + 1U);
  if (buf == NULL) return false;
  size_t end = femu_storage_loose_end(text.ptr, text.len);
  if (end < text.len && text.ptr[end] != '=') return false;
  *out = femu_slice_from_bytes(buf, femu_storage_loose_decode(text.ptr, end, buf));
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
      p = femu_svc_find(h.ptr, st, h.len, ',');
      femu_slice_t item = trim_ascii_ws(femu_slice_from_bytes(h.ptr + st, p - st));
      p++;
      size_t eq = femu_svc_find(item.ptr, 0U, item.len, '=');
      if (eq == item.len) continue;
      femu_slice_t key = trim_ascii_ws(femu_slice_from_bytes(item.ptr, eq));
      femu_slice_t value = trim_ascii_ws(femu_slice_from_bytes(item.ptr + eq + 1U, item.len - eq - 1U));
      uint32_t digest = femu_storage_hash_name(key.ptr, key.len);
      if (digest == 1U) {
        md5 = value;
        has_md5 = true;
      } else if (digest == 2U) {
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
  femu_md5_digest(bytes.ptr, bytes.len, md5);
  femu_storage_be32_put(femu_crc32c(bytes), crc);
}

/* The MD5 and big-endian CRC32C of the bytes a session holds (reference `upload_running_hashes`, `PendingUpload`'s
 * digests). The session keeps the MD5 state of the whole blocks and the CRC32C it has already folded, so each byte
 * is hashed once however many chunks and status queries there are; the result equals `se_digests` of the bytes.
 * A session's bytes only grow while it lives, and a reused slot starts zeroed, so the folded lengths never exceed
 * `received`. */
static void se_session_digests(femu_storage_upload_t *u, uint8_t md5[16], uint8_t crc[4]) {
  if (u->spill == NULL) {
    if (u->run_md5_len == 0U) st_md5_init(u->run_md5);
    size_t blocks, tail;
    size_t end = femu_storage_digest_progress(u->run_md5_len, u->received, &blocks, &tail);
    if (blocks > 0U) femu_md5_blocks(u->run_md5, u->buf + u->run_md5_len, blocks);
    u->run_md5_len = end;
    femu_md5_finish(u->run_md5, u->buf, end, tail, (uint64_t)u->received, md5);
    if (u->received > u->run_crc_len) {
      u->run_crc32c = femu_crc32c_update(u->run_crc32c, u->buf + u->run_crc_len, u->received - u->run_crc_len);
      u->run_crc_len = u->received;
    }
  } else {
    femu_md5_finish(u->run_md5, u->run_md5_tail, 0U, u->received % 64U, (uint64_t)u->received, md5);
  }
  femu_storage_be32_put(u->run_crc32c, crc);
}

/* The declared checksums (see `se_declared_hashes`) held against `bytes` (reference `verify_hashes`). `false` after
 * the 400 production answers. */
static bool se_hashes_verified(se_ctx_t *c, const femu_json_val_t *meta, femu_slice_t bytes) {
  if (!c->strict) return true;
  se_hashes_t d;
  if (!se_session_declared(c, meta, true, &d)) return false;
  /* The commit computes both resource hashes even when the client supplied neither. */
  if (!d.has_md5 && !d.has_crc) return true;
  femu_slice_t md5_raw = femu_slice_from_bytes(d.md5, 16U), crc_raw = femu_slice_from_bytes(d.crc, 4U);
  uint8_t digest[16], sum_be[4];
  se_digests(bytes, digest, sum_be);
  femu_slice_t declared, calculated;
  uint32_t fault = femu_storage_checksum_fault(d.has_md5, d.md5, digest, d.has_crc, d.crc, sum_be);
  if (fault == 1U) {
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
  if (fault == 2U) {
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
    size_t count = custom->u.object_val.count;
    size_t *slots = NULL;
    size_t mask = 0U;
    uint64_t base = 0U;
    if (count > 16U) {
      size_t nslots = 1U;
      while (nslots < count || (nslots / 2U) < count) {
        if (nslots > (SIZE_MAX / sizeof(size_t)) / 2U) {
          *oom = true;
          return femu_slice_from_cstr("");
        }
        nslots *= 2U;
      }
      slots = (size_t *)femu_arena_alloc(c->arena, nslots * sizeof(size_t));
      if (slots == NULL) {
        *oom = true;
        return femu_slice_from_cstr("");
      }
      memset(slots, 0, nslots * sizeof(size_t));
      uint8_t seed[8];
      if (femu_crypto_random_bytes(seed, sizeof(seed))) {
        for (size_t s = 0U; s < sizeof(seed); s++) base = (base << 8) | seed[s];
      }
      base = vs_hash_base(base);
      mask = nslots - 1U;
    }
    for (size_t i = count; i-- > 0U;) {
      const femu_json_member_t *mem = &custom->u.object_val.members[i];
      if (slots != NULL) {
        size_t at = (size_t)(mem->key.len == 0U ? 0U : femu_storage_name_hash(base, mem->key.ptr, mem->key.len)) & mask;
        while (slots[at] != 0U && !femu_slice_eq(custom->u.object_val.members[slots[at] - 1U].key, mem->key)) {
          at = (at + 1U) & mask;
        }
        if (slots[at] != 0U) continue;
        slots[at] = i + 1U;
      } else {
        bool later = false;
        for (size_t j = i + 1U; j < count && !later; j++) {
          later = femu_slice_eq(custom->u.object_val.members[j].key, mem->key);
        }
        if (later) continue;
      }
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
      int order = first != NULL && (bad_key || bad_value) ? femu_slice_cmp(mem->key, first->key) : 0;
      if (femu_storage_bad_custom_key(bad_key, bad_value, first != NULL, order)) {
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
    uint32_t source = femu_storage_header_source(i, v != NULL, v != NULL ? v->kind : 0U);
    femu_slice_t text = source == 1U ? v->u.str_val : source == 2U ? fallback : femu_slice_from_cstr("");
    if (femu_utf8_has_control_char(text)) return key;
  }
  return femu_slice_from_cstr("");
}

/* Both dialects check JSON metadata before issuing a resumable URL. */
static bool se_session_metadata_ok(se_ctx_t *c, const femu_json_val_t *doc, bool gcs, femu_slice_t fallback) {
  bool oom = false;
  femu_slice_t field = se_metadata_control_field(c, doc, fallback, &oom);
  uint32_t fault = femu_storage_metadata_failure(oom, field.len);
  if (fault == 1U) return se_oom(c) && false;
  if (fault == 0U) return true;
  femu_slice_t message = se_fmt(c, "%.*s contains a control character", (int)field.len, (const char *)field.ptr);
  if (message.len == 0U) (void)se_oom(c);
  else (void)se_dialect_err(c, gcs, message);
  return false;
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
    femu_storage_checkpoint_bytes(u->expected_md5, h->md5, 16U);
  }
  if (h->has_crc) {
    u->has_expected_crc32c = true;
    femu_storage_checkpoint_bytes(u->expected_crc32c, h->crc, 4U);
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
  uint32_t fault = femu_storage_checksum_fault(u->has_expected_md5, u->expected_md5, md5, u->has_expected_crc32c,
                                               u->expected_crc32c, crc);
  if (fault == 1U) {
    kind = "md5";
    want = femu_slice_from_bytes(u->expected_md5, 16U);
    got = femu_slice_from_bytes(md5, 16U);
  } else if (fault == 2U) {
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

static bool se_save_gcs_metadata(se_ctx_t *c, se_obj_meta_t *m, const femu_json_val_t *doc, bool patch, se_pre_outcome_t outcome) {
  bool archived = m->time_deleted.len > 0U;
  const char *refusal = se_apply_patch(c, m, doc, patch ? SE_PATCH_GCS : SE_PATCH_REPLACE);
  size_t size = refusal == NULL && outcome == SE_PRE_OK && patch ? se_metadata_budget_size(m) : 0U;
  uint32_t action = femu_storage_patch_outcome(refusal != NULL, outcome, patch, size);
  if (action == 1U) return se_gcs_err(c, 400U, femu_slice_from_cstr(refusal), "invalid");
  if (action == 2U) return se_pre_refuse(c, outcome, false);
  if (action == 3U) return se_gcs_err(c, 400U, femu_slice_from_cstr("custom metadata too large"), "invalid");
  bool acl;
  m->metageneration = femu_storage_patch_next(m->metageneration, c->strict, archived, &acl);
  m->updated = se_now_rfc3339(c);
  if (acl) se_acl_request(c, m, "predefinedAcl", false, doc);
  if (m->time_deleted.len > 0U) {
    femu_slice_t key, stored;
    if (!femu_st_version_key(m->bucket, m->name, m->generation, c->arena, &key) ||
        !se_serialize_stored(m, c->arena, &stored) ||
        se_put_value(&c->svc->storage_store, key, stored, m->blob) != FEMU_STORE_OK) {
      (void)se_oom(c);
      return true;
    }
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
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  uint32_t operation = femu_storage_object_method(verb, c->strict, verb == 1U && femu_storage_unreadable_name(name.ptr, name.len));
  bool get = operation == 1U, del = operation == 2U, patch = operation == 3U;
  if (operation == 0U) return se_gcs_no_such_object(c, bucket, name, media);
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  const femu_json_val_t *doc = NULL;
  if (!get && !del && !se_gcs_object_document(c, patch, &doc)) return true;
  if (get) {
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    /* A generation by number may be a noncurrent one of a versioned bucket (reference `gcs_object` GET). */
    if (has_gen && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
    uint32_t reply = femu_storage_object_reply(found, get, media, c->strict);
    if (reply == 1U || reply == 2U) return se_gcs_no_such_object(c, bucket, name, reply == 2U);
    if (!se_preconditions(c, "if", &pre)) return true;
    se_pre_outcome_t outcome = se_pre_check(&pre, &m);
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, media);
    return reply == 5U ? se_send_media_as(c, &m, SE_MEDIA_GCS) : se_reply_gcs_object(c, &m);
  }
  if (!se_preconditions(c, "if", &pre)) return true;
  if (!se_generation_param(c, &has_gen, &gen)) return true;
  /* A generation names one version, live or noncurrent (`patch_target`, the DELETE selector); an unknown one is not
   * found. */
  if (has_gen && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  se_pre_outcome_t outcome = se_pre_check(&pre, &m);
  if (del) {
    if (outcome != SE_PRE_OK) return se_pre_refuse(c, outcome, false);
    if (!se_remove(c, &m, m.time_deleted.len != 0U, has_gen, true)) return true;
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  return se_save_gcs_metadata(c, &m, doc, patch, outcome);
}

/* An upload's guards against the live object it would replace; `false` after writing the refusal. */
static bool se_upload_guard(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const se_pre_t *pre) {
  se_obj_meta_t live;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &live, &found)) {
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
  uint32_t operation = femu_storage_object_method(femu_storage_method_code(method.ptr, method.len), c->strict, false);
  bool get = operation == 1U;
  if (get || operation == 2U) {
    bool has_gen = false;
    if (!se_generation_param(c, &has_gen, &gen)) return true;
    bool loaded = se_load(c, has_gen, gen, bucket, name, &m, &found);
    if (!loaded) return se_oom(c);
    uint32_t reply = femu_storage_object_reply(found, get, media, c->strict);
    if (reply == 1U || reply == 2U) return se_gcs_no_such_object(c, bucket, name, reply == 2U);
    if (reply == 3U) return se_reply_gcs_object(c, &m);
    if (reply == 4U) return se_send_media_as(c, &m, SE_MEDIA_EMULATOR);
    if (!se_remove(c, &m, m.time_deleted.len != 0U, has_gen, true)) return true;
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  const femu_json_val_t *doc = NULL;
  bool patch = operation == 3U;
  if (!se_gcs_object_document(c, patch, &doc)) return true;
  bool selected = false;
  if (!se_generation_param(c, &selected, &gen)) return true;
  if (selected && !se_load(c, true, gen, bucket, name, &m, &found)) return se_oom(c);
  if ((!selected || femu_storage_retry_live(c->strict, selected, found)) &&
      !se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, false);
  return se_save_gcs_metadata(c, &m, doc, patch, SE_PRE_OK);
}

/* A copy into a bucket of another project crosses a tenancy boundary only with the owner credential, in both
 * profiles (reference `dispatch` 4168-4179: `json_api_authenticated`). A repeated `Authorization` reads as none. */
static bool se_copy_crosses_projects_refused(se_ctx_t *c, femu_slice_t src_bucket, femu_slice_t dst_bucket) {
  bool same = femu_slice_eq(se_owner_project(c, &src_bucket), se_owner_project(c, &dst_bucket));
  size_t auth_count = 0U;
  if (!same) {
    for (size_t i = 0U; i < c->req->header_count; i++) {
      if (ascii_ieq_cstr(c->req->headers[i].name, "authorization")) auth_count++;
    }
  }
  femu_slice_t presented = femu_slice_from_cstr("");
  bool owner = auth_count == 1U && se_hdr(c, "authorization", &presented) && se_is(presented, "Bearer owner");
  if (femu_storage_copy_access(same, auth_count, owner)) return false;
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
  if (femu_storage_plus_decimal(value->ptr, 0U, value->len, UINT64_MAX, generation)) return true;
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
  if (femu_storage_copy_empty(c->strict, rewrite, c->req->body.len) && se_fwd(c, "content-type", &ct) && se_is_recorded_text_plain(ct)) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Parse Error"), "parseError");
  }
  /* Under strict the source's `ifSource*` guards and the destination's `if*` guards are read before the source
   * (reference `gcs_copy`: `precondition_named(.., "ifSource")`, `precondition`); the official emulator reads none. */
  se_pre_t source_pre, dst_pre;
  if (!se_preconditions(c, "ifSource", &source_pre) || !se_preconditions(c, "if", &dst_pre)) return true;
  if (!se_copy_source_generation(c, &has_source_gen, &source_gen)) return true;
  /* The source may be a noncurrent generation: restoring an old generation is a copy of it over the live name. */
  if (!se_load(c, has_source_gen, source_gen, src_bucket, src_name, &src, &found)) {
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
  bool parsed = se_parse_body_json(c, c->req->body, &doc);
  femu_serde_diag_t diagnostic;
  bool valid = !parsed && !c->arena->allocation_failed && femu_serde_json_validate(c->req->body, &diagnostic);
  uint32_t metadata = femu_storage_copy_metadata(parsed, c->arena->allocation_failed, valid);
  if (metadata == 1U) return se_oom(c);
  if (metadata == 2U) return se_gcs_parse_error(c, false);
  if (metadata == 3U) doc = NULL;
  dst = src;
  dst.bucket = dst_bucket;
  dst.name = dst_name;
  const femu_json_val_t *custom = femu_json_object_get(doc, femu_slice_from_cstr("metadata"));
  uint32_t custom_kind = custom != NULL ? custom->kind : FEMU_JSON_NULL;
  if (femu_storage_copy_reset(custom_kind, custom_kind == FEMU_JSON_OBJECT ? custom->u.object_val.count : 0U)) {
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
  size_t prefix;
  uint32_t reply = femu_storage_copy_reply(c->strict, rewrite, json.len, INT_MAX, &prefix);
  if (reply == 0U) return se_oom(c);
  if (reply == 2U || reply == 4U) {
    json = se_fmt(c, "%.*s,\"owner\":{\"entity\":\"user-fireemu\"}}", (int)prefix, (const char *)json.ptr);
    if (json.len == 0U) return se_oom(c);
  }
  if (reply == 1U || reply == 2U) return se_reply_json(c, 200U, json);
  if (json.len > INT_MAX) return se_oom(c);
  femu_slice_t out = se_fmt(c,
                            "{\"kind\":\"storage#rewriteResponse\",\"totalBytesRewritten\":\"%" PRIu64
                            "\",\"objectSize\":\"%" PRIu64 "\",\"done\":true,\"resource\":%.*s}",
                            dst.size, dst.size, (int)json.len, (const char *)json.ptr);
  if (out.len == 0U) return se_oom(c);
  return se_reply_json(c, 200U, out);
}

/* The list stub and the detailed JSON API response have a common member order. A list entry reads its
 * configuration from the store. A single-bucket response uses the configuration already loaded by the request. */
static bool se_put_bucket_resource(se_ctx_t *c, femu_sbuf_t *b, femu_slice_t bucket, const femu_st_bucket_conf_t *conf,
                                   bool detailed) {
  femu_st_bucket_conf_t local;
  if (conf == NULL) {
    if (!se_bucket_conf(c, bucket, &local)) return false;
    conf = &local;
  }
  bool uniform;
  uint64_t revision;
  uint32_t version = femu_storage_bucket_config(detailed, conf->versioning, conf->uniform_access, conf->metageneration,
                                               &uniform, &revision);
  uint32_t labels = femu_storage_bucket_labels(detailed, conf->label_count, conf->label_cap, conf->label_keys != NULL,
                                              conf->label_values != NULL);
  if (labels == 2U) return false;
  char now_ms[40], etag[24], num[32];
  femu_slice_t now = se_now_rfc3339(c);
  se_time_ms(now, now_ms);
  if (detailed) (void)femu_st_bucket_etag(revision, etag, sizeof(etag));
  (void)femu_sbuf_puts(b, "{\"kind\":\"storage#bucket\",\"name\":");
  (void)femu_sbuf_put_json_str(b, bucket);
  se_put_field(b, "id", bucket);
  se_put_field(b, "selfLink", se_fmt(c, "http://%.*s/v1/b/%.*s", (int)c->host.len, (const char *)c->host.ptr,
                                      (int)bucket.len, (const char *)bucket.ptr));
  se_put_field(b, "timeCreated", femu_slice_from_cstr(now_ms));
  se_put_field(b, "updated", femu_slice_from_cstr(now_ms));
  se_put_field(b, "projectNumber", femu_slice_from_cstr("000000000000"));
  if (detailed) {
    (void)snprintf(num, sizeof(num), "%" PRIu64, revision);
    se_put_field(b, "metageneration", femu_slice_from_cstr(num));
  } else {
    se_put_field(b, "metageneration", femu_slice_from_cstr("1"));
  }
  se_put_field(b, "location", femu_slice_from_cstr("US"));
  se_put_field(b, "storageClass", femu_slice_from_cstr("STANDARD"));
  se_put_field(b, "etag", femu_slice_from_cstr(detailed ? etag : "===="));
  se_put_field(b, "locationType", femu_slice_from_cstr("multi-region"));
  if (version > 0U) {
    (void)femu_sbuf_puts(b, version == 2U ? ",\"versioning\":{\"enabled\":true}" : ",\"versioning\":{\"enabled\":false}");
  }
  if (!detailed) {
    (void)femu_sbuf_put_byte(b, '}');
    return true;
  }
  const char *ubla = uniform ? "true" : "false";
  (void)femu_sbuf_puts(b, ",\"iamConfiguration\":{\"uniformBucketLevelAccess\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  (void)femu_sbuf_puts(b, "},\"bucketPolicyOnly\":{\"enabled\":");
  (void)femu_sbuf_puts(b, ubla);
  (void)femu_sbuf_puts(b, "},\"publicAccessPrevention\":\"inherited\"}");
  uint64_t generation = femu_storage_bucket_generation(c->now.hi, c->now.lo);
  (void)snprintf(num, sizeof(num), "%" PRIu64, generation);
  se_put_field(b, "generation", femu_slice_from_cstr(num));
  (void)femu_sbuf_puts(b, ",\"softDeletePolicy\":{\"retentionDurationSeconds\":\"604800\",\"effectiveTime\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_cstr(now_ms));
  (void)femu_sbuf_puts(b, "},\"satisfiesPZI\":true");
  if (labels == 1U) {
    (void)femu_sbuf_puts(b, ",\"labels\":{");
    for (size_t i = 0U; i < conf->label_count; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(b, ',');
      (void)femu_sbuf_put_json_str(b, conf->label_keys[i]);
      (void)femu_sbuf_put_byte(b, ':');
      (void)femu_sbuf_put_json_str(b, conf->label_values[i]);
    }
    (void)femu_sbuf_put_byte(b, '}');
  }
  (void)femu_sbuf_put_byte(b, '}');
  return now.ptr != NULL;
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
    size_t cap = femu_storage_listing_growth(scan->cap, 16U, SIZE_MAX / sizeof(*scan->names));
    if (cap == 0U) {
      scan->failed = true;
      return false;
    }
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(scan->arena, cap * sizeof(*scan->names));
    if (names == NULL) {
      scan->failed = true;
      return false;
    }
    if (scan->names != NULL) memcpy(names, scan->names, scan->count * sizeof(*names));
    scan->names = names;
    scan->cap = cap;
  }
  /* These are slices of the store's keys, which remain live throughout this read-only request. */
  scan->names[scan->count++] = bucket;
  return true;
}

static bool se_bucket_object_cb(femu_slice_t key, femu_slice_t val, void *raw) {
  (void)val;
  if (key.len < 5U || !femu_svc_prefix(key.ptr, key.len, (const uint8_t *)"obj/", 4U)) return true;
  size_t end = femu_svc_find(key.ptr, 4U, key.len, '/');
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
  if (!se_put_bucket_resource(c, &b, def, NULL, false)) return se_oom(c);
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
    if (!se_put_bucket_resource(c, &b, name, NULL, false)) return se_oom(c);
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
          if (femu_storage_declared_next(last.ptr != NULL, last.ptr != NULL ? femu_slice_cmp(name, last) : 0,
                                          next.ptr != NULL, next.ptr != NULL ? femu_slice_cmp(name, next) : 0)) next = name;
        }
      }
      if (next.ptr == NULL) break;
      last = next;
      if (femu_slice_eq(next, def) ||
          (scan.names != NULL && bsearch(&next, scan.names, scan.count, sizeof(*scan.names), se_cmp_bucket_names) != NULL)) {
        continue;
      }
      (void)femu_sbuf_put_byte(&b, ',');
      if (!se_put_bucket_resource(c, &b, next, NULL, false)) return se_oom(c);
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
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(c->strict ? 768U : 512U, bucket.len, 2U, SIZE_MAX));
  if (!se_put_bucket_resource(c, &b, bucket, conf, c->strict)) {
    femu_sbuf_free(&b);
    return false;
  }
  return femu_sbuf_finish_arena(&b, out);
}

/* `parse_label_changes`: string values set a label and, in a patch, `null` removes one. `false` for any other
 * shape (the caller answers 400). */
static bool se_label_changes(se_ctx_t *c, const femu_json_val_t *v, bool patch, femu_st_bucket_conf_t *conf) {
  if (v->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    if (!femu_storage_label_kind_ok((uint32_t)v->u.object_val.members[i].value->kind, patch)) return false;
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
  if (r == NULL) return false;
  femu_slice_t text = r->kind == FEMU_JSON_STRING ? r->u.str_val : femu_slice_from_cstr("");
  return femu_storage_zero_retention((uint32_t)r->kind, r->kind == FEMU_JSON_INT64 ? r->u.int64_val : 1, text.ptr, text.len);
}

/* `GET`, `PATCH` and `DELETE /storage/v1/b/{bucket}` and `POST /storage/v1/b` (a creation, `create` true). `PATCH`
 * accepts `versioning.enabled`, `labels` and `iamConfiguration.uniformBucketLevelAccess.enabled`; any other field is
 * refused rather than ignored, so a caller never believes it configured something this store does not model.
 * `fields` narrows the answer. */
static bool se_gcs_bucket(se_ctx_t *c, femu_slice_t bucket, bool create) {
  if (create) {
    const femu_json_val_t *doc = NULL;
    if (c->req->body.len == 0U || !se_parse_metadata_json(c, c->req->body, false, &doc)) return se_gcs_parse_error(c, true);
    const femu_json_val_t *name =
        doc->kind == FEMU_JSON_OBJECT ? femu_json_object_get(doc, femu_slice_from_cstr("name")) : NULL;
    if (name == NULL || name->kind != FEMU_JSON_STRING) return se_gcs_err(c, 400U, femu_slice_from_cstr("Required"), "required");
    bucket = name->u.str_val;
  }
  femu_slice_t method = c->req->method;
  bool patch = se_is(method, "PATCH");
  if (!se_names_ok(c, bucket, NULL)) return true;
  uint32_t operation = femu_storage_bucket_operation(create, create || se_bucket_exists(c, bucket), se_is(method, "DELETE"), patch);
  if (operation == 0U) {
    return se_gcs_err(c, 404U, femu_slice_from_cstr("The specified bucket does not exist."), "notFound");
  }
  if (operation == 1U) {
    /* Removing a configuration never hides a default or a declared bucket. */
    if (se_bucket_has_objects(c, bucket)) {
      return se_gcs_err(c, 409U, femu_slice_from_cstr("The bucket you tried to delete is not empty."), "conflict");
    }
    femu_slice_t key;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key)) return se_oom(c);
    (void)femu_btree_remove(&c->svc->storage_store, key, NULL);
    se_hdr_out(c, "content-length", femu_slice_from_cstr("0"));
    return se_reply(c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  femu_st_bucket_conf_t conf;
  if (!se_bucket_conf(c, bucket, &conf)) return se_oom(c);
  if (operation == 2U) {
    const femu_json_val_t *doc = NULL;
    if (!se_parse_body_json(c, c->req->body, &doc)) return se_gcs_parse_error(c, true);
    if (doc->kind != FEMU_JSON_OBJECT) {
      return se_gcs_err(c, 400U, femu_slice_from_cstr("Invalid JSON payload"), "invalid");
    }
    int versioning = -1, uniform = create ? 0 : -1;
    for (size_t i = 0U; i < doc->u.object_val.count; i++) {
      femu_slice_t key = doc->u.object_val.members[i].key;
      const femu_json_val_t *value = doc->u.object_val.members[i].value;
      bool location = create && se_is(key, "location") && value->kind == FEMU_JSON_STRING && se_is(value->u.str_val, "US-CENTRAL1");
      bool zero_retention = create && se_is(key, "softDeletePolicy") && se_zero_soft_delete(value);
      uint32_t field = femu_storage_bucket_field(c->strict, create, se_is(key, "labels"), se_is(key, "iamConfiguration"),
                                                location, zero_retention, se_is(key, "name"), se_is(key, "versioning"));
      if (field == 1U) {
        if (!se_label_changes(c, value, patch, &conf)) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("labels must be an object of strings"), "invalid");
        }
        continue;
      }
      if (field == 2U) {
        const femu_json_val_t *u = value->kind == FEMU_JSON_OBJECT
                                       ? femu_json_object_get(value, femu_slice_from_cstr("uniformBucketLevelAccess"))
                                       : NULL;
        const femu_json_val_t *e = u != NULL && u->kind == FEMU_JSON_OBJECT
                                       ? femu_json_object_get(u, femu_slice_from_cstr("enabled"))
                                       : NULL;
        bool boolean = e != NULL && e->kind == FEMU_JSON_BOOL;
        uniform = femu_storage_bucket_enabled(false, boolean, boolean && e->u.bool_val, 0U);
        if (uniform < 0) {
          return se_gcs_err(c, 400U, femu_slice_from_cstr("uniformBucketLevelAccess must have a boolean enabled"),
                            "invalid");
        }
        continue;
      }
      if (field == 3U) continue;
      if (field == 0U) {
        return se_gcs_err(c, 400U, se_fmt(c, "unsupported bucket field: %.*s", (int)key.len, (const char *)key.ptr),
                          "invalid");
      }
      const femu_json_val_t *enabled =
          value->kind == FEMU_JSON_OBJECT ? femu_json_object_get(value, femu_slice_from_cstr("enabled")) : NULL;
      bool boolean = enabled != NULL && enabled->kind == FEMU_JSON_BOOL;
      versioning = femu_storage_bucket_enabled(true, boolean, boolean && enabled->u.bool_val,
                                              boolean ? value->u.object_val.count : 0U);
      if (versioning < 0) {
        return se_gcs_err(c, 400U, femu_slice_from_cstr("versioning must be an object with a boolean enabled"),
                          "invalid");
      }
    }
    conf.metageneration = femu_storage_bucket_patch(c->strict, patch, conf.metageneration, conf.versioning, conf.uniform_access,
                                                  versioning, uniform, &conf.versioning, &conf.uniform_access);
    femu_slice_t key, stored;
    if (!femu_st_bucket_conf_key(bucket, c->arena, &key) || !femu_st_bucket_conf_write(&conf, c->arena, &stored) ||
        femu_btree_upsert(&c->svc->storage_store, key, stored, NULL) != FEMU_STORE_OK) return se_oom(c);
  }
  femu_slice_t json, fields;
  if (!se_bucket_resource_json(c, bucket, &conf, &json)) return se_oom(c);
  if (femu_svc_get_qparam(c->qp, "fields", &fields) && !femu_st_fields_project(json, fields, c->arena, &json)) return se_oom(c);
  return se_reply_json(c, 200U, json);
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
      uint8_t hex[32];
      femu_svc_hex(md5, 16U, hex);
      se_hdr_out(c, "x-range-md5", se_fmt(c, "%.*s", 32, (const char *)hex));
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
  bool open_ended = has_range && femu_storage_open_range(range.ptr, range.len, &start, &has_total, &total);
  femu_slice_t trimmed = trim_ascii_ws(range);
  bool ranged = has_range && !open_ended;
  uint32_t form = 0U;
  if (ranged && femu_svc_prefix(trimmed.ptr, trimmed.len, (const uint8_t *)"bytes ", 6U)) {
    form = femu_storage_content_range(range.ptr, range.len, &start, &end, &has_total, &total);
  }
  probe = form == 1U;
  star_zero = form == 2U;
  if (femu_storage_bad_range(ranged, form, start, end)) {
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
  bool status_check = has_range && (probe || star_zero);
  uint32_t phase = femu_storage_json_phase(u->state, status_check, own_bucket);
  if (phase == 499U) return se_session_cancelled(c, u);
  if (phase == 400U || phase == 404U) return se_plain_status(c, (uint16_t)phase);
  if (phase == 200U) {
    se_obj_meta_t stored;
    bool found = false;
    if (!se_load(c, u->final_generation != 0ULL, u->final_generation, bucket,
                 femu_slice_from_bytes((const uint8_t *)u->obj_name, u->obj_name_len), &stored, &found)) {
      return se_oom(c);
    }
    return found ? se_reply_gcs_object(c, &stored) : se_plain_status(c, 404U);
  }
  if (phase == 308U) return se_gcs_incomplete(c, u);
  uint64_t width;
  uint32_t span = femu_storage_chunk_span(ranged, start, end, c->req->body.len, has_total, total, &width);
  if (span == 1U) {
    return se_gcs_err(c, 400U, se_fmt(c, "Content-Range spans %" PRIu64 " bytes but the body has %zu",
                                    width, c->req->body.len), "invalid");
  }
  if (span == 2U) {
    return se_gcs_err(c, 400U, femu_slice_from_cstr("Content-Range exceeds the declared total"), "invalid");
  }
  if (!has_range) {
    has_total = true;
    total = (uint64_t)c->req->body.len;
  }
  if (start > (uint64_t)u->received) {
    return se_gcs_err(c, 400U, se_fmt(c, "upload offset mismatch, expected %zu", u->received), "invalid");
  }
  femu_slice_t size_mismatch = femu_slice_from_cstr("upload size mismatch");
  if (has_total) {
    uint32_t refusal = femu_storage_declared_size(total, femu_storage_object_limit(&c->svc->profile),
                                                   u->has_declared_total, u->declared_total);
    if (refusal == 413U) {
      return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
    }
    if (refusal == 400U) {
      return se_gcs_err(c, 400U, size_mismatch, "invalid");
    }
    u->has_declared_total = true;
    u->declared_total = total;
  }
  bool finalize = femu_storage_end_upload(has_range, open_ended, has_total, end, total);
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
  if (*c->status == 200U) {
    u->final_generation = m.generation;
    se_close_session(c, u, FEMU_ST_UPLOAD_FINAL);
  }
  se_session_rollback(c, u, &mark);
  return true;
}

static bool se_gcs_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t method = c->req->method, id = femu_slice_from_cstr("");
  bool supplied_id = femu_svc_get_qparam(c->qp, "upload_id", &id);
  uint32_t route = femu_storage_upload_route(supplied_id, id.len, se_is(method, "DELETE"), se_is(method, "PUT"));
  if (route == 400U) return se_plain_status(c, 400U);
  if (route == 1U) {
    femu_storage_upload_t *u = se_find_session(c, true, id, bucket);
    if (u == NULL) return se_plain_status(c, 404U);
    if (!se_ac_may_continue(c, u)) return true;
    /* A session that finished is not cancelled (reference `cancel_upload`: `UploadFinalized`); a cancelled one
     * answers the 499 again. */
    uint32_t cancel = femu_storage_cancel_step(u->state);
    if (cancel == 0U) return se_gcs_err(c, 400U, femu_slice_from_cstr("upload already finalized"), "invalid");
    if (cancel == 1U) se_close_session(c, u, FEMU_ST_UPLOAD_CANCELLED);
    return se_session_cancelled(c, u);
  }
  if (route == 2U) return se_gcs_resumable_put(c, bucket, id);
  femu_slice_t upload_type = femu_slice_from_cstr(""), name = femu_slice_from_cstr("");
  (void)femu_svc_get_qparam(c->qp, "uploadType", &upload_type);
  bool has_name = femu_svc_get_qparam(c->qp, "name", &name) && name.len > 0U;
  femu_slice_t content_type = femu_slice_from_cstr("");
  se_obj_meta_t m;
  femu_slice_t bytes = c->req->body;
  bool from_data_part = false;
  const femu_json_val_t *doc = NULL;
  bool resumable = se_is(upload_type, "resumable");
  if (resumable) {
    if (!se_parse_metadata_json(c, c->req->body, false, &doc))
      return c->strict ? se_gcs_parse_error(c, false) : se_gcs_err(c, 400U, se_metadata_diagnostic(c), "invalid");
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
  if (!femu_storage_content_type_fits(from_data_part, content_type.len) || !femu_storage_header_safe(content_type.ptr, content_type.len)) {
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
    if (c->strict && se_hdr(c, "origin", &starter_origin) && femu_storage_header_safe(starter_origin.ptr, starter_origin.len)) {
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
  bool forwarded = lower.len > 12U && femu_svc_prefix(lower.ptr, lower.len, (const uint8_t *)"x-goog-meta-", 12U);
  for (size_t i = 0U; i < sizeof(k_se_forwarded) / sizeof(k_se_forwarded[0]) && !forwarded; i++) {
    forwarded = se_is(lower, k_se_forwarded[i]);
  }
  if (!forwarded) return false;
  size_t seen = 0U;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; i < c->req->header_count; i++) {
    femu_slice_t name = c->req->headers[i].name;
    if (!femu_storage_forward_name(name.ptr, name.len, lower.ptr, lower.len)) continue;
    if (seen++ != 0U) break;
    value = c->req->headers[i].value;
  }
  bool kept_raw = se_is(lower, "authorization") || se_is(lower, "origin") || se_is(lower, "sec-fetch-site") ||
                  se_is(lower, "sec-fetch-dest") || se_is(lower, "referer") || se_is(lower, "cookie");
  bool text = seen == 1U && !kept_raw && femu_storage_header_text(value.ptr, value.len, true);
  uint32_t form = femu_storage_forward_value(seen, kept_raw, text);
  if (form == 0U) return false;
  *out = form == 1U ? femu_slice_from_cstr("") : value;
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(2U, s.len, 1U, SIZE_MAX));
  (void)femu_sbuf_put_byte(&b, '"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    char esc[12];
    uint32_t class = femu_storage_debug_class(ch);
    if (class == 0U && femu_storage_debug_c1(s.ptr, s.len, i)) {
      class = 6U;
      ch = s.ptr[++i];
    }
    if (class == 6U) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else {
      /* The character itself, or a backslash and its letter. */
      static const char k_letters[] = {0, 0, '0', 't', 'n', 'r'};
      size_t at = 0U;
      if (class != 0U) esc[at++] = '\\';
      esc[at++] = class > 1U ? k_letters[class] : (char)ch;
      esc[at] = '\0';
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
  femu_sbuf_init(&b, c->arena, femu_storage_wire_size(256U, details.len, 1U, SIZE_MAX));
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
  femu_slice_t out = {0};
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
  size_t prefix;
  size_t needed = femu_storage_xml_extra(body.len, extra.len, SIZE_MAX, &prefix);
  if (needed == 0U) return body.len < 8U || se_oom(c);
  femu_sbuf_t b;
  femu_sbuf_init(&b, c->arena, needed);
  (void)femu_sbuf_put(&b, body.ptr, prefix);
  (void)se_sbuf_slice(&b, extra);
  (void)femu_sbuf_puts(&b, "</Error>");
  femu_slice_t out = {0};
  if (!femu_sbuf_finish_arena(&b, &out)) return se_oom(c);
  *c->body = out;
  return true;
}

/* `has_bearer_credential`: an `Authorization: Bearer <token>` whose token is not blank. */
static bool se_has_bearer_credential(const se_ctx_t *c) {
  femu_slice_t v;
  if (!se_fwd(c, "authorization", &v) || !femu_svc_prefix(v.ptr, v.len, (const uint8_t *)"Bearer ", 7U)) return false;
  return femu_svc_blank_end(v.ptr, 7U, v.len) < v.len;
}

/* `has_client_library_marker`: a Google client library's `x-goog-api-client`, not blank. */
static bool se_has_client_library_marker(const se_ctx_t *c) {
  femu_slice_t v;
  return se_fwd(c, "x-goog-api-client", &v) && femu_svc_blank_end(v.ptr, 0U, v.len) < v.len;
}

/* `refuse_conflicting_signing_parameter`. `false` after writing the refusal. */
static bool se_no_conflicting_signing_parameter(se_ctx_t *c, const femu_st_query_t *q) {
  if (!c->strict || !femu_storage_conflicting_signing_parameter(q)) return true;
  (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid argument.",
                          "A signed URL parameter is given more than once with different values.");
  return false;
}

_Static_assert(FEMU_ST_SIGNED_ABSENT == 0 && FEMU_ST_SIGNED_VALID == 1 && FEMU_ST_SIGNED_EXPIRED == 2 &&
               FEMU_ST_SIGNED_INVALID == 3, "Storage URL time decisions");
_Static_assert(FEMU_ST_VERDICT_NOT_V4 == 0 && FEMU_ST_VERDICT_VALID == 1, "Storage verifier outcomes");
_Static_assert(FEMU_ST_POLICY_OK == 0 && FEMU_ST_POLICY_UNSIGNED == 1 && FEMU_ST_POLICY_MALFORMED == 2 &&
               FEMU_ST_POLICY_EXPIRED == 3 && FEMU_ST_POLICY_CONDITION == 4 && FEMU_ST_POLICY_TOO_LARGE == 5 &&
               FEMU_ST_POLICY_TOO_SMALL == 6, "Storage form policy errors");

/* `judged_signed_url`: the verdict at the emulator clock, unless `daemon.callerTimes: clockOrWall` finds the URL valid
 * at wall time. A time-dependent refusal under `clockOrWall` carries a note naming both times. */
static femu_st_signed_url_t se_judged_signed_url(se_ctx_t *c, const femu_st_query_t *q, const char **details,
                                                 femu_slice_t *note) {
  *note = femu_slice_from_cstr("");
  femu_st_signed_url_t at_clock = femu_storage_check_signed_url(q, femu_storage_unix_seconds(c->now.hi, c->now.lo), details);
  if (!femu_storage_clock_recheck(false, at_clock, c->svc->profile.caller_times_clock)) return at_clock;
  int64_t wall_nanos = femu_storage_wall_nanos();
  uint32_t fraction;
  int64_t seconds = femu_storage_wall_parts(wall_nanos, &fraction);
  femu_i128_t wall = femu_i128_from_sec_nanos(seconds, fraction);
  const char *wall_details = NULL;
  bool valid = femu_storage_check_signed_url(q, femu_storage_unix_seconds(wall.hi, wall.lo), &wall_details) == FEMU_ST_SIGNED_VALID;
  bool expired = at_clock == FEMU_ST_SIGNED_EXPIRED;
  bool future = !valid && !expired && strcmp(*details, FEMU_STORAGE_SIGNED_DATE_IN_THE_FUTURE) == 0;
  uint32_t result = femu_storage_clock_result(false, valid, expired, future);
  if (result == 1U) return FEMU_ST_SIGNED_VALID;
  char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
  if (result == 2U && femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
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
  if (!femu_storage_xml_verify(c->strict, keys != NULL, c->strict && keys != NULL ? keys->key_count : 0U)) return true;
  femu_slice_t to_sign = femu_slice_from_cstr(""), canonical = femu_slice_from_cstr("");
  femu_st_verdict_t v = femu_storage_verify_v4(keys, c->req->method, c->req->path_raw, c->req->query_raw,
                                               se_signed_header_value, c, c->arena, &to_sign, &canonical);
  bool body_matches = v == FEMU_ST_VERDICT_VALID && femu_storage_v4_body_matches(canonical, c->req->body);
  if (femu_storage_xml_verdict(v, body_matches)) return true;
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
    for (bool more = true; more;) {
      size_t end;
      size_t next = femu_svc_split_next(list.ptr, st, list.len, 59U, &end);
      femu_slice_t header = femu_slice_from_bytes(list.ptr + st, end - st);
      more = end < list.len;
      st = next;
      if (header.len == 0U) {
        (void)se_xml_error_text(c, 400U, "InvalidArgument", "Missing signed header.", NULL);
        return false;
      }
      femu_slice_t lower = femu_slice_from_cstr(""), unused;
      uint8_t *small = (uint8_t *)femu_arena_alloc(c->arena, header.len);
      if (small != NULL) {
        femu_svc_lower_copy(header.ptr, header.len, small);
        lower = femu_slice_from_bytes(small, header.len);
      }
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

/* `check_content_length_range`: production's Policy Document wording for a body outside the range. `false` after
 * writing the refusal. */
static bool se_content_length_in_range(se_ctx_t *c) {
  femu_slice_t range;
  if (!se_fwd(c, "x-goog-content-length-range", &range)) return true;
  uint64_t min = 0ULL, max = 0ULL, length = (uint64_t)c->req->body.len;
  size_t lo, hi, comma = femu_storage_list_item(range.ptr, 0U, range.len, &lo, &hi);
  bool parsed = comma < range.len && femu_storage_plus_decimal(range.ptr, lo, hi, UINT64_MAX, &min);
  if (parsed) {
    lo = femu_svc_blank_end(range.ptr, comma + 1U, range.len);
    hi = femu_svc_blank_start(range.ptr, lo, range.len);
    parsed = femu_storage_plus_decimal(range.ptr, lo, hi, UINT64_MAX, &max);
  }
  uint32_t verdict = femu_storage_length_verdict(parsed, min, max, length);
  if (verdict == 1U) {
    (void)se_xml_error_text(c, 400U, "InvalidArgument", "Invalid content length range.", NULL);
    return false;
  }
  if (verdict == 2U) {
    (void)se_xml_error_text(c, 400U, "EntityTooLarge",
                            "Your proposed upload is larger than the maximum object size specified in your Policy "
                            "Document.",
                            "Content-length exceeds upper bound on range");
    return false;
  }
  if (verdict == 3U) {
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
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_VALID) return se_signature_verifies(c);
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return false;
  bool bearer = se_has_bearer_credential(c);
  bool client = !bearer && se_has_client_library_marker(c);
  se_obj_meta_t live;
  bool found = false;
  bool public_object = !bearer && !client && se_load(c, false, 0ULL, bucket, name, &live, &found) && found && live.public_read;
  bool public_bucket = !bearer && !client && !public_object &&
                       femu_storage_settings_lists(c->svc->storage_settings, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, bucket);
  if (femu_storage_xml_access(true, bearer, client, public_object, public_bucket)) return true;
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
  bool media = femu_svc_get_qparam(c->qp, "alt", &alt) && se_is(alt, "media");
  if (c->strict) {
    /* A name Cloud Storage cannot hold is not found before any permission check (reference `xml_style_get`). */
    bool invalid_bucket = femu_storage_bucket_violation(bucket) != NULL;
    if (femu_storage_name_fault(invalid_bucket, true, !invalid_bucket && se_object_name_violation(name) != NULL) != 0U) {
      return se_gcs_no_such_object(c, bucket, name, media);
    }
    if (!se_xml_read_admitted(c, bucket, name)) return true;
  }
  se_obj_meta_t m;
  bool found = false;
  if (!se_load(c, false, 0ULL, bucket, name, &m, &found)) return se_oom(c);
  if (!found) return se_gcs_no_such_object(c, bucket, name, media);
  return se_send_media_as(c, &m, SE_MEDIA_EMULATOR);
}

#include "femu_storage_mpu.h"

/* `xml_style_put`: an upload, signed under strict. */
static bool se_xml_upload(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_st_query_t q;
  if (!femu_storage_query_occurrences(c->req->query_raw, c->arena, &q)) return se_oom(c);
  if (!se_no_conflicting_signing_parameter(c, &q)) return true;
  const char *details = "";
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  bool missing = judged == FEMU_ST_SIGNED_ABSENT && c->strict && femu_storage_v4_signature_missing(&q);
  uint32_t refusal = femu_storage_xml_upload_status(judged, c->strict, missing);
  if (refusal == 1U) {
    femu_slice_t expired = femu_storage_v4_expiry_details(&q, c->arena);
    if (expired.len == 0U) expired = femu_slice_from_cstr("The provided token has expired.");
    (void)se_signed_url_refusal(c, judged, details, note, expired);
    return true;
  }
  if (refusal == 2U) {
    (void)se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr(""));
    return true;
  }
  if (refusal == 3U || refusal == 4U) {
    if (refusal == 3U) {
      return se_xml_error_text(c, 400U, "MissingSecurityHeader", "Invalid argument.",
                               "Your request was missing a required header. Missing headers: x-goog-signature");
    }
    return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
  }
  if (!se_signed_headers_present(c, &q) || !se_signature_verifies(c) || !se_content_length_in_range(c)) return true;
  se_list_query_t params = {q.names, q.values, q.count};
  femu_slice_t ignored;
  bool id = se_list_param(&params, "uploadId", &ignored);
  bool part = !id && se_list_param(&params, "partNumber", &ignored);
  bool uploads = !id && !part && se_list_param(&params, "uploads", &ignored);
  uint32_t transfer = femu_storage_xml_transfer(id, part, uploads, se_is(c->req->method, "PUT"));
  if (transfer == 1U) return mpu_dispatch(c, bucket, name, &params);
  if (transfer == 0U) return mpu_bad(c, "InvalidArgument");
  if (!se_upload_name_ok(c, bucket, name, false)) return true;
  if ((uint64_t)c->req->body.len > femu_storage_object_limit(&c->svc->profile)) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  se_obj_meta_t m;
  se_new_meta(&m, bucket, name);
  femu_slice_t content_type;
  /* The header's value becomes the object's type as sent, an empty one included (`req.header("content-type")`). */
  if (se_fwd(c, "content-type", &content_type) && femu_storage_content_type_fits(true, content_type.len) &&
      femu_storage_header_safe(content_type.ptr, content_type.len)) {
    m.content_type = content_type;
  }
  m.custom_defined = true;
  if (!se_finish_new(c, &m, c->req->body)) return se_oom(c);
  if (!se_put(c, &m, SE_EV_FINALIZE, NULL)) return true;
  /* What production sent with the 200 (recorded 2026-11-03). */
  uint8_t digest[16];
  femu_md5_digest(c->req->body.ptr, c->req->body.len, digest);
  uint8_t md5_hex[33];
  femu_storage_etag_hex(digest, md5_hex);
  se_hdr_out(c, "etag", se_fmt(c, "\"%s\"", (const char *)md5_hex));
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
  femu_slice_t note = {0};
  femu_st_signed_url_t judged = se_judged_signed_url(c, &q, &details, &note);
  if (judged == FEMU_ST_SIGNED_VALID && !se_signature_verifies(c)) return true;
  if (!se_signed_url_refusal(c, judged, details, note, femu_slice_from_cstr("Request has expired."))) return true;
  if (judged == FEMU_ST_SIGNED_ABSENT) {
    bool bearer = se_has_bearer_credential(c);
    if (!femu_storage_xml_access(false, bearer, !bearer && se_has_client_library_marker(c), false, false)) {
      return se_xml_error_text(c, 403U, "AccessDenied", "Access denied.", NULL);
    }
  }
  se_obj_meta_t m;
  bool found = false;
  if (femu_storage_bucket_violation(bucket) == NULL && se_object_name_violation(name) == NULL &&
      !se_load(c, false, 0ULL, bucket, name, &m, &found)) {
    return se_oom(c);
  }
  if (!found) {
    return se_xml_error(c, 404U, "NoSuchKey", "The specified key does not exist.",
                        se_fmt(c, "No such object: %.*s/%.*s", (int)bucket.len, (const char *)bucket.ptr,
                               (int)name.len, (const char *)name.ptr),
                        true);
  }
  if (!se_remove(c, &m, false, false, c->strict)) return true;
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
  uint16_t status = femu_storage_policy_status(fault);
  switch (fault) {
    case FEMU_ST_POLICY_UNSIGNED:
      return se_xml_error_text(c, status, "AccessDenied", "Access denied.",
                               "Anonymous caller does not have storage.objects.create access to the Google Cloud Storage "
                               "object. Permission 'storage.objects.create' denied on resource (or it may not exist).");
    case FEMU_ST_POLICY_MALFORMED:
      return se_xml_error(c, status, "InvalidPolicyDocument", "The policy document is not valid.", detail, true);
    case FEMU_ST_POLICY_EXPIRED:
      return se_xml_error(c, status, "ExpiredToken", "Invalid argument.",
                          se_with_note(c, femu_slice_from_cstr("Policy expired."), note), true);
    case FEMU_ST_POLICY_CONDITION:
      return se_xml_error(c, status, "InvalidPolicyDocument",
                          "The content of the form does not meet the conditions specified in the policy document.",
                          se_fmt(c, "Policy Condition failed: %.*s", (int)detail.len, (const char *)detail.ptr), true);
    case FEMU_ST_POLICY_TOO_LARGE:
      return se_xml_error(c, status, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed object size.",
                          femu_slice_from_cstr(""), false);
    case FEMU_ST_POLICY_TOO_SMALL:
      return se_xml_error(c, status, "EntityTooSmall",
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
                                                             femu_storage_unix_seconds(c->now.hi, c->now.lo), c->arena, &detail);
  if (at_clock == FEMU_ST_POLICY_OK) return true;
  femu_slice_t note = femu_slice_from_cstr("");
  if (femu_storage_clock_recheck(true, at_clock, c->svc->profile.caller_times_clock)) {
    int64_t wall_nanos = femu_storage_wall_nanos();
    uint32_t fraction;
    int64_t seconds = femu_storage_wall_parts(wall_nanos, &fraction);
    femu_i128_t wall = femu_i128_from_sec_nanos(seconds, fraction);
    femu_slice_t wall_detail;
    bool valid = femu_storage_check_post_policy(names, values, count, bucket, file_len,
                                                femu_storage_unix_seconds(wall.hi, wall.lo), c->arena, &wall_detail) == FEMU_ST_POLICY_OK;
    if (femu_storage_clock_result(true, valid, true, false) == 1U) return true;
    char clock_text[FEMU_RFC3339_MAX_BYTES], wall_text[FEMU_RFC3339_MAX_BYTES];
    if (femu_format_rfc3339(c->now, false, clock_text, NULL) == FEMU_CLOCK_OK &&
        femu_format_rfc3339(wall, false, wall_text, NULL) == FEMU_CLOCK_OK) {
      note = se_fmt(c, " Fireemu: judged against the emulator clock (%s) and wall time (%s).", clock_text, wall_text);
    }
  }
  (void)se_post_policy_refusal(c, at_clock, detail, note);
  return false;
}

static bool se_form_upload(se_ctx_t *c, femu_slice_t bucket) {
  femu_slice_t content_type = femu_slice_from_cstr("");
  (void)se_fwd(c, "content-type", &content_type);
  static const char k_form[] = "multipart/form-data";
  if (!femu_svc_prefix(content_type.ptr, content_type.len, (const uint8_t *)k_form, sizeof(k_form) - 1U)) {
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
    uint32_t kind = femu_storage_form_part(part->file, !part->file && se_is(part->name, "key"));
    if (kind == 1U) file = part;
    else if (kind == 2U) key = part;
    else field_count++;
  }
  size_t slots;
  uint32_t space = femu_storage_form_space(key != NULL, file != NULL, field_count, SIZE_MAX / sizeof(femu_slice_t), &slots);
  if (space == 1U) return se_html_text(c, 400U, femu_slice_from_cstr("Missing 'key' or file."));
  if (space == 2U) return se_oom(c);
  /* The other fields in form order, and under strict the key last (`form.push(("key", key))`). */
  femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(c->arena, slots * sizeof(femu_slice_t));
  femu_slice_t *values = (femu_slice_t *)femu_arena_alloc(c->arena, slots * sizeof(femu_slice_t));
  if (names == NULL || values == NULL) return se_oom(c);
  size_t n = 0U;
  for (size_t i = 0U; i < form.count; i++) {
    const femu_st_form_part_t *part = &form.parts[i];
    if (femu_storage_form_part(part->file, !part->file && se_is(part->name, "key")) != 0U) continue;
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
    uint8_t *buf = (uint8_t *)femu_arena_alloc(c->arena, names[i].len == 0U ? 1U : names[i].len);
    if (names[i].len > 0U && buf == NULL) return se_oom(c);
    if (names[i].len != 0U) femu_svc_lower_copy(names[i].ptr, names[i].len, buf);
    femu_slice_t lower = femu_slice_from_bytes(buf, names[i].len);
    static const char k_meta[] = "x-goog-meta-";
    if (femu_svc_prefix(lower.ptr, lower.len, (const uint8_t *)k_meta, sizeof(k_meta) - 1U)) {
      femu_slice_t k = femu_slice_from_bytes(lower.ptr + sizeof(k_meta) - 1U, lower.len - (sizeof(k_meta) - 1U));
      /* A `BTreeMap`: sorted by key, a repeated key keeping the last value. */
      size_t at = 0U;
      while (at < m.custom_count && femu_slice_cmp(m.custom[at].key, k) < 0) at++;
      size_t tail;
      bool equal = at < m.custom_count && femu_slice_eq(m.custom[at].key, k);
      uint32_t action = femu_storage_form_insert(at, m.custom_count, equal, &tail);
      if (action == 0U) return se_oom(c);
      if (action == 1U) {
        m.custom[at].val = values[i];
        continue;
      }
      if (!se_custom_reserve(c->arena, &m, 1U)) return se_oom(c);
      memmove(&m.custom[at + 1U], &m.custom[at], tail * sizeof(se_kv_t));
      m.custom[at].key = k;
      m.custom[at].val = values[i];
      m.custom_count++;
      continue;
    }
    femu_slice_t trimmed = femu_storage_form_trim(values[i]);
    uint32_t header = femu_storage_form_header(se_is(lower, "content-type"), se_is(lower, "cache-control"),
                                              se_is(lower, "content-disposition"), se_is(lower, "content-encoding"),
                                              se_is(lower, "content-language"));
    if (header == 1U) {
      m.content_type = trimmed;
      has_type = true;
    } else if (header == 5U) {
      m.cache_control = trimmed;
      m.gcs_empty_cache_control = trimmed.len == 0U;
      has[4] = true;
    } else if (header == 2U) {
      m.content_disposition = trimmed;
      m.empty_content_disposition = trimmed.len == 0U;
      has[1] = true;
    } else if (header == 3U) {
      m.content_encoding = trimmed;
      m.has_content_encoding = true;
      has[2] = true;
    } else if (header == 4U) {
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
    if (has[i] && femu_utf8_has_control_char(checked[i])) {
      return se_html_text(c, 400U, se_fmt(c, "%s contains a control character", k_fields[i]));
    }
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
  uint64_t maximum = femu_storage_object_limit(&c->svc->profile);
  uint16_t refusal = femu_storage_form_limit((uint64_t)bytes.len, maximum,
                                            (uint64_t)bytes.len <= maximum ? se_metadata_budget_size(&m) : 0U);
  if (refusal == 413U) {
    return se_gcs_err(c, 413U, femu_slice_from_cstr("object too large"), "uploadTooLarge");
  }
  if (refusal == 400U) {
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
  femu_json_val_t root = {0};
  femu_slice_t copy = body.len <= SE_MAX_RULES_SOURCE_BYTES ? femu_svc_arena_dup(c->arena, body) : (femu_slice_t){0};
  bool parsed = body.len > 0U && copy.ptr != NULL && femu_json_parse(copy, c->arena, &root) == FEMU_JSON_OK;
  uint32_t error = femu_storage_rule_body(body.len, SE_MAX_RULES_SOURCE_BYTES, copy.ptr != NULL, parsed);
  if (error == 413U) return se_message(c, 413U, "Request body is too large");
  if (error == 400U) return se_message(c, 400U, "Request body must be valid JSON");
  const femu_json_val_t *rules = root.kind == FEMU_JSON_OBJECT ? femu_json_object_get(&root, femu_slice_from_cstr("rules")) : NULL;
  const femu_json_val_t *files =
      (rules != NULL && rules->kind == FEMU_JSON_OBJECT) ? femu_json_object_get(rules, femu_slice_from_cstr("files")) : NULL;
  bool array = files != NULL && files->kind == FEMU_JSON_ARRAY;
  uint32_t shape = femu_storage_rule_files(array, array ? files->u.array_val.count : 0U);
  if (shape == 1U) return se_message(c, 400U, "Request body must include 'rules.files' array");
  if (shape == 2U) return se_message(c, 400U, "Request body must include exactly one rules file");
  const femu_json_val_t *file = &files->u.array_val.items[0];
  const femu_json_val_t *fname = file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("name")) : NULL;
  const femu_json_val_t *content =
      file->kind == FEMU_JSON_OBJECT ? femu_json_object_get(file, femu_slice_from_cstr("content")) : NULL;
  bool name = fname != NULL && fname->kind == FEMU_JSON_STRING;
  bool supplied = content != NULL && content->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(name, supplied, supplied ? content->u.str_val.len : 0U);
  if (text == 1U) return se_message(c, 400U, "Each rules file must contain string 'name' and 'content' fields");
  if (text == 2U || femu_services_set_storage_rules(c->svc, content->u.str_val, NULL, NULL) != FEMU_CEL_OK) {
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
    size_t st = p, end;
    p = femu_svc_split_next(path.ptr, st, path.len, '/', &end);
    femu_slice_t raw = femu_slice_from_bytes(path.ptr + st, end - st);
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
  const uint8_t *s = path_raw.ptr;
  size_t len = path_raw.len;
  size_t i = femu_storage_slashes_end(s, 0U, len);
  femu_slice_t seg[3] = {femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U), femu_slice_from_bytes(NULL, 0U)};
  size_t n = 0U;
  while (n < 3U) {
    size_t end = femu_storage_segment_end(s, i, len);
    seg[n++] = femu_slice_from_bytes(s + i, end - i);
    if (end == len || s[end] != '/') break;
    i = end + 1U;
  }
  bool storage_v1 = se_is(seg[1], "storage") && se_is(seg[2], "v1");
  bool internal = se_is(seg[0], "internal") || se_is(seg[0], "v0");
  bool storage = se_is(seg[0], "storage") && se_is(seg[1], "v1");
  return femu_storage_reserved_prefix(n, internal, storage, storage_v1, se_is(seg[0], "upload"), se_is(seg[0], "download"), del);
}

static bool se_fallthrough(se_ctx_t *c, const se_path_t *p) {
  femu_slice_t method = c->req->method;
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool reserved = (verb == 5U || verb == 3U) && se_raw_reserved(c->req->path_raw, verb == 3U);
  uint32_t phase = femu_storage_fallback_kind(verb, p->count, c->req->query_raw.len, reserved);
  if (phase == 1U) {
    if (!se_ac_gate(c)) return true;
    return se_plain_status(c, 501U);
  }
  /* Multipart requests must never fall through to an ordinary object operation. */
  if (phase == 2U) {
    se_list_query_t params;
    femu_slice_t ignored;
    if (!se_list_query(c, &params)) return se_oom(c);
    if (se_list_param(&params, "uploadId", &ignored) || se_list_param(&params, "uploads", &ignored) ||
        se_list_param(&params, "partNumber", &ignored)) {
      se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), verb != 1U);
      if (!se_principal(c, true)) return true;
      return se_xml_upload(c, p->seg[0], p->count > 1U ? p->rest_after_first : femu_slice_from_cstr(""));
    }
  }
  /* Only the form route ignores trailing empty segments. */
  size_t segments = p->count;
  if (verb == 4U) {
    while (segments > 0U && segments <= SE_MAX_ROUTE_SEGMENTS && p->seg[segments - 1U].len == 0U) segments--;
  }
  uint32_t target = femu_storage_xml_target(verb, c->strict, p->count, p->rest_after_first.len, segments);
  if (target != 0U) {
    if (target == 3U) se_shape(c, FEMU_ST_WIRE_XML, false, false);
    se_gate(c, SE_SURFACE_XML, p->seg[0], femu_slice_from_cstr(""), target == 2U || target == 4U);
    if (!se_principal(c, true)) return true;
    if (target == 1U) return se_xml_style_get(c, p->seg[0], p->rest_after_first);
    if (target == 2U) return se_xml_upload(c, p->seg[0], p->rest_after_first);
    if (target == 3U) return se_xml_style_delete(c, p->seg[0], p->rest_after_first);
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
  bool has_alt = object_read && femu_svc_get_qparam(c->qp, "alt", &alt);
  bool has_auth = se_hdr(c, "authorization", &authorization);
  bool firebase = wire == FEMU_ST_WIRE_FIREBASE;
  bool has_token = object_read && firebase && femu_svc_get_qparam(c->qp, "token", &token);
  bool user_header = object_read && firebase && !has_token && has_auth && femu_storage_end_user(authorization.ptr, authorization.len);
  c->shape.media = femu_storage_request_shape(object_read, has_alt, se_is(alt, "media"), firebase,
                                              has_token, user_header, &c->shape.end_user_read);
}

static bool se_route_object(se_ctx_t *c, const se_path_t *p, size_t base) {
  /* `base` indexes the `b` segment: b / {bucket} / o / {object} [/ ...] */
  femu_slice_t method = c->req->method, bucket = p->seg[base + 1U], name = p->seg[base + 3U];
  size_t extra = p->count - (base + 4U);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool copying = extra == 5U && se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o") &&
                 (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo"));
  bool acl = se_seg_is(p, base + 4U, "acl");
  bool uniform = acl && c->strict && extra == 1U && verb == 1U && se_uniform_access(c, bucket);
  uint32_t action = femu_storage_object_route(verb, extra, c->strict, copying, acl, uniform);
  bool object_route = action == 1U, copy_route = action == 2U;
  if (action == 3U || action == 4U) {
    if (verb == 1U) se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
    if (!se_principal(c, true)) return true;
    return se_gcs_acl(c, bucket, name, action == 3U ? NULL : &p->seg[base + 5U]);
  }
  if (object_route || copy_route) se_shape(c, FEMU_ST_WIRE_GCS, false, object_route && verb == 1U);
  if (object_route) se_gate(c, SE_SURFACE_JSON, bucket, femu_slice_from_cstr(""), false);
  if (copy_route) se_gate(c, SE_SURFACE_JSON, bucket, p->seg[base + 6U], true);
  if (!se_principal(c, true)) return true;
  if (object_route && (se_is(method, "GET") || se_is(method, "DELETE")) && !se_no_control_name(c, bucket, name)) return true;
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
  SE_AC_FB_BUCKET = FEMU_STORAGE_AC_FB_BUCKET,
  SE_AC_FB_OBJECT = FEMU_STORAGE_AC_FB_OBJECT,
  SE_AC_LIST_BUCKETS = FEMU_STORAGE_AC_LIST_BUCKETS,
  SE_AC_LIST = FEMU_STORAGE_AC_LIST,
  SE_AC_BUCKET,
  SE_AC_BUCKET_SHORT,
  SE_AC_OBJECT = FEMU_STORAGE_AC_OBJECT,
  SE_AC_ACL,
  SE_AC_ACL_ENTRY,
  SE_AC_COPY = FEMU_STORAGE_AC_COPY,
  SE_AC_UPLOAD = FEMU_STORAGE_AC_UPLOAD,
  SE_AC_XML = FEMU_STORAGE_AC_XML,
  SE_AC_FORM = FEMU_STORAGE_AC_FORM
} se_ac_route_t;
_Static_assert(SE_AC_FB_ROOT == 1 && SE_AC_FB_BUCKET == 2 && SE_AC_FB_OBJECT == 3 && SE_AC_BUCKET == 6 &&
               SE_AC_BUCKET_SHORT == 7 && SE_AC_XML == 13, "Storage App Check routes");

static se_ac_route_t se_ac_route_of(se_ctx_t *c, const se_path_t *p) {
  uint32_t m = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  size_t n = p->count;
  bool long_b = se_seg_is(p, 0U, "storage") && se_seg_is(p, 1U, "v1") && se_seg_is(p, 2U, "b");
  bool short_b = se_seg_is(p, 0U, "b");
  size_t base = long_b ? 2U : 0U, k = n - base;
  bool object = k >= 3U && se_seg_is(p, base + 2U, "o");
  bool acl = object && se_seg_is(p, base + 4U, "acl");
  uint32_t r = 0U;
  if (se_seg_is(p, 0U, "v0")) {
    r = femu_storage_ac_firebase(m, n, se_seg_is(p, 1U, "b") && se_seg_is(p, 3U, "o"));
  } else if (long_b || short_b) {
    bool copy = object && (se_seg_is(p, base + 4U, "copyTo") || se_seg_is(p, base + 4U, "rewriteTo")) &&
                se_seg_is(p, base + 5U, "b") && se_seg_is(p, base + 7U, "o");
    r = femu_storage_ac_resource(m, k, long_b, object, acl ? 1U : copy ? 2U : 0U);
  }
  if (r == 0U && m == 1U && n == 7U && se_seg_is(p, 0U, "download") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_OBJECT;
  }
  if (r == 0U && m >= 3U && n == 6U && se_seg_is(p, 0U, "upload") && se_seg_is(p, 1U, "storage") &&
      se_seg_is(p, 2U, "v1") && se_seg_is(p, 3U, "b") && se_seg_is(p, 5U, "o")) {
    r = SE_AC_UPLOAD;
  }
  if (r == 0U) r = femu_storage_ac_xml(m, n, (m == 3U || m == 5U) && se_raw_reserved(c->req->path_raw, m == 3U));
  r = femu_storage_ac_profile(c->strict, m, r, long_b, n, k);
  /* Strict judges the ACL read of a uniform-access bucket as an ACL request. */
  if (c->strict && m == 1U && (long_b || short_b) && k == 5U && acl && se_uniform_access(c, p->seg[base + 1U])) r = SE_AC_ACL;
  return (se_ac_route_t)r;
}

/* Records the App Check classification of the request (`se_ac_gate` reads it). */
static void se_ac_classify(se_ctx_t *c, const se_path_t *p) {
  se_ac_route_t r = se_ac_route_of(c, p);
  c->ac_json_route = femu_storage_ac_json((uint32_t)r);
  /* The short bucket spelling is the bucket resource under strict and the official emulator's catch-all otherwise
   * (an object read for GET); the label follows what it became. */
  uint32_t method = femu_storage_method_code(c->req->method.ptr, c->req->method.len);
  r = (se_ac_route_t)femu_storage_app_route(r, c->strict, method, &c->ac_gcs, &c->ac_fb_object);
  static const char *const k_operations[] = {"storage.request", "storage.read", "storage.delete", "storage.upload",
                                             "storage.list"};
  c->ac_operation = k_operations[femu_storage_ac_operation((uint32_t)r, method == 1U, method == 4U || method == 5U, method == 3U)];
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
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  bool get = verb == 1U, post = verb == 4U, put = verb == 5U;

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
      uint32_t action = femu_storage_fb_route(verb, has_name, false);
      if (action != 0U) {
        se_shape(c, FEMU_ST_WIRE_FIREBASE, !has_name && get, has_name && get);
        se_gate(c, SE_SURFACE_FIREBASE, bucket, femu_slice_from_cstr(""), post || put);
        /* A resumable continuation belongs to a session whose start checked its bucket. */
        femu_slice_t command = femu_slice_from_cstr(""), id = femu_slice_from_cstr(""), unused;
        bool supplied = (post || put) && se_hdr(c, "x-goog-upload-command", &command);
        bool start = supplied && se_is(command, "start");
        bool create = supplied && !start && femu_svc_get_qparam(c->qp, "create_token", &unused);
        bool remove = supplied && !start && !create && femu_svc_get_qparam(c->qp, "delete_token", &unused);
        c->gate_continuation = femu_storage_continuation(verb, false, supplied, start, create, remove) &&
                               femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, false, id, bucket) != NULL;
        if (!se_principal(c, false)) return true;
        femu_slice_t query_name = femu_slice_from_cstr("");
        if (has_name && !get && femu_storage_empty_segment(name.ptr, name.len)) return se_prod_err(c, 400U, k_storage_empty_segment);
        if (!has_name && !get && femu_svc_get_qparam(c->qp, "name", &query_name) && femu_storage_empty_segment(query_name.ptr, query_name.len)) {
          return se_prod_err(c, 400U, k_storage_empty_segment);
        }
        if (femu_storage_bucket_violation(bucket) != NULL) {
          (void)se_names_ok(c, bucket, NULL);
          return true;
        }
        if (action == 1U) return se_fb_list(c, bucket);
        if (action == 2U) return se_fb_post(c, bucket, false, name);
        /* No stored object has such a name: the refusal names the fault, as an upload's does. */
        if ((action == 3U || action == 4U) && !se_no_control_name(c, bucket, name)) return true;
        if (action == 3U) return se_fb_get(c, bucket, name);
        if (action == 4U) return se_fb_delete(c, bucket, name);
        femu_slice_t override = femu_slice_from_cstr("");
        bool override_patch = put && se_hdr(c, "x-http-method-override", &override) && ascii_ieq_cstr(override, "patch");
        if (femu_storage_fb_route(verb, has_name, override_patch) == 5U) return se_fb_patch(c, bucket, name);
        return se_fb_post(c, bucket, true, name);
      }
    }
    return se_fallthrough(c, &p);
  }

  size_t base;
  bool canonical = se_seg_is(&p, 0U, "storage") && se_seg_is(&p, 1U, "v1") && se_seg_is(&p, 2U, "b");
  size_t n = femu_storage_resource_base(p.count, canonical, se_seg_is(&p, 0U, "b"), &base);
  if (n > 0U) {
    /* Both profiles serve canonical bucket reads and patches. Strict also accepts the short resource spelling. */
    uint32_t asked = femu_storage_bucket_request(c->strict, base == 2U, verb, n);
    if (asked == 1U) {
      if (!se_principal(c, true)) return true;
      return se_gcs_buckets(c);
    }
    if (asked != 0U) {
      se_shape(c, FEMU_ST_WIRE_GCS, false, get);
      if (!se_principal(c, true)) return true;
      return se_gcs_bucket(c, asked == 3U ? femu_slice_from_cstr("") : p.seg[base + 1U], asked == 3U);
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
  bool collection = se_seg_is(&p, 1U, "storage") && se_seg_is(&p, 2U, "v1") && se_seg_is(&p, 3U, "b") && se_seg_is(&p, 5U, "o");
  uint32_t transfer = femu_storage_transfer_route(verb, p.count, se_seg_is(&p, 0U, "download"), se_seg_is(&p, 0U, "upload"), collection);
  if (transfer == 1U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, true);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), false);
    if (!se_principal(c, true)) return true;
    if (!se_no_control_name(c, p.seg[4], p.seg[6])) return true;
    return se_gcs_object(c, p.seg[4], p.seg[6]);
  }
  if (transfer == 2U) {
    se_shape(c, FEMU_ST_WIRE_GCS, false, false);
    se_gate(c, SE_SURFACE_JSON, p.seg[4], femu_slice_from_cstr(""), post || put);
    femu_slice_t id = femu_slice_from_cstr("");
    c->gate_continuation =
        femu_storage_continuation(verb, true, false, false, false, false) &&
        femu_svc_get_qparam(c->qp, "upload_id", &id) && se_find_session(c, true, id, p.seg[4]) != NULL;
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
  bool media = r->firebase && se_query_last_is(c, "alt", "media");
  if (!femu_storage_bucket_cors_applies(c->strict, r->json_api_endpoint, r->json_api_route, r->has_bucket, r->firebase,
                                        media)) {
    return NULL;
  }
  const femu_storage_bucket_cors_t *cors = femu_storage_settings_cors(c->svc->storage_settings, r->bucket);
  if (cors == NULL && c->svc->profile.storage_cors_unlisted_none) return &k_se_no_cors;
  return cors;
}

/* Removes every answer header `drop` selects. */
static void se_drop_headers(se_ctx_t *c, uint32_t kind) {
  size_t kept = 0U;
  for (size_t i = 0U; i < *c->hdr_cnt; i++) {
    bool drop = femu_storage_cors_header(c->hdrs[i].name.ptr, c->hdrs[i].name.len) == kind;
    size_t next = femu_storage_header_kept(kept, i, *c->hdr_cnt, drop);
    if (next != kept && kept != i) c->hdrs[kept] = c->hdrs[i];
    kept = next;
  }
  *c->hdr_cnt = kept;
}

/* `with_bucket_cors`: the answer's CORS headers replaced by `matched` (none when `count` is 0); a `Vary` already
 * naming `Origin` is not repeated. */
static void se_with_bucket_cors(se_ctx_t *c, const femu_storage_cors_headers_t *matched) {
  se_drop_headers(c, 1U);
  for (size_t i = 0U; matched != NULL && i < matched->count; i++) {
    bool repeated_vary = false;
    if (se_is(matched->name[i], "vary")) {
      for (size_t h = 0U; h < *c->hdr_cnt && !repeated_vary; h++) {
        if (!ascii_ieq_cstr(c->hdrs[h].name, "vary")) continue;
        femu_slice_t v = c->hdrs[h].value;
        for (size_t at = 0U; at <= v.len && !repeated_vary;) {
          size_t lo, hi;
          size_t end = femu_storage_list_item(v.ptr, at, v.len, &lo, &hi);
          repeated_vary = se_is(femu_slice_from_bytes(v.ptr + lo, hi - lo), "Origin");
          if (!femu_storage_delimiter_next(end, v.len, &at)) break;
        }
      }
    }
    if (repeated_vary) continue;
    size_t at = *c->hdr_cnt;
    size_t next = femu_storage_header_next(at, c->hdr_cap);
    if (at == next) return;
    c->hdrs[at].name = matched->name[i];
    c->hdrs[at].value = matched->value[i];
    *c->hdr_cnt = next;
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
  if (se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true)) {
    /* `split(',').map(str::trim).join(",")`. */
    femu_sbuf_t b;
    femu_sbuf_init(&b, c->arena, femu_storage_wire_size(1U, requested.len, 1U, SIZE_MAX));
    for (size_t at = 0U; at <= requested.len;) {
      size_t lo, hi;
      if (at > 0U) (void)femu_sbuf_put_byte(&b, ',');
      size_t end = femu_storage_list_item(requested.ptr, at, requested.len, &lo, &hi);
      (void)femu_sbuf_put(&b, requested.ptr + lo, hi - lo);
      if (!femu_storage_delimiter_next(end, requested.len, &at)) break;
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
  bool has_method = se_hdr(c, "access-control-request-method", &method) && femu_storage_header_text(method.ptr, method.len, true);
  bool has_requested = se_hdr(c, "access-control-request-headers", &requested) && femu_storage_header_text(requested.ptr, requested.len, true);
  if (has_origin && has_method) {
    femu_storage_cors_headers_t matched;
    if (femu_storage_cors_preflight(cors, origin, method, has_requested, requested, c->arena, &matched)) {
      for (size_t i = 0U; i < matched.count; i++) {
        bool methods = firebase && se_is(matched.name[i], "access-control-allow-methods");
        bool headers = firebase && se_is(matched.name[i], "access-control-allow-headers");
        bool names = headers && has_requested && femu_storage_names_any(requested.ptr, requested.len);
        uint32_t source = femu_storage_preflight_field(firebase, methods, headers, has_requested, names);
        if (source == 3U) continue;
        size_t at = *c->hdr_cnt;
        size_t next = femu_storage_header_next(at, c->hdr_cap);
        if (next == at) continue;
        c->hdrs[at].name = matched.name[i];
        c->hdrs[at].value = source == 1U ? method : source == 2U ? requested : matched.value[i];
        *c->hdr_cnt = next;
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
  bool get = se_is(c->req->method, "GET");
  bool alt = get && status < 400U && se_query_last_is(c, "alt", "media");
  bool location = se_answer_has(c, "location");
  bool from_header = se_answer_has(c, "etag");
  bool from_body = !from_header && status == 200U && se_body_has_etag(c);
  bool media, etag, pragma;
  femu_slice_t exposed;
  if (femu_storage_exposure(get, status, alt, location, from_header, from_body, &media, &etag, &pragma)) {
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
                  {"Pragma", pragma},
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
  se_drop_headers(c, 2U);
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
  uint32_t response = femu_storage_bucket_response(has_origin, hit, firebase);
  if (response == 2U) {
    for (size_t i = 0U; i < matched.count; i++) {
      if (se_is(matched.name[i], "access-control-expose-headers") && se_is(matched.value[i], "*")) {
        matched.value[i] = femu_slice_from_cstr(
            "*, Content-Length, Date, Server, Transfer-Encoding, X-GUploader-UploadID, X-Google-Trace");
      }
    }
  }
  se_with_bucket_cors(c, response == 0U ? NULL : &matched);
}

_Static_assert(ST_PATH_FB_V0 == 2 && ST_PATH_GCS_OBJ == 3 && ST_PATH_GCS_UPLOAD == 4 && ST_PATH_GCS_DOWNLOAD == 5, "path kinds");

/* Use the Storage handler for metadata PUT before considering upload size or spill attachments. */
bool femu_storage_request_needs_storage_handler(const femu_services_t *svc, const femu_http1_req_t *req,
                                                femu_arena_t *arena) {
  uint32_t method = femu_storage_method_code(req->method.ptr, req->method.len);
  if (method == 0U) return false;
  femu_slice_t bucket, name;
  st_path_kind_t path = classify_storage_path(req->path_raw, arena, &bucket, &name);
  if (femu_storage_shared_put(path == ST_PATH_GCS_OBJ, name.len, method == 5U)) return true;
  /* The upload collection's DELETE always addresses a session. The handler owns
   * the missing-ID and unknown-ID responses even when spilling is disabled. */
  bool large = svc->profile.storage_spill_object_bytes != 0U || req->body.len > FEMU_MAX_STORAGE_OBJ_BYTES;
  uint32_t kind = femu_storage_handler_kind(method, (uint32_t)path, name.len == 0U, large);
  if (kind != 2U) return kind == 1U;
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
                              femu_slice_t *out_body,
                              bool dedicated_storage_port) {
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
  c.emu = dedicated_storage_port;
  c.status = out_status;
  c.reason = out_reason;
  c.ct = out_content_type;
  c.hdrs = out_headers;
  c.hdr_cnt = out_header_count;
  c.hdr_cap = femu_storage_header_reserve(out_header_cap, 3U); /* Room for the CORS headers */
  c.body = out_body;
  *out_header_count = 0U;
  c.host = femu_slice_from_cstr("127.0.0.1");
  femu_slice_t host = {0};
  bool has_host = se_hdr(&c, "host", &host);
  bool safe_host = has_host && host.len > 0U && host.len <= 255U && femu_storage_header_safe(host.ptr, host.len);
  if (femu_storage_accept_host(has_host, host.len, safe_host)) c.host = host;

  femu_slice_t origin = femu_slice_from_cstr("");
  bool has_origin = se_hdr(&c, "origin", &origin);
  /* A browser origin is served only when it is a loopback one, by the reference's rule (`loopback.rs`
   * `origin_is_local`), the one the server's gate applies first. Several `Origin` headers are refused outright: judging
   * one of them would let the other through unjudged. */
  size_t origin_count = 0U;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (ascii_ieq_cstr(req->headers[i].name, "origin")) origin_count++;
  }
  if (femu_storage_bad_origin(origin_count, has_origin, has_origin && origin_count <= 1U && femu_origin_is_loopback(origin))) {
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
    uint32_t kind = femu_storage_preflight_kind(json_api_cors, bucket_cors != NULL, rules_route);
    if (kind == 1U) return se_json_api_preflight(&c, has_origin, origin);
    if (kind == 2U) return se_configured_preflight(&c, bucket_cors, has_origin, origin, cors_route.firebase);
    se_hdr_out(&c, "access-control-allow-methods",
               femu_slice_from_cstr(kind == 3U ? "GET,HEAD,PATCH,POST,DELETE" : "GET,HEAD,PUT,PATCH,POST,DELETE"));
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin, Access-Control-Request-Headers"));
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    if (se_hdr(&c, "access-control-request-headers", &requested) && femu_storage_header_safe(requested.ptr, requested.len)) {
      se_hdr_out(&c, "access-control-allow-headers", requested);
    }
    return se_reply(&c, 204U, NULL, femu_slice_from_bytes(NULL, 0U));
  }
  c.shape.method = req->method;
  c.shape.has_origin = has_origin;
  c.shape.origin = origin;
  c.shape.now_unix_seconds = (int64_t)(femu_i128_to_native(now) / (__int128)1000000000);
  (void)se_route(&c);
  if (femu_storage_note_success(c.note_bucket.len, c.note_bucket.len == 0U ? 0U : *out_status)) se_note_undeclared_bucket(&c, c.note_bucket);
  bool framed = false;
  uint32_t frame = femu_storage_frame_policy(c.strict, se_is(req->path_raw, "/internal/setRules"), c.ac_denied, c.invalid_bucket_refused);
  if (frame != 0U) {
    /* `production_framing`, then `frame` for a request shape the recordings cover. */
    femu_st_answer_t answer = {out_status, out_content_type, out_headers, out_header_count, out_header_cap, out_body};
    /* App Check and invalid bucket refusals return before production_framing but still pass through frame. */
    if (frame == 2U) femu_storage_production_charset(!c.fb_dialect, &answer, arena);
    framed = femu_storage_production_frame(&c.shape, &answer, arena);
  }
  c.hdr_cap = out_header_cap;
  /* The server's stamps on an answer not framed with production's header set (reference `storage_server::serve`,
   * `cors`). Strict stamps every such answer, `Origin` or not, with `nosniff` too; the emulator profile keeps its
   * stamps on a browser request only. */
  bool nosniff, fallback;
  uint32_t source = femu_storage_response_cors(framed, c.strict, has_origin, bucket_cors != NULL, json_api_cors,
                                              json_api_cors ? *out_status : 0U, c.session_origin.len, &nosniff, &fallback);
  if (nosniff) se_hdr_out(&c, "x-content-type-options", femu_slice_from_cstr("nosniff"));
  if (fallback) {
    if (has_origin) se_hdr_out(&c, "access-control-allow-origin", origin);
    se_hdr_out(&c, "access-control-expose-headers", femu_slice_from_cstr(SE_EXPOSED_HEADERS));
    se_hdr_out(&c, "vary", femu_slice_from_cstr("Origin"));
  }
  /* A cancelled session's 499 is answered for the origin that started it, whatever this request names. */
  if (source == 2U) {
    se_json_api_cors(&c, c.session_origin);
  } else if (source == 1U) {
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
  *out_reason = k_se_reason_phrases[femu_storage_reason_index(femu_storage_rule_status(status))];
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
  bool get = femu_slice_eq(method, femu_slice_from_cstr("GET"));
  bool remove = !get && femu_slice_eq(method, femu_slice_from_cstr("DELETE"));
  bool put = !get && !remove && femu_slice_eq(method, femu_slice_from_cstr("PUT"));
  bool targeted = get && svc->storage_targets != NULL;
  uint32_t action = femu_storage_rule_action(get, remove, put, targeted, get && !targeted && svc->storage_rules != NULL);
  if (action >= 1U && action <= 3U) {
    if (action == 1U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":true,\"source\":null,\"targeted\":true}");
    }
    if (action == 2U) {
      return ST_RULES_REPLY(200U, "{\"loaded\":false,\"source\":null,\"targeted\":false}");
    }
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, femu_storage_wire_size(64U, svc->storage_rules_source_len, 1U, SIZE_MAX));
    (void)femu_sbuf_puts(&b, "{\"loaded\":true,\"source\":");
    (void)femu_sbuf_put_json_str(
        &b, femu_slice_from_bytes((const uint8_t *)svc->storage_rules_source, svc->storage_rules_source_len));
    (void)femu_sbuf_puts(&b, ",\"targeted\":false}");
    femu_slice_t out;
    if (!femu_sbuf_finish_arena(&b, &out)) return ST_RULES_REPLY(500U, "{\"error\":{\"code\":500,\"message\":\"INTERNAL\"}}");
    return st_rules_route_reply(200U, out, out_status, out_reason, out_content_type, out_body);
  }
  if (action == 4U) {
    (void)femu_services_set_storage_rules(svc, femu_slice_from_cstr(""), NULL, NULL);
    return ST_RULES_REPLY(200U, "{\"loaded\":false}");
  }
  if (action == 0U) {
    return ST_RULES_REPLY(404U, "{\"error\":{\"code\":404,\"message\":\"NOT_FOUND\"}}");
  }
  femu_json_val_t root;
  const femu_json_val_t *src = NULL;
  if (femu_json_parse(body, arena, &root) == FEMU_JSON_OK && root.kind == FEMU_JSON_OBJECT) {
    src = femu_json_object_get(&root, femu_slice_from_cstr("source"));
  }
  bool supplied = src != NULL && src->kind == FEMU_JSON_STRING;
  uint32_t text = femu_storage_rule_text(true, supplied, supplied ? src->u.str_val.len : 0U);
  if (text == 1U) {
    return ST_RULES_REPLY(400U, "{\"error\":{\"code\":400,\"message\":\"INVALID_ARGUMENT : body.source (rules text) is required\"}}");
  }
  /* An empty source is not a ruleset (DELETE unloads). */
  uint32_t line = 0U, col = 0U;
  femu_cel_err_t cerr = text == 2U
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
  static const char *const k_suffixes[] = {".appspot.com", ".firebasestorage.app"};
  for (size_t i = 0U; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); i++) {
    size_t n = strlen(k_suffixes[i]);
    if (!femu_fs_proper_suffix(bucket.ptr, bucket.len, (const uint8_t *)k_suffixes[i], n)) continue;
    *out_proj = femu_slice_from_bytes(bucket.ptr, bucket.len - n);
    return true;
  }
  return false;
}

bool femu_storage_managed_bucket_exists(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                        femu_arena_t *arena) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  uint32_t scope = femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project),
                                              def || femu_storage_bucket_violation(bucket) == NULL, true);
  if (scope != 2U) return scope == 1U;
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
    int64_t value = v->kind == FEMU_JSON_INT64 ? v->u.int64_val : 0;
    uint64_t n;
    if (!femu_storage_restore_number(v->kind, value, i == 2U, m->size, &n)) return false;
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
    if (token->kind != FEMU_JSON_STRING) return false;
    size_t at;
    size_t next = femu_storage_join_token(used, i != 0U, token->u.str_val.len, &at);
    if (next == 0U) return false;
    if (at != used) joined[used] = ',';
    femu_storage_restore_copy(joined, at, token->u.str_val.ptr, token->u.str_val.len);
    used = next;
  }
  m->download_tokens = femu_slice_from_bytes(joined, used);
  return true;
}

static bool se_put_batch(femu_services_t *svc, femu_slice_t project, femu_slice_t bucket,
                                    const femu_slice_t *object_names, const femu_slice_t *bodies, size_t count,
                                    femu_i128_t now, femu_arena_t *arena, const femu_json_val_t *metadata) {
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  bool owned = def && femu_slice_eq(owner_proj, project);
  if (femu_storage_managed_scope(def, owned, (!def || owned) && femu_storage_bucket_violation(bucket) == NULL, false) == 0U) return false;
  if (count == 0U) return true;
  uint64_t obj_limit = femu_storage_spool_limit(svc->profile.storage_max_object_bytes, FEMU_MAX_STORAGE_OBJ_BYTES);
  for (size_t i = 0U; i < count; i++) {
    uint32_t item = femu_storage_managed_item(se_object_name_violation(object_names[i]) == NULL, (uint64_t)bodies[i].len, obj_limit, i != 0U);
    if (item == 0U) return false;
    if (item == 1U) continue;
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
  size_t written = 0U;
  for (; written < count; written++) {
    size_t i = written;
    se_obj_meta_t m;
    memset(&m, 0, sizeof(m));
    m.bucket = bucket;
    m.name = object_names[i];
    m.content_type = femu_slice_from_cstr("application/octet-stream");
    if (!se_finish_new(&c, &m, bodies[i]) || (metadata && !se_restore_metadata(&c, &m, metadata))) {
      break;
    }
    femu_slice_t key, stored;
    if (!build_storage_key(m.bucket, m.name, arena, &key) || !se_serialize_stored(&m, arena, &stored)) {
      break;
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
        break;
      }
      prev.blob = (se_blob_t *)attachment;
      if (prev.generation != m.generation) {
        if (!se_prepare_archive(&c, &prev, &archived, &version_key, &version_record)) {
          break;
        }
        archive = true;
      }
    }
    uint32_t quota = femu_storage_quota_mode(stored_limit, archive, true);
    if (quota != 0U) {
      uint64_t freed = quota == 1U ? femu_storage_quota_key_size(&staged, key) : 0U;
      if (!femu_storage_quota_admits(stored_limit, femu_storage_quota_stored_bytes(&staged), freed, m.size)) {
        break;
      }
    }
    if (m.spill_bytes.len > 0U) {
      m.blob = se_blob_write(m.spill_bytes);
      if (m.blob == NULL) {
        break;
      }
    }
    bool ok = se_put_with_archive(&staged, key, stored, m.blob, version_key, version_record,
                                  archive ? archived.blob : NULL, archive, true, false);
    if (m.blob != NULL) se_blob_release(&m.blob->attachment);
    if (!ok) {
      break;
    }
    svc->next_storage_gen = femu_storage_batch_generation(svc->next_storage_gen, m.generation);
  }

  bool adopt;
  svc->next_storage_gen = femu_storage_batch_finish(written, count, saved_gen, svc->next_storage_gen, &adopt);
  if (adopt) femu_btree_adopt_fork(&svc->storage_store, &staged);
  else femu_btree_destroy(&staged);
  return adopt;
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
  femu_slice_t owner_proj = {0};
  bool def = st_default_bucket_project(bucket, &owner_proj);
  if (femu_storage_managed_scope(def, def && femu_slice_eq(owner_proj, project), true, false) == 0U) {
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
  if (!se_load(&c, false, 0ULL, bucket, object_name, &m, &found)) return false;
  bool large;
  if (!femu_storage_managed_read(found, found ? m.size : 0ULL, max_bytes, &large)) {
    *out_found = found;
    if (out_too_large != NULL) *out_too_large = large;
    return true;
  }
  if (!se_object_bytes(&c, &m, out_bytes)) return false;
  *out_found = true;
  return true;
}
