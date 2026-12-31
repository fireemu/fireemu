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
#include "femu_storage_batch.h"
#include "femu_storage_answers.h"
#include "femu_storage_lifecycle.h"
#include "femu_capacity.h"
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
#include "femu_storage_parity.h"
#include "femu_storage_inflate_plan.h"
#include "femu_storage_bucket_place.h"
#include "femu_storage_form_scan.h"
#include "femu_storage_versions_scan.h"
#include "femu_storage_md5.h"
#include "femu_storage_config.h"
#include "femu_storage_xml.h"
#include "femu_storage_disposition.h"
#include "femu_storage_versions.h"
#include "femu_storage_fields.h"
#include "femu_storage_glob.h"
#include "femu_storage_pal.h"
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
#include "femu_storage_retention.h"
#include "femu_clock_age.h"
#include "femu_hub.h"
#include "femu_storage_conditions.h"
#include "femu_storage_base64_loose.h"
#include "femu_storage_percent.h"
#include "femu_storage_requests.h"
#include "femu_svc_text_out.h"
#include "femu_text_slice.h"

_Static_assert(FEMU_MAX_STORAGE_OBJ_BYTES == FEMU_STORAGE_CONFIG_DEFAULT_OBJECT_BYTES,
               "the enforced default is the one `config show` reports");

#include <ctype.h>
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include "femu_ref.h"
#include <unistd.h>
#include <stdarg.h>

_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_STRING == 4 &&
               FEMU_JSON_OBJECT == 6, "Storage metadata JSON kinds");

_Static_assert(FEMU_ST_UPLOAD_FREE == 0 && FEMU_ST_UPLOAD_ACTIVE == 1 && FEMU_ST_UPLOAD_FINAL == 2 &&
               FEMU_ST_UPLOAD_CANCELLED == 3 && FEMU_ST_UPLOAD_DENIED == 4 && FEMU_ST_UPLOAD_INVALIDATED == 5, "Storage upload state codes");

struct femu_storage_blob {
  femu_btree_attachment_t attachment;
  femu_ref_t references;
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
  for (size_t i = 0U; i < svc->upload_capacity; i++) {
    storage_free_upload_slot(svc, &svc->uploads[i]);
  }
  free(svc->uploads);
  svc->uploads = NULL;
  svc->upload_capacity = 0U;
  svc->retained_upload_bytes = 0U;
  svc->retained_upload_spill_bytes = 0U;
}

void femu_storage_clear_uploads_of(femu_services_t *svc, bool (*owns)(void *, femu_slice_t bucket), void *ctx) {
  for (size_t i = 0U; i < svc->upload_capacity; i++) {
    femu_storage_upload_t *u = &svc->uploads[i];
    if (u->state == FEMU_ST_UPLOAD_FREE) continue;
    if (owns(ctx, femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len))) storage_free_upload_slot(svc, u);
  }
}

/* Drops the resumable sessions, finished ones included, that began more than seven days of virtual time ago, so an
 * abandoned one gives its slot and bytes back before a new one is refused. XML multipart uploads (ids that start with
 * `x`) have no such lifetime in Cloud Storage and stay. */
static void storage_expire_uploads(femu_services_t *svc, femu_i128_t now) {
  if (svc->upload_capacity == 0U || !femu_clock_aged(svc->uploads_oldest_ns, now, FEMU_STORAGE_UPLOAD_LIFETIME_NS)) return;
  femu_i128_t oldest = now;
  for (size_t i = 0U; i < svc->upload_capacity; i++) {
    femu_storage_upload_t *u = &svc->uploads[i];
    if (u->state == FEMU_ST_UPLOAD_FREE || u->upload_id[0] == 'x') continue;
    if (femu_clock_aged(u->created_at_ns, now, FEMU_STORAGE_UPLOAD_LIFETIME_NS)) storage_free_upload_slot(svc, u);
    else if (femu_i128_cmp(u->created_at_ns, oldest) < 0) oldest = u->created_at_ns;
  }
  svc->uploads_oldest_ns = oldest;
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
  if (s.ptr == NULL || s.len == 0U) return femu_slice_from_bytes(NULL, 0U);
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
  uint64_t component_count;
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
  uint32_t temporary_hold, event_hold;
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
  const femu_json_val_t *count = femu_json_object_get(jobj, femu_slice_from_cstr("componentCount"));
  if (count && count->kind == FEMU_JSON_INT64 && count->u.int64_val > 0) out->component_count = (uint64_t)count->u.int64_val;
  out->multipart = st_str_member(jobj, "multipartTag", &tag) && tag.len != 0;
  st_str_member(jobj, "storageClass", &out->storage_class);
  out->event_encoding_present = st_str_member(jobj, "contentEncoding", &out->content_encoding);
  out->event_language_present = st_str_member(jobj, "contentLanguage", &out->content_language);
  st_str_member(jobj, "cacheControl", &out->cache_control);
  out->event_cache_present = se_load_flag(jobj, "gcsEmptyCacheControl");
  st_str_member(jobj, "crc32c", &out->crc32c_b64);
  st_str_member(jobj, "etag", &out->etag);
  if (femu_json_object_get(jobj, femu_slice_from_cstr("temporaryHold")))
    out->temporary_hold = se_load_flag(jobj, "temporaryHold") ? 2U : 1U;
  if (femu_json_object_get(jobj, femu_slice_from_cstr("eventBasedHold")))
    out->event_hold = se_load_flag(jobj, "eventBasedHold") ? 2U : 1U;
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
  if (include_data_b64 || is_gcs_kind) {
    if (m->temporary_hold) (void)femu_sbuf_puts(&b, m->temporary_hold == 2U ? ",\"temporaryHold\":true" : ",\"temporaryHold\":false");
    if (m->event_hold) (void)femu_sbuf_puts(&b, m->event_hold == 2U ? ",\"eventBasedHold\":true" : ",\"eventBasedHold\":false");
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

static void st_put_components(femu_sbuf_t *b, uint64_t count) {
  if (count) {
    char field[48];
    int length = snprintf(field, sizeof(field), ",\"componentCount\":%" PRIu64, count);
    (void)femu_sbuf_put(b, field, femu_storage_format_length(length, sizeof(field)));
  }
}

static bool serialize_storage_event_obj_json(const st_obj_meta_t *m,
                                             femu_slice_t md5_b64,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  uint32_t source = femu_storage_digest_source(m->multipart || m->component_count, md5_b64.len, m->data_b64.len);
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
  st_put_components(&b, m->component_count);
  if (!m->multipart && !m->component_count) {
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

static bool merge_download_tokens_csv(femu_slice_t existing, size_t limit,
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
      if (count >= limit) break;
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
  const femu_json_val_t *temporary = femu_json_object_get(doc, femu_slice_from_cstr("temporaryHold"));
  const femu_json_val_t *event = femu_json_object_get(doc, femu_slice_from_cstr("eventBasedHold"));
  bool t = temporary && temporary->kind == FEMU_JSON_BOOL;
  bool e = event && event->kind == FEMU_JSON_BOOL;
  uint32_t th = femu_storage_patch_hold(m->temporary_hold, temporary != NULL, t, t && temporary->u.bool_val);
  uint32_t eh = femu_storage_patch_hold(m->event_hold, event != NULL, e, e && event->u.bool_val);
  if (th == 3U || eh == 3U) return false;
  m->temporary_hold = th;
  m->event_hold = eh;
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
          if (!merge_download_tokens_csv(io_meta->download_tokens, SIZE_MAX, mv->u.str_val, arena, &io_meta->download_tokens)) {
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
                                      bool optional_media, bool *out_typed, bool *out_media_typed) {
  *out_meta_body = femu_slice_from_cstr("");
  *out_part1_ct = femu_slice_from_cstr("");
  *out_media_body = femu_slice_from_bytes((const uint8_t *)"", 0U);

  uint8_t delim[80];
  delim[0] = '-';
  delim[1] = '-';
  memcpy(delim + 2U, boundary.ptr, boundary.len);
  size_t dlen = 2U + boundary.len;

  /* Locate up to 3 boundary lines (Part 0 start, Part 1 start, closing `--boundary--`) in O(N) */
  bool lf[4];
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
    lf[bcnt] = optional_media && line_break == 2U;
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
    pe = femu_storage_framed_end(lf[pk], pe, bpos[pk + 1U]);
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
  if (out_typed != NULL) *out_typed = femu_storage_multipart_typed(typed[0], typed[1], optional_media);
  if (out_media_typed != NULL) *out_media_typed = typed[1];
  return true;
}

#ifndef FEMU_NO_ZLIB
#define STORAGE_INFLATE_CHUNK (64U * 1024U)

/* Expands the gzip members of `raw` into `dst`, or only counts what they expand to when `dst` is NULL. `*total` never
 * passes `limit` by more than one byte, so `dst` has room for `limit + 1`. Returns 200, 400 for a damaged or truncated
 * body, 413 past the limit, or 500 without memory. */
static uint16_t storage_gunzip(femu_slice_t raw, uint64_t limit, uint8_t *dst, uint64_t *total) {
  uint8_t scratch[STORAGE_INFLATE_CHUNK];
  z_stream stream;
  memset(&stream, 0, sizeof(stream));
  *total = 0ULL;
  if (inflateInit2(&stream, 16 + MAX_WBITS) != Z_OK) return 500U;
  size_t at = 0U;
  uint32_t step;
  do {
    size_t feed = femu_storage_inflate_feed(raw.len - at, STORAGE_INFLATE_CHUNK);
    size_t room = femu_storage_inflate_room(*total, limit, STORAGE_INFLATE_CHUNK);
    stream.next_in = (Bytef *)(uintptr_t)(raw.ptr + at);
    stream.avail_in = (uInt)feed;
    stream.next_out = dst != NULL ? dst + *total : scratch;
    stream.avail_out = (uInt)room;
    int code = inflate(&stream, Z_NO_FLUSH);
    size_t made = room - stream.avail_out;
    feed -= stream.avail_in;
    at += feed;
    *total += made;
    if (code == Z_MEM_ERROR) {
      (void)inflateEnd(&stream);
      return 500U;
    }
    step = femu_storage_inflate_step(code != Z_OK && code != Z_STREAM_END && code != Z_BUF_ERROR, code == Z_STREAM_END,
                                     feed > 0U || made > 0U, at == raw.len, *total > limit);
    if (step == 2U && inflateReset(&stream) != Z_OK) step = 3U;
  } while (step == 0U || step == 2U);
  (void)inflateEnd(&stream);
  return step == 1U ? 200U : step == 4U ? 413U : 400U;
}
#endif

/* The body of an upload or a metadata document: the request's own, or what it expands to under
 * `Content-Encoding: gzip`, as the Java client sends `storage.create(info, bytes)` and `storage.update(info)`. The first pass counts, so
 * memory is taken only for a body within the limit and never for more than it holds. Returns 200, or the status of the
 * refusal (`*out_why` says why): 400, 413, 415 in a build without zlib, 500 without memory. */
static uint16_t storage_request_body(const femu_http1_req_t *req, uint64_t object_limit, femu_arena_t *arena,
                                       femu_slice_t *out, const char **out_why) {
  femu_slice_t coding = femu_slice_from_cstr("");
  bool named = femu_http1_get_header(req, "content-encoding", &coding) && ascii_ieq_cstr(coding, "gzip");
  *out = req->body;
  *out_why = "";
  if (req->body.len == 0U || !femu_storage_gzip_body(named, req->body.ptr, req->body.len)) return 200U;
#ifdef FEMU_NO_ZLIB
  (void)object_limit;
  (void)arena;
  *out_why = "gzip request bodies are not supported in this build";
  return 415U;
#else
  uint64_t total = 0ULL, again = 0ULL;
  uint16_t status = storage_gunzip(req->body, femu_storage_inflate_limit(object_limit), NULL, &total);
  if (status == 200U) {
    uint8_t *bytes = total < SIZE_MAX ? (uint8_t *)femu_arena_alloc(arena, (size_t)total + 1U) : NULL;
    status = bytes == NULL ? 500U : storage_gunzip(req->body, total, bytes, &again);
    if (status == 200U) *out = femu_slice_from_bytes(bytes, (size_t)again);
  }
  *out_why = status == 413U ? "object too large" : status == 400U ? "invalid gzip request body" : "";
  return status;
#endif
}

/* How the shared port read a multipart body: 200, or the refusal's status and message. */
typedef struct {
  uint16_t status;
  const char *why;
} storage_parts_t;

static storage_parts_t storage_multipart_parts(const femu_http1_req_t *req, uint64_t object_limit, femu_slice_t boundary,
                                               femu_arena_t *arena, femu_slice_t *meta, femu_slice_t *media_type,
                                               femu_slice_t *media) {
  femu_slice_t whole;
  storage_parts_t parts;
  parts.status = storage_request_body(req, object_limit, arena, &whole, &parts.why);
  if (parts.status == 200U && !parse_multipart_two_parts(whole, boundary, meta, media_type, media, false, NULL, NULL)) {
    parts.status = 400U;
    parts.why = "Malformed multipart/related payload";
  }
  return parts;
}

static bool storage_refuse_parts(bool is_gcs, femu_arena_t *arena, const storage_parts_t *parts, uint16_t *out_status,
                                 const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  switch (parts->status) {
    case 413U:
      return reply_storage_err(is_gcs, arena, 413U, "Payload Too Large", "uploadTooLarge", parts->why, out_status, out_reason,
                               out_content_type, out_body);
    case 415U:
      return reply_storage_err(is_gcs, arena, 415U, "Unsupported Media Type", "invalid", parts->why, out_status, out_reason,
                               out_content_type, out_body);
    case 500U:
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    default:
      return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid", parts->why, out_status, out_reason,
                               out_content_type, out_body);
  }
}

/* --- Commit Object Helper (Shared by Raw, Multipart, & Resumable Finalize) --- */


static bool commit_storage_object(femu_services_t *svc,
                                  bool is_gcs,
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
  if ((uint64_t)media_bytes.len > femu_storage_object_limit(&svc->profile)) {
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
  femu_st_bucket_conf_t conf;
  femu_slice_t conf_key, stored;
  femu_st_bucket_conf_init(&conf);
  if (!femu_st_bucket_conf_key(bucket, arena, &conf_key) ||
      (femu_btree_get(&svc->storage_store, conf_key, &stored) && !femu_st_bucket_conf_parse(stored, arena, &conf))) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }
  next_m.event_hold = femu_storage_initial_hold(next_m.event_hold, conf.default_hold);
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
                                                      femu_services_bucket_project(svc, bucket),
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

  if (femu_storage_hold(ex_meta.temporary_hold, ex_meta.event_hold))
    return reply_storage_err(is_gcs, arena, 403U, "Forbidden", "forbidden", "Object is under active hold.",
                             out_status, out_reason, out_ct, out_body);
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
                                                      femu_services_bucket_project(svc, bucket),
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

static femu_storage_upload_t *alloc_upload_slot(femu_services_t *svc, bool is_gcs, femu_i128_t now) {
  size_t index = svc->upload_capacity;
  for (size_t i = 0U; i < svc->upload_capacity; i++) {
    femu_st_upload_state_t state = svc->uploads[i].state;
    index = femu_storage_slot_step(i, index, svc->upload_capacity, state);
    if (state == FEMU_ST_UPLOAD_FREE) break;
  }
  if (svc->upload_capacity == 0U || femu_i128_cmp(now, svc->uploads_oldest_ns) < 0) svc->uploads_oldest_ns = now;
  if (index == svc->upload_capacity) {
    /* Preserve the original window of completed sessions for status queries. */
    size_t next = index ? femu_capacity_next(index, FEMU_MAX_STORAGE_UPLOADS) : 32U;
    if (next <= index) return NULL;
    femu_storage_upload_t *grown = realloc(svc->uploads, next * sizeof(*grown));
    if (!grown) return NULL;
    memset(grown + index, 0, (next - index) * sizeof(*grown));
    svc->uploads = grown;
    svc->upload_capacity = next;
  }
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
  slot->created_at_ns = now;
  return slot;
}

static femu_storage_upload_t *find_upload_slot(femu_services_t *svc, bool is_gcs, femu_slice_t id, femu_slice_t bucket) {
  for (size_t i = 0U; i < svc->upload_capacity; i++) {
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

  storage_expire_uploads(svc, now);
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
    return handle_storage_list(svc, is_gcs, qp, bucket, enforce_st_rules,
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
        if (decl_len > femu_storage_object_limit(&svc->profile)) {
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

      femu_storage_upload_t *u = alloc_upload_slot(svc, false, now);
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
      if (!femu_auth_extract_storage_bearer(svc, saved_hdr, now, arena, &eff_auth, &eff_admin)) {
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
          (uint64_t)u->received, off_val, (uint64_t)req->body.len, femu_storage_object_limit(&svc->profile), &next_rec);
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
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, femu_storage_object_limit(&svc->profile));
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

      femu_storage_upload_t *u = alloc_upload_slot(svc, true, now);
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
      /* An active probe finalizes when `bytes STAR/N` matches the received byte count, otherwise reports progress. */
      do_finalize = femu_storage_probe_finalizes(u->state, has_cr, cr_form == 1U, is_star_zero,
                                                 has_tot, tot, u->has_declared_total, (uint64_t)u->received, req->body.len);
    } else if (!has_cr || is_star_zero) {
      uint32_t whole = femu_storage_compat_whole(is_star_zero, u->received, req->body.len,
                                                femu_storage_object_limit(&svc->profile),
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
          femu_storage_object_limit(&svc->profile), &next_rec, &is_fin);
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
        upload_append_result_t appended = upload_append_bytes(svc, u, req->body, femu_storage_object_limit(&svc->profile));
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
      femu_slice_t no308 = femu_slice_from_cstr("");
      if (femu_http1_get_header(req, "x-guploader-no-308", &no308)) {
        femu_slice_t trimmed = trim_ascii_ws(no308);
        if (femu_storage_no_308_value(trimmed.ptr, trimmed.len)) {
          push_extra_hdr(&out_extra_hdrs[*out_extra_hdr_count], out_extra_hdr_count,
                         femu_slice_from_cstr("X-Http-Status-Code-Override"),
                         femu_slice_from_cstr("308"));
          *out_status = 200U;
          *out_reason = "OK";
          *out_content_type = NULL;
          *out_body = femu_slice_from_bytes(NULL, 0U);
          return true;
        }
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
    storage_parts_t parts = storage_multipart_parts(req, femu_storage_object_limit(&svc->profile), boundary, arena,
                                                    &meta_part, &part1_ct, &media_part);
    if (parts.status != 200U) {
      return storage_refuse_parts(is_gcs, arena, &parts, out_status, out_reason, out_content_type, out_body);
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
    return commit_storage_object(svc, is_gcs, bucket, obj_name, media_part,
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
    return commit_storage_object(svc, is_gcs, bucket, obj_name, req->body,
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

  const femu_cel_val_t *existing_resource = ex_found ? &ex_cel : NULL;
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
                               "Invalid header or hold metadata value", out_status, out_reason, out_content_type, out_body);
    }

    const femu_json_val_t *jm = femu_json_object_get(&jpatch, femu_slice_from_cstr("metadata"));
    if (jm != NULL) {
      if (jm->kind == FEMU_JSON_NULL) {
        patched.download_tokens.len = femu_storage_inherited_tokens(3U, is_gcs, patched.download_tokens.len);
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
          bool token = femu_slice_eq(mk, femu_slice_from_cstr("firebaseStorageDownloadTokens"));
          patched.download_tokens.len = femu_storage_inherited_tokens(0U, token, patched.download_tokens.len);
          uint32_t action = femu_storage_custom_action(mv->kind, token);
          if (action == 0U) continue;
          if (action == 1U) {
            return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                     "Custom metadata values must be strings or null",
                                     out_status, out_reason, out_content_type, out_body);
          }
          if (action == 2U) {
            if (!merge_download_tokens_csv(
                    patched.download_tokens, 32U, mv->u.str_val, arena, &patched.download_tokens)) {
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
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), femu_services_bucket_project(svc, bucket),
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
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), femu_services_bucket_project(svc, bucket),
                                                        FEMU_CEL_METHOD_GET,
                                                        segs, scnt, false, auth, now, ex_found,
                                                        existing_resource, false, false, NULL, arena, &allowed);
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
      bool evaluated = femu_services_eval_storage_rules(svc, femu_services_storage_ruleset(svc, bucket), femu_services_bucket_project(svc, bucket),
                                                        FEMU_CEL_METHOD_DELETE,
                                                        segs, scnt, false, auth, now, ex_found,
                                                        existing_resource, false, false, NULL, arena, &allowed);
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
    if (femu_storage_hold(ex_meta.temporary_hold, ex_meta.event_hold))
      return reply_storage_err(is_gcs, arena, 403U, "Forbidden", "forbidden", "Object is under active hold.",
                               out_status, out_reason, out_content_type, out_body);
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


#include "femu_storage_strict_core.inc"
#include "femu_storage_strict_ops.inc"
