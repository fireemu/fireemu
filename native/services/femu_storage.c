#include "femu_services_internal.h"

#include <ctype.h>

/* --- Storage Session Cleanup --- */

static void storage_release_upload_buf(femu_services_t *svc, femu_storage_upload_t *u) {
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
  v = femu_json_object_get(jobj, femu_slice_from_cstr("contentType"));
  if (v != NULL && v->kind == FEMU_JSON_STRING && v->u.str_val.len > 0U) out->content_type = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("contentDisposition"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->content_disposition = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("contentEncoding"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->content_encoding = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("contentLanguage"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->content_language = v->u.str_val;
  v = femu_json_object_get(jobj, femu_slice_from_cstr("cacheControl"));
  if (v != NULL && v->kind == FEMU_JSON_STRING) out->cache_control = v->u.str_val;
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
  if (m->content_disposition.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"contentDisposition\":");
    (void)femu_sbuf_put_json_str(&b, m->content_disposition);
  }
  if (m->content_encoding.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"contentEncoding\":");
    (void)femu_sbuf_put_json_str(&b, m->content_encoding);
  }
  if (m->content_language.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"contentLanguage\":");
    (void)femu_sbuf_put_json_str(&b, m->content_language);
  }
  if (m->cache_control.len > 0U) {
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
    (void)femu_sbuf_puts(&b, ",\"dataB64\":");
    (void)femu_sbuf_put_json_str(&b, m->data_b64);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out_json);
}

static void st_md5_digest(const uint8_t *msg, size_t len, uint8_t out16[16]) {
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
  uint32_t a0 = 0x67452301U, b0 = 0xefcdab89U, c0 = 0x98badcfeU, d0 = 0x10325476U;
  size_t total_blocks = ((len + 8U) / 64U) + 1U;
  uint64_t bit_len = (uint64_t)len * 8ULL;
  for (size_t blk = 0U; blk < total_blocks; blk++) {
    uint8_t chunk[64];
    memset(chunk, 0, sizeof(chunk));
    size_t off = blk * 64U;
    for (size_t j = 0U; j < 64U; j++) {
      if (off + j < len) {
        chunk[j] = msg[off + j];
      } else if (off + j == len) {
        chunk[j] = 0x80U;
      }
    }
    if (blk + 1U == total_blocks) {
      for (size_t j = 0U; j < 8U; j++) {
        chunk[56U + j] = (uint8_t)((bit_len >> (j * 8U)) & 0xFFU);
      }
    }
    uint32_t m32[16];
    for (size_t j = 0U; j < 16U; j++) {
      m32[j] = (uint32_t)chunk[j * 4U] | ((uint32_t)chunk[j * 4U + 1U] << 8U) |
               ((uint32_t)chunk[j * 4U + 2U] << 16U) | ((uint32_t)chunk[j * 4U + 3U] << 24U);
    }
    uint32_t a = a0, b = b0, c = c0, d = d0;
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
    a0 += a; b0 += b; c0 += c; d0 += d;
  }
  uint32_t st[4] = {a0, b0, c0, d0};
  for (size_t i = 0U; i < 4U; i++) {
    out16[i * 4U] = (uint8_t)(st[i] & 0xFFU);
    out16[i * 4U + 1U] = (uint8_t)((st[i] >> 8U) & 0xFFU);
    out16[i * 4U + 2U] = (uint8_t)((st[i] >> 16U) & 0xFFU);
    out16[i * 4U + 3U] = (uint8_t)((st[i] >> 24U) & 0xFFU);
  }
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

static void st_format_obj_time_ms(femu_slice_t ts, char out[40]) {
  femu_i128_t inst = femu_i128_zero();
  if (ts.len == 0U || !femu_parse_rfc3339(ts, &inst, NULL)) {
    strcpy(out, "1970-01-01T00:00:00.000Z");
    return;
  }
  char full[40];
  size_t n = 0U;
  if (femu_format_rfc3339(inst, false, full, &n) != FEMU_CLOCK_OK || n == 0U) {
    strcpy(out, "1970-01-01T00:00:00.000Z");
    return;
  }
  full[n] = '\0';
  char *dot = strchr(full, '.');
  if (!dot) {
    if (n >= 1U && full[n - 1U] == 'Z') full[n - 1U] = '\0';
    snprintf(out, 40U, "%.34s.000Z", full);
    return;
  }
  *dot = '\0';
  const char *frac = dot + 1;
  char f3[4] = {'0', '0', '0', '\0'};
  for (int i = 0; i < 3 && frac[i] != '\0' && frac[i] != 'Z'; i++) f3[i] = frac[i];
  snprintf(out, 40U, "%.34s.%sZ", full, f3);
}

static bool serialize_storage_event_obj_json(const st_obj_meta_t *m,
                                             femu_arena_t *arena,
                                             femu_slice_t *out_json) {
  femu_slice_t raw_bytes = femu_slice_from_bytes(NULL, 0U);
  if (m->data_b64.len > 0U) {
    (void)femu_base64_std_decode(m->data_b64, arena, &raw_bytes);
  }
  uint8_t md5_raw[16];
  st_md5_digest(raw_bytes.ptr, raw_bytes.len, md5_raw);
  femu_slice_t md5_b64 = femu_slice_from_cstr("");
  (void)femu_base64_std_encode(femu_slice_from_bytes(md5_raw, 16U), arena, &md5_b64);

  char tc_ms[40], up_ms[40], gen_buf[32], mgen_buf[32], sz_buf[32];
  st_format_obj_time_ms(m->time_created, tc_ms);
  st_format_obj_time_ms(m->updated.len > 0U ? m->updated : m->time_created, up_ms);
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
  (void)femu_sbuf_puts(&b, ",\"storageClass\":\"STANDARD\",\"size\":\"");
  (void)femu_sbuf_puts(&b, sz_buf);
  (void)femu_sbuf_puts(&b, "\",\"md5Hash\":");
  (void)femu_sbuf_put_json_str(&b, md5_b64);
  (void)femu_sbuf_puts(&b, ",\"crc32c\":");
  (void)femu_sbuf_put_json_str(&b, m->crc32c_b64);
  (void)femu_sbuf_puts(&b, ",\"etag\":");
  (void)femu_sbuf_put_json_str(&b, m->etag);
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
  if (m->cache_control.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"cacheControl\":");
    (void)femu_sbuf_put_json_str(&b, m->cache_control);
  }
  if (m->content_disposition.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"contentDisposition\":");
    (void)femu_sbuf_put_json_str(&b, m->content_disposition);
  }
  if (m->content_encoding.len > 0U) {
    (void)femu_sbuf_puts(&b, ",\"contentEncoding\":");
    (void)femu_sbuf_put_json_str(&b, m->content_encoding);
  }
  if (m->content_language.len > 0U) {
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
    } else if (jct->kind == FEMU_JSON_STRING && jct->u.str_val.len > 0U) {
      if (!valid_header_meta_value(jct->u.str_val)) return false;
      io_meta->content_type = jct->u.str_val;
    } else if (jct->kind != FEMU_JSON_STRING) {
      return false;
    }
  }
  static const char *const k_hfields[4] = {
      "contentDisposition", "contentEncoding", "contentLanguage", "cacheControl"};
  femu_slice_t *targets[4] = {
      &io_meta->content_disposition,
      &io_meta->content_encoding,
      &io_meta->content_language,
      &io_meta->cache_control};
  for (size_t i = 0U; i < 4U; i++) {
    const femu_json_val_t *jv = femu_json_object_get(jin, femu_slice_from_cstr(k_hfields[i]));
    if (jv != NULL) {
      if (jv->kind == FEMU_JSON_NULL) {
        *targets[i] = femu_slice_from_cstr("");
      } else if (jv->kind == FEMU_JSON_STRING) {
        if (!valid_header_meta_value(jv->u.str_val)) return false;
        *targets[i] = jv->u.str_val;
      } else {
        return false;
      }
    }
  }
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

static bool parse_multipart_two_parts(femu_slice_t body,
                                      femu_slice_t boundary,
                                      femu_slice_t *out_meta_body,
                                      femu_slice_t *out_part1_ct,
                                      femu_slice_t *out_media_body) {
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
        if (pk == 1U && ascii_ieq_cstr(hn, "content-type")) {
          *out_part1_ct = hv;
        }
      }
    }
    if (pk == 0U) *out_meta_body = femu_slice_from_bytes(rp.ptr + bstart, rp.len - bstart);
    else *out_media_body = femu_slice_from_bytes(rp.ptr + bstart, rp.len - bstart);
  }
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
  if ((uint64_t)media_bytes.len > FEMU_MAX_STORAGE_OBJ_BYTES) {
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

  femu_slice_t ex_event_json = femu_slice_from_bytes(NULL, 0U);
  if (ex_found && svc->on_st_stage_event != NULL &&
      !serialize_storage_event_obj_json(&ex_meta, arena, &ex_event_json)) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  femu_slice_t stored_json, pub_json, ev_pub_json;
  if (!serialize_storage_obj_json(&next_m, true, false, arena, &stored_json) ||
      !serialize_storage_obj_json(&next_m, false, is_gcs, arena, &pub_json) ||
      (svc->on_st_stage_event != NULL &&
       !serialize_storage_event_obj_json(&next_m, arena, &ev_pub_json))) {
    return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_ct, out_body);
  }

  if (svc->on_st_stage_event != NULL) {
    if (ex_found) {
      femu_i128_t ex_tc = now;
      (void)femu_parse_rfc3339(ex_meta.time_created, &ex_tc, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 1U, bucket, obj_name, ex_event_json, ex_tc, false, femu_i128_zero(), now)) {
        if (svc->on_trigger_batch_abort != NULL) svc->on_trigger_batch_abort(svc->trigger_ctx);
        return femu_services_reply_svc_err(
            FEMU_SVC_ERR_RESOURCE_EXHAUSTED, arena, out_status, out_reason, out_ct, out_body);
      }
    }
    if (!svc->on_st_stage_event(
            svc->trigger_ctx, 0U, bucket, obj_name, ev_pub_json, now, false, femu_i128_zero(), now)) {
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
    if (!femu_storage_rules_list_version_ok(femu_cel_get_rules_version(femu_services_storage_ruleset(svc)))) {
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
    if (u->state != FEMU_ST_UPLOAD_FREE && u->is_gcs == is_gcs &&
        u->upload_id_len == id.len &&
        femu_ct_slice_eq(femu_slice_from_bytes((const uint8_t *)u->upload_id, u->upload_id_len), id) &&
        u->bucket_len == bucket.len && memcmp(u->bucket, bucket.ptr, bucket.len) == 0) {
      return u;
    }
  }
  return NULL;
}

static bool upload_append_bytes(femu_services_t *svc, femu_storage_upload_t *u, femu_slice_t chunk, bool *out_over_budget) {
  *out_over_budget = false;
  if (chunk.len == 0U) return true;
  size_t need = u->received + chunk.len;
  if (need > u->cap) {
    size_t ncap = u->cap == 0U ? 4096U : u->cap;
    while (ncap < need) {
      if (ncap > (size_t)FEMU_MAX_STORAGE_OBJ_BYTES / 2U) {
        ncap = (size_t)FEMU_MAX_STORAGE_OBJ_BYTES;
        break;
      }
      ncap *= 2U;
    }
    if (ncap < need) {
      *out_over_budget = true;
      return false;
    }
    size_t delta = ncap - u->cap;
    if (delta > (size_t)FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - svc->retained_upload_bytes) {
      *out_over_budget = true;
      return false;
    }
    uint8_t *nb = (uint8_t *)realloc(u->buf, ncap);
    if (nb == NULL) return false;
    u->buf = nb;
    u->cap = ncap;
    svc->retained_upload_bytes += delta;
  }
  memcpy(u->buf + u->received, chunk.ptr, chunk.len);
  u->received += chunk.len;
  return true;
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

  bool enforce_st_rules = (!is_gcs) && (!admin_bypass) && (femu_services_storage_ruleset(svc) != NULL);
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
        if (decl_len > FEMU_MAX_STORAGE_OBJ_BYTES) {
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
    if (u == NULL) {
      return reply_storage_err(false, arena, 404U, "Not Found", "notFound",
                               "Upload session not found",
                               out_status, out_reason, out_content_type, out_body);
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
          (uint64_t)u->received, off_val, (uint64_t)req->body.len, FEMU_MAX_STORAGE_OBJ_BYTES, &next_rec);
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
        bool over_b = false;
        if (!upload_append_bytes(svc, u, req->body, &over_b)) {
          return over_b ? reply_storage_err(false, arena, 413U, "Payload Too Large", "uploadTooLarge",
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

    bool enf_final = (!eff_admin) && (femu_services_storage_ruleset(svc) != NULL);
    bool ok = commit_storage_object(
        svc,
        false,
        default_project_id,
        femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len),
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
    if (*out_status >= 500U || *out_status == 429U) {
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
    if (u == NULL) {
      return reply_storage_err(true, arena, 404U, "Not Found", "notFound",
                               "Upload session not found",
                               out_status, out_reason, out_content_type, out_body);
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
      if ((uint64_t)req->body.len > FEMU_MAX_STORAGE_OBJ_BYTES) {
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
          FEMU_MAX_STORAGE_OBJ_BYTES, &next_rec, &is_fin);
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
        bool over_b = false;
        if (!upload_append_bytes(svc, u, req->body, &over_b)) {
          return over_b ? reply_storage_err(true, arena, 413U, "Payload Too Large", "uploadTooLarge",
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
    if (*out_status >= 500U || *out_status == 429U) {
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
    if (!parse_multipart_two_parts(req->body, boundary, &meta_part, &part1_ct, &media_part)) {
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
      if (jct->kind == FEMU_JSON_NULL || (jct->kind == FEMU_JSON_STRING && jct->u.str_val.len == 0U)) {
        patched.content_type = femu_slice_from_cstr("application/octet-stream");
      } else if (jct->kind == FEMU_JSON_STRING && valid_header_meta_value(jct->u.str_val)) {
        patched.content_type = jct->u.str_val;
      } else {
        return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                 "Invalid contentType", out_status, out_reason, out_content_type, out_body);
      }
    }
    static const char *const k_hfields[4] = {
        "contentDisposition", "contentEncoding", "contentLanguage", "cacheControl"};
    femu_slice_t *targets[4] = {
        &patched.content_disposition,
        &patched.content_encoding,
        &patched.content_language,
        &patched.cache_control};
    for (size_t i = 0U; i < 4U; i++) {
      const femu_json_val_t *jv = femu_json_object_get(&jpatch, femu_slice_from_cstr(k_hfields[i]));
      if (jv != NULL) {
        if (jv->kind == FEMU_JSON_NULL) {
          *targets[i] = femu_slice_from_cstr("");
        } else if (jv->kind == FEMU_JSON_STRING && valid_header_meta_value(jv->u.str_val)) {
          *targets[i] = jv->u.str_val;
        } else {
          return reply_storage_err(is_gcs, arena, 400U, "Bad Request", "invalid",
                                   "Invalid header metadata value", out_status, out_reason, out_content_type, out_body);
        }
      }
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
      if (!femu_services_eval_storage_rules(svc, default_project_id, FEMU_CEL_METHOD_UPDATE,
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
         !serialize_storage_event_obj_json(&patched, arena, &ev_pub_json))) {
      return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
    }
    if (svc->on_st_stage_event != NULL) {
      femu_i128_t tc_ns = now;
      (void)femu_parse_rfc3339(patched.time_created, &tc_ns, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 2U, bucket, obj_name, ev_pub_json, tc_ns, false, femu_i128_zero(), now)) {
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
      if (!femu_services_eval_storage_rules(svc, default_project_id, FEMU_CEL_METHOD_GET,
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
      if (!femu_services_eval_storage_rules(svc, default_project_id, FEMU_CEL_METHOD_DELETE,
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
      if (!serialize_storage_event_obj_json(&ex_meta, arena, &del_ev_json)) {
        return femu_services_reply_svc_err(FEMU_SVC_ERR_OOM, arena, out_status, out_reason, out_content_type, out_body);
      }
      femu_i128_t tc_ns = now;
      (void)femu_parse_rfc3339(ex_meta.time_created, &tc_ns, NULL);
      if (!svc->on_st_stage_event(
              svc->trigger_ctx, 1U, bucket, obj_name, del_ev_json, tc_ns, false, femu_i128_zero(), now)) {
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
