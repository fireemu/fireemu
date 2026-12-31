/* Included after the XML authentication helpers. Each live XML slot owns one append-only spill file.
 * A part becomes visible by replacing its index entry only after the complete write succeeds. */
#include "femu_storage_mpu_pal.h"
#include "femu_storage_mpu_rules.h"
#define MPU_NS " xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\""

typedef struct {
  size_t offset, length;
  char modified[40], tag[35];
} se_mpu_part_t;

typedef struct {
  char initiated[40];
  const char *storage_class;
  /* Index zero is the sentinel used when validating the first part. */
  size_t slots;
  se_mpu_part_t parts[];
} se_mpu_t;

static bool mpu_bad(se_ctx_t *c, const char *code) {
  return se_xml_error_text(c, 400U, code, "Invalid argument.", NULL);
}

static void mpu_begin(se_ctx_t *c, femu_sbuf_t *b, const char *root) {
  femu_sbuf_init(b, c->arena, 512U);
  femu_sbuf_puts(b, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><");
  femu_sbuf_puts(b, root);
  femu_sbuf_puts(b, MPU_NS ">");
}

static void mpu_element(se_ctx_t *c, femu_sbuf_t *b, const char *key, femu_slice_t value) {
  femu_sbuf_puts(b, "<");
  femu_sbuf_puts(b, key);
  femu_sbuf_puts(b, ">");
  femu_slice_t escaped = femu_storage_xml_escape(value, c->arena);
  if (!escaped.ptr) {
    b->oom = true;
    return;
  }
  se_sbuf_slice(b, escaped);
  femu_sbuf_puts(b, "</");
  femu_sbuf_puts(b, key);
  femu_sbuf_puts(b, ">");
}

/* Numbers are formatted on the stack: an arena failure must not become an empty element. */
static void mpu_number(se_ctx_t *c, femu_sbuf_t *b, const char *key, uint64_t value) {
  char text[24];
  int n = snprintf(text, sizeof(text), "%" PRIu64, value);
  if (n < 0 || (size_t)n >= sizeof(text)) {
    b->oom = true;
    return;
  }
  mpu_element(c, b, key, femu_slice_from_bytes((const uint8_t *)text, (size_t)n));
}

static bool mpu_reply(se_ctx_t *c, femu_sbuf_t *b, const char *end) {
  femu_slice_t xml;
  femu_sbuf_puts(b, end);
  if (!femu_sbuf_finish_arena(b, &xml))
    return se_oom(c);
  return se_reply(c, 200U, "application/xml", xml);
}

static bool mpu_active(const femu_storage_upload_t *u, femu_slice_t bucket) {
  bool active = u->state == FEMU_ST_UPLOAD_ACTIVE;
  return mpu_active_slot(active, active ? (uint8_t)u->upload_id[0] : 0U) &&
         femu_slice_eq(femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len), bucket);
}

static bool mpu_text(femu_slice_t v) { return femu_utf8_validate(v.ptr, v.len) && !femu_utf8_has_control_char(v); }

static const char *mpu_storage_class(se_ctx_t *c) {
  static const char *const classes[] = {"STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE", "MULTI_REGIONAL", "REGIONAL"};
  femu_slice_t value;
  bool present = se_hdr(c, "x-goog-storage-class", &value);
  int mode = mpu_class_mode(present, present && se_fwd(c, "x-goog-storage-class", &value));
  if (mode == MPU_CLASS_DEFAULT) return "STANDARD";
  if (mode == MPU_CLASS_REJECT) return NULL;
  for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++)
    if (se_is(value, classes[i])) return classes[i];
  return NULL;
}

/* Share the sorted custom map and writable HTTP fields across both XML upload forms. */
static bool se_xml_metadata(se_ctx_t *c, se_obj_meta_t *m) {
  for (size_t i = 0; i < c->req->header_count; ++i) {
    femu_slice_t key = c->req->headers[i].name, value = c->req->headers[i].value;
    if (key.len < 12 || !ascii_ieq_cstr(femu_slice_from_bytes(key.ptr, 12), "x-goog-meta-"))
      continue;
    key = femu_slice_from_bytes(key.ptr + 12, key.len - 12);
    if (!mpu_metadata_ok(key.len, mpu_text(key), mpu_text(value), ascii_ieq_cstr(key, SE_TOKENS_KEY)))
      return false;
    uint8_t *lbuf = (uint8_t *)femu_arena_alloc(c->arena, key.len);
    if (!lbuf) return false;
    femu_svc_lower_copy(key.ptr, key.len, lbuf);
    femu_slice_t lkey = femu_slice_from_bytes(lbuf, key.len);
    size_t at = 0U;
    while (at < m->custom_count && femu_slice_cmp(m->custom[at].key, lkey) < 0) at++;
    size_t tail;
    bool equal = at < m->custom_count && femu_slice_eq(m->custom[at].key, lkey);
    uint32_t action = femu_storage_form_insert(at, m->custom_count, equal, &tail);
    if (action == 0U) return false;
    if (action == 1U) {
      m->custom[at].val = value;
      continue;
    }
    if (!se_custom_reserve(c->arena, m, 1U)) return false;
    memmove(&m->custom[at + 1U], &m->custom[at], tail * sizeof(se_kv_t));
    m->custom[at].key = lkey;
    m->custom[at].val = value;
    m->custom_count++;
  }
  const char *headers[] = {"content-disposition", "cache-control", "content-encoding", "content-language"};
  femu_slice_t *fields[] = {&m->content_disposition, &m->cache_control, &m->content_encoding, &m->content_language};
  for (size_t i = 0; i < 4U; i++) {
    femu_slice_t v;
    if (se_hdr(c, headers[i], &v)) {
      if (!mpu_text(v)) return false;
      *fields[i] = v;
    }
  }
  m->has_content_encoding = m->content_encoding.ptr != NULL;
  m->has_content_language = m->content_language.ptr != NULL;
  return true;
}

static bool mpu_start(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, const se_pre_t *resumable) {
  femu_sbuf_t b;
  const char *storage_class = mpu_storage_class(c);
  if (!storage_class) return mpu_bad(c, "InvalidArgument");
  se_obj_meta_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  if (!se_xml_metadata(c, &tmp)) return c->arena->allocation_failed ? se_oom(c) : mpu_bad(c, "InvalidArgument");
  femu_sbuf_init(&b, c->arena, 256U);
  femu_sbuf_puts(&b, "{\"metadata\":{");
  for (size_t i = 0; i < tmp.custom_count; ++i) {
    if (i > 0U)
      femu_sbuf_puts(&b, ",");
    femu_sbuf_put_json_str(&b, tmp.custom[i].key);
    femu_sbuf_puts(&b, ":");
    femu_sbuf_put_json_str(&b, tmp.custom[i].val);
  }
  femu_sbuf_puts(&b, "}");
  femu_slice_t supplied_class;
  if (resumable && se_hdr(c, "x-goog-storage-class", &supplied_class))
    se_put_field(&b, "storageClass", femu_slice_from_cstr(storage_class));
  if (tmp.content_disposition.ptr) se_put_field(&b, "contentDisposition", tmp.content_disposition);
  if (tmp.cache_control.ptr) se_put_field(&b, "cacheControl", tmp.cache_control);
  if (tmp.content_encoding.ptr) se_put_field(&b, "contentEncoding", tmp.content_encoding);
  if (tmp.content_language.ptr) se_put_field(&b, "contentLanguage", tmp.content_language);
  femu_sbuf_puts(&b, "}");
  femu_slice_t meta, ct = femu_slice_from_cstr("application/octet-stream");
  if (!femu_sbuf_finish_arena(&b, &meta))
    return se_oom(c);
  bool supplied = se_hdr(c, "content-type", &ct);
  if (resumable && (!femu_storage_content_type_fits(false, ct.len) || !femu_storage_header_safe(ct.ptr, ct.len)))
    return mpu_bad(c, "InvalidArgument");
  int result = mpu_header_result(supplied, supplied && mpu_text(ct), ct.len, meta.len, FEMU_MAX_STORAGE_META_JSON_BYTES);
  if (result == MPU_TYPE_ERROR)
    return mpu_bad(c, "InvalidArgument");
  if (result == MPU_METADATA_LIMIT)
    return mpu_bad(c, "MetadataTooLarge");
  se_obj_meta_t check;
  se_new_meta(&check, bucket, name);
  const femu_json_val_t *doc = NULL;
  if (!se_parse_body_json(c, meta, &doc))
    return mpu_bad(c, "InvalidArgument");
  if (se_apply_patch(c, &check, doc, SE_PATCH_UPLOAD))
    return mpu_bad(c, se_metadata_budget_size(&check) > SE_MAX_CUSTOM_METADATA_BYTES ? "MetadataTooLarge" : "InvalidArgument");
  if (resumable)
    return se_gcs_start_resumable(c, bucket, name, ct, doc, false, (femu_slice_t){0}, resumable, meta);
  femu_storage_upload_t *u = se_open_session(c, true, bucket, name, ct, meta);
  const size_t initial = sizeof(se_mpu_t) + sizeof(se_mpu_part_t);
  if (!u || !mpu_has_room(c->svc->retained_upload_bytes, initial, FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES) ||
      !(u->buf = calloc(1, initial))) {
    if (u)
      storage_free_upload_slot(c->svc, u);
    return se_xml_error_text(c, 503, "SlowDown", "Too many active uploads.", NULL);
  }
  u->cap = initial;
  ((se_mpu_t *)u->buf)->slots = 1U;
  c->svc->retained_upload_bytes += u->cap;
  u->upload_id[0] = 'x';
  ((se_mpu_t *)u->buf)->storage_class = storage_class;
  size_t len;
  if (!se_slot_set_text(((se_mpu_t *)u->buf)->initiated, 40, &len, se_now_rfc3339(c))) {
    storage_free_upload_slot(c->svc, u);
    return se_oom(c);
  }
  mpu_begin(c, &b, "InitiateMultipartUploadResult");
  mpu_element(c, &b, "Bucket", bucket);
  mpu_element(c, &b, "Key", name);
  mpu_element(c, &b, "UploadId", femu_slice_from_cstr(u->upload_id));
  femu_slice_t response;
  femu_sbuf_puts(&b, "</InitiateMultipartUploadResult>");
  if (!femu_sbuf_finish_arena(&b, &response)) {
    storage_free_upload_slot(c->svc, u);
    return se_oom(c);
  }
  return se_reply(c, 200U, "application/xml", response);
}

static bool mpu_spill_refusal(se_ctx_t *c) {
  se_hdr_out(c, "retry-after", femu_slice_from_cstr("1"));
  return se_xml_error_text(c, 503, "SlowDown", "Spill storage unavailable.", NULL);
}

static bool mpu_put(se_ctx_t *c, femu_storage_upload_t *u, femu_slice_t raw) {
  uint64_t n;
  if (!femu_svc_parse_u64_strict(raw, &n) || !femu_mpu_number(n))
    return mpu_bad(c, "InvalidArgument");
  femu_slice_t bytes = c->req->body, sha;
  if (!mpu_part_size_ok(bytes.len, femu_storage_object_limit(&c->svc->profile)))
    return mpu_bad(c, "EntityTooLarge");
  if (se_hdr(c, "x-goog-content-sha256", &sha) &&
      (!se_fwd(c, "x-goog-content-sha256", &sha) || sha.len > 64 || !femu_storage_header_safe(sha.ptr, sha.len) ||
       !femu_storage_v4_body_matches(se_fmt(c, "\n%.*s", (int)sha.len, sha.ptr), bytes)))
    return mpu_bad(c, "XAmzContentSHA256Mismatch");
  se_hashes_t h;
  femu_slice_t refusal, md5, crc;
  if (!se_declared_hashes(c, NULL, &h, &refusal))
    return mpu_bad(c, "InvalidDigest");
  uint8_t digest[16], sum[4];
  se_digests(bytes, digest, sum);
  if (femu_storage_checksum_fault(h.has_md5, h.md5, digest, h.has_crc, h.crc, sum) != 0U)
    return mpu_bad(c, "BadDigest");
  if (femu_base64_std_encode(femu_slice_from_bytes(digest, 16), c->arena, &md5) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(femu_slice_from_bytes(sum, 4), c->arena, &crc) != FEMU_CRYPTO_OK)
    return se_oom(c);
  se_mpu_part_t part = {.length = bytes.len};
  size_t len;
  if (!se_slot_set_text(part.modified, sizeof(part.modified), &len, se_now_rfc3339(c)))
    return se_oom(c);
  part.tag[0] = '"';
  femu_svc_hex(digest, 16U, (uint8_t *)part.tag + 1U);
  part.tag[33] = '"';
  part.tag[34] = '\0';
  /* Allocate only through the largest part seen, within the shared upload budget. */
  size_t slots = ((se_mpu_t *)u->buf)->slots;
  if (n >= slots) {
    size_t next = femu_storage_upload_capacity(slots, (size_t)n + 1U, 10001U);
    size_t delta = (next - slots) * sizeof(se_mpu_part_t);
    if (!mpu_has_room(c->svc->retained_upload_bytes, delta, FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES))
      return se_xml_error_text(c, 503, "SlowDown", "Too many active uploads.", NULL);
    se_mpu_t *grown = realloc(u->buf, u->cap + delta);
    if (!grown) return se_oom(c);
    memset(grown->parts + slots, 0, delta);
    grown->slots = next;
    u->buf = (uint8_t *)grown;
    u->cap += delta;
    c->svc->retained_upload_bytes += delta;
  }
  if (!femu_storage_spill_budget_admits(c->svc->retained_upload_spill_bytes, bytes.len) ||
      (!u->spill && !(u->spill = se_blob_open())))
    return mpu_spill_refusal(c);
  part.offset = u->spill->len;
  if (!se_blob_append(u->spill, bytes))
    return mpu_spill_refusal(c);
  c->svc->retained_upload_spill_bytes += bytes.len;
  u->received = u->spill->len;
  ((se_mpu_t *)u->buf)->parts[n] = part;
  se_hdr_out(c, "x-goog-storage-class", femu_slice_from_cstr(((se_mpu_t *)u->buf)->storage_class));
  se_hdr_out(c, "etag", se_fmt(c, "%s", part.tag));
  se_hdr_out(c, "x-goog-hash", se_fmt(c, "crc32c=%.*s,md5=%.*s", (int)crc.len, crc.ptr, (int)md5.len, md5.ptr));
  return se_reply(c, 200, "application/xml", (femu_slice_t){0});
}

/* Parse only the completion grammar. No external entities or DTDs. */
static femu_slice_t mpu_trim(femu_slice_t s) {
  size_t start = femu_storage_vs_blank_end(s.ptr, 0U, s.len);
  size_t end = femu_storage_vs_blank_start(s.ptr, start, s.len);
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

static bool mpu_take(femu_slice_t *s, const char *literal) {
  size_t n = strlen(literal);
  if (!femu_svc_prefix(s->ptr, s->len, (const uint8_t *)literal, n)) return false;
  size_t at = femu_storage_vs_blank_end(s->ptr, n, s->len);
  s->ptr += at;
  s->len -= at;
  return true;
}

static femu_slice_t mpu_value(femu_slice_t *s) {
  size_t n = femu_svc_find(s->ptr, 0U, s->len, '<');
  femu_slice_t value = mpu_trim(femu_slice_from_bytes(s->ptr, n));
  s->ptr += n;
  s->len -= n;
  return value;
}

static bool mpu_match(femu_slice_t tag, const char *expected) {
  if (se_is(tag, expected))
    return true;
  return mpu_escaped_tag(tag.ptr, tag.len, (const uint8_t *)expected, strlen(expected));
}

static bool mpu_copy_part(se_ctx_t *c, se_blob_t *src, const se_mpu_part_t *part, femu_storage_upload_t *dst,
                          uint8_t *scratch) {
  (void)c;
  for (size_t pos = 0; pos < part->length;) {
    size_t len = mpu_copy_chunk(part->length, pos, 65536U);
    if (pos > SIZE_MAX - part->offset) return false;
    ssize_t got = pread(src->fd, scratch, len, (off_t)(part->offset + pos));
    int action = mpu_read_action(got, got < 0 && errno == EINTR, len);
    if (action == MPU_RETRY)
      continue;
    femu_slice_t chunk = femu_slice_from_bytes(scratch, (size_t)got);
    if (action == MPU_STOP || !se_blob_append(dst->spill, chunk))
      return false;
    se_session_digest_append(dst, dst->received, chunk);
    dst->received += (size_t)got;
    pos += (size_t)got;
  }
  return true;
}

static bool mpu_complete(se_ctx_t *c, femu_storage_upload_t *u) {
  femu_slice_t xml = mpu_trim(c->req->body);
  if (!xml.len)
    return mpu_bad(c, "MalformedXML");
  (void)(mpu_take(&xml, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>") || mpu_take(&xml, "<?xml version=\"1.0\"?>"));
  if (!mpu_take(&xml, "<CompleteMultipartUpload>") && !mpu_take(&xml, "<CompleteMultipartUpload" MPU_NS ">"))
    return mpu_bad(c, "MalformedXML");
  se_mpu_t *store = (se_mpu_t *)u->buf;
  uint16_t *order = femu_arena_alloc(c->arena, 10000 * sizeof(uint16_t));
  if (!order)
    return se_oom(c);
  size_t count = 0, total = 0;
  uint64_t prev = 0;
  while (mpu_take(&xml, "<Part>")) {
    uint64_t n;
    if (!mpu_take(&xml, "<PartNumber>") || !femu_svc_parse_u64_strict(mpu_value(&xml), &n) ||
        !mpu_take(&xml, "</PartNumber>") || !mpu_take(&xml, "<ETag>"))
      return mpu_bad(c, "MalformedXML");
    femu_slice_t tag = mpu_value(&xml);
    if (!mpu_take(&xml, "</ETag>") || !mpu_take(&xml, "</Part>"))
      return mpu_bad(c, "MalformedXML");
    if (!femu_mpu_number(n))
      return mpu_bad(c, "InvalidPart");
    if (!femu_mpu_follows(prev, n, store->parts[prev].length))
      return mpu_bad(c, n <= prev ? "InvalidPartOrder" : "InvalidArgument");
    if (n >= store->slots) return mpu_bad(c, "InvalidPart");
    se_mpu_part_t *part = &store->parts[n];
    if (!part->tag[0] || !mpu_match(tag, part->tag))
      return mpu_bad(c, "InvalidPart");
    if (!mpu_total_fits(total, part->length, femu_storage_object_limit(&c->svc->profile), SIZE_MAX))
      return mpu_bad(c, "EntityTooLarge");
    total += part->length;
    order[count++] = (uint16_t)n;
    prev = n;
  }
  if (!count || !mpu_take(&xml, "</CompleteMultipartUpload>") || xml.len)
    return mpu_bad(c, "MalformedXML");

  se_obj_meta_t m;
  uint8_t *scratch = femu_arena_alloc(c->arena, 65536);
  if (!scratch || !se_session_meta(c, u, &m))
    return se_oom(c);
  femu_slice_t encoded;
  if (!femu_svc_percent_encode(m.name, c->arena, &encoded)) return se_oom(c);
  femu_slice_t location = se_fmt(c, "http://%.*s.storage.googleapis.com/%.*s", (int)m.bucket.len, m.bucket.ptr,
                                 (int)encoded.len, encoded.ptr);
  if (!location.len) return se_oom(c);
  m.storage_class = femu_slice_from_cstr(store->storage_class);
  femu_storage_upload_t assembled = {0};
  assembled.spill = se_blob_open();
  if (!assembled.spill)
    return mpu_spill_refusal(c);
  st_md5_init(assembled.run_md5);
  for (size_t i = 0; i < count; i++) {
    if (!mpu_copy_part(c, u->spill, &store->parts[order[i]], &assembled, scratch)) {
      se_blob_release(&assembled.spill->attachment);
      assembled.spill = NULL;
      return mpu_spill_refusal(c);
    }
  }
  /* The composite tag is opaque, not an MD5 checksum of the object. */
  uint8_t hash[32];
  femu_sha256(femu_slice_from_cstr(u->upload_id), hash);
  char hex[33];
  femu_svc_hex(hash, 16U, (uint8_t *)hex);
  hex[32] = '\0';
  if (!se_finish_session(c, &m, &assembled)) {
    se_blob_release(&assembled.spill->attachment);
    assembled.spill = NULL;
    if (*c->status == 503)
      return se_xml_error_text(c, 503, "SlowDown", "Spill storage unavailable.", NULL);
    return se_oom(c);
  }
  /* Reserve the entire reply while completion is still retryable. */
  m.mpu_tag = se_fmt(c, "\"%s-%zu\"", hex, count);
  femu_slice_t checksum = se_fmt(c, "crc32c=%.*s", (int)m.crc32c_b64.len, m.crc32c_b64.ptr);
  femu_slice_t generation = se_fmt(c, "%" PRIu64, m.generation);
  femu_slice_t response;
  femu_sbuf_t b;
  mpu_begin(c, &b, "CompleteMultipartUploadResult");
  mpu_element(c, &b, "Location", location);
  mpu_element(c, &b, "Bucket", m.bucket);
  mpu_element(c, &b, "Key", m.name);
  mpu_element(c, &b, "ETag", m.mpu_tag);
  femu_sbuf_puts(&b, "</CompleteMultipartUploadResult>");
  if (!mpu_response_ready(femu_sbuf_finish_arena(&b, &response), m.mpu_tag.len, checksum.len, generation.len)) {
    se_blob_release(&assembled.spill->attachment);
    assembled.spill = NULL;
    return se_oom(c);
  }
  bool published = se_put(c, &m, SE_EV_FINALIZE, NULL);
  se_blob_release(&assembled.spill->attachment);
  assembled.spill = NULL;
  uint16_t status = mpu_publish_result(published, published ? 200U : *c->status);
  if (status == 403U) return true; /* se_hold_refused already wrote the XML error. */
  if (status == 503U)
    return se_xml_error_text(c, 503, "SlowDown", "Spill storage unavailable.", NULL);
  if (status == 402U)
    return se_xml_error_text(c, 402, FEMU_STORAGE_QUOTA_REASON, FEMU_STORAGE_QUOTA_MESSAGE, NULL);
  if (status != 200U)
    return se_xml_error_text(c, 500, "InternalError", "Could not publish the object.", NULL);
  storage_free_upload_slot(c->svc, u);
  se_hdr_out(c, "x-goog-hash", checksum);
  se_hdr_out(c, "etag", m.mpu_tag);
  se_hdr_out(c, "x-goog-storage-class", m.storage_class);
  se_hdr_out(c, "x-goog-generation", generation);
  return se_reply(c, 200U, "application/xml", response);
}

static bool mpu_list_parts(se_ctx_t *c, femu_storage_upload_t *u, const se_list_query_t *q) {
  uint64_t marker = 0, max = 1000;
  femu_slice_t value;
  if ((se_list_param(q, "part-number-marker", &value) && (!femu_svc_parse_u64_strict(value, &marker) || marker > 10000)) ||
      (se_list_param(q, "max-parts", &value) && (!femu_svc_parse_u64_strict(value, &max) || !max)))
    return mpu_bad(c, "InvalidArgument");
  max = mpu_page_limit(max);
  se_mpu_part_t *parts = ((se_mpu_t *)u->buf)->parts;
  size_t end = marker, count = 0;
  bool more = false;
  for (size_t n = marker + 1; n < ((se_mpu_t *)u->buf)->slots; n++) {
    int step = mpu_page_step(parts[n].tag[0] != 0, count, max);
    if (step == MPU_SKIP_PART) continue;
    if (step == MPU_MORE_PARTS) {
      more = true;
      break;
    }
    end = n;
    count++;
  }
  femu_sbuf_t b;
  mpu_begin(c, &b, "ListPartsResult");
  mpu_element(c, &b, "Bucket", femu_slice_from_cstr(u->bucket));
  mpu_element(c, &b, "Key", femu_slice_from_cstr(u->obj_name));
  mpu_element(c, &b, "UploadId", femu_slice_from_cstr(u->upload_id));
  mpu_element(c, &b, "StorageClass", femu_slice_from_cstr(((se_mpu_t *)u->buf)->storage_class));
  mpu_number(c, &b, "PartNumberMarker", (uint64_t)(marker));
  if (more)
    mpu_number(c, &b, "NextPartNumberMarker", (uint64_t)(end));
  mpu_number(c, &b, "MaxParts", (uint64_t)(max));
  mpu_element(c, &b, "IsTruncated", femu_slice_from_cstr(more ? "true" : "false"));
  for (size_t n = marker + 1; n <= end; n++)
    if (parts[n].tag[0]) {
      femu_sbuf_puts(&b, "<Part>");
      mpu_number(c, &b, "PartNumber", (uint64_t)(n));
      mpu_element(c, &b, "LastModified", femu_slice_from_cstr(parts[n].modified));
      mpu_element(c, &b, "ETag", femu_slice_from_cstr(parts[n].tag));
      mpu_number(c, &b, "Size", (uint64_t)(parts[n].length));
      femu_sbuf_puts(&b, "</Part>");
    }
  return mpu_reply(c, &b, "</ListPartsResult>");
}

static void mpu_name(se_ctx_t *c, femu_sbuf_t *b, const char *element, femu_slice_t name, bool encode) {
  if (encode && !femu_svc_percent_encode(name, c->arena, &name)) {
    b->oom = true;
    return;
  }
  mpu_element(c, b, element, name);
}

static bool mpu_list_uploads(se_ctx_t *c, femu_slice_t bucket, const se_list_query_t *q) {
  femu_slice_t key = {0}, id = {0}, prefix = {0}, delimiter = {0}, raw;
  uint64_t max = 1000;
  bool encode = se_list_param(q, "encoding-type", &raw);
  if (encode && !se_is(raw, "url")) return mpu_bad(c, "InvalidArgument");
  se_list_param(q, "key-marker", &key);
  se_list_param(q, "upload-id-marker", &id);
  se_list_param(q, "prefix", &prefix);
  se_list_param(q, "delimiter", &delimiter);
  if (!mpu_text(key) || !mpu_text(id) || !mpu_text(prefix) || !mpu_text(delimiter) ||
      (se_list_param(q, "max-uploads", &raw) && (!femu_svc_parse_u64_strict(raw, &max) || !max)))
    return mpu_bad(c, "InvalidArgument");
  max = mpu_page_limit(max);
  typedef struct {
    femu_slice_t name, id;
    se_mpu_t *upload;
  } item_t;
  item_t *items = NULL;
  if (c->svc->upload_capacity) {
    items = femu_arena_alloc(c->arena, c->svc->upload_capacity * sizeof(*items));
    if (!items) return se_oom(c);
  }
  size_t count = 0;
  for (size_t i = 0; i < c->svc->upload_capacity; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (!mpu_active(u, bucket) || !femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch))
      continue;
    femu_slice_t name = femu_slice_from_cstr(u->obj_name);
    if (!femu_svc_prefix(name.ptr, name.len, prefix.ptr, prefix.len))
      continue;
    femu_slice_t folded = se_fold(name, prefix, delimiter);
    item_t item = folded.len ? (item_t){folded, {0}, NULL}
                             : (item_t){name, femu_slice_from_cstr(u->upload_id), (se_mpu_t *)u->buf};
    int cmp = femu_slice_cmp(item.name, key);
    int id_order = cmp == 0 && id.len ? femu_slice_cmp(item.id, id) : 0;
    if (!mpu_after_marker(cmp, id.len != 0, id_order))
      continue;
    size_t j = 0;
    while (j < count) {
      int key_order = femu_slice_cmp(items[j].name, item.name);
      if (!mpu_item_before(key_order, key_order == 0 ? femu_slice_cmp(items[j].id, item.id) : 0)) break;
      j++;
    }
    if (!item.upload && j < count && femu_slice_eq(items[j].name, item.name))
      continue;
    if (j < count)
      memmove(items + j + 1, items + j, (count - j) * sizeof(item));
    items[j] = item;
    count++;
  }
  femu_sbuf_t b;
  mpu_begin(c, &b, "ListMultipartUploadsResult");
  mpu_element(c, &b, "Bucket", bucket);
  if (encode) mpu_element(c, &b, "EncodingType", femu_slice_from_cstr("url"));
  mpu_name(c, &b, "KeyMarker", key, encode);
  mpu_element(c, &b, "UploadIdMarker", id);
  if (count > max) {
    mpu_name(c, &b, "NextKeyMarker", items[max - 1].name, encode);
    mpu_element(c, &b, "NextUploadIdMarker", items[max - 1].id);
  }
  if (prefix.len)
    mpu_name(c, &b, "Prefix", prefix, encode);
  if (delimiter.len)
    mpu_name(c, &b, "Delimiter", delimiter, encode);
  mpu_number(c, &b, "MaxUploads", (uint64_t)(max));
  mpu_element(c, &b, "IsTruncated", femu_slice_from_cstr(count > max ? "true" : "false"));
  for (size_t i = 0; i < count && i < max; i++) {
    if (!items[i].upload) {
      femu_sbuf_puts(&b, "<CommonPrefixes>");
      mpu_name(c, &b, "Prefix", items[i].name, encode);
      femu_sbuf_puts(&b, "</CommonPrefixes>");
      continue;
    }
    femu_sbuf_puts(&b, "<Upload>");
    mpu_name(c, &b, "Key", items[i].name, encode);
    mpu_element(c, &b, "UploadId", items[i].id);
    mpu_element(c, &b, "StorageClass", femu_slice_from_cstr(items[i].upload->storage_class));
    mpu_element(c, &b, "Initiated", femu_slice_from_cstr(items[i].upload->initiated));
    femu_sbuf_puts(&b, "</Upload>");
  }
  return mpu_reply(c, &b, "</ListMultipartUploadsResult>");
}

static bool mpu_dispatch(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, se_list_query_t *q,
                         uint32_t transfer, bool copy) {
  if (transfer == 0U) {
    /* Only a strict object POST with x-goog-resumable: start reaches this non-multipart route. */
    if (!se_is(c->req->method, "POST") || copy) return mpu_bad(c, "InvalidArgument");
    if (!se_upload_name_ok(c, bucket, name, false)) return true;
    se_pre_t pre;
    if (!se_read_preconditions(c, NULL, &pre)) return true;
    return mpu_start(c, bucket, name, &pre);
  }
  if (copy && transfer == 1U)
    return se_xml_error_text(c, 501U, "NotImplemented", "Multipart copy is not supported.", NULL);
  femu_slice_t id = {0}, number = {0}, ignored, method = c->req->method;
  bool uploads = se_list_param(q, "uploads", &ignored);
  bool has_id = se_list_param(q, "uploadId", &id);
  bool part = se_list_param(q, "partNumber", &number);
  uint32_t verb = femu_storage_method_code(method.ptr, method.len);
  int route = mpu_route(name.len != 0, uploads, has_id, part, verb);
  if (femu_storage_bucket_violation(bucket) || !mpu_text(name) || (name.len && se_object_name_violation(name)) ||
      route == MPU_INVALID)
    return mpu_bad(c, "InvalidArgument");
  if (route == MPU_LIST)
    return mpu_list_uploads(c, bucket, q);
  if (route == MPU_START)
    return mpu_start(c, bucket, name, NULL);
  for (size_t i = 0; i < c->svc->upload_capacity; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (!mpu_active(u, bucket) || !femu_ct_slice_eq(id, femu_slice_from_cstr(u->upload_id)) ||
        !femu_slice_eq(name, femu_slice_from_cstr(u->obj_name)))
      continue;
    if (!femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch))
      return se_xml_error_text(c, 403, "AccessDenied", "Access denied.", NULL);
    if (verb == 5U)
      return mpu_put(c, u, number);
    if (verb == 4U)
      return mpu_complete(c, u);
    if (verb == 1U)
      return mpu_list_parts(c, u, q);
    if (verb == 3U) {
      storage_free_upload_slot(c->svc, u);
      return se_reply(c, 204, "application/xml", (femu_slice_t){0});
    }
    return mpu_bad(c, "InvalidArgument");
  }
  return se_xml_error_text(c, 404, "NoSuchUpload", "The specified upload does not exist.", NULL);
}
