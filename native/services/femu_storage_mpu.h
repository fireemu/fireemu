/* Included after the XML authentication helpers. Each live XML slot owns one append-only spill file.
 * A part becomes visible by replacing its index entry only after the complete write succeeds. */
#include "femu_storage_mpu_pal.h"
#define MPU_NS " xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\""

typedef struct {
  size_t offset, length;
  char modified[40], tag[35];
} se_mpu_part_t;

typedef struct {
  char initiated[40];
  const char *storage_class;
  se_mpu_part_t parts[10001];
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
  return u->state == FEMU_ST_UPLOAD_ACTIVE && u->upload_id[0] == 'x' &&
         femu_slice_eq(femu_slice_from_bytes((const uint8_t *)u->bucket, u->bucket_len), bucket);
}

static bool mpu_text(femu_slice_t v) { return femu_utf8_validate(v.ptr, v.len) && valid_json_meta_value(v); }

static const char *mpu_storage_class(se_ctx_t *c) {
  static const char *const classes[] = {"STANDARD", "NEARLINE", "COLDLINE", "ARCHIVE", "MULTI_REGIONAL", "REGIONAL"};
  femu_slice_t value;
  if (!se_hdr(c, "x-goog-storage-class", &value)) return "STANDARD";
  if (!se_fwd(c, "x-goog-storage-class", &value)) return NULL;
  for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++)
    if (se_is(value, classes[i])) return classes[i];
  return NULL;
}

static bool mpu_start(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name) {
  femu_sbuf_t b;
  const char *storage_class = mpu_storage_class(c);
  if (!storage_class) return mpu_bad(c, "InvalidArgument");
  femu_sbuf_init(&b, c->arena, 256U);
  femu_sbuf_puts(&b, "{\"metadata\":{");
  bool comma = false;
  for (size_t i = 0; i < c->req->header_count; ++i) {
    femu_slice_t key = c->req->headers[i].name, value = c->req->headers[i].value;
    if (key.len < 12 || !ascii_ieq_cstr(femu_slice_from_bytes(key.ptr, 12), "x-goog-meta-"))
      continue;
    key = femu_slice_from_bytes(key.ptr + 12, key.len - 12);
    if (!key.len || !mpu_text(key) || !mpu_text(value) || ascii_ieq_cstr(key, SE_TOKENS_KEY)) {
      femu_sbuf_free(&b); /* the metadata buffer is heap-backed until finished into the arena */
      return mpu_bad(c, "InvalidArgument");
    }
    if (comma)
      femu_sbuf_puts(&b, ",");
    femu_sbuf_put_json_str(&b, key);
    femu_sbuf_puts(&b, ":");
    femu_sbuf_put_json_str(&b, value);
    comma = true;
  }
  femu_sbuf_puts(&b, "}");
  const char *headers[] = {"content-disposition", "cache-control", "content-encoding", "content-language"};
  const char *fields[] = {"contentDisposition", "cacheControl", "contentEncoding", "contentLanguage"};
  for (size_t i = 0; i < 4; i++) {
    femu_slice_t v;
    if (se_hdr(c, headers[i], &v)) {
      if (!mpu_text(v)) {
        femu_sbuf_free(&b);
        return mpu_bad(c, "InvalidArgument");
      }
      se_put_field(&b, fields[i], v);
    }
  }
  femu_sbuf_puts(&b, "}");
  femu_slice_t meta, ct = femu_slice_from_cstr("application/octet-stream");
  if (!femu_sbuf_finish_arena(&b, &meta))
    return se_oom(c);
  if (se_hdr(c, "content-type", &ct) && (!mpu_text(ct) || ct.len >= 256))
    return mpu_bad(c, "InvalidArgument");
  if (meta.len > FEMU_MAX_STORAGE_META_JSON_BYTES)
    return mpu_bad(c, "MetadataTooLarge");
  se_obj_meta_t check;
  se_new_meta(&check, bucket, name);
  const femu_json_val_t *doc = NULL;
  if (!se_parse_body_json(c, meta, &doc))
    return mpu_bad(c, "InvalidArgument");
  if (se_apply_patch(c, &check, doc, SE_PATCH_UPLOAD))
    return mpu_bad(c, se_metadata_budget_size(&check) > SE_MAX_CUSTOM_METADATA_BYTES ? "MetadataTooLarge" : "InvalidArgument");
  femu_storage_upload_t *u = se_open_session(c, true, bucket, name, ct, meta);
  if (!u || sizeof(se_mpu_t) > FEMU_MAX_STORAGE_UPLOAD_BUDGET_BYTES - c->svc->retained_upload_bytes ||
      !(u->buf = calloc(1, sizeof(se_mpu_t)))) {
    if (u)
      storage_free_upload_slot(c->svc, u);
    return se_xml_error_text(c, 503, "SlowDown", "Too many active uploads.", NULL);
  }
  u->cap = sizeof(se_mpu_t);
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
  if (bytes.len > 5368709120ULL || bytes.len > femu_storage_object_limit(&c->svc->profile))
    return mpu_bad(c, "EntityTooLarge");
  if (se_hdr(c, "x-goog-content-sha256", &sha) &&
      (!se_fwd(c, "x-goog-content-sha256", &sha) || sha.len > 64 || !se_header_safe(sha) ||
       !femu_storage_v4_body_matches(se_fmt(c, "\n%.*s", (int)sha.len, sha.ptr), bytes)))
    return mpu_bad(c, "XAmzContentSHA256Mismatch");
  se_hashes_t h;
  femu_slice_t refusal, md5, crc;
  if (!se_declared_hashes(c, NULL, &h, &refusal))
    return mpu_bad(c, "InvalidDigest");
  uint8_t digest[16], sum[4];
  se_digests(bytes, digest, sum);
  if ((h.has_md5 && memcmp(h.md5, digest, 16)) || (h.has_crc && memcmp(h.crc, sum, 4)))
    return mpu_bad(c, "BadDigest");
  if (femu_base64_std_encode(femu_slice_from_bytes(digest, 16), c->arena, &md5) != FEMU_CRYPTO_OK ||
      femu_base64_std_encode(femu_slice_from_bytes(sum, 4), c->arena, &crc) != FEMU_CRYPTO_OK)
    return se_oom(c);
  se_mpu_part_t part = {.length = bytes.len};
  size_t len;
  if (!se_slot_set_text(part.modified, sizeof(part.modified), &len, se_now_rfc3339(c)))
    return se_oom(c);
  part.tag[0] = '"';
  for (size_t i = 0; i < 16; i++)
    snprintf(part.tag + 1 + 2 * i, 3, "%02x", digest[i]);
  part.tag[33] = '"';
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
static bool mpu_space(uint8_t ch) { return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'; }

static femu_slice_t mpu_trim(femu_slice_t s) {
  while (s.len && mpu_space(*s.ptr)) {
    s.ptr++;
    s.len--;
  }
  while (s.len && mpu_space(s.ptr[s.len - 1])) s.len--;
  return s;
}

static bool mpu_take(femu_slice_t *s, const char *literal) {
  size_t n = strlen(literal);
  if (s->len < n || memcmp(s->ptr, literal, n))
    return false;
  s->ptr += n;
  s->len -= n;
  while (s->len && mpu_space(*s->ptr)) {
    s->ptr++;
    s->len--;
  }
  return true;
}

static femu_slice_t mpu_value(femu_slice_t *s) {
  size_t n = 0;
  while (n < s->len && s->ptr[n] != '<')
    n++;
  femu_slice_t value = mpu_trim(femu_slice_from_bytes(s->ptr, n));
  s->ptr += n;
  s->len -= n;
  return value;
}

static bool mpu_match(femu_slice_t tag, const char *expected) {
  if (se_is(tag, expected))
    return true;
  if (tag.len != 44 || memcmp(tag.ptr, "&quot;", 6) || memcmp(tag.ptr + 38, "&quot;", 6))
    return false;
  return !memcmp(tag.ptr + 6, expected + 1, 32);
}

static bool mpu_copy_part(se_ctx_t *c, se_blob_t *src, const se_mpu_part_t *part, femu_storage_upload_t *dst,
                          uint8_t *scratch) {
  for (size_t pos = 0; pos < part->length;) {
    size_t len = part->length - pos;
    if (len > 65536)
      len = 65536;
    ssize_t got = pread(src->fd, scratch, len, (off_t)(part->offset + pos));
    if (got < 0 && errno == EINTR)
      continue;
    se_session_mark_t mark = {0};
    if (got <= 0 || se_session_append(c, dst, femu_slice_from_bytes(scratch, (size_t)got), &mark) != UPLOAD_APPENDED)
      return false;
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
    se_mpu_part_t *part = &store->parts[n];
    if (!part->tag[0] || !mpu_match(tag, part->tag))
      return mpu_bad(c, "InvalidPart");
    if (part->length > femu_storage_object_limit(&c->svc->profile) - total || part->length > SIZE_MAX - total)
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
      se_session_release_spill(c->svc, &assembled);
      return mpu_spill_refusal(c);
    }
  }
  /* The composite tag is opaque, not an MD5 checksum of the object. */
  uint8_t hash[32];
  femu_sha256(femu_slice_from_cstr(u->upload_id), hash);
  char hex[33];
  for (size_t i = 0; i < 16; i++)
    snprintf(hex + 2 * i, 3, "%02x", hash[i]);
  if (!se_finish_session(c, &m, &assembled)) {
    se_session_release_spill(c->svc, &assembled);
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
  if (!femu_sbuf_finish_arena(&b, &response) || !m.mpu_tag.len || !checksum.len || !generation.len) {
    se_session_release_spill(c->svc, &assembled);
    return se_oom(c);
  }
  bool published = se_put(c, &m, SE_EV_FINALIZE, NULL);
  se_session_release_spill(c->svc, &assembled);
  if (!published && *c->status == 503)
    return se_xml_error_text(c, 503, "SlowDown", "Spill storage unavailable.", NULL);
  if (!published && *c->status == 402)
    return se_xml_error_text(c, 402, FEMU_STORAGE_QUOTA_REASON, FEMU_STORAGE_QUOTA_MESSAGE, NULL);
  if (!published)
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
  if (max > 1000)
    max = 1000;
  se_mpu_part_t *parts = ((se_mpu_t *)u->buf)->parts;
  size_t end = marker, count = 0;
  bool more = false;
  for (size_t n = marker + 1; n <= 10000; n++)
    if (parts[n].tag[0]) {
      if (count == max) {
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
  if (max > 1000)
    max = 1000;
  typedef struct {
    femu_slice_t name, id;
    se_mpu_t *upload;
  } item_t;
  item_t items[FEMU_MAX_STORAGE_UPLOADS];
  size_t count = 0;
  for (size_t i = 0; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (!mpu_active(u, bucket) || !femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch))
      continue;
    femu_slice_t name = femu_slice_from_cstr(u->obj_name);
    if (name.len < prefix.len || (prefix.len && memcmp(name.ptr, prefix.ptr, prefix.len)))
      continue;
    femu_slice_t folded = se_fold(name, prefix, delimiter);
    item_t item = folded.len ? (item_t){folded, {0}, NULL}
                             : (item_t){name, femu_slice_from_cstr(u->upload_id), (se_mpu_t *)u->buf};
    int cmp = femu_slice_cmp(item.name, key);
    if (cmp < 0 || (cmp == 0 && (!id.len || femu_slice_cmp(item.id, id) <= 0)))
      continue;
    size_t j = 0;
    while (j < count && (femu_slice_cmp(items[j].name, item.name) < 0 ||
                         (femu_slice_eq(items[j].name, item.name) && femu_slice_cmp(items[j].id, item.id) < 0)))
      j++;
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

static bool mpu_dispatch(se_ctx_t *c, femu_slice_t bucket, femu_slice_t name, se_list_query_t *q) {
  femu_slice_t id = {0}, number = {0}, ignored, method = c->req->method;
  bool uploads = se_list_param(q, "uploads", &ignored);
  bool has_id = se_list_param(q, "uploadId", &id);
  bool part = se_list_param(q, "partNumber", &number);
  if (femu_storage_bucket_violation(bucket) || !mpu_text(name) || (name.len && se_object_name_violation(name)) ||
      (uploads && (has_id || part)) || (part && !se_is(method, "PUT")))
    return mpu_bad(c, "InvalidArgument");
  if (uploads && se_is(method, "GET") && !name.len)
    return mpu_list_uploads(c, bucket, q);
  if (!name.len)
    return mpu_bad(c, "InvalidArgument");
  if (uploads && se_is(method, "POST"))
    return mpu_start(c, bucket, name);
  if (!has_id)
    return mpu_bad(c, "InvalidArgument");
  for (size_t i = 0; i < FEMU_MAX_STORAGE_UPLOADS; i++) {
    femu_storage_upload_t *u = &c->svc->uploads[i];
    if (!mpu_active(u, bucket) || !femu_ct_slice_eq(id, femu_slice_from_cstr(u->upload_id)) ||
        !femu_slice_eq(name, femu_slice_from_cstr(u->obj_name)))
      continue;
    if (!femu_appcheck_storage_may_continue(&c->ac, u->ac_bound, u->ac_app_id, u->ac_epoch))
      return se_xml_error_text(c, 403, "AccessDenied", "Access denied.", NULL);
    if (se_is(method, "PUT"))
      return mpu_put(c, u, number);
    if (se_is(method, "POST"))
      return mpu_complete(c, u);
    if (se_is(method, "GET"))
      return mpu_list_parts(c, u, q);
    if (se_is(method, "DELETE")) {
      storage_free_upload_slot(c->svc, u);
      return se_reply(c, 204, "application/xml", (femu_slice_t){0});
    }
    return mpu_bad(c, "InvalidArgument");
  }
  return se_xml_error_text(c, 404, "NoSuchUpload", "The specified upload does not exist.", NULL);
}
