#ifndef FEMU_STORAGE_RECORD_H
#define FEMU_STORAGE_RECORD_H
#include "femu_slice.h"

typedef struct femu_storage_blob se_blob_t;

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
  uint64_t component_count;
  femu_slice_t content_type;
  bool gcs_unset_content_type; /* Keep the download fallback out of GCS metadata. */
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
  uint32_t temporary_hold, event_hold; /* 0 absent, 1 cleared, 2 active */
  femu_slice_t storage_class;
  femu_slice_t custom_time;
  femu_slice_t idempotency_token;
  femu_slice_t time_created;
  femu_slice_t event_hold_released;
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

/* Upload and copy (including rewrite) create generations. Restore reads the saved class separately. */
static inline femu_slice_t femu_storage_patch_class(uint32_t kind, femu_slice_t previous, femu_slice_t requested)
  _requires(kind <= 5)
  _ensures((kind == 2 || kind == 4) ==> (return.ptr == requested.ptr && return.len == requested.len))
  _ensures((kind != 2 && kind != 4) ==> (return.ptr == previous.ptr && return.len == previous.len))
{
  return kind == 2U || kind == 4U ? requested : previous;
}

/* A fresh object borrows the caller's bucket, path and default type. All generation, payload and access fields start empty. */
static inline void femu_storage_init_record(_out se_obj_meta_t *m, femu_slice_t bucket, femu_slice_t name, femu_slice_t type)
  _ensures(m->bucket.ptr == bucket.ptr && m->bucket.len == bucket.len)
  _ensures(m->name.ptr == name.ptr && m->name.len == name.len)
  _ensures(m->content_type.ptr == type.ptr && m->content_type.len == type.len)
  _ensures(m->temporary_hold == 0 && m->event_hold == 0)
  _ensures(!m->gcs_unset_content_type)
  _ensures(m->generation == 0 && m->metageneration == 0 && m->size == 0 && m->component_count == 0)
  _ensures(m->custom == NULL && m->custom_count == 0 && !m->custom_defined && !m->public_read)
  _ensures(m->blob == NULL && m->data_b64.len == 0 && m->spill_bytes.len == 0 && m->download_tokens.len == 0)
  _ensures(!m->empty_content_disposition && !m->has_content_encoding && !m->has_content_language && !m->gcs_empty_cache_control)
  _ensures(m->content_disposition.len == 0 && m->content_encoding.len == 0 && m->content_language.len == 0 && m->cache_control.len == 0)
  _ensures(m->crc32c_b64.len == 0 && m->md5_b64.len == 0 && m->mpu_tag.len == 0 && m->storage_class.len == 0)
  _ensures(m->idempotency_token.len == 0 && m->custom_time.len == 0 && m->time_created.len == 0 && m->event_hold_released.len == 0 && m->updated.len == 0 && m->time_deleted.len == 0)
{
  memset(m, 0, sizeof(*m));
  m->bucket = bucket;
  m->name = name;
  m->content_type = type;
}

#endif
