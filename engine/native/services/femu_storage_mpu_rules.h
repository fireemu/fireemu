#ifndef FEMU_STORAGE_MPU_RULES_H
#define FEMU_STORAGE_MPU_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The method codes come from femu_storage_method_code. An unknown method with an upload ID must still look up and authorize the upload. */
enum { MPU_INVALID, MPU_LIST, MPU_START, MPU_LOOKUP };
static inline int mpu_route(bool named, bool uploads, bool id, bool part, uint32_t method)
  _ensures(return == ((uploads && (id || part)) || (part && method != 5) ? 0 :
                      uploads && method == 1 && !named ? 1 : !named ? 0 : uploads && method == 4 ? 2 : id ? 3 : 0))
{
  if (uploads && (id || part)) return MPU_INVALID;
  if (part && method != 5U) return MPU_INVALID;
  if (!named) return uploads && method == 1U ? MPU_LIST : MPU_INVALID;
  if (uploads && method == 4U) return MPU_START;
  return id ? MPU_LOOKUP : MPU_INVALID;
}

/* XML sessions occupy the same slots as resumable uploads. */
static inline bool mpu_active_slot(bool active, uint8_t first)
  _ensures(return == (active && first == 120))
{
  return active && first == 'x';
}

/* A client-provided storage class may only be used if it survived header forwarding. */
enum { MPU_CLASS_DEFAULT, MPU_CLASS_REJECT, MPU_CLASS_CHECK };
static inline int mpu_class_mode(bool present, bool forwarded)
  _ensures(return == (!present ? 0 : forwarded ? 2 : 1))
{
  if (!present) return MPU_CLASS_DEFAULT;
  return forwarded ? MPU_CLASS_CHECK : MPU_CLASS_REJECT;
}

static inline bool mpu_metadata_ok(size_t length, bool key_text, bool value_text, bool reserved)
  _ensures(return == (length > 0 && key_text && value_text && !reserved))
{
  return length != 0U && key_text && value_text && !reserved;
}

/* Content type errors precede the metadata size limit. */
enum { MPU_HEADERS_OK, MPU_TYPE_ERROR, MPU_METADATA_LIMIT };
static inline int mpu_header_result(bool supplied, bool text, size_t type_length, size_t meta_length, size_t limit)
  _ensures(return == (supplied && (!text || type_length >= 256) ? 1 : meta_length > limit ? 2 : 0))
{
  if (supplied && (!text || type_length >= 256U)) return MPU_TYPE_ERROR;
  return meta_length > limit ? MPU_METADATA_LIMIT : MPU_HEADERS_OK;
}

static inline bool mpu_has_room(uint64_t retained, uint64_t additional, uint64_t limit)
  _ensures(return == ((_specint)retained + (_specint)additional <= (_specint)limit))
{
  return retained <= limit && additional <= limit - retained;
}

/* The per-part limit is five GiB even if the object limit is larger. */
static inline bool mpu_part_size_ok(uint64_t length, uint64_t object_limit)
  _ensures(return == (length <= 5368709120 && length <= object_limit))
{
  return length <= 5368709120ULL && length <= object_limit;
}

/* The quoted 32-byte ETag can also arrive surrounded by XML quote entities. */
#define MPU_QUOTE_AT(s, i) (s[i] == 38 && s[i + 1] == 113 && s[i + 2] == 117 && s[i + 3] == 111 && s[i + 4] == 116 && s[i + 5] == 59)
static inline bool mpu_quote_at(_array const uint8_t *text, size_t len, size_t at)
  _requires(len <= text._length)
  _ensures(return == (at <= len && len - at >= 6 && MPU_QUOTE_AT(text, at)))
{
  if (at > len || len - at < 6U) return false;
  return text[at] == '&' && text[at + 1U] == 'q' && text[at + 2U] == 'u' && text[at + 3U] == 'o' &&
         text[at + 4U] == 't' && text[at + 5U] == ';';
}

static inline bool mpu_escaped_tag(_array const uint8_t *tag, size_t len, _array const uint8_t *expected, size_t expected_len)
  _requires(len <= tag._length && expected_len <= expected._length)
  _ensures(return == (len == 44 && expected_len == 34 && MPU_QUOTE_AT(tag, 0) && MPU_QUOTE_AT(tag, 38) &&
                      _forall(size_t k, k < 32 ==> tag[6 + k] == expected[1 + k])))
{
  if (len != 44U || expected_len != 34U) return false;
  if (!mpu_quote_at(tag, len, 0U)) return false;
  if (!mpu_quote_at(tag, len, 38U)) return false;
  size_t i = 0U;
  while (i < 32U)
    _invariant(i <= 32 && len == 44 && expected_len == 34 && len <= tag._length && expected_len <= expected._length)
    _invariant(MPU_QUOTE_AT(tag, 0) && MPU_QUOTE_AT(tag, 38))
    _invariant(_forall(size_t k, k < i ==> tag[6 + k] == expected[1 + k]))
    _decreases(32 - i)
  {
    if (tag[6U + i] != expected[1U + i]) return false;
    i++;
  }
  return true;
}
#undef MPU_QUOTE_AT

/* Bound a read by both the remaining bytes in this part and the scratch buffer. */
static inline size_t mpu_copy_chunk(size_t length, size_t position, size_t capacity)
  _requires(position <= length)
  _ensures(return == (length - position < capacity ? length - position : capacity))
  _ensures(return <= capacity && return <= length - position)
  _ensures((position < length && capacity > 0) ==> return > 0)
{
  size_t remaining = length - position;
  return remaining > capacity ? capacity : remaining;
}

/* Only interrupted reads are retried. A zero-length read cannot advance the part. */
enum { MPU_STOP, MPU_RETRY, MPU_APPEND };
static inline int mpu_read_action(int64_t received, bool interrupted, uint64_t requested)
  _ensures(return == (received < 0 && interrupted ? 1 : received > 0 && (_specint)received <= (_specint)requested ? 2 : 0))
{
  if (received < 0 && interrupted) return MPU_RETRY;
  if (received <= 0 || (uint64_t)received > requested) return MPU_STOP;
  return MPU_APPEND;
}

static inline bool mpu_total_fits(uint64_t total, uint64_t length, uint64_t object_limit, uint64_t size_limit)
  _ensures(return == ((_specint)total + (_specint)length <= (_specint)object_limit &&
                      (_specint)total + (_specint)length <= (_specint)size_limit))
{
  uint64_t limit = object_limit < size_limit ? object_limit : size_limit;
  return mpu_has_room(total, length, limit);
}

/* Publication must not begin until the response body and all computed headers are ready. */
static inline bool mpu_response_ready(bool body, size_t tag, size_t checksum, size_t generation)
  _ensures(return == (body && tag > 0 && checksum > 0 && generation > 0))
{
  return body && tag && checksum && generation;
}

/* Only a successful publication consumes the upload. */
static inline uint16_t mpu_publish_result(bool published, uint16_t status)
  _ensures(return == (published ? 200 : status == 503 ? 503 : status == 402 ? 402 : status == 403 ? 403 : 500))
{
  if (published) return 200U;
  if (status == 503U || status == 402U || status == 403U) return status;
  return 500U;
}

/* Zero stays invalid. Both listing APIs cap positive page sizes at one thousand. */
static inline uint64_t mpu_page_limit(uint64_t requested)
  _ensures(return == (requested > 1000 ? 1000 : requested))
{
  return requested > 1000U ? 1000U : requested;
}

enum { MPU_SKIP_PART, MPU_KEEP_PART, MPU_MORE_PARTS };
static inline int mpu_page_step(bool present, uint64_t count, uint64_t limit)
  _ensures(return == (!present ? 0 : count == limit ? 2 : 1))
{
  if (!present) return MPU_SKIP_PART;
  return count == limit ? MPU_MORE_PARTS : MPU_KEEP_PART;
}

/* With a bare key marker, resume after every upload of that key. */
static inline bool mpu_after_marker(int key_order, bool has_id, int id_order)
  _ensures(return == (key_order > 0 || (key_order == 0 && has_id && id_order > 0)))
{
  if (key_order != 0) return key_order > 0;
  return has_id && id_order > 0;
}

/* Insertion order is lexicographic by key and then upload ID. */
static inline bool mpu_item_before(int key_order, int id_order)
  _ensures(return == (key_order < 0 || (key_order == 0 && id_order < 0)))
{
  return key_order == 0 ? id_order < 0 : key_order < 0;
}
#endif
