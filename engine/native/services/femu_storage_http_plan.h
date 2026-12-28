#ifndef FEMU_STORAGE_HTTP_PLAN_H
#define FEMU_STORAGE_HTTP_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only object routes use GET semantics for HEAD. XML names can span several segments. */
static inline bool femu_storage_head_object(size_t count, size_t resource, bool object, bool firebase)
  _ensures(return == (resource != 0 ? resource == 4 && object : firebase ? count == 5 : count >= 2))
{
  if (resource != 0U) return resource == 4U && object;
  return firebase ? count == 5U : count >= 2U;
}

static inline bool femu_storage_shared_head(uint32_t path, size_t length)
  _ensures(return == (length != 0 && (path == 2 || path == 3 || path == 5)))
{
  return length != 0U && (path == 2U || path == 3U || path == 5U);
}

/* Go serializes the default lifecycle as an empty rule array. */
static inline bool femu_storage_empty_lifecycle(size_t fields, bool array, size_t rules)
  _ensures(return == (fields == 0 || (fields == 1 && array && rules == 0)))
{
  return fields == 0U || (fields == 1U && array && rules == 0U);
}

/* Index into the Storage reason phrases. Unlisted codes retain the historical fallback. */
static inline uint32_t femu_storage_reason_index(uint32_t status)
  _ensures(return < 19)
  _ensures(return == (status == 200 ? 0 : status == 204 ? 1 : status == 206 ? 2 : status == 304 ? 3 :
                      status == 308 ? 4 : status == 400 ? 5 : status == 401 ? 6 : status == 403 ? 7 :
                      status == 404 ? 8 : status == 412 ? 9 : status == 413 ? 10 : status == 429 ? 11 :
                      status == 499 ? 12 : status == 501 ? 13 : status == 402 ? 15 : status == 409 ? 16 :
                      status == 416 ? 17 : status == 503 ? 18 : 14))
{
  if (status == 200U) return 0U;
  if (status == 204U) return 1U;
  if (status == 206U) return 2U;
  if (status == 304U) return 3U;
  if (status == 308U) return 4U;
  if (status == 400U) return 5U;
  if (status == 401U) return 6U;
  if (status == 403U) return 7U;
  if (status == 404U) return 8U;
  if (status == 412U) return 9U;
  if (status == 413U) return 10U;
  if (status == 429U) return 11U;
  if (status == 499U) return 12U;
  if (status == 501U) return 13U;
  if (status == 402U) return 15U;
  if (status == 409U) return 16U;
  if (status == 416U) return 17U;
  if (status == 503U) return 18U;
  return 14U;
}

/* A failed insertion leaves the count unchanged even if a previous writer had a larger capacity. */
static inline size_t femu_storage_header_next(size_t count, size_t capacity)
  _ensures(count >= capacity ==> return == count)
  _ensures(count < capacity ==> ((_specint)return == (_specint)count + 1 && return <= capacity))
  _ensures((return != count) == (count < capacity))
{
  if (count >= capacity) return count;
  return count + 1U;
}

/* The capacity of a header array that takes `more` headers after `count`: the present one when they fit, else twice it
 * or exactly what is needed, whichever is larger. Zero when more than `limit` headers would be needed. */
static inline size_t femu_storage_header_capacity(size_t count, size_t more, size_t capacity, size_t limit)
  _requires(capacity <= limit)
  _ensures((_specint)count + more > limit ==> return == 0)
  _ensures((_specint)count + more <= capacity ==> return == capacity)
  _ensures(((_specint)count + more > capacity && (_specint)count + more <= limit) ==>
           (_specint)return == (((_specint)capacity * 2 <= limit && (_specint)capacity * 2 > (_specint)count + more)
                                    ? (_specint)capacity * 2 : (_specint)count + more))
  _ensures(return <= limit)
{
  if (count > limit || more > limit - count) return 0U;
  size_t needed = count + more;
  if (needed <= capacity) return capacity;
  if (capacity <= limit / 2U && capacity * 2U > needed) return capacity * 2U;
  return needed;
}

/* Stable in-place deletion. The output prefix ends at or before the next unread header. */
static inline size_t femu_storage_header_kept(size_t kept, size_t at, size_t count, bool drop)
  _ensures((kept > at || at >= count || drop) ==> return == kept)
  _ensures((kept <= at && at < count && !drop) ==> (_specint)return == (_specint)kept + 1)
  _ensures(kept <= at && at < count ==> ((_specint)return <= (_specint)at + 1 && return <= count))
{
  if (kept > at || at >= count || drop) return kept;
  return kept + 1U;
}

/* Reservation hint for a fixed envelope and up to eight copies of a field. Zero uses buffer growth. */
static inline size_t femu_storage_wire_size(size_t fixed, size_t len, size_t copies, size_t limit)
  _requires(copies == 1 || copies == 2 || copies == 4 || copies == 5 || copies == 8)
  _ensures((_specint)fixed + (_specint)copies * len > limit ==> return == 0)
  _ensures((_specint)fixed + (_specint)copies * len <= limit ==> (_specint)return == (_specint)fixed + (_specint)copies * len)
  _ensures(return <= limit)
{
  if (fixed > limit) return 0U;
  size_t space = limit - fixed;
  if (copies == 1U) return len > space ? 0U : fixed + len;
  if (copies == 2U) return len > space / 2U ? 0U : fixed + 2U * len;
  if (copies == 4U) return len > space / 4U ? 0U : fixed + 4U * len;
  if (copies == 5U) return len > space / 5U ? 0U : fixed + 5U * len;
  return len > space / 8U ? 0U : fixed + 8U * len;
}

/* Advance after a comma, including a final empty field. Never form len + 1. */
static inline bool femu_storage_delimiter_next(size_t end, size_t len, _out size_t *next)
  _requires(end <= len)
  _ensures(return == (end < len))
  _ensures(*next <= len)
  _ensures((_specint)*next == (_specint)end + (return ? 1 : 0))
{
  if (end == len) {
    *next = len;
    return false;
  }
  *next = end + 1U;
  return true;
}

/* The forwarding list is lower-case. Fold only the request bytes. */
#define FEMU_ST_REQUEST_BYTE(c) ((c) >= 65 && (c) <= 90 ? (_specint)(c) + 32 : (_specint)(c))
static inline bool femu_storage_forward_name(_array const uint8_t *name, size_t n, _array const uint8_t *lower, size_t len)
  _requires(n <= name._length && len <= lower._length)
  _ensures(return == (n == len && _forall(size_t j, j < n ==> FEMU_ST_REQUEST_BYTE(name[j]) == lower[j])))
{
  if (n != len) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == len && n <= name._length && len <= lower._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_ST_REQUEST_BYTE(name[j]) == lower[j]))
    _decreases(n - i)
  {
    uint8_t ch = name[i];
    if (ch >= 65U && ch <= 90U) ch = (uint8_t)(ch + 32U);
    if (ch != lower[i]) return false;
    i++;
  }
  return true;
}
#undef FEMU_ST_REQUEST_BYTE

/* A repeated forwarded header reads as an empty string (1). A single permitted value is passed through (2). */
static inline uint32_t femu_storage_forward_value(size_t seen, bool raw, bool text)
  _ensures(return == (seen == 0 ? 0 : seen > 1 ? 1 : (raw || text) ? 2 : 0))
{
  if (seen == 0U) return 0U;
  if (seen > 1U) return 1U;
  return raw || text ? 2U : 0U;
}

static inline bool femu_storage_accept_host(bool present, size_t length, bool safe)
  _ensures(return == (present && length > 0 && length <= 255 && safe))
{
  return present && length > 0U && length <= 255U && safe;
}

static inline bool femu_storage_bad_origin(size_t count, bool present, bool loopback)
  _ensures(return == (count > 1 || (present && !loopback)))
{
  return count > 1U || (present && !loopback);
}

/* JSON API and configured buckets take priority over the generic preflight and the restricted setRules list. */
static inline uint32_t femu_storage_preflight_kind(bool json, bool bucket, bool rules)
  _ensures(return == (json ? 1 : bucket ? 2 : rules ? 3 : 0))
{
  if (json) return 1U;
  if (bucket) return 2U;
  return rules ? 3U : 0U;
}

/* On Firebase, use the requested method (1), echo the named headers (2), or omit empty names (3). */
static inline uint32_t femu_storage_preflight_field(bool firebase, bool methods, bool headers, bool present, bool names)
  _ensures(return == (!firebase ? 0 : methods ? 1 : !headers ? 0 : (present && names) ? 2 : 3))
{
  if (!firebase) return 0U;
  if (methods) return 1U;
  if (!headers) return 0U;
  return present && names ? 2U : 3U;
}

static inline bool femu_storage_note_success(size_t bucket, uint32_t status)
  _ensures(return == (bucket > 0 && 200 <= status && status < 300))
{
  return bucket != 0U && status >= 200U && status < 300U;
}

/* Return 0 for no framing, 1 for framing alone, 2 for production charset followed by framing. */
static inline uint32_t femu_storage_frame_policy(bool strict, bool rules, bool denied, bool invalid)
  _ensures(return == ((!strict || rules) ? 0 : (denied || invalid) ? 1 : 2))
{
  if (!strict || rules) return 0U;
  return denied || invalid ? 1U : 2U;
}

/* Return the JSON API origin source (0 absent, 1 request, 2 cancelled session).
 * The ordinary unframed fallback depends on the request origin even for cancellations. */
static inline uint32_t femu_storage_response_cors(bool framed, bool strict, bool origin, bool bucket, bool json,
                                                  uint32_t status, size_t session, _out bool *nosniff, _out bool *fallback)
  _ensures(*nosniff == (!framed && strict))
  _ensures(*fallback == (!framed && (origin || strict) && !bucket && !(json && origin)))
  _ensures(return == (!json ? 0 : (status == 499 && session > 0) ? 2 : origin ? 1 : 0))
{
  *nosniff = !framed && strict;
  *fallback = !framed && (origin || strict) && !bucket && !(json && origin);
  if (!json) return 0U;
  if (status == 499U && session > 0U) return 2U;
  return origin ? 1U : 0U;
}

/* The 499 response uses a short list. A successful media GET and an ETag in a JSON body affect the ordinary list. */
static inline bool femu_storage_exposure(bool get, uint32_t status, bool alt, bool location, bool header_etag, bool body_etag,
                                         _out bool *media, _out bool *etag, _out bool *pragma)
  _ensures(return == (status == 499))
  _ensures(*media == (get && status < 400 && alt))
  _ensures(*etag == (header_etag || (status == 200 && body_etag)))
  _ensures(*pragma == (*media || location || status >= 400))
{
  *media = get && status < 400U && alt;
  *etag = header_etag || (status == 200U && body_etag);
  *pragma = *media || location || status >= 400U;
  return status == 499U;
}

/* Absent match (0), Firebase pass-through (1), or XML with wildcard expansion (2). */
static inline uint32_t femu_storage_bucket_response(bool origin, bool matched, bool firebase)
  _ensures(return == (origin && matched ? (firebase ? 1 : 2) : 0))
{
  if (!origin || !matched) return 0U;
  return firebase ? 1U : 2U;
}

/* Return whole body (0), partial with or without the full checksum (1 or 2), empty JSON suffix (3),
 * or the JSON and Firebase range errors (4 and 5). */
static inline uint32_t femu_storage_media_range(uint32_t range, uint32_t style)
  _ensures(return == (range == 1 ? (style == 1 ? 2 : 1) : range == 2 ? (style == 1 ? 4 : style == 2 ? 5 : 0) :
                      (range == 3 && style == 1) ? 3 : 0))
{
  if (range == 1U) return style == 1U ? 2U : 1U;
  if (range == 2U) {
    if (style == 1U) return 4U;
    if (style == 2U) return 5U;
  }
  return range == 3U && style == 1U ? 3U : 0U;
}

/* Convert inclusive offsets to a length only within the actual object, including for file-backed objects. */
static inline uint64_t femu_storage_media_extent(uint64_t total, uint64_t start, uint64_t end)
  _ensures((return != 0) == (start <= end && end < total))
  _ensures(return != 0 ==> (_specint)start + return == (_specint)end + 1)
  _ensures(return != 0 ==> (_specint)start + return <= total)
  _ensures(return <= total)
{
  if (start > end || end >= total) return 0U;
  return end - start + 1U;
}

/* The JSON API forces attachment (1), while Firebase preserves an explicitly empty value (2). */
static inline uint32_t femu_storage_media_disposition(uint32_t style, bool marked, size_t length)
  _ensures(return == (style == 1 ? 1 : (marked || length > 0) ? 2 : 0))
{
  if (style == 1U) return 1U;
  return marked || length > 0U ? 2U : 0U;
}

/* Ordinary generation tag (0), Firebase digest (1), multipart completion tag (2) or revised tag (3). */
static inline uint32_t femu_storage_media_tag(uint32_t style, size_t multipart, uint64_t revision)
  _ensures(return == (multipart > 0 ? (revision == 1 ? 2 : 3) : style == 2 ? 1 : 0))
{
  if (multipart != 0U) return revision == 1U ? 2U : 3U;
  return style == 2U ? 1U : 0U;
}

/* Empty stored types are extra headers (0), unsafe types use the binary default (1), safe types pass through (2). */
static inline uint32_t femu_storage_media_type(size_t length, bool formatted, bool safe)
  _ensures(return == (length == 0 ? 0 : (formatted && safe) ? 2 : 1))
{
  if (length == 0U) return 0U;
  return formatted && safe ? 2U : 1U;
}

#endif
