#ifndef FEMU_STORAGE_XML_PLAN_H
#define FEMU_STORAGE_XML_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only reads admit an unsigned request through public object or bucket access. */
static inline bool femu_storage_xml_access(bool read, bool bearer, bool client, bool object, bool bucket)
  _ensures(return == (bearer || client || (read && (object || bucket))))
{
  if (bearer || client) return true;
  return read && (object || bucket);
}

/* The service uses its configured verifier only for a strict request with at least one key. */
static inline bool femu_storage_xml_verify(bool strict, bool configured, size_t count)
  _ensures(return == (strict && configured && count != 0))
{
  return strict && configured && count > 0U;
}

/* The existing verifier classifies unsigned requests separately. A V4 request needs both checks. */
static inline bool femu_storage_xml_verdict(uint32_t verdict, bool body_matches)
  _ensures(return == (verdict == 0 || (verdict == 1 && body_matches)))
{
  if (verdict == 0U) return true;
  return verdict == 1U && body_matches;
}

/* Preserve the order of expired (1), invalid (2), missing header (3), and denied unsigned (4) responses. */
static inline uint32_t femu_storage_xml_upload_status(uint32_t judged, bool strict, bool missing, bool bearer)
  _ensures(return == (judged == 2 ? 1 : judged == 3 ? 2 : judged == 0 && strict ? (missing ? 3 : bearer ? 0 : 4) : 0))
{
  if (judged == 2U) return 1U;
  if (judged == 3U) return 2U;
  if (judged == 0U && strict) return missing ? 3U : bearer ? 0U : 4U;
  return 0U;
}

/* A copy source has one optional leading slash, a nonempty bucket and a nonempty remainder. */
static inline size_t femu_storage_xml_start(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && s[0] == 47 ? 1 : 0))
  _ensures(return <= n)
{
  return n > 0U && s[0] == 47U ? 1U : 0U;
}

static inline bool femu_storage_xml_source(size_t start, size_t end, size_t next, size_t n)
  _ensures(return == (start < end && end < next && next < n))
{
  return start < end && end < next && next < n;
}

/* Strong comparison for If-Match and weak comparison for If-None-Match. */
static inline bool femu_storage_xml_matches(bool star, bool equal, bool weak, bool none)
  _ensures(return == (star || (equal && (!weak || none))))
{
  return star || (equal && (!weak || none));
}

static inline uint32_t femu_storage_xml_condition(bool none, bool hit)
  _ensures(return == (none ? (hit ? 304 : 0) : (hit ? 0 : 412)))
{
  if (none) return hit ? 304U : 0U;
  return hit ? 0U : 412U;
}

/* A multipart selector takes precedence over a single PUT. */
static inline uint32_t femu_storage_xml_transfer(bool id, bool part, bool uploads, bool put)
  _ensures(return == (id || part || uploads ? 1 : put ? 2 : 0))
{
  if (id || part || uploads) return 1U;
  return put ? 2U : 0U;
}

/* Insert a diagnostic before </Error>. The caller can only copy a prefix from a complete closing tag. */
static inline size_t femu_storage_xml_extra(size_t body, size_t extra, size_t limit, _out size_t *prefix)
  _ensures((return > 0) == (body >= 8 && (_specint)body + extra <= limit))
  _ensures(return <= limit)
  _ensures(return > 0 ==> ((_specint)return == (_specint)body + extra && (_specint)*prefix + 8 == body))
  _ensures(return == 0 ==> *prefix == 0)
{
  if (body < 8U || body > limit || extra > limit - body) {
    *prefix = 0U;
    return 0U;
  }
  *prefix = body - 8U;
  return body + extra;
}

/* The form policy validator distinguishes an unsigned submission, bad policy data and internal failure. */
static inline uint16_t femu_storage_policy_status(uint32_t policy)
  _ensures(return == (policy == 0 ? 0 : policy == 1 ? 403 : policy <= 6 ? 400 : 500))
{
  if (policy == 0U) return 0U;
  if (policy == 1U) return 403U;
  return policy <= 6U ? 400U : 500U;
}

/* A file part (1) takes precedence over the "key" field name (2). Ordinary fields keep their input order. */
static inline uint32_t femu_storage_form_part(bool file, bool key)
  _ensures(return == (file ? 1 : key ? 2 : 0))
{
  if (file) return 1U;
  return key ? 2U : 0U;
}

/* The strict policy sees one final key field. Missing key/file (1) precedes an allocation refusal (2). */
static inline uint32_t femu_storage_form_space(bool key, bool file, size_t count, size_t maximum, _out size_t *slots)
  _ensures(return == (!key || !file ? 1 : count >= maximum ? 2 : 0))
  _ensures(return == 0 ==> ((_specint)*slots == (_specint)count + 1 && *slots <= maximum))
  _ensures(return != 0 ==> *slots == 0)
{
  if (!key || !file || count >= maximum) {
    *slots = 0U;
    if (!key || !file) return 1U;
    return 2U;
  }
  *slots = count + 1U;
  return 0U;
}

/* Header numbers follow the refusal order: type, disposition, encoding, language and cache control. */
static inline uint32_t femu_storage_form_header(bool type, bool cache, bool disposition, bool encoding, bool language)
  _ensures(return == (type ? 1 : cache ? 5 : disposition ? 2 : encoding ? 3 : language ? 4 : 0))
  _ensures(return <= 5)
{
  if (type) return 1U;
  if (cache) return 5U;
  if (disposition) return 2U;
  if (encoding) return 3U;
  return language ? 4U : 0U;
}

/* Replace a repeated key (1) or shift the exact suffix to make room (2). */
static inline uint32_t femu_storage_form_insert(size_t at, size_t count, bool equal, _out size_t *tail)
  _ensures(return == (at > count ? 0 : at < count && equal ? 1 : 2))
  _ensures(return == 2 ==> (_specint)at + *tail == count)
  _ensures(return != 2 ==> *tail == 0)
{
  if (at > count || (at < count && equal)) {
    *tail = 0U;
    return at > count ? 0U : 1U;
  }
  *tail = count - at;
  return 2U;
}

/* Object size is checked before custom metadata. */
static inline uint16_t femu_storage_form_limit(uint64_t size, uint64_t maximum, size_t metadata)
  _ensures(return == (size > maximum ? 413 : metadata > 8192 ? 400 : 0))
{
  if (size > maximum) return 413U;
  return metadata > 8192U ? 400U : 0U;
}

static inline uint8_t femu_storage_etag_digit(uint8_t n)
  _requires(n < 16)
  _ensures((_specint)return == (_specint)n + (n < 10 ? 48 : 87))
{
  if (n < 10U) return (uint8_t)(48U + n);
  return (uint8_t)(87U + n);
}

#define FEMU_ST_ETAG_DIGIT(v) ((_specint)v + (v < 10 ? 48 : 87))

/* A raw 16-byte digest becomes a NUL-terminated lowercase ETag. */
static inline void femu_storage_etag_hex(_array const uint8_t *source, _array uint8_t *out)
  _requires(source._length == 16 && out._length == 33)
  _ensures(out._length == 33 && out[32] == 0)
  _ensures(_forall(size_t j, j < 16 ==> ((_specint)out[2 * j] == FEMU_ST_ETAG_DIGIT(source[j] / 16) &&
                                         (_specint)out[2 * j + 1] == FEMU_ST_ETAG_DIGIT(source[j] % 16))))
{
  size_t i = 0U;
  while (i < 16U)
    _invariant(i <= 16 && source._length == 16 && out._length == 33)
    _invariant(_forall(size_t j, j < i ==> ((_specint)out[2 * j] == FEMU_ST_ETAG_DIGIT(source[j] / 16) &&
                                           (_specint)out[2 * j + 1] == FEMU_ST_ETAG_DIGIT(source[j] % 16))))
    _decreases(16 - i)
  {
    uint8_t byte = source[i];
    uint8_t high = femu_storage_etag_digit((uint8_t)(byte / 16U));
    uint8_t low = femu_storage_etag_digit((uint8_t)(byte % 16U));
    out[2U * i] = high;
    out[2U * i + 1U] = low;
    i++;
  }
  out[32] = 0U;
}
#undef FEMU_ST_ETAG_DIGIT

#endif
