#ifndef FEMU_STORAGE_CONFIG_ROUTES_H
#define FEMU_STORAGE_CONFIG_ROUTES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

typedef enum {
  SR_NONE = 0, /* `NotImplemented`, or a segment that does not decode (`route` answers `Err`) */
  SR_SET_RULES,
  SR_FB_ROOT,
  SR_FB_BUCKET,
  SR_FB_OBJECT,
  SR_GCS_LIST_BUCKETS,
  SR_GCS_LIST,
  SR_GCS_BUCKET,
  SR_GCS_BUCKET_SHORT,
  SR_GCS_OBJECT,
  SR_GCS_ACL,
  SR_GCS_ACL_ENTRY,
  SR_GCS_COPY,
  SR_GCS_UPLOAD,
  SR_FORM_UPLOAD,
  SR_XML_STYLE
} sr_kind_t;

/* Leading slashes have already been skipped. A trailing slash matters for XML writes and deletes. */
static inline size_t sr_trim_end(_array const uint8_t *path, size_t first, size_t len)
  _requires(first <= len && len <= path._length)
  _ensures(first <= return && return <= len)
  _ensures(return > first ==> path[return - 1] != 47)
  _ensures(_forall(size_t j, (return <= j && j < len) ==> path[j] == 47))
{
  size_t i = len;
  while (i > first)
    _invariant(first <= i && i <= len && len <= path._length)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> path[j] == 47))
    _decreases(i - first)
  {
    if (path[i - 1U] != '/') return i;
    i--;
  }
  return first;
}

static inline bool sr_has_prefix_segment(_array const uint8_t *path, size_t len, _array const uint8_t *prefix, size_t n)
  _requires(len <= path._length && n <= prefix._length)
  _ensures(return == (n <= len && (n == len || path[n] == 47) &&
                      _forall(size_t j, j < n ==> path[j] == prefix[j])))
{
  if (!femu_svc_prefix(path, len, prefix, n)) return false;
  return n == len || path[n] == '/';
}

/* The JSON API probes GET, POST, PUT, PATCH, DELETE. OPTIONS probes POST, GET, PUT, DELETE. Six ends either list. */
enum { SR_PROBES_DONE = 6 };
static inline uint32_t sr_method(uint32_t actual, bool canonical, bool options, size_t index)
  _requires(actual <= 5)
  _ensures(return == (canonical ? (index == 0 ? 1 : index == 1 ? 4 : index == 2 ? 5 : index == 3 ? 2 : index == 4 ? 3 : 6) :
                      options ? (index == 0 ? 4 : index == 1 ? 1 : index == 2 ? 5 : index == 3 ? 3 : 6) :
                      index == 0 ? actual : 6))
  _ensures(return <= 6)
{
  if (canonical) {
    if (index == 0U) return 1U;
    if (index == 1U) return 4U;
    if (index == 2U) return 5U;
    if (index == 3U) return 2U;
    return index == 4U ? 3U : SR_PROBES_DONE;
  }
  if (!options) return index == 0U ? actual : SR_PROBES_DONE;
  if (index == 0U) return 4U;
  if (index == 1U) return 1U;
  if (index == 2U) return 5U;
  return index == 3U ? 3U : SR_PROBES_DONE;
}

/* Only DELETE reserves the download prefix. Other verbs cannot reserve it by sharing a suffix. */
static inline bool sr_fallback(uint32_t method, bool internal, bool firebase, bool storage, bool upload, bool download)
  _ensures(return == ((method == 3 || method == 5) && (internal || firebase || storage || upload || (method == 3 && download))))
{
  if (method != 3U && method != 5U) return false;
  return internal || firebase || storage || upload || (method == 3U && download);
}

/* The App Check resource classifier takes 1 for ACL, 2 for a copy destination, 3 for a move and zero for any other tail. */
static inline uint32_t sr_resource_tail(bool acl, bool copy, bool bucket, bool object, bool move)
  _ensures(return == (acl ? 1 : copy && bucket && object ? 2 : move ? 3 : 0))
{
  if (acl) return 1U;
  if (copy && bucket && object) return 2U;
  return move ? 3U : 0U;
}

/* A download includes the object name. An upload ends at its object collection. */
static inline sr_kind_t sr_transfer(uint32_t method, size_t count, bool download, bool upload, bool shape)
  _ensures(return == (!shape ? 0 : download && method == 1 && count == 7 ? 9 :
            upload && (method == 3 || method == 4 || method == 5) && count == 6 ? 13 : 0))
{
  if (!shape) return SR_NONE;
  if (download && method == 1U && count == 7U) return SR_GCS_OBJECT;
  if (upload && count == 6U && method >= 3U && method <= 5U) return SR_GCS_UPLOAD;
  return SR_NONE;
}

/* The resource and Firebase App Check codes are one below the corresponding CORS kinds. */
static inline sr_kind_t sr_kind(uint32_t code)
  _ensures((_specint)return == (code > 0 && code <= 11 ? (_specint)code + 1 : 0))
{
  if (code == 0U || code > 11U) return SR_NONE;
  return (sr_kind_t)(code + 1U);
}

/* Segment zero names a prefix. A zero result ends the sequence of segments to decode after the bucket. */
static inline size_t sr_target(sr_kind_t kind, size_t bucket, size_t index)
  _requires(bucket >= 1 && bucket <= 4)
  _ensures(return == (index == 0 && (kind == 4 || (kind >= 9 && kind <= 12)) ? bucket + 2 :
                      index == 1 && kind == 11 ? bucket + 4 : index == 1 && kind == 12 ? bucket + 5 :
                      index == 2 && kind == 12 ? bucket + 7 : 0))
  _ensures(return < 12)
{
  if (index == 0U) {
    if (kind == SR_FB_OBJECT || (kind >= SR_GCS_OBJECT && kind <= SR_GCS_COPY)) return bucket + 2U;
  } else if (index == 1U) {
    if (kind == SR_GCS_ACL_ENTRY) return bucket + 4U;
    if (kind == SR_GCS_COPY) return bucket + 5U;
  } else if (index == 2U && kind == SR_GCS_COPY) {
    return bucket + 7U;
  }
  return 0U;
}

/* Root operations and bucket enumeration have no per-bucket CORS settings. */
static inline bool sr_names_bucket(sr_kind_t kind)
  _ensures(return == (kind == 3 || kind == 4 || (kind >= 6 && kind <= 15)))
{
  if (kind == SR_FB_BUCKET || kind == SR_FB_OBJECT) return true;
  return kind >= SR_GCS_LIST && kind <= SR_XML_STYLE;
}
#endif
