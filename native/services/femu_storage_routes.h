#ifndef FEMU_STORAGE_ROUTES_H
#define FEMU_STORAGE_ROUTES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* How Storage requests are classified (femu_storage.c): methods, App Check routes, header names; its listing order,
 * times, and the MD5 framing. */

#define FEMU_STORAGE_GET(s, n) (n == 3 && s[0] == 71 && s[1] == 69 && s[2] == 84)
#define FEMU_STORAGE_PATCH(s, n) (n == 5 && s[0] == 80 && s[1] == 65 && s[2] == 84 && s[3] == 67 && s[4] == 72)
#define FEMU_STORAGE_DELETE(s, n) \
  (n == 6 && s[0] == 68 && s[1] == 69 && s[2] == 76 && s[3] == 69 && s[4] == 84 && s[5] == 69)
#define FEMU_STORAGE_POST(s, n) (n == 4 && s[0] == 80 && s[1] == 79 && s[2] == 83 && s[3] == 84)
#define FEMU_STORAGE_PUT(s, n) (n == 3 && s[0] == 80 && s[1] == 85 && s[2] == 84)

/* 1 GET, 2 PATCH, 3 DELETE, 4 POST, 5 PUT, 0 any other method. */
static inline uint32_t femu_storage_method_code(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return == 1) == FEMU_STORAGE_GET(s, len))
  _ensures((return == 2) == FEMU_STORAGE_PATCH(s, len))
  _ensures((return == 3) == FEMU_STORAGE_DELETE(s, len))
  _ensures((return == 4) == FEMU_STORAGE_POST(s, len))
  _ensures((return == 5) == FEMU_STORAGE_PUT(s, len))
  _ensures(return <= 5)
{
  if (len == 3U) {
    if (s[2] != 84U) return 0U;
    if (s[0] == 71U && s[1] == 69U) return 1U;
    return s[0] == 80U && s[1] == 85U ? 5U : 0U;
  }
  if (len == 4U) return s[0] == 80U && s[1] == 79U && s[2] == 83U && s[3] == 84U ? 4U : 0U;
  if (len == 5U) return s[0] == 80U && s[1] == 65U && s[2] == 84U && s[3] == 67U && s[4] == 72U ? 2U : 0U;
  if (len != 6U) return 0U;
  return s[0] == 68U && s[1] == 69U && s[2] == 76U && s[3] == 69U && s[4] == 84U && s[5] == 69U ? 3U : 0U;
}

/* The App Check route (`se_ac_route_t`) of a path under `/v0` with `n` segments; `bucket` says that it has the form
 * `/v0/b/<bucket>/o`. 0 for none. */
static inline uint32_t femu_storage_ac_firebase(uint32_t method, size_t n, bool bucket)
  _ensures(return == ((method == 1 && n == 1) ? 1
                      : (bucket && n == 4 && (method == 1 || method == 4 || method == 5)) ? 2
                      : (bucket && n == 5 && method >= 1 && method <= 5) ? 3 : 0))
{
  if (method == 0U || method > 5U) return 0U;
  if (n == 1U) return method == 1U ? 1U : 0U;
  if (!bucket) return 0U;
  if (n == 4U) return method == 1U || method >= 4U ? 2U : 0U;
  return n == 5U ? 3U : 0U;
}

/* The same for a JSON API path: `k` segments from `b` on, `canonical` after `/storage/v1`. `object` says that the third
 * one is `o`, `tail` what follows the object: 1 `acl`, 2 a copy to another object, 0 anything else. */
static inline uint32_t femu_storage_ac_resource(uint32_t method, size_t k, bool canonical, bool object, uint32_t tail)
  _ensures(k == 1 ==> return == ((method == 1 && !canonical) ? 4 : 0))
  _ensures(k == 2 ==> return == ((method == 1 || method == 2) ? (canonical ? 6 : 7) : 0))
  _ensures(k == 3 ==> return == ((method == 1 && object) ? 5 : 0))
  _ensures(k == 4 ==> return == ((object && (method == 1 || method == 2 || method == 3 || method == 5)) ? 8 : 0))
  _ensures(k == 5 ==> return == ((object && method == 4 && tail == 1) ? 9 : 0))
  _ensures(k == 6 ==> return == ((object && method == 3 && tail == 1) ? 10 : 0))
  _ensures(k == 9 ==> return == ((object && method == 4 && tail == 2) ? 11 : 0))
  _ensures((k == 0 || k == 7 || k == 8 || k > 9) ==> return == 0)
{
  if (k == 1U) return method == 1U && !canonical ? 4U : 0U;
  if (k == 2U) {
    if (method != 1U && method != 2U) return 0U;
    return canonical ? 6U : 7U;
  }
  if (!object) return 0U;
  if (k == 3U) return method == 1U ? 5U : 0U;
  if (k == 4U) return (method >= 1U && method <= 3U) || method == 5U ? 8U : 0U;
  if (k == 5U) return method == 4U && tail == 1U ? 9U : 0U;
  if (k == 6U) return method == 3U && tail == 1U ? 10U : 0U;
  return k == 9U && method == 4U && tail == 2U ? 11U : 0U;
}

/* The route of a path no API matches: the XML API's (13), its form upload (14), or none (0) for a path PUT and DELETE
 * do not reach (`reserved`). */
static inline uint32_t femu_storage_ac_xml(uint32_t method, size_t n, bool reserved)
  _ensures(return == (((method == 3 || method == 5) && reserved) ? 0
                      : ((method == 1 || method == 3 || method == 5) && n >= 2) ? 13 : (method == 4 && n == 1) ? 14 : 0))
{
  if (method == 4U) return n == 1U ? 14U : 0U;
  if (method == 1U) return n >= 2U ? 13U : 0U;
  if (method != 3U && method != 5U) return 0U;
  return !reserved && n >= 2U ? 13U : 0U;
}

/* What the strict profile changes: it creates a bucket under its project's list and deletes one; the emulator profile
 * has no XML DELETE. `canonical` and `k` as in femu_storage_ac_resource, `n` counts all segments. */
static inline uint32_t femu_storage_ac_profile(bool strict, uint32_t method, uint32_t route, bool canonical, size_t n, size_t k)
  _ensures(!strict ==> return == ((method == 3 && route == 13) ? 0 : route))
  _ensures(strict ==> return == ((method == 4 && canonical && n == 3) ? 4 : (method == 3 && canonical && k == 2) ? 6 : route))
{
  if (!strict) return method == 3U && route == 13U ? 0U : route;
  if (canonical && method == 4U && n == 3U) return 4U;
  return canonical && method == 3U && k == 2U ? 6U : route;
}

/* What a bucket path of the JSON API asks (`k` segments from `b` on): 1 the list of buckets, 2 one bucket, 3 its
 * creation, 0 none of these. */
static inline uint32_t femu_storage_bucket_request(bool strict, bool canonical, uint32_t method, size_t k)
  _ensures(return == ((k == 1 && !canonical && method == 1) ? 1
                      : (k == 2 && (canonical || strict) && (method == 1 || method == 2)) ? 2
                      : (k == 2 && canonical && strict && method == 3) ? 2
                      : (k == 1 && canonical && strict && method == 4) ? 3 : 0))
{
  if (k == 1U) {
    if (!canonical) return method == 1U ? 1U : 0U;
    return strict && method == 4U ? 3U : 0U;
  }
  if (k != 2U || (!canonical && !strict)) return 0U;
  if (method == 1U || method == 2U) return 2U;
  return method == 3U && canonical && strict ? 2U : 0U;
}

/* The end of the whole seconds of a formatted time: its point, or the `Z` at `zone`. The three digits after the point go
 * to `out`, zeros where it has fewer. */
static inline size_t femu_storage_millis(_array const uint8_t *s, size_t len, _out size_t *zone, _array uint8_t *out)
  _requires(len <= s._length && out._length == 3)
  _ensures(out._length == 3)
  _ensures(return <= *zone && *zone <= len)
  _ensures(*zone < len ==> s[*zone] == 90)
  _ensures(_forall(size_t j, j < *zone ==> s[j] != 90))
  _ensures(return < *zone ==> s[return] == 46)
  _ensures(_forall(size_t j, j < return ==> s[j] != 46))
  _ensures(_forall(size_t i, i < 3 ==> out[i] == ((_specint)return + 1 + i < (_specint)*zone ? s[return + 1 + i] : 48)))
{
  size_t end = femu_svc_find(s, 0U, len, 90U);
  *zone = end;
  size_t dot = femu_svc_find(s, 0U, end, 46U);
  size_t rest = end - dot;
  if (rest > 1U) out[0] = s[dot + 1U]; else out[0] = 48U;
  if (rest > 2U) out[1] = s[dot + 2U]; else out[1] = 48U;
  if (rest > 3U) out[2] = s[dot + 3U]; else out[2] = 48U;
  return dot;
}

#define FEMU_STORAGE_FIREBASE_SCHEME(s) \
  (s[0] == 70 && s[1] == 105 && s[2] == 114 && s[3] == 101 && s[4] == 98 && s[5] == 97 && s[6] == 115 && s[7] == 101 && s[8] == 32)
#define FEMU_STORAGE_OWNER(s) (s[9] == 111 && s[10] == 119 && s[11] == 110 && s[12] == 101 && s[13] == 114)

/* An `Authorization` of an end user: the scheme `Firebase` with anything but the owner's token. */
static inline bool femu_storage_end_user(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 9 && FEMU_STORAGE_FIREBASE_SCHEME(s) && !(len == 14 && FEMU_STORAGE_OWNER(s))))
{
  if (len < 9U) return false;
  if (s[0] != 70U || s[1] != 105U || s[2] != 114U || s[3] != 101U || s[4] != 98U) return false;
  if (s[5] != 97U || s[6] != 115U || s[7] != 101U || s[8] != 32U) return false;
  if (len != 14U) return true;
  return !(s[9] == 111U && s[10] == 119U && s[11] == 110U && s[12] == 101U && s[13] == 114U);
}

#define FEMU_STORAGE_LOW(s, i, c) (FEMU_SVC_LOWER(s[i]) == c)
#define FEMU_STORAGE_CORS_PREFIX(s) \
  (FEMU_STORAGE_LOW(s, 0, 97) && FEMU_STORAGE_LOW(s, 1, 99) && FEMU_STORAGE_LOW(s, 2, 99) && FEMU_STORAGE_LOW(s, 3, 101) && \
   FEMU_STORAGE_LOW(s, 4, 115) && FEMU_STORAGE_LOW(s, 5, 115) && s[6] == 45 && FEMU_STORAGE_LOW(s, 7, 99) && \
   FEMU_STORAGE_LOW(s, 8, 111) && FEMU_STORAGE_LOW(s, 9, 110) && FEMU_STORAGE_LOW(s, 10, 116) && FEMU_STORAGE_LOW(s, 11, 114) && \
   FEMU_STORAGE_LOW(s, 12, 111) && FEMU_STORAGE_LOW(s, 13, 108) && s[14] == 45)
#define FEMU_STORAGE_VARY(s) \
  (FEMU_STORAGE_LOW(s, 0, 118) && FEMU_STORAGE_LOW(s, 1, 97) && FEMU_STORAGE_LOW(s, 2, 114) && FEMU_STORAGE_LOW(s, 3, 121))

/* A response header that CORS decides, in any case: 1 `access-control-...`, 2 `vary`, 0 any other. */
static inline uint32_t femu_storage_cors_header(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return == 1) == (len >= 15 && FEMU_STORAGE_CORS_PREFIX(s)))
  _ensures((return == 2) == (len == 4 && FEMU_STORAGE_VARY(s)))
  _ensures(return <= 2)
{
  if (len == 4U) {
    return femu_svc_lower(s[0]) == 118U && femu_svc_lower(s[1]) == 97U && femu_svc_lower(s[2]) == 114U &&
           femu_svc_lower(s[3]) == 121U ? 2U : 0U;
  }
  if (len < 15U || s[6] != 45U || s[14] != 45U) return 0U;
  if (femu_svc_lower(s[0]) != 97U || femu_svc_lower(s[1]) != 99U || femu_svc_lower(s[2]) != 99U) return 0U;
  if (femu_svc_lower(s[3]) != 101U || femu_svc_lower(s[4]) != 115U || femu_svc_lower(s[5]) != 115U) return 0U;
  if (femu_svc_lower(s[7]) != 99U || femu_svc_lower(s[8]) != 111U || femu_svc_lower(s[9]) != 110U) return 0U;
  if (femu_svc_lower(s[10]) != 116U || femu_svc_lower(s[11]) != 114U || femu_svc_lower(s[12]) != 111U) return 0U;
  return femu_svc_lower(s[13]) == 108U ? 1U : 0U;
}

#define FEMU_STORAGE_MD5_NAME(s, n) (n == 3 && FEMU_STORAGE_LOW(s, 0, 109) && FEMU_STORAGE_LOW(s, 1, 100) && s[2] == 53)
#define FEMU_STORAGE_CRC_NAME(s, n) \
  (n == 6 && FEMU_STORAGE_LOW(s, 0, 99) && FEMU_STORAGE_LOW(s, 1, 114) && FEMU_STORAGE_LOW(s, 2, 99) && s[3] == 51 && \
   s[4] == 50 && FEMU_STORAGE_LOW(s, 5, 99))

/* The digest an `x-goog-hash` item names, in any case: 1 `md5`, 2 `crc32c`, 0 any other. */
static inline uint32_t femu_storage_hash_name(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return == 1) == FEMU_STORAGE_MD5_NAME(s, len))
  _ensures((return == 2) == FEMU_STORAGE_CRC_NAME(s, len))
  _ensures(return <= 2)
{
  if (len == 3U) return femu_svc_lower(s[0]) == 109U && femu_svc_lower(s[1]) == 100U && s[2] == 53U ? 1U : 0U;
  if (len != 6U || s[3] != 51U || s[4] != 50U) return 0U;
  if (femu_svc_lower(s[0]) != 99U || femu_svc_lower(s[1]) != 114U) return 0U;
  return femu_svc_lower(s[2]) == 99U && femu_svc_lower(s[5]) == 99U ? 2U : 0U;
}

/* The order of two listing entries: their names, then the object before the prefix of the same name. */
static inline int femu_storage_entry_order(int name_order, bool a_prefix, bool b_prefix)
  _ensures(return == (name_order != 0 ? name_order : (a_prefix && !b_prefix) ? 1 : (!a_prefix && b_prefix) ? -1 : 0))
{
  if (name_order != 0) return name_order;
  if (a_prefix == b_prefix) return 0;
  return a_prefix ? 1 : -1;
}

/* The little-endian number at `at` (a message word of MD5). */
static inline uint32_t femu_storage_le32_get(_array const uint8_t *s, size_t at)
  _requires(at < s._length && s._length - at >= 4)
  _ensures((_specint)return ==
           (_specint)s[at] + (_specint)s[at + 1] * 256 + (_specint)s[at + 2] * 65536 + (_specint)s[at + 3] * 16777216)
{
  return (uint32_t)s[at] + (uint32_t)s[at + 1U] * 256U + (uint32_t)s[at + 2U] * 65536U + (uint32_t)s[at + 3U] * 16777216U;
}

/* Writes `value` at `at`, its low byte first. */
static inline void femu_storage_le32_put(uint32_t value, _array uint8_t *out, size_t at)
  _requires(at < out._length && out._length - at >= 4)
  _ensures(out._length == _old(out._length))
  _ensures((_specint)out[at] + (_specint)out[at + 1] * 256 + (_specint)out[at + 2] * 65536 + (_specint)out[at + 3] * 16777216 ==
           (_specint)value)
  _ensures(_forall(size_t j, (j < out._length && (j < at || j >= at + 4)) ==> out[j] == _old(out[j])))
{
  out[at] = (uint8_t)(value % 256U);
  out[at + 1U] = (uint8_t)((value / 256U) % 256U);
  out[at + 2U] = (uint8_t)((value / 65536U) % 256U);
  out[at + 3U] = (uint8_t)(value / 16777216U);
}

/* The bytes of the last MD5 blocks: the tail, a one bit and the eight bytes of the length, in whole blocks of 64. */
static inline size_t femu_storage_md5_padded(size_t tail)
  _requires(tail < 64)
  _ensures(return % 64 == 0 && return >= tail + 9 && return < tail + 9 + 64)
{
  return tail < 56U ? 64U : 128U;
}

/* How many of `len` bytes make whole MD5 blocks. */
static inline size_t femu_storage_md5_whole(size_t len)
  _ensures(return <= len && return % 64 == 0 && len - return < 64)
{
  return len - len % 64U;
}

#endif
