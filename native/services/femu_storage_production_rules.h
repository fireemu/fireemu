#ifndef FEMU_STORAGE_PRODUCTION_RULES_H
#define FEMU_STORAGE_PRODUCTION_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* Split a Unix timestamp at the preceding midnight, including the second before the epoch and INT64_MIN. */
static inline int64_t st_split_day(int64_t epoch, _out uint32_t *seconds)
  _ensures(return >= -110000000000000 && return <= 110000000000000 && *seconds < 86400)
  _ensures((_specint)return * 86400 + (_specint)*seconds == (_specint)epoch)
{
  if (epoch >= 0) {
    uint64_t s = (uint64_t)epoch;
    *seconds = (uint32_t)(s % 86400ULL);
    return (int64_t)(s / 86400ULL);
  }
  uint64_t before = (uint64_t)(-(epoch + 1LL));
  *seconds = 86399U - (uint32_t)(before % 86400ULL);
  return -1LL - (int64_t)(before / 86400ULL);
}

/* Adding a whole number of weeks keeps the remainder nonnegative. Thursday is index zero. */
static inline uint32_t st_weekday(int64_t days)
  _requires(days >= -110000000000000 && days <= 110000000000000)
  _ensures(return < 7 && (_specint)return == ((_specint)days + 112000000000000) % 7)
{
  return (uint32_t)((uint64_t)(days + 112000000000000LL) % 7ULL);
}

/* Gregorian eras start on March 1 and repeat every 400 years. Shift by 800 million full eras to divide unsigned. */
static inline int64_t st_calendar_era(int64_t days, _out uint32_t *within)
  _requires(days >= -110000000000000 && days <= 110000000000000)
  _ensures(return >= -800000000 && return <= 800000000 && *within < 146097)
  _ensures((_specint)return * 146097 + (_specint)*within == (_specint)days + 719468)
{
  uint64_t shifted = (uint64_t)(days + 116877600719468LL);
  *within = (uint32_t)(shifted % 146097ULL);
  return (int64_t)(shifted / 146097ULL) - 800000000LL;
}

/* Day zero is March 1. The final leap day of an era still belongs to its year 399. */
static inline uint32_t st_era_year(uint32_t within, _out uint32_t *ordinal)
  _requires(within < 146097)
  _ensures(return <= 399 && *ordinal <= 365)
  _ensures(return == (within - within / 1460 + within / 36524 - within / 146096) / 365)
  _ensures(365 * return + return / 4 - return / 100 + *ordinal == within)
{
  uint32_t y = (within - within / 1460U + within / 36524U - within / 146096U) / 365U;
  *ordinal = within - (365U * y + y / 4U - y / 100U);
  return y;
}

/* In March-based order, five consecutive months start 153 days apart. */
static inline uint32_t st_calendar_month(uint32_t ordinal, _out uint32_t *day)
  _requires(ordinal <= 365)
  _ensures(return >= 1 && return <= 12 && *day >= 1 && *day <= 31)
  _ensures((return >= 3 ? return - 3 : return + 9) == (5 * ordinal + 2) / 153)
  _ensures((153 * (return >= 3 ? return - 3 : return + 9) + 2) / 5 + *day == ordinal + 1)
{
  uint32_t m = (5U * ordinal + 2U) / 153U;
  *day = ordinal + 1U - (153U * m + 2U) / 5U;
  return m < 10U ? m + 3U : m - 9U;
}

/* An initial newline inside the opening delimiter marks a body the writer has already formatted. */
static inline bool st_formatted(_array const uint8_t *body, size_t len, bool arrays)
  _requires(len <= body._length)
  _ensures(return == (len >= 2 && body[1] == 10 && (body[0] == 123 || (arrays && body[0] == 91))))
{
  if (len < 2U || body[1] != '\n') return false;
  return body[0] == '{' || (arrays && body[0] == '[');
}

/* Reserve space for the pretty printer and its fixed prefix. The two callers always request a nonempty prefix. */
static inline size_t st_body_capacity(size_t length, size_t prefix, size_t limit)
  _ensures((_specint)return == (2 * (_specint)length + (_specint)prefix <= (_specint)limit ?
                                 2 * (_specint)length + (_specint)prefix : 0))
{
  if (prefix > limit || length > (limit - prefix) / 2U) return 0U;
  return 2U * length + prefix;
}

/* Only structured JSON is laid out. The two front ends have distinct orders and final newline rules. */
static inline int st_layout_mode(int wire, int kind, bool formatted)
  _ensures(return == (formatted || (kind != 5 && kind != 6) ? 0 : wire == 1 ? 1 : wire == 2 ? 2 : 0))
{
  if (formatted || (kind != 5 && kind != 6)) return 0;
  if (wire == 1 || wire == 2) return wire;
  return 0;
}

enum { ST_SCALAR, ST_OBJECT, ST_ARRAY, ST_EMPTY_ARRAY };
static inline int st_value_kind(int kind, size_t elements)
  _ensures(return == (kind == 6 ? 1 : kind == 5 ? (elements == 0 ? 3 : 2) : 0))
{
  if (kind == 6) return ST_OBJECT;
  if (kind != 5) return ST_SCALAR;
  return elements == 0U ? ST_EMPTY_ARRAY : ST_ARRAY;
}

/* Object metadata and ownership maps keep their lexical order. Rewritten ETags are leaf strings. */
enum { ST_PLAIN_MEMBER, ST_RANKED_MEMBER, ST_REWRITE_ETAG };
static inline int st_member_rule(bool ranked, bool rewrite, bool etag, bool metadata, bool owner)
  _ensures(return == (rewrite && etag ? 2 : ranked && !metadata && !owner ? 1 : 0))
{
  if (rewrite && etag) return ST_REWRITE_ETAG;
  if (!ranked || metadata || owner) return ST_PLAIN_MEMBER;
  return ST_RANKED_MEMBER;
}

/* ASCII-case-insensitive prefix matching over explicitly bounded byte views. */
static inline bool st_istarts(_array const uint8_t *s, size_t len, _array const uint8_t *prefix, size_t n)
  _requires(len <= s._length && n <= prefix._length)
  _ensures(return == (n <= len && _forall(size_t j, j < n ==> FEMU_SVC_LOWER(s[j]) == FEMU_SVC_LOWER(prefix[j]))))
{
  return len >= n && femu_svc_ieq(s, n, prefix, n);
}

/* A supplied charset is normalized on every wire. Only the JSON API supplies a default for 204. */
enum { ST_KEEP_CT, ST_JSON_UTF8, ST_HTML_UTF8, ST_DEFAULT_JSON };
static inline int st_charset(bool gcs, uint16_t status, bool present, bool json, bool html)
  _ensures(return == (!present ? (gcs && status == 204 ? 3 : 0) : json ? 1 : html ? 2 : 0))
{
  if (!present) return gcs && status == 204U ? ST_DEFAULT_JSON : ST_KEEP_CT;
  if (json) return ST_JSON_UTF8;
  return html ? ST_HTML_UTF8 : ST_KEEP_CT;
}

enum { ST_NO_MEDIA, ST_OPEN_MEDIA, ST_PRIVATE_MEDIA, ST_RANGE_ERROR, ST_OTHER_ERROR };
static inline int st_media_mode(bool media, bool end_user, uint16_t status)
  _ensures(return == (!media ? 0 : status == 200 || status == 206 ? (end_user ? 2 : 1) : status == 416 ? 3 : 4))
{
  if (!media) return ST_NO_MEDIA;
  if (status == 200U || status == 206U) return end_user ? ST_PRIVATE_MEDIA : ST_OPEN_MEDIA;
  return status == 416U ? ST_RANGE_ERROR : ST_OTHER_ERROR;
}

typedef enum { ST_CACHE_NONE, ST_CACHE_NO_CACHE, ST_CACHE_READ, ST_CACHE_PRIVATE } st_cache_t;
typedef struct {
  st_cache_t cache;
  bool vary;
  bool vary_origin;
  bool firebase_cors;
  bool nosniff;
} st_plan_t;

/* Cache, Vary, CORS and nosniff are applied as a unit. A Firebase media refusal other than 416 follows the body rules. */
#define ST_FB_CORS(w,m,s,j,t) ((w) == 2 && ((m) == 0 || (m) == 4) && !(t) && ((j) || (s) == 204))
static inline st_plan_t st_plan(int wire, int media, uint16_t status, bool read, bool private_method, bool json, bool text)
  _requires(media >= 0 && media <= 4)
  _ensures(return.vary == (wire == 1 && status != 308))
  _ensures(return.vary_origin == (wire == 3))
  _ensures(return.firebase_cors == ST_FB_CORS(wire, media, status, json, text))
  _ensures(return.nosniff == (ST_FB_CORS(wire, media, status, json, text) && status != 204))
  _ensures((wire == 3) ==> return.cache == 3)
  _ensures((wire == 1) ==> return.cache == (status == 308 ? 0 : media >= 3 ? 3 :
             media == 0 && read && (status == 200 || status == 304) ? 2 : 1))
  _ensures((wire == 2) ==> return.cache == (media == 1 ? 1 : media == 2 || media == 3 ||
             (ST_FB_CORS(wire, media, status, json, text) && private_method) ? 3 : 0))
  _ensures((wire != 1 && wire != 2 && wire != 3) ==> return.cache == 0)
{
  if (wire == 3) {
    st_plan_t p = {ST_CACHE_PRIVATE, false, true, false, false};
    return p;
  }
  if (wire == 1 && status != 308U) {
    int cache = media >= ST_RANGE_ERROR ? ST_CACHE_PRIVATE :
                (media == ST_NO_MEDIA && read && (status == 200U || status == 304U)) ? ST_CACHE_READ :
                ST_CACHE_NO_CACHE;
    st_plan_t p = {cache, true, false, false, false};
    return p;
  }
  if (wire == 2) {
    if (media == ST_OPEN_MEDIA) {
      st_plan_t p = {ST_CACHE_NO_CACHE, false, false, false, false};
      return p;
    }
    if (media == ST_PRIVATE_MEDIA || media == ST_RANGE_ERROR) {
      st_plan_t p = {ST_CACHE_PRIVATE, false, false, false, false};
      return p;
    }
    if (!text && (json || status == 204U)) {
      st_plan_t p = {private_method ? ST_CACHE_PRIVATE : ST_CACHE_NONE, false, false, true, status != 204U};
      return p;
    }
  }
  st_plan_t p = {ST_CACHE_NONE, false, false, false, false};
  return p;
}
#undef ST_FB_CORS

/* During origin reflection only the access-control subset is removed. Media preserves representation headers. */
static inline bool st_is_replaced(bool access_only, bool media, bool access, bool framing, bool representation)
  _ensures(return == (access || (!access_only && (framing || (!media && representation)))))
{
  if (access || access_only) return access;
  return framing || (!media && representation);
}

/* Suppress appends into a full header table without changing the count. */
static inline size_t st_header_count(size_t count, size_t capacity)
  _ensures(return == (count < capacity ? count + 1 : count))
  _ensures(return > count ==> count < capacity && return <= capacity)
{
  if (count >= capacity) return count;
  return count + 1U;
}
#endif
