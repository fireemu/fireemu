#ifndef FEMU_FN_TASK_URL_H
#define FEMU_FN_TASK_URL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Whether the path segment `s[0..len)` is `v2`, the API version of Cloud Tasks. */
static inline bool femu_fn_task_api_version(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 2 && s[0] == 118 && s[1] == 50))
{
  if (len != 2U) return false;
  return s[0] == 118U && s[1] == 50U;
}

/* Whether `part[0..n)` stands in `s` at `at`. */
static inline bool femu_fn_task_part_at(_array const uint8_t *s, size_t at, _array const uint8_t *part, size_t n)
  _requires(n <= part._length && at <= s._length && n <= s._length - at)
  _ensures(return == _forall(size_t k, k < n ==> s[at + k] == part[k]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= part._length && at <= s._length && n <= s._length - at)
    _invariant(_forall(size_t k, k < i ==> s[at + k] == part[k]))
    _decreases(n - i)
  {
    if (s[at + i] != part[i]) return false;
    i++;
  }
  return true;
}

/* `https://`, and `.cloudfunctions.net/` in three parts, each from `a`. */
#define FEMU_FN_URL_SCHEME(s, a) \
  ((s)[(a)] == 104 && (s)[(a) + 1] == 116 && (s)[(a) + 2] == 116 && (s)[(a) + 3] == 112 && (s)[(a) + 4] == 115 && (s)[(a) + 5] == 58 && \
   (s)[(a) + 6] == 47 && (s)[(a) + 7] == 47)
#define FEMU_FN_URL_CLOUD(s, a) \
  ((s)[(a)] == 46 && (s)[(a) + 1] == 99 && (s)[(a) + 2] == 108 && (s)[(a) + 3] == 111 && (s)[(a) + 4] == 117 && (s)[(a) + 5] == 100 && \
   (s)[(a) + 6] == 102)
#define FEMU_FN_URL_FUNCTIONS(s, a) \
  ((s)[(a) + 7] == 117 && (s)[(a) + 8] == 110 && (s)[(a) + 9] == 99 && (s)[(a) + 10] == 116 && (s)[(a) + 11] == 105 && (s)[(a) + 12] == 111 && \
   (s)[(a) + 13] == 110)
#define FEMU_FN_URL_NET(s, a) \
  ((s)[(a) + 14] == 115 && (s)[(a) + 15] == 46 && (s)[(a) + 16] == 110 && (s)[(a) + 17] == 101 && (s)[(a) + 18] == 116 && (s)[(a) + 19] == 47)

static inline bool femu_fn_url_scheme(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 8 <= s._length - a)
  _ensures(return == FEMU_FN_URL_SCHEME(s, a))
{
  return FEMU_FN_URL_SCHEME(s, a);
}

static inline bool femu_fn_url_cloud(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 20 <= s._length - a)
  _ensures(return == FEMU_FN_URL_CLOUD(s, a))
{
  return FEMU_FN_URL_CLOUD(s, a);
}

static inline bool femu_fn_url_functions(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 20 <= s._length - a)
  _ensures(return == FEMU_FN_URL_FUNCTIONS(s, a))
{
  return FEMU_FN_URL_FUNCTIONS(s, a);
}

static inline bool femu_fn_url_net(_array const uint8_t *s, size_t a)
  _requires(a <= s._length && 20 <= s._length - a)
  _ensures(return == FEMU_FN_URL_NET(s, a))
{
  return FEMU_FN_URL_NET(s, a);
}

/* Whether `url[0..len)` is exactly `https://<region>-<project>.cloudfunctions.net/<name>`, the production address of one
 * function. A port, a query, a longer path, another host or another spelling is a different URL. */
static inline bool femu_fn_task_production_url(_array const uint8_t *url, size_t len, _array const uint8_t *region, size_t region_len,
                                               _array const uint8_t *project, size_t project_len, _array const uint8_t *name,
                                               size_t name_len)
  _requires(len <= url._length && region_len <= region._length && project_len <= project._length && name_len <= name._length)
  _ensures(return == ((_specint)len == 29 + (_specint)region_len + (_specint)project_len + (_specint)name_len &&
                      FEMU_FN_URL_SCHEME(url, 0) && _forall(size_t k, k < region_len ==> url[8 + k] == region[k]) &&
                      url[8 + region_len] == 45 && _forall(size_t k, k < project_len ==> url[9 + region_len + k] == project[k]) &&
                      FEMU_FN_URL_CLOUD(url, 9 + region_len + project_len) &&
                      FEMU_FN_URL_FUNCTIONS(url, 9 + region_len + project_len) &&
                      FEMU_FN_URL_NET(url, 9 + region_len + project_len) &&
                      _forall(size_t k, k < name_len ==> url[29 + region_len + project_len + k] == name[k])))
{
  if (len < 29U) return false;
  size_t rest = len - 29U;
  if (region_len > rest) return false;
  rest -= region_len;
  if (project_len > rest) return false;
  rest -= project_len;
  if (name_len != rest) return false;
  if (!femu_fn_url_scheme(url, 0U)) return false;
  if (!femu_fn_task_part_at(url, 8U, region, region_len)) return false;
  if (url[8U + region_len] != 45U) return false;
  if (!femu_fn_task_part_at(url, 9U + region_len, project, project_len)) return false;
  size_t host = 9U + region_len + project_len;
  if (!femu_fn_url_cloud(url, host)) return false;
  if (!femu_fn_url_functions(url, host)) return false;
  if (!femu_fn_url_net(url, host)) return false;
  return femu_fn_task_part_at(url, 29U + region_len + project_len, name, name_len);
}

#endif
