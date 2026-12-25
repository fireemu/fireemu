#ifndef FEMU_STORAGE_BATCH_H
#define FEMU_STORAGE_BATCH_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* The decisions of a JSON API batch (`POST /batch/storage/v1`, se_batch): its bounds and what a call may name. */

/* 200 for a batch that is read, 413 above 10 MiB, 400 without a call or with more than 100. */
static inline uint32_t femu_storage_batch_status(size_t body, size_t calls)
  _ensures(return == (body > 10485760 ? 413 : (calls == 0 || calls > 100) ? 400 : 200))
{
  if (body > 10485760U) return 413U;
  return calls == 0U || calls > 100U ? 400U : 200U;
}

/* A request target of visible ASCII without a fragment. */
static inline bool femu_storage_batch_target_text(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _forall(size_t j, j < len ==> (s[j] >= 33 && s[j] <= 126 && s[j] != 35)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] >= 33 && s[j] <= 126 && s[j] != 35)))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < 33U || c > 126U || c == 35U) return false;
    i++;
  }
  return true;
}

#define FEMU_STORAGE_BATCH_ORIGIN_FORM(s, n) (n >= 1 && s[0] == 47)
#define FEMU_STORAGE_BATCH_HTTP(s, n) \
  (n >= 7 && s[0] == 104 && s[1] == 116 && s[2] == 116 && s[3] == 112 && s[4] == 58 && s[5] == 47 && s[6] == 47)
#define FEMU_STORAGE_BATCH_HTTPS(s, n) \
  (n >= 8 && s[0] == 104 && s[1] == 116 && s[2] == 116 && s[3] == 112 && s[4] == 115 && s[5] == 58 && s[6] == 47 && s[7] == 47)

/* Where the path of a call's target starts: at once in the origin form, after the authority of an `http` or `https` URL
 * (the Java and Python clients write absolute URLs), `len` when there is none. */
static inline size_t femu_storage_batch_path(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> s[return] == 47)
  _ensures(FEMU_STORAGE_BATCH_ORIGIN_FORM(s, len) ==> return == 0)
  _ensures(FEMU_STORAGE_BATCH_HTTP(s, len) ==> (return >= 7 && _forall(size_t j, (7 <= j && j < return) ==> s[j] != 47)))
  _ensures(FEMU_STORAGE_BATCH_HTTPS(s, len) ==> (return >= 8 && _forall(size_t j, (8 <= j && j < return) ==> s[j] != 47)))
  _ensures((!FEMU_STORAGE_BATCH_ORIGIN_FORM(s, len) && !FEMU_STORAGE_BATCH_HTTP(s, len) && !FEMU_STORAGE_BATCH_HTTPS(s, len)) ==>
           return == len)
{
  if (len < 1U) return len;
  if (s[0] == 47U) return 0U;
  if (len < 7U || s[0] != 104U || s[1] != 116U || s[2] != 116U || s[3] != 112U) return len;
  if (s[4] == 58U && s[5] == 47U && s[6] == 47U) return femu_svc_find(s, 7U, len, 47U);
  if (len < 8U || s[4] != 115U || s[5] != 58U || s[6] != 47U || s[7] != 47U) return len;
  return femu_svc_find(s, 8U, len, 47U);
}

/* A call that is dispatched: a method the JSON API has, a readable target under `/storage/v1/` (so neither an upload, a
 * download nor another batch), and no media, which a batch does not carry. */
static inline bool femu_storage_batch_call(uint32_t method, bool text, bool resource, bool media)
  _ensures(return == (method >= 1 && method <= 5 && text && resource && !media))
{
  return method >= 1U && method <= 5U && text && resource && !media;
}

#endif
