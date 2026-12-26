#ifndef FEMU_RC_OUTPUT_H
#define FEMU_RC_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_fs_admin_scalar.h"

/* Allocate the primary rows, sorted group index, and a sentinel in one array. Zero means overflow. */
static inline size_t femu_rc_array_slots(size_t rows, size_t groups, size_t capacity)
  _ensures(return <= capacity)
  _ensures((_specint)return == ((_specint)rows + groups < capacity ? (_specint)rows + groups + 1 : 0))
  _ensures(return != 0 ==> rows < return && groups < return)
{
  if (rows >= capacity || groups >= capacity - rows) return 0U;
  return rows + groups + 1U;
}

/* A CDATA section is useful only for text that would need escaping and cannot contain its own terminator. */
#define FEMU_RC_CLOSE(s, i) (s[i - 2] == 93 && s[i - 1] == 93 && s[i] == 62)
static inline bool femu_rc_escape_close(_array const uint8_t *s, size_t i, bool json)
  _requires(i < s._length)
  _ensures(return == (!json && i >= 2 && FEMU_RC_CLOSE(s, i)))
{
  if (json || i < 2U) return false;
  return FEMU_RC_CLOSE(s, i);
}

static inline bool femu_rc_cdata(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (!_forall(size_t j, j < len ==> (s[j] != 60 && s[j] != 38)) &&
                       _forall(size_t j, (2 <= j && j < len) ==> !FEMU_RC_CLOSE(s, j))))
{
  size_t lt = femu_svc_find(s, 0U, len, 60U);
  size_t amp = femu_svc_find(s, 0U, len, 38U);
  if (lt == len && amp == len) return false;
  size_t i = 2U;
  while (i < len)
    _invariant(2 <= i && len <= s._length)
    _invariant(_forall(size_t j, (2 <= j && j < i) ==> !FEMU_RC_CLOSE(s, j)))
    _decreases(len - i)
  {
    if (FEMU_RC_CLOSE(s, i)) return false;
    i++;
  }
  return true;
}

/* A web ID has a nonempty decimal project, a literal platform segment, and a final nonempty field. */
#define FEMU_RC_WEB_MARKER(s, i) (s[i] == 58 && s[i + 1] == 119 && s[i + 2] == 101 && s[i + 3] == 98 && s[i + 4] == 58)
static inline bool femu_rc_web_tail(_array const uint8_t *s, size_t len, size_t at)
  _requires(at <= len && len <= s._length)
  _ensures(return == (len - at > 5 && FEMU_RC_WEB_MARKER(s, at) &&
                      _forall(size_t j, (at + 5 <= j && j < len) ==> s[j] != 58)))
{
  if (len - at <= 5U || !FEMU_RC_WEB_MARKER(s, at)) return false;
  return femu_svc_find(s, at + 5U, len, 58U) == len;
}

static inline bool femu_rc_web_app(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return ==> (len >= 9 && s[0] == 49 && s[1] == 58 && s[2] >= 48 && s[2] <= 57))
  _ensures(_forall(size_t i, (2 <= i && i <= len && _forall(size_t j, (2 <= j && j < i) ==> (48 <= s[j] && s[j] <= 57)) &&
                             (i == len || s[i] < 48 || s[i] > 57)) ==>
                    (return == (len >= 9 && s[0] == 49 && s[1] == 58 && i > 2 && len - i > 5 && FEMU_RC_WEB_MARKER(s, i) &&
                                _forall(size_t j, (i + 5 <= j && j < len) ==> s[j] != 58)))))
{
  if (len < 9U || s[0] != 49U || s[1] != 58U) return false;
  size_t at = femu_fs_digits_end(s, 2U, len);
  if (at == 2U) return false;
  return femu_rc_web_tail(s, len, at);
}

/* Only native platforms include a package name. The caller positions at the second colon. */
#define FEMU_RC_IOS(s, i) (s[i] == 58 && s[i+1] == 105 && s[i+2] == 111 && s[i+3] == 115 && s[i+4] == 58)
#define FEMU_RC_ANDROID(s, i) (s[i] == 58 && s[i+1] == 97 && s[i+2] == 110 && s[i+3] == 100 && s[i+4] == 114 && s[i+5] == 111 && s[i+6] == 105 && s[i+7] == 100 && s[i+8] == 58)
static inline bool femu_rc_native_app(_array const uint8_t *s, size_t len, size_t at)
  _requires(at <= len && len <= s._length)
  _ensures(return == ((len - at >= 5 && FEMU_RC_IOS(s, at)) || (len - at >= 9 && FEMU_RC_ANDROID(s, at))))
{
  if (len - at >= 5U && FEMU_RC_IOS(s, at)) return true;
  return len - at >= 9U && FEMU_RC_ANDROID(s, at);
}

/* Trim fractional trailing zeroes for the first generation event, including a bare decimal point. */
static inline size_t femu_rc_trim_stamp(_array const uint8_t *s, size_t dot, size_t end)
  _requires(dot < end && end <= s._length)
  _ensures(dot <= return && return <= end)
  _ensures(return != dot ==> (return > dot + 1 && s[return - 1] != 48))
  _ensures(_forall(size_t j, (j > dot && j >= return && j < end) ==> s[j] == 48))
{
  size_t i = end;
  while (i > dot + 1U)
    _invariant(dot < i && i <= end && end <= s._length)
    _invariant(_forall(size_t j, (i <= j && j < end) ==> s[j] == 48))
    _decreases(i)
  {
    if (s[i - 1U] != 48U) return i;
    i--;
  }
  return dot;
}

#endif
