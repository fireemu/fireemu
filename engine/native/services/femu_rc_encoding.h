#ifndef FEMU_RC_ENCODING_H
#define FEMU_RC_ENCODING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_rc_scan.h"

/* Zero means this is not a q parameter. Otherwise return the first byte after q= and any leading blanks, even for an empty value. */
static inline size_t femu_rc_quality(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return != 0) == (len >= 2 && (s[0] == 81 || s[0] == 113) && s[1] == 61))
  _ensures(return != 0 ==> (return >= 2 && return <= len))
  _ensures(return != 0 && return < len ==> !FEMU_RC_SPACE(s[return]))
  _ensures(_forall(size_t j, (2 <= j && j < return) ==> FEMU_RC_SPACE(s[j])))
{
  if (len < 2U || (s[0] != 81U && s[0] != 113U) || s[1] != 61U) return 0U;
  size_t i = 2U;
  while (i < len)
    _invariant(i >= 2 && i <= len && len <= s._length)
    _invariant((s[0] == 81 || s[0] == 113) && s[1] == 61)
    _invariant(_forall(size_t j, (2 <= j && j < i) ==> FEMU_RC_SPACE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_RC_SPACE(s[i])) return i;
    i++;
  }
  return len;
}

/* Explicit gzip takes precedence over a wildcard. An enabled occurrence wins among entries of the same type. */
enum { RC_GZIP_ABSENT, RC_GZIP_WILDCARD, RC_GZIP_DENIED, RC_GZIP_EXPLICIT };
static inline uint32_t femu_rc_negotiate(uint32_t state, bool named, bool enabled)
  _requires(state <= 3)
  _ensures(return == (named ? (enabled || state == 3 ? 3 : 2) : state == 0 && enabled ? 1 : state))
  _ensures(return <= 3 && (return >= 2) == (named || state >= 2))
{
  if (named) return enabled || state == 3U ? 3U : 2U;
  return state == 0U && enabled ? 1U : state;
}

static inline bool femu_rc_gzip_allowed(uint32_t state)
  _ensures(return == (state == 3 || state == 1))
{
  return state == 3U || state == 1U;
}

/* Admin replies always carry two cache headers. A nonempty gzip request also permits an ETag on a build without zlib. */
static inline size_t femu_rc_wire_plan(bool client, bool body, bool accepted, bool zlib, bool tag,
                                       _out bool *compress, _out bool *include_tag, _out bool *expose)
  _ensures(*compress == (!client && body && accepted && zlib))
  _ensures(*include_tag == (tag && (client || (body && accepted))))
  _ensures(*expose == (client || *include_tag))
  _ensures(return == (client ? 0 : 2) + (*compress ? 1 : 0) + (*include_tag ? 1 : 0) + (*expose ? 1 : 0))
  _ensures(return >= 1 && return <= 5)
{
  bool gzip = !client && body && accepted && zlib;
  bool etag = tag && (client || (body && accepted));
  *compress = gzip;
  *include_tag = etag;
  *expose = client || etag;
  size_t n = client ? 0U : 2U;
  if (gzip) n++;
  if (etag) n++;
  if (client || etag) n++;
  return n;
}

#endif
