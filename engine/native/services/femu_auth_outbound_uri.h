#ifndef FEMU_AUTH_OUTBOUND_URI_H
#define FEMU_AUTH_OUTBOUND_URI_H

#include "femu_auth_widget_escape.h"
#include "femu_svc_ascii.h"

/* A question mark inside the fragment does not introduce a query. A missing delimiter is represented by the end of its search range. */
static inline size_t femu_auth_idp_parts(_array const uint8_t *s, size_t len, _out size_t *query)
  _requires(len <= s._length)
  _ensures(*query <= return && return <= len)
  _ensures(return < len ==> s[return] == 35)
  _ensures(*query < return ==> s[*query] == 63)
  _ensures(_forall(size_t i, i < return ==> s[i] != 35))
  _ensures(_forall(size_t i, i < *query ==> s[i] != 63))
{
  size_t fragment = femu_svc_find(s, 0U, len, (uint8_t)'#');
  *query = femu_svc_find(s, 0U, fragment, (uint8_t)'?');
  return fragment;
}

#define FEMU_AUTH_OOB_UNRESERVED(c) (FEMU_AUTH_ALNUM(c) || (c) == 45 || (c) == 95 || (c) == 46 || (c) == 126)

/* A continueUrl is a query value. Only RFC 3986 unreserved bytes pass through unchanged. */
static inline size_t femu_auth_oob_uri_byte(uint8_t c, _array uint8_t *out)
  _requires(out._length == 3)
  _ensures(out._length == 3)
  _ensures(FEMU_AUTH_OOB_UNRESERVED(c) ==> (return == 1 && out[0] == c))
  _ensures(!FEMU_AUTH_OOB_UNRESERVED(c) ==> (return == 3 && out[0] == 37 && out[1] == FEMU_AUTH_URI_HEX(c / 16) &&
                                            out[2] == FEMU_AUTH_URI_HEX(c % 16)))
{
  if (FEMU_AUTH_OOB_UNRESERVED(c)) {
    out[0] = c;
    return 1U;
  }
  out[0] = '%';
  out[1] = (uint8_t)FEMU_AUTH_URI_HEX(c / 16U);
  out[2] = (uint8_t)FEMU_AUTH_URI_HEX(c % 16U);
  return 3U;
}

/* Only an issued, unused OOB code can be applied to the operation it was issued for. */
static inline bool femu_auth_action_matches(int64_t state, int64_t kind, bool reset, bool signin, bool change)
  _ensures(return == (state == 1 && ((reset && kind == 1) || (!reset && signin && kind == 2) ||
            (!reset && !signin && change && kind == 4) || (!reset && !signin && !change && kind == 3))))
{
  if (state != 1) return false;
  if (reset) return kind == 1;
  if (signin) return kind == 2;
  return change ? kind == 4 : kind == 3;
}

#endif
