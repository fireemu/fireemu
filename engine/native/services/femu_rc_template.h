#ifndef FEMU_RC_TEMPLATE_H
#define FEMU_RC_TEMPLATE_H

#include "femu_auth_scan.h"
#include "femu_fs_admin_scalar.h"
#include "femu_rc_scan.h"

/* The leading digits stop at `w`, and a point with a digit after it stands there. */
#define FEMU_RC_WHOLE_STOP(s, len, w) \
  (w <= len && _forall(size_t j, j < w ==> FEMU_RC_DIGIT(s[j])) && (w < len ==> !FEMU_RC_DIGIT(s[w])))
#define FEMU_RC_FRACTION_AT(s, len, w) (w > 0 && len - w >= 2 && s[w] == 46 && FEMU_RC_DIGIT(s[w + 1]))

/* The end of the unsigned decimal number at the start: digits, and a fraction when a digit stands on each side of the
 * point. 0 when there is no digit. */
static inline size_t femu_rc_number_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(_exists(size_t w, FEMU_RC_WHOLE_STOP(s, len, w)))
  _ensures(_forall(size_t w, FEMU_RC_WHOLE_STOP(s, len, w) ==> ((return == w) == !FEMU_RC_FRACTION_AT(s, len, w))))
  _ensures(_forall(size_t w, (FEMU_RC_WHOLE_STOP(s, len, w) && FEMU_RC_FRACTION_AT(s, len, w)) ==>
           (return > w && return - w >= 2 && _forall(size_t j, (w < j && j < return) ==> FEMU_RC_DIGIT(s[j])))))
  _ensures((return > 0 && return < len) ==> !FEMU_RC_DIGIT(s[return]))
{
  size_t whole = femu_fs_digits_end(s, 0U, len);
  _assert(_exists(size_t w = whole, FEMU_RC_WHOLE_STOP(s, len, w)));
  _assert(_forall(size_t w, FEMU_RC_WHOLE_STOP(s, len, w) ==> w == whole));
  if (whole == 0U || len - whole < 2U) return whole;
  if (s[whole] != 46U || !FEMU_RC_DIGIT(s[whole + 1U])) return whole;
  return femu_fs_digits_end(s, whole + 1U, len);
}

/* The description of a parameter or a group holds at most `limit` code points, whatever their UTF-8 width. */
#define FEMU_RC_DESCRIPTION_MAX 256U
static inline bool femu_rc_description_fits(_array const uint8_t *s, size_t len, size_t limit)
  _requires(len <= s._length)
  _ensures(return == (FEMU_AUTH_CHARS(s, len) <= (_specint)limit))
{
  return femu_auth_utf8_chars(s, len) <= limit;
}

#endif
