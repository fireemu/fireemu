#ifndef FEMU_AUTH_UPDATE_VALUES_H
#define FEMU_AUTH_UPDATE_VALUES_H

#include "femu_auth_byte_scan.h"
#include "femu_auth_scan.h"

/* Check the entire spelling first. A non-digit takes priority over overflow even after a long numeric prefix. */
static inline uint32_t femu_auth_valid_since_text(_array const uint8_t *s, size_t len, _out int64_t *value)
  _requires(len <= s._length)
  _ensures(return <= 2)
  _ensures((return != 1) == (len > 0 && _forall(size_t i, i < len ==> FEMU_SVC_DIGIT(s[i]))))
  _ensures(return != 1 ==> ((return == 0) == (FEMU_SVC_DECIMAL(s, 0, len) <= 9223372036854775807)))
  _ensures((_specint)*value == (return == 0 ? FEMU_SVC_DECIMAL(s, 0, len) : 0))
{
  *value = 0;
  if (len == 0U || femu_auth_digits_end(s, 0U, len, len) != len) return 1U;
  uint64_t magnitude;
  if (!femu_svc_decimal_bounded(s, 0U, len, (uint64_t)INT64_MAX, &magnitude)) return 2U;
  *value = (int64_t)magnitude;
  return 0U;
}

#define FEMU_AUTH_SHORT_CONTROL(p, n, i) ((p)[i] < 32 || (p)[i] == 127 || ((p)[i] == 194 && (i) + 1 < (n) && (p)[(i) + 1] <= 159))

/* An administrator can set a nonempty short password. This exception still rejects the control bytes checked by the update route. */
static inline uint32_t femu_auth_update_password(_array const uint8_t *p, size_t len, bool admin)
  _requires(len <= p._length && (_specint)len <= 4611686018427387903)
  _ensures(return <= 3)
  _ensures((return == 1) == (FEMU_AUTH_UNITS(p, len) < 6 && (!admin || len == 0 ||
                             _exists(size_t i, i < len && FEMU_AUTH_SHORT_CONTROL(p, len, i)))))
  _ensures((return == 2) == (FEMU_AUTH_UNITS(p, len) > 4096))
  _ensures((return == 3) == (FEMU_AUTH_UNITS(p, len) >= 6 && FEMU_AUTH_UNITS(p, len) <= 4096 &&
                             _exists(size_t j, j < len && FEMU_AUTH_CONTROL_AT(p, len, j))))
{
  uint32_t issue = femu_auth_password_refusal(p, len);
  if (issue != 1U || !admin || len == 0U) return issue;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= p._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_AUTH_SHORT_CONTROL(p, len, j)))
    _decreases(len - i)
  {
    if (p[i] < 32U || p[i] == 127U || (p[i] == 194U && i + 1U < len && p[i + 1U] <= 159U)) return 1U;
    i++;
  }
  return 0U;
}

#endif
