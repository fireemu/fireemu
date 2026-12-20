#ifndef FEMU_AUTHCFG_AC_HTTP_FIELDS_H
#define FEMU_AUTHCFG_AC_HTTP_FIELDS_H

#include "femu_svc_ascii.h"

typedef struct {
  size_t count;
  bool first;
} femu_authcfg_ac_header_t;

/* Preserve the first matching value. A repeated header still increments the count up to the caller's bound. */
static inline femu_authcfg_ac_header_t femu_authcfg_ac_header_step(_array const uint8_t *name, size_t len,
                                                                  _array const uint8_t *want, size_t size, size_t seen, size_t cap)
  _requires(len <= name._length && size <= want._length && seen <= cap)
  _ensures((return.count > seen) == (seen < cap && len == size &&
            _forall(size_t k, k < len ==> FEMU_SVC_LOWER(name[k]) == FEMU_SVC_LOWER(want[k]))))
  _ensures(return.count >= seen && (return.count > seen ==> return.count == seen + 1))
  _ensures(return.count <= cap && return.first == (seen == 0 && return.count == 1))
{
  bool match = seen < cap && femu_svc_ieq(name, len, want, size);
  femu_authcfg_ac_header_t next = {match ? seen + 1U : seen, match && seen == 0U};
  return next;
}

typedef struct {
  bool status;
  bool reason;
  bool details;
} femu_authcfg_ac_error_fields_t;

/* Firestore omits reason, the JSON API omits status, and only Identity Toolkit and the JSON API include the errors array. */
static inline femu_authcfg_ac_error_fields_t femu_authcfg_ac_error_fields(uint32_t shape)
  _ensures(return.status == (shape != 3))
  _ensures(return.reason == (shape != 0))
  _ensures(return.details == (shape == 1 || shape == 3))
{
  femu_authcfg_ac_error_fields_t fields = {shape != 3U, shape != 0U, shape == 1U || shape == 3U};
  return fields;
}

#endif
