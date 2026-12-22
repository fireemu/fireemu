#ifndef FEMU_AUTHCFG_MASK_MEMBER_H
#define FEMU_AUTHCFG_MASK_MEMBER_H

#include "femu_auth_text_scan.h"

typedef enum { FEMU_AUTHCFG_UNRELATED, FEMU_AUTHCFG_WHOLE, FEMU_AUTHCFG_CHILD } femu_authcfg_relation_t;

/* Match the member once, then distinguish a whole replacement from an edit beneath it. */
static inline femu_authcfg_relation_t femu_authcfg_mask_member(_array const uint8_t *field, size_t len,
                                                               _array const uint8_t *name, size_t n)
  _requires(len <= field._length && n <= name._length)
  _ensures((return == 1) == (len == n && _forall(size_t k, k < n ==> field[k] == name[k])))
  _ensures((return == 2) == (len > n && field[n] == 46 && _forall(size_t k, k < n ==> field[k] == name[k])))
  _ensures(return == 0 || return == 1 || return == 2)
{
  if (!femu_auth_path_under(field, len, name, n)) return FEMU_AUTHCFG_UNRELATED;
  if (len == n) return FEMU_AUTHCFG_WHOLE;
  return FEMU_AUTHCFG_CHILD;
}

#endif
