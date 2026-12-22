#ifndef FEMU_AUTHCFG_AC_REGISTRATION_H
#define FEMU_AUTHCFG_AC_REGISTRATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  FEMU_AUTHCFG_AC_REGISTER, FEMU_AUTHCFG_AC_BAD_PROJECT, FEMU_AUTHCFG_AC_BAD_NUMBER, FEMU_AUTHCFG_AC_BAD_APP,
  FEMU_AUTHCFG_AC_MANY_DIGESTS, FEMU_AUTHCFG_AC_MISMATCH, FEMU_AUTHCFG_AC_MANY_APPS
} femu_authcfg_ac_registration_t;

/* Check syntax before registry limits, and embedded ownership before the global app count. */
static inline femu_authcfg_ac_registration_t femu_authcfg_ac_registration(bool project, bool number, bool app, size_t digests,
                                                                          bool relaxed, bool embedded, bool same, size_t count)
  _ensures(return == (!project ? 1 : (!number ? 2 : (!app ? 3 : (digests > 128 ? 4 :
                     (!relaxed && embedded && !same ? 5 : (count >= 1024 ? 6 : 0)))))))
  _ensures(return == 0 ==> (digests <= 128 && count < 1024))
{
  if (!project) return FEMU_AUTHCFG_AC_BAD_PROJECT;
  if (!number) return FEMU_AUTHCFG_AC_BAD_NUMBER;
  if (!app) return FEMU_AUTHCFG_AC_BAD_APP;
  if (digests > 128U) return FEMU_AUTHCFG_AC_MANY_DIGESTS;
  if (!relaxed && embedded && !same) return FEMU_AUTHCFG_AC_MISMATCH;
  if (count >= 1024U) return FEMU_AUTHCFG_AC_MANY_APPS;
  return FEMU_AUTHCFG_AC_REGISTER;
}

typedef enum { FEMU_AUTHCFG_AC_READY, FEMU_AUTHCFG_AC_OOM, FEMU_AUTHCFG_AC_ENTROPY } femu_authcfg_ac_prepare_t;

/* Retain the existing diagnostic for new projects once the ID has been allocated, even if another allocation failed. */
static inline femu_authcfg_ac_prepare_t femu_authcfg_ac_prepared(bool new_project, bool id, bool records, bool random)
  _ensures(return == (!id ? 1 : (new_project && (!records || !random) ? 2 : (!records ? 1 : 0))))
  _ensures((return == 0) == (id && records && (!new_project || random)))
{
  if (!id) return FEMU_AUTHCFG_AC_OOM;
  if (new_project && (!records || !random)) return FEMU_AUTHCFG_AC_ENTROPY;
  return records ? FEMU_AUTHCFG_AC_READY : FEMU_AUTHCFG_AC_OOM;
}

typedef enum {
  FEMU_AUTHCFG_AC_REJECT, FEMU_AUTHCFG_AC_EXISTING, FEMU_AUTHCFG_AC_USE_DEFAULT, FEMU_AUTHCFG_AC_USE_SELECTOR
} femu_authcfg_ac_owner_t;

/* An existing binding wins. Otherwise the embedded project number selects the default project, as does its nonnumeric ID. */
static inline femu_authcfg_ac_owner_t femu_authcfg_ac_owner(bool existing, bool embedded, bool default_id, bool numeric)
  _ensures(return == (existing ? 1 : (embedded ? 2 : (default_id && !numeric ? 3 : 0))))
{
  if (existing) return FEMU_AUTHCFG_AC_EXISTING;
  if (embedded) return FEMU_AUTHCFG_AC_USE_DEFAULT;
  if (default_id && !numeric) return FEMU_AUTHCFG_AC_USE_SELECTOR;
  return FEMU_AUTHCFG_AC_REJECT;
}

#endif
