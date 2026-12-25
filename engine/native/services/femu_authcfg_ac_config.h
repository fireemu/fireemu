#ifndef FEMU_AUTHCFG_AC_CONFIG_H
#define FEMU_AUTHCFG_AC_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  FEMU_AUTHCFG_AC_INVALID_DOC, FEMU_AUTHCFG_AC_DEFAULT, FEMU_AUTHCFG_AC_WRAPPED, FEMU_AUTHCFG_AC_BARE
} femu_authcfg_ac_root_t;

/* An explicit appCheck section wins. A nonempty object without a schema version is itself the section. */
static inline femu_authcfg_ac_root_t femu_authcfg_ac_root(bool object, bool section, size_t members, bool schema)
  _ensures(return == (!object ? 0 : (section ? 2 : (members > 0 && !schema ? 3 : 1))))
{
  if (!object) return FEMU_AUTHCFG_AC_INVALID_DOC;
  if (section) return FEMU_AUTHCFG_AC_WRAPPED;
  return members > 0U && !schema ? FEMU_AUTHCFG_AC_BARE : FEMU_AUTHCFG_AC_DEFAULT;
}

typedef enum {
  FEMU_AUTHCFG_AC_UNKNOWN_APP_FIELD, FEMU_AUTHCFG_AC_PROJECT_ID, FEMU_AUTHCFG_AC_PROJECT_NUMBER, FEMU_AUTHCFG_AC_APP_ID,
  FEMU_AUTHCFG_AC_APP_ENABLED, FEMU_AUTHCFG_AC_DIGESTS
} femu_authcfg_ac_app_field_t;

/* The three identifiers must be strings, the enabled flag a boolean and the digest list an array. */
static inline femu_authcfg_ac_app_field_t femu_authcfg_ac_app_field(uint32_t kind, bool project, bool number, bool app,
                                                                    bool enabled, bool digests)
  _ensures(return == (kind == 4 && project ? 1 : (kind == 4 && number ? 2 : (kind == 4 && app ? 3 :
                     (kind == 1 && enabled ? 4 : (kind == 5 && digests ? 5 : 0))))))
{
  if (kind == 4U) {
    if (project) return FEMU_AUTHCFG_AC_PROJECT_ID;
    if (number) return FEMU_AUTHCFG_AC_PROJECT_NUMBER;
    if (app) return FEMU_AUTHCFG_AC_APP_ID;
  }
  if (kind == 1U && enabled) return FEMU_AUTHCFG_AC_APP_ENABLED;
  if (kind == 5U && digests) return FEMU_AUTHCFG_AC_DIGESTS;
  return FEMU_AUTHCFG_AC_UNKNOWN_APP_FIELD;
}

typedef enum {
  FEMU_AUTHCFG_AC_UNKNOWN, FEMU_AUTHCFG_AC_ENABLED, FEMU_AUTHCFG_AC_SIGNING, FEMU_AUTHCFG_AC_TTL,
  FEMU_AUTHCFG_AC_DEBUG, FEMU_AUTHCFG_AC_STORAGE, FEMU_AUTHCFG_AC_SERVICES, FEMU_AUTHCFG_AC_APPS
} femu_authcfg_ac_field_t;

typedef struct {
  femu_authcfg_ac_field_t field;
  bool valid;
} femu_authcfg_ac_section_t;

/* Retain the offending field on a type error so the caller can report its exact diagnostic. */
static inline femu_authcfg_ac_section_t femu_authcfg_ac_section(uint32_t kind, bool enabled, bool signing, bool ttl,
                                                                bool debug, bool storage, bool services, bool apps)
  _ensures(return.field == (enabled ? 1 : (signing ? 2 : (ttl ? 3 : (debug ? 4 : (storage ? 5 : (services ? 6 : (apps ? 7 : 0))))))))
  _ensures(return.valid == ((return.field == 1 && kind == 1) || (return.field == 3 && kind == 2) ||
                            ((return.field == 2 || return.field == 4 || return.field == 5) && kind == 4) ||
                            (return.field == 6 && kind == 6) || (return.field == 7 && kind == 5)))
{
  femu_authcfg_ac_field_t field =
      enabled ? FEMU_AUTHCFG_AC_ENABLED :
      signing ? FEMU_AUTHCFG_AC_SIGNING :
      ttl ? FEMU_AUTHCFG_AC_TTL :
      debug ? FEMU_AUTHCFG_AC_DEBUG :
      storage ? FEMU_AUTHCFG_AC_STORAGE :
      services ? FEMU_AUTHCFG_AC_SERVICES :
      apps ? FEMU_AUTHCFG_AC_APPS : FEMU_AUTHCFG_AC_UNKNOWN;
  bool valid =
      (field == FEMU_AUTHCFG_AC_ENABLED && kind == 1U) ||
      (field == FEMU_AUTHCFG_AC_TTL && kind == 2U) ||
      ((field == FEMU_AUTHCFG_AC_SIGNING || field == FEMU_AUTHCFG_AC_DEBUG || field == FEMU_AUTHCFG_AC_STORAGE) &&
       kind == 4U) ||
      (field == FEMU_AUTHCFG_AC_SERVICES && kind == 6U) ||
      (field == FEMU_AUTHCFG_AC_APPS && kind == 5U);
  femu_authcfg_ac_section_t out = {field, valid};
  return out;
}

#endif
