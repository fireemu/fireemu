#ifndef FEMU_AUTHCFG_CLIENT_READ_H
#define FEMU_AUTHCFG_CLIENT_READ_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_NEXT_ROUTE, FEMU_AUTHCFG_WRONG_PROJECT, FEMU_AUTHCFG_EMULATOR } femu_authcfg_emulator_route_t;

/* An empty path project does not match. A valid path with no registered project is a handled error. */
static inline femu_authcfg_emulator_route_t femu_authcfg_emulator_route(size_t segments, size_t method_len,
                                                                        bool emulator, bool v1, bool projects, size_t project_len, bool config,
                                                                        size_t registered_len, bool same)
  _ensures(return == (segments != 5 || method_len != 0 || !emulator || !v1 || !projects || project_len == 0 || !config ? 0 :
                      (registered_len == 0 || !same ? 1 : 2)))
{
  if (segments != 5U || method_len != 0U) return FEMU_AUTHCFG_NEXT_ROUTE;
  if (!emulator || !v1 || !projects || project_len == 0U || !config) return FEMU_AUTHCFG_NEXT_ROUTE;
  if (registered_len == 0U || !same) return FEMU_AUTHCFG_WRONG_PROJECT;
  return FEMU_AUTHCFG_EMULATOR;
}

typedef enum { FEMU_AUTHCFG_LOCAL_DOMAINS, FEMU_AUTHCFG_PROJECT_DOMAINS, FEMU_AUTHCFG_WRITTEN_DOMAINS } femu_authcfg_domains_t;

/* Only a missing member in the emulator profile defaults to localhost alone. An explicit array, even an empty one, wins. */
static inline femu_authcfg_domains_t femu_authcfg_client_domains(bool strict, bool present, uint32_t kind)
  _ensures(return == (present && kind == 5 ? 2 : (strict || present ? 1 : 0)))
{
  if (present && kind == 5U) return FEMU_AUTHCFG_WRITTEN_DOMAINS;
  if (strict || present) return FEMU_AUTHCFG_PROJECT_DOMAINS;
  return FEMU_AUTHCFG_LOCAL_DOMAINS;
}

typedef enum {
  FEMU_AUTHCFG_MISSING_TYPE, FEMU_AUTHCFG_BAD_TYPE, FEMU_AUTHCFG_MISSING_VERSION, FEMU_AUTHCFG_SHOW_RECAPTCHA
} femu_authcfg_recaptcha_query_t;

/* An unrecognized type is a field violation even if the version is missing. */
static inline femu_authcfg_recaptcha_query_t femu_authcfg_recaptcha_query(bool type, bool known, bool version)
  _ensures(return == (!type ? 0 : (!known ? 1 : (!version ? 2 : 3))))
{
  if (!type) return FEMU_AUTHCFG_MISSING_TYPE;
  if (!known) return FEMU_AUTHCFG_BAD_TYPE;
  if (!version) return FEMU_AUTHCFG_MISSING_VERSION;
  return FEMU_AUTHCFG_SHOW_RECAPTCHA;
}

#endif
