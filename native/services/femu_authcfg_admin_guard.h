#ifndef FEMU_AUTHCFG_ADMIN_GUARD_H
#define FEMU_AUTHCFG_ADMIN_GUARD_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_METHOD_UNSUPPORTED, FEMU_AUTHCFG_GET, FEMU_AUTHCFG_PATCH } femu_authcfg_method_t;

/* Both configuration endpoints recognize exactly the uppercase HTTP tokens GET and PATCH. */
static inline femu_authcfg_method_t femu_authcfg_method(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 3 && s[0] == 71 && s[1] == 69 && s[2] == 84 ? 1 :
                     (len == 5 && s[0] == 80 && s[1] == 65 && s[2] == 84 && s[3] == 67 && s[4] == 72 ? 2 : 0)))
{
  if (len == 3U && s[0] == 'G' && s[1] == 'E' && s[2] == 'T') return FEMU_AUTHCFG_GET;
  if (len == 5U && s[0] == 'P' && s[1] == 'A' && s[2] == 'T' && s[3] == 'C' && s[4] == 'H') return FEMU_AUTHCFG_PATCH;
  return FEMU_AUTHCFG_METHOD_UNSUPPORTED;
}

typedef enum {
  FEMU_AUTHCFG_MISSING_OWNER, FEMU_AUTHCFG_FOREIGN_ORIGIN, FEMU_AUTHCFG_BAD_METHOD, FEMU_AUTHCFG_BAD_PROJECT,
  FEMU_AUTHCFG_READ_PROJECT, FEMU_AUTHCFG_WRITE_PROJECT
} femu_authcfg_admin_action_t;

/* Check credentials and origin before revealing whether the method or project is valid. */
static inline femu_authcfg_admin_action_t femu_authcfg_admin_action(bool owner, bool local, femu_authcfg_method_t method, size_t project_len, bool same)
  _ensures(return == (!owner ? 0 : (!local ? 1 : (method == 0 ? 2 : (project_len == 0 || !same ? 3 : (method == 1 ? 4 : 5))))))
{
  if (!owner) return FEMU_AUTHCFG_MISSING_OWNER;
  if (!local) return FEMU_AUTHCFG_FOREIGN_ORIGIN;
  if (method == FEMU_AUTHCFG_METHOD_UNSUPPORTED) return FEMU_AUTHCFG_BAD_METHOD;
  if (project_len == 0U || !same) return FEMU_AUTHCFG_BAD_PROJECT;
  return method == FEMU_AUTHCFG_GET ? FEMU_AUTHCFG_READ_PROJECT : FEMU_AUTHCFG_WRITE_PROJECT;
}

/* A non-owner credential takes precedence over any API key. */
static inline uint16_t femu_authcfg_admin_status(bool authorization, bool key)
  _ensures(return == (authorization ? 401 : (key ? 400 : 403)))
{
  if (authorization) return 401U;
  return key ? 400U : 403U;
}

typedef struct {
  bool duplicate;
  bool privacy;
} femu_authcfg_emulator_flags_t;

/* This local API ignores null and non-boolean leaves. Each valid boolean updates its own switch. */
static inline femu_authcfg_emulator_flags_t femu_authcfg_emulator_flags(bool duplicate, bool privacy,
                                                                      uint32_t duplicate_kind, bool new_duplicate,
                                                                      uint32_t privacy_kind, bool new_privacy)
  _ensures(return.duplicate == (duplicate_kind == 1 ? new_duplicate : duplicate))
  _ensures(return.privacy == (privacy_kind == 1 ? new_privacy : privacy))
{
  femu_authcfg_emulator_flags_t result = {duplicate, privacy};
  if (duplicate_kind == 1U) result.duplicate = new_duplicate;
  if (privacy_kind == 1U) result.privacy = new_privacy;
  return result;
}

#endif
