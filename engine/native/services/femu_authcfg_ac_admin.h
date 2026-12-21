#ifndef FEMU_AUTHCFG_AC_ADMIN_H
#define FEMU_AUTHCFG_AC_ADMIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Admin SDK verify precheck: 1=unavailable, 2=no-matching-kid, 0=verify. */
static inline uint32_t femu_authcfg_ac_admin_verify_precheck(bool served, bool same_project)
  _ensures(return == (!served ? 1 : (!same_project ? 2 : 0)))
{
  if (!served) return 1U;
  if (!same_project) return 2U;
  return 0U;
}

/* Admin RPC frame validation: 0=drop (no valid requestId), 1=reply malformed, 2=verify token. */
static inline uint32_t femu_authcfg_ac_admin_frame_check(bool is_object,
                                                         bool has_id,
                                                         size_t id_len,
                                                         bool has_project,
                                                         size_t project_len,
                                                         bool has_token,
                                                         size_t token_len)
  _ensures(return == ((!is_object || !has_id || id_len == 0 || id_len > 128) ? 0 :
                      (!has_project || project_len == 0 || project_len > 256 || !has_token || token_len > 16384) ? 1 : 2))
{
  if (!is_object || !has_id || id_len == 0U || id_len > 128U) return 0U;
  if (!has_project || project_len == 0U || project_len > 256U || !has_token || token_len > 16384U) return 1U;
  return 2U;
}

#endif
