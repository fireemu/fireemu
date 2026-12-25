#ifndef FEMU_AUTHCFG_PROJECTION_H
#define FEMU_AUTHCFG_PROJECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_SKIP_PATH, FEMU_AUTHCFG_ADD_PATH, FEMU_AUTHCFG_MASK_FULL } femu_authcfg_mask_action_t;

/* The first seven dedicated fields must contain a non-null leaf. Domains, MFA and the stored members accept empty containers. */
static inline femu_authcfg_mask_action_t femu_authcfg_implicit_path(size_t index, bool present, bool nonempty, size_t used, size_t cap)
  _ensures(return == (!present || (index < 7 && !nonempty) ? 0 : (used < cap ? 1 : 2)))
  _ensures(return == 1 ==> used < cap && used + 1 <= cap)
{
  if (!present || (index < 7U && !nonempty)) return FEMU_AUTHCFG_SKIP_PATH;
  return used < cap ? FEMU_AUTHCFG_ADD_PATH : FEMU_AUTHCFG_MASK_FULL;
}

typedef struct {
  bool policy;
  bool versions;
  bool time;
} femu_authcfg_policy_view_t;

/* A policy object can carry its timestamp without a version list. Only arrays receive per-version schema metadata. */
static inline femu_authcfg_policy_view_t femu_authcfg_policy_view(uint32_t policy_kind, uint32_t versions_kind, bool time)
  _ensures(return.policy == (policy_kind == 6))
  _ensures(return.versions == (policy_kind == 6 && versions_kind == 5))
  _ensures(return.time == (policy_kind == 6 && time))
{
  bool policy = policy_kind == 6U;
  femu_authcfg_policy_view_t view = {policy, policy && versions_kind == 5U, policy && time};
  return view;
}

typedef struct {
  bool restore;
  size_t names;
  size_t versions;
} femu_authcfg_option_list_t;

/* Explicit false switches can be restored only onto the first version of a nonempty projected list. */
static inline femu_authcfg_option_list_t femu_authcfg_option_list(bool array, size_t versions, bool list, size_t names)
  _ensures(return.restore == (array && versions > 0 && list))
  _ensures(return.versions == (return.restore ? versions : 0))
  _ensures(return.names == (return.restore ? names : 0))
  _ensures(return.restore ==> return.versions > 0)
{
  bool restore = array && versions != 0U && list;
  femu_authcfg_option_list_t result = {restore, restore ? names : 0U, restore ? versions : 0U};
  return result;
}

#endif
