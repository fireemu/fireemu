#ifndef FEMU_AUTHCFG_PROJECT_PATCH_H
#define FEMU_AUTHCFG_PROJECT_PATCH_H

#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_KEEP_MFA, FEMU_AUTHCFG_REPLACE_MFA, FEMU_AUTHCFG_REPLACE_STATE } femu_authcfg_mfa_write_t;

/* A whole MFA write takes precedence over a state-only write, including during strict validation. */
static inline femu_authcfg_mfa_write_t femu_authcfg_mfa_target(bool active, bool whole, bool state)
  _ensures(return == (!active ? 0 : (whole ? 1 : (state ? 2 : 0))))
{
  if (!active) return FEMU_AUTHCFG_KEEP_MFA;
  if (whole) return FEMU_AUTHCFG_REPLACE_MFA;
  return state ? FEMU_AUTHCFG_REPLACE_STATE : FEMU_AUTHCFG_KEEP_MFA;
}

typedef enum { FEMU_AUTHCFG_PATCH_OK, FEMU_AUTHCFG_PATCH_BLOCKING, FEMU_AUTHCFG_PATCH_UNKNOWN } femu_authcfg_patch_error_t;

/* Any unsupported writable field outranks a missing blocking hook, in either order. */
static inline femu_authcfg_patch_error_t femu_authcfg_patch_refusal(femu_authcfg_patch_error_t prior, bool supported, bool blocking)
  _ensures(return == (!supported || prior == 2 ? 2 : (prior == 1 || blocking ? 1 : 0)))
{
  if (!supported || prior == FEMU_AUTHCFG_PATCH_UNKNOWN) return FEMU_AUTHCFG_PATCH_UNKNOWN;
  if (blocking || prior == FEMU_AUTHCFG_PATCH_BLOCKING) return FEMU_AUTHCFG_PATCH_BLOCKING;
  return FEMU_AUTHCFG_PATCH_OK;
}

typedef struct {
  bool write;
  bool value;
} femu_authcfg_switch_t;

/* A whole-object mask preserves an omitted switch inside a supplied object. An absent parent or a named missing leaf resets it. */
static inline femu_authcfg_switch_t femu_authcfg_project_switch(bool old_value, bool whole, bool leaf, bool parent_present, bool leaf_present, bool value)
  _ensures(return.write == (whole || leaf))
  _ensures(return.value == (leaf ? value : (!whole ? old_value : (parent_present && (leaf_present ? value : old_value)))))
{
  femu_authcfg_switch_t update = {whole || leaf, old_value};
  if (leaf) update.value = value;
  else if (whole && !parent_present) update.value = false;
  else if (whole && leaf_present) update.value = value;
  return update;
}

typedef struct {
  bool write;
  bool signup;
  bool deletion;
} femu_authcfg_client_write_t;

/* A parent mask resets both permissions. Independent leaf masks preserve the other flag. */
static inline femu_authcfg_client_write_t femu_authcfg_client_permissions(bool old_signup, bool old_deletion, bool whole,
                                                                         bool signup, bool deletion, bool new_signup, bool new_deletion)
  _ensures(return.write == (whole || signup || deletion))
  _ensures(return.signup == (whole || signup ? new_signup : old_signup))
  _ensures(return.deletion == (whole || deletion ? new_deletion : old_deletion))
{
  femu_authcfg_client_write_t update = {whole || signup || deletion, old_signup, old_deletion};
  if (whole || signup) update.signup = new_signup;
  if (whole || deletion) update.deletion = new_deletion;
  return update;
}

typedef enum {
  FEMU_AUTHCFG_STORE_DOC, FEMU_AUTHCFG_STORE_FLAGS, FEMU_AUTHCFG_STORE_MFA, FEMU_AUTHCFG_ADOPT, FEMU_AUTHCFG_DISCARD
} femu_authcfg_write_step_t;

/* A failed staged write always discards the fork. Successful writes advance to the next changed record or publish together. */
static inline femu_authcfg_write_step_t femu_authcfg_after_write(femu_authcfg_write_step_t step, bool ok, bool flags, bool mfa)
  _ensures(return == (!ok || step > 2 ? 4 : (step == 0 && flags ? 1 : (step < 2 && mfa ? 2 : 3))))
  _ensures(step <= 2 ==> return > step)
{
  if (!ok || step > FEMU_AUTHCFG_STORE_MFA) return FEMU_AUTHCFG_DISCARD;
  if (step == FEMU_AUTHCFG_STORE_DOC && flags) return FEMU_AUTHCFG_STORE_FLAGS;
  if (step < FEMU_AUTHCFG_STORE_MFA && mfa) return FEMU_AUTHCFG_STORE_MFA;
  return FEMU_AUTHCFG_ADOPT;
}

#endif
