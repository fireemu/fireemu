#ifndef FEMU_AUTHCFG_PROFILE_RULES_H
#define FEMU_AUTHCFG_PROFILE_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The bucket and task name modes share this ordering. The caller checks both enums. */
static inline uint8_t femu_profile_default_mode(bool strict, bool exact)
  _ensures(return == (exact ? 2 : (strict ? 1 : 0)))
{
  if (exact) return 2U;
  return strict ? 1U : 0U;
}

/* A fully production-like configuration requires registration even with the strict profile. */
static inline uint8_t femu_profile_debug_mode(bool strict, bool exact)
  _ensures(return == ((strict && !exact) ? 1 : 0))
{
  if (exact) return 0U;
  return strict ? 1U : 0U;
}

/* Explicit privacy settings survive a profile change. */
static inline bool femu_profile_email_privacy(bool strict, bool configured, bool value)
  _ensures(return == (configured ? value : strict))
{
  return configured ? value : strict;
}

/* Reject an out-of-range key without performing an invalid shift. */
static inline bool femu_profile_explicit_key(uint32_t mask, uint32_t key)
  _ensures(key >= 32 ==> !return)
  _ensures(key < 32 ==> return == ((mask & ((uint32_t)1 << key)) != 0))
{
  if (key >= 32U) return false;
  return (mask & (1U << key)) != 0U;
}

/* A setting's source in order of precedence. */
static inline const char *femu_profile_source_text(uint32_t key, bool explicit_key, bool signers, bool project_numbers, bool credentials, bool exact, bool appcheck)
  _ensures(((explicit_key)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 120y :: 112y :: 108y :: 105y :: 99y :: 105y :: 116y :: 0y :: []))))
  _ensures((!(explicit_key) && (key == 2 && signers)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 114y :: 105y :: 118y :: 101y :: 100y :: 32y :: 102y :: 114y :: 111y :: 109y :: 32y :: 97y :: 117y :: 116y :: 104y :: 46y :: 105y :: 100y :: 112y :: 83y :: 105y :: 103y :: 110y :: 101y :: 114y :: 115y :: 0y :: []))))
  _ensures((!(explicit_key) && !(key == 2 && signers) && (key == 8 && project_numbers)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 114y :: 105y :: 118y :: 101y :: 100y :: 32y :: 102y :: 114y :: 111y :: 109y :: 32y :: 112y :: 117y :: 98y :: 115y :: 117y :: 98y :: 46y :: 112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 78y :: 117y :: 109y :: 98y :: 101y :: 114y :: 115y :: 0y :: []))))
  _ensures((!(explicit_key) && !(key == 2 && signers) && !(key == 8 && project_numbers) && (key == 3 && credentials)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 114y :: 105y :: 118y :: 101y :: 100y :: 32y :: 102y :: 114y :: 111y :: 109y :: 32y :: 101y :: 118y :: 101y :: 110y :: 116y :: 97y :: 114y :: 99y :: 46y :: 111y :: 97y :: 117y :: 116y :: 104y :: 67y :: 114y :: 101y :: 100y :: 101y :: 110y :: 116y :: 105y :: 97y :: 108y :: 115y :: 0y :: []))))
  _ensures((!(explicit_key) && !(key == 2 && signers) && !(key == 8 && project_numbers) && !(key == 3 && credentials) && (exact)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 69y :: 120y :: 97y :: 99y :: 116y :: 0y :: []))))
  _ensures((!(explicit_key) && !(key == 2 && signers) && !(key == 8 && project_numbers) && !(key == 3 && credentials) && !(exact) && (key == 9 && appcheck)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 114y :: 105y :: 118y :: 101y :: 100y :: 32y :: 102y :: 114y :: 111y :: 109y :: 32y :: 116y :: 104y :: 101y :: 32y :: 97y :: 112y :: 112y :: 67y :: 104y :: 101y :: 99y :: 107y :: 32y :: 98y :: 108y :: 111y :: 99y :: 107y :: 0y :: []))))
  _ensures((!(explicit_key) && !(key == 2 && signers) && !(key == 8 && project_numbers) && !(key == 3 && credentials) && !(exact) && !(key == 9 && appcheck)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 101y :: 102y :: 97y :: 117y :: 108y :: 116y :: 0y :: []))))
{
  if (explicit_key) return "explicit";
  if (key == 2 && signers) return "derived from auth.idpSigners";
  if (key == 8 && project_numbers) return "derived from pubsub.projectNumbers";
  if (key == 3 && credentials) return "derived from eventarc.oauthCredentials";
  if (exact) return "productionExact";
  if (key == 9 && appcheck) return "derived from the appCheck block";
  return "default";
}

/* The effective MFA state, including an unconfigured project. */
static inline const char *femu_profile_mfa_text(uint32_t state)
  _ensures(state == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (68y :: 73y :: 83y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))))
  _ensures(state == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (69y :: 78y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))))
  _ensures(state == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (77y :: 65y :: 78y :: 68y :: 65y :: 84y :: 79y :: 82y :: 89y :: 0y :: []))))
  _ensures((state != 1 && state != 2 && state != 3) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 115y :: 101y :: 116y :: 0y :: []))))
{
  if (state == 1U) return "DISABLED";
  if (state == 2U) return "ENABLED";
  if (state == 3U) return "MANDATORY";
  return "unset";
}

/* The effective allow-tenants setting. */
static inline const char *femu_profile_tenant_text(uint32_t setting)
  _ensures(setting == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (116y :: 114y :: 117y :: 101y :: 0y :: []))))
  _ensures(setting == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 97y :: 108y :: 115y :: 101y :: 0y :: []))))
  _ensures((setting != 2 && setting != 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 110y :: 115y :: 101y :: 116y :: 0y :: []))))
{
  if (setting == 2U) return "true";
  if (setting == 1U) return "false";
  return "unset";
}

/* How to treat an undeclared bucket. */
static inline const char *femu_profile_bucket_text(uint32_t mode)
  _ensures(mode == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (119y :: 97y :: 114y :: 110y :: 0y :: []))))
  _ensures(mode == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 102y :: 117y :: 115y :: 101y :: 0y :: []))))
  _ensures((mode != 1 && mode != 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 114y :: 101y :: 97y :: 116y :: 101y :: 0y :: []))))
{
  if (mode == 1U) return "warn";
  if (mode == 2U) return "refuse";
  return "create";
}

/* How long a finished task reserves its name. */
static inline const char *femu_profile_task_text(uint32_t mode)
  _ensures(mode == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 116y :: 97y :: 105y :: 110y :: 101y :: 100y :: 0y :: []))))
  _ensures(mode == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 109y :: 109y :: 101y :: 100y :: 105y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures((mode != 0 && mode != 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 100y :: 117y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
{
  if (mode == 0U) return "retained";
  if (mode == 1U) return "immediate";
  return "production";
}

#endif
