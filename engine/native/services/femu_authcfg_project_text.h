#ifndef FEMU_AUTHCFG_PROJECT_TEXT_H
#define FEMU_AUTHCFG_PROJECT_TEXT_H

#include <stddef.h>
#include "pal.h"

/* Stored project fields in both snapshot and strict GET order. */
static inline const char *femu_authcfg_stored_member(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 117y :: 108y :: 116y :: 105y :: 84y :: 101y :: 110y :: 97y :: 110y :: 116y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (110y :: 111y :: 116y :: 105y :: 102y :: 105y :: 99y :: 97y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 111y :: 98y :: 105y :: 108y :: 101y :: 76y :: 105y :: 110y :: 107y :: 115y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 109y :: 115y :: 82y :: 101y :: 103y :: 105y :: 111y :: 110y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 99y :: 97y :: 112y :: 116y :: 99y :: 104y :: 97y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 111y :: 110y :: 105y :: 116y :: 111y :: 114y :: 105y :: 110y :: 103y :: 0y :: []))))
  _ensures(index == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 117y :: 116y :: 111y :: 100y :: 101y :: 108y :: 101y :: 116y :: 101y :: 65y :: 110y :: 111y :: 110y :: 121y :: 109y :: 111y :: 117y :: 115y :: 85y :: 115y :: 101y :: 114y :: 115y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2 && index != 3 && index != 4 && index != 5 && index != 6) ==> return == NULL)
{
  if (index == 0U) return "multiTenant";
  if (index == 1U) return "notification";
  if (index == 2U) return "mobileLinksConfig";
  if (index == 3U) return "smsRegionConfig";
  if (index == 4U) return "recaptchaConfig";
  if (index == 5U) return "monitoring";
  if (index == 6U) return "autodeleteAnonymousUsers";
  return NULL;
}

/* Dedicated fields in a project update without an explicit mask. */
static inline const char *femu_authcfg_implicit_name(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (115y :: 105y :: 103y :: 110y :: 73y :: 110y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (101y :: 109y :: 97y :: 105y :: 108y :: 80y :: 114y :: 105y :: 118y :: 97y :: 99y :: 121y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 108y :: 105y :: 101y :: 110y :: 116y :: 46y :: 112y :: 101y :: 114y :: 109y :: 105y :: 115y :: 115y :: 105y :: 111y :: 110y :: 115y :: 0y :: []))))
  _ensures(index == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 80y :: 111y :: 108y :: 105y :: 99y :: 121y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (113y :: 117y :: 111y :: 116y :: 97y :: 46y :: 113y :: 117y :: 111y :: 116y :: 97y :: 83y :: 105y :: 109y :: 117y :: 108y :: 97y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures(index == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (113y :: 117y :: 111y :: 116y :: 97y :: 46y :: 115y :: 105y :: 103y :: 110y :: 85y :: 112y :: 81y :: 117y :: 111y :: 116y :: 97y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 0y :: []))))
  _ensures(index == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (98y :: 108y :: 111y :: 99y :: 107y :: 105y :: 110y :: 103y :: 70y :: 117y :: 110y :: 99y :: 116y :: 105y :: 111y :: 110y :: 115y :: 0y :: []))))
  _ensures(index == 7 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (97y :: 117y :: 116y :: 104y :: 111y :: 114y :: 105y :: 122y :: 101y :: 100y :: 68y :: 111y :: 109y :: 97y :: 105y :: 110y :: 115y :: 0y :: []))))
  _ensures(index == 8 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (109y :: 102y :: 97y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2 && index != 3 && index != 4 && index != 5 && index != 6 && index != 7 && index != 8) ==> return == NULL)
{
  if (index == 0U) return "signIn";
  if (index == 1U) return "emailPrivacyConfig";
  if (index == 2U) return "client.permissions";
  if (index == 3U) return "passwordPolicyConfig";
  if (index == 4U) return "quota.quotaSimulation";
  if (index == 5U) return "quota.signUpQuotaConfig";
  if (index == 6U) return "blockingFunctions";
  if (index == 7U) return "authorizedDomains";
  if (index == 8U) return "mfa";
  return NULL;
}

/* Email templates rejected on writes and hidden in the strict PATCH response. Only the first four have a default translation. */
static inline const char *femu_authcfg_template_name(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 115y :: 101y :: 116y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 84y :: 101y :: 109y :: 112y :: 108y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (118y :: 101y :: 114y :: 105y :: 102y :: 121y :: 69y :: 109y :: 97y :: 105y :: 108y :: 84y :: 101y :: 109y :: 112y :: 108y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 104y :: 97y :: 110y :: 103y :: 101y :: 69y :: 109y :: 97y :: 105y :: 108y :: 84y :: 101y :: 109y :: 112y :: 108y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (114y :: 101y :: 118y :: 101y :: 114y :: 116y :: 83y :: 101y :: 99y :: 111y :: 110y :: 100y :: 70y :: 97y :: 99y :: 116y :: 111y :: 114y :: 65y :: 100y :: 100y :: 105y :: 116y :: 105y :: 111y :: 110y :: 84y :: 101y :: 109y :: 112y :: 108y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (108y :: 101y :: 103y :: 97y :: 99y :: 121y :: 82y :: 101y :: 115y :: 101y :: 116y :: 80y :: 97y :: 115y :: 115y :: 119y :: 111y :: 114y :: 100y :: 84y :: 101y :: 109y :: 112y :: 108y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2 && index != 3 && index != 4) ==> return == NULL)
{
  if (index == 0U) return "resetPasswordTemplate";
  if (index == 1U) return "verifyEmailTemplate";
  if (index == 2U) return "changeEmailTemplate";
  if (index == 3U) return "revertSecondFactorAdditionTemplate";
  if (index == 4U) return "legacyResetPasswordTemplate";
  return NULL;
}

/* The three reCAPTCHA phone settings that survive a masked clear. */
static inline const char *femu_authcfg_phone_key(size_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 104y :: 111y :: 110y :: 101y :: 69y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 109y :: 101y :: 110y :: 116y :: 83y :: 116y :: 97y :: 116y :: 101y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 115y :: 101y :: 83y :: 109y :: 115y :: 66y :: 111y :: 116y :: 83y :: 99y :: 111y :: 114y :: 101y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 115y :: 101y :: 83y :: 109y :: 115y :: 84y :: 111y :: 108y :: 108y :: 70y :: 114y :: 97y :: 117y :: 100y :: 80y :: 114y :: 111y :: 116y :: 101y :: 99y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
  _ensures((index != 0 && index != 1 && index != 2) ==> return == NULL)
{
  if (index == 0U) return "phoneEnforcementState";
  if (index == 1U) return "useSmsBotScore";
  if (index == 2U) return "useSmsTollFraudProtection";
  return NULL;
}

#endif
