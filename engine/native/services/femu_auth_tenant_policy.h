#ifndef FEMU_AUTH_TENANT_POLICY_H
#define FEMU_AUTH_TENANT_POLICY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The account API and the two MFA APIs share a custom-method slot. Only a sign-in finalization authenticates through MFA. */
#define FEMU_TN_OTHER_API 0U
#define FEMU_TN_ACCOUNT_API 1U
#define FEMU_TN_MFA_FINALIZE 2U
#define FEMU_TN_SECURE_API 3U
static inline uint8_t femu_tn_policy_api(bool end_user, bool secure, bool mfa_sign_in, bool enrollment, bool finalize)
  _ensures(return == (secure ? 3 : (mfa_sign_in && finalize ? 2 : (end_user && !mfa_sign_in && !enrollment ? 1 : 0))))
{
  if (secure) return FEMU_TN_SECURE_API;
  if (mfa_sign_in && finalize) return FEMU_TN_MFA_FINALIZE;
  if (end_user && !mfa_sign_in && !enrollment) return FEMU_TN_ACCOUNT_API;
  return FEMU_TN_OTHER_API;
}

#define FEMU_TN_NO_DENIAL 0U
#define FEMU_TN_PROJECT_DISABLED 1U
#define FEMU_TN_EXPIRED 2U
#define FEMU_TN_DISABLED 3U
#define FEMU_TN_PASSWORD_DISABLED 4U
#define FEMU_TN_DISALLOWED 5U
#define FEMU_TN_ADMIN_ONLY 6U
#define FEMU_TN_UNSUPPORTED 7U

/* Phone verification alone does not authenticate. Other provider sign-ins, password recovery and lookup do. */
static inline bool femu_tn_authenticates(uint8_t api, bool signup, bool password, bool link, bool send, bool reset,
                                          bool lookup, bool provider)
  _ensures(return == (api == 3 || api == 2 || (api == 1 && (signup || password || link || send || reset || lookup || provider))))
{
  if (api == FEMU_TN_SECURE_API || api == FEMU_TN_MFA_FINALIZE) return true;
  return api == FEMU_TN_ACCOUNT_API && (signup || password || link || send || reset || lookup || provider);
}

/* A disabled tenant hides its state on a strict token lookup. Only this first policy decision can use the secure-token error envelope. */
static inline uint8_t femu_tn_disabled(bool disabled, bool authenticates, bool strict, bool lookup, bool token, bool secure,
                                      _out bool *secure_reply)
  _ensures(*secure_reply == (disabled && authenticates && secure))
  _ensures(return == (disabled && authenticates ? (!strict ? 1 : (lookup && token ? 2 : 3)) : 0))
{
  *secure_reply = false;
  if (!disabled || !authenticates) return FEMU_TN_NO_DENIAL;
  *secure_reply = secure;
  if (!strict) return FEMU_TN_PROJECT_DISABLED;
  return lookup && token ? FEMU_TN_EXPIRED : FEMU_TN_DISABLED;
}

/* Sign-in checks are independent of the switches for creating an anonymous account and for linking credentials. */
static inline uint8_t femu_tn_signin(bool password, bool password_on, bool link, bool link_on, bool strict, bool phone)
  _ensures(return == (password && !password_on ? (strict ? 4 : 5) : (link && !link_on ? 5 : (phone ? 7 : 0))))
{
  if (password && !password_on) return strict ? FEMU_TN_PASSWORD_DISABLED : FEMU_TN_DISALLOWED;
  if (link && !link_on) return FEMU_TN_DISALLOWED;
  return phone ? FEMU_TN_UNSUPPORTED : FEMU_TN_NO_DENIAL;
}

/* resetPassword always requires passwords. sendOobCode for PASSWORD_RESET checks the password switch only in the emulator. */
static inline uint8_t femu_tn_recovery(bool reset, bool strict, bool password_request, bool link_request, bool password_on, bool link_on)
  _ensures(return == ((((reset || (!strict && password_request)) && !password_on) || (link_request && !link_on)) ? 5 : 0))
{
  if ((reset || (!strict && password_request)) && !password_on) return FEMU_TN_DISALLOWED;
  return link_request && !link_on ? FEMU_TN_DISALLOWED : FEMU_TN_NO_DENIAL;
}

/* A supplied ID token links credentials. An email without a password is not an anonymous signup. */
static inline uint8_t femu_tn_signup(bool links, bool password, bool email, bool password_on, bool anonymous_on, bool strict)
  _ensures(return == (links ? 0 : (password && !password_on ? 5 : (!password && !email && !anonymous_on ? (strict ? 6 : 5) : 0))))
{
  if (links) return FEMU_TN_NO_DENIAL;
  if (password && !password_on) return FEMU_TN_DISALLOWED;
  if (!email && !password && !anonymous_on) return strict ? FEMU_TN_ADMIN_ONLY : FEMU_TN_DISALLOWED;
  return FEMU_TN_NO_DENIAL;
}

/* The normal route must handle callers without administrative rights. They receive no tenant status from this preflight. */
static inline bool femu_tn_admin_lookup(bool strict, bool owner, uint8_t route, bool lookup, bool accounts)
  _ensures(return == (strict && owner && (route == 1 || route == 4) && lookup && accounts))
{
  if (!strict || !owner || (route != 1U && route != 4U)) return false;
  return lookup && accounts;
}

/* The error text is part of the API response. */
#define FEMU_TN_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))
static inline const char *femu_tn_denial(uint8_t code)
  _ensures(code == 1 ==> return == FEMU_TN_LITERAL(80y :: 82y :: 79y :: 74y :: 69y :: 67y :: 84y :: 95y :: 68y :: 73y :: 83y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 2 ==> return == FEMU_TN_LITERAL(84y :: 79y :: 75y :: 69y :: 78y :: 95y :: 69y :: 88y :: 80y :: 73y :: 82y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 3 ==> return == FEMU_TN_LITERAL(84y :: 69y :: 78y :: 65y :: 78y :: 84y :: 95y :: 68y :: 73y :: 83y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 4 ==> return == FEMU_TN_LITERAL(80y :: 65y :: 83y :: 83y :: 87y :: 79y :: 82y :: 68y :: 95y :: 76y :: 79y :: 71y :: 73y :: 78y :: 95y :: 68y :: 73y :: 83y :: 65y :: 66y :: 76y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 5 ==> return == FEMU_TN_LITERAL(79y :: 80y :: 69y :: 82y :: 65y :: 84y :: 73y :: 79y :: 78y :: 95y :: 78y :: 79y :: 84y :: 95y :: 65y :: 76y :: 76y :: 79y :: 87y :: 69y :: 68y :: 0y :: []))
  _ensures(code == 6 ==> return == FEMU_TN_LITERAL(65y :: 68y :: 77y :: 73y :: 78y :: 95y :: 79y :: 78y :: 76y :: 89y :: 95y :: 79y :: 80y :: 69y :: 82y :: 65y :: 84y :: 73y :: 79y :: 78y :: 0y :: []))
  _ensures(code == 7 ==> return == FEMU_TN_LITERAL(85y :: 78y :: 83y :: 85y :: 80y :: 80y :: 79y :: 82y :: 84y :: 69y :: 68y :: 95y :: 84y :: 69y :: 78y :: 65y :: 78y :: 84y :: 95y :: 79y :: 80y :: 69y :: 82y :: 65y :: 84y :: 73y :: 79y :: 78y :: 0y :: []))
  _ensures(code == 0 || code > 7 ==> return == NULL)
{
  if (code == 1U) return "PROJECT_DISABLED";
  if (code == 2U) return "TOKEN_EXPIRED";
  if (code == 3U) return "TENANT_DISABLED";
  if (code == 4U) return "PASSWORD_LOGIN_DISABLED";
  if (code == 5U) return "OPERATION_NOT_ALLOWED";
  if (code == 6U) return "ADMIN_ONLY_OPERATION";
  if (code == 7U) return "UNSUPPORTED_TENANT_OPERATION";
  return NULL;
}

#endif
