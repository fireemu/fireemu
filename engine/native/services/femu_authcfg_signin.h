#ifndef FEMU_AUTHCFG_SIGNIN_H
#define FEMU_AUTHCFG_SIGNIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The caller passes the profile kind and checks the enum value at compile time. */
static inline bool cfg_strict(uint32_t profile)
  _ensures(return == (profile == 1))
{
  return profile == 1U;
}

typedef struct {
  bool email;
  bool password;
  bool anonymous;
  bool phone;
  bool numbers;
  bool domains;
  bool changed;
} femu_authcfg_signin_edit_t;

/* A whole signIn mask leaves absent providers untouched. Explicit provider and leaf masks also apply to missing values. */
static inline femu_authcfg_signin_edit_t femu_authcfg_signin_edit(bool whole, bool has_email, bool has_anonymous, bool has_phone,
                                                                  bool email, bool anonymous, bool phone, bool enabled_only,
                                                                  bool password_only, bool anonymous_only, bool phone_only,
                                                                  bool numbers_only, bool domains)
  _ensures(return.email == (email || (whole && has_email) || enabled_only))
  _ensures(return.password == (email || (whole && has_email) || password_only))
  _ensures(return.anonymous == (anonymous || (whole && has_anonymous) || anonymous_only))
  _ensures(return.phone == (phone || (whole && has_phone) || phone_only))
  _ensures(return.numbers == (phone || (whole && has_phone) || numbers_only))
  _ensures(return.domains == domains)
  _ensures(return.changed == (return.email || return.password || return.anonymous || return.phone || return.numbers || domains))
{
  bool both_email = email || (whole && has_email);
  bool both_phone = phone || (whole && has_phone);
  femu_authcfg_signin_edit_t edit;
  edit.email = both_email || enabled_only;
  edit.password = both_email || password_only;
  edit.anonymous = anonymous || (whole && has_anonymous) || anonymous_only;
  edit.phone = both_phone || phone_only;
  edit.numbers = both_phone || numbers_only;
  edit.domains = domains;
  edit.changed = edit.email || edit.password || edit.anonymous || edit.phone || edit.numbers || domains;
  return edit;
}

typedef struct {
  bool email;
  bool password;
  bool anonymous;
  bool phone;
  bool enabled;
  bool numbers;
} femu_authcfg_providers_t;

/* Strict replies include all switches. The stored form also keeps an empty map of test numbers. */
static inline femu_authcfg_providers_t femu_authcfg_providers(bool storing, bool strict, bool email, bool password, bool anonymous,
                                                             bool phone, size_t numbers)
  _ensures(return.email == (storing || strict || email))
  _ensures(return.password == (storing || strict || (email && password)))
  _ensures(return.anonymous == (storing || strict || anonymous))
  _ensures(return.phone == (storing || strict || phone || numbers != 0))
  _ensures(return.enabled == (storing || strict || phone))
  _ensures(return.numbers == (storing || numbers != 0))
{
  bool all = storing || strict;
  femu_authcfg_providers_t show;
  show.email = all || email;
  show.password = all || (email && password);
  show.anonymous = all || anonymous;
  show.enabled = all || phone;
  show.numbers = storing || numbers > 0U;
  show.phone = show.enabled || show.numbers;
  return show;
}

typedef struct {
  bool signin;
  bool mfa;
  bool permissions;
} femu_authcfg_members_t;

/* Firebase's emulator omits unchanged settings, even when their default switches are true. */
static inline femu_authcfg_members_t femu_authcfg_emulator_members(bool email, bool password, bool anonymous, bool phone,
                                                                  size_t numbers, bool disabled, bool sms, bool totp,
                                                                  bool signup, bool deletion)
  _ensures(return.signin == (!email || password || !anonymous || !phone || numbers != 0))
  _ensures(return.mfa == (!disabled || sms || totp))
  _ensures(return.permissions == (signup || deletion))
{
  femu_authcfg_members_t show;
  show.signin = !(email && !password && anonymous && phone && numbers == 0U);
  show.mfa = !disabled || sms || totp;
  show.permissions = signup || deletion;
  return show;
}

#endif
