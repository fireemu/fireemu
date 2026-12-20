#ifndef FEMU_AUTHCFG_VALIDATION_H
#define FEMU_AUTHCFG_VALIDATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  FEMU_AUTHCFG_ACCEPT,
  FEMU_AUTHCFG_EMPTY_DOMAIN,
  FEMU_AUTHCFG_BAD_DOMAIN,
  FEMU_AUTHCFG_BAD_SCORE,
  FEMU_AUTHCFG_BAD_ACTION,
  FEMU_AUTHCFG_BAD_ENFORCEMENT,
  FEMU_AUTHCFG_SITE_KEY
} femu_authcfg_problem_t;

/* Empty domains are refused in both profiles before the strict syntax check. */
static inline femu_authcfg_problem_t femu_authcfg_domain_problem(bool strict, size_t len, bool valid)
  _ensures(return == (len == 0 ? 1 : (strict && !valid ? 2 : 0)))
{
  if (len == 0U) return FEMU_AUTHCFG_EMPTY_DOMAIN;
  return !strict || valid ? FEMU_AUTHCFG_ACCEPT : FEMU_AUTHCFG_BAD_DOMAIN;
}

/* The score error takes precedence when both members of a managed rule are invalid. */
static inline femu_authcfg_problem_t femu_authcfg_managed_rule(bool score, bool action_string, bool unspecified)
  _ensures(return == (!score ? 3 : (!action_string || unspecified ? 4 : 0)))
{
  if (!score) return FEMU_AUTHCFG_BAD_SCORE;
  if (!action_string || unspecified) return FEMU_AUTHCFG_BAD_ACTION;
  return FEMU_AUTHCFG_ACCEPT;
}

/* Phone enforcement must cover every enabled SMS check before the supplied key list is considered. */
static inline femu_authcfg_problem_t femu_authcfg_recaptcha_problem(bool audit, bool enforce, bool bot, bool toll, size_t keys)
  _ensures(return == ((bot || toll) && !(audit || enforce) ? 5 : (keys > 0 ? 6 : 0)))
{
  if (!audit && !enforce && (bot || toll)) return FEMU_AUTHCFG_BAD_ENFORCEMENT;
  if (keys != 0U) return FEMU_AUTHCFG_SITE_KEY;
  return FEMU_AUTHCFG_ACCEPT;
}

#endif
