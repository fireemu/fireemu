#ifndef FEMU_CLI_BANNER_POLICY_H
#define FEMU_CLI_BANNER_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Without a file declaration the development MFA seed includes an enabled TOTP factor. */
static inline bool banner_totp_note(bool pinned, bool frozen, bool configured, bool mfa_on,
                                    bool from_file, bool has_totp, bool totp_on)
  _ensures(return == ((pinned || frozen) && (configured || (mfa_on && (!from_file || (has_totp && totp_on))))))
{
  return (pinned || frozen) && (configured || (mfa_on && (!from_file || (has_totp && totp_on))));
}

static inline bool banner_appcheck_note(bool served, bool appcheck, bool functions)
  _ensures(return == (served && !appcheck && !functions))
{
  return served && !appcheck && !functions;
}

/* Unknown service modes use the same off label in config show and the startup banner. */
static inline uint32_t banner_mode(uint32_t mode)
  _ensures(return == (mode == 1 || mode == 2 ? mode : 0))
  _ensures(return < 3)
{
  return mode <= 2U ? mode : 0U;
}

/* The flag wins over a configuration entry, then the absolute path distinguishes a parent directory. */
static inline uint32_t banner_firebase_origin(bool flag, bool configured, bool absolute)
  _ensures(return == (flag ? 0 : configured ? 1 : absolute ? 2 : 3))
  _ensures(return < 4)
{
  if (flag) return 0U;
  if (configured) return 1U;
  return absolute ? 2U : 3U;
}

#define BANNER_STORAGE_TARGETS 0U
#define BANNER_STORAGE_FILE 1U
#define BANNER_STORAGE_STRICT 2U
#define BANNER_STORAGE_DEMO 3U
#define BANNER_STORAGE_DENIED 4U

static inline uint32_t banner_storage_source(bool targets, bool rules, bool strict, bool demo)
  _ensures(return == (targets ? 0 : rules ? 1 : strict ? 2 : demo ? 3 : 4))
{
  if (targets) return BANNER_STORAGE_TARGETS;
  if (rules) return BANNER_STORAGE_FILE;
  if (strict) return BANNER_STORAGE_STRICT;
  return demo ? BANNER_STORAGE_DEMO : BANNER_STORAGE_DENIED;
}

/* Keep the lowest target strictly above the last printed target. The count is the empty candidate. */
static inline size_t banner_storage_next(size_t count, size_t best, size_t candidate, int after_last, int before_best)
  _requires(candidate < count && best <= count)
  _ensures(return == (after_last > 0 && (best == count || before_best < 0) ? candidate : best))
  _ensures(return <= count)
{
  if (after_last <= 0) return best;
  if (best == count || before_best < 0) return candidate;
  return best;
}

#define BANNER_LETTERS_HIDDEN 0U
#define BANNER_LETTERS_IMPLICIT 1U
#define BANNER_LETTERS_GRANTED 2U

static inline uint32_t banner_letters_policy(bool strict, bool requires_grants)
  _ensures(return == (!strict ? 0 : requires_grants ? 2 : 1))
{
  if (!strict) return BANNER_LETTERS_HIDDEN;
  return requires_grants ? BANNER_LETTERS_GRANTED : BANNER_LETTERS_IMPLICIT;
}

#define BANNER_RULES_FILE 0U
#define BANNER_RULES_DENY 1U
#define BANNER_RULES_OPEN 2U

static inline uint32_t banner_rules_policy(bool loaded, bool refuse_without_rules)
  _ensures(return == (loaded ? 0 : refuse_without_rules ? 1 : 2))
{
  if (loaded) return BANNER_RULES_FILE;
  return refuse_without_rules ? BANNER_RULES_DENY : BANNER_RULES_OPEN;
}

static inline bool banner_session_signing(bool session, bool auth, bool storage, bool firestore, bool functions)
  _ensures(return == (session && (auth || storage || firestore || functions)))
{
  return session && (auth || storage || firestore || functions);
}

static inline bool banner_explicit_verifier(bool served, bool implicit)
  _ensures(return == (served && !implicit))
{
  return served && !implicit;
}

#define BANNER_IDP_SILENT 0U
#define BANNER_IDP_FIXTURE 1U
#define BANNER_IDP_NO_ISSUER 2U

static inline uint32_t banner_idp_notice(bool strict, bool signed_assertions, size_t issuers)
  _ensures(return == (!strict ? 0 : !signed_assertions ? 1 : issuers == 0 ? 2 : 0))
{
  if (!strict) return BANNER_IDP_SILENT;
  if (!signed_assertions) return BANNER_IDP_FIXTURE;
  return issuers == 0U ? BANNER_IDP_NO_ISSUER : BANNER_IDP_SILENT;
}

/* Report a bind failure only when requested and unavailable. A bound port always wins. */
#define BANNER_BOUND 0U
#define BANNER_DISABLED 1U
#define BANNER_BIND_FAILED 2U

static inline uint32_t banner_bind_status(bool bound, bool enabled)
  _ensures(return == (bound ? 0 : enabled ? 2 : 1))
{
  if (bound) return BANNER_BOUND;
  return enabled ? BANNER_BIND_FAILED : BANNER_DISABLED;
}

#endif
