#ifndef FEMU_AUTH_REFRESH_RULES_H
#define FEMU_AUTH_REFRESH_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Fail exactly the requested write, then disable fault injection. */
static inline bool femu_auth_refresh_attempt(uint32_t *remaining)
  _ensures(return == (_old(*remaining) != 1))
  _ensures(*remaining == (_old(*remaining) == 0 ? 0 : _old(*remaining) - 1))
{
  if (*remaining == 0U) return true;
  *remaining -= 1U;
  return *remaining != 0U;
}

static inline bool femu_auth_refresh_budget_valid(uint64_t rows, uint64_t bytes, uint64_t row_limit, uint64_t byte_limit)
  _ensures(return == (rows <= row_limit && bytes <= byte_limit))
{
  return rows <= row_limit && bytes <= byte_limit;
}

/* Only sessions with a second factor persist its type and identifier after the three required fields. */
static inline size_t femu_auth_refresh_field_count(bool second, size_t fields)
  _requires(fields >= 2)
  _ensures(return == (second ? fields : fields - 2))
{
  return second ? fields : fields - 2U;
}

/* Zero refuses an oversized or unrepresentable record. The index charges a further 128 bytes per key. */
static inline uint64_t femu_auth_refresh_charge(uint64_t bytes, uint64_t key, uint64_t max_record)
  _ensures((_specint)return == (bytes > max_record || (_specint)bytes + (_specint)key + 128 > 18446744073709551615 ?
                                0 : (_specint)bytes + (_specint)key + 128))
{
  if (bytes > max_record || key > UINT64_MAX - 128U || bytes > UINT64_MAX - 128U - key) return 0U;
  return bytes + key + 128U;
}

/* A refund must be positive and fit in the unrefunded charge. Zero rejects the replacement. */
static inline uint64_t femu_auth_tombstone_refund(uint64_t bytes, uint64_t marker, uint64_t charged, uint64_t freed)
  _ensures((_specint)return == (bytes > marker && (_specint)freed + (_specint)bytes - (_specint)marker <= (_specint)charged ?
                                (_specint)bytes - (_specint)marker : 0))
  _ensures(return > 0 ==> (_specint)freed + (_specint)return <= (_specint)charged)
{
  if (bytes <= marker || freed > charged || bytes - marker > charged - freed) return 0U;
  return bytes - marker;
}

/* A failed visit aborts the edit, an unchanged budget needs no write and a partial refund updates the budget. */
static inline uint32_t femu_auth_ledger_action(bool ok, uint64_t charged, uint64_t freed)
  _ensures(return == (!ok || freed > charged ? 0 : (freed == 0 ? 1 : 2)))
{
  if (!ok || freed > charged) return 0U;
  return freed == 0U ? 1U : 2U;
}

/* On a refresh, an explicit session start outranks the account's last login. New sign-ins authenticate now. */
static inline int64_t femu_auth_token_auth_time(bool refreshed, bool has_login, int64_t login, bool has_session,
                                                int64_t session, int64_t issued)
  _ensures(return == (!refreshed ? issued : (has_session ? session : (has_login ? login : issued))))
{
  if (!refreshed) return issued;
  if (has_session) return session;
  return has_login ? login : issued;
}

static inline bool femu_auth_firebase_claim(bool provider, bool strict, bool tenant, bool epoch)
  _ensures(return == (provider || strict || tenant || epoch))
{
  return provider || strict || tenant || epoch;
}

/* どちらのプロファイルでも匿名ユーザーを含めてidentitiesを発行する。 */
static inline bool femu_auth_show_identities(bool strict, bool emulator)
  _ensures(return == (strict || emulator))
{
  return strict || emulator;
}

/* Only a refreshable strict session carries the blocking hook's transient claims. */
static inline bool femu_auth_store_session_claims(bool strict, bool legacy, bool claims)
  _ensures(return == (strict && !legacy && claims))
{
  return strict && !legacy && claims;
}

static inline bool femu_auth_event_password_provider(bool email, bool password, bool email_link)
  _ensures(return == (email && (password || email_link)))
{
  return email && (password || email_link);
}

/* Custom sign-in carries claims in the strict claims field (1) or emulator provider metadata (2). */
static inline uint32_t femu_auth_refresh_with_claims(bool strict, bool refreshed, bool custom)
  _ensures(return == (refreshed || !custom ? 0 : strict ? 1 : 2))
{
  if (refreshed || !custom) return 0U;
  return strict ? 1U : 2U;
}

/* An in-progress sign-in supplies the current time. Signed blocking events always include that time. */
static inline bool femu_auth_event_times(bool created, int64_t creation, bool logged_in, int64_t login,
                                        bool signing_in, bool signed_token, int64_t now, _out int64_t *created_at, _out int64_t *login_at)
  _ensures(*created_at == (created ? creation : now))
  _ensures(*login_at == (signed_token || signing_in ? now : login))
  _ensures(return == (signing_in || signed_token || logged_in))
{
  *created_at = created ? creation : now;
  *login_at = signing_in || signed_token ? now : login;
  return signing_in || signed_token || logged_in;
}

/* A successful callback leaves the batch staged. A refusal aborts it if the host has an abort hook. */
static inline uint32_t femu_auth_stage_outcome(bool accepted, bool can_abort)
  _ensures(return == (accepted ? 1 : (can_abort ? 2 : 0)))
{
  if (accepted) return 1U;
  return can_abort ? 2U : 0U;
}

/* A missing override preserves its destination independently of the other flag. */
static inline void femu_auth_apply_flags(bool has_disabled, bool disabled, bool has_verified, bool verified,
                                         bool *stored_disabled, bool *stored_verified)
  _ensures(*stored_disabled == (has_disabled ? disabled : _old(*stored_disabled)))
  _ensures(*stored_verified == (has_verified ? verified : _old(*stored_verified)))
{
  if (has_disabled) *stored_disabled = disabled;
  if (has_verified) *stored_verified = verified;
}

#endif
