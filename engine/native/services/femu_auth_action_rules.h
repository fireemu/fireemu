#ifndef FEMU_AUTH_ACTION_RULES_H
#define FEMU_AUTH_ACTION_RULES_H
#include "femu_slice.h"

static inline bool femu_auth_replace_link(bool strict, uint8_t kind)
  _requires(kind >= 1 && kind <= 4)
  _ensures(return == (strict && kind != 3))
{
  return strict && kind != 3U;
}

static inline uint8_t femu_auth_action_kind(bool strict, uint8_t kind, bool inspect)
  _requires(kind >= 1 && kind <= 4)
  _ensures(!(inspect || (strict && kind == 2)) || return == kind)
  _ensures(inspect || (strict && kind == 2) || return == 1)
{
  if (inspect || (strict && kind == 2U)) return kind;
  return 1U;
}

static inline bool femu_auth_retire_link(uint8_t kind, bool owner, bool address, bool same_kind)
  _requires(kind <= 4)
  _ensures(return == (kind == 0 ? (owner || address) : (same_kind && address)))
{
  if (kind == 0U) return owner || address;
  return same_kind && address;
}

/* An MFA challenge expires at its deadline. An action code expires after its deadline. */
static inline bool femu_auth_challenge_due(int64_t started_ms, int64_t now_ms, int64_t ttl_ms)
  _requires((_specint)ttl_ms >= 0)
  _ensures(return == ((_specint)now_ms - (_specint)started_ms >= (_specint)ttl_ms))
{
  if (started_ms > INT64_MAX - ttl_ms) return false;
  return now_ms >= started_ms + ttl_ms;
}
#endif
