#ifndef FEMU_AUTH_REDEMPTION_H
#define FEMU_AUTH_REDEMPTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Missing users and deleted sessions are distinct. Epoch mismatch precedes disability and the issue-time check. */
static inline uint32_t femu_auth_redemption_account(bool oidc, bool deleted, bool found, bool epoch, bool disabled, bool cutoff, bool before)
  _ensures(return == (deleted ? (found ? 2 : 1) : (!found ? (oidc ? 4 : 1) :
                      (!epoch ? 2 : (disabled ? 3 : (cutoff && before ? 2 : 0))))))
  _ensures((return == 0) == (!deleted && found && epoch && !disabled && (!cutoff || !before)))
{
  if (deleted) return found ? 2U : 1U;
  if (!found) return oidc ? 4U : 1U;
  if (!epoch) return 2U;
  if (disabled) return 3U;
  return cutoff && before ? 2U : 0U;
}

/* A stored record needs all three required fields. Optional second-factor strings form an inseparable pair. */
static inline uint32_t femu_auth_redemption_record(bool provider, bool attributes, bool claims, bool kind, bool kind_text,
                                                  bool identifier, bool id_text)
  _ensures(return == (!provider || !attributes || !claims || kind != identifier ||
                      (kind && (!kind_text || !id_text)) ? 0 : (kind ? 2 : 1)))
{
  if (!provider || !attributes || !claims || kind != identifier) return 0U;
  if (!kind) return 1U;
  return kind_text && id_text ? 2U : 0U;
}

/* The ordinary token encodes a nonnegative issue time. Saturate values outside the signed clock domain. */
static inline int64_t femu_auth_redemption_issued(uint64_t seconds)
  _ensures((_specint)return == (seconds <= 9223372036854775807 ? (_specint)seconds : 9223372036854775807))
{
  return seconds <= INT64_MAX ? (int64_t)seconds : INT64_MAX;
}

/* A foreign prefix falls through. A failed decode of this format is either a refusal or an allocation failure. */
static inline uint32_t femu_auth_redemption_authority(bool known, bool decoded, bool failed)
  _ensures(return == (!known ? 1 : (decoded ? 0 : (failed ? 3 : 2))))
{
  if (!known) return 1U;
  if (decoded) return 0U;
  return failed ? 3U : 2U;
}

/* Require successful decoding and the exact wire length before using any decoded material. */
static inline bool femu_auth_redemption_material(bool decoded, size_t length, size_t required, bool valid)
  _ensures(return == (decoded && length == required && valid))
{
  return decoded && length == required && valid;
}

#endif
