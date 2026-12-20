#ifndef FEMU_AUTH_IMPORT_FACTORS_H
#define FEMU_AUTH_IMPORT_FACTORS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only an actual nonempty enrollment list requires a verified address. */
static inline uint32_t femu_auth_mfa_import_account(bool array, size_t count, size_t email, bool verified)
  _ensures(return == (!array || count == 0 ? 0 : (email == 0 ? 1 : (!verified ? 2 : 3))))
{
  if (!array || count == 0U) return 0U;
  if (email == 0U) return 1U;
  return verified ? 3U : 2U;
}

/* Production consumes one sequence for every allowed factor, even those with an explicit ID. */
static inline bool femu_auth_mfa_import_source(bool production, bool totp, uint64_t *sequence, _out uint64_t *chosen)
  _ensures(return == !(production && totp))
  _ensures(*chosen == (production && !totp ? _old(*sequence) : 0))
  _ensures((_specint)*sequence == (production && !totp ?
             ((_specint)_old(*sequence) == 18446744073709551615 ? 0 : (_specint)_old(*sequence) + 1) : (_specint)_old(*sequence)))
{
  *chosen = 0U;
  if (!production) return true;
  if (totp) return false;
  *chosen = *sequence;
  *sequence = *sequence == UINT64_MAX ? 0U : *sequence + 1U;
  return true;
}

/* The phone path validates both E.164 and the ID before deciding whether to generate a missing ID. */
static inline uint32_t femu_auth_mfa_import_id(bool phone, bool valid_number, bool control, size_t length, bool production)
  _ensures(return == (phone && (!valid_number || control) ? 0 : (length > 0 ? 1 : (production ? 2 : 3))))
{
  if (phone && (!valid_number || control)) return 0U;
  if (length > 0U) return 1U;
  return production ? 2U : 3U;
}

/* The local ID array is indexed only on the nonempty, capacity-checked path. */
static inline uint32_t femu_auth_artifact_factor_list(bool present, bool array, size_t count, size_t capacity)
  _ensures(return == (!present ? 0 : (!array || count > capacity ? 1 : (count == 0 ? 0 : 2))))
  _ensures(return == 2 ==> (0 < count && count <= capacity))
{
  if (!present) return 0U;
  if (!array || count > capacity) return 1U;
  return count == 0U ? 0U : 2U;
}

/* Strip padding anywhere, uppercase ASCII letters and reserve one output byte for every retained symbol. */
static inline uint32_t femu_auth_artifact_symbol(uint8_t ch, size_t used, size_t capacity, _out uint8_t *out, _out size_t *next)
  _ensures(return == (ch == 61 ? 1 : (used >= capacity ? 0 : 2)))
  _ensures(return != 2 ==> (*out == 0 && *next == used))
  _ensures(return == 2 ==> (*next == used + 1 && *next <= capacity &&
                              *out == (97 <= ch && ch <= 122 ? ch - 32 : ch)))
{
  *out = 0U;
  *next = used;
  if (ch == 61U) return 1U;
  if (used >= capacity) return 0U;
  *out = ch >= 97U && ch <= 122U ? (uint8_t)(ch - 32U) : ch;
  *next = used + 1U;
  return 2U;
}

/* Only successfully decoded keys of at least sixteen bytes can be re-encoded from the local byte array. */
static inline bool femu_auth_artifact_key_length(bool decoded, size_t bytes, size_t capacity)
  _ensures(return == (decoded && 16 <= bytes && bytes <= capacity))
{
  return decoded && bytes >= 16U && bytes <= capacity;
}

/* Reject controls in either phone spelling even when the clear number supersedes the displayed number. */
static inline bool femu_auth_artifact_controls(bool names, bool phones, bool id_control, bool name_control,
                                              bool phone_control, bool clear_control)
  _ensures(return == (names && phones && !id_control && !name_control && !phone_control && !clear_control))
{
  return names && phones && !id_control && !name_control && !phone_control && !clear_control;
}

#endif
