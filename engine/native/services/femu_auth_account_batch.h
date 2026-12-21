#ifndef FEMU_AUTH_ACCOUNT_BATCH_H
#define FEMU_AUTH_ACCOUNT_BATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The local ID length limit produces a backend error before the control-character check. */
static inline uint32_t femu_auth_uid_error(uint64_t units, uint64_t limit, bool control)
  _ensures(return == (units > limit ? 1 : (control ? 2 : 0)))
{
  if (units > limit) return 1U;
  return control ? 2U : 0U;
}

/* Administrator creation checks the display name first, then the photo URL and finally their byte lengths. */
static inline uint32_t femu_auth_profile_error(bool name_control, bool photo_control, size_t name, size_t photo, size_t limit)
  _ensures(return == (name_control ? 1 : (photo_control ? 2 : (name > limit || photo > limit ? 3 : 0))))
{
  if (name_control) return 1U;
  if (photo_control) return 2U;
  return name > limit || photo > limit ? 3U : 0U;
}

/* A wipe may skip absent configuration keys, but it must abort on a failed copy or insertion. */
static inline uint32_t femu_auth_config_action(bool present, bool copied, bool inserted)
  _ensures(return == (!present ? 1 : (copied && inserted ? 2 : 0)))
{
  if (!present) return 1U;
  return copied && inserted ? 2U : 0U;
}

/* Reservation for an error message repeated in the detail, the title and the field violation. */
static inline size_t femu_auth_message_capacity(size_t message, size_t fixed, size_t limit)
  _ensures((_specint)return == ((_specint)message * 4 + (_specint)fixed <= (_specint)limit ?
                                 (_specint)message * 4 + (_specint)fixed : 0))
{
  if (fixed > limit || message > (limit - fixed) / 4U) return 0U;
  return message * 4U + fixed;
}

/* Timestamp members may be missing, a signed integer, or a decimal string. */
static inline uint32_t femu_auth_batch_date(bool absent, bool integer, bool string)
  _ensures(return == (absent ? 0 : (integer ? 1 : (string ? 2 : 3))))
{
  if (absent) return 0U;
  if (integer) return 1U;
  return string ? 2U : 3U;
}

/* Sorting equal keys by input position preserves which duplicate is reported first. */
static inline int32_t femu_auth_batch_order(int32_t comparison, size_t left, size_t right)
  _ensures(return == (comparison != 0 ? comparison : (left < right ? -1 : (left > right ? 1 : 0))))
{
  if (comparison != 0) return comparison;
  return left < right ? -1 : (left > right ? 1 : 0);
}

/* Skip missing email addresses. Only strict import compares their normalized store keys. */
static inline uint32_t femu_auth_batch_email(size_t length, bool strict)
  _ensures(return == (length == 0 ? 0 : (strict ? 2 : 1)))
{
  if (length == 0U) return 0U;
  return strict ? 2U : 1U;
}

/* The byte-field decoder rejects malformed base64 text except for the emulator's fake-hash marker. */
static inline bool femu_auth_batch_byte_check(bool present, bool text, bool marker, bool valid)
  _ensures(return == (present && text && !marker && !valid))
{
  return present && text && !marker && !valid;
}

/* Split at the original join point, including when the provider or raw ID contains a colon. */
static inline bool femu_auth_batch_split(size_t length, size_t separator, _out size_t *start, _out size_t *count)
  _ensures(return == (separator < length))
  _ensures(return ==> *start == separator + 1 && *start <= length && *count == length - *start)
  _ensures(!return ==> *start == 0 && *count == 0)
{
  *start = 0U;
  *count = 0U;
  if (separator >= length) return false;
  *start = separator + 1U;
  *count = length - separator - 1U;
  return true;
}

/* A provider contributes to duplicate detection only when both string fields are present, even if empty. */
static inline bool femu_auth_batch_identity(bool provider_type, bool provider, bool raw_type, bool raw)
  _ensures(return == (provider_type && provider && raw_type && raw))
{
  return provider_type && provider && raw_type && raw;
}

#endif
