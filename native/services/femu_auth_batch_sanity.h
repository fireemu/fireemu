#ifndef FEMU_AUTH_BATCH_SANITY_H
#define FEMU_AUTH_BATCH_SANITY_H

#include "femu_slice.h"

#define FEMU_BATCH_EMAIL 0U
#define FEMU_BATCH_PROVIDER 1U
#define FEMU_BATCH_UID 2U

/* Request-wide checks run in this order, before the row decoder examines any timestamps. */
static inline bool femu_auth_batch_check_key(uint32_t kind, bool strict, bool sanity, bool duplicates, bool overwrite)
  _requires(kind <= 2)
  _ensures(kind == 0 ==> return == (sanity && (strict || !duplicates)))
  _ensures(kind == 1 ==> return == (sanity && !strict))
  _ensures(kind == 2 ==> return == (!overwrite && !strict))
{
  if (kind == FEMU_BATCH_EMAIL) return sanity && (strict || !duplicates);
  if (kind == FEMU_BATCH_PROVIDER) return sanity && !strict;
  return !overwrite && !strict;
}

/* Sorting by key and then position groups matching entries. Select the earliest repeat in input order. */
static inline bool femu_auth_batch_earlier_repeat(bool equal, size_t position, size_t earliest)
  _ensures(return == (equal && position < earliest))
{
  return equal && position < earliest;
}

/* Reserve one byte between the provider and raw ID. */
static inline bool femu_auth_batch_provider_fits(size_t provider, size_t raw, size_t limit)
  _ensures(return == (raw < limit && provider < limit - raw))
{
  return provider < limit && raw <= limit - provider - 1U;
}

#define FEMU_BATCH_EMAIL_CONFLICT 0U
#define FEMU_BATCH_EMAIL_SHARE 1U
#define FEMU_BATCH_EMAIL_SANITY 2U

/* Only an address already spelled in canonical form can collide with the emulator's active owner. */
static inline uint32_t femu_auth_batch_email_mode(bool strict, bool canonical, bool sanity, bool duplicates)
  _ensures((return == 1) == (strict || !canonical))
  _ensures((return == 2) == (!strict && canonical && sanity && !duplicates))
  _ensures((return == 0) == (!strict && canonical && (!sanity || duplicates)))
{
  if (strict || !canonical) return FEMU_BATCH_EMAIL_SHARE;
  return sanity && !duplicates ? FEMU_BATCH_EMAIL_SANITY : FEMU_BATCH_EMAIL_CONFLICT;
}

#define FEMU_OWNER_PRESENT 0U
#define FEMU_OWNER_FIRST 1U
#define FEMU_OWNER_OTHER 2U

/* A shared phone number or provider key resolves to the lexicographically smallest local ID. */
static inline uint32_t femu_auth_owner_change(int32_t order)
  _ensures((return == 0) == (order == 0))
  _ensures((return == 1) == (order < 0))
  _ensures((return == 2) == (order > 0))
{
  uint32_t change = FEMU_OWNER_PRESENT;
  if (order < 0) change = FEMU_OWNER_FIRST;
  if (order > 0) change = FEMU_OWNER_OTHER;
  return change;
}

/* Derived providers skip validation of the remaining fields. A missing pair outranks a malformed email. */
static inline uint32_t femu_auth_batch_provider_issue(bool derived, bool raw_text, bool pair, bool email_text)
  _ensures((return == 0) == (!derived && raw_text && pair && email_text))
  _ensures((return == 1) == derived)
  _ensures((return == 2) == (!derived && !raw_text))
  _ensures((return == 3) == (!derived && raw_text && !pair))
  _ensures((return == 4) == (!derived && raw_text && pair && !email_text))
{
  if (derived) return 1U;
  if (!raw_text) return 2U;
  if (!pair) return 3U;
  return email_text ? 0U : 4U;
}

/* Include the entire address, framing and trailing NUL. Zero indicates an unrepresentable size. */
static inline size_t femu_auth_batch_error_size(size_t address, size_t framing, size_t limit)
  _requires(framing > 0 && framing <= limit)
  _ensures(return == 0 || return == address + framing)
  _ensures((return == 0) == (address > limit - framing))
{
  if (address > limit - framing) return 0U;
  return address + framing;
}

/* Import validates the local ID first. Control characters in profile text share its error code. */
static inline uint32_t femu_auth_batch_profile_issue(bool invalid_uid, bool invalid_email, bool invalid_text)
  _ensures((return == 0) == (!invalid_uid && !invalid_email && !invalid_text))
  _ensures((return == 1) == (invalid_uid || (!invalid_email && invalid_text)))
  _ensures((return == 2) == (!invalid_uid && invalid_email))
{
  if (invalid_uid) return 1U;
  if (invalid_email) return 2U;
  return invalid_text ? 1U : 0U;
}

/* Imported byte fields use their literal UTF-8 only for undecodable text in the emulator profile. */
static inline uint32_t femu_auth_batch_byte_mode(bool strict, bool encoded)
  _ensures((return == 0) == encoded)
  _ensures((return == 1) == (!strict && !encoded))
  _ensures((return == 2) == (strict && !encoded))
{
  if (encoded) return 0U;
  return strict ? 2U : 1U;
}

/* Only the emulator profile can retain an unsupported textual algorithm as unspecified. */
static inline bool femu_auth_batch_ignore_option_error(bool strict, bool text)
  _ensures(return == (!strict && text))
{
  return !strict && text;
}

#endif
