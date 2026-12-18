#ifndef FEMU_AUTH_IMPORT_SCAN_H
#define FEMU_AUTH_IMPORT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The decisions of imported password hashes (femu_auth_import.c), proved with PAL. */

/* A stored `passwordHash` is an imported hash's JSON object, not this emulator's hexadecimal digest: it starts with
 * `{`. */
static inline bool femu_auth_hash_text_imported(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && s[0] == 123))
{
  if (len == 0U) return false;
  return s[0] == 123U;
}

/* A stored number is read back only as `encode` writes it: an integer from 0 to `max`. */
static inline bool femu_auth_imported_number_ok(bool is_int, int64_t value, uint64_t max)
  _ensures(return == (is_int && value >= 0 && (_specint)value <= (_specint)max))
{
  if (!is_int) return false;
  if (value < 0) return false;
  return (uint64_t)value <= max;
}

#define FEMU_AUTH_IMPORTED_STEP_NO_MATCH 0U
#define FEMU_AUTH_IMPORTED_STEP_FAILURE 2U
#define FEMU_AUTH_IMPORTED_STEP_OOM 3U
#define FEMU_AUTH_IMPORTED_STEP_DERIVE 4U

/* What a sign-in does with a stored imported hash before deriving (`ImportedHashes::verify`), from how it was read
 * (1 read, 0 not a spec a password could match, -1 the arena exhausted): an HMAC without a key fails the sign-in, as
 * production does; outside the work bounds nothing is derived, strict failing the sign-in and the emulator profile
 * answering no match. The values of `auth_imported_verdict_t` are pinned beside the caller. */
static inline uint32_t femu_auth_imported_step(int32_t read, bool hmac_without_key, bool within_bounds, bool strict)
  _ensures(read < 0 ==> return == 3)
  _ensures(read == 0 ==> return == 0)
  _ensures(read > 0 ==> return == (hmac_without_key ? 2 : (within_bounds ? 4 : (strict ? 2 : 0))))
{
  if (read < 0) return FEMU_AUTH_IMPORTED_STEP_OOM;
  if (read == 0) return FEMU_AUTH_IMPORTED_STEP_NO_MATCH;
  if (hmac_without_key) return FEMU_AUTH_IMPORTED_STEP_FAILURE;
  if (within_bounds) return FEMU_AUTH_IMPORTED_STEP_DERIVE;
  if (strict) return FEMU_AUTH_IMPORTED_STEP_FAILURE;
  return FEMU_AUTH_IMPORTED_STEP_NO_MATCH;
}

#endif
