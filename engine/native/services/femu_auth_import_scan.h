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

/* JSON整数を範囲内の番号に変換する。OobReqTypeの下限は1、他の列挙型と保存値は0。 */
static inline bool femu_auth_imported_number_ok(bool is_int, int64_t value, uint64_t min, uint64_t max, _out uint64_t *code)
  _ensures(return == (is_int && (_specint)min <= (_specint)value && (_specint)value <= (_specint)max))
  _ensures(return ==> ((_specint)*code == (_specint)value && min <= *code && *code <= max))
  _ensures(!return ==> *code == 0)
{
  *code = 0U;
  if (!is_int || value < 0) return false;
  if ((uint64_t)value < min || (uint64_t)value > max) return false;
  *code = (uint64_t)value;
  return true;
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
