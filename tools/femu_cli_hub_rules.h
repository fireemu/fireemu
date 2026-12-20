#ifndef FEMU_CLI_HUB_RULES_H
#define FEMU_CLI_HUB_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Discovery requires a trusted owner outside the working directory and for every candidate file. */
enum { FEMU_HUB_TRUSTED, FEMU_HUB_FOREIGN, FEMU_HUB_PUBLIC };
static inline uint32_t femu_hub_config_trust(bool working, bool own, bool root, bool public_write)
  _ensures(return == (!working && !own && !root ? 1 : public_write ? 2 : 0))
{
  if (!working && !own && !root) return FEMU_HUB_FOREIGN;
  return public_write ? FEMU_HUB_PUBLIC : FEMU_HUB_TRUSTED;
}

enum { FEMU_HUB_FIREBASE, FEMU_HUB_TOML, FEMU_HUB_JSON, FEMU_HUB_CONFLICT };
static inline uint32_t femu_hub_config_choice(bool toml, bool json)
  _ensures(return == (toml ? (json ? 3 : 1) : (json ? 2 : 0)))
{
  if (toml) return json ? FEMU_HUB_CONFLICT : FEMU_HUB_TOML;
  return json ? FEMU_HUB_JSON : FEMU_HUB_FIREBASE;
}

/* Inspection precedes the read. A second size check after the read detects a growing locator. */
enum { FEMU_HUB_READ, FEMU_HUB_NOT_FILE, FEMU_HUB_OWNER, FEMU_HUB_PERMISSIONS, FEMU_HUB_OVERSIZE };
static inline uint32_t femu_hub_locator_policy(bool regular, bool owner, bool writable, int64_t bytes)
  _ensures(return == (!regular ? 1 : !owner ? 2 : writable ? 3 : bytes > 65536 ? 4 : 0))
{
  if (!regular) return FEMU_HUB_NOT_FILE;
  if (!owner) return FEMU_HUB_OWNER;
  if (writable) return FEMU_HUB_PERMISSIONS;
  return bytes > 65536 ? FEMU_HUB_OVERSIZE : FEMU_HUB_READ;
}

enum { FEMU_HUB_DEFAULT, FEMU_HUB_FLAG, FEMU_HUB_ALIAS, FEMU_HUB_DAEMON, FEMU_HUB_RC };
static inline uint32_t femu_hub_project_source(bool requested, bool matches, bool builtin, bool config)
  _ensures(return == (requested ? (matches ? 1 : 2) : builtin ? 0 : config ? 3 : 4))
{
  if (requested) return matches ? FEMU_HUB_FLAG : FEMU_HUB_ALIAS;
  if (builtin) return FEMU_HUB_DEFAULT;
  return config ? FEMU_HUB_DAEMON : FEMU_HUB_RC;
}

/* A control path or token must be nonempty and contain no ASCII whitespace, controls or DEL. */
static inline bool femu_hub_safe_text(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 0 && _forall(size_t j, j < n ==> s[j] > 32 && s[j] != 127)))
{
  if (n == 0U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && n > 0)
    _invariant(_forall(size_t j, j < i ==> s[j] > 32 && s[j] != 127))
    _decreases(n - i)
  {
    if (s[i] <= 32U || s[i] == 127U) return false;
    i++;
  }
  return true;
}

/* A zero timeout denotes expiration. Cap a single poll, while preserving the request deadline. */
static inline uint32_t femu_hub_poll_delay(uint64_t now, uint64_t deadline)
  _ensures(return == (now >= deadline ? 0 : deadline - now > 60000 ? 60000 : deadline - now))
{
  if (now >= deadline) return 0U;
  uint64_t remaining = deadline - now;
  return remaining > 60000U ? 60000U : (uint32_t)remaining;
}

static inline bool femu_hub_host_fits(bool delimiter, bool ipv6, bool followed_by_colon, size_t length, size_t capacity)
  _ensures(return == (delimiter && (!ipv6 || followed_by_colon) && length < capacity))
{
  if (!delimiter || (ipv6 && !followed_by_colon)) return false;
  return length < capacity;
}

#define FEMU_HUB_HEX_BYTE(c) ((c) != 59 && (c) != 13 && (c) != 32)
/* Preserve the existing 31-byte cap and pass just the prefix before a chunk extension to strtoul. */
static inline size_t femu_hub_chunk_token(_array const uint8_t *start, size_t n)
  _requires(n <= start._length)
  _ensures(return <= n && return <= 31)
  _ensures(_forall(size_t j, j < return ==> FEMU_HUB_HEX_BYTE(start[j])))
  _ensures(return == 31 || return == n || !FEMU_HUB_HEX_BYTE(start[return]))
{
  size_t i = 0U;
  while (i < n && i < 31U)
    _invariant(i <= n && i <= 31 && n <= start._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_HUB_HEX_BYTE(start[j])))
    _decreases(n - i)
  {
    if (!FEMU_HUB_HEX_BYTE(start[i])) return i;
    i++;
  }
  return i;
}

/* A chunk may be followed by CRLF, bare LF or no separator. */
static inline size_t femu_hub_chunk_next(_array const uint8_t *text, size_t n, size_t pos)
  _requires(pos <= n && n <= text._length)
  _ensures(pos <= return && return <= n)
  _ensures(return == (n - pos >= 2 && text[pos] == 13 && text[pos + 1] == 10 ? pos + 2 : pos < n && text[pos] == 10 ? pos + 1 : pos))
{
  if (n - pos >= 2U && text[pos] == 13U && text[pos + 1U] == 10U) return pos + 2U;
  if (pos < n && text[pos] == 10U) return pos + 1U;
  return pos;
}

enum { FEMU_HUB_LENGTH_OK, FEMU_HUB_LENGTH_SYNTAX, FEMU_HUB_LENGTH_OVERFLOW };
static inline uint32_t femu_hub_length_step(uint64_t prefix, uint8_t c, uint64_t limit, _out uint64_t *next)
  _ensures(return == (c < 48 || c > 57 ? 1 : 10 * (_specint)prefix + (_specint)c - 48 > (_specint)limit ? 2 : 0))
  _ensures(return == 0 ==> (_specint)*next == 10 * (_specint)prefix + (_specint)c - 48 && *next <= limit)
  _ensures(return != 0 ==> *next == 0)
{
  *next = 0U;
  if (c < 48U || c > 57U) return FEMU_HUB_LENGTH_SYNTAX;
  uint64_t digit = (uint64_t)c - 48U;
  if (digit > limit || prefix > (limit - digit) / 10U) return FEMU_HUB_LENGTH_OVERFLOW;
  *next = prefix * 10U + digit;
  return FEMU_HUB_LENGTH_OK;
}

enum { FEMU_HUB_COPY, FEMU_HUB_DECHUNK, FEMU_HUB_MISMATCH, FEMU_HUB_TOO_LARGE };
static inline uint32_t femu_hub_body_action(bool chunked, bool declared, size_t received, size_t expected, bool fits)
  _ensures(return == (chunked ? 1 : declared && received != expected ? 2 : fits ? 0 : 3))
{
  if (chunked) return FEMU_HUB_DECHUNK;
  if (declared && received != expected) return FEMU_HUB_MISMATCH;
  return fits ? FEMU_HUB_COPY : FEMU_HUB_TOO_LARGE;
}

/* Space for the final NUL is unavailable for incoming bytes. */
static inline size_t femu_hub_read_room(size_t cap, size_t used)
  _ensures(return == (used < cap ? cap - used - 1 : 0))
  _ensures(return > 0 ==> (_specint)used + (_specint)return + 1 == (_specint)cap)
{
  if (used >= cap) return 0U;
  return cap - used - 1U;
}

enum { FEMU_HUB_PLAIN, FEMU_HUB_SHELL, FEMU_HUB_PRETTY };
static inline uint32_t femu_hub_environment_format(bool json, bool shell)
  _ensures(return == (json ? 2 : shell ? 1 : 0))
{
  if (json) return FEMU_HUB_PRETTY;
  return shell ? FEMU_HUB_SHELL : FEMU_HUB_PLAIN;
}

enum { FEMU_HUB_OUTPUT_OK, FEMU_HUB_BUFFER_FAILED, FEMU_HUB_WRITE_FAILED };
static inline uint32_t femu_hub_output_status(bool buffered, size_t length, size_t written, bool flushed)
  _ensures(return == (!buffered ? 1 : (length != 0 && written != length) || !flushed ? 2 : 0))
{
  if (!buffered) return FEMU_HUB_BUFFER_FAILED;
  if (length && written != length) return FEMU_HUB_WRITE_FAILED;
  return flushed ? FEMU_HUB_OUTPUT_OK : FEMU_HUB_WRITE_FAILED;
}

/* Only a leading P or -P bypasses the signed decimal parser. */
static inline bool femu_hub_iso_duration(_array const uint8_t *text, size_t n)
  _requires(n <= text._length)
  _ensures(return == ((n > 0 && text[0] == 80) || (n > 1 && text[0] == 45 && text[1] == 80)))
{
  if (n == 0U) return false;
  if (text[0] == 80U) return true;
  return n > 1U && text[0] == 45U && text[1] == 80U;
}

/* Zero marks invalid input. Bare numbers and seconds share the factor for milliseconds. */
static inline uint32_t femu_hub_duration_factor(bool parsed, bool bare, bool millis, bool seconds, bool minutes, bool hours)
  _ensures(return == (!parsed ? 0 : minutes ? 60 : hours ? 3600 : bare || millis || seconds ? 1 : 0))
{
  if (!parsed) return 0U;
  if (minutes) return 60U;
  if (hours) return 3600U;
  return bare || millis || seconds ? 1U : 0U;
}

static inline int64_t femu_hub_duration_amount(int64_t amount, uint32_t factor)
  _requires(factor == 1 || factor == 60 || factor == 3600)
  _ensures((_specint)return == ((_specint)amount * (_specint)factor > 9223372036854775807 ? 9223372036854775807 :
                                 (_specint)amount * (_specint)factor < -9223372036854775808 ? -9223372036854775808 :
                                 (_specint)amount * (_specint)factor))
{
  if (factor == 1U) return amount;
  if (factor == 60U) {
    if (amount > INT64_MAX / 60) return INT64_MAX;
    if (amount < INT64_MIN / 60) return INT64_MIN;
    return amount * 60;
  }
  if (amount > INT64_MAX / 3600) return INT64_MAX;
  if (amount < INT64_MIN / 3600) return INT64_MIN;
  return amount * 3600;
}

enum { FEMU_HUB_GET, FEMU_HUB_EMPTY, FEMU_HUB_ADVANCE, FEMU_HUB_SET, FEMU_HUB_NEED_DURATION, FEMU_HUB_NEED_INSTANT, FEMU_HUB_UNKNOWN };
static inline uint32_t femu_hub_clock_action(bool get, bool empty, bool advance, bool set, bool has_value)
  _ensures(return == (get ? 0 : empty ? 1 : advance ? (has_value ? 2 : 4) : set ? (has_value ? 3 : 5) : 6))
{
  if (get) return FEMU_HUB_GET;
  if (empty) return FEMU_HUB_EMPTY;
  if (advance) return has_value ? FEMU_HUB_ADVANCE : FEMU_HUB_NEED_DURATION;
  if (set) return has_value ? FEMU_HUB_SET : FEMU_HUB_NEED_INSTANT;
  return FEMU_HUB_UNKNOWN;
}

enum { FEMU_HUB_INSPECT, FEMU_HUB_DENIED, FEMU_HUB_NON_DIR, FEMU_HUB_LINK, FEMU_HUB_ABSENT, FEMU_HUB_OPEN_ERROR };
static inline uint32_t femu_hub_destination(bool open, bool denied, bool non_dir, bool link, bool missing)
  _ensures(return == (open ? 0 : denied ? 1 : non_dir ? 2 : link ? 3 : missing ? 4 : 5))
{
  if (open) return FEMU_HUB_INSPECT;
  if (denied) return FEMU_HUB_DENIED;
  if (non_dir) return FEMU_HUB_NON_DIR;
  if (link) return FEMU_HUB_LINK;
  return missing ? FEMU_HUB_ABSENT : FEMU_HUB_OPEN_ERROR;
}

enum { FEMU_HUB_KEEP_ARG, FEMU_HUB_BAD_ARG, FEMU_HUB_EXTRA_DIR, FEMU_HUB_IGNORE_ARG };
static inline uint32_t femu_hub_argument(bool environment, bool exporting, bool option, uint32_t count)
  _ensures(return == (environment || (exporting && option) ? 1 : exporting && count != 0 ? 2 : count < 3 ? 0 : 3))
{
  if (environment || (exporting && option)) return FEMU_HUB_BAD_ARG;
  if (exporting && count) return FEMU_HUB_EXTRA_DIR;
  return count < 3U ? FEMU_HUB_KEEP_ARG : FEMU_HUB_IGNORE_ARG;
}

/* Reject invalid methods before inspecting the path, and distinguish a missing slash from an unsafe byte. */
enum { FEMU_HUB_CONTROL, FEMU_HUB_BAD_METHOD, FEMU_HUB_NO_PATH, FEMU_HUB_NO_SLASH, FEMU_HUB_UNSAFE };
static inline uint32_t femu_hub_control_request(bool supported, bool path, bool slash, bool safe)
  _ensures(return == (!supported ? 1 : !path ? 2 : !slash ? 3 : !safe ? 4 : 0))
{
  if (!supported) return FEMU_HUB_BAD_METHOD;
  if (!path) return FEMU_HUB_NO_PATH;
  if (!slash) return FEMU_HUB_NO_SLASH;
  return safe ? FEMU_HUB_CONTROL : FEMU_HUB_UNSAFE;
}

/* The export protocol accepts status 200 alone. Other control operations accept the entire 2xx range. */
static inline bool femu_hub_status_ok(bool exporting, int64_t status)
  _ensures(return == (exporting ? status == 200 : status >= 200 && status < 300))
{
  if (exporting) return status == 200;
  return status >= 200 && status < 300;
}

/* A failed resolution keeps its diagnostic. Only a successful lookup can report a missing environment. */
enum { FEMU_HUB_ENV_READ, FEMU_HUB_ENV_SKIP, FEMU_HUB_ENV_MISSING };
static inline uint32_t femu_hub_environment_action(bool resolved, bool object)
  _ensures(return == (!resolved ? 1 : object ? 0 : 2))
{
  if (!resolved) return FEMU_HUB_ENV_SKIP;
  return object ? FEMU_HUB_ENV_READ : FEMU_HUB_ENV_MISSING;
}

/* A nonempty chunk must fit both the source and the remaining space in the decoded response. */
static inline bool femu_hub_chunk_end(size_t start, size_t length, size_t chunk, bool fits, _out size_t *next)
  _ensures(return == (fits && chunk > 0 && (_specint)start + (_specint)chunk <= (_specint)length))
  _ensures(return ==> (_specint)*next == (_specint)start + (_specint)chunk && *next > start && *next <= length)
  _ensures(!return ==> *next == start)
{
  *next = start;
  if (!fits || !chunk || start > length || chunk > length - start) return false;
  *next = start + chunk;
  return true;
}

#endif
