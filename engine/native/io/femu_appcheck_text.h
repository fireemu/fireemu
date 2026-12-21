#ifndef FEMU_APPCHECK_TEXT_H
#define FEMU_APPCHECK_TEXT_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* The CLI escapes controls and the format characters listed by write_diagnostic_text in fireemu 0.79.3. */
static inline bool femu_appcheck_escape_scalar(uint32_t c)
  _ensures(return == (c < 32U || (127U <= c && c <= 159U) || c == 173U ||
                      (1536U <= c && c <= 1541U) || c == 1564U || c == 1757U || c == 1807U ||
                      (2192U <= c && c <= 2193U) || c == 2274U || c == 6158U ||
                      (8203U <= c && c <= 8207U) || (8234U <= c && c <= 8238U) ||
                      (8288U <= c && c <= 8292U) || (8294U <= c && c <= 8303U) ||
                      c == 65279U || (65529U <= c && c <= 65531U) || c == 69821U || c == 69837U ||
                      (78896U <= c && c <= 78911U) || (113824U <= c && c <= 113827U) ||
                      (119155U <= c && c <= 119162U) || c == 917505U || (917536U <= c && c <= 917631U)))
{
  return c < 0x20U || (c >= 0x7fU && c <= 0x9fU) || c == 0xadU ||
         (c >= 0x600U && c <= 0x605U) || c == 0x61cU || c == 0x6ddU || c == 0x70fU ||
         (c >= 0x890U && c <= 0x891U) || c == 0x8e2U || c == 0x180eU ||
         (c >= 0x200bU && c <= 0x200fU) || (c >= 0x202aU && c <= 0x202eU) ||
         (c >= 0x2060U && c <= 0x2064U) || (c >= 0x2066U && c <= 0x206fU) ||
         c == 0xfeffU || (c >= 0xfff9U && c <= 0xfffbU) || c == 0x110bdU || c == 0x110cdU ||
         (c >= 0x13430U && c <= 0x1343fU) || (c >= 0x1bca0U && c <= 0x1bca3U) ||
         (c >= 0x1d173U && c <= 0x1d17aU) || c == 0xe0001U || (c >= 0xe0020U && c <= 0xe007fU);
}

/* Sixteen denotes a noncanonical hexadecimal digit. */
static inline uint8_t femu_appcheck_hex_value(uint8_t byte)
  _ensures(return <= 16)
  _ensures((byte >= 48 && byte <= 57) ==> return == byte - 48)
  _ensures((byte >= 97 && byte <= 102) ==> return == byte - 87)
  _ensures((byte < 48 || (byte > 57 && byte < 97) || byte > 102) ==> return == 16)
{
  if (byte >= 48U && byte <= 57U) return (uint8_t)(byte - 48U);
  if (byte >= 97U && byte <= 102U) return (uint8_t)(byte - 87U);
  return 16U;
}

static inline bool femu_appcheck_ttl_valid(int64_t seconds)
  _ensures(return == (seconds >= 1800 && seconds <= 604800))
{
  return seconds >= 1800 && seconds <= 604800;
}

/* Match the registry's order even when several bindings would fail. */
static inline uint32_t femu_appcheck_binding_problem(bool duplicate, bool number_conflict, bool project_conflict, bool reused)
  _ensures(return == (duplicate ? 1 : (number_conflict ? 2 : (project_conflict ? 3 : (reused ? 4 : 0)))))
{
  if (duplicate) return 1U;
  if (number_conflict) return 2U;
  if (project_conflict) return 3U;
  return reused ? 4U : 0U;
}

/* The first ':' at or after `from` in `s[0..len)`, or `len` when there is none. */
static inline size_t femu_appcheck_colon_at(_array const uint8_t *s, size_t len, size_t from)
  _requires(from <= len && len <= s._length)
  _ensures(from <= return && return <= len)
  _ensures(return < len ==> s[return] == 58)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> s[j] != 58))
{
  size_t i = from;
  while (i < len)
    _invariant(from <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> s[j] != 58))
    _decreases(len - i)
  {
    if (s[i] == 58U) return i;
    i++;
  }
  return i;
}

/* Whether `s[from..to)` holds only ASCII digits. */
static inline bool femu_appcheck_digits(_array const uint8_t *s, size_t from, size_t to)
  _requires(from <= to && to <= s._length)
  _ensures(return == !_exists(size_t j, from <= j && j < to && (s[j] < 48 || s[j] > 57)))
{
  size_t i = from;
  while (i < to)
    _invariant(from <= i && i <= to && to <= s._length)
    _invariant(!_exists(size_t j, from <= j && j < i && (s[j] < 48 || s[j] > 57)))
    _decreases(to - i)
  {
    if (s[i] < 48U || s[i] > 57U) return false;
    i++;
  }
  return true;
}

#ifndef C2PULSE
#include "femu_appcheck.h"

_Static_assert(FEMU_APPCHECK_MIN_TOKEN_TTL_SECONDS == 1800 && FEMU_APPCHECK_MAX_TOKEN_TTL_SECONDS == 604800,
               "The TTL range must match the configuration and runtime checks");

static inline bool femu_appcheck_project_number_ok(femu_slice_t s) {
  if (s.len == 0U || s.len > FEMU_APPCHECK_MAX_PROJECT_NUMBER_BYTES || s.ptr[0] == '0') return false;
  return femu_appcheck_digits(s.ptr, 0U, s.len);
}

/* The project number of a standard `1:{number}:{platform}:{id}` app ID. */
static inline bool femu_appcheck_embedded_project_number(femu_slice_t app_id, femu_slice_t *out_number) {
  /* Exactly three colons, the first at index 1 after the version '1'; digits up to the second. */
  const uint8_t *p = app_id.ptr;
  size_t len = app_id.len;
  if (len < 2U || p[0] != '1' || p[1] != ':') return false;
  size_t second = femu_appcheck_colon_at(p, len, 2U);
  if (second == len || second == 2U || !femu_appcheck_digits(p, 2U, second)) return false;
  size_t third = femu_appcheck_colon_at(p, len, second + 1U);
  if (third == len || femu_appcheck_colon_at(p, len, third + 1U) != len) return false;
  *out_number = femu_slice_from_bytes(p + 2U, second - 2U);
  return true;
}

#endif

#endif
