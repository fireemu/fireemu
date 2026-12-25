#ifndef FEMU_AUTH_KEY_RULES_H
#define FEMU_AUTH_KEY_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Split one raw parameter and advance past its separator. An absent '=' leaves the value empty at the end. */
static inline void femu_auth_key_piece(size_t position, size_t equals, size_t amp, size_t length,
                                       _out size_t *key_length, _out size_t *value_start, _out size_t *value_length, _out size_t *next)
  _requires(position <= equals && equals <= amp && amp <= length)
  _ensures((_specint)*key_length == (_specint)equals - (_specint)position)
  _ensures((_specint)*value_start == (equals < amp ? (_specint)equals + 1 : (_specint)amp))
  _ensures((_specint)*value_start + (_specint)*value_length == (_specint)amp)
  _ensures((_specint)*next == (amp < length ? (_specint)amp + 1 : (_specint)length))
  _ensures(*value_start <= amp && *next <= length && (position < length ==> *next > position))
{
  size_t start = equals < amp ? equals + 1U : amp;
  *key_length = equals - position;
  *value_start = start;
  *value_length = amp - start;
  *next = amp < length ? amp + 1U : amp;
}

/* Only the emulator promotes the API-key header, and only for the two named services without competing credentials. */
static inline bool femu_auth_key_header(bool emulator, bool authorization, bool identity, bool secure, bool query_key)
  _ensures(return == (emulator && !authorization && (identity || secure) && !query_key))
{
  return emulator && !authorization && (identity || secure) && !query_key;
}

/* Ignore other parameters. Reject a duplicate key or one without an equals sign before decoding its value. */
static inline uint32_t femu_auth_key_pair(bool match, bool seen, bool equals)
  _ensures(return == (!match ? 0 : (seen || !equals ? 1 : 2)))
{
  if (!match) return 0U;
  return seen || !equals ? 1U : 2U;
}

static inline bool femu_auth_key_value(bool seen, bool decoded, size_t length)
  _ensures(return == (!seen && decoded && length > 0))
{
  return !seen && decoded && length > 0U;
}

/* No key, query value, promoted header, or conflicting/empty header. */
static inline uint32_t femu_auth_key_choice(bool found, bool header, size_t length)
  _ensures(return == (header ? (found || length == 0 ? 3 : 2) : (found ? 1 : 0)))
{
  if (!header) return found ? 1U : 0U;
  return found || length == 0U ? 3U : 2U;
}

/* Check the body limit before deciding whether any parsing is necessary. */
static inline uint32_t femu_auth_key_payload(size_t length, size_t limit)
  _ensures(return == (length > limit ? 1 : (length > 0 ? 2 : 0)))
{
  if (length > limit) return 1U;
  return length > 0U ? 2U : 0U;
}

/* Secure Token treats an untyped body as a form only when it contains '=' and does not start with a JSON container. */
static inline bool femu_auth_key_form(bool secure, bool present, uint8_t first, bool equals)
  _ensures(return == (secure && present && first != 123 && first != 91 && equals))
{
  return secure && present && first != 123U && first != 91U && equals;
}

/* An allocation failure is distinct from a malformed payload. */
static inline uint32_t femu_auth_key_json_result(bool ok, bool oom, bool failed)
  _ensures(return == (ok ? 0 : (oom || failed ? 1 : 2)))
{
  if (ok) return 0U;
  return oom || failed ? 1U : 2U;
}

/* A nonempty query tenant wins. Otherwise inspect only a bounded body, as a form or JSON object. */
static inline uint32_t femu_auth_key_tenant_start(bool query, size_t query_length, size_t length, size_t limit, bool object)
  _ensures(return == (query && query_length > 0 ? 1 : (length == 0 || length > limit ? 0 : (object ? 3 : 2))))
{
  if (query && query_length > 0U) return 1U;
  if (length == 0U || length > limit) return 0U;
  return object ? 3U : 2U;
}

/* A tenant id or refresh token is sufficient. Inspect an ID token only if both are absent. */
static inline uint32_t femu_auth_key_selector(size_t tenant, size_t refresh, size_t token)
  _ensures(return == (tenant > 0 || refresh > 0 ? 1 : (token > 0 ? 2 : 0)))
{
  if (tenant > 0U || refresh > 0U) return 1U;
  return token > 0U ? 2U : 0U;
}

/* A selector needs the nonempty payload between two dots. It does not inspect the suffix. */
static inline bool femu_auth_key_segment(size_t length, size_t first, size_t second, _out size_t *start, _out size_t *width)
  _ensures(return == (second < length && (_specint)first + 1 < (_specint)second))
  _ensures((_specint)*start == (return ? (_specint)first + 1 : 0))
  _ensures((_specint)*width == (return ? (_specint)second - (_specint)first - 1 : 0))
  _ensures(return ==> (*width > 0 && (_specint)*start + (_specint)*width == (_specint)second))
{
  *start = 0U;
  *width = 0U;
  if (second >= length || first >= second || second - first <= 1U) return false;
  *start = first + 1U;
  *width = second - first - 1U;
  return true;
}

#endif
