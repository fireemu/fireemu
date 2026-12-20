#ifndef FEMU_CLI_SCHEMA_VIEW_H
#define FEMU_CLI_SCHEMA_VIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_SOURCE_DEFAULT 0U
#define CLI_SOURCE_EXPLICIT 1U
#define CLI_SOURCE_UNSET 2U
#define CLI_SOURCE_PROFILE 3U
#define CLI_SOURCE_SCHEMA 4U
#define CLI_SOURCE_EXACT 5U

/* An explicit null still carries the name of the source file. */
static inline uint32_t cli_priority_source(bool written, bool null_value, bool derived, bool schema)
  _ensures(return == (written ? 1 : derived ? 3 : schema ? 4 : null_value ? 2 : 0))
  _ensures((return == 1) == written)
  _ensures(return <= 4)
{
  if (written) return CLI_SOURCE_EXPLICIT;
  if (derived) return CLI_SOURCE_PROFILE;
  if (schema) return CLI_SOURCE_SCHEMA;
  return null_value ? CLI_SOURCE_UNSET : CLI_SOURCE_DEFAULT;
}

#define CLI_TEXT_VALUE 0U
#define CLI_TEXT_UNSET 1U
#define CLI_TEXT_IGNORED_NULL 2U

/* Unset values terminate the line, but an explicitly ignored null still displays its source. */
static inline uint32_t cli_text_value(bool unset, bool ignored, bool null_value)
  _ensures(return == (unset ? 1 : ignored && null_value ? 2 : 0))
{
  if (unset) return CLI_TEXT_UNSET;
  return ignored && null_value ? CLI_TEXT_IGNORED_NULL : CLI_TEXT_VALUE;
}

#define CLI_DEFAULT_ORDINARY 0U
#define CLI_DEFAULT_RETRY 1U
#define CLI_DEFAULT_BACKOFF 2U
#define CLI_DEFAULT_BLOCKING 3U

static inline uint32_t cli_function_default(bool retry, bool backoff, bool blocking)
  _ensures(return == (retry ? 1 : backoff ? 2 : blocking ? 3 : 0))
  _ensures(return <= 3)
{
  if (retry) return CLI_DEFAULT_RETRY;
  if (backoff) return CLI_DEFAULT_BACKOFF;
  return blocking ? CLI_DEFAULT_BLOCKING : CLI_DEFAULT_ORDINARY;
}

#define CLI_FALLBACK_BASE 0U
#define CLI_FALLBACK_STRICT 1U
#define CLI_FALLBACK_EXACT 2U

/* An exact value takes priority over a strict profile fallback. */
static inline uint32_t cli_field_fallback(bool exact, bool strict, bool strict_available)
  _ensures(return == (exact ? 2 : strict && strict_available ? 1 : 0))
  _ensures((return == 1) == (!exact && strict && strict_available))
{
  if (exact) return CLI_FALLBACK_EXACT;
  return strict && strict_available ? CLI_FALLBACK_STRICT : CLI_FALLBACK_BASE;
}

/* The source labels follow the shared priority-row table. An implicit TOTP default has a value even if the base schema says null. */
static inline uint32_t cli_schema_source(bool exact, bool written, bool derived, bool schema, bool tenant,
                                         bool configured_totp, bool totp_field, bool null_default)
  _ensures(return == (exact ? 5 : written ? 1 : derived ? 3 : schema ? 4 :
                      tenant || (configured_totp && totp_field) ? 0 : null_default ? 2 : 0))
  _ensures(return <= 5)
{
  if (exact) return CLI_SOURCE_EXACT;
  if (written) return CLI_SOURCE_EXPLICIT;
  if (derived) return CLI_SOURCE_PROFILE;
  if (schema) return CLI_SOURCE_SCHEMA;
  if (tenant || (configured_totp && totp_field)) return CLI_SOURCE_DEFAULT;
  return null_default ? CLI_SOURCE_UNSET : CLI_SOURCE_DEFAULT;
}

/* The same TOTP setting classification controls its source label and the value written for a missing field. */
#define CLI_TOTP_OTHER 0U
#define CLI_TOTP_PERIOD 1U
#define CLI_TOTP_DIGITS 2U
#define CLI_TOTP_WINDOW 3U
#define CLI_TOTP_TTL 4U

static inline uint32_t cli_totp_field(bool period, bool digits, bool window, bool ttl)
  _ensures(return == (period ? 1 : digits ? 2 : window ? 3 : ttl ? 4 : 0))
  _ensures(return <= 4)
{
  if (period) return CLI_TOTP_PERIOD;
  if (digits) return CLI_TOTP_DIGITS;
  if (window) return CLI_TOTP_WINDOW;
  return ttl ? CLI_TOTP_TTL : CLI_TOTP_OTHER;
}

#define CLI_ROW_UNKNOWN 0U
#define CLI_ROW_EXPLICIT 1U
#define CLI_ROW_DEFAULT 2U
#define CLI_ROW_IGNORED 3U

static inline uint32_t cli_row_source(bool explicit_prefix, bool from_rc, bool standard, bool unset, bool schema, bool ignored)
  _ensures(return == (explicit_prefix || from_rc ? 1 : standard || unset || schema ? 2 : ignored ? 3 : 0))
  _ensures((return == 1) == (explicit_prefix || from_rc))
{
  if (explicit_prefix || from_rc) return CLI_ROW_EXPLICIT;
  if (standard || unset || schema) return CLI_ROW_DEFAULT;
  return ignored ? CLI_ROW_IGNORED : CLI_ROW_UNKNOWN;
}

/* Slots hold one-based indices, with zero reserved for missing rows. A rejected duplicate leaves every slot unchanged. */
static inline bool cli_ordered_slot(_array uint32_t *slots, size_t count, size_t position, size_t row)
  _requires(count <= slots._length && (_specint)count <= 4294967295)
  _ensures(slots._length == _old(slots._length))
  _ensures(return == (position < count && row < count && _old(slots[position]) == 0))
  _ensures(return ==> slots[position] == row + 1 && 1 <= slots[position] && slots[position] <= count)
  _ensures(_forall(size_t k, (k < slots._length && (!return || k != position)) ==> slots[k] == _old(slots[k])))
{
  if (position >= count || row >= count || slots[position] != 0U) return false;
  slots[position] = (uint32_t)row + 1U;
  return true;
}

#define CLI_RENDER_OK 0U
#define CLI_RENDER_GENERIC 1U
#define CLI_RENDER_DETAIL 2U

static inline uint32_t cli_render_outcome(bool ok, bool has_detail, bool has_path, _out bool *separator)
  _ensures(return == (ok ? 0 : has_detail ? 2 : 1))
  _ensures(*separator == (!ok && has_path))
{
  *separator = !ok && has_path;
  if (ok) return CLI_RENDER_OK;
  return has_detail ? CLI_RENDER_DETAIL : CLI_RENDER_GENERIC;
}

#endif
