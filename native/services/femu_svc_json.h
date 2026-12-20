#ifndef FEMU_SVC_JSON_H
#define FEMU_SVC_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only a whole-second UTC timestamp with a nonzero year gets the leap-second retry. The parser checks its date. */
static inline bool femu_svc_leap_retry(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 20 && s[10] == 84 && s[16] == 58 && s[17] == 54 && s[18] == 48 && s[19] == 90 &&
           !(s[0] == 48 && s[1] == 48 && s[2] == 48 && s[3] == 48 && s[4] == 45)))
{
  return len == 20U && s[10] == 84U && s[16] == 58U && s[17] == 54U && s[18] == 48U && s[19] == 90U &&
         !(s[0] == 48U && s[1] == 48U && s[2] == 48U && s[3] == 48U && s[4] == 45U);
}

static inline bool femu_svc_leap_carry(int64_t last, _out int64_t *next)
  _ensures(return == (last < 253402300799))
  _ensures((_specint)*next == (return ? (_specint)last + 1 : (_specint)last))
  _ensures(return ==> *next <= 253402300799)
{
  *next = last;
  if (last >= 253402300799LL) return false;
  *next = last + 1;
  return true;
}

/* 0 is not numeric, 1 and 2 select the integer and double union members, 3 requests a textual parse. */
static inline uint32_t femu_svc_json_number(uint32_t kind, bool string_allowed)
  _ensures(return == (kind == 2 ? 1 : kind == 3 ? 2 : kind == 4 && string_allowed ? 3 : 0))
{
  if (kind == 2U) return 1U;
  if (kind == 3U) return 2U;
  return kind == 4U && string_allowed ? 3U : 0U;
}

/* An absent coordinate defaults to zero. Incorrect types take precedence over invalid floating point values. */
static inline uint32_t femu_svc_coordinate(uint32_t number, bool finite, bool below, bool above)
  _ensures(return == (number != 1 && number != 2 ? 1 : !finite || below || above ? 2 : 0))
{
  if (number != 1U && number != 2U) return 1U;
  return !finite || below || above ? 2U : 0U;
}

/* A missing prefix component outranks an empty or unpaired descendant. */
static inline uint32_t femu_svc_reference_step(size_t index, bool empty, bool literal_matches)
  _ensures(return == (index >= 5 ? (empty ? 2 : 0) : index == 1 || index == 3 ? (empty ? 1 : 0) :
                      literal_matches ? 0 : 1))
{
  if (index >= 5U) return empty ? 2U : 0U;
  if (index == 1U || index == 3U) return empty ? 1U : 0U;
  return literal_matches ? 0U : 1U;
}

static inline uint32_t femu_svc_reference_result(size_t segments, bool missing, bool empty)
  _ensures(return == (missing || segments < 7 ? 1 : empty || segments % 2 == 0 ? 2 : 0))
{
  if (missing || segments < 7U) return 1U;
  return empty || segments % 2U == 0U ? 2U : 0U;
}

static inline bool fs_json_null_payload(uint32_t kind, int64_t integer, bool null_name)
  _ensures(return == (kind == 0 || (kind == 2 && integer == 0) || (kind == 4 && null_name)))
{
  if (kind == 2U) return integer == 0;
  if (kind == 4U) return null_name;
  return kind == 0U;
}

/* Container payloads accept omitted and null lists. A wrong member type is distinct from an empty list. */
static inline uint32_t femu_svc_json_items(bool map, bool present, uint32_t kind)
  _ensures(return == (!present || kind == 0 ? 0 : kind == (map ? 6 : 5) ? 1 : 2))
{
  if (!present || kind == 0U) return 0U;
  return kind == (map ? 6U : 5U) ? 1U : 2U;
}

/* Vectors consume no depth. A named property is needed to report the REST depth limit here. */
static inline bool femu_svc_json_too_deep(bool vector, bool property, uint32_t depth)
  _ensures(return == (!vector && property && depth >= 20))
{
  return !vector && property && depth >= 20U;
}

/* The outer walk keeps the first stored-value violation, but any JSON conversion error wins immediately. */
static inline uint32_t femu_svc_deferred_kind(bool timestamp, uint32_t reference)
  _ensures(return == (timestamp ? 1 : reference != 0 ? 2 : 0))
{
  if (timestamp) return 1U;
  return reference != 0U ? 2U : 0U;
}

/* Return the diagnostic slot without conflating unrelated codec failures with stored-value violations. */
static inline uint32_t femu_svc_codec_detail(uint32_t error)
  _ensures(return == (error == 14 ? 1 : error == 8 ? 2 : error == 11 ? 3 : 0))
{
  if (error == 14U) return 1U;
  if (error == 8U) return 2U;
  return error == 11U ? 3U : 0U;
}

#endif
