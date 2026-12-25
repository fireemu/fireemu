#ifndef FEMU_RC_REPLY_H
#define FEMU_RC_REPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Validation has a zero project tag version. Local tags retain the requested number and get an extra suffix. */
enum { RC_TAG_LOCAL, RC_TAG_LOCAL_VALIDATE, RC_TAG_PROJECT };
static inline uint32_t femu_rc_tag_style(uint64_t project, uint64_t head, uint64_t number, bool validate, uint64_t generation,
                                         _out uint64_t *version, _out uint64_t *suffix)
  _ensures(return == (project != 0 && (validate || head != 0 || number != 0) ? 2 : validate ? 1 : 0))
  _ensures(*version == (return == 2 && validate ? 0 : number))
  _ensures(*suffix == (validate || number == 0 ? 0 : generation))
{
  bool numbered = project != 0ULL && (validate || head != 0ULL || number != 0ULL);
  *version = numbered && validate ? 0ULL : number;
  *suffix = validate || number == 0ULL ? 0ULL : generation;
  return numbered ? 2U : validate ? 1U : 0U;
}

/* Events publish empty profile fields. Only history includes the full profile. */
enum { RC_USER_OMIT, RC_USER_EMAIL, RC_USER_FULL, RC_USER_EVENT };
static inline uint32_t femu_rc_user_fields(bool validate, bool history, bool event, bool email)
  _ensures(return == (validate || !email ? 0 : event ? 3 : history ? 2 : 1))
{
  if (validate || !email) return 0U;
  if (event) return 3U;
  return history ? 2U : 1U;
}

/* The default value has already been written. The server data plane omits parameter types. */
enum { RC_FIELD_OMIT, RC_FIELD_COPY, RC_FIELD_TYPED };
static inline uint32_t femu_rc_parameter_field(bool primary, bool type, bool plane, bool unspecified)
  _ensures(return == (primary ? 0 : !type ? 1 : plane || unspecified ? 0 : 2))
{
  if (primary) return 0U;
  if (!type) return 1U;
  return plane || unspecified ? 0U : 2U;
}

/* Empty groups still require a parameters object even when no actual key was flattened. */
enum { RC_TEMPLATE_EMPTY, RC_TEMPLATE_CONDITIONS, RC_TEMPLATE_PARAMETERS, RC_TEMPLATE_BOTH };
static inline uint32_t femu_rc_template_parts(size_t keys, size_t groups, size_t conditions)
  _ensures(return == ((keys == 0 && groups == 0 ? 0 : 2) + (conditions == 0 ? 0 : 1)))
  _ensures((return == 0) == (keys == 0 && groups == 0 && conditions == 0))
{
  if (keys == 0U && groups == 0U) return conditions == 0U ? 0U : 1U;
  return conditions == 0U ? 2U : 3U;
}

enum { RC_FORMAT_MISSING, RC_FORMAT_BAD, RC_FORMAT_PLIST, RC_FORMAT_JSON, RC_FORMAT_XML };
static inline uint32_t femu_rc_format(size_t len, bool unspecified, bool plist, bool json, bool xml)
  _ensures(return == (len == 0 || unspecified ? 0 : plist ? 2 : json ? 3 : xml ? 4 : 1))
{
  if (len == 0U || unspecified) return 0U;
  if (plist) return 2U;
  if (json) return 3U;
  return xml ? 4U : 1U;
}

/* A missing default is emitted as an empty string. A conditional useInAppDefault is omitted. */
static inline bool femu_rc_emit_value(bool fallback, bool value, size_t fields)
  _ensures(return == (value || (fallback && fields == 0)))
{
  return value || (fallback && fields == 0U);
}

enum { RC_FETCH_ABSENT, RC_FETCH_UNCHANGED, RC_FETCH_EMPTY, RC_FETCH_UPDATE };
static inline uint32_t femu_rc_fetch_state(bool present, bool matches, bool web, uint32_t parts)
  _ensures(return == (!present ? 0 : matches ? 1 : web && parts == 0 ? 2 : 3))
{
  if (!present) return 0U;
  if (matches) return 1U;
  return web && parts == 0U ? 2U : 3U;
}

/* The first four digest bytes define the unsigned bit pattern sent as a signed decimal number. */
static inline uint32_t femu_rc_fetch_number(_array const uint8_t *digest)
  _requires(digest._length >= 4)
  _ensures((_specint)return == 16777216 * (_specint)digest[0] + 65536 * (_specint)digest[1] + 256 * (_specint)digest[2] + digest[3])
{
  return (uint32_t)digest[0] * 16777216U + (uint32_t)digest[1] * 65536U + (uint32_t)digest[2] * 256U + (uint32_t)digest[3];
}

#endif
