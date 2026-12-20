#ifndef FEMU_AUTHCFG_SCHEMA_H
#define FEMU_AUTHCFG_SCHEMA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum {
  PK_MSG,
  PK_LIST,
  PK_MAP,
  PK_ENUM,
  PK_BOOL,
  PK_INT32,
  PK_INT64,
  PK_FLOAT,
  PK_STR,
  PK_TEXT,
  PK_OPAQUE
} cfg_kind_tag_t;

#define CFG_MAX_PATH_DEPTH 8U

typedef enum { FEMU_AUTHCFG_READ_ONLY, FEMU_AUTHCFG_NEXT_FIELD, FEMU_AUTHCFG_WRITE } femu_authcfg_access_t;

/* A message descends into its own schema. Opaque and map values allow subpaths up to the depth limit. */
static inline femu_authcfg_access_t femu_authcfg_path_step(bool writable, cfg_kind_tag_t kind, size_t depth, size_t count)
  _ensures(!writable ==> return == 0)
  _ensures(writable && kind == 0 ==> return == 1)
  _ensures(writable && (kind == 2 || kind == 10) ==> return == (count <= 8 ? 2 : 0))
  _ensures(writable && kind != 0 && kind != 2 && kind != 10 ==> return == (depth == count ? 2 : 0))
{
  if (!writable) return FEMU_AUTHCFG_READ_ONLY;
  if (kind == PK_MSG) return FEMU_AUTHCFG_NEXT_FIELD;
  if (kind == PK_MAP || kind == PK_OPAQUE) {
    return count <= CFG_MAX_PATH_DEPTH ? FEMU_AUTHCFG_WRITE : FEMU_AUTHCFG_READ_ONLY;
  }
  return depth == count ? FEMU_AUTHCFG_WRITE : FEMU_AUTHCFG_READ_ONLY;
}

typedef enum {
  FEMU_AUTHCFG_UNKNOWN,
  FEMU_AUTHCFG_IGNORE,
  FEMU_AUTHCFG_REPEATED,
  FEMU_AUTHCFG_RECORD,
  FEMU_AUTHCFG_PARSE
} femu_authcfg_field_t;

/* A null oneof member is parsed but occupies no slot. Report a conflict before parsing its value. */
static inline femu_authcfg_field_t femu_authcfg_message_field(bool known, bool skip_unknown, bool oneof, bool repeated,
                                                               size_t count, size_t capacity)
  _ensures(!known ==> return == (skip_unknown ? 1 : 0))
  _ensures(known && oneof && repeated ==> return == 2)
  _ensures(known && oneof && !repeated && count < capacity ==> return == 3)
  _ensures(known && (!oneof || (!repeated && count >= capacity)) ==> return == 4)
  _ensures(return == 3 ==> count < capacity)
{
  if (!known) return skip_unknown ? FEMU_AUTHCFG_IGNORE : FEMU_AUTHCFG_UNKNOWN;
  if (!oneof) return FEMU_AUTHCFG_PARSE;
  if (repeated) return FEMU_AUTHCFG_REPEATED;
  return count < capacity ? FEMU_AUTHCFG_RECORD : FEMU_AUTHCFG_PARSE;
}

/* A trigger may contain only its URI and, in the strict profile, an update timestamp. */
static inline bool femu_authcfg_trigger_key(bool strict, bool uri, bool updated)
  _ensures(return == (uri || (strict && updated)))
{
  if (uri) return true;
  return strict && updated;
}

static inline bool femu_authcfg_trigger_fields(bool has_time, uint32_t time_kind, uint32_t uri_kind, size_t uri_len)
  _ensures(return == ((!has_time || time_kind == 4) && uri_kind == 4 && uri_len > 0))
{
  if (has_time && time_kind != 4U) return false;
  return uri_kind == 4U && uri_len != 0U;
}

#endif
