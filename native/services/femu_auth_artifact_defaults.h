#ifndef FEMU_AUTH_ARTIFACT_DEFAULTS_H
#define FEMU_AUTH_ARTIFACT_DEFAULTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The file codec reports seconds by truncating a signed instant toward zero. */
static inline int64_t femu_auth_artifact_since(bool supplied, int64_t seconds, int64_t created_ms)
  _ensures(supplied ==> return == seconds)
  _ensures(!supplied && created_ms >= 0 ==> return == created_ms / 1000)
  _ensures(!supplied && created_ms < 0 ==> return == -((-created_ms) / 1000))
{
  return supplied ? seconds : created_ms / 1000LL;
}

/* Without an explicit validity time, the full creation instant is compared to its floor. */
static inline bool femu_auth_artifact_after_creation(bool supplied, int64_t seconds, int64_t floor_sec, bool fractional)
  _ensures(supplied ==> return == (seconds > floor_sec))
  _ensures(!supplied ==> return == fractional)
{
  if (supplied) return seconds > floor_sec;
  return fractional;
}

/* Empty text is absent. Count the original UTF-8 bytes, including padding, before decoding. */
static inline uint32_t femu_auth_attributes_input(size_t bytes, size_t limit)
  _ensures(bytes == 0 ==> return == 0)
  _ensures(bytes > 0 && bytes <= limit ==> return == 1)
  _ensures(bytes > limit ==> return == 2)
{
  if (bytes == 0U) return 0U;
  if (bytes > limit) return 2U;
  return 1U;
}

static inline bool femu_auth_attributes_name(size_t bytes, bool reserved)
  _ensures(return == (bytes > 0 && !reserved))
{
  return bytes != 0U && !reserved;
}

static inline bool femu_auth_attributes_original(bool publishing, bool source)
  _ensures(return == (!publishing && source))
{
  return !publishing && source;
}

/* A batch ignores the empty string. An explicit update must parse it. */
static inline bool femu_auth_attributes_parse(bool batch, bool present, size_t bytes)
  _ensures(return == (present && (!batch || bytes > 0)))
{
  return present && (!batch || bytes != 0U);
}

#endif
