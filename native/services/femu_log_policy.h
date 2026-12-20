#ifndef FEMU_LOG_POLICY_H
#define FEMU_LOG_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A record can add fields to an array, or append a suffix to an arena string. */
static inline bool femu_log_sum(size_t used, size_t extra, size_t limit, _out size_t *total)
  _ensures(return == ((_specint)used + extra <= (_specint)limit))
  _ensures((_specint)*total == (return ? (_specint)used + extra : 0))
{
  *total = 0U;
  if (used > limit || extra > limit - used) return false;
  *total = used + extra;
  return true;
}

/* First reserve all unchanged keys, then disambiguate the ones that lost characters. */
enum { LOG_KEY_ERROR, LOG_KEY_SKIP, LOG_KEY_PLAIN, LOG_KEY_UNIQUE };
static inline uint32_t femu_log_key_action(size_t raw, size_t clean, bool present, unsigned pass)
  _ensures(return == (raw > 0 && !present ? 0 : raw == clean ? (pass == 0 ? 2 : 1) : (pass == 0 ? 1 : 3)))
{
  if (raw != 0U && !present) return 0U;
  if ((clean != raw) != (pass != 0U)) return 1U;
  return pass == 0U ? 2U : 3U;
}

/* Stable indices into the shared live ring. */
static inline uint32_t femu_log_slot(uint64_t seq)
  _ensures(return < 4096 && (_specint)return == (_specint)seq % 4096)
{
  return (uint32_t)(seq % 4096ULL);
}

/* Skip entries already evicted. Slot 4096 means the cursor has reached the end. */
static inline uint32_t femu_log_live_slot(uint64_t cursor, uint64_t first, uint64_t end, _out uint64_t *next)
  _ensures(return <= 4096)
  _ensures((return == 4096) == ((cursor < first ? first : cursor) == end))
  _ensures(return == 4096 ==> *next == (cursor < first ? first : cursor))
  _ensures(return < 4096 ==> (_specint)*next == ((cursor < first ? first : cursor) == 18446744073709551615 ? 0 : (_specint)(cursor < first ? first : cursor) + 1))
  _ensures(return < 4096 ==> (_specint)return == (_specint)(cursor < first ? first : cursor) % 4096)
{
  uint64_t at = cursor < first ? first : cursor;
  if (at == end) {
    *next = at;
    return 4096U;
  }
  *next = at == UINT64_MAX ? 0ULL : at + 1ULL;
  return femu_log_slot(at);
}

/* The log transport consumes even a truncated or malformed sequence byte for byte. */
#define FEMU_LOG_WIDTH(c) ((c) < 192 ? 1 : (c) < 224 ? 2 : (c) < 240 ? 3 : 4)
#define FEMU_LOG_LEAD(c) ((c) < 192 ? (_specint)(c) : (c) < 224 ? (_specint)(c) % 32 : (c) < 240 ? (_specint)(c) % 16 : (_specint)(c) % 8)
#define FEMU_LOG_CONT(c) ((_specint)(c) % 64)

static inline size_t femu_log_read(_array const uint8_t *s, size_t len, size_t at, _out uint32_t *cp)
  _requires(at < len && len <= s._length)
  _ensures(at < return && return <= len && return - at <= 4)
  _ensures((_specint)return - at == ((_specint)len - at < FEMU_LOG_WIDTH(s[at]) ? (_specint)len - at : FEMU_LOG_WIDTH(s[at])))
  _ensures(return - at == 1 ==> (_specint)*cp == FEMU_LOG_LEAD(s[at]))
  _ensures(return - at == 2 ==> (_specint)*cp == FEMU_LOG_LEAD(s[at]) * 64 + FEMU_LOG_CONT(s[at + 1]))
  _ensures(return - at == 3 ==> (_specint)*cp == FEMU_LOG_LEAD(s[at]) * 4096 + FEMU_LOG_CONT(s[at + 1]) * 64 + FEMU_LOG_CONT(s[at + 2]))
  _ensures(return - at == 4 ==> (_specint)*cp == FEMU_LOG_LEAD(s[at]) * 262144 + FEMU_LOG_CONT(s[at + 1]) * 4096 + FEMU_LOG_CONT(s[at + 2]) * 64 + FEMU_LOG_CONT(s[at + 3]))
{
  uint32_t lead = s[at];
  uint32_t value = lead < 192U ? lead : lead < 224U ? lead % 32U : lead < 240U ? lead % 16U : lead % 8U;
  if (lead < 192U || len - at < 2U) {
    *cp = value;
    return at + 1U;
  }
  uint32_t pair = value * 64U + ((uint32_t)s[at + 1U] % 64U);
  if (lead < 224U || len - at < 3U) {
    *cp = pair;
    return at + 2U;
  }
  uint32_t triple = pair * 64U + ((uint32_t)s[at + 2U] % 64U);
  if (lead < 240U || len - at < 4U) {
    *cp = triple;
    return at + 3U;
  }
  *cp = triple * 64U + ((uint32_t)s[at + 3U] % 64U);
  return at + 4U;
}

/* States 0, 1 and 2 mean plain text, after ESC and in a CSI sequence. */
static inline bool femu_log_filter(uint32_t state, uint32_t cp, bool control, _out uint32_t *next)
  _requires(state <= 2)
  _ensures(return == (state == 0 && cp != 27 && !control))
  _ensures(*next == (state == 1 ? (cp == 91 ? 2 : 0) : state == 2 ? (64 <= cp && cp <= 126 ? 0 : 2) : (cp == 27 ? 1 : 0)))
  _ensures(*next <= 2)
{
  if (state == 1U) {
    *next = cp == 91U ? 2U : 0U;
    return false;
  }
  if (state == 2U) {
    *next = cp >= 64U && cp <= 126U ? 0U : 2U;
    return false;
  }
  *next = cp == 27U ? 1U : 0U;
  return cp != 27U && !control;
}

#endif
