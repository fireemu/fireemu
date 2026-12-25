#ifndef FEMU_DIAGNOSTIC_POLICY_H
#define FEMU_DIAGNOSTIC_POLICY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Signed high words and unsigned low words of nanosecond instants. */
static inline bool femu_warn_rewind(int64_t before_hi, uint64_t before_lo, int64_t after_hi, uint64_t after_lo, size_t listeners)
  _ensures(return == (listeners > 0 && (after_hi < before_hi || (after_hi == before_hi && after_lo < before_lo))))
{
  return listeners != 0U && (after_hi < before_hi || (after_hi == before_hi && after_lo < before_lo));
}

/* 0 suppresses a duplicate, 1 reports a failed first load, 2 reports a retained generation. */
static inline uint32_t femu_reload_notice(bool same, bool serving)
  _ensures(return == (same ? 0 : (serving ? 2 : 1)))
{
  if (same) return 0U;
  return serving ? 2U : 1U;
}

/* Only the diagnostic view skips one slash. Keep object names and non-API paths byte-for-byte. */
#define FEMU_LOG_STORAGE(p, i) (p[i] == 's' && p[i+1] == 't' && p[i+2] == 'o' && p[i+3] == 'r' && \
                                p[i+4] == 'a' && p[i+5] == 'g' && p[i+6] == 'e' && p[i+7] == '/')
#define FEMU_LOG_UPLOAD(p) (p[2] == 'u' && p[3] == 'p' && p[4] == 'l' && p[5] == 'o' && p[6] == 'a' && p[7] == 'd' && p[8] == '/')
#define FEMU_LOG_DOWNLOAD(p) (p[2] == 'd' && p[3] == 'o' && p[4] == 'w' && p[5] == 'n' && p[6] == 'l' && \
                              p[7] == 'o' && p[8] == 'a' && p[9] == 'd' && p[10] == '/')
static inline size_t femu_storage_log_offset(_array const uint8_t *p, size_t len)
  _requires(len <= p._length)
  _ensures(return <= len)
  _ensures(return == (len >= 10 && p[0] == '/' && p[1] == '/' &&
                      (FEMU_LOG_STORAGE(p, 2) || (len >= 17 && FEMU_LOG_UPLOAD(p) && FEMU_LOG_STORAGE(p, 9)) ||
                       (len >= 19 && FEMU_LOG_DOWNLOAD(p) && FEMU_LOG_STORAGE(p, 11))) ? 1 : 0))
{
  if (len < 10U || p[0] != '/' || p[1] != '/') return 0U;
  if (FEMU_LOG_STORAGE(p, 2)) return 1U;
  if (len >= 17U && FEMU_LOG_UPLOAD(p) && FEMU_LOG_STORAGE(p, 9)) return 1U;
  if (len >= 19U && FEMU_LOG_DOWNLOAD(p) && FEMU_LOG_STORAGE(p, 11)) return 1U;
  return 0U;
}
#undef FEMU_LOG_STORAGE
#undef FEMU_LOG_UPLOAD
#undef FEMU_LOG_DOWNLOAD
#endif
