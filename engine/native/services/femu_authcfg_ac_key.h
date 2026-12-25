#ifndef FEMU_AUTHCFG_AC_KEY_H
#define FEMU_AUTHCFG_AC_KEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Key prewarm state transition: state 0=EMPTY, 1=PREPARING, 2=READY, 3=FAILED.
 * Returns 0=start worker, 1=already started/ready (true), 2=failed (false). */
static inline uint32_t femu_authcfg_ac_prewarm_action(uint8_t state)
  _ensures(return == (state == 0 ? 0 : (state == 3 ? 2 : 1)))
{
  if (state == 0U) return 0U;
  return state == 3U ? 2U : 1U;
}

/* Key ensure decision after join: 0=generate now, 1=ready (true), 2=failed/other (false). */
static inline uint32_t femu_authcfg_ac_ensure_key_action(uint8_t state)
  _ensures(return == (state == 0 ? 0 : (state == 2 ? 1 : 2)))
{
  if (state == 0U) return 0U;
  return state == 2U ? 1U : 2U;
}

/* Overflow-safe capacity for `h64 + '.' + p64 + '.' + 344-byte base64url RSA2048 sig + NUL`. Returns 0 on overflow. */
static inline size_t femu_authcfg_ac_sign_buf_cap(size_t h64_len, size_t p64_len)
  _ensures((h64_len <= 1048576 && p64_len <= 1048576) ==> return == h64_len + p64_len + 347)
  _ensures((h64_len > 1048576 || p64_len > 1048576) ==> return == 0)
{
  if (h64_len > 1048576U || p64_len > 1048576U) return 0U;
  return h64_len + 1U + p64_len + 1U + 344U + 1U;
}

/* Synthetic project number derived from the first 8 bytes of SHA-256(project_id), never zero. */
static inline uint64_t femu_authcfg_ac_synthetic_project_num(_array const uint8_t *digest)
  _requires(8 <= digest._length)
  _ensures(return >= 1)
  _ensures((digest[0] == 0 && digest[1] == 0 && digest[2] == 0 && digest[3] == 0 &&
            digest[4] == 0 && digest[5] == 0 && digest[6] == 0 && digest[7] == 0) ==> return == 1)
  _ensures((digest[0] != 0 || digest[1] != 0 || digest[2] != 0 || digest[3] != 0 ||
            digest[4] != 0 || digest[5] != 0 || digest[6] != 0 || digest[7] != 0) ==>
           return == ((((((((uint64_t)digest[0] * 256 + digest[1]) * 256 + digest[2]) * 256 + digest[3]) * 256 +
                         digest[4]) * 256 + digest[5]) * 256 + digest[6]) * 256 + digest[7]))
{
  uint64_t v = (((((((uint64_t)digest[0] * 256U + (uint64_t)digest[1]) * 256U + (uint64_t)digest[2]) * 256U +
                    (uint64_t)digest[3]) * 256U + (uint64_t)digest[4]) * 256U + (uint64_t)digest[5]) * 256U +
                 (uint64_t)digest[6]) * 256U + (uint64_t)digest[7];
  return v == 0U ? 1U : v;
}

/* Constant-time debug token digest slot selector: 1=static[slot], 2=dynamic[slot-static_count], 0=dummy. */
static inline uint32_t femu_authcfg_ac_digest_slot_kind(bool has_app, size_t slot, size_t static_count, size_t dynamic_count)
  _ensures(return == (!has_app ? 0 :
                      (slot < static_count ? 1 :
                       (slot - static_count < dynamic_count ? 2 : 0))))
{
  if (!has_app) return 0U;
  if (slot < static_count) return 1U;
  if (slot - static_count < dynamic_count) return 2U;
  return 0U;
}

#endif
