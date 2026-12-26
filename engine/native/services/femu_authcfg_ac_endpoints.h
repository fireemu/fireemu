#ifndef FEMU_AUTHCFG_AC_ENDPOINTS_H
#define FEMU_AUTHCFG_AC_ENDPOINTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_AC_KEY_DEBUG_TOKEN(k, n) \
  ((n) == 10 && (k)[0] == 100 && (k)[1] == 101 && (k)[2] == 98 && (k)[3] == 117 && (k)[4] == 103 && \
   (k)[5] == 84 && (k)[6] == 111 && (k)[7] == 107 && (k)[8] == 101 && (k)[9] == 110)
#define FEMU_AC_KEY_DEBUG_TOKEN_SN(k, n) \
  ((n) == 11 && (k)[0] == 100 && (k)[1] == 101 && (k)[2] == 98 && (k)[3] == 117 && (k)[4] == 103 && \
   (k)[5] == 95 && (k)[6] == 116 && (k)[7] == 111 && (k)[8] == 107 && (k)[9] == 101 && (k)[10] == 110)
#define FEMU_AC_KEY_LIMITED_USE(k, n) \
  ((n) == 10 && (k)[0] == 108 && (k)[1] == 105 && (k)[2] == 109 && (k)[3] == 105 && (k)[4] == 116 && \
   (k)[5] == 101 && (k)[6] == 100 && (k)[7] == 85 && (k)[8] == 115 && (k)[9] == 101)
#define FEMU_AC_KEY_LIMITED_USE_SN(k, n) \
  ((n) == 11 && (k)[0] == 108 && (k)[1] == 105 && (k)[2] == 109 && (k)[3] == 105 && (k)[4] == 116 && \
   (k)[5] == 101 && (k)[6] == 100 && (k)[7] == 95 && (k)[8] == 117 && (k)[9] == 115 && (k)[10] == 101)
#define FEMU_AC_KEY_DISPLAY_NAME(k, n) \
  ((n) == 11 && (k)[0] == 100 && (k)[1] == 105 && (k)[2] == 115 && (k)[3] == 112 && (k)[4] == 108 && \
   (k)[5] == 97 && (k)[6] == 121 && (k)[7] == 78 && (k)[8] == 97 && (k)[9] == 109 && (k)[10] == 101)
#define FEMU_AC_KEY_GENERATE(k, n) \
  ((n) == 8 && (k)[0] == 103 && (k)[1] == 101 && (k)[2] == 110 && (k)[3] == 101 && \
   (k)[4] == 114 && (k)[5] == 97 && (k)[6] == 116 && (k)[7] == 101)

/* Allowed keys in exchangeDebugToken body: `debugToken`, `debug_token`, `limitedUse`, `limited_use`. */
static inline bool femu_authcfg_ac_exchange_key_ok(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (FEMU_AC_KEY_DEBUG_TOKEN(key, len) || FEMU_AC_KEY_DEBUG_TOKEN_SN(key, len) ||
                      FEMU_AC_KEY_LIMITED_USE(key, len) || FEMU_AC_KEY_LIMITED_USE_SN(key, len)))
{
  if (len == 10U) {
    bool is_dt = key[0] == 100U && key[1] == 101U && key[2] == 98U && key[3] == 117U && key[4] == 103U &&
                 key[5] == 84U && key[6] == 111U && key[7] == 107U && key[8] == 101U && key[9] == 110U;
    bool is_lu = key[0] == 108U && key[1] == 105U && key[2] == 109U && key[3] == 105U && key[4] == 116U &&
                 key[5] == 101U && key[6] == 100U && key[7] == 85U && key[8] == 115U && key[9] == 101U;
    return is_dt || is_lu;
  }
  if (len == 11U) {
    bool is_dt = key[0] == 100U && key[1] == 101U && key[2] == 98U && key[3] == 117U && key[4] == 103U &&
                 key[5] == 95U && key[6] == 116U && key[7] == 111U && key[8] == 107U && key[9] == 101U &&
                 key[10] == 110U;
    bool is_lu = key[0] == 108U && key[1] == 105U && key[2] == 109U && key[3] == 105U && key[4] == 116U &&
                 key[5] == 101U && key[6] == 100U && key[7] == 95U && key[8] == 117U && key[9] == 115U &&
                 key[10] == 101U;
    return is_dt || is_lu;
  }
  return false;
}

/* Validates a camelCase/snake_case alias pair: 1=conflict, 2=missing or wrong JSON kind, 0=ok. */
static inline uint32_t femu_authcfg_ac_exchange_field_check(bool has_camel,
                                                            bool has_snake,
                                                            bool same_val,
                                                            bool kind_ok,
                                                            bool required)
  _ensures(return == ((has_camel && has_snake && !same_val) ? 1 :
                      ((!has_camel && !has_snake) ? (required ? 2 : 0) :
                       (!kind_ok ? 2 : 0))))
{
  if (has_camel && has_snake && !same_val) return 1U;
  if (!has_camel && !has_snake) return required ? 2U : 0U;
  return kind_ok ? 0U : 2U;
}

/* Exchange endpoint response code: 500=issue failed, 403=not attested, 200=ok. */
static inline uint16_t femu_authcfg_ac_exchange_outcome(bool attested, bool issue_ok)
  _ensures(return == (!attested ? 403 : (!issue_ok ? 500 : 200)))
{
  if (!attested) return 403U;
  return issue_ok ? 200U : 500U;
}

/* One reactor turn returns the previous state and marks the token consumed. */
static inline bool femu_authcfg_ac_consume(bool *used)
  _ensures(return == _old(*used))
  _ensures(*used == true)
{
  bool previous = *used;
  *used = true;
  return previous;
}

static inline bool femu_authcfg_ac_replay_valid(bool limited, bool registered, bool current)
  _ensures(return == (limited ? registered : current))
{
  return limited ? registered : current;
}

/* JWKS endpoint action: 405=not GET, 201=key unavailable (empty keys[]), 500=encode failed, 200=ok. */
static inline uint16_t femu_authcfg_ac_jwks_action(bool is_get, bool key_ok, bool encode_ok)
  _ensures(return == (!is_get ? 405 : (!key_ok ? 201 : (!encode_ok ? 500 : 200))))
{
  if (!is_get) return 405U;
  if (!key_ok) return 201U;
  return encode_ok ? 200U : 500U;
}

/* Recognized keys in POST debugTokens body: 1=displayName, 2=debugToken, 3=generate, 0=unknown. */
static inline uint32_t femu_authcfg_ac_create_key_kind(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (FEMU_AC_KEY_DISPLAY_NAME(key, len) ? 1 :
                      FEMU_AC_KEY_DEBUG_TOKEN(key, len) ? 2 :
                      FEMU_AC_KEY_GENERATE(key, len) ? 3 : 0))
{
  if (len == 11U &&
      key[0] == 100U && key[1] == 105U && key[2] == 115U && key[3] == 112U && key[4] == 108U &&
      key[5] == 97U && key[6] == 121U && key[7] == 78U && key[8] == 97U && key[9] == 109U && key[10] == 101U) {
    return 1U;
  }
  if (len == 10U &&
      key[0] == 100U && key[1] == 101U && key[2] == 98U && key[3] == 117U && key[4] == 103U &&
      key[5] == 84U && key[6] == 111U && key[7] == 107U && key[8] == 101U && key[9] == 110U) {
    return 2U;
  }
  if (len == 8U &&
      key[0] == 103U && key[1] == 101U && key[2] == 110U && key[3] == 101U &&
      key[4] == 114U && key[5] == 97U && key[6] == 116U && key[7] == 101U) {
    return 3U;
  }
  return 0U;
}

/* Create debug token mode: 0=neither, 1=supplied, 2=generate, 3=both (conflict). */
static inline uint32_t femu_authcfg_ac_create_mode(bool supplied, bool generate)
  _ensures(return == ((supplied && generate) ? 3 : (supplied ? 1 : (generate ? 2 : 0))))
{
  if (supplied && generate) return 3U;
  if (supplied) return 1U;
  return generate ? 2U : 0U;
}

/* Stamps RFC 4122 UUIDv4 version (0x4_) and variant (0b10__) bits onto 16 random bytes. */
static inline void femu_authcfg_ac_uuidv4_stamp(_array uint8_t *raw)
  _requires(16 <= raw._length)
  _ensures(raw._length == _old(raw._length))
  _ensures(raw[6] == (_old(raw[6]) % 16) + 64 && raw[6] >= 64 && raw[6] <= 79)
  _ensures(raw[8] == (_old(raw[8]) % 64) + 128 && raw[8] >= 128 && raw[8] <= 191)
  _ensures(_forall(size_t k, (k < 16 && k != 6 && k != 8) ==> raw[k] == _old(raw[k])))
{
  raw[6] = (uint8_t)((raw[6] % 16U) + 64U);
  raw[8] = (uint8_t)((raw[8] % 64U) + 128U);
}

/* Whether an app has room for another dynamic debug token below the 128-token ceiling. */
static inline bool femu_authcfg_ac_token_capacity_ok(size_t static_count, size_t dynamic_count)
  _ensures(return == (static_count < 128 && dynamic_count < 128 - static_count))
{
  return static_count < 128U && dynamic_count < 128U - static_count;
}

/* Method and auth dispatch for /emulator/v1/.../debugTokens[/<id>]:
 * 403=no control token, 451=only DELETE with id, 452=DELETE needs id, 453=only GET/POST/DELETE,
 * 1=GET, 2=POST, 3=DELETE. */
static inline uint32_t femu_authcfg_ac_debug_tokens_method(bool control_ok,
                                                           bool has_token_id,
                                                           bool is_get,
                                                           bool is_post,
                                                           bool is_delete)
  _ensures(return == (!control_ok ? 403 :
                      has_token_id ? (is_delete ? 3 : 451) :
                      is_delete ? 452 :
                      is_post ? 2 :
                      is_get ? 1 : 453))
{
  if (!control_ok) return 403U;
  if (has_token_id) return is_delete ? 3U : 451U;
  if (is_delete) return 452U;
  if (is_post) return 2U;
  if (is_get) return 1U;
  return 453U;
}

/* Overflow-safe byte length for `"unknown request field " + key`. Returns 0 on overflow. */
static inline size_t femu_authcfg_ac_unknown_msg_len(size_t prefix_len, size_t key_len)
  _ensures((prefix_len <= 1024 && key_len <= 1048576) ==> return == prefix_len + key_len)
  _ensures((prefix_len > 1024 || key_len > 1048576) ==> return == 0)
{
  if (prefix_len > 1024U || key_len > 1048576U) return 0U;
  return prefix_len + key_len;
}

#endif
