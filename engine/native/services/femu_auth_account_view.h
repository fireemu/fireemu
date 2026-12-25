#ifndef FEMU_AUTH_ACCOUNT_VIEW_H
#define FEMU_AUTH_ACCOUNT_VIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Valid timestamps sort first. Equal timestamps and pairs of invalid timestamps are stable within each factor type, with TOTP first. */
static inline bool femu_auth_factor_in_order(bool left_valid, bool right_valid, int32_t order, bool left_phone, bool right_phone)
  _ensures(return == (left_valid != right_valid ? left_valid :
                      (left_valid && order != 0 ? order < 0 : (!left_phone || right_phone))))
{
  if (left_valid != right_valid) return left_valid;
  if (left_valid && order != 0) return order < 0;
  return !left_phone || right_phone;
}

/* A stored UTC edge instant can be reconstructed only with a nonnegative fractional second. */
static inline bool femu_auth_factor_fraction(int64_t nanos, _out uint32_t *fraction)
  _ensures(return == (nanos >= 0 && nanos < 1000000000))
  _ensures((_specint)*fraction == (return ? (_specint)nanos : 0))
{
  *fraction = 0U;
  if (nanos < 0 || nanos >= 1000000000LL) return false;
  *fraction = (uint32_t)nanos;
  return true;
}

/* Seconds since midnight for the two UTC days outside the ordinary formatter, or 86400 for any other date. */
static inline uint32_t femu_auth_edge_daytime(int64_t sec)
  _ensures((_specint)return == ((sec >= -62167305600 && sec < -62167219200) ? (_specint)sec + 62167305600 :
                                ((sec >= 253402300800 && sec < 253402387200) ? (_specint)sec - 253402300800 : 86400)))
  _ensures(return <= 86400)
{
  if (sec >= -62167305600LL && sec < -62167219200LL) return (uint32_t)(sec + 62167305600LL);
  if (sec >= 253402300800LL && sec < 253402387200LL) return (uint32_t)(sec - 253402300800LL);
  return 86400U;
}

static inline void femu_auth_time_components(uint32_t seconds, uint32_t nanos, _out uint32_t *hour, _out uint32_t *minute,
                                            _out uint32_t *second, _out uint32_t *millis)
  _requires(seconds < 86400 && nanos < 1000000000)
  _ensures(*hour < 24 && *minute < 60 && *second < 60 && *millis < 1000)
  _ensures(*hour * 3600 + *minute * 60 + *second == seconds && *millis == nanos / 1000000)
{
  *hour = seconds / 3600U;
  *minute = seconds / 60U % 60U;
  *second = seconds % 60U;
  *millis = nanos / 1000000U;
}

/* Check the count returned by snprintf before converting it into a byte slice. */
static inline size_t femu_auth_formatted_size(int32_t count, size_t capacity)
  _ensures((_specint)return == (count > 0 && (_specint)count < (_specint)capacity ? (_specint)count : 0))
{
  return count > 0 && (uint32_t)count < capacity ? (size_t)count : 0U;
}

/* 0 writes totpInfo, 1 the original number, 2 an obfuscated phone number. */
static inline uint32_t femu_auth_factor_phone(bool phone, bool redacted)
  _ensures(return == (!phone ? 0 : (redacted ? 2 : 1)))
{
  if (!phone) return 0U;
  return redacted ? 2U : 1U;
}

/* A backup emits all phone factors before any TOTP factor. */
static inline bool femu_auth_artifact_pass(bool phone, uint32_t pass)
  _ensures(return == ((phone && pass == 0) || (!phone && pass == 1)))
{
  return pass == (phone ? 0U : 1U);
}

/* Five bits per base32 symbol, discarding the final incomplete byte without overflowing the bit count. */
static inline size_t femu_auth_base32_payload(size_t symbols)
  _ensures((_specint)return == (_specint)symbols * 5 / 8)
  _ensures(return <= symbols)
{
  return symbols / 8U * 5U + symbols % 8U * 5U / 8U;
}

/* 0 omits disabled, 1 writes false for an admin-created account, 2 writes true. */
static inline uint32_t femu_auth_disabled_view(bool disabled, bool admin)
  _ensures(return == (disabled ? 2 : (admin ? 1 : 0)))
{
  if (disabled) return 2U;
  return admin ? 1U : 0U;
}

/* 0 omits customAttributes, 1 preserves the original spelling, 2 re-encodes a nonempty object. */
static inline uint32_t femu_auth_attribute_view(bool object, bool original, bool nonempty)
  _ensures(return == (!object ? 0 : (original ? 1 : (nonempty ? 2 : 0))))
{
  if (!object) return 0U;
  if (original) return 1U;
  return nonempty ? 2U : 0U;
}

/* A direct read fails for a corrupt record, while a listing skips it. Only valid objects are emitted. */
static inline uint32_t femu_auth_record_read(bool parsed, bool object, bool listing)
  _ensures(return == (parsed && object ? 2 : (listing ? 1 : 0)))
{
  if (parsed && object) return 2U;
  return listing ? 1U : 0U;
}

/* The production profile is the only profile with production MFA rules. */
static inline bool auth_mfa_production(uint32_t profile)
  _ensures(return == (profile == 1))
{
  return profile == 1U;
}

/* Administrators enroll at millisecond precision and end users at microsecond precision. */
static inline uint32_t femu_auth_factor_precision(uint32_t nanos, bool admin)
  _ensures(return == (admin ? nanos / 1000000 * 1000000 : nanos / 1000 * 1000))
  _ensures(return <= nanos)
{
  uint32_t unit = admin ? 1000000U : 1000U;
  return nanos / unit * unit;
}

/* Leave space for the big-endian sequence number following the label. */
static inline size_t femu_auth_label_bytes(size_t length, size_t capacity)
  _requires(capacity >= 8)
  _ensures(return == (length > capacity - 8 ? capacity - 8 : length))
  _ensures((_specint)return + 8 <= (_specint)capacity)
{
  return length > capacity - 8U ? capacity - 8U : length;
}

/* The initial sequence skips zero. Subsequent draws use unsigned wrapping, even on a collision. */
static inline uint64_t femu_auth_uid_sequence(uint64_t sequence, bool first)
  _ensures((_specint)return == (first ? (sequence == 0 ? 1 : (_specint)sequence) :
                                ((_specint)sequence == 18446744073709551615 ? 0 : (_specint)sequence + 1)))
{
  if (first) return sequence == 0U ? 1U : sequence;
  if (sequence == UINT64_MAX) return 0U;
  return sequence + 1U;
}

#define FEMU_AUTH_CLAIM_NAME(s) (s[0] == 110 && s[1] == 97 && s[2] == 109 && s[3] == 101)
#define FEMU_AUTH_CLAIM_PICTURE(s) (s[0] == 112 && s[1] == 105 && s[2] == 99 && s[3] == 116 && s[4] == 117 && s[5] == 114 && s[6] == 101)
#define FEMU_AUTH_CLAIM_PROVIDER(s) (s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 118 && s[4] == 105 && s[5] == 100 && s[6] == 101 && s[7] == 114 && s[8] == 95 && s[9] == 105 && s[10] == 100)

#define FEMU_AUTH_CLAIM_EMAIL(s) (s[0] == 101 && s[1] == 109 && s[2] == 97 && s[3] == 105 && s[4] == 108)
#define FEMU_AUTH_CLAIM_EMAIL_VERIFIED(s) (s[0] == 101 && s[1] == 109 && s[2] == 97 && s[3] == 105 && s[4] == 108 && s[5] == 95 && s[6] == 118 && s[7] == 101 && s[8] == 114 && s[9] == 105 && s[10] == 102 && s[11] == 105 && s[12] == 101 && s[13] == 100)
#define FEMU_AUTH_CLAIM_PHONE_NUMBER(s) (s[0] == 112 && s[1] == 104 && s[2] == 111 && s[3] == 110 && s[4] == 101 && s[5] == 95 && s[6] == 110 && s[7] == 117 && s[8] == 109 && s[9] == 98 && s[10] == 101 && s[11] == 114)
/* Account claims take precedence only when the corresponding field was emitted. */
static inline bool auth_strict_claim_taken(bool email, bool phone, bool name, bool picture, bool anonymous, _array const uint8_t *key, size_t length)
  _requires(length <= key._length)
  _ensures(return == ((email && length == 5 && FEMU_AUTH_CLAIM_EMAIL(key)) ||
                      (email && length == 14 && FEMU_AUTH_CLAIM_EMAIL_VERIFIED(key)) ||
                      (phone && length == 12 && FEMU_AUTH_CLAIM_PHONE_NUMBER(key)) ||
                      (name && length == 4 && FEMU_AUTH_CLAIM_NAME(key)) ||
                      (picture && length == 7 && FEMU_AUTH_CLAIM_PICTURE(key)) ||
                      (anonymous && length == 11 && FEMU_AUTH_CLAIM_PROVIDER(key))))
{
  if (email && length == 5U) return FEMU_AUTH_CLAIM_EMAIL(key);
  if (email && length == 14U) return FEMU_AUTH_CLAIM_EMAIL_VERIFIED(key);
  if (phone && length == 12U) return FEMU_AUTH_CLAIM_PHONE_NUMBER(key);
  if (name && length == 4U) return FEMU_AUTH_CLAIM_NAME(key);
  if (picture && length == 7U) return FEMU_AUTH_CLAIM_PICTURE(key);
  return anonymous && length == 11U && FEMU_AUTH_CLAIM_PROVIDER(key);
}

#endif
