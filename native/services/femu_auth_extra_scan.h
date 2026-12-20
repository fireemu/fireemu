#ifndef FEMU_AUTH_EXTRA_SCAN_H
#define FEMU_AUTH_EXTRA_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The Unicode table uses the UTF-8 bytes of a scalar as a big-endian integer. The UTF-8 decoder returns width zero for an invalid sequence. */
static inline uint32_t femu_auth_email_key_bytes(_array const uint8_t *s, size_t width)
  _requires(width <= 4 && width <= s._length)
  _ensures(width == 0 ==> return == 0)
  _ensures(width == 1 ==> return == s[0])
  _ensures(width == 2 ==> return == 256 * s[0] + s[1])
  _ensures(width == 3 ==> return == 65536 * s[0] + 256 * s[1] + s[2])
  _ensures(width == 4 ==> return == 16777216 * s[0] + 65536 * s[1] + 256 * s[2] + s[3])
{
  if (width == 0U) return 0U;
  uint32_t key = s[0];
  if (width == 1U) return key;
  key = 256U * key + s[1];
  if (width == 2U) return key;
  key = 256U * key + s[2];
  if (width == 3U) return key;
  return 256U * key + s[3];
}

/* The lower bound may be past the table or above a gap between encoded scalars. */
static inline bool femu_auth_email_in_range(uint32_t index, uint32_t count, uint32_t first, uint32_t key)
  _ensures(return == (index < count && first <= key))
{
  return index < count && first <= key;
}

/* Look ahead through case-ignorable scalars only. Width zero stops the scan even when the zero key maps to an entry. */
static inline uint8_t femu_auth_email_look(size_t width, uint8_t role)
  _ensures(return == (width == 0 ? 0 : (role == 2 ? 2 : (role == 1 ? 1 : 0))))
{
  if (width == 0U) return 0U;
  if (role == 2U) return 2U;
  return role == 1U ? 1U : 0U;
}

/* The cursor emits the final sigma, the table replacement, or the original scalar in that order. */
#define FEMU_EMAIL_RAW 0U
#define FEMU_EMAIL_LOWER 1U
#define FEMU_EMAIL_FINAL 2U
static inline uint8_t femu_auth_email_form(uint32_t first, uint8_t replacement_len, bool final_sigma)
  _ensures(return == (first == 52899 && final_sigma ? 2 : (replacement_len > 0 ? 1 : 0)))
{
  if (first == 0xCEA3U && final_sigma) return FEMU_EMAIL_FINAL;
  if (replacement_len != 0U) return FEMU_EMAIL_LOWER;
  return FEMU_EMAIL_RAW;
}

/* A comparison continues on matching bytes, accepts two ends, and rejects even two equal error markers. */
#define FEMU_EMAIL_DIFFERENT 0U
#define FEMU_EMAIL_SAME 1U
#define FEMU_EMAIL_CONTINUE 2U
static inline uint8_t femu_auth_email_step(uint32_t x, uint32_t y)
  _ensures(return == (x != y ? 0 : (x < 256 ? 2 : (x == 256 ? 1 : 0))))
{
  if (x != y) return FEMU_EMAIL_DIFFERENT;
  if (x < 256U) return FEMU_EMAIL_CONTINUE;
  return x == 256U ? FEMU_EMAIL_SAME : FEMU_EMAIL_DIFFERENT;
}

/* Allocate the tenant key, including room for the trailing byte reserved by both the active store and the read-only view. */
static inline size_t femu_auth_scope_space(size_t prefix, size_t id, bool nested, size_t tail, size_t limit)
  _ensures((return == 0) == ((_specint)prefix + id + 1 + (nested ? (_specint)tail + 1 : 0) > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == (_specint)prefix + id + 1 + (nested ? (_specint)tail + 1 : 0)))
{
  if (prefix >= limit || id >= limit - prefix) return 0U;
  size_t need = prefix + id + 1U;
  if (!nested) return need;
  if (tail >= limit - need) return 0U;
  return need + tail + 1U;
}

/* Append the optional slash and account key in the allocated suffix. */
static inline void femu_auth_scope_tail(_array uint8_t *dst, _array const uint8_t *tail, size_t len)
  _requires(len < dst._length && len <= tail._length)
  _ensures(dst._length == _old(dst._length) && dst[0] == 47)
  _ensures(_forall(size_t k, k < len ==> dst[k + 1] == tail[k]))
  _ensures(_forall(size_t k, (len < k && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  dst[0] = 47U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len < dst._length && len <= tail._length && dst._length == _old(dst._length))
    _invariant(dst[0] == 47)
    _invariant(_forall(size_t k, k < i ==> dst[k + 1] == tail[k]))
    _invariant(_forall(size_t k, (i < k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[i + 1U] = tail[i];
    i++;
  }
}

/* A scoped lookup needs an available store or registry and a nonempty UID or API key. */
static inline bool femu_auth_scope_read(bool available, size_t key_len)
  _ensures(return == (available && key_len > 0))
{
  return available && key_len > 0U;
}

/* A tenant claim is absent, names a tenant, or has a non-string type. Readers of the cross-service view tolerate that last form. */
#define FEMU_AUTH_CLAIM_PROJECT 0U
#define FEMU_AUTH_CLAIM_TENANT 1U
#define FEMU_AUTH_CLAIM_INVALID 2U
static inline uint32_t femu_auth_scope_claim(bool absent_or_null, bool string, size_t len, bool tolerant)
  _ensures(return == (absent_or_null ? 0 : (string ? (len == 0 ? 0 : 1) : (tolerant ? 0 : 2))))
{
  if (absent_or_null) return FEMU_AUTH_CLAIM_PROJECT;
  if (!string) return tolerant ? FEMU_AUTH_CLAIM_PROJECT : FEMU_AUTH_CLAIM_INVALID;
  return len == 0U ? FEMU_AUTH_CLAIM_PROJECT : FEMU_AUTH_CLAIM_TENANT;
}

/* At most four positions can name a projects segment with another segment after it. */
static inline size_t femu_auth_project_limit(size_t segments)
  _ensures(return == (segments == 0 ? 0 : (segments > 4 ? 4 : segments - 1)))
  _ensures(_forall(size_t k, (k < return) == (k < 4 && k + 1 < segments)))
{
  if (segments == 0U) return 0U;
  if (segments > 4U) return 4U;
  return segments - 1U;
}

/* Only a registered project other than the default swaps in a named store. */
static inline bool femu_auth_project_named(bool same_as_default, bool registered)
  _ensures(return == (!same_as_default && registered))
{
  return !same_as_default && registered;
}

/* Publish a fork only if the owning session still exists and its installed version changed. */
static inline bool femu_auth_project_publish(uint64_t current, uint64_t installed, bool owned)
  _ensures(return == (owned && current != installed))
{
  return current != installed && owned;
}

/* Initial buffer space for an imported credential. Refuse an unrepresentable size before any work or allocation. */
static inline size_t femu_auth_import_size(size_t hash, size_t salt, size_t limit)
  _ensures((return == 0) == (256 + 2 * ((_specint)hash + salt) > limit))
  _ensures(return > 0 ==> (return <= limit && (_specint)return == 256 + 2 * ((_specint)hash + salt)))
{
  if (limit < 256U) return 0U;
  size_t max = (limit - 256U) / 2U;
  if (hash > max || salt > max - hash) return 0U;
  return 256U + 2U * (hash + salt);
}

/* A formatted field can be appended only when the entire result, including its terminator, fits. */
static inline uint32_t femu_auth_format_length(int32_t length, uint32_t space)
  _ensures((_specint)return == ((_specint)length > 0 && (_specint)length < (_specint)space ? (_specint)length : 0))
{
  if (length <= 0) return 0U;
  if ((uint32_t)length >= space) return 0U;
  return (uint32_t)length;
}

/* The stored byte field is malformed (0), successfully decoded (1), or valid but out of memory (-1). */
static inline int32_t femu_auth_import_bytes(bool text, bool valid, bool decoded)
  _ensures((_specint)return == (!text || !valid ? 0 : (decoded ? 1 : -1)))
{
  if (!text || !valid) return 0;
  return decoded ? 1 : -1;
}

/* The emulator honors only this exact uppercase order, even when other spellings begin with the same letters. */
static inline bool femu_auth_query_desc(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 4 && s[0] == 68 && s[1] == 69 && s[2] == 83 && s[3] == 67))
{
  return len == 4U && s[0] == 68U && s[1] == 69U && s[2] == 83U && s[3] == 67U;
}

/* Ordering for qsort without subtraction of the full-width creation or session counters. */
static inline int32_t femu_auth_serial_order(uint64_t left, uint64_t right)
  _ensures((_specint)return == (left == right ? 0 : (left < right ? -1 : 1)))
{
  if (left == right) return 0;
  if (left < right) return -1;
  return 1;
}

#endif
