#ifndef FEMU_STORAGE_METADATA_PLAN_H
#define FEMU_STORAGE_METADATA_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The JSON and patch kinds used below are fixed by static assertions at the call sites. */

/* Omission preserves an existing value (0) except on replacement. Null and non-text values clear it (1).
 * A supplied string (2) is copied even when it is empty. */
static inline uint32_t femu_storage_patch_text_action(bool present, uint32_t kind, bool replace)
  _ensures(return == (!present ? (replace ? 1 : 0) : kind == 4 ? 2 : 1))
{
  if (!present) return replace ? 1U : 0U;
  return kind == 4U ? 2U : 1U;
}

/* Only GCS PUT and PATCH update customTime within the same generation. */
static inline bool femu_storage_check_custom_time(uint32_t kind)
  _ensures(return == (kind == 1 || kind == 3))
{
  return kind == 1U || kind == 3U;
}

/* Explicit empty encoding and language survive JSON API PATCH, upload and restore. Disposition and cache
 * control also preserve empty strings on a full replacement. */
static inline bool femu_storage_patch_flags(uint32_t kind, _out bool *gcs, _out bool *keep, _out bool *header)
  _ensures(return == (kind == 1))
  _ensures(*gcs == (kind == 3))
  _ensures(*keep == (kind == 3 || kind == 4 || kind == 5))
  _ensures(*header == (*keep || return))
{
  *gcs = kind == 3U;
  *keep = *gcs || kind == 4U || kind == 5U;
  *header = *keep || kind == 1U;
  return kind == 1U;
}

/* Custom map action before merging entries: keep (0), clear (1), or refuse malformed restored metadata (2).
 * An omitted member leaves even a replacement unchanged. */
static inline uint32_t femu_storage_patch_custom(uint32_t patch, bool present, uint32_t kind)
  _ensures(return == (!present ? 0 : patch == 5 && kind != 6 ? 2 :
                       (patch == 1 || patch == 2 || kind == 0 || (patch != 3 && kind != 6)) ? 1 : 0))
{
  if (!present) return 0U;
  if (patch == 5U && kind != 6U) return 2U;
  if (patch == 1U || patch == 2U || kind == 0U) return 1U;
  return patch != 3U && kind != 6U ? 1U : 0U;
}

/* Depending on the representation, omit metadata (0), write custom entries (1), include download tokens (2),
 * or preserve the explicit empty map in a stored record (3). */
static inline uint32_t femu_storage_custom_wire(size_t count, bool with_tokens, size_t tokens, bool defined)
  _ensures(return == (with_tokens && tokens > 0 ? 2 : count > 0 ? 1 : defined ? 3 : 0))
{
  if (with_tokens && tokens > 0U) return 2U;
  if (count > 0U) return 1U;
  return defined ? 3U : 0U;
}

/* Read an empty document as an object (0), reject oversized input (1), parse ordinary JSON (2),
 * or preserve signed and unsigned number kinds (3). */
static inline uint32_t femu_storage_document_action(size_t length, size_t limit, bool preserve)
  _ensures(return == (length == 0 ? 0 : length > limit ? 1 : preserve ? 3 : 2))
{
  if (length == 0U) return 0U;
  if (length > limit) return 1U;
  return preserve ? 3U : 2U;
}

/* The legacy listener accepts null (0) and a string without control characters (1), refusing other values (2). */
static inline uint32_t femu_storage_declared_field(uint32_t kind, bool controls)
  _ensures(return == (kind == 0 ? 0 : kind == 4 && !controls ? 1 : 2))
{
  if (kind == 0U) return 0U;
  return kind == 4U && !controls ? 1U : 2U;
}

/* A Firebase or GCS patch specifying the token key starts a fresh list, even for null. */
static inline size_t femu_storage_inherited_tokens(uint32_t patch, bool present, size_t previous)
  _ensures(return == (present && (patch == 0 || patch == 3) ? 0 : previous))
{
  return present && (patch == 0U || patch == 3U) ? 0U : previous;
}

/* A legacy custom member is ignored (0), refused (1), merged with download tokens (2), or copied (3). */
static inline uint32_t femu_storage_custom_action(uint32_t kind, bool token)
  _ensures(return == (kind == 0 ? 0 : kind != 4 ? 1 : token ? 2 : 3))
{
  if (kind == 0U) return 0U;
  if (kind != 4U) return 1U;
  return token ? 2U : 3U;
}

/* CEL uses null (0), an empty map (1), or the map of visible entries (2). */
static inline uint32_t femu_storage_cel_custom(bool supplied, size_t count, bool null_empty)
  _ensures(return == (!supplied || (count == 0 && null_empty) ? 0 : count == 0 ? 1 : 2))
{
  if (!supplied || (count == 0U && null_empty)) return 0U;
  return count == 0U ? 1U : 2U;
}

/* CEL integers saturate at the largest signed value. */
static inline int64_t femu_storage_cel_number(uint64_t n)
  _ensures(n <= 9223372036854775807 ==> (_specint)return == (_specint)n)
  _ensures(n > 9223372036854775807 ==> return == 9223372036854775807)
{
  if (n > 9223372036854775807ULL) return 9223372036854775807LL;
  return (int64_t)n;
}

/* Decimal CRC32C in the rules resource starts with the four bytes in network order. */
static inline uint32_t femu_storage_cel_crc(_array const uint8_t *crc)
  _requires(crc._length == 4)
  _ensures((_specint)return == (_specint)crc[0] * 16777216 + (_specint)crc[1] * 65536 + (_specint)crc[2] * 256 + crc[3])
{
  return (uint32_t)crc[0] * 16777216U + (uint32_t)crc[1] * 65536U + (uint32_t)crc[2] * 256U + (uint32_t)crc[3];
}

/* Reuse the stored digest or omit it for multipart events (0), hash empty bytes (1), or decode before hashing (2). */
static inline uint32_t femu_storage_digest_source(bool multipart, size_t digest, size_t encoded)
  _ensures(return == (multipart || digest > 0 ? 0 : encoded > 0 ? 2 : 1))
{
  if (multipart || digest > 0U) return 0U;
  return encoded > 0U ? 2U : 1U;
}

/* Callers compare the metadata cost only with the 8 KiB limit. Keep the exact accepted cost and use 8193 for overflow. */
static inline size_t femu_storage_custom_size(size_t total, size_t key, size_t value)
  _ensures((_specint)total + key + value > 8192 ==> return == 8193)
  _ensures((_specint)total + key + value <= 8192 ==> (_specint)return == (_specint)total + key + value)
{
  if (total > 8192U || key > 8192U - total) return 8193U;
  size_t next = total + key;
  return value > 8192U - next ? 8193U : next + value;
}

/* Reserve one spare entry in addition to the old and incoming maps. Maximum is SIZE_MAX divided by the entry width. */
static inline size_t femu_storage_custom_capacity(size_t count, size_t extra, size_t maximum)
  _ensures((_specint)count + extra >= maximum ==> return == 0)
  _ensures((_specint)count + extra < maximum ==> (_specint)return == (_specint)count + extra + 1)
  _ensures(return <= maximum)
{
  if (count >= maximum || extra >= maximum - count) return 0U;
  return count + extra + 1U;
}

/* Entries following a removed key keep their original order. */
static inline size_t femu_storage_custom_tail(size_t at, size_t count)
  _ensures(at >= count ==> return == 0)
  _ensures(at < count ==> (_specint)at + return + 1 == count)
{
  return at >= count ? 0U : count - at - 1U;
}

/* Worst-case reservation for a URL or disposition. Each byte of the object name may need a percent escape.
 * A zero hint lets the growing buffer handle an unrepresentable upper bound. */
static inline size_t femu_storage_link_size(size_t fixed, size_t host, size_t bucket, size_t name, size_t limit)
  _ensures((_specint)fixed + host + bucket + 3 * (_specint)name > limit ==> return == 0)
  _ensures((_specint)fixed + host + bucket + 3 * (_specint)name <= limit ==>
           (_specint)return == (_specint)fixed + host + bucket + 3 * (_specint)name)
  _ensures(return <= limit)
{
  if (fixed > limit || host > limit - fixed) return 0U;
  size_t base = fixed + host;
  if (bucket > limit - base) return 0U;
  size_t prefix = base + bucket;
  if (name > (limit - prefix) / 3U) return 0U;
  return prefix + 3U * name;
}

/* Restore a nonempty download token with its optional preceding comma. Zero rejects the token and leaves no offset. */
static inline size_t femu_storage_join_token(size_t used, bool comma, size_t length, _out size_t *at)
  _ensures((return != 0) == (length > 0 && (_specint)used + (comma ? 1 : 0) + length <= 8192))
  _ensures(return == 0 ==> *at == 0)
  _ensures(return != 0 ==> ((_specint)*at == (_specint)used + (comma ? 1 : 0) && (_specint)return == (_specint)*at + length))
  _ensures(return <= 8192)
{
  *at = 0U;
  if (used >= 8192U || length == 0U) return 0U;
  size_t start = comma ? used + 1U : used;
  if (length > 8192U - start) return 0U;
  *at = start;
  return start + length;
}

/* A restored size must equal the actual byte count. Generation and metageneration must be strictly positive. */
static inline bool femu_storage_restore_number(uint32_t kind, int64_t number, bool size, uint64_t actual, _out uint64_t *out)
  _ensures(return == (kind == 2 && number >= 0 && (size ? (_specint)number == (_specint)actual : number > 0)))
  _ensures(return ==> (_specint)*out == (_specint)number)
  _ensures(!return ==> *out == 0)
{
  *out = 0U;
  if (kind != 2U || number < 0) return false;
  uint64_t value = (uint64_t)number;
  if (size ? value != actual : value == 0U) return false;
  *out = value;
  return true;
}

/* Preserve the generation counter's existing unsigned successor semantics, including the top of the range. */
static inline uint64_t femu_storage_batch_generation(uint64_t next, uint64_t generation)
  _ensures(generation < next ==> return == next)
  _ensures(generation >= next && generation < 18446744073709551615ULL ==> (_specint)return == (_specint)generation + 1)
  _ensures(generation == 18446744073709551615ULL ==> return == 0)
{
  if (generation < next) return next;
  return generation == 18446744073709551615ULL ? 0U : generation + 1U;
}

/* Select the earliest offending custom entry in key order. A bad key takes precedence over its value. */
static inline bool femu_storage_bad_custom_key(bool bad_key, bool bad_value, bool found, int order)
  _ensures(return == ((bad_key || bad_value) && (!found || order < 0)))
{
  return (bad_key || bad_value) && (!found || order < 0);
}

/* Header text for control-character checks: absent (0), a document string (1), or a content-type fallback (2). */
static inline uint32_t femu_storage_header_source(size_t index, bool present, uint32_t kind)
  _ensures(return == (present && kind == 4 ? 1 : index == 0 ? 2 : 0))
{
  if (present && kind == 4U) return 1U;
  return index == 0U ? 2U : 0U;
}

/* A failed diagnostic allocation (1) precedes a named control character (2). */
static inline uint32_t femu_storage_metadata_failure(bool oom, size_t field)
  _ensures(return == (oom ? 1 : field > 0 ? 2 : 0))
{
  if (oom) return 1U;
  return field > 0U ? 2U : 0U;
}

/* Stringify through the JSON writer (0), borrow a string (1), or use true (2) or false (3). */
static inline uint32_t femu_storage_scalar_text(uint32_t kind, bool value)
  _ensures(return == (kind == 4 ? 1 : kind == 1 ? (value ? 2 : 3) : 0))
{
  if (kind == 4U) return 1U;
  if (kind != 1U) return 0U;
  return value ? 2U : 3U;
}

/* Only a non-privileged admission binds an upload to an app and its epoch. */
static inline bool femu_storage_session_credential(bool bound, bool privileged)
  _ensures(return == (bound && !privileged))
{
  return bound && !privileged;
}

/* Only strings other than the reserved token entry are visible in the rules metadata map. */
static inline bool femu_storage_event_member(uint32_t kind, bool token)
  _ensures(return == (kind == 4 && !token))
{
  return kind == 4U && !token;
}

#endif
