#ifndef FEMU_STORAGE_PAL_H
#define FEMU_STORAGE_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* --- C-with-PAL Verified Storage & Auth Extended Kernels (Milestone 6) --- */

/* Every successful lookup step narrows a nonempty half-open range of bindings. */
static inline uint32_t femu_storage_target_midpoint(uint32_t lo, uint32_t hi)
  _requires(lo < hi && hi <= 1024U)
  _ensures(lo <= return && return < hi)
{
  return lo + (hi - lo) / 2U;
}

static inline bool femu_storage_hex_matches(uint8_t ch, uint8_t digit)
  _ensures(return == ((digit < 10U && ch == 48U + digit) || (digit >= 10U && digit < 16U && ch == 87U + digit)))
{
  return digit < 10U ? ch == 48U + digit : digit < 16U && ch == 87U + digit;
}

static inline bool femu_storage_bucket_char(uint8_t ch)
  _ensures(return == ((ch >= 97U && ch <= 122U) || (ch >= 48U && ch <= 57U) || ch == 45U || ch == 95U || ch == 46U))
{
  return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
}

#define FEMU_STORAGE_BUCKET_CHAR(c) ((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45 || c == 95 || c == 46)

/* `BucketName::try_new`: 0 for a valid name, 1 empty, 2 longer than 222 bytes, 3 a byte outside [a-z0-9._-]. */
static inline uint32_t femu_storage_bucket_problem(_array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures(len == 0 ==> return == 1)
  _ensures(len > 222 ==> return == 2)
  _ensures((len >= 1 && len <= 222 && _forall(size_t k, k < len ==> FEMU_STORAGE_BUCKET_CHAR(name[k]))) ==> return == 0)
  _ensures((len >= 1 && len <= 222 && !_forall(size_t k, k < len ==> FEMU_STORAGE_BUCKET_CHAR(name[k]))) ==> return == 3)
{
  if (len == 0U) return 1U;
  if (len > 222U) return 2U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && len <= 222)
    _invariant(_forall(size_t k, k < i ==> FEMU_STORAGE_BUCKET_CHAR(name[k])))
    _decreases(len - i)
  {
    if (!femu_storage_bucket_char(name[i])) return 3U;
    i++;
  }
  return 0U;
}

/* A primary Auth phone number contains a plus followed by seven to fifteen ASCII digits. */
static inline bool femu_auth_phone_digits(_array const uint8_t *phone, uint32_t len)
  _requires(phone._length == len)
  _requires(len >= 8U && len <= 16U)
  _ensures(return ==> phone[0U] == 43U)
{
  if (phone[0U] != 43U) return false;
  uint32_t i = 1U;
  while (i < len)
    _invariant(i >= 1U && i <= len)
  {
    if (phone[i] < 48U || phone[i] > 57U) return false;
    i++;
  }
  return true;
}

/* The prefix of a retried chunk already present in the session. */
static inline uint64_t femu_storage_replay_prefix(uint64_t received, uint64_t offset, uint64_t length)
  _requires(offset <= received)
  _ensures(return <= length)
  _ensures(return <= received - offset)
  _ensures(return == length || return == received - offset)
{
  uint64_t overlap = received - offset;
  return overlap < length ? overlap : length;
}

/* Storage's file offsets are signed, including the logical end after an append. */
static inline bool femu_storage_spill_range_ok(uint64_t held, uint64_t extra)
  _ensures(return == (held <= 9223372036854775807ULL && extra <= 9223372036854775807ULL - held))
  _ensures(return ==> held + extra <= 9223372036854775807ULL)
{
  return held <= 9223372036854775807ULL && extra <= 9223372036854775807ULL - held;
}

/* Spilled active sessions share a single retained-file byte budget. */
static inline bool femu_storage_spill_budget_admits(uint64_t held, uint64_t extra)
  _ensures(return == (held <= 1073741824ULL && extra <= 1073741824ULL - held))
  _ensures(return ==> held + extra <= 1073741824ULL)
{
  return held <= 1073741824ULL && extra <= 1073741824ULL - held;
}

/* RFC 2046 §5.1.1 MIME multipart boundary length check (`1..=70`, `storage.rs:60`) */
static inline bool femu_storage_boundary_len_valid(uint64_t blen)
  _ensures(return == (blen >= 1ULL && blen <= 70ULL))
{
  return blen >= 1ULL && blen <= 70ULL;
}

/* Storage `Method::List` requires `rules_version = '2'` (`storage.rs:2840`) */
static inline bool femu_storage_rules_list_version_ok(uint8_t rules_version)
  _ensures(return == (rules_version == 2U))
{
  return rules_version == 2U;
}

/* Firebase `/v0` list `prefix` validation (`storage.rs:4674-4686`):
 * Either empty (`len == 0`), OR ends with `'/'` (`47`), does not start with `'/'`,
 * and contains no consecutive `"//"` empty path segments. */
static inline bool femu_storage_fb_prefix_valid(_array const uint8_t *buf, uint32_t len)
  _requires(buf._length == len)
  _ensures(len == 0U ==> return == true)
  _ensures((len > 0U && return) ==> (buf[0U] != 47U && buf[len - 1U] == 47U))
  _ensures((len > 0U && (buf[0U] == 47U || buf[len - 1U] != 47U)) ==> return == false)
{
  if (len == 0U) {
    return true;
  }
  if (buf[0U] == 47U || buf[len - 1U] != 47U) {
    return false;
  }
  bool ok = true;
  uint32_t i = 0U;
  while (i + 1U < len)
    _invariant(i < len)
  {
    if (buf[i] == 47U && buf[i + 1U] == 47U) {
      ok = false;
    }
    i = i + 1U;
  }
  return ok;
}

/* Checked `metageneration` increment on Storage `PATCH` (`cur_meta + 1`) */
static inline bool femu_storage_next_metageneration(uint64_t cur_meta, _out uint64_t *out_next)
  _ensures(return == (cur_meta < 18446744073709551615ULL))
  _ensures(return ==> *out_next == cur_meta + 1ULL)
{
  if (cur_meta == 18446744073709551615ULL) {
    *out_next = cur_meta;
    return false;
  }
  *out_next = cur_meta + 1ULL;
  return true;
}

/* The EOF position of a nonempty JSON-whitespace body. Columns count bytes after the last newline. */
static inline bool femu_storage_patch_blank_position(_array const uint8_t *body, uint32_t len,
                                                      _out uint32_t *line, _out uint32_t *column)
  _requires(body._length == len && len < 4294967295U)
  _ensures(len == 0U ==> !return)
  _ensures(!return ==> (*line == 1U && *column == 0U))
  _ensures((len > 0U && _forall(uint32_t k, (k < len) ==>
                           (body[k] == 32U || body[k] == 9U || body[k] == 13U || body[k] == 10U))) ==> return)
  _ensures(return ==> (*line == 1U || *column < len))
  _ensures(return && *column < len ==> *line > 1U)
  _ensures(return ==> (len > 0U && 1U <= *line && *line <= len + 1U && *column <= len))
  _ensures(return ==> _forall(uint32_t k, (k < len) ==>
                            (body[k] == 32U || body[k] == 9U || body[k] == 13U || body[k] == 10U)))
  _ensures(return && *column < len ==> body[len - *column - 1U] == 10U)
  _ensures(return ==> _forall(uint32_t k, (len - *column <= k && k < len) ==> body[k] != 10U))
{
  uint32_t next_line = 1U;
  uint32_t start = 0U;
  uint32_t i = 0U;
  *line = 1U;
  *column = 0U;
  while (i < len)
    _invariant(i <= len && start <= i && 1U <= next_line && next_line <= i + 1U)
    _invariant(start > 0U ==> body[start - 1U] == 10U)
    _invariant(start > 0U ==> next_line > 1U)
    _invariant(start == 0U ==> next_line == 1U)
    _invariant(_forall(uint32_t k, (start <= k && k < i) ==> body[k] != 10U))
    _invariant(_forall(uint32_t k, (k < i) ==>
                      (body[k] == 32U || body[k] == 9U || body[k] == 13U || body[k] == 10U)))
  {
    uint8_t ch = body[i];
    if (ch == 10U) {
      next_line++;
      start = i + 1U;
    } else if (ch != 32U && ch != 9U && ch != 13U) {
      return false;
    }
    i++;
  }
  *line = next_line;
  *column = len - start;
  return len > 0U;
}

/* Overflow-free Admin `accounts:query` `offset` + `limit` slice windowing */
static inline void femu_auth_query_slice_window(uint64_t total,
                                                uint64_t offset,
                                                uint64_t limit,
                                                _out uint64_t *out_start,
                                                _out uint64_t *out_count)
  _ensures(*out_start <= total && *out_count <= total - *out_start)
  _ensures(offset >= total ==> (*out_start == total && *out_count == 0ULL))
  _ensures(offset < total ==> (*out_start == offset &&
                               *out_count == (limit < total - offset ? limit : total - offset)))
{
  uint64_t st = offset >= total ? total : offset;
  uint64_t rem = total - st;
  uint64_t cnt = limit < rem ? limit : rem;
  *out_start = st;
  *out_count = cnt;
}

/* First object at or after start in a list whose other entries are folded prefixes. */
static inline size_t femu_storage_first_unfolded_index(_array const bool *is_prefix, size_t len, size_t start)
  _requires(is_prefix._length >= len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> !is_prefix[return])
  _ensures(_forall(size_t k, (start <= k && k < return) ==> is_prefix[k]))
{
  size_t at = start;
  while (at < len)
    _invariant(start <= at && at <= len)
    _invariant(_forall(size_t k, (start <= k && k < at) ==> is_prefix[k]))
  {
    if (!is_prefix[at]) return at;
    at = at + 1U;
  }
  return len;
}

#endif
