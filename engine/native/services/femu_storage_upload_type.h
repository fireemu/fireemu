#ifndef FEMU_STORAGE_UPLOAD_TYPE_H
#define FEMU_STORAGE_UPLOAD_TYPE_H

#include "pal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Firebase has already refused empty path components. Rust's Path::extension also skips trailing "/." components. */
static inline size_t femu_storage_upload_name_end(_array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures(return <= len)
  _ensures(return >= 2U ==> (name[return - 2U] != 47U || name[return - 1U] != 46U))
  _ensures(_forall(size_t k, (return <= k && k < len) ==>
                      ((name[k] == 47U && k + 1U < len && name[k + 1U] == 46U) ||
                       (name[k] == 46U && k > return && name[k - 1U] == 47U))))
{
  size_t end = len;
  while (end >= 2U)
    _invariant(end <= len && len <= name._length)
    _invariant(_forall(size_t k, (end <= k && k < len) ==>
                        ((name[k] == 47U && k + 1U < len && name[k + 1U] == 46U) ||
                         (name[k] == 46U && k > end && name[k - 1U] == 47U))))
    _decreases(end)
  {
    size_t slash = end - 2U;
    size_t dot = end - 1U;
    if (name[slash] != '/' || name[dot] != '.') return end;
    end = slash;
  }
  return end;
}

/* A component consisting solely of ".txt" has no extension. The preceding byte can be part of a UTF-8 character. */
static inline bool femu_storage_upload_txt(_array const uint8_t *name, size_t end)
  _requires(end <= name._length)
  _ensures(return == (end >= 5U && name[end - 5U] != 47U && name[end - 4U] == 46U &&
                      (name[end - 3U] == 116U || name[end - 3U] == 84U) &&
                      (name[end - 2U] == 120U || name[end - 2U] == 88U) &&
                      (name[end - 1U] == 116U || name[end - 1U] == 84U)))
{
  if (end < 5U) return false;
  size_t stem_index = end - 5U;
  uint8_t stem = name[stem_index];
  size_t dot_index = end - 4U;
  uint8_t dot = name[dot_index];
  size_t first_index = end - 3U;
  uint8_t first = name[first_index];
  size_t second_index = end - 2U;
  uint8_t second = name[second_index];
  size_t last_index = end - 1U;
  uint8_t last = name[last_index];
  return stem != '/' && dot == '.' && (first == 't' || first == 'T') &&
         (second == 'x' || second == 'X') && (last == 't' || last == 'T');
}

/* Old unmarked records used a zero-length type for an unset field. */
static inline bool femu_storage_default_content_type(bool marked_empty, size_t length)
  _ensures(return == (!marked_empty && length == 0U))
{
  return !marked_empty && length == 0U;
}

/* GCS accepts an untyped media part. Firebase requires both headers, even when empty. */
static inline bool femu_storage_multipart_typed(bool metadata, bool data, bool optional_media)
  _ensures(return == (metadata && (data || optional_media)))
{
  return metadata && (data || optional_media);
}

/* An explicit resource encoding takes precedence over the upload query. */
static inline bool femu_storage_query_encoding(bool media, bool resumable, bool specified, size_t length)
  _ensures(return == ((media || resumable) && !specified && length > 0))
{
  return (media || resumable) && !specified && length != 0U;
}

/* A nonempty parsed object contributes the bytes after its opening brace, including the closing brace. */
static inline size_t femu_storage_session_tail(bool nonempty, size_t length)
  _ensures(return == (nonempty && length > 1 ? length - 1 : 0))
  _ensures(return != 0 ==> return < length)
{
  if (!nonempty || length <= 1U) return 0U;
  return length - 1U;
}

/* JSON and one-shot part types bypass the fixed-width upload header field. Both still need to fit a printf precision. */
static inline bool femu_storage_content_type_fits(bool variable_width, uint64_t length)
  _ensures(variable_width && length <= 65536ULL ==> return)
  _ensures(variable_width ==> (return == (length <= 2147483647ULL)))
  _ensures(!variable_width ==> (return == (length <= 255ULL)))
{
  return variable_width ? length <= 2147483647ULL : length <= 255ULL;
}

/* The HTTP transport forwards tabs as text. A value used as object metadata must be printable ASCII. */
static inline bool femu_storage_header_text(_array const uint8_t *value, size_t len, bool allow_tab)
  _requires(len <= value._length)
  _ensures(return ==> _forall(size_t k, k < len ==>
                      ((value[k] >= 32U && value[k] <= 126U) || (allow_tab && value[k] == 9U))))
  _ensures(_forall(size_t k, k < len ==>
                      ((value[k] >= 32U && value[k] <= 126U) || (allow_tab && value[k] == 9U))) ==> return)
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= value._length)
    _invariant(_forall(size_t k, k < i ==>
                       ((value[k] >= 32U && value[k] <= 126U) || (allow_tab && value[k] == 9U))))
    _decreases(len - i)
  {
    uint8_t ch = value[i];
    if ((ch < 0x20U || ch >= 0x7fU) && !(allow_tab && ch == '\t')) return false;
    i++;
  }
  return true;
}

/* A rejected metadata key is printed with Rust debug escapes. C1 characters occupy two bytes in UTF-8. */
static inline bool femu_storage_debug_c1(_array const uint8_t *bytes, size_t len, size_t pos)
  _requires(pos < len && len <= bytes._length)
  _ensures(return ==> pos + 1U < len)
  _ensures(return == (len - pos >= 2U && bytes[pos] == 194U && bytes[pos + 1U] >= 128U && bytes[pos + 1U] <= 159U))
{
  if (len - pos < 2U || bytes[pos] != 0xc2U) return false;
  size_t next = pos + 1U;
  uint8_t tail = bytes[next];
  return tail >= 0x80U && tail <= 0x9fU;
}

#endif
