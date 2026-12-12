#ifndef FEMU_FS_REST_JSON_SYNTAX_H
#define FEMU_FS_REST_JSON_SYNTAX_H

#include "femu_slice.h"

static inline bool femu_fs_json_bare_letter(uint8_t byte) {
  return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || byte == '_' || byte == '$';
}

static inline bool femu_fs_json_digit(uint8_t byte) {
  return byte >= '0' && byte <= '9';
}

static inline size_t femu_fs_json_frontend_ws(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at <= len)
  _ensures(return >= at && return <= len)
{
  size_t i = at;
  while (i < len)
    _invariant(body._length == len && i >= at && i <= len)
    _decreases(len - i)
  {
    uint8_t byte = body[i];
    if (byte != ' ' && (byte < 9U || byte > 13U)) break;
    i++;
  }
  return i;
}

/* The Rust front end tokenizes a bare first object key before checking its colon.
 * Return the offset when a word or a number starts where that colon belongs.
 * Zero leaves other grammar failures to the caller's existing diagnostic. */
static inline size_t femu_fs_json_missing_first_colon(_array const uint8_t *body, size_t len)
  _requires(body._length == len)
  _ensures(return == 0 || return < len)
{
  size_t open = femu_fs_json_frontend_ws(body, len, 0U);
  if (open == len || body[open] != '{') return 0U;
  size_t key = femu_fs_json_frontend_ws(body, len, open + 1U);
  if (key == len || !femu_fs_json_bare_letter(body[key])) return 0U;
  size_t end = key + 1U;
  while (end < len)
    _invariant(body._length == len && end > key && end <= len)
    _decreases(len - end)
  {
    if (!femu_fs_json_bare_letter(body[end]) && !femu_fs_json_digit(body[end])) break;
    end++;
  }

  /* The Rust lexer accepts a name beginning with a reserved word, and rejects the word itself as a key. */
  if (end - key == 4U &&
      ((body[key] == 't' && body[key + 1U] == 'r' && body[key + 2U] == 'u' && body[key + 3U] == 'e') ||
       (body[key] == 'n' && body[key + 1U] == 'u' && body[key + 2U] == 'l' && body[key + 3U] == 'l'))) return 0U;
  if (end - key == 5U && body[key] == 'f' && body[key + 1U] == 'a' && body[key + 2U] == 'l' &&
      body[key + 3U] == 's' && body[key + 4U] == 'e') return 0U;

  size_t separator = femu_fs_json_frontend_ws(body, len, end);
  if (separator == len) return 0U;
  uint8_t byte = body[separator];
  return femu_fs_json_bare_letter(byte) || femu_fs_json_digit(byte) || byte == '-' ? separator : 0U;
}

#define FEMU_FS_JSON_CARET_CONTEXT 20U

static inline size_t femu_fs_json_caret_start(size_t at)
  _ensures(return <= at && at - return <= 20)
  _ensures(((at <= 20) == (return == 0)))
{
  return at > FEMU_FS_JSON_CARET_CONTEXT ? at - FEMU_FS_JSON_CARET_CONTEXT : 0U;
}

static inline size_t femu_fs_json_caret_end(size_t at, size_t len)
  _requires(at <= len)
  _ensures(return >= at && return <= len && return - at <= 20)
  _ensures(((len - at <= 20) == (return == len)))
{
  return len - at > FEMU_FS_JSON_CARET_CONTEXT ? at + FEMU_FS_JSON_CARET_CONTEXT : len;
}

/* After femu_utf8_step rejects a scalar, consume the longest prefix that could
 * start a valid scalar. A lead byte that cannot start a scalar consumes one byte. */
static inline size_t femu_fs_json_invalid_utf8_prefix(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at < len)
  _ensures(return >= 1 && return <= 3 && return <= len - at)
{
  size_t remaining = len - at;
  uint8_t lead = body[at];
  if (remaining < 2U || lead < 0xE0U || lead > 0xF4U) return 1U;
  uint8_t second = body[at + 1U];
  uint8_t low = lead == 0xE0U ? 0xA0U : (lead == 0xF0U ? 0x90U : 0x80U);
  uint8_t high = lead == 0xEDU ? 0x9FU : (lead == 0xF4U ? 0x8FU : 0xBFU);
  if (second < low || second > high) return 1U;
  if (remaining < 3U || lead < 0xF0U) return 2U;
  uint8_t third = body[at + 2U];
  return third >= 0x80U && third <= 0xBFU ? 3U : 2U;
}

#endif
