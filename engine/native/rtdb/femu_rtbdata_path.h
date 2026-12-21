#ifndef FEMU_RTBDATA_PATH_H
#define FEMU_RTBDATA_PATH_H

#include "femu_rtdb_path.h"
#include "femu_rtdb_path_scan.h"

/* A key starts at each non-slash immediately after a separator or at the beginning. */
_include_pulse(RtbdataPath,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 47
  let rec keys (s: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else keys s (n - 1) + (if (n = 1 || byte s (n - 2) = 47) && byte s (n - 1) <> 47 then 1 else 0)
  let rec bytes (s: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 then 0
    else bytes s (n - 1) + (if byte s (n - 1) <> 47 then 1 else 0)
);

#define RTBDATA_PATH_KEYS(n) (_specint)_inline_pulse(RtbdataPath.keys (reveal val_text) (SizeT.v $(n)))
#define RTBDATA_PATH_BYTES(n) (_specint)_inline_pulse(RtbdataPath.bytes (reveal val_text) (SizeT.v $(n)))

/* Count both the keys and their bytes before checking placement of the last key. */
static inline size_t rtbdata_path_measure(_array const uint8_t *text, size_t len, _out size_t *key_bytes)
  _requires(text._length == len)
  _ensures(return == RTBDATA_PATH_KEYS(len) && *key_bytes == RTBDATA_PATH_BYTES(len))
  _ensures(return <= *key_bytes && *key_bytes <= len)
{
  size_t count = 0U;
  size_t used = 0U;
  uint8_t previous = '/';
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len == text._length && count <= used && used <= i)
    _invariant(previous == (i == 0 ? 47 : text[i - 1]))
    _invariant(count == RTBDATA_PATH_KEYS(i) && used == RTBDATA_PATH_BYTES(i))
    _decreases(len - i)
  {
    uint8_t current = text[i];
    if (current != '/') {
      used++;
      if (previous == '/') count++;
    }
    previous = current;
  }
  *key_bytes = used;
  return count;
}

/* The start of the requested key, or len when the key does not exist. */
static inline size_t rtbdata_path_key_start(_array const uint8_t *text, size_t len, size_t index)
  _requires(text._length == len)
  _ensures(return <= len)
  _ensures(return == len ==> RTBDATA_PATH_KEYS(len) <= index)
  _ensures(return < len ==> (text[return] != 47 && (return == 0 || text[return - 1] == 47) && RTBDATA_PATH_KEYS(return) == index))
{
  size_t count = 0U;
  uint8_t previous = '/';
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len == text._length && count <= i && count <= index)
    _invariant(previous == (i == 0 ? 47 : text[i - 1]))
    _invariant(count == RTBDATA_PATH_KEYS(i))
    _decreases(len - i)
  {
    uint8_t current = text[i];
    if (current != '/' && previous == '/') {
      if (count == index) return i;
      count++;
    }
    previous = current;
  }
  return len;
}

/* Ordinary keys still need the UTF-8 and forbidden-character checks. Reserved keys instead have a position rule. */
static inline femu_rtdb_err_t rtbdata_path_reserved(_array const uint8_t *key, size_t len, bool first, bool last,
                                                    _out bool *ordinary)
  _requires(key._length == len)
  _ensures(*ordinary == !((len == 5 && FEMU_RTDB_PATH_INFO_AT(key, 0)) || (len == 9 && FEMU_RTDB_PATH_PRIORITY_AT(key, 0))))
  _ensures(return == (((len == 5 && FEMU_RTDB_PATH_INFO_AT(key, 0) && !first) ||
                        (len == 9 && FEMU_RTDB_PATH_PRIORITY_AT(key, 0) && !last)) ? FEMU_RTDB_ERR_INVALID_PATH : FEMU_RTDB_OK))
{
  bool info = len == 5U && key[0] == '.' && key[1] == 'i' && key[2] == 'n' && key[3] == 'f' && key[4] == 'o';
  bool priority = len == 9U && key[0] == '.' && key[1] == 'p' && key[2] == 'r' && key[3] == 'i' && key[4] == 'o' &&
                  key[5] == 'r' && key[6] == 'i' && key[7] == 't' && key[8] == 'y';
  *ordinary = !info && !priority;
  if ((info && !first) || (priority && !last)) return FEMU_RTDB_ERR_INVALID_PATH;
  return FEMU_RTDB_OK;
}

/* Clamp the caller's bound as well as checking the separators. Neither argument is truncated before the check. */
static inline bool rtbdata_path_fits(size_t bytes, size_t count, uint32_t limit)
  _ensures(return == (((_specint)bytes + (count == 0 ? 0 : (_specint)count - 1) <= (_specint)limit) &&
                      ((_specint)bytes + (count == 0 ? 0 : (_specint)count - 1) <= 768)))
{
  if (bytes > FEMU_RTDB_MAX_PATH_BYTES || count > FEMU_RTDB_MAX_PATH_BYTES + 1U) return false;
  size_t total = bytes + (count == 0U ? 0U : count - 1U);
  return total <= FEMU_RTDB_MAX_PATH_BYTES && total <= limit;
}

/* Plan either a path join or the addition of a single key. A separator is needed only between nonempty texts. */
static inline bool rtbdata_join_plan(size_t base, size_t relative, size_t cap, _out size_t *start, _out size_t *total)
  _ensures(return == ((_specint)base + (_specint)relative + (base > 0 && relative > 0 ? 1 : 0) <= (_specint)cap))
  _ensures(return ==> (*start == base + (base > 0 && relative > 0 ? 1 : 0) && *total == *start + relative && *total <= cap))
  _ensures(!return ==> (*start == 0 && *total == 0))
{
  *start = 0U;
  *total = 0U;
  if (base > cap || relative > cap - base) return false;
  size_t offset = base;
  if (base > 0U && relative > 0U) {
    if (relative == cap - base) return false;
    offset++;
  }
  *start = offset;
  *total = offset + relative;
  return true;
}

#endif
