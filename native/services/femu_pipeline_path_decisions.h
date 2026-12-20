#ifndef FEMU_PIPELINE_PATH_DECISIONS_H
#define FEMU_PIPELINE_PATH_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An escaped byte is data even when it equals the active delimiter. A terminal backslash is its own byte. */
_include_pulse(PipelinePath,
  let byte (s: Seq.seq FStar.UInt8.t) (i: nat) : int =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0
  let width (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if byte s i = 92 && i + 1 < n then 2 else 1
  let rec stop (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (delimiter: int)
    : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n || byte s i = delimiter then i else stop s n (i + width s n i) delimiter
  let rec matches (s: Seq.seq FStar.UInt8.t) (hi: nat) (i: nat) (key: Seq.seq FStar.UInt8.t) (len: nat) (j: nat)
    : Tot int (decreases (if hi > i then hi - i else 0)) =
    if i >= hi then (if j = len then 1 else 0) else
    if j < len && byte s (i + width s hi i - 1) = byte key j then matches s hi (i + width s hi i) key len (j + 1)
    else 0
);

#define FEMU_PATH_STOP(i) ((_specint)_inline_pulse(PipelinePath.stop (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)) (FStar.UInt8.v $(delimiter))))
#define FEMU_PATH_MATCH(i, j) ((_specint)_inline_pulse(PipelinePath.matches (reveal val_s) (SizeT.v $(hi)) (SizeT.v $(i)) (reveal val_key) (SizeT.v $(len)) (SizeT.v $(j))))
#define FEMU_PATH_WHOLE ((_specint)_inline_pulse(PipelinePath.matches (reveal val_s) (SizeT.v $(hi)) (SizeT.v $(lo)) (reveal val_key) (SizeT.v $(len)) 0))

/* Find the unescaped closing quote or dot once per segment, independently of the number of map entries. */
static inline size_t femu_path_raw_end(_array const uint8_t *s, size_t n, size_t start, uint8_t delimiter)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> s[return] == delimiter)
  _ensures((_specint)return == FEMU_PATH_STOP(start))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(FEMU_PATH_STOP(start) == FEMU_PATH_STOP(i))
    _decreases(n - i)
  {
    if (s[i] == delimiter) return i;
    size_t escape = s[i] == 92U && i + 1U < n ? 1U : 0U;
    i = i + 1U + escape;
  }
  return i;
}

/* Skip a closing quote and the separator without advancing past the input. */
static inline size_t femu_path_next(size_t hi, size_t n, bool quoted)
  _requires(hi <= n)
  _ensures(return <= n && (hi < n ==> return > hi))
  _ensures(return == (hi == n ? n : quoted && hi + 1 < n ? hi + 2 : hi + 1))
{
  if (hi == n) return n;
  return quoted && hi + 1U < n ? hi + 2U : hi + 1U;
}

/* Compare the decoded segment to a key without allocating the decoded bytes. */
static inline bool femu_path_key_matches(_array const uint8_t *s, size_t lo, size_t hi, _array const uint8_t *key, size_t len)
  _requires(lo <= hi && hi <= s._length && len <= key._length)
  _ensures(return == (FEMU_PATH_WHOLE == 1))
{
  size_t i = lo, j = 0U;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && j <= len && len <= key._length)
    _invariant(FEMU_PATH_WHOLE == FEMU_PATH_MATCH(i, j))
    _decreases(hi - i)
  {
    size_t escape = s[i] == 92U && i + 1U < hi ? 1U : 0U;
    if (j == len || s[i + escape] != key[j]) return false;
    i = i + 1U + escape;
    j++;
  }
  return j == len;
}

#undef FEMU_PATH_STOP
#undef FEMU_PATH_MATCH
#undef FEMU_PATH_WHOLE
#endif
