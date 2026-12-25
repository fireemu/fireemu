#ifndef FEMU_UI_ASSET_RENDER_H
#define FEMU_UI_ASSET_RENDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A single zlib call must fit both uInt counters and consume exactly one complete member. */
static inline bool femu_ui_inflate_fits(size_t stored, size_t raw, size_t limit)
  _ensures(return == (stored <= limit && raw <= limit))
{
  return stored <= limit && raw <= limit;
}

static inline bool femu_ui_inflate_complete(bool ended, size_t remaining, size_t written, size_t expected)
  _ensures(return == (ended && remaining == 0 && written == expected))
{
  return ended && remaining == 0U && written == expected;
}

/* Each '<' is replaced by the six bytes of "\u003c". The script wrapper contributes 48 bytes. */
static inline bool femu_ui_index_length(size_t page, size_t nonce, size_t json, size_t escaped, size_t limit, _out size_t *total)
  _ensures(return == ((_specint)page + nonce + json + (_specint)escaped * 5 + 48 <= limit))
  _ensures(return ==> (_specint)*total == (_specint)page + nonce + json + (_specint)escaped * 5 + 48)
  _ensures(!return ==> *total == 0)
{
  *total = 0U;
  if (limit < 48U || page > limit - 48U) return false;
  size_t n = page + 48U;
  if (nonce > limit - n) return false;
  n += nonce;
  if (json > limit - n) return false;
  n += json;
  if (escaped > (limit - n) / 5U) return false;
  *total = n + 5U * escaped;
  return true;
}

_include_pulse(UiConfigEscapes,
  module S = FStar.Seq
  let rec count (s: S.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > S.length s then 0
    else count s (n - 1) + (if S.index s (n - 1) = 60uy then 1 else 0)
)

static inline size_t femu_ui_config_escapes(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == UiConfigEscapes.count (reveal val_s) (SizeT.v $(len))))
{
  size_t count = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(count <= i && i <= len && len <= s._length)
    _invariant((_Bool)_inline_pulse(SizeT.v $(count) == UiConfigEscapes.count (reveal val_s) (SizeT.v $(i))))
    _decreases(len - i)
  {
    if (s[i] == '<') count++;
    i++;
  }
  return count;
}

#define FEMU_UI_CLOSE_AT(s, i) ((s)[i] == 60 && (s)[(i) + 1] == 47 && (s)[(i) + 2] == 104 && (s)[(i) + 3] == 101 && \
                                (s)[(i) + 4] == 97 && (s)[(i) + 5] == 100 && (s)[(i) + 6] == 62)

/* A missing </head> and a tag at offset zero both insert the script at the beginning. */
static inline size_t femu_ui_script_offset(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> (len - return >= 7 && FEMU_UI_CLOSE_AT(s, return)))
  _ensures(_forall(size_t j, j < return ==> !FEMU_UI_CLOSE_AT(s, j)))
  _ensures(return == 0 ==> (len < 7 || FEMU_UI_CLOSE_AT(s, 0) ||
           _forall(size_t k, k <= len - 7 ==> !FEMU_UI_CLOSE_AT(s, k))))
{
  if (len < 7U) return 0U;
  size_t i = 0U;
  while (i <= len - 7U)
    _invariant(7 <= len && len <= s._length && i <= len - 6)
    _invariant(_forall(size_t j, j < i ==> !FEMU_UI_CLOSE_AT(s, j)))
    _decreases(len - i)
  {
    if (FEMU_UI_CLOSE_AT(s, i)) return i;
    i++;
  }
  return 0U;
}
#undef FEMU_UI_CLOSE_AT

/* Append only when the complete section fits. On failure both the cursor and all bytes stay unchanged. */
static inline bool femu_ui_append_section(_array uint8_t *out, size_t cap, size_t *at, _array const uint8_t *s, size_t n)
  _requires(cap <= out._length && n <= s._length && *at <= cap)
  _ensures(return == (n <= cap - _old(*at)))
  _ensures(*at <= cap && *at == (return ? _old(*at) + n : _old(*at)))
  _ensures(_forall(size_t k, k < out._length && (k < _old(*at) || k >= *at) ==> out[k] == _old(out[k])))
  _ensures(return ==> _forall(size_t j, j < n ==> out[_old(*at) + j] == s[j]))
{
  size_t start = *at;
  if (n > cap - start) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= s._length && cap <= out._length)
    _invariant(start == _old(*at) && start <= cap && n <= cap - start)
    _invariant(_forall(size_t j, j < i ==> out[start + j] == s[j]))
    _invariant(_forall(size_t k, k < out._length && (k < start || k >= start + i) ==> out[k] == _old(out[k])))
    _decreases(n - i)
  {
    out[start + i] = s[i];
    i++;
  }
  *at = start + n;
  return true;
}

#endif
