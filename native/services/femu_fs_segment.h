#ifndef FEMU_FS_SEGMENT_H
#define FEMU_FS_SEGMENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fs_segment_escape(uint8_t byte)
  _ensures(return == (byte == 92 || byte == 96))
{
  return byte == 92U || byte == 96U;
}

#define FEMU_FS_SEG_ALPHA(c) ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c == 95)
#define FEMU_FS_SEG_DIGIT(c) (c >= 48 && c <= 57)

/* A segment that needs no backquotes: a letter or underscore, then letters, digits or underscores. */
static inline bool femu_fs_segment_simple(_array const uint8_t *seg, size_t len)
  _requires(len <= seg._length)
  _ensures(return == (len > 0 && _forall(size_t k, k < len ==> (FEMU_FS_SEG_ALPHA(seg[k]) || (FEMU_FS_SEG_DIGIT(seg[k]) && k > 0)))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= seg._length)
    _invariant(_forall(size_t k, k < i ==> (FEMU_FS_SEG_ALPHA(seg[k]) || (FEMU_FS_SEG_DIGIT(seg[k]) && k > 0))))
    _decreases(len - i)
  {
    uint8_t c = seg[i];
    bool alpha = (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || c == 95U;
    bool digit = c >= 48U && c <= 57U;
    if (!(alpha || (digit && i > 0U))) return false;
    i++;
  }
  return true;
}

_include_pulse(FemuFsQuote,
  let esc (c: FStar.UInt8.t) : nat = if FStar.UInt8.v c = 92 || FStar.UInt8.v c = 96 then 1 else 0

  let piece (c: FStar.UInt8.t) : Seq.seq FStar.UInt8.t =
    if esc c = 1 then Seq.append (Seq.create 1 92uy) (Seq.create 1 c) else Seq.create 1 c

  let rec prefix (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot (Seq.seq FStar.UInt8.t) (decreases i) =
    if i = 0 || i > Seq.length s then Seq.create 1 96uy else Seq.append (prefix s (i - 1)) (piece (Seq.index s (i - 1)))

  let rec escapes (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0 else escapes s (i - 1) + esc (Seq.index s (i - 1))

  let rec prefix_length (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (ensures i <= Seq.length s ==> Seq.length (prefix s i) == 1 + i + escapes s i) (decreases i) =
    if i = 0 || i > Seq.length s then () else prefix_length s (i - 1)

  let at (s: Seq.seq FStar.UInt8.t) (i: nat) (k: nat) : nat =
    if k < Seq.length (prefix s i) then FStar.UInt8.v (Seq.index (prefix s i) k) else 0

  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures prefix s (i + 1) == Seq.append (prefix s i) (piece (Seq.index s i))
                     /\ escapes s (i + 1) == escapes s i + esc (Seq.index s i)) = ()
)

#define FEMU_FS_QUOTE_ESC(s, i) ((_specint)_inline_pulse(FemuFsQuote.escapes (reveal val_##s) $((_specint)(i))))
#define FEMU_FS_QUOTE_AT(s, i, k) ((_specint)_inline_pulse(FemuFsQuote.at (reveal val_##s) $((_specint)(i)) $((_specint)(k))))

/* The backslashes and backquotes among the `len` bytes of a segment: each takes one more byte when it is quoted. */
static inline size_t femu_fs_segment_escapes(_array const uint8_t *seg, size_t len)
  _requires(len <= seg._length)
  _ensures((_specint)return == FEMU_FS_QUOTE_ESC(seg, len) && return <= len)
{
  size_t count = 0U;
  size_t i = 0U;
  _ghost_stmt(FemuFsQuote.prefix_length (reveal val_seg) 0);
  while (i < len)
    _invariant(i <= len && len <= seg._length && count <= i)
    _invariant((_specint)count == FEMU_FS_QUOTE_ESC(seg, i))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsQuote.step (reveal val_seg) (SizeT.v $(i)));
    size_t more = femu_fs_segment_escape(seg[i]) ? 1U : 0U;
    count = count + more;
    i++;
  }
  return count;
}

/* `seg` in backquotes, a backslash before each backslash or backquote: `1 + len + escapes` bytes of the prefix, then
 * the closing backquote. A quoted segment needs at most two bytes per input byte plus two delimiters. */
static inline size_t femu_fs_quote_segment(_array uint8_t *out, _array const uint8_t *seg, size_t len)
  _requires(len <= seg._length && (_specint)out._length >= 2 * (_specint)len + 2)
  _ensures(out._length == _old(out._length))
  _ensures((_specint)return == (_specint)len + 2 + FEMU_FS_QUOTE_ESC(seg, len))
  _ensures(_forall(size_t k, k + 1 < return ==> (_specint)out[k] == FEMU_FS_QUOTE_AT(seg, len, k)))
  _ensures(out[return - 1] == 96)
  _ensures(_forall(size_t k, (return <= k && k < out._length) ==> out[k] == _old(out[k])))
{
  _ghost_stmt(FemuFsQuote.prefix_length (reveal val_seg) 0);
  out[0] = 96U;
  size_t used = 1U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= seg._length && (_specint)out._length >= 2 * (_specint)len + 2)
    _invariant(out._length == _old(out._length))
    _invariant((_specint)used == 1 + (_specint)i + FEMU_FS_QUOTE_ESC(seg, i) && FEMU_FS_QUOTE_ESC(seg, i) <= (_specint)i)
    _invariant(_forall(size_t k, k < used ==> (_specint)out[k] == FEMU_FS_QUOTE_AT(seg, i, k)))
    _invariant(_forall(size_t k, (used <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsQuote.step (reveal val_seg) (SizeT.v $(i)));
    _ghost_stmt(FemuFsQuote.prefix_length (reveal val_seg) (SizeT.v $(i)));
    _ghost_stmt(FemuFsQuote.prefix_length (reveal val_seg) (SizeT.v $(i) + 1));
    uint8_t c = seg[i];
    if (femu_fs_segment_escape(c)) {
      out[used] = 92U;
      used++;
    }
    out[used] = c;
    used++;
    i++;
  }
  out[used] = 96U;
  used++;
  return used;
}
#endif
