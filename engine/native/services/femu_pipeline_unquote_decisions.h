#ifndef FEMU_PIPELINE_UNQUOTE_DECISIONS_H
#define FEMU_PIPELINE_UNQUOTE_DECISIONS_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An unescaped backtick contributes no byte. A backslash consumes the following byte, if there is one. */
_include_pulse(PipelineAlias,
  let byte (s: Seq.seq FStar.UInt8.t) (i: nat) : int =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0
  let step (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if byte s i = 92 && i + 1 < n then 2 else 1
  let rec remaining (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat)
    : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n then 0 else
    if byte s i = 96 then remaining s n (i + 1)
    else 1 + remaining s n (i + step s n i)
  let rec decoded (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) (j: int)
    : Tot int (decreases (if n > i then n - i else 0)) =
    if i >= n || j < 0 then 0 else
    if byte s i = 96 then decoded s n (i + 1) j
    else if j = 0 then byte s (i + step s n i - 1)
    else decoded s n (i + step s n i) (j - 1)
)

#define FEMU_ALIAS_REMAIN(i) ((_specint)_inline_pulse(PipelineAlias.remaining (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i))))
#define FEMU_ALIAS_LENGTH ((_specint)_inline_pulse(PipelineAlias.remaining (reveal val_s) (SizeT.v $(n)) 0))
#define FEMU_ALIAS_BYTE(j) ((_specint)_inline_pulse(PipelineAlias.decoded (reveal val_s) (SizeT.v $(n)) 0 (SizeT.v $(j))))
#define FEMU_ALIAS_TAIL(i, j, k) ((_specint)_inline_pulse(PipelineAlias.decoded (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)) (SizeT.v $(j) - SizeT.v $(k))))

static inline size_t fs_unquote_path(_array const uint8_t *s, size_t n, _array uint8_t *out)
  _requires(n <= s._length && n <= out._length)
  _ensures(return <= n && out._length == _old(out._length))
  _ensures((_specint)return == FEMU_ALIAS_LENGTH)
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == FEMU_ALIAS_BYTE(j)))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = 0U, used = 0U;
  while (i < n)
    _invariant(used <= i && i <= n && n <= s._length && n <= out._length)
    _invariant(out._length == _old(out._length))
    _invariant((_specint)used + FEMU_ALIAS_REMAIN(i) == FEMU_ALIAS_LENGTH)
    _invariant(_forall(size_t j, j < used ==> (_specint)out[j] == FEMU_ALIAS_BYTE(j)))
    _invariant(_forall(size_t j, used <= j ==> FEMU_ALIAS_BYTE(j) == FEMU_ALIAS_TAIL(i, j, used)))
    _invariant(_forall(size_t j, (used <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(n - i)
  {
    if (s[i] == 96U) {
      i++;
    } else {
      size_t escape = s[i] == 92U && i + 1U < n ? 1U : 0U;
      out[used] = s[i + escape];
      used++;
      i = i + 1U + escape;
    }
  }
  return used;
}

#undef FEMU_ALIAS_REMAIN
#undef FEMU_ALIAS_LENGTH
#undef FEMU_ALIAS_BYTE
#undef FEMU_ALIAS_TAIL
#endif
