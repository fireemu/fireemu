#ifndef FEMU_FN_CORE_ENV_H
#define FEMU_FN_CORE_ENV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The byte that a backslash escape of a double-quoted dotenv value stands for, or 0 when it is no escape. */
static inline uint8_t femu_fn_dotenv_escape(uint8_t c)
  _ensures(return == (c == 110 ? 10 : (c == 114 ? 13 : (c == 116 ? 9 : (c == 118 ? 11 :
                      ((c == 92 || c == 39 || c == 34) ? c : 0))))))
{
  if (c == 110U) return 10U;
  if (c == 114U) return 13U;
  if (c == 116U) return 9U;
  if (c == 118U) return 11U;
  if (c == 92U || c == 39U || c == 34U) return c;
  return 0U;
}

_include_pulse(FnCoreEnv,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: nat) : int =
    if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let subst (s: S.seq FStar.UInt8.t) (n: nat) (single: nat) (i: nat) : int =
    if single <> 0 || i + 1 >= n || at s i <> 92 then 0 else
    let c = at s (i + 1) in
    if c = 110 then 10 else if c = 114 then 13 else if c = 116 then 9 else if c = 118 then 11
    else if c = 92 || c = 39 || c = 34 then c else 0
  let rec cursor (s: S.seq FStar.UInt8.t) (n: nat) (single: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then 0 else
    let i = cursor s n single (k - 1) in i + (if subst s n single i = 0 then 1 else 2)
  let decoded (s: S.seq FStar.UInt8.t) (n: nat) (single: nat) (k: nat) : int =
    let i = cursor s n single k in let c = subst s n single i in if c = 0 then at s i else c
)

#define FEMU_FN_ENV_CURSOR(k) ((_specint)_inline_pulse(FnCoreEnv.cursor (reveal val_raw) (SizeT.v $(len)) (if $(single) then 1 else 0) (SizeT.v $(k))))
#define FEMU_FN_ENV_BYTE(k) ((_specint)_inline_pulse(FnCoreEnv.decoded (reveal val_raw) (SizeT.v $(len)) (if $(single) then 1 else 0) (SizeT.v $(k))))

/* Only recognized escapes consume two bytes. Unknown and trailing backslashes are copied literally. */
static inline size_t fn_unescape_dotenv_val(_array uint8_t *buf, _array const uint8_t *raw, size_t len, bool single)
  _requires(len < buf._length && len <= raw._length)
  _ensures(buf._length == _old(buf._length))
  _ensures(return <= len && buf[return] == 0 && FEMU_FN_ENV_CURSOR(return) == (_specint)len)
  _ensures(_forall(size_t k, k < return ==> (_specint)buf[k] == FEMU_FN_ENV_BYTE(k)))
  _ensures(_forall(size_t k, (return < k && k < buf._length) ==> buf[k] == _old(buf[k])))
{
  size_t i = 0U;
  size_t w = 0U;
  while (i < len)
    _invariant(buf._length == _old(buf._length) && len < buf._length && len <= raw._length)
    _invariant(w <= i && i <= len && FEMU_FN_ENV_CURSOR(w) == (_specint)i)
    _invariant(_forall(size_t k, k < w ==> (_specint)buf[k] == FEMU_FN_ENV_BYTE(k)))
    _invariant(_forall(size_t k, (w <= k && k < buf._length) ==> buf[k] == _old(buf[k])))
    _decreases(len - i)
  {
    uint8_t c = raw[i];
    uint8_t replacement = 0U;
    if (!single && c == 92U && len - i > 1U) replacement = femu_fn_dotenv_escape(raw[i + 1U]);
    _assert(i < len && (_specint)replacement == (_specint)_inline_pulse(FnCoreEnv.subst (reveal val_raw) (SizeT.v $(len)) (if $(single) then 1 else 0) (SizeT.v $(i))));
    buf[w] = replacement == 0U ? c : replacement;
    i += replacement == 0U ? 1U : 2U;
    w++;
  }
  buf[w] = 0U;
  return w;
}

#undef FEMU_FN_ENV_CURSOR
#undef FEMU_FN_ENV_BYTE
#endif
