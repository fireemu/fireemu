#ifndef FEMU_FN_CORE_TEXT_H
#define FEMU_FN_CORE_TEXT_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Append bytes up to the last slot and leave a terminator there, even when the source contains an embedded zero. */
static inline size_t fn_append_lit(_array char *dst, size_t pos, size_t cap, _array const char *src, size_t len)
  _requires(cap <= dst._length && len <= src._length)
  _requires(cap == 0 ? pos == 0 : pos < cap)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (cap == 0 ? 0 : (len < cap - pos ? pos + len : cap - 1)))
  _ensures(pos <= return && (cap == 0 || (return < cap && dst[return] == 0)))
  _ensures(_forall(size_t k, (pos <= k && k < return) ==> dst[k] == src[k - pos]))
  _ensures(_forall(size_t k, (k < dst._length && (cap == 0 || k < pos || k > return)) ==> dst[k] == _old(dst[k])))
{
  if (cap == 0U) return 0U;
  size_t end = len < cap - pos ? pos + len : cap - 1U;
  size_t i = pos;
  while (i < end)
    _invariant(dst._length == _old(dst._length) && cap <= dst._length && len <= src._length)
    _invariant(end == (len < cap - pos ? pos + len : cap - 1))
    _invariant(pos <= i && i <= end && end < cap && end - pos <= len)
    _invariant(_forall(size_t k, (pos <= k && k < i) ==> dst[k] == src[k - pos]))
    _invariant(_forall(size_t k, (k < dst._length && (k < pos || k >= i)) ==> dst[k] == _old(dst[k])))
    _decreases(end - i)
  {
    dst[i] = src[i - pos];
    i++;
  }
  dst[end] = 0;
  return end;
}

/* Copy into a fixed field of a parsed pattern, manifest or event. An empty field still needs its terminator. */
static inline void fn_copy_cstr(_array char *dst, size_t cap, _array const char *src, size_t len)
  _requires(cap <= dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(cap > 0 ==> dst[len < cap ? len : cap - 1] == 0)
  _ensures(_forall(size_t k, (k < len && k + 1 < cap) ==> dst[k] == src[k]))
  _ensures(_forall(size_t k, (k < dst._length && (k >= cap || k > len)) ==> dst[k] == _old(dst[k])))
{
  if (cap == 0U) return;
  size_t n = len < cap ? len : cap - 1U;
  size_t i = 0U;
  while (i < n)
    _invariant(dst._length == _old(dst._length) && cap <= dst._length && len <= src._length)
    _invariant(n == (len < cap ? len : cap - 1))
    _invariant(i <= n && n < cap && n <= len)
    _invariant(_forall(size_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(size_t k, (i <= k && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(n - i)
  {
    dst[i] = src[i];
    i++;
  }
  dst[n] = 0;
}

_include_pulse(FnCoreText,
  let width (v: nat) : pos =
    if v < 10 then 1 else if v < 100 then 2 else if v < 1000 then 3 else if v < 10000 then 4 else if v < 100000 then 5
    else if v < 1000000 then 6 else if v < 10000000 then 7 else if v < 100000000 then 8 else if v < 1000000000 then 9
    else if v < 10000000000 then 10 else if v < 100000000000 then 11 else if v < 1000000000000 then 12
    else if v < 10000000000000 then 13 else if v < 100000000000000 then 14 else if v < 1000000000000000 then 15
    else if v < 10000000000000000 then 16 else if v < 100000000000000000 then 17 else if v < 1000000000000000000 then 18
    else if v < 10000000000000000000 then 19 else 20
  let rec drop_digits (v: nat) (n: int) : Tot nat (decreases (if n > 0 then n else 0)) =
    if n <= 0 then v else drop_digits v (n - 1) / 10
  let digit (v: nat) (i: int) : int = 48 + drop_digits v (width v - 1 - i) % 10
  let after (v: nat) (start cap: int) : int =
    if cap = 0 then 0 else if start + width v < cap then start + width v else cap - 1
  let seq_start (v: nat) (cap: int) : int =
    let last = after v 4 cap in if last + 1 < cap then last + 1 else last
)

/* The decimal digits of `v` (1 for 0). */
static inline uint32_t femu_fn_decimal_width(uint64_t v)
  _ensures((_specint)return == (_specint)_inline_pulse(FnCoreText.width (UInt64.v $(v))))
  _ensures(1 <= return && return <= 20)
{
  if (v < 10U) return 1U;
  if (v < 100U) return 2U;
  if (v < 1000U) return 3U;
  if (v < 10000U) return 4U;
  if (v < 100000U) return 5U;
  if (v < 1000000U) return 6U;
  if (v < 10000000U) return 7U;
  if (v < 100000000U) return 8U;
  if (v < 1000000000U) return 9U;
  if (v < 10000000000ULL) return 10U;
  if (v < 100000000000ULL) return 11U;
  if (v < 1000000000000ULL) return 12U;
  if (v < 10000000000000ULL) return 13U;
  if (v < 100000000000000ULL) return 14U;
  if (v < 1000000000000000ULL) return 15U;
  if (v < 10000000000000000ULL) return 16U;
  if (v < 100000000000000000ULL) return 17U;
  if (v < 1000000000000000000ULL) return 18U;
  if (v < 10000000000000000000ULL) return 19U;
  return 20U;
}

#define FEMU_FN_DIGIT_AT(value, i) ((_specint)_inline_pulse(FnCoreText.digit (UInt64.v $(value)) (i)))
#define FEMU_FN_AFTER_DIGITS(value, start, cap) ((_specint)_inline_pulse(FnCoreText.after (UInt64.v $(value)) (start) (SizeT.v $(cap))))

/* Write digits from right to left, skipping the low digits that would lie beyond the terminator. */
static inline size_t fn_append_u64_dec(_array char *dst, size_t pos, size_t cap, uint64_t v)
  _requires(cap <= dst._length && (cap == 0 ? pos == 0 : pos < cap))
  _ensures(dst._length == _old(dst._length))
  _ensures((_specint)return == FEMU_FN_AFTER_DIGITS(v, SizeT.v $(pos), cap))
  _ensures(pos <= return && (cap == 0 || (return < cap && dst[return] == 0)))
  _ensures(_forall(_specint j, (pos <= j && j < return) ==> (_specint)dst[j] == FEMU_FN_DIGIT_AT(v, $(j) - SizeT.v $(pos))))
  _ensures(_forall(size_t j, (j < dst._length && (cap == 0 || j < pos || j > return)) ==> dst[j] == _old(dst[j])))
{
  if (cap == 0U) return 0U;
  size_t width = (size_t)femu_fn_decimal_width(v);
  size_t n = width < cap - pos ? width : cap - pos - 1U;
  uint64_t q = v;
  size_t k = width;
  while (k > 0U)
    _invariant(dst._length == _old(dst._length) && cap <= dst._length && pos < cap)
    _invariant((_specint)width == (_specint)_inline_pulse(FnCoreText.width (UInt64.v $(v))))
    _invariant(k <= width && width <= 20 && n <= width && n < cap - pos)
    _invariant(n == (width < cap - pos ? width : cap - pos - 1))
    _invariant((_specint)q == (_specint)_inline_pulse(FnCoreText.drop_digits (UInt64.v $(v)) (SizeT.v $(width) - SizeT.v $(k))))
    _invariant(_forall(_specint j, ((_specint)pos + k <= j && j < pos + n) ==> (_specint)dst[j] == FEMU_FN_DIGIT_AT(v, $(j) - SizeT.v $(pos))))
    _invariant(_forall(size_t j, (j < dst._length && (j < (_specint)pos + k || j >= pos + n)) ==> dst[j] == _old(dst[j])))
    _decreases(k)
  {
    k--;
    if (k < n) dst[pos + k] = (char)(48U + q % 10U);
    q /= 10U;
  }
  dst[pos + n] = 0;
  return pos + n;
}

/* A short field becomes empty. Otherwise the field contains the fitting prefix of inv-<epoch>-<sequence>. */
static inline size_t fn_format_invocation_id(_array char *out, size_t cap, uint64_t epoch, uint64_t seq)
  _requires(cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(cap < 8 ==> return == 0)
  _ensures(cap != 0 ==> (return < cap && out[return] == 0))
  _ensures(cap >= 8 ==> (out[0] == 105 && out[1] == 110 && out[2] == 118 && out[3] == 45))
  _ensures(cap >= 8 ==> (_specint)return == FEMU_FN_AFTER_DIGITS(seq, FnCoreText.seq_start (UInt64.v $(epoch)) (SizeT.v $(cap)), cap))
  _ensures(_forall(_specint j, (cap >= 8 && 4 <= j && j < FEMU_FN_AFTER_DIGITS(epoch, 4, cap)) ==> (_specint)out[j] == FEMU_FN_DIGIT_AT(epoch, $(j) - 4)))
  _ensures(_forall(_specint j, (cap >= 8 && j == FEMU_FN_AFTER_DIGITS(epoch, 4, cap) && j < return) ==> out[j] == 45))
  _ensures(_forall(_specint j, (cap >= 8 && (_specint)_inline_pulse(FnCoreText.seq_start (UInt64.v $(epoch)) (SizeT.v $(cap))) <= j && j < return) ==>
                                (_specint)out[j] == FEMU_FN_DIGIT_AT(seq, $(j) - FnCoreText.seq_start (UInt64.v $(epoch)) (SizeT.v $(cap)))))
  _ensures(_forall(size_t j, (j < out._length && (cap == 0 || j > return)) ==> out[j] == _old(out[j])))
{
  if (cap < 8U) {
    if (cap > 0U) out[0] = 0;
    return 0U;
  }
  out[0] = 'i';
  out[1] = 'n';
  out[2] = 'v';
  out[3] = '-';
  size_t pos = fn_append_u64_dec(out, 4U, cap, epoch);
  if (pos + 1U < cap) {
    out[pos] = '-';
    pos++;
  }
  return fn_append_u64_dec(out, pos, cap, seq);
}

#endif
