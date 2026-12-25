#ifndef FEMU_SVC_FORM_CODEC_H
#define FEMU_SVC_FORM_CODEC_H

#include "femu_svc_query.h"
#include "femu_svc_ascii.h"

/* Offset j is the first source byte of decoded octet j. A malformed escape is the first octet with value -1. */
/* Keep the F* type name intact under C11's stdbool macro. */
#pragma push_macro("bool")
#undef bool
_include_pulse(SvcFormOutput,
  let hex (c: nat) : int =
    if c >= 48 && c <= 57 then c - 48
    else if c >= 65 && c <= 70 then c - 55
    else if c >= 97 && c <= 102 then c - 87
    else -1

  let rec offset (s: Seq.seq FStar.UInt8.t) (j: nat) : Tot nat (decreases j) =
    if j = 0 then 0 else
    let i = offset s (j - 1) in
    if i < Seq.length s && FStar.UInt8.v (Seq.index s i) = 37 then i + 3 else i + 1

  let octet (s: Seq.seq FStar.UInt8.t) (len: nat) (plus: bool) (j: nat) : int =
    let i = offset s j in
    if i >= len || len > Seq.length s then -1 else
    let c = FStar.UInt8.v (Seq.index s i) in
    if c <> 37 then (if plus && c = 43 then 32 else c)
    else if i + 2 >= len then -1
    else let a = hex (FStar.UInt8.v (Seq.index s (i + 1))) in
         let b = hex (FStar.UInt8.v (Seq.index s (i + 2))) in
         if a < 0 || b < 0 then -1 else a * 16 + b
)
#pragma pop_macro("bool")
#define FEMU_SVC_INPUT(j) ((_specint)_inline_pulse(SvcFormOutput.offset (reveal val_s) (SizeT.v $(j))))
#define FEMU_SVC_OCTET(j) ((_specint)_inline_pulse(SvcFormOutput.octet (reveal val_s) (SizeT.v $(len)) $(plus) (SizeT.v $(j))))

static inline bool femu_svc_decode_form(_array const uint8_t *s, size_t len, bool plus, _array uint8_t *out,
                                         _out size_t *written)
  _requires(len <= s._length && len <= out._length)
  _ensures(*written <= len && FEMU_SVC_INPUT(*written) <= len)
  _ensures(return == (FEMU_SVC_INPUT(*written) == len))
  _ensures(!return ==> FEMU_SVC_OCTET(*written) == -1)
  _ensures(_forall(size_t j, j < *written ==> (_specint)out[j] == FEMU_SVC_OCTET(j)))
  _ensures(_forall(size_t j, (*written <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  *written = 0U;
  size_t i = 0U;
  size_t o = 0U;
  while (i < len)
    _invariant(o <= i && i <= len && len <= s._length && len <= out._length)
    _invariant((_specint)i == FEMU_SVC_INPUT(o) && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < o ==> (_specint)out[j] == FEMU_SVC_OCTET(j)))
    _invariant(_forall(size_t j, (o <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    int c = femu_svc_form_octet(s, i, len, plus);
    if (c < 0) {
      *written = o;
      return false;
    }
    out[o] = (uint8_t)c;
    o++;
    i += s[i] == 37U ? 3U : 1U;
  }
  *written = o;
  return true;
}

#define FEMU_SVC_LITERAL(c) ((65 <= (c) && (c) <= 90) || (97 <= (c) && (c) <= 122) || (48 <= (c) && (c) <= 57) || \
                             (c) == 45 || (c) == 95 || (c) == 46 || (c) == 126)
#define FEMU_SVC_HEX_CHAR(c) ((_specint)(c) + ((c) < 10 ? 48 : 55))

/* Emit a literal unreserved byte or the exact uppercase escape. */
static inline size_t femu_svc_encode_form_byte(_array uint8_t *out, uint8_t c)
  _requires(out._length >= 3)
  _ensures(return == (FEMU_SVC_LITERAL(c) ? 1 : 3))
  _ensures(out[0] == (return == 1 ? c : 37))
  _ensures(return == 3 ==> (_specint)out[1] == FEMU_SVC_HEX_CHAR(c / 16) &&
                           (_specint)out[2] == FEMU_SVC_HEX_CHAR(c % 16))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  if (femu_svc_unreserved(c)) {
    out[0] = c;
    return 1U;
  }
  out[0] = 37U;
  out[1] = femu_svc_upper_hex((uint8_t)(c / 16U));
  out[2] = femu_svc_upper_hex((uint8_t)(c % 16U));
  return 3U;
}

/* The first equals sign separates the key. The empty tail of a key without '=' has no source pointer. */
static inline size_t femu_svc_form_value(_array const uint8_t *s, size_t len, _out size_t *key_end)
  _requires(len <= s._length)
  _ensures(*key_end <= return && return <= len)
  _ensures(return == (*key_end == len ? len : *key_end + 1))
  _ensures(*key_end < len ==> s[*key_end] == 61)
  _ensures(_forall(size_t j, j < *key_end ==> s[j] != 61))
{
  size_t split = femu_svc_find(s, 0U, len, 61U);
  *key_end = split;
  return split == len ? len : split + 1U;
}

#endif
