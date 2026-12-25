#ifndef FEMU_SVC_IDENTITY_H
#define FEMU_SVC_IDENTITY_H

#include "femu_svc_buffer.h"
#include "femu_svc_denial.h"

_include_pulse(SvcAcceptedDraws,
  let rec count (s: Seq.seq FStar.UInt8.t) (n i: nat)
    : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= Seq.length s then 0
    else (if FStar.UInt8.v (Seq.index s i) < 248 then 1 else 0) + count s n (i + 1)
)
#define FEMU_SVC_ACCEPTED(pos) ((_specint)_inline_pulse(SvcAcceptedDraws.count (reveal val_draws) (SizeT.v $(length)) $((_specint)(pos))))
#define FEMU_SVC_ID_CHAR(x) ((48 <= (x) && (x) <= 57) || (65 <= (x) && (x) <= 90) || (97 <= (x) && (x) <= 122))

/* One random draw never displaces an earlier accepted character. A round stops at the first complete identifier. */
static inline size_t femu_svc_fill_id(_array const uint8_t *draws, size_t length, _array uint8_t *out, size_t used)
  _requires(length <= draws._length && used <= 20 && out._length >= 20)
  _ensures(used <= return && return <= 20)
  _ensures((_specint)return == ((_specint)used + FEMU_SVC_ACCEPTED(0) > 20 ? 20 : (_specint)used + FEMU_SVC_ACCEPTED(0)))
  _ensures(_forall(size_t j, (used <= j && j < return) ==> FEMU_SVC_ID_CHAR(out[j])))
  _ensures(_forall(size_t j, (j < used || (return <= j && j < out._length)) ==> out[j] == _old(out[j])))
{
  size_t filled = used;
  size_t i = 0U;
  while (i < length && filled < 20U)
    _invariant(i <= length && length <= draws._length && used <= filled && filled <= 20)
    _invariant(out._length >= 20 && out._length == _old(out._length))
    _invariant((_specint)filled + FEMU_SVC_ACCEPTED(i) == (_specint)used + FEMU_SVC_ACCEPTED(0))
    _invariant(_forall(size_t j, (used <= j && j < filled) ==> FEMU_SVC_ID_CHAR(out[j])))
    _invariant(_forall(size_t j, (j < used || (filled <= j && j < out._length)) ==> out[j] == _old(out[j])))
    _decreases(length - i)
  {
    uint8_t c = femu_svc_auto_char(draws[i]);
    if (c != 0U) {
      out[filled] = c;
      filled++;
    }
    i++;
  }
  return filled;
}

#define FEMU_SVC_UUID_POS(i) (2 * (i) + ((i) < 4 ? 0 : (i) < 6 ? 1 : (i) < 8 ? 2 : (i) < 10 ? 3 : 4))

/* Convert all sixteen UUID octets to lowercase hex. The version and variant are fixed before formatting. */
static inline void femu_svc_uuid_text(_array const uint8_t *bytes, _array uint8_t *out)
  _requires(bytes._length >= 16 && out._length >= 36)
  _ensures(out[8] == 45 && out[13] == 45 && out[18] == 45 && out[23] == 45)
  _ensures(_forall(size_t j, j < 16 ==>
           (_specint)out[FEMU_SVC_UUID_POS(j)] == FEMU_SVC_PRINT_HEX(bytes[j] / 16) &&
           (_specint)out[FEMU_SVC_UUID_POS(j) + 1] == FEMU_SVC_PRINT_HEX(bytes[j] % 16)))
  _ensures(_forall(size_t j, (36 <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = 0U;
  size_t at = 0U;
  while (i < 16U)
    _invariant(i <= 16 && bytes._length >= 16 && out._length >= 36 && out._length == _old(out._length))
    _invariant(at == FEMU_SVC_UUID_POS(i))
    _invariant(i >= 4 ==> out[8] == 45)
    _invariant(i >= 6 ==> out[13] == 45)
    _invariant(i >= 8 ==> out[18] == 45)
    _invariant(i >= 10 ==> out[23] == 45)
    _invariant(_forall(size_t j, j < i ==>
               (_specint)out[FEMU_SVC_UUID_POS(j)] == FEMU_SVC_PRINT_HEX(bytes[j] / 16) &&
               (_specint)out[FEMU_SVC_UUID_POS(j) + 1] == FEMU_SVC_PRINT_HEX(bytes[j] % 16)))
    _invariant(_forall(size_t j, (36 <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(16 - i)
  {
    uint8_t c = bytes[i];
    out[at] = femu_svc_diagnostic_hex((uint8_t)(c / 16U));
    out[at + 1U] = femu_svc_diagnostic_hex((uint8_t)(c % 16U));
    at += 2U;
    i++;
    if (i == 4U || i == 6U || i == 8U || i == 10U) {
      out[at] = 45U;
      at++;
    }
  }
}

#endif
