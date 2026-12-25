#ifndef FEMU_SVC_PAYLOAD_H
#define FEMU_SVC_PAYLOAD_H

#include "femu_slice.h"
#include "femu_svc_bytes.h"

_include_pulse(SvcSextets,
  let rec count (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 || i > Seq.length s then 0
    else let c = FStar.UInt8.v (Seq.index s (i - 1)) in
         count s (i - 1) +
         (if (65 <= c && c <= 90) || (97 <= c && c <= 122) || (48 <= c && c <= 57) ||
             c = 43 || c = 45 || c = 47 || c = 95 then 1 else 0)
)
#define FEMU_SVC_SEXTETS(n) ((_specint)_inline_pulse(SvcSextets.count (reveal val_s) (SizeT.v $(n))))

/* After syntax validation, count six bits per alphabet byte. Padding and line breaks do not advance the accumulator. */
static inline size_t femu_svc_unpack_bytes(_array const uint8_t *s, size_t length, _array uint8_t *out)
  _requires(length <= s._length && (_specint)length * 3 / 4 <= out._length)
  _ensures((_specint)return == FEMU_SVC_SEXTETS(length) * 3 / 4)
  _ensures(return <= out._length && (_specint)return <= (_specint)length * 3 / 4)
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  uint32_t previous = 0U;
  uint32_t held = 0U;
  size_t written = 0U;
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= s._length && (_specint)length * 3 / 4 <= out._length)
    _invariant(previous < 64 && (held == 0 || held == 2 || held == 4 || held == 6))
    _invariant(FEMU_SVC_SEXTETS(i) <= i && (_specint)written * 8 + held == FEMU_SVC_SEXTETS(i) * 6)
    _invariant(out._length == _old(out._length))
    _invariant(_forall(size_t j, (written <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(length - i)
  {
    uint32_t sextet = femu_svc_sextet(s[i]);
    if (sextet != 64U) {
      uint32_t octet = femu_svc_bytes_push(previous, sextet, held, &held);
      previous = sextet;
      if (octet != 256U) {
        out[written] = (uint8_t)octet;
        written++;
      }
    }
    i++;
  }
  return written;
}

/* Replace only the seconds of the retry spelling. The caller adds a second after successfully parsing it. */
static inline void femu_svc_before_leap(_array const uint8_t *s, _array uint8_t *whole)
  _requires(s._length >= 20 && whole._length >= 20)
  _ensures(_forall(size_t j, j < 20 ==> whole[j] == (j == 17 ? 53 : j == 18 ? 57 : s[j])))
  _ensures(_forall(size_t j, (20 <= j && j < whole._length) ==> whole[j] == _old(whole[j])))
{
  size_t i = 0U;
  while (i < 20U)
    _invariant(i <= 20 && s._length >= 20 && whole._length >= 20 && whole._length == _old(whole._length))
    _invariant(_forall(size_t j, j < i ==> whole[j] == (j == 17 ? 53 : j == 18 ? 57 : s[j])))
    _invariant(_forall(size_t j, (20 <= j && j < whole._length) ==> whole[j] == _old(whole[j])))
    _decreases(20 - i)
  {
    whole[i] = i == 17U ? 53U : i == 18U ? 57U : s[i];
    i++;
  }
}

#define FEMU_SVC_CONTROL(i) (s[i] < 32 || s[i] == 127 || \
                             (length - (i) >= 2 && s[i] == 194 && 128 <= s[(i) + 1] && s[(i) + 1] <= 159))
#define FEMU_SVC_SCALAR(i) (s[i] < 128 || (length - (i) >= 2 && FEMU_UTF8_IS2(s[i], s[(i) + 1])) || \
                            (length - (i) >= 3 && FEMU_UTF8_IS3(s[i], s[(i) + 1], s[(i) + 2])) || \
                            (length - (i) >= 4 && FEMU_UTF8_IS4(s[i], s[(i) + 1], s[(i) + 2], s[(i) + 3])))

/* Report the byte offset of the first C0, DEL or C1 character. Invalid UTF-8 terminates the search without a diagnostic. */
static inline size_t femu_svc_map_control(_array const uint8_t *s, size_t length, _out bool *found)
  _requires(length == s._length)
  _ensures(return <= length)
  _ensures(*found == (return < length && FEMU_SVC_CONTROL(return)))
  _ensures(!*found && return < length ==> !FEMU_SVC_SCALAR(return))
  _ensures(_forall(size_t j, j < return ==> !FEMU_SVC_CONTROL(j)))
{
  *found = false;
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length == s._length && !*found)
    _invariant(_forall(size_t j, j < i ==> !FEMU_SVC_CONTROL(j)))
    _decreases(length - i)
  {
    size_t width = femu_utf8_step(s, length, i);
    if (width == 0U) return i;
    if (s[i] < 32U || s[i] == 127U || (width == 2U && s[i] == 194U && s[i + 1U] <= 159U)) {
      *found = true;
      return i;
    }
    i += width;
  }
  return i;
}

#endif
