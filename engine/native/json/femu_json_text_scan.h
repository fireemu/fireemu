#ifndef FEMU_JSON_TEXT_SCAN_H
#define FEMU_JSON_TEXT_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Decisions of the message writers in native/json, proved. */

_include_pulse(FemuTextGrow,
  (* A buffer grows from `first` by doubling until it holds `need`; past half of `max` it takes `need` itself. *)
  let rec grown (c: nat) (need: nat) (max: nat) : Tot nat (decreases (if c >= need || c = 0 then 0 else need - c)) =
    if c >= need || c = 0 then c
    else if c > max / 2 then need
    else grown (c * 2) need max
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The capacity that holds `len + add` bytes when `cap` is too small, starting from `first` when there is none yet:
 * false when the sum passes `max` (the caller gives SIZE_MAX). */
static inline bool femu_text_grown_capacity(size_t len, size_t cap, size_t add, size_t first, size_t max, _out size_t *grown)
  _requires(len <= max && cap <= max && first >= 1 && first <= max && add <= max)
  _ensures(return == (len <= max - add))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*grown) ==
                                           FemuTextGrow.grown (if SizeT.v $(cap) = 0 then SizeT.v $(first) else SizeT.v $(cap)) (SizeT.v $(len) + SizeT.v $(add)) (SizeT.v $(max))))
  _ensures(return ==> (*grown >= len + add || *grown == cap) && *grown <= max)
{
  *grown = cap;
  if (len > max - add) return false;
  size_t need = len + add;
  size_t ncap = cap == 0U ? first : cap;
  while (ncap < need)
    _invariant(need == len + add && need <= max && ncap >= 1 && ncap <= max)
    _invariant((_Bool)_inline_pulse(FemuTextGrow.grown (SizeT.v $(ncap)) (SizeT.v $(need)) (SizeT.v $(max)) ==
                                    FemuTextGrow.grown (if SizeT.v $(cap) = 0 then SizeT.v $(first) else SizeT.v $(cap)) (SizeT.v $(need)) (SizeT.v $(max))))
    _decreases(need - ncap)
  {
    if (ncap > max / 2U) {
      ncap = need;
    } else {
      ncap = ncap * 2U;
    }
  }
  *grown = ncap;
  return true;
}

/* Where to cut `text` to at most `limit` bytes without splitting a UTF-8 sequence: step back from `limit` over the
 * continuation bytes (10xxxxxx). */
static inline size_t femu_utf8_cut(_array const uint8_t *text, size_t limit)
  _requires(limit < text._length)
  _ensures(return <= limit)
  _ensures(return > 0 ==> (text[return] < 128 || text[return] > 191))
  _ensures(_forall(size_t j, (return < j && j <= limit) ==> (text[j] >= 128 && text[j] <= 191)))
  _ensures(return == 0 ==> (text[0] < 128 || text[0] > 191 || _forall(size_t j, j <= limit ==> (text[j] >= 128 && text[j] <= 191))))
{
  size_t cut = limit;
  while (cut > 0U && text[cut] >= 128U && text[cut] <= 191U)
    _invariant(cut <= limit && limit < text._length)
    _invariant(_forall(size_t j, (cut < j && j <= limit) ==> (text[j] >= 128 && text[j] <= 191)))
    _decreases(cut)
  {
    cut = cut - 1U;
  }
  return cut;
}

/* How many of `text_len` bytes fit after `len` of `capacity`. */
static inline size_t femu_text_fit(size_t len, size_t capacity, size_t text_len)
  _requires(len <= capacity)
  _ensures(return == (text_len < capacity - len ? text_len : capacity - len))
{
  size_t room = capacity - len;
  return text_len < room ? text_len : room;
}

/* The JSON escape of the byte `c` in `out` and its length (2 for `\" \\ \b \f \n \r \t`, 6 for `\u00XX` with lower-case
 * hex digits for the other bytes below 32), or 0 when it stands for itself. */
static inline size_t femu_text_json_escape(uint8_t c, _array uint8_t *out)
  _requires(out._length >= 6)
  _ensures(out._length >= 6)
  _ensures(return == ((c == 34 || c == 92 || c == 8 || c == 12 || c == 10 || c == 13 || c == 9) ? 2 : (c < 32 ? 6 : 0)))
  _ensures(return != 0 ==> out[0] == 92)
  _ensures(return == 2 ==> out[1] == (c == 34 ? 34 : c == 92 ? 92 : c == 8 ? 98 : c == 12 ? 102 : c == 10 ? 110 : c == 13 ? 114 : 116))
  _ensures(return == 6 ==> (out[1] == 117 && out[2] == 48 && out[3] == 48 && out[4] == 48 + c / 16 &&
                            out[5] == (c % 16 < 10 ? 48 + c % 16 : 87 + c % 16)))
{
  uint8_t letter = c == 34U ? 34U : c == 92U ? 92U : c == 8U ? 98U : c == 12U ? 102U : c == 10U ? 110U : c == 13U ? 114U : c == 9U ? 116U : 0U;
  if (letter != 0U) {
    out[0] = 92U;
    out[1] = letter;
    return 2U;
  }
  if (c >= 32U) return 0U;
  uint8_t low = (uint8_t)(c % 16U);
  out[0] = 92U;
  out[1] = 117U;
  out[2] = 48U;
  out[3] = 48U;
  out[4] = (uint8_t)(48U + c / 16U);
  out[5] = (uint8_t)(low < 10U ? 48U + low : 87U + low);
  return 6U;
}

#endif
