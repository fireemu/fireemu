#ifndef FEMU_RC_HEX_H
#define FEMU_RC_HEX_H

#include "femu_cel_lex.h"
#include "femu_remote_config.h"

/* A prefix of hexadecimal digits denotes one mathematical integer, including any leading zeroes. */
_include_pulse(FemuRcHex,
  let rec magnitude (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot int (decreases n) =
    if n = 0 || n > Seq.length s then 0
    else let c = FStar.UInt8.v (Seq.index s (n - 1)) in
      let digit = if c >= 48 && c <= 57 then c - 48 else if c >= 65 && c <= 70 then c - 55 else c - 87 in
      16 * magnitude s (n - 1) + digit
)
#define FEMU_RC_HEX_PREFIX(n) ((_specint)_inline_pulse(FemuRcHex.magnitude (reveal val_s) $((_specint)(n))))
#define FEMU_RC_HEX_WORDS(hi, lo) (4294967296 * 4294967296 * (_specint)(hi) + (_specint)(lo))

/* Stop before the delimiter or the first digit that would exceed 128 bits. Preserve the valid prefix on overflow. */
static inline bool femu_rc_hex_digits(_array const uint8_t *s, size_t len, _out uint64_t *high, _out uint64_t *low, _out size_t *used)
  _requires(len <= s._length)
  _ensures(*used <= len)
  _ensures(_forall(size_t j, j < *used ==> FEMU_CEL_HEX(s[j])))
  _ensures(FEMU_RC_HEX_WORDS(*high, *low) == FEMU_RC_HEX_PREFIX(*used))
  _ensures(return == (*used != 0 && (*used == len || !FEMU_CEL_HEX(s[*used]))))
  _ensures(*used < len && FEMU_CEL_HEX(s[*used]) ==> *high >= 1152921504606846976)
{
  *high = 0ULL;
  *low = 0ULL;
  *used = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(*used == i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_CEL_HEX(s[j])))
    _invariant(FEMU_RC_HEX_WORDS(*high, *low) == FEMU_RC_HEX_PREFIX(i))
    _decreases(len - i)
  {
    uint32_t digit;
    if (!femu_cel_hex_val(s[i], &digit)) return i != 0U;
    uint64_t previous = *low;
    uint64_t next;
    if (!femu_rc_hex_append(*high, (uint8_t)(previous / 1152921504606846976ULL), &next)) return false;
    *high = next;
    *low = (previous % 1152921504606846976ULL) * 16ULL + digit;
    i++;
    *used = i;
  }
  return i != 0U;
}

#endif
