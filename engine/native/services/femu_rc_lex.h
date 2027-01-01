#ifndef FEMU_RC_LEX_H
#define FEMU_RC_LEX_H

#include "femu_rc_scan.h"

/* A number token keeps all dots. The percentage parser diagnoses extra dots later. */
static inline size_t femu_rc_numeric_end(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> (!FEMU_RC_DIGIT(s[return]) && s[return] != 46))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (FEMU_RC_DIGIT(s[j]) || s[j] == 46)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (FEMU_RC_DIGIT(s[j]) || s[j] == 46)))
    _decreases(len - i)
  {
    if (!FEMU_RC_DIGIT(s[i]) && s[i] != 46U) return i;
    i++;
  }
  return len;
}

/* Preserve the original strchr behavior for a NUL followed by '=' in a decoded JSON string. */
#define FEMU_RC_DOUBLE(c, d) ((((c) == 38 || (c) == 124) && (d) == (c)) || (((c) == 0 || (c) == 60 || (c) == 62 || (c) == 33 || (c) == 61) && (d) == 61))
static inline uint8_t femu_rc_token_kind(uint8_t c, uint8_t next, _out bool *pair)
  _ensures(return == (FEMU_RC_LETTER(c) ? 119 : FEMU_RC_DIGIT(c) || (c == 45 && FEMU_RC_DIGIT(next)) ? 35 :
                      c == 39 || c == 34 ? 113 : 115))
  _ensures(*pair == FEMU_RC_DOUBLE(c, next))
  _ensures(*pair ==> (return == 115 && next != 0))
{
  *pair = FEMU_RC_DOUBLE(c, next);
  if (FEMU_RC_LETTER(c)) return 119U;
  if (FEMU_RC_DIGIT(c) || (c == 45U && FEMU_RC_DIGIT(next))) return 35U;
  return c == 39U || c == 34U ? 113U : 115U;
}

/* Token positions count characters. The returned text excludes enclosing quotes. */
static inline bool femu_rc_token_span(size_t start, size_t end, bool quoted, _out size_t *at, _out size_t *length)
  _ensures(return == (end > start && (!quoted || (_specint)end > (_specint)start + 1)))
  _ensures(return ==> (*at == (quoted ? start + 1 : start) && *at <= end && *length <= end - *at))
  _ensures(return ==> *at + *length == (quoted ? end - 1 : end))
  _ensures(!return ==> (*at == 0 && *length == 0))
{
  *at = 0U;
  *length = 0U;
  if (end <= start || (quoted && end - start < 2U)) return false;
  *at = quoted ? start + 1U : start;
  *length = quoted ? end - start - 2U : end - start;
  return true;
}

#define FEMU_RC_PATTERN_BYTE(s, i, len) (FEMU_RC_WORD(s[i]) || s[i] == 45 || s[i] == 32 || s[i] == 46 || (i == 0 && s[i] == 94) || (i + 1 == len && s[i] == 36))
static inline bool femu_rc_pattern(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _forall(size_t j, j < len ==> FEMU_RC_PATTERN_BYTE(s, j, len)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_RC_PATTERN_BYTE(s, j, len)))
    _decreases(len - i)
  {
    if (!FEMU_RC_PATTERN_BYTE(s, i, len)) return false;
    i++;
  }
  return true;
}

/* A version has one to five nonempty decimal components. Only a single-digit component can start with zero. */
_include_pulse(FemuRcVersion,
  let rec accepts (s: Seq.seq FStar.UInt8.t) (n i parts state: nat)
    : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= Seq.length s then (if state = 0 then 0 else 1)
    else let c = FStar.UInt8.v (Seq.index s i) in
      if c = 46 then (if state = 0 || parts >= 5 then 0 else accepts s n (i + 1) (parts + 1) 0)
      else if c < 48 || c > 57 || state = 1 then 0
      else accepts s n (i + 1) parts (if state = 0 && c = 48 then 1 else 2)
)
#define FEMU_RC_VERSION_ALL ((_specint)_inline_pulse(FemuRcVersion.accepts (reveal val_s) (SizeT.v $(len)) 0 1 0))
#define FEMU_RC_VERSION_REST ((_specint)_inline_pulse(FemuRcVersion.accepts (reveal val_s) (SizeT.v $(len)) (SizeT.v $(i)) (UInt32.v $(parts)) (UInt32.v $(state))))

static inline bool femu_rc_version_target(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_RC_VERSION_ALL == 1))
{
  size_t i = 0U;
  uint32_t parts = 1U;
  uint32_t state = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && 1 <= parts && parts <= 5 && state <= 2)
    _invariant(FEMU_RC_VERSION_ALL == FEMU_RC_VERSION_REST)
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 46U) {
      if (state == 0U || parts >= 5U) return false;
      parts++;
      state = 0U;
    } else {
      if (!FEMU_RC_DIGIT(c) || state == 1U) return false;
      state = state == 0U && c == 48U ? 1U : 2U;
    }
    i++;
  }
  return state != 0U;
}

/* Quotes suppress parentheses in expressions. In a regular expression the corresponding states are a character class and a backslash escape. */
/* Keep the C11 boolean macros out of the Pulse declarations. */
#ifdef C2PULSE
#pragma push_macro("bool")
#pragma push_macro("true")
#pragma push_macro("false")
#undef bool
#undef true
#undef false
#endif
_include_pulse(FemuRcGroups,
  let rec accepts (s: Seq.seq FStar.UInt8.t) (regex: bool) (hi i depth close: nat)
    : Tot int (decreases (if i < hi then hi - i else 0)) =
    if i >= hi || i >= Seq.length s then (if depth = 0 && close = 0 then 1 else 0)
    else let c = FStar.UInt8.v (Seq.index s i) in
      if regex && c = 92 && i + 1 < hi then accepts s regex hi (i + 2) depth close
      else if close <> 0 then accepts s regex hi (i + 1) depth (if close = c then 0 else close)
      else if regex && c = 91 then accepts s regex hi (i + 1) depth 93
      else if not regex && (c = 34 || c = 39) then accepts s regex hi (i + 1) depth c
      else if c = 40 then accepts s regex hi (i + 1) (depth + 1) 0
      else if c = 41 then (if depth = 0 then 0 else accepts s regex hi (i + 1) (depth - 1) 0)
      else accepts s regex hi (i + 1) depth 0
  let inner (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot int = accepts s false (if n > 0 then n - 1 else 0) 1 0 0
)
#ifdef C2PULSE
#pragma pop_macro("false")
#pragma pop_macro("true")
#pragma pop_macro("bool")
#endif
#define FEMU_RC_GROUPS_ALL ((_specint)_inline_pulse(FemuRcGroups.accepts (reveal val_s) $(regex) (SizeT.v $(hi)) (SizeT.v $(lo)) 0 0))
#define FEMU_RC_GROUPS_REST ((_specint)_inline_pulse(FemuRcGroups.accepts (reveal val_s) $(regex) (SizeT.v $(hi)) (SizeT.v $(i)) (SizeT.v $(depth)) (UInt8.v $(close))))

static inline bool femu_rc_groups(_array const uint8_t *s, size_t lo, size_t hi, bool regex)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == (FEMU_RC_GROUPS_ALL == 1))
{
  size_t depth = 0U;
  uint8_t close = 0U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && depth <= i - lo)
    _invariant(FEMU_RC_GROUPS_ALL == FEMU_RC_GROUPS_REST)
    _decreases(hi - i)
  {
    uint8_t c = s[i];
    if (close == 0U && c == 41U && depth == 0U) return false;
    if (close == 0U && c == 40U) depth++;
    if (close == 0U && c == 41U) depth--;
    bool escape = regex && c == 92U && hi - i > 1U;
    close = escape ? close : close != 0U ? (c == close ? 0U : close) :
            regex && c == 91U ? 93U : !regex && (c == 34U || c == 39U) ? c : 0U;
    i += escape ? 2U : 1U;
  }
  return close == 0U && depth == 0U;
}

/* Only remove the outermost pair around a non-blank expression. */
#define FEMU_RC_UNWRAPPED ((_specint)_inline_pulse(FemuRcGroups.inner (reveal val_s) (SizeT.v $(len))))
static inline bool femu_rc_can_unwrap(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 3 && s[0] == 40 && s[len - 1] == 41 && FEMU_RC_UNWRAPPED == 1 &&
                      !_forall(size_t j, (0 < j && j + 1 < len) ==> FEMU_RC_SPACE(s[j]))))
{
  if (len < 3U || s[0] != 40U || s[len - 1U] != 41U) return false;
  size_t i = 1U;
  while (i < len - 1U)
    _invariant(1 <= i && i < len && len >= 3 && len <= s._length)
    _invariant(_forall(size_t j, (0 < j && j < i) ==> FEMU_RC_SPACE(s[j])))
    _decreases(len - i)
  {
    if (!FEMU_RC_SPACE(s[i])) return femu_rc_groups(s, 1U, len - 1U, false);
    i++;
  }
  return false;
}

#endif
