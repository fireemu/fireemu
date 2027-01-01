#ifndef FEMU_RC_VALIDATION_H
#define FEMU_RC_VALIDATION_H

#include "femu_rc_scan.h"
#include "femu_svc_ascii.h"
#include "femu_rc_percent.h"

/* Minus one denotes invalid syntax or overflow. Precision beyond six digits is ignored here and diagnosed separately. */
/* Keep the C11 boolean macros out of the Pulse declarations. */
#ifdef C2PULSE
#pragma push_macro("bool")
#pragma push_macro("true")
#pragma push_macro("false")
#undef bool
#undef true
#undef false
#endif
_include_pulse(FemuRcDecimal,
  let rec value (s: Seq.seq FStar.UInt8.t) (n i: nat) (whole fraction scale: int) (point: bool)
    : Tot int (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= Seq.length s then
      let scaled = whole * 1000000 + fraction in if scaled <= 18446744073709551615 then scaled else -1
    else let c = FStar.UInt8.v (Seq.index s i) in
      if not point && c = 46 then value s n (i + 1) whole fraction scale true
      else if c < 48 || c > 57 then -1
      else if point then value s n (i + 1) whole (fraction + (scale / 10) * (c - 48)) (scale / 10) true
      else if whole > 1844674407369 then -1
      else value s n (i + 1) (whole * 10 + (c - 48)) fraction scale false
  let scaled (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot int = value s n 0 0 0 1000000 false
)
#ifdef C2PULSE
#pragma pop_macro("false")
#pragma pop_macro("true")
#pragma pop_macro("bool")
#endif
#define FEMU_RC_DECIMAL_ALL ((_specint)_inline_pulse(FemuRcDecimal.scaled (reveal val_s) (SizeT.v $(len))))
#define FEMU_RC_DECIMAL_REST ((_specint)_inline_pulse(FemuRcDecimal.value (reveal val_s) (SizeT.v $(len)) (SizeT.v $(i)) (UInt64.v $(whole)) (UInt64.v $(fraction)) (UInt64.v $(scale)) $(point)))

static inline bool femu_rc_decimal_micro(_array const uint8_t *s, size_t len, _out uint64_t *out)
  _requires(len <= s._length)
  _ensures(return == (FEMU_RC_DECIMAL_ALL >= 0))
  _ensures((_specint)*out == (return ? FEMU_RC_DECIMAL_ALL : 0))
{
  *out = 0ULL;
  uint64_t whole = 0ULL;
  uint64_t fraction = 0ULL;
  uint64_t scale = 1000000ULL;
  bool point = false;
  size_t i = 0U;
  while (i < len && !point)
    _invariant(i <= len && len <= s._length && *out == 0)
    _invariant((_specint)fraction + scale <= 1000000)
    _invariant(FEMU_RC_DECIMAL_ALL == FEMU_RC_DECIMAL_REST)
    _invariant(whole <= 18446744073699ULL)
    _decreases(len - i)
  {
    uint8_t c = s[i];
    point = c == 46U;
    if (!point && !FEMU_RC_DIGIT(c)) return false;
    uint8_t digit = point ? 0U : (uint8_t)(c - 48U);
    uint64_t next;
    bool fits = femu_rc_whole(whole, digit, true, &next);
    if (!point && !fits) return false;
    whole = point ? whole : next;
    i++;
  }
  while (i < len)
    _invariant(i <= len && len <= s._length && *out == 0)
    _invariant((_specint)fraction + scale <= 1000000)
    _invariant(FEMU_RC_DECIMAL_ALL == FEMU_RC_DECIMAL_REST)
    _invariant(point || i == len)
    _invariant(whole <= 18446744073699ULL)
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!FEMU_RC_DIGIT(c)) return false;
    uint64_t next;
    fraction = femu_rc_fraction(fraction, scale, (uint8_t)(c - 48U), &next);
    scale = next;
    i++;
  }
  return femu_rc_scaled(whole, fraction, out);
}

/* Client diagnostics check the range before precision. A structured atom additionally requires a complete numeric token. */
#define FEMU_RC_PERCENT_DIGITS(s, len) _forall(size_t j, (j < len && s[j] == 46) ==> len - j <= 7)
static inline uint32_t femu_rc_parse_percentage(_array const uint8_t *s, size_t len, bool atom, uint8_t kind, _out uint64_t *value)
  _requires(len <= s._length)
  _ensures(return <= 3)
  _ensures((return == 1) == (len > 0 && s[0] == 45))
  _ensures((return == 2) == (return != 1 && ((atom && (kind != 35 || len == 0 || s[len - 1] == 46)) ||
                      FEMU_RC_DECIMAL_ALL < 0 || FEMU_RC_DECIMAL_ALL > 100000000)))
  _ensures((return == 0 || return == 3) ==> ((return == 0) == FEMU_RC_PERCENT_DIGITS(s, len)))
  _ensures((_specint)*value == (return == 0 ? FEMU_RC_DECIMAL_ALL : 0))
  _ensures(*value <= 100000000)
{
  *value = 0ULL;
  if (len > 0U && s[0] == 45U) return 1U;
  if (atom && (kind != 35U || len == 0U || s[len - 1U] == 46U)) return 2U;
  uint64_t parsed;
  if (!femu_rc_decimal_micro(s, len, &parsed) || parsed > 100000000ULL) return 2U;
  size_t dot = femu_svc_find(s, 0U, len, 46U);
  if (len - dot > 7U) return 3U;
  *value = parsed;
  return 0U;
}

/* The single-bound operators take one value. A seed is mandatory for the exclusive lower bound and for between. */
enum { RC_RANGE_BAD, RC_RANGE_UPPER, RC_RANGE_LOWER, RC_RANGE_BETWEEN };
static inline uint32_t femu_rc_percent_range(size_t tokens, bool seeded, bool upper, bool lower, bool between, bool conjunction)
  _ensures(return == (tokens == 2 && upper ? 1 : tokens == 2 && seeded && lower ? 2 :
                      tokens == 4 && seeded && between && conjunction ? 3 : 0))
{
  if (tokens == 2U && upper) return 1U;
  if (!seeded) return 0U;
  if (tokens == 2U && lower) return 2U;
  return tokens == 4U && between && conjunction ? 3U : 0U;
}

/* Only nonempty lists with one comma between adjacent targets have the required alternating token layout. */
static inline size_t femu_rc_list_count(size_t open, size_t close)
  _ensures((_specint)return == (open < close && (close - open) % 2 == 0 ? (close - open) / 2 : 0))
  _ensures(return != 0 ==> ((_specint)open + 2 * (_specint)return == close && open + 1 < close))
{
  if (open >= close) return 0U;
  size_t span = close - open;
  return span % 2U == 0U ? span / 2U : 0U;
}

#define FEMU_RC_ALPHA(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))
static inline bool femu_rc_country(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 2 && FEMU_RC_ALPHA(s[0]) && FEMU_RC_ALPHA(s[1])))
{
  return len == 2U && FEMU_RC_ALPHA(s[0]) && FEMU_RC_ALPHA(s[1]);
}

/* Return the next term boundary. The trailing term ends at the token count and has no separator to skip. */
static inline bool femu_rc_term(size_t start, size_t at, size_t count, _out size_t *length, _out size_t *next)
  _ensures(return == (start < at && at <= count))
  _ensures(return ==> (*length == at - start && *next == (at == count ? at : at + 1)))
  _ensures(return ==> (start < *next && *next <= count && start + *length <= count))
  _ensures(!return ==> (*next == 0 && *length == 0))
{
  *length = 0U;
  *next = 0U;
  if (start >= at || at > count) return false;
  *length = at - start;
  *next = at == count ? at : at + 1U;
  return true;
}

/* Syntax diagnostics for client conditions only inspect top-level logical operators. */
enum { RC_LOGIC_NONE, RC_LOGIC_OR, RC_LOGIC_AND };
static inline uint32_t femu_rc_logic(int depth, bool open, bool close, bool disjunction, bool conjunction, _out int *after)
  _requires(depth > -2147483648 && depth < 2147483647)
  _ensures((_specint)*after == (open ? (_specint)depth + 1 : close ? (_specint)depth - 1 : depth))
  _ensures(return == (open || close || depth != 0 ? 0 : disjunction ? 1 : conjunction ? 2 : 0))
{
  *after = depth;
  if (open) {
    *after = depth + 1;
    return 0U;
  }
  if (close) {
    *after = depth - 1;
    return 0U;
  }
  if (depth != 0) return 0U;
  return disjunction ? 1U : conjunction ? 2U : 0U;
}

/* An isolated allowed negation form and constant expressions are rejected by server-side validation. */
enum { RC_STRICT_ACCEPT, RC_STRICT_OR, RC_STRICT_NOT, RC_STRICT_TRUE, RC_STRICT_FALSE };
static inline uint32_t femu_rc_server_problem(size_t count, bool disjunction, bool negation, bool yes, bool no)
  _ensures(return == (disjunction ? 1 : negation ? 2 : count != 1 ? 0 : yes ? 3 : no ? 4 : 0))
{
  if (disjunction) return 1U;
  if (negation) return 2U;
  if (count != 1U) return 0U;
  return yes ? 3U : no ? 4U : 0U;
}

#endif
