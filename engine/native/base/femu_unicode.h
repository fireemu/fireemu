#ifndef FEMU_UNICODE_H
#define FEMU_UNICODE_H
#include "femu_arena.h"
#include "femu_slice.h"
#include <string.h>

typedef struct { uint32_t key, value; } fu_entry;
#ifdef FEMU_UNICODE_SAMPLE
#include "../../verification/cbmc/unicode_sample.inc"
#else
#include "femu_unicode_data.inc"
#if defined(C2PULSE) || defined(__CPROVER__)
static const fu_entry fu_props[] = {
#include "femu_unicode_props.inc"
};
#else
/* One copy for every translation unit (femu_unicode_props.c). The provers read one unit at a time and hold their own. */
extern const fu_entry femu_unicode_props[FU_PROPS_COUNT];
#define fu_props femu_unicode_props
#endif
#endif
#define FU_COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* Property ranges store the first scalar (`ranges`: the last entry at or below `cp` answers). Mapping tables store
 * exact keys (only an entry equal to `cp` answers). 0 when no entry answers. The keys are sorted. */
static inline uint32_t fu_lookup(_array const fu_entry *table, size_t n, uint32_t cp, bool ranges)
  _requires(n <= table._length)
  _requires(_forall(size_t i, i < n ==> _forall(size_t j, (i <= j && j < n) ==> table[i].key <= table[j].key)))
  _ensures((n == 0 || table[0].key > cp) ==> return == 0)
  _ensures(_forall(size_t k, (k < n && table[k].key <= cp && _forall(size_t j, (k < j && j < n) ==> table[j].key > cp)) ==>
                   return == ((ranges || table[k].key == cp) ? table[k].value : 0)))
{
  size_t lo = 0;
  size_t hi = n;
  while (lo < hi)
    _invariant(lo <= hi && hi <= n && n <= table._length)
    _invariant(_forall(size_t j, j < lo ==> table[j].key <= cp))
    _invariant(_forall(size_t j, (hi <= j && j < n) ==> table[j].key > cp))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2;
    if (table[mid].key <= cp) lo = mid + 1;
    else hi = mid;
  }
  if (lo == 0) return 0;
  if (ranges || table[lo - 1].key == cp) return table[lo - 1].value;
  return 0;
}
#define FU_GET(table, cp) fu_lookup(table, FU_COUNT(table), cp, (const void *)(table) == (const void *)fu_props)
static inline uint32_t fu_prop(uint32_t cp) {
  return cp <= 0x10ffff ? FU_GET(fu_props, cp) : 0;
}

/* Whether a well-formed sequence of two, three or four bytes starts at `i` of the `end` bytes of `s`. */
#define FU_IS2(s, i, end) (end - i >= 2 && FEMU_UTF8_IS2(s[i], s[i + 1]))
#define FU_IS3(s, i, end) (end - i >= 3 && FEMU_UTF8_IS3(s[i], s[i + 1], s[i + 2]))
#define FU_IS4(s, i, end) (end - i >= 4 && FEMU_UTF8_IS4(s[i], s[i + 1], s[i + 2], s[i + 3]))

/* Keeping the decoder out of line lets the ASCII path of fu_next be inlined at its callers, with the position in a
 * register: ASCII text then scans in less than half the time. */
#if defined(__GNUC__) && !defined(C2PULSE)
#define FU_OUT_OF_LINE __attribute__((noinline, unused)) static
#else
#define FU_OUT_OF_LINE static inline
#endif

/* The scalar value of the character at `i` of `s`, and its width in `*width`; -1 and 1 on a malformed sequence. */
FU_OUT_OF_LINE int32_t fu_decode(_array const uint8_t *s, size_t end, size_t i, _out size_t *width)
  _requires(s._length == end && i < end)
  _ensures(*width >= 1 && *width <= 4 && *width <= end - i)
  _ensures(return >= -1 && return <= 1114111)
  _ensures(s[i] < 128 ==> (*width == 1 && return == (int32_t)s[i]))
  _ensures(FU_IS2(s, i, end) ==> (*width == 2 && return == ((int32_t)s[i] - 192) * 64 + ((int32_t)s[i + 1] - 128)))
  _ensures(FU_IS3(s, i, end) ==> (*width == 3 && return == ((int32_t)s[i] - 224) * 4096 + ((int32_t)s[i + 1] - 128) * 64 +
                                                           ((int32_t)s[i + 2] - 128)))
  _ensures(FU_IS4(s, i, end) ==> (*width == 4 && return == ((int32_t)s[i] - 240) * 262144 + ((int32_t)s[i + 1] - 128) * 4096 +
                                                           ((int32_t)s[i + 2] - 128) * 64 + ((int32_t)s[i + 3] - 128)))
  _ensures((s[i] >= 128 && !FU_IS2(s, i, end) && !FU_IS3(s, i, end) && !FU_IS4(s, i, end)) ==> (*width == 1 && return == -1))
{
  int32_t lead = (int32_t)s[i];
  *width = 1U;
  if (lead < 128) return lead;
  size_t step = femu_utf8_step(s, end, i);
  if (step == 0U) return -1;
  *width = step;
  int32_t b1 = (int32_t)s[i + 1U] - 128;
  if (step == 2U) return (lead - 192) * 64 + b1;
  int32_t b2 = (int32_t)s[i + 2U] - 128;
  if (step == 3U) return (lead - 224) * 4096 + b1 * 64 + b2;
  return (lead - 240) * 262144 + b1 * 4096 + b2 * 64 + ((int32_t)s[i + 3U] - 128);
}

/* The character at `*at` in UTF-8 text of `end` bytes, moving `*at` past it; -1 at the end, before the start or on a
 * malformed sequence (then `*at` moves one byte, so a scan always progresses). */
#define FU_AT_IN(at, end) (at >= 0 && at < end)
static inline int32_t fu_next(_array const uint8_t *s, int32_t *at, int32_t end)
  _requires(end >= 0 && s._length == end)
  _ensures(!FU_AT_IN(_old(*at), end) ==> (return == -1 && *at == _old(*at)))
  _ensures(FU_AT_IN(_old(*at), end) ==> (*at > _old(*at) && *at <= end && *at - _old(*at) <= 4 && return >= -1 && return <= 1114111))
  _ensures((FU_AT_IN(_old(*at), end) && s[_old(*at)] < 128) ==> (return == (int32_t)s[_old(*at)] && *at == _old(*at) + 1))
  _ensures((FU_AT_IN(_old(*at), end) && FU_IS2(s, _old(*at), end)) ==>
           (*at == _old(*at) + 2 && return == ((int32_t)s[_old(*at)] - 192) * 64 + ((int32_t)s[_old(*at) + 1] - 128)))
  _ensures((FU_AT_IN(_old(*at), end) && FU_IS3(s, _old(*at), end)) ==>
           (*at == _old(*at) + 3 && return == ((int32_t)s[_old(*at)] - 224) * 4096 + ((int32_t)s[_old(*at) + 1] - 128) * 64 +
                                              ((int32_t)s[_old(*at) + 2] - 128)))
  _ensures((FU_AT_IN(_old(*at), end) && FU_IS4(s, _old(*at), end)) ==>
           (*at == _old(*at) + 4 && return == ((int32_t)s[_old(*at)] - 240) * 262144 + ((int32_t)s[_old(*at) + 1] - 128) * 4096 +
                                              ((int32_t)s[_old(*at) + 2] - 128) * 64 + ((int32_t)s[_old(*at) + 3] - 128)))
  _ensures((FU_AT_IN(_old(*at), end) && s[_old(*at)] >= 128 && !FU_IS2(s, _old(*at), end) && !FU_IS3(s, _old(*at), end) &&
            !FU_IS4(s, _old(*at), end)) ==> (return == -1 && *at == _old(*at) + 1))
{
  if (*at < 0 || *at >= end) return -1;
  uint8_t first = s[*at];
  if (first < 128U) {
    *at += 1;
    return (int32_t)first;
  }
  size_t width = 1U;
  int32_t cp = fu_decode(s, (size_t)end, (size_t)*at, &width);
  *at += (int32_t)width;
  return cp;
}

/* The UTF-8 bytes of `cp` (1 to 4 by its size); returns how many were written. */
static inline size_t fu_encode(uint32_t cp, _array uint8_t *out)
  _requires(out._length >= 4 && cp <= 1114111)
  _ensures(return == (cp < 128 ? 1 : (cp < 2048 ? 2 : (cp < 65536 ? 3 : 4))))
  _ensures(return == 1 ==> out[0] == cp)
  _ensures(return == 2 ==> (out[0] == 192 + cp / 64 && out[1] == 128 + cp % 64))
  _ensures(return == 3 ==> (out[0] == 224 + cp / 4096 && out[1] == 128 + (cp / 64) % 64 && out[2] == 128 + cp % 64))
  _ensures(return == 4 ==> (out[0] == 240 + cp / 262144 && out[1] == 128 + (cp / 4096) % 64 && out[2] == 128 + (cp / 64) % 64 && out[3] == 128 + cp % 64))
{
  if (cp < 128U) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp < 2048U) {
    out[0] = (uint8_t)(192U + cp / 64U);
    out[1] = (uint8_t)(128U + cp % 64U);
    return 2U;
  }
  if (cp < 65536U) {
    out[0] = (uint8_t)(224U + cp / 4096U);
    out[1] = (uint8_t)(128U + (cp / 64U) % 64U);
    out[2] = (uint8_t)(128U + cp % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(240U + cp / 262144U);
  out[1] = (uint8_t)(128U + (cp / 4096U) % 64U);
  out[2] = (uint8_t)(128U + (cp / 64U) % 64U);
  out[3] = (uint8_t)(128U + cp % 64U);
  return 4U;
}

typedef struct { uint32_t *s; size_t n; } fu_text;
typedef enum { FU_UPPER, FU_LOWER, FU_FOLD, FU_NFKC } fu_op;

static inline bool fu_cased(fu_text t, size_t i, bool forward) {
  while (forward ? i < t.n : i > 0) {
    uint32_t p = fu_prop(t.s[forward ? i++ : --i]);
    if (!(p & FU_Case_Ignorable)) return (p & FU_Cased) != 0;
  }
  return false;
}

/* The Hangul syllable that a leading jamo and a vowel, or an LV syllable and a trailing jamo, compose to (Unicode 3.12),
 * or 0 when the pair is not such a Hangul pair. */
static inline uint32_t fu_hangul_compose(uint32_t a, uint32_t b)
  _ensures((a >= 4352 && a < 4371 && b >= 4449 && b < 4470) ==> return == 44032 + ((a - 4352) * 21 + b - 4449) * 28)
  _ensures(!(a >= 4352 && a < 4371 && b >= 4449 && b < 4470) && a >= 44032 && a < 55204 && (a - 44032) % 28 == 0 &&
           b > 4519 && b < 4547 ==> return == a + (b - 4519))
  _ensures(!(a >= 4352 && a < 4371 && b >= 4449 && b < 4470) &&
           !(a >= 44032 && a < 55204 && (a - 44032) % 28 == 0 && b > 4519 && b < 4547) ==> return == 0)
{
  if (a >= 4352U && a < 4371U && b >= 4449U && b < 4470U) return 44032U + ((a - 4352U) * 21U + b - 4449U) * 28U;
  if (a >= 44032U && a < 55204U && (a - 44032U) % 28U == 0U && b > 4519U && b < 4547U) return a + (b - 4519U);
  return 0U;
}

/* Whether a mark of combining class `cls` may compose with the last starter: one was seen (`n` output scalars) and
 * no mark in between blocks it (the previous class `last` is 0 or lower). */
static inline bool fu_may_compose(size_t n, uint32_t last, uint32_t cls)
  _ensures(return == (n > 0 && (last == 0 || last < cls)))
{
  return n > 0U && (last == 0U || last < cls);
}

static inline uint64_t fu_pair_key(uint64_t pair)
  _requires(pair < 9223372036854775808ULL)
  _ensures(return == pair / 2097152ULL)
{
  return pair / 2097152ULL;
}

static inline uint32_t fu_pair_value(uint64_t pair)
  _requires(pair < 9223372036854775808ULL)
  _ensures(return == pair % 2097152ULL)
{
  return (uint32_t)(pair % 2097152ULL);
}

static inline uint32_t fu_compose(uint32_t a, uint32_t b) {
  uint32_t hangul = fu_hangul_compose(a, b);
  if (hangul) return hangul;
  uint64_t key = ((uint64_t)a << 21) | b;
  size_t lo = 0, hi = FU_COUNT(fu_pairs);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (fu_pair_key(fu_pairs[mid]) == key) return fu_pair_value(fu_pairs[mid]);
    if (fu_pair_key(fu_pairs[mid]) < key) lo = mid + 1;
    else hi = mid;
  }
  return 0;
}

/* Stable counting sort within each non-starter run. Long runs of marks must
 * not turn normalization of user input into a quadratic operation. */
static inline bool fu_normalize(femu_arena_t *arena, fu_text *t) {
  uint32_t *s = t->s, *tmp = NULL;
  for (size_t i = 0; i < t->n;) {
    if (!(fu_prop(s[i]) >> 16)) { ++i; continue; }
    size_t start = i++;
    while (i < t->n && (fu_prop(s[i]) >> 16)) ++i;
    if (i == start + 1) continue;
    if (!tmp) tmp = femu_arena_calloc(arena, t->n, sizeof(*tmp));
    if (!tmp) return false;
    size_t offsets[256] = {0};
    for (size_t j = start; j < i; ++j) ++offsets[fu_prop(s[j]) >> 16];
    size_t sum = 0;
    for (size_t j = 0; j < 256; ++j) {
      size_t count = offsets[j];
      offsets[j] = sum;
      sum += count;
    }
    for (size_t j = start; j < i; ++j) tmp[offsets[fu_prop(s[j]) >> 16]++] = s[j];
    memcpy(s + start, tmp, (i - start) * sizeof(*s));
  }
  size_t n = 0, starter = 0;
  uint32_t last = 0;
  for (size_t i = 0; i < t->n; ++i) {
    uint32_t cp = s[i], cls = fu_prop(cp) >> 16;
    uint32_t pair = fu_may_compose(n, last, cls) ? fu_compose(s[starter], cp) : 0;
    if (pair) s[starter] = pair;
    else {
      if (!cls) starter = n;
      last = cls;
      s[n++] = cp;
    }
  }
  t->n = n;
  return true;
}

static inline bool fu_map(femu_arena_t *arena, fu_text *text, fu_op op) {
  fu_text t = *text, result = {0};
  for (int pass = 0; pass < 2; ++pass) {
    size_t n = 0;
    for (size_t i = 0; i < t.n; ++i) {
      uint32_t cp = t.s[i], hangul[3];
      const uint32_t *src = &cp;
      size_t len = 1;
      if (op == FU_NFKC && cp >= 0xac00 && cp < 0xd7a4) {
        uint32_t index = cp - 0xac00;
        hangul[0] = 0x1100 + index / 588;
        hangul[1] = 0x1161 + index / 28 % 21;
        hangul[2] = 0x11a7 + index % 28;
        src = hangul;
        len = index % 28 ? 3 : 2;
      } else if (op == FU_LOWER && cp == 0x3a3 && fu_cased(t, i, false) && !fu_cased(t, i+1, true)) {
        cp = 0x3c2;
      } else {
        uint32_t m = op == FU_NFKC ? FU_GET(fu_nfkd, cp) : op == FU_FOLD ? FU_GET(fu_fold, cp) :
                     op == FU_UPPER ? FU_GET(fu_upper, cp) : FU_GET(fu_lower, cp);
        if (m) { src = fu_pool + (m >> 5); len = m & 31; }
      }
      if (len > SIZE_MAX - n) return false;
      if (pass) for (size_t j = 0; j < len; ++j) result.s[n + j] = src[j];
      n += len;
    }
    if (!pass) {
      result.n = n;
      result.s = femu_arena_calloc(arena, n, sizeof(uint32_t));
      if (!result.s) return false;
    }
  }
  *text = result;
  return op != FU_NFKC || fu_normalize(arena, text);
}

static inline bool fu_ignore(unsigned w)
  _ensures(return == (w == WB_Extend || w == WB_Format || w == WB_ZWJ))
{
  return w == WB_Extend || w == WB_Format || w == WB_ZWJ;
}
static inline bool fu_line(unsigned w)
  _ensures(return == (w == WB_CR || w == WB_LF || w == WB_Newline))
{
  return w == WB_CR || w == WB_LF || w == WB_Newline;
}
static inline bool fu_letter(unsigned w)
  _ensures(return == (w == WB_ALetter || w == WB_Hebrew_Letter))
{
  return w == WB_ALetter || w == WB_Hebrew_Letter;
}
static inline bool fu_mid(unsigned w)
  _ensures(return == (w == WB_MidNumLet || w == WB_Single_Quote))
{
  return w == WB_MidNumLet || w == WB_Single_Quote;
}
static inline bool fu_group(unsigned w)
  _ensures(return == (w == WB_ALetter || w == WB_Hebrew_Letter || w == WB_Numeric || w == WB_Katakana))
{
  return fu_letter(w) || w == WB_Numeric || w == WB_Katakana;
}

/* UAX #29 WB3..WB999. Keep immediate and significant neighbours separate:
 * WB3c and WB3d precede the ignore rule. */
typedef struct { unsigned before, left, raw, parity; } fu_break_state;
_include_pulse(FemuUnicodeWord,
  let line (w: nat) = w = 2 || w = 9 || w = 13
  let ignored (w: nat) = w = 4 || w = 6 || w = 18
  let letter (w: nat) = w = 1 || w = 7
  let alnum (w: nat) = letter w || w = 14
  let group (w: nat) = alnum w || w = 8
  let connects (a b c: nat) =
    (letter a && (b = 10 || b = 12 || b = 16) && letter c) ||
    (a = 7 && b = 3 && c = 7) ||
    (a = 14 && (b = 11 || b = 12 || b = 16) && c = 14)
  let starts (first prev a raw odd b pict nxt: nat) =
    if first = 1 then (0 = 0)
    else if raw = 2 && b = 9 then (0 = 1)
    else if line raw || line b then (0 = 0)
    else not ((raw = 18 && pict = 1) || (raw = 17 && b = 17) || ignored b ||
              (alnum a && alnum b) || (a = 7 && b = 16) || (a = 8 && b = 8) ||
              ((group a || a = 5) && b = 5) || (a = 5 && group b) || (odd <> 0 && b = 15) ||
              connects a b nxt || connects prev a b)
);

/* A connector can suppress a boundary only when its two neighbours agree on the word class. */
static inline bool fu_word_connects(unsigned a, unsigned b, unsigned c)
  _ensures((_Bool)_inline_pulse($(return) == FemuUnicodeWord.connects (UInt32.v $(a)) (UInt32.v $(b)) (UInt32.v $(c))))
{
  if (fu_letter(a) && (fu_mid(b) || b == WB_MidLetter) && fu_letter(c)) return true;
  if (a == WB_Hebrew_Letter && b == WB_Double_Quote && c == WB_Hebrew_Letter) return true;
  return a == WB_Numeric && (fu_mid(b) || b == WB_MidNum) && c == WB_Numeric;
}

/* Decide with the previous raw and significant classes, then retain the new classes for the next call. */
static inline bool fu_word_step(fu_break_state *state, bool first, unsigned b, bool pictographic, unsigned next)
  _ensures(state->raw == b)
  _ensures((first || (b != WB_Extend && b != WB_Format && b != WB_ZWJ) ||
            _old(state->raw) == WB_CR || _old(state->raw) == WB_LF || _old(state->raw) == WB_Newline) ==>
           (state->before == _old(state->left) && state->left == b &&
            state->parity == (b == WB_Regional_Indicator ? (_old(state->parity) ^ 1U) : 0)))
  _ensures((!first && (b == WB_Extend || b == WB_Format || b == WB_ZWJ) &&
            _old(state->raw) != WB_CR && _old(state->raw) != WB_LF && _old(state->raw) != WB_Newline) ==>
           (state->before == _old(state->before) && state->left == _old(state->left) && state->parity == _old(state->parity)))
  _ensures((_Bool)_inline_pulse($(return) == FemuUnicodeWord.starts (if $(first) then 1 else 0) (UInt32.v $(_old(state->before)))
                                   (UInt32.v $(_old(state->left))) (UInt32.v $(_old(state->raw)))
                                   (UInt32.v $(_old(state->parity))) (UInt32.v $(b)) (if $(pictographic) then 1 else 0) (UInt32.v $(next))))
{
  unsigned a = state->left;
  unsigned prev = state->before;
  unsigned raw = state->raw;
  unsigned odd = state->parity;
  state->raw = b;
  if (!fu_ignore(b) || first || fu_line(raw)) {
    state->before = a;
    state->left = b;
    state->parity = b == WB_Regional_Indicator ? odd ^ 1U : 0;
  }
  if (first) return true;
  if (raw == WB_CR && b == WB_LF) return false;
  if (fu_line(raw) || fu_line(b)) return true;
  if (raw == WB_ZWJ && pictographic) return false;
  if (raw == WB_WSegSpace && b == WB_WSegSpace) return false;
  if (fu_ignore(b)) return false;
  if ((fu_letter(a) || a == WB_Numeric) && (fu_letter(b) || b == WB_Numeric)) return false;
  if (a == WB_Hebrew_Letter && b == WB_Single_Quote) return false;
  if (a == WB_Katakana && b == WB_Katakana) return false;
  if ((fu_group(a) || a == WB_ExtendNumLet) && b == WB_ExtendNumLet) return false;
  if (a == WB_ExtendNumLet && fu_group(b)) return false;
  if (odd != 0U && b == WB_Regional_Indicator) return false;
  return !fu_word_connects(a, b, next) && !fu_word_connects(prev, a, b);
}

/* Only a possible three-class match needs another lookup. */
static inline bool fu_word_lookahead(unsigned a, unsigned b)
  _ensures(return == (((a == WB_ALetter || a == WB_Hebrew_Letter) && (b == WB_MidNumLet || b == WB_Single_Quote || b == WB_MidLetter)) ||
                      (a == WB_Hebrew_Letter && b == WB_Double_Quote) ||
                      (a == WB_Numeric && (b == WB_MidNumLet || b == WB_Single_Quote || b == WB_MidNum))))
  _ensures(!return ==> (_Bool)_inline_pulse(forall (c: nat). not (FemuUnicodeWord.connects (UInt32.v $(a)) (UInt32.v $(b)) c)))
{
  if (fu_letter(a) && (fu_mid(b) || b == WB_MidLetter)) return true;
  if (a == WB_Hebrew_Letter && b == WB_Double_Quote) return true;
  return a == WB_Numeric && (fu_mid(b) || b == WB_MidNum);
}

static inline bool fu_break(fu_break_state *state, fu_text t, size_t i) {
  unsigned p = fu_prop(t.s[i]), b = p & 31;
  unsigned next = WB_Other;
  if (fu_word_lookahead(state->left, b)) {
    for (size_t j = i + 1; j < t.n; ++j) {
      next = fu_prop(t.s[j]) & 31;
      if (!fu_ignore(next)) break;
    }
  }
  return fu_word_step(state, i == 0U, b, (p & FU_Extended_Pictographic) != 0U, next);
}
#endif
