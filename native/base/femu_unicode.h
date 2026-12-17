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
#endif
#define FU_COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* Property ranges store the first scalar. Mapping tables store exact keys. */
static inline uint32_t fu_lookup(const fu_entry *table, size_t n, uint32_t cp) {
  size_t lo = 0;
  while (lo < n) {
    size_t mid = lo + (n - lo) / 2;
    if (table[mid].key <= cp) lo = mid + 1;
    else n = mid;
  }
  return lo && (table == fu_props || table[lo-1].key == cp) ? table[lo-1].value : 0;
}
#define FU_GET(table, cp) fu_lookup(table, FU_COUNT(table), cp)
static inline uint32_t fu_prop(uint32_t cp) {
  return cp <= 0x10ffff ? FU_GET(fu_props, cp) : 0;
}

static inline int32_t fu_next(const uint8_t *s, int32_t *at, int32_t end) {
  if (*at < 0 || *at >= end) return -1;
  size_t width = femu_utf8_step(s, (size_t)end, (size_t)*at);
  uint8_t first = s[(*at)++];
  if (!width) return -1;
  if (width == 1) return first;
  int32_t cp = first & (0x7f >> width);
  for (size_t j = 1; j < width; ++j) cp = (cp << 6) | (s[(*at)++] & 63);
  return cp;
}

static inline size_t fu_encode(uint32_t cp, uint8_t *out) {
  size_t n = cp < 128 ? 1 : cp < 2048 ? 2 : cp < 65536 ? 3 : 4;
  for (size_t i = n - 1; i; --i) {
    out[i] = 128 | (cp & 63);
    cp >>= 6;
  }
  out[0] = (uint8_t)(cp | (n == 1 ? 0 : n == 2 ? 192 : n == 3 ? 224 : 240));
  return n;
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

static inline uint32_t fu_compose(uint32_t a, uint32_t b) {
  if (a >= 0x1100 && a < 0x1113 && b >= 0x1161 && b < 0x1176)
    return 0xac00 + ((a - 0x1100) * 21 + b - 0x1161) * 28;
  if (a >= 0xac00 && a < 0xd7a4 && (a - 0xac00) % 28 == 0 && b > 0x11a7 && b < 0x11c3)
    return a + (b - 0x11a7);
  uint64_t key = ((uint64_t)a << 21) | b;
  size_t lo = 0, hi = FU_COUNT(fu_pairs);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (fu_pairs[mid].key == key) return fu_pairs[mid].value;
    if (fu_pairs[mid].key < key) lo = mid + 1;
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
    uint32_t pair = n && (!last || last < cls) ? fu_compose(s[starter], cp) : 0;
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
static inline bool fu_break(fu_break_state *state, fu_text t, size_t i) {
  unsigned p = fu_prop(t.s[i]), b = p & 31;
  unsigned a = state->left, prev = state->before, raw = state->raw, odd = state->parity;
  state->raw = b;
  if (!fu_ignore(b) || !i || fu_line(raw)) {
    state->before = a;
    state->left = b;
    state->parity = b == WB_Regional_Indicator ? odd ^ 1U : 0;
  }
  if (!i) return true;
  if (raw == WB_CR && b == WB_LF) return false;
  if (fu_line(raw) || fu_line(b)) return true;
  if (raw == WB_ZWJ && (p & FU_Extended_Pictographic)) return false;
  if (raw == WB_WSegSpace && b == WB_WSegSpace) return false;
  if (fu_ignore(b)) return false;
  if ((fu_letter(a) || a == WB_Numeric) && (fu_letter(b) || b == WB_Numeric)) return false;
  if (a == WB_Hebrew_Letter && b == WB_Single_Quote) return false;
  if (a == WB_Katakana && b == WB_Katakana) return false;
  if ((fu_group(a) || a == WB_ExtendNumLet) && b == WB_ExtendNumLet) return false;
  if (a == WB_ExtendNumLet && fu_group(b)) return false;
  if (odd && b == WB_Regional_Indicator) return false;
  unsigned next = WB_Other;
  if (fu_mid(b) || b == WB_MidLetter || b == WB_MidNum || b == WB_Double_Quote) {
    for (size_t j = i + 1; j < t.n; ++j) {
      next = fu_prop(t.s[j]) & 31;
      if (!fu_ignore(next)) break;
    }
  }
  if (fu_letter(a) && (fu_mid(b) || b == WB_MidLetter) && fu_letter(next)) return false;
  if (fu_letter(prev) && (fu_mid(a) || a == WB_MidLetter) && fu_letter(b)) return false;
  if (a == WB_Hebrew_Letter && b == WB_Double_Quote && next == WB_Hebrew_Letter) return false;
  if (prev == WB_Hebrew_Letter && a == WB_Double_Quote && b == WB_Hebrew_Letter) return false;
  if (a == WB_Numeric && (fu_mid(b) || b == WB_MidNum) && next == WB_Numeric) return false;
  if (prev == WB_Numeric && (fu_mid(a) || a == WB_MidNum) && b == WB_Numeric) return false;
  return true;
}
#endif
