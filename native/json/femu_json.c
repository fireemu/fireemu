#if !defined(__APPLE__) && !defined(C2PULSE) && (defined(__linux__) || defined(__unix__))
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "femu_decimal_scan.h"
#include "femu_json.h"
#include "femu_json_attributes.h"

size_t femu_json_skip_ws(_array const uint8_t *buf, size_t len, size_t start)
  _requires(buf._length == len && start <= len)
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_JSON_IS_WS(buf[j])))
  _ensures(return >= start && return <= len)
  _ensures(return < len ==> !FEMU_JSON_IS_WS(buf[return]))
{
  size_t pos = start;
  while (pos < len)
    _invariant(pos >= start && pos <= len)
    _invariant(_forall(size_t j, (start <= j && j < pos) ==> FEMU_JSON_IS_WS(buf[j])))
    _decreases(len - pos)
  {
    if (!femu_json_is_ws(buf[pos])) {
      return pos;
    }
    pos = pos + 1U;
  }
  return pos;
}

static femu_json_err_t map_escape_status(uint8_t st)
  _ensures(return == (st == 1 ? FEMU_JSON_ERR_EOF : (st == 4 ? FEMU_JSON_ERR_LONE_SURROGATE : FEMU_JSON_ERR_BAD_ESCAPE)))
{
  switch (st) {
    case 1U: return FEMU_JSON_ERR_EOF;
    case 2U: return FEMU_JSON_ERR_BAD_ESCAPE;
    case 3U: return FEMU_JSON_ERR_BAD_ESCAPE;
    case 4U: return FEMU_JSON_ERR_LONE_SURROGATE;
    default: return FEMU_JSON_ERR_BAD_ESCAPE;
  }
}

#include "femu_simd_scan.h"

/* Scan forward from `at` up to the next JSON string special byte (`< 0x20`, `"`, or `\`). */
static size_t scan_json_plain_run(_array const uint8_t *src, size_t len, size_t at)
  _requires(at <= len && len <= src._length)
  _ensures(at <= return && return <= len)
  _ensures(return < len ==> (src[return] < 32 || src[return] == 34 || src[return] == 92))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> (src[j] >= 32 && src[j] != 34 && src[j] != 92)))
{
  size_t p = at;
#ifndef C2PULSE
  /* Outside the PAL proof. verification/smt/verify_simd_equiv.smt2 proves the two steps equal to the loop below. */
  while (len - p >= 16U) {
    if (femu_simd_any_json_special16(src + p)) {
      return p + femu_simd_first_json_special16(src + p);
    }
    p += 16U;
  }
#endif
  while (p < len)
    _invariant(at <= p && p <= len && len <= src._length)
    _invariant(_forall(size_t j, (at <= j && j < p) ==> (src[j] >= 32 && src[j] != 34 && src[j] != 92)))
    _decreases(len - p)
  {
    uint8_t b = src[p];
    if (b < 0x20U || b == 0x22U || b == 0x5CU) {
      return p;
    }
    p += 1U;
  }
  return p;
}

#ifndef C2PULSE

#include <errno.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <xlocale.h>
#elif defined(__linux__) || defined(__unix__)
#include <pthread.h>
static locale_t g_femu_json_c_locale;
static pthread_once_t g_femu_json_c_locale_once = PTHREAD_ONCE_INIT;
static void init_femu_json_c_locale(void) {
  g_femu_json_c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
}
#endif

#include "FemuJsonEscape.h"

_Static_assert(FEMU_JSON_DEFAULT_MAX_DEPTH >= 1U &&
                   FEMU_JSON_DEFAULT_MAX_DEPTH <= FEMU_JSON_HARD_MAX_DEPTH,
               "FEMU_JSON_DEFAULT_MAX_DEPTH must be in [1..FEMU_JSON_HARD_MAX_DEPTH]");

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__) && !defined(__unix__)
#error "femu_json requires Windows CRT locale functions, Apple xlocale or POSIX.1-2008 newlocale/uselocale for locale-independent float conversion"
#endif

/* Fail-closed C-locale `strtod` (`false` if POSIX `newlocale`/`uselocale` failed) */
static bool c_locale_strtod(const char *num_cstr, char **out_endptr, double *out_dv) {
#if defined(_WIN32)
  _locale_t loc = _create_locale(LC_NUMERIC, "C");
  if (!loc) return false;
  *out_dv = _strtod_l(num_cstr, out_endptr, loc);
  _free_locale(loc);
  return true;
#elif defined(__APPLE__)
  *out_dv = strtod_l(num_cstr, out_endptr, NULL);
  return true;
#else
  pthread_once(&g_femu_json_c_locale_once, init_femu_json_c_locale);
  if (g_femu_json_c_locale == (locale_t)0) {
    *out_endptr = NULL;
    *out_dv = 0.0;
    return false;
  }
  locale_t prev = uselocale(g_femu_json_c_locale);
  if (prev == (locale_t)0) {
    *out_endptr = NULL;
    *out_dv = 0.0;
    return false;
  }
  *out_dv = strtod(num_cstr, out_endptr);
  if (uselocale(prev) == (locale_t)0) {
    *out_endptr = NULL;
    *out_dv = 0.0;
    return false;
  }
  return true;
#endif
}

bool femu_json_parse_f64_c_locale(const char *num_cstr, char **out_endptr, double *out_dv) {
  return c_locale_strtod(num_cstr, out_endptr, out_dv);
}

/* Fail-closed C-locale `snprintf("%.*e")` (`-1` if POSIX `newlocale`/`uselocale` failed) */
static int c_locale_snprintf_e(char *dst, size_t cap, int prec, double dv) {
#if defined(_WIN32)
  _locale_t loc = _create_locale(LC_NUMERIC, "C");
  if (!loc) return -1;
  int n = _snprintf_l(dst, cap, "%.*e", loc, prec, dv);
  _free_locale(loc);
  return n;
#elif defined(__APPLE__)
  return snprintf_l(dst, cap, NULL, "%.*e", prec, dv);
#else
  pthread_once(&g_femu_json_c_locale_once, init_femu_json_c_locale);
  if (g_femu_json_c_locale == (locale_t)0) {
    return -1;
  }
  locale_t prev = uselocale(g_femu_json_c_locale);
  if (prev == (locale_t)0) {
    return -1;
  }
  int n = snprintf(dst, cap, "%.*e", prec, dv);
  if (uselocale(prev) == (locale_t)0) {
    return -1;
  }
  return n;
#endif
}

/* Whether the decimal `digits` (`nd` of them, the point after the first) times 10^`e10` reads
 * back as `v`. */
static bool f64_digits_read_back(const char *digits, size_t nd, long e10, double v) {
  char text[48];
  size_t n = 0U;
  if (signbit(v)) text[n++] = '-';
  text[n++] = digits[0];
  // tmt:ignore[comparison-boundary,integer-threshold] '5.e3' reads as 5e3; two digits run together fail, and the next precision finds them with a 0 that is stripped
  if (nd > 1U) {
    text[n++] = '.';
    memcpy(text + n, digits + 1, nd - 1U);
    n += nd - 1U;
  }
  (void)snprintf(text + n, sizeof(text) - n, "e%ld", e10);
  char *end = NULL;
  double back = 0.0;
  return c_locale_strtod(text, &end, &back) && back == v;
}

static size_t json_format_f64(double v, char out[FEMU_JSON_F64_MAX_BYTES], bool attributes) {
  out[0] = '\0';
  if (!isfinite(v)) return 0U;
  if (v == 0.0) {
    (void)snprintf(out, FEMU_JSON_F64_MAX_BYTES, "%s", signbit(v) ? "-0.0" : "0.0");
    return strlen(out);
  }
  /* Shortest digits: for each count of significant digits, the correctly rounded one, else the
   * decimal one step above it. At a power of two the interval that reads back as `v` is narrower
   * below than above, so a correctly rounded decimal below `v` can fall outside while the one above
   * is inside. The step below never helps: a correctly rounded decimal above `v` that fails lies
   * beyond the wider half, and the one below it is at least as far on the narrower side. At 17
   * digits the correctly rounded decimal always reads back. */
  char digits[24];
  size_t nd = 0U;
  long e10 = 0L;
  bool found = false;
  // tmt:ignore[integer-threshold] 17 significant digits always read back, so the loop never reaches an 18th
  for (int prec = 0; prec <= 16 && !found; prec++) {
    char sci[48];
    int sn = c_locale_snprintf_e(sci, sizeof(sci), prec, v);
    // tmt:ignore[comparison-boundary,integer-threshold] %.16e of a finite double is at most 24 bytes and does not fail in the C locale
    if (sn <= 0 || (size_t)sn >= sizeof(sci)) return 0U;
    const char *p = sci;
    if (*p == '-') p++;
    nd = 0U;
    while (*p != '\0' && *p != 'e') {
      // tmt:ignore[integer-threshold] %e writes only digits, '.', a sign and 'e', never '/' or ':'
      if (*p >= '0' && *p <= '9') digits[nd++] = *p;
      p++;
    }
    if (*p != 'e' || nd == 0U || nd != (size_t)prec + 1U) return 0U;
    e10 = strtol(p + 1, NULL, 10);
    if (f64_digits_read_back(digits, nd, e10, v)) {
      found = true;
      break;
    }
    /* One step up: add one in the last place, carrying (9.99 becomes 1.000 with the next exponent). */
    char up[24];
    memcpy(up, digits, nd);
    long up_e10 = e10;
    size_t i = nd;
    // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the step up is taken only at powers of two, and none of the 2098 needs a carry (checked)
    while (i > 0U && up[i - 1U] == '9') up[--i] = '0';
    if (i == 0U) {
      up[0] = '1';
      up_e10++;
    } else {
      up[i - 1U]++;
    }
    if (f64_digits_read_back(up, nd, up_e10, v)) {
      memcpy(digits, up, nd);
      e10 = up_e10;
      found = true;
    }
  }
  if (!found) return 0U;
  // tmt:ignore[comparison-boundary,comparison-negation,integer-threshold] the digits found never end in 0 (a shorter count would read back first), so nothing is stripped
  while (nd > 1U && digits[nd - 1U] == '0') nd--;
  /* `zmij` layout: the digits d1..dn stand for 0.d1..dn x 10^kk. */
  long length = (long)nd;
  long kk = e10 + 1L;
  long k = kk - length;
  /* Rust Debug rounds an exact tie away from zero. For p = -k > 0, a binary fraction scaled by 10^p is a half-integer exactly when scaling it by 2^p gives a half-integer, since 5^p is odd.
   * The scaled value then ends in 2.5 or 7.5, so ties-to-even needs a correction only for 2.5. The power-of-two scaling is exact. */
  if (femu_attributes_tie_candidate(attributes, k, (uint8_t)digits[nd - 1U])) {
    double whole;
    if (modf(ldexp(fabs(v), (int)-k), &whole) == 0.5) digits[nd - 1U] = '3';
  }
  size_t n = 0U;
  if (signbit(v)) out[n++] = '-';
  if (k >= 0 && kk <= 16) {
    for (long j = 0; j < length; j++) out[n++] = digits[j];
    for (long j = 0; j < k; j++) out[n++] = '0';
    out[n++] = '.';
    out[n++] = '0';
  } else if (kk > 0 && kk <= 16) {
    for (long j = 0; j < length; j++) {
      if (j == kk) out[n++] = '.';
      out[n++] = digits[j];
    }
  } else if (femu_attributes_fixed_fraction(attributes, kk)) {
    out[n++] = '0';
    out[n++] = '.';
    for (long j = 0; j < -kk; j++) out[n++] = '0';
    for (long j = 0; j < length; j++) out[n++] = digits[j];
  } else {
    out[n++] = digits[0];
    if (length > 1) {
      out[n++] = '.';
      for (long j = 1; j < length; j++) out[n++] = digits[j];
    }
    int en = snprintf(out + n, FEMU_JSON_F64_MAX_BYTES - n, !attributes && kk - 1L >= 0 ? "e+%ld" : "e%ld", kk - 1L);
    // tmt:ignore[comparison-boundary,integer-threshold] snprintf of an exponent always writes something
    if (en <= 0) return 0U;
    n += (size_t)en;
  }
  out[n] = '\0';
  return n;
}

size_t femu_json_format_f64(double v, char out[FEMU_JSON_F64_MAX_BYTES]) {
  return json_format_f64(v, out, false);
}

typedef struct {
  const uint8_t *src;
  size_t len;
  size_t pos;
  uint32_t max_depth;
  bool allow_nonfinite_float;
  bool preserve_unsigned;
  bool preserve_negative_zero;
  femu_arena_t *arena;
} json_parser_t;

static size_t encode_utf8_scalar(uint32_t cp, uint8_t out[4]) {
  if (cp <= 0x7FU) {
    out[0U] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 0x7FFU) {
    out[0U] = (uint8_t)(0xC0U | (cp >> 6U));
    out[1U] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 2U;
  }
  if (cp <= 0xFFFFU) {
    out[0U] = (uint8_t)(0xE0U | (cp >> 12U));
    out[1U] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
    out[2U] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
  }
  out[0U] = (uint8_t)(0xF0U | (cp >> 18U));
  out[1U] = (uint8_t)(0x80U | ((cp >> 12U) & 0x3FU));
  out[2U] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
  out[3U] = (uint8_t)(0x80U | (cp & 0x3FU));
  return 4U;
}

static femu_json_err_t parse_string_slice(json_parser_t *p, femu_slice_t *out_str) {
  if (p->pos >= p->len || p->src[p->pos] != '"') {
    return FEMU_JSON_ERR_SYNTAX;
  }
  p->pos += 1U;
  size_t start = p->pos;
  size_t hit = scan_json_plain_run(p->src, p->len, start);
  if (hit >= p->len) {
    p->pos = p->len;
    return FEMU_JSON_ERR_EOF;
  }

  uint8_t stop = p->src[hit];
  if (stop < 0x20U) {
    p->pos = hit;
    return FEMU_JSON_ERR_CONTROL_CHAR;
  }

  /* Fast zero-copy path: no backslash escapes anywhere in the string! */
  if (stop == '"') {
    size_t slen = hit - start;
    if (!femu_utf8_validate(p->src + start, slen)) {
      p->pos = start;
      return FEMU_JSON_ERR_INVALID_UTF8;
    }
    p->pos = hit + 1U;
    *out_str = femu_slice_from_bytes(p->src + start, slen);
    return FEMU_JSON_OK;
  }

  /* Slow path (`stop == '\\'`): first locate closing `"` to bound exact arena buffer size.
     By `FemuJsonEscape.lemma_spec_decode_escape_sound`, decoded UTF-8 length <= raw_len! */
  size_t scan = hit;
  while (scan < p->len) {
    uint8_t b = p->src[scan];
    if (b == '"') {
      break;
    }
    if (b < 0x20U) {
      p->pos = scan;
      return FEMU_JSON_ERR_CONTROL_CHAR;
    }
    if (b == '\\') {
      if (scan + 1U >= p->len) {
        p->pos = p->len;
        return FEMU_JSON_ERR_EOF;
      }
      if (p->src[scan + 1U] < 0x20U) {
        p->pos = scan + 1U;
        return FEMU_JSON_ERR_BAD_ESCAPE;
      }
      scan += 2U;
    } else {
      scan = scan_json_plain_run(p->src, p->len, scan + 1U);
    }
  }
  if (scan >= p->len) {
    p->pos = p->len;
    return FEMU_JSON_ERR_EOF;
  }

  size_t close_pos = scan;
  size_t raw_len = close_pos - start;
  if (close_pos > (size_t)UINT32_MAX) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(p->arena, raw_len == 0U ? 1U : raw_len, 1U);
  if (dst == NULL) {
    return FEMU_JSON_ERR_OOM;
  }

  size_t out_len = 0U;
  size_t cur = start;
  while (cur < close_pos) {
    size_t run_end = scan_json_plain_run(p->src, close_pos, cur);
    if (run_end > cur) {
      size_t rlen = run_end - cur;
      if (!femu_utf8_validate(p->src + cur, rlen)) {
        p->pos = cur;
        return FEMU_JSON_ERR_INVALID_UTF8;
      }
      memcpy(dst + out_len, p->src + cur, rlen);
      out_len += rlen;
      cur = run_end;
    }
    if (cur < close_pos) {
      /* Must be `'\\'` since `close_pos` is the first unescaped `'"'` and `< 0x20` was checked */
      uint32_t cp = 0U;
      uint32_t next32 = 0U;
      uint8_t st = FemuJsonEscape_json_decode_escape(
          (uint8_t *)(uintptr_t)p->src,
          (uint32_t)p->len,
          (uint32_t)(cur + 1U),
          (uint32_t)close_pos,
          &cp,
          &next32);
      if (st != 0U) {
        p->pos = cur + 1U;
        return map_escape_status(st);
      }
      uint8_t u8[4];
      size_t ulen = encode_utf8_scalar(cp, u8);
      memcpy(dst + out_len, u8, ulen);
      out_len += ulen;
      cur = (size_t)next32;
    }
  }

  p->pos = close_pos + 1U;
  *out_str = femu_slice_from_bytes(dst, out_len);
  return FEMU_JSON_OK;
}

static femu_json_err_t parse_number_value(json_parser_t *p, femu_json_val_t *out_val) {
  size_t start = p->pos;
  bool neg = false;
  if (p->pos < p->len && p->src[p->pos] == '-') {
    neg = true;
    p->pos += 1U;
  }
  size_t digits_start = p->pos;
  p->pos = femu_decimal_end(p->src, p->len, p->pos);
  if (p->pos == digits_start) {
    return FEMU_JSON_ERR_SYNTAX;
  }
  if (p->pos - digits_start > 1U && p->src[digits_start] == '0') {
    p->pos = digits_start;
    return FEMU_JSON_ERR_LEADING_ZERO;
  }

  bool is_int = true;
  if (p->pos < p->len && p->src[p->pos] == '.') {
    is_int = false;
    p->pos += 1U;
    size_t frac_start = p->pos;
    p->pos = femu_decimal_end(p->src, p->len, p->pos);
    if (p->pos == frac_start) {
      return FEMU_JSON_ERR_SYNTAX;
    }
  }
  if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
    is_int = false;
    p->pos += 1U;
    if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
      p->pos += 1U;
    }
    size_t exp_start = p->pos;
    p->pos = femu_decimal_end(p->src, p->len, p->pos);
    if (p->pos == exp_start) {
      return FEMU_JSON_ERR_SYNTAX;
    }
  }

  if (is_int) {
    uint64_t limit = neg ? 9223372036854775808ULL : 9223372036854775807ULL;
    if (!neg && p->preserve_unsigned) limit = UINT64_MAX;
    uint64_t acc = 0ULL;
    bool fits = true;
    for (size_t i = digits_start; i < p->pos; i++) {
      uint8_t digit = (uint8_t)(p->src[i] - '0');
      if (!femu_json_decimal_append(acc, limit, digit, &acc)) {
        fits = false;
        break;
      }
    }
    if (fits) {
      if (p->preserve_negative_zero && neg && acc == 0ULL) {
        out_val->kind = FEMU_JSON_DOUBLE;
        out_val->u.double_val = -0.0;
        return FEMU_JSON_OK;
      }
      if (!neg && acc > (uint64_t)INT64_MAX) {
        out_val->kind = FEMU_JSON_UINT64;
        out_val->u.uint64_val = acc;
        return FEMU_JSON_OK;
      }
      out_val->kind = FEMU_JSON_INT64;
      if (!neg) {
        out_val->u.int64_val = (int64_t)acc;
      } else if (acc == 9223372036854775808ULL) {
        out_val->u.int64_val = (-9223372036854775807LL - 1LL);
      } else {
        out_val->u.int64_val = -(int64_t)acc;
      }
      return FEMU_JSON_OK;
    }
  }

  size_t tlen = p->pos - start;
  char stack_buf[256];
  char *num_cstr = stack_buf;
  if (tlen >= sizeof(stack_buf)) {
    num_cstr = (char *)femu_arena_alloc_aligned(p->arena, tlen + 1U, 1U);
    if (num_cstr == NULL) {
      return FEMU_JSON_ERR_OOM;
    }
  }
  memcpy(num_cstr, p->src + start, tlen);
  num_cstr[tlen] = '\0';

  errno = 0;
  char *endptr = NULL;
  double dv = 0.0;
  if (!c_locale_strtod(num_cstr, &endptr, &dv)) {
    return FEMU_JSON_ERR_OOM;
  }
  if (endptr != num_cstr + tlen) {
    return FEMU_JSON_ERR_SYNTAX;
  }
  if (!isfinite(dv) && !p->allow_nonfinite_float) {
    return FEMU_JSON_ERR_NUMBER_RANGE;
  }
  out_val->kind = FEMU_JSON_DOUBLE;
  out_val->u.double_val = dv;
  return FEMU_JSON_OK;
}

typedef struct json_arr_node {
  struct json_arr_node *next;
  femu_json_val_t val;
} json_arr_node_t;

typedef struct {
  femu_slice_t key;
  femu_json_obj_node_t *node;
  size_t seq_order;
} obj_sort_item_t;

int femu_json_parsed_member_source_cmp(const void *lhs, const void *rhs) {
  const femu_json_member_t *a = lhs;
  const femu_json_member_t *b = rhs;
  const femu_json_obj_node_t *left = (const femu_json_obj_node_t *)a->value;
  const femu_json_obj_node_t *right = (const femu_json_obj_node_t *)b->value;
  return (left->seq_order > right->seq_order) - (left->seq_order < right->seq_order);
}

static int cmp_obj_sort_items(const void *pa, const void *pb) {
  const obj_sort_item_t *a = (const obj_sort_item_t *)pa;
  const obj_sort_item_t *b = (const obj_sort_item_t *)pb;
  int c = femu_slice_cmp(a->key, b->key);
  if (c != 0) {
    return c;
  }
  return a->seq_order < b->seq_order ? -1 : (a->seq_order > b->seq_order ? 1 : 0);
}

femu_json_err_t femu_json_finalize_object(femu_json_obj_node_t *head,
                                          size_t raw_count,
                                          femu_arena_t *arena,
                                          femu_json_val_t *out_val) {
  if (raw_count == 0U) {
    out_val->kind = FEMU_JSON_OBJECT;
    out_val->u.object_val.members = NULL;
    out_val->u.object_val.count = 0U;
    return FEMU_JSON_OK;
  }
  obj_sort_item_t *sorted =
      (obj_sort_item_t *)femu_arena_alloc(arena, raw_count * sizeof(obj_sort_item_t));
  if (sorted == NULL) {
    return FEMU_JSON_ERR_OOM;
  }
  size_t idx = 0U;
  for (femu_json_obj_node_t *n = head; n != NULL; n = n->next) {
    sorted[idx].key = n->key;
    n->repeated = false;
    sorted[idx].node = n;
    sorted[idx].seq_order = n->seq_order;
    idx += 1U;
  }
  if (raw_count <= 16U) {
    for (size_t i = 1U; i < raw_count; i++) {
      obj_sort_item_t cur = sorted[i];
      size_t j = i;
      while (j > 0U && cmp_obj_sort_items(&sorted[j - 1U], &cur) > 0) {
        sorted[j] = sorted[j - 1U];
        j -= 1U;
      }
      sorted[j] = cur;
    }
  } else {
    qsort(sorted, raw_count, sizeof(obj_sort_item_t), cmp_obj_sort_items);
  }

  /* Last-wins deduplication matching `BTreeMap::insert` (`json.rs:392`) */
  size_t unique_count = 0U;
  for (size_t i = 0U; i < raw_count; i++) {
    if (i + 1U < raw_count && femu_slice_eq(sorted[i].key, sorted[i + 1U].key)) {
      /* Keep the first position of a repeated key and the last value. */
      sorted[i + 1U].node->repeated = true;
      sorted[i + 1U].node->seq_order = sorted[i].node->seq_order;
      continue;
    }
    sorted[unique_count++] = sorted[i];
  }

  femu_json_member_t *members =
      (femu_json_member_t *)femu_arena_alloc(arena, unique_count * sizeof(femu_json_member_t));
  if (members == NULL) {
    return FEMU_JSON_ERR_OOM;
  }
  for (size_t i = 0U; i < unique_count; i++) {
    members[i].key = sorted[i].key;
    members[i].value = &sorted[i].node->val;
  }
  out_val->kind = FEMU_JSON_OBJECT;
  out_val->u.object_val.members = members;
  out_val->u.object_val.count = unique_count;
  return FEMU_JSON_OK;
}

static femu_json_err_t parse_value_rec(json_parser_t *p, uint32_t depth, femu_json_val_t *out_val) {
  if (depth > p->max_depth) {
    return FEMU_JSON_ERR_MAX_DEPTH;
  }
  if (p->pos >= p->len) {
    return FEMU_JSON_ERR_EOF;
  }

  uint8_t b = p->src[p->pos];
  switch (b) {
    case 'n':
      if (p->len - p->pos < 4U || memcmp(p->src + p->pos, "null", 4U) != 0) {
        return FEMU_JSON_ERR_SYNTAX;
      }
      p->pos += 4U;
      out_val->kind = FEMU_JSON_NULL;
      return FEMU_JSON_OK;

    case 't':
      if (p->len - p->pos < 4U || memcmp(p->src + p->pos, "true", 4U) != 0) {
        return FEMU_JSON_ERR_SYNTAX;
      }
      p->pos += 4U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = true;
      return FEMU_JSON_OK;

    case 'f':
      if (p->len - p->pos < 5U || memcmp(p->src + p->pos, "false", 5U) != 0) {
        return FEMU_JSON_ERR_SYNTAX;
      }
      p->pos += 5U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = false;
      return FEMU_JSON_OK;

    case '"': {
      femu_slice_t s;
      femu_json_err_t err = parse_string_slice(p, &s);
      if (err != FEMU_JSON_OK) {
        return err;
      }
      out_val->kind = FEMU_JSON_STRING;
      out_val->u.str_val = s;
      return FEMU_JSON_OK;
    }

    case '[': {
      p->pos += 1U;
      p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
      if (p->pos >= p->len) {
        return FEMU_JSON_ERR_EOF;
      }
      if (p->src[p->pos] == ']') {
        p->pos += 1U;
        out_val->kind = FEMU_JSON_ARRAY;
        out_val->u.array_val.items = NULL;
        out_val->u.array_val.count = 0U;
        return FEMU_JSON_OK;
      }

      json_arr_node_t *head = NULL, *tail = NULL;
      size_t count = 0U;
      for (;;) {
        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
        json_arr_node_t *node =
            (json_arr_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(json_arr_node_t));
        if (node == NULL) {
          return FEMU_JSON_ERR_OOM;
        }
        femu_json_err_t err = parse_value_rec(p, depth + 1U, &node->val);
        if (err != FEMU_JSON_OK) {
          return err;
        }
        if (tail == NULL) {
          head = node;
          tail = node;
        } else {
          tail->next = node;
          tail = node;
        }
        count += 1U;

        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
        if (p->pos >= p->len) {
          return FEMU_JSON_ERR_EOF;
        }
        if (p->src[p->pos] == ',') {
          p->pos += 1U;
        } else if (p->src[p->pos] == ']') {
          p->pos += 1U;
          break;
        } else {
          return FEMU_JSON_ERR_SYNTAX;
        }
      }

      femu_json_val_t *items =
          (femu_json_val_t *)femu_arena_alloc(p->arena, count * sizeof(femu_json_val_t));
      if (items == NULL) {
        return FEMU_JSON_ERR_OOM;
      }
      size_t idx = 0U;
      for (json_arr_node_t *n = head; n != NULL; n = n->next) {
        items[idx++] = n->val;
      }
      out_val->kind = FEMU_JSON_ARRAY;
      out_val->u.array_val.items = items;
      out_val->u.array_val.count = count;
      return FEMU_JSON_OK;
    }

    case '{': {
      p->pos += 1U;
      p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
      if (p->pos >= p->len) {
        return FEMU_JSON_ERR_EOF;
      }
      if (p->src[p->pos] == '}') {
        p->pos += 1U;
        out_val->kind = FEMU_JSON_OBJECT;
        out_val->u.object_val.members = NULL;
        out_val->u.object_val.count = 0U;
        return FEMU_JSON_OK;
      }

      femu_json_obj_node_t *head = NULL, *tail = NULL;
      size_t raw_count = 0U;
      for (;;) {
        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
        if (p->pos >= p->len) {
          return FEMU_JSON_ERR_EOF;
        }
        if (p->src[p->pos] != '"') {
          return FEMU_JSON_ERR_SYNTAX;
        }
        femu_json_obj_node_t *node =
            (femu_json_obj_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(femu_json_obj_node_t));
        if (node == NULL) {
          return FEMU_JSON_ERR_OOM;
        }
        femu_json_err_t kerr = parse_string_slice(p, &node->key);
        if (kerr != FEMU_JSON_OK) {
          return kerr;
        }
        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
          return p->pos >= p->len ? FEMU_JSON_ERR_EOF : FEMU_JSON_ERR_SYNTAX;
        }
        p->pos += 1U;
        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);

        femu_json_err_t verr = parse_value_rec(p, depth + 1U, &node->val);
        if (verr != FEMU_JSON_OK) {
          return verr;
        }
        node->seq_order = raw_count;
        if (tail == NULL) {
          head = node;
          tail = node;
        } else {
          tail->next = node;
          tail = node;
        }
        raw_count += 1U;

        p->pos = femu_json_skip_ws(p->src, p->len, p->pos);
        if (p->pos >= p->len) {
          return FEMU_JSON_ERR_EOF;
        }
        if (p->src[p->pos] == ',') {
          p->pos += 1U;
        } else if (p->src[p->pos] == '}') {
          p->pos += 1U;
          break;
        } else {
          return FEMU_JSON_ERR_SYNTAX;
        }
      }

      return femu_json_finalize_object(head, raw_count, p->arena, out_val);
    }

    default:
      if (b == '-' || (b >= '0' && b <= '9')) {
        return parse_number_value(p, out_val);
      }
      return FEMU_JSON_ERR_SYNTAX;
  }
}

static femu_json_err_t parse_document(femu_slice_t input,
                                      femu_arena_t *arena,
                                      femu_json_parse_opts_t opts,
                                      bool preserve_unsigned, bool preserve_negative_zero,
                                      femu_json_val_t *out_root,
                                      size_t *out_err_offset) {
  if (out_err_offset != NULL) {
    *out_err_offset = 0U;
  }
  uint32_t eff_max_depth =
      opts.max_depth == 0U ? FEMU_JSON_DEFAULT_MAX_DEPTH : opts.max_depth;
  if (arena == NULL || out_root == NULL || (input.len > 0U && input.ptr == NULL) ||
      input.len > (size_t)UINT32_MAX || eff_max_depth > FEMU_JSON_HARD_MAX_DEPTH) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  if (input.len == 0U) {
    return FEMU_JSON_ERR_EOF;
  }

  json_parser_t p;
  p.src = input.ptr;
  p.len = input.len;
  p.pos = femu_json_skip_ws(input.ptr, input.len, 0U);
  p.max_depth = eff_max_depth;
  p.allow_nonfinite_float = opts.allow_nonfinite_float;
  p.preserve_unsigned = preserve_unsigned;
  p.preserve_negative_zero = preserve_negative_zero;
  p.arena = arena;

  if (p.pos >= p.len) {
    if (out_err_offset != NULL) *out_err_offset = p.pos;
    return FEMU_JSON_ERR_EOF;
  }

  femu_json_err_t err = parse_value_rec(&p, 0U, out_root);
  if (err != FEMU_JSON_OK) {
    if (out_err_offset != NULL) *out_err_offset = p.pos;
    return err;
  }

  p.pos = femu_json_skip_ws(p.src, p.len, p.pos);
  if (p.pos != p.len) {
    if (out_err_offset != NULL) *out_err_offset = p.pos;
    return FEMU_JSON_ERR_TRAILING_BYTES;
  }
  return FEMU_JSON_OK;
}

femu_json_err_t femu_json_parse_ex(femu_slice_t input,
                                   femu_arena_t *arena,
                                   femu_json_parse_opts_t opts,
                                   femu_json_val_t *out_root,
                                   size_t *out_err_offset) {
  return parse_document(input, arena, opts, false, false, out_root, out_err_offset);
}

femu_json_err_t femu_json_parse_unsigned(femu_slice_t input, femu_arena_t *arena, femu_json_parse_opts_t opts,
                                         femu_json_val_t *out_root) {
  return parse_document(input, arena, opts, true, false, out_root, NULL);
}

femu_json_err_t femu_json_parse_preserve_number_kinds_ex(femu_slice_t input, femu_arena_t *arena,
                                                       femu_json_parse_opts_t opts, femu_json_val_t *out_root) {
  return parse_document(input, arena, opts, true, true, out_root, NULL);
}

femu_json_err_t femu_json_parse_preserve_number_kinds(femu_slice_t input, femu_arena_t *arena, femu_json_val_t *out_root) {
  const femu_json_parse_opts_t opts = {FEMU_JSON_DEFAULT_MAX_DEPTH, false};
  return parse_document(input, arena, opts, true, true, out_root, NULL);
}

const femu_json_val_t *femu_json_object_get(const femu_json_val_t *obj, femu_slice_t key) {
  if (obj == NULL || obj->kind != FEMU_JSON_OBJECT || (key.len > 0U && key.ptr == NULL)) {
    return NULL;
  }
  size_t lo = 0U;
  size_t hi = obj->u.object_val.count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    int c = femu_slice_cmp(obj->u.object_val.members[mid].key, key);
    if (c < 0) {
      lo = mid + 1U;
    } else if (c > 0) {
      hi = mid;
    } else {
      return obj->u.object_val.members[mid].value;
    }
  }
  return NULL;
}

bool femu_json_value_eq(const femu_json_val_t *a, const femu_json_val_t *b) {
  if (a == NULL || b == NULL || a->kind != b->kind) {
    return false;
  }
  switch (a->kind) {
    case FEMU_JSON_NULL:
      return true;
    case FEMU_JSON_BOOL:
      return a->u.bool_val == b->u.bool_val;
    case FEMU_JSON_INT64:
      return a->u.int64_val == b->u.int64_val;
    case FEMU_JSON_UINT64:
      return a->u.uint64_val == b->u.uint64_val;
    case FEMU_JSON_DOUBLE:
      return a->u.double_val == b->u.double_val;
    case FEMU_JSON_STRING:
      return femu_slice_eq(a->u.str_val, b->u.str_val);
    case FEMU_JSON_ARRAY:
      if (a->u.array_val.count != b->u.array_val.count) return false;
      for (size_t i = 0U; i < a->u.array_val.count; i++) {
        if (!femu_json_value_eq(&a->u.array_val.items[i], &b->u.array_val.items[i])) return false;
      }
      return true;
    case FEMU_JSON_OBJECT:
      if (a->u.object_val.count != b->u.object_val.count) return false;
      for (size_t i = 0U; i < a->u.object_val.count; i++) {
        const femu_json_member_t *x = &a->u.object_val.members[i];
        const femu_json_member_t *y = &b->u.object_val.members[i];
        if (!femu_slice_eq(x->key, y->key) || !femu_json_value_eq(x->value, y->value)) return false;
      }
      return true;
  }
  return false;
}

/* --- Compact Canonical RFC 8259 JSON Writer --- */

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
  femu_arena_t *arena;
  bool attributes;
} json_writer_t;

static bool jw_reserve(json_writer_t *w, size_t add) {
  if (add <= w->cap - w->len) {
    return true;
  }
  if (w->len > SIZE_MAX - add) {
    return false;
  }
  size_t need = w->len + add;
  size_t ncap = w->cap == 0U ? 128U : w->cap;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2U) {
      ncap = need;
      break;
    }
    ncap *= 2U;
  }
  uint8_t *nbuf = (uint8_t *)femu_arena_alloc_aligned(w->arena, ncap, 1U);
  if (nbuf == NULL) {
    return false;
  }
  if (w->len > 0U) {
    memcpy(nbuf, w->buf, w->len);
  }
  w->buf = nbuf;
  w->cap = ncap;
  return true;
}

static bool jw_put_bytes(json_writer_t *w, const void *src, size_t n) {
  if (n == 0U) return true;
  if (!jw_reserve(w, n)) return false;
  memcpy(w->buf + w->len, src, n);
  w->len += n;
  return true;
}

static bool jw_put_byte(json_writer_t *w, uint8_t b) {
  if (!jw_reserve(w, 1U)) return false;
  w->buf[w->len++] = b;
  return true;
}

static bool jw_write_escaped_str(json_writer_t *w, femu_slice_t s) {
  static const char kHex[] = "0123456789abcdef";
  if (!jw_put_byte(w, '"')) return false;
  size_t cur = 0U;
  while (cur < s.len) {
    size_t run = scan_json_plain_run(s.ptr, s.len, cur);
    if (run > cur) {
      if (!jw_put_bytes(w, s.ptr + cur, run - cur)) return false;
      cur = run;
    }
    if (cur < s.len) {
      uint8_t b = s.ptr[cur++];
      switch (b) {
        case '"':  if (!jw_put_bytes(w, "\\\"", 2U)) return false; break;
        case '\\': if (!jw_put_bytes(w, "\\\\", 2U)) return false; break;
        case '\b': if (!jw_put_bytes(w, w->attributes ? "\\u0008" : "\\b", w->attributes ? 6U : 2U)) return false; break;
        case '\f': if (!jw_put_bytes(w, w->attributes ? "\\u000c" : "\\f", w->attributes ? 6U : 2U)) return false; break;
        case '\n': if (!jw_put_bytes(w, "\\n", 2U)) return false; break;
        case '\r': if (!jw_put_bytes(w, "\\r", 2U)) return false; break;
        case '\t': if (!jw_put_bytes(w, "\\t", 2U)) return false; break;
        default: {
          char esc[6] = {'\\', 'u', '0', '0', kHex[(b >> 4U) & 0xFU], kHex[b & 0xFU]};
          if (!jw_put_bytes(w, esc, 6U)) return false;
          break;
        }
      }
    }
  }
  return jw_put_byte(w, '"');
}

static femu_json_err_t jw_write_str(json_writer_t *w, femu_slice_t s) {
  if (!femu_utf8_validate(s.ptr, s.len)) return FEMU_JSON_ERR_INVALID_UTF8;
  return jw_write_escaped_str(w, s) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
}

static femu_json_err_t jw_write_val_rec(json_writer_t *w, const femu_json_val_t *v, uint32_t depth) {
  if (depth > FEMU_JSON_HARD_MAX_DEPTH) {
    return FEMU_JSON_ERR_MAX_DEPTH;
  }
  switch (v->kind) {
    case FEMU_JSON_NULL:
      return jw_put_bytes(w, "null", 4U) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    case FEMU_JSON_BOOL:
      return (v->u.bool_val ? jw_put_bytes(w, "true", 4U) : jw_put_bytes(w, "false", 5U))
                 ? FEMU_JSON_OK
                 : FEMU_JSON_ERR_OOM;
    case FEMU_JSON_INT64: {
      char tmp[32];
      int n = snprintf(tmp, sizeof(tmp), "%lld", (long long)v->u.int64_val);
      return (n > 0 && (size_t)n < sizeof(tmp) && jw_put_bytes(w, tmp, (size_t)n))
                 ? FEMU_JSON_OK
                 : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_UINT64: {
      char tmp[32];
      int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v->u.uint64_val);
      return (n > 0 && (size_t)n < sizeof(tmp) && jw_put_bytes(w, tmp, (size_t)n))
                 ? FEMU_JSON_OK
                 : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_DOUBLE: {
      if (!isfinite(v->u.double_val)) {
      if (w->attributes) return jw_put_bytes(w, "null", 4U) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
        return FEMU_JSON_ERR_NUMBER_RANGE;
      }
      /* As the reference's services write a JSON double (serde_json `to_string`): shortest
       * round-trip digits, `-0.0` included. */
      char tmp[FEMU_JSON_F64_MAX_BYTES];
      size_t n = json_format_f64(v->u.double_val, tmp, w->attributes);
      if (n == 0U) {
        return FEMU_JSON_ERR_OOM;
      }
      return jw_put_bytes(w, tmp, n) ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_STRING:
      return jw_write_str(w, v->u.str_val);
    case FEMU_JSON_ARRAY: {
      if (!jw_put_byte(w, '[')) return FEMU_JSON_ERR_OOM;
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        if (i > 0U && !jw_put_byte(w, ',')) return FEMU_JSON_ERR_OOM;
        femu_json_err_t err = jw_write_val_rec(w, &v->u.array_val.items[i], depth + 1U);
        if (err != FEMU_JSON_OK) return err;
      }
      return jw_put_byte(w, ']') ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    case FEMU_JSON_OBJECT: {
      if (!jw_put_byte(w, '{')) return FEMU_JSON_ERR_OOM;
      for (size_t i = 0U; i < v->u.object_val.count; i++) {
        if (i > 0U && !jw_put_byte(w, ',')) return FEMU_JSON_ERR_OOM;
        femu_slice_t k = v->u.object_val.members[i].key;
        if (!femu_utf8_validate(k.ptr, k.len)) return FEMU_JSON_ERR_INVALID_UTF8;
        if (!jw_write_escaped_str(w, k) || !jw_put_byte(w, ':')) return FEMU_JSON_ERR_OOM;
        femu_json_err_t err = jw_write_val_rec(w, v->u.object_val.members[i].value, depth + 1U);
        if (err != FEMU_JSON_OK) return err;
      }
      return jw_put_byte(w, '}') ? FEMU_JSON_OK : FEMU_JSON_ERR_OOM;
    }
    default:
      return FEMU_JSON_ERR_INVALID_INPUT;
  }
}

static femu_json_err_t json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json,
                                  bool attributes) {
  if (val == NULL || arena == NULL || out_json == NULL) {
    return FEMU_JSON_ERR_INVALID_INPUT;
  }
  json_writer_t w = {NULL, 0U, 0U, arena, attributes};
  femu_json_err_t err = jw_write_val_rec(&w, val, 0U);
  if (err != FEMU_JSON_OK) {
    return err;
  }
  *out_json = femu_slice_from_bytes(w.buf, w.len);
  return FEMU_JSON_OK;
}

femu_json_err_t femu_json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json) {
  return json_write(val, arena, out_json, false);
}

femu_json_err_t femu_json_write_string(femu_slice_t text, femu_arena_t *arena, femu_slice_t *out_json) {
  json_writer_t w = {NULL, 0U, 0U, arena, false};
  femu_json_err_t err = jw_write_str(&w, text);
  if (err == FEMU_JSON_OK) *out_json = femu_slice_from_bytes(w.buf, w.len);
  return err;
}

femu_json_err_t femu_json_write_attributes(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *out_json) {
  return json_write(val, arena, out_json, true);
}

#endif /* !C2PULSE */
