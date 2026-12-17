/* Realtime Database Security Rules: the read and write decisions (fireemu-core-database/src/rules/mod.rs:267-547,
 * rules/eval.rs). See femu_rtdb_rules_eval.h.
 *
 * One rule is evaluated with an arena of its own and a counter of work; any error (a type the operation does not
 * take, a bound passed, an allocation that failed) makes the expression's value absent, and a rule is true only when
 * its value is the boolean `true`. */

#include "femu_rtdb_rules_eval.h"

/* The kernel is plain C for c2pulse; the rest only for the C compilers. */
bool femu_rtdb_rules_charge_fits(uint64_t work, uint64_t amount)
  _ensures(return == (work <= 1073741824 && amount <= 1073741824 - work))
{
  return work <= 1073741824U && amount <= 1073741824U - work;
}

bool femu_rtdb_coverage_fits(uint32_t count, uint32_t used, uint32_t bytes)
  _ensures(return == (count < 64 && used <= 65536 && bytes <= 65536 - used))
{
  return count < 64U && used <= 65536U && bytes <= 65536U - used;
}

/* --- Text and counters, proved (the rest of the file uses them) --- */

#define FEMU_RTDB_RULES_UTF8_WIDTH(c) ((c) < 128 ? 1 : ((c) < 2048 ? 2 : ((c) < 65536 ? 3 : 4)))

static size_t utf8_width(uint32_t c)
  _ensures(return == FEMU_RTDB_RULES_UTF8_WIDTH(c))
{
  return c < 0x80U ? 1U : c < 0x800U ? 2U : c < 0x10000U ? 3U : 4U;
}

/* The (W)UTF-8 bytes of `c` into `out`, their count. Any value below 2^21 has its four-byte form. */
static size_t utf8_put(_array uint8_t *out, uint32_t c)
  _requires(out._length >= FEMU_RTDB_RULES_UTF8_WIDTH(c) && c < 2097152)
  _ensures(out._length == _old(out._length))
  _ensures(return == FEMU_RTDB_RULES_UTF8_WIDTH(c))
  _ensures(return == 1 ==> out[0] == c)
  _ensures(return == 2 ==> (out[0] == 192 + c / 64 && out[1] == 128 + c % 64))
  _ensures(return == 3 ==> (out[0] == 224 + c / 4096 && out[1] == 128 + (c / 64) % 64 && out[2] == 128 + c % 64))
  _ensures(return == 4 ==> (out[0] == 240 + c / 262144 && out[1] == 128 + (c / 4096) % 64 && out[2] == 128 + (c / 64) % 64 && out[3] == 128 + c % 64))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  /* Arithmetic in place of shifts and masks: the same bytes, in a form the prover reads. */
  if (c < 0x80U) {
    out[0] = (uint8_t)c;
    return 1U;
  }
  if (c < 0x800U) {
    out[0] = (uint8_t)(0xC0U + c / 64U);
    out[1] = (uint8_t)(0x80U + c % 64U);
    return 2U;
  }
  if (c < 0x10000U) {
    out[0] = (uint8_t)(0xE0U + c / 4096U);
    out[1] = (uint8_t)(0x80U + (c / 64U) % 64U);
    out[2] = (uint8_t)(0x80U + c % 64U);
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U + c / 262144U);
  out[1] = (uint8_t)(0x80U + (c / 4096U) % 64U);
  out[2] = (uint8_t)(0x80U + (c / 64U) % 64U);
  out[3] = (uint8_t)(0x80U + c % 64U);
  return 4U;
}

/* The UTF-16 units UTF-8 bytes stand for, as a function for the contract of utf16_count: a lead byte of four bytes
 * two, any other byte that is no continuation one. */
_include_pulse(RtdbRulesUnits,
  module S = FStar.Seq
  let byte_units (b: nat) : nat = if b >= 128 && b < 192 then 0 else if b >= 240 then 2 else 1
  let rec units (s: S.seq FStar.UInt8.t) (i acc: nat) : Tot nat (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then acc
    else units s (i + 1) (acc + byte_units (FStar.UInt8.v (S.index s i)))
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The UTF-16 units a byte of UTF-8 starts: none for a continuation byte, two for the lead of four bytes. */
static size_t utf16_units_of_byte(uint8_t b)
  _ensures(return == ((b >= 128 && b < 192) ? 0 : (b >= 240 ? 2 : 1)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbRulesUnits.byte_units (FStar.UInt8.v $(b))))
{
  if (b >= 0x80U && b < 0xC0U) return 0U;
  return b >= 0xF0U ? 2U : 1U;
}

/* The UTF-16 length of UTF-8 text. */
static size_t utf16_count(_array const uint8_t *s, size_t len)
  _requires(len == s._length && len <= 1073741824) /* the charge of the call bounds it */
  _ensures(return <= 2 * len)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbRulesUnits.units (reveal val_s) 0 0))
{
  size_t n = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == s._length && n <= 2 * i)
    _invariant((_Bool)_inline_pulse(RtdbRulesUnits.units (reveal val_s) 0 0 == RtdbRulesUnits.units (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n))))
    _decreases(len - i)
  {
    n = n + utf16_units_of_byte(s[i]);
    i = i + 1U;
  }
  return n;
}

/* Whether UTF-8 text holds a character beyond the Basic Multilingual Plane (a lead byte of four bytes). */
static bool has_astral(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures(return == !_forall(size_t j, j < len ==> s[j] < 240))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] < 240))
    _decreases(len - i)
  {
    if (s[i] >= 0xF0U) return true;
    i++;
  }
  return false;
}

/* The order of two strings of UTF-16 units: the first unit that differs, else the shorter first. */
static int units_cmp(_array const uint16_t *a, size_t a_len, _array const uint16_t *b, size_t b_len)
  _requires(a_len == a._length && b_len == b._length)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures((return == 0) == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
  _ensures((return == -1) == _exists(size_t k, k <= a_len && k <= b_len &&
                                     _forall(size_t j, j < k ==> a[j] == b[j]) &&
                                     ((k < a_len && k < b_len && a[k] < b[k]) || (k == a_len && k < b_len))))
{
  size_t n = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a_len && n <= b_len && (n == a_len || n == b_len))
    _invariant(a_len == a._length && b_len == b._length)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(n - i)
  {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    i++;
  }
  return a_len < b_len ? -1 : a_len > b_len ? 1 : 0;
}

/* Whether a key is `.priority`. */
static bool is_priority_key(_array const uint8_t *key, size_t len)
  _requires(len == key._length)
  _ensures(return == (len == 9 && key[0] == 46 && key[1] == 112 && key[2] == 114 && key[3] == 105 && key[4] == 111 &&
                      key[5] == 114 && key[6] == 105 && key[7] == 116 && key[8] == 121))
{
  return len == 9U && key[0] == '.' && key[1] == 'p' && key[2] == 'r' && key[3] == 'i' && key[4] == 'o' &&
         key[5] == 'r' && key[6] == 'i' && key[7] == 't' && key[8] == 'y';
}

/* One more, short of the largest count. */
static void increment_count(int64_t *count)
  _ensures(*count == (_old(*count) < 9223372036854775807 ? _old(*count) + 1 : _old(*count)))
{
  if (*count < INT64_MAX) ++*count;
}

/* Where the keys of a location joined by `/` start and end, as functions for the contracts of key_at. */
_include_pulse(RtdbRulesKeys,
  module S = FStar.Seq
  (* The first `/` from `at` on before `len`, or `at` itself once it is at `len` or past it. *)
  let rec key_end (s: S.seq FStar.UInt8.t) (len: nat) (at: nat) : Tot nat (decreases (if at < len then len - at else 0)) =
    if at >= len || at >= S.length s then at
    else if FStar.UInt8.v (S.index s at) = 47 then at
    else key_end s len (at + 1)
  (* The start of key `k`: past `k` separators from `at`. *)
  let rec key_start (s: S.seq FStar.UInt8.t) (len: nat) (at: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then at else key_start s len (key_end s len at + 1) (k - 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The end of the key that starts at `at`: the next `/`, or the end of the text. */
static size_t key_end(_array const uint8_t *text, size_t len, size_t at)
  _requires(len == text._length)
  _ensures(return >= at && (at <= len ==> return <= len))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == RtdbRulesKeys.key_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at))))
{
  size_t end = at;
  while (end < len && text[end] != '/')
    _invariant(at <= end && (at <= len ==> end <= len) && len == text._length)
    _invariant((_Bool)_inline_pulse(RtdbRulesKeys.key_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at)) ==
                                    RtdbRulesKeys.key_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(end))))
    _decreases(len - end)
  {
    end = end + 1U;
  }
  return end;
}

/* The key `index` of joined keys: its start and length. */
static void key_at(_array const uint8_t *text, size_t len, uint32_t index, _out size_t *start, _out size_t *key_len)
  _requires(len == text._length && len + (_specint)index < 4294967295)
  _ensures(*start <= len + (_specint)index)
  _ensures((_Bool)_inline_pulse(SizeT.v $(*start) == RtdbRulesKeys.key_start (reveal val_text) (SizeT.v $(len)) 0 (UInt32.v $(index))))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*start) + SizeT.v $(*key_len) ==
                                RtdbRulesKeys.key_end (reveal val_text) (SizeT.v $(len)) (SizeT.v $(*start))))
{
  size_t at = 0U;
  uint32_t k = 0U;
  while (k < index)
    _invariant(k <= index && at <= len + (_specint)k && len == text._length && len + (_specint)index < 4294967295)
    _invariant((_Bool)_inline_pulse(RtdbRulesKeys.key_start (reveal val_text) (SizeT.v $(len)) 0 (UInt32.v $(index)) ==
                                    RtdbRulesKeys.key_start (reveal val_text) (SizeT.v $(len)) (SizeT.v $(at)) (UInt32.v $(index) - UInt32.v $(k))))
    _decreases(index - k)
  {
    at = key_end(text, len, at) + 1U;
    k = k + 1U;
  }
  size_t end = key_end(text, len, at);
  *start = at;
  *key_len = end - at;
}

#ifndef C2PULSE
#include "femu_rtdb_rules.h"
#include "femu_rtdb_coverage.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_key.h"
#include "femu_rtdb_rules_java_case.h"
#include "femu_rtdb_rules_string_case.h"

/* What one evaluation may allocate (the reference has no bound of its own; past this the rule is an error, so it
 * denies). Strings are bounded by FEMU_RTDB_RULES_MAX_STRING_UNITS and the work by FEMU_RTDB_RULES_MAX_WORK; a few
 * copies of each fit. */
#define EVAL_ARENA_MAX_BYTES ((size_t)2U * 1024U * 1024U * 1024U)

/* --- Test hooks --- */

static _Thread_local uint64_t g_high_water;
static size_t g_fail_at;
static size_t g_allocs;

uint64_t femu_rtdb_rules_debug_work_high_water(void) { return g_high_water; }
void femu_rtdb_rules_debug_reset_work_high_water(void) { g_high_water = 0U; }
void femu_rtdb_rules_eval_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_allocs = 0U;
}

/* --- Values (eval.rs `Value`) --- */

typedef enum {
  V_NULL = 0,
  V_BOOL,
  V_NUM,
  V_STR,        /* UTF-8 text */
  V_UNITS,      /* UTF-16 units holding a lone surrogate */
  V_JSON,       /* an object or array inside `auth`: a new value each time it is read */
  V_AUTH,       /* `auth` itself, one object */
  V_AUTH_EMPTY, /* `auth` without a user, an absent member of `auth`: equals null, its members are itself */
  V_SENTINEL,   /* `val()` of a location with children: equals nothing */
  V_ORDERING,   /* an ordering by the child at the keys joined in `text` */
  V_LONG,       /* an integer query bound or priority: equal to its number, no number to arithmetic */
  V_SNAP,       /* a snapshot: `version` 0 reads the tree before, 1 the tree after; the location in `text` */
  V_QUERY,
  V_HTTP,
  V_METHOD,     /* a method read without a call: `inner` the receiver, `method` the name */
  V_REGEX,
  V_ARRAY,      /* `inner` the items, `len` their count */
} vkind_t;

typedef struct val val_t;
struct val {
  uint8_t kind;
  bool b;
  uint8_t version;
  uint8_t method;
  double num;
  int64_t l;
  const uint8_t *text; /* STR, ORDERING, SNAP */
  size_t len;          /* bytes of `text`, units of `units`, items of an ARRAY */
  uint32_t depth;      /* SNAP: keys of the location */
  const uint16_t *units;
  const femu_rtdb_json_t *json;
  const val_t *inner;
  const femu_rtdb_rules_expr_t *node;
};

/* A `$wildcard` bound to a key. */
typedef struct {
  const uint8_t *name;
  size_t name_len;
  const uint8_t *key;
  size_t key_len;
} binding_t;

typedef struct {
  const femu_rtdb_rules_rule_t *rule;
  const femu_rtdb_tree_t *before;
  const femu_rtdb_tree_t *after;
  const uint8_t *at; /* the location of the rule (data, newData), keys joined */
  size_t at_len;
  uint32_t at_depth;
  bool has_new;
  const femu_rtdb_query_t *query;
  femu_rtdb_read_kind_t kind;
  const binding_t *bindings;
  size_t binding_count;
  const femu_rtdb_requester_t *who;
  uint64_t auth_cost;
  uint64_t work;
  uint64_t identities[6];
  unsigned suppressed;
  femu_arena_t arena;
} eval_t;

static void *ev_alloc(eval_t *ev, size_t size) {
  g_allocs++;
  if (g_fail_at != 0U && g_allocs == g_fail_at) return NULL;
  return femu_arena_alloc(&ev->arena, size > 0U ? size : 1U);
}

static bool charge(eval_t *ev, uint64_t amount) {
  if (!femu_rtdb_rules_charge_fits(ev->work, amount)) return false;
  ev->work += amount;
  return true;
}

static val_t v_of(vkind_t kind) {
  val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = (uint8_t)kind;
  return v;
}

static val_t v_bool(bool b) {
  val_t v = v_of(V_BOOL);
  v.b = b;
  return v;
}

static val_t v_num(double n) {
  val_t v = v_of(V_NUM);
  v.num = n;
  return v;
}

static val_t v_str(const uint8_t *text, size_t len) {
  val_t v = v_of(V_STR);
  v.text = text;
  v.len = len;
  return v;
}

static val_t v_ordering(const uint8_t *text, size_t len) {
  val_t v = v_of(V_ORDERING);
  v.text = text;
  v.len = len;
  return v;
}

/* The length of a string value (bytes of a STR, units of UNITS), 0 for any other (eval.rs `text_len`). */
static size_t text_len(const val_t *v) { return v->kind == V_STR || v->kind == V_UNITS ? v->len : 0U; }

/* --- Text --- */

/* The next code point of UTF-8 (or WTF-8: a surrogate as three bytes) `s` at `*at`. */
static uint32_t utf8_next(const uint8_t *s, size_t len, size_t *at) {
  uint8_t b = s[*at];
  if (b < 0x80U) {
    *at += 1U;
    return b;
  }
  if (b < 0xE0U && *at + 1U < len) {
    uint32_t c = ((uint32_t)(b & 0x1FU) << 6) | (s[*at + 1U] & 0x3FU);
    *at += 2U;
    return c;
  }
  if (b < 0xF0U && *at + 2U < len) {
    uint32_t c = ((uint32_t)(b & 0x0FU) << 12) | ((uint32_t)(s[*at + 1U] & 0x3FU) << 6) | (s[*at + 2U] & 0x3FU);
    *at += 3U;
    return c;
  }
  if (*at + 3U < len) {
    uint32_t c = ((uint32_t)(b & 0x07U) << 18) | ((uint32_t)(s[*at + 1U] & 0x3FU) << 12) |
                 ((uint32_t)(s[*at + 2U] & 0x3FU) << 6) | (s[*at + 3U] & 0x3FU);
    *at += 4U;
    return c;
  }
  *at = len;
  return 0xFFFDU;
}



/* The UTF-16 units of UTF-8 (or WTF-8) text, in the arena. */
static bool units_of_utf8(eval_t *ev, const uint8_t *s, size_t len, uint16_t **out, size_t *out_len) {
  uint16_t *units = (uint16_t *)ev_alloc(ev, (len * 2U + 1U) * sizeof(uint16_t) / 2U * 2U);
  if (units == NULL) return false;
  size_t n = 0U;
  for (size_t at = 0U; at < len;) {
    uint32_t c = utf8_next(s, len, &at);
    if (c >= 0x10000U) {
      units[n++] = (uint16_t)(0xD800U + ((c - 0x10000U) >> 10));
      units[n++] = (uint16_t)(0xDC00U + ((c - 0x10000U) & 0x3FFU));
    } else {
      units[n++] = (uint16_t)c;
    }
  }
  *out = units;
  *out_len = n;
  return true;
}

/* The units of a string value (eval.rs `units_of`); false for another value or when memory ran out. */
static bool units_of(eval_t *ev, const val_t *v, const uint16_t **out, size_t *out_len) {
  if (v->kind == V_UNITS) {
    *out = v->units;
    *out_len = v->len;
    return true;
  }
  if (v->kind != V_STR) return false;
  uint16_t *units = NULL;
  if (!units_of_utf8(ev, v->text, v->len, &units, out_len)) return false;
  *out = units;
  return true;
}

/* A string value from UTF-16 units: a STR when they are valid UTF-16, so a pair written as two escapes is the same
 * string as the character (eval.rs `from_units`). */
static bool from_units(eval_t *ev, const uint16_t *units, size_t n, val_t *out) {
  size_t bytes = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint16_t u = units[i];
    if (u >= 0xD800U && u <= 0xDBFFU) {
      if (i + 1U < n && units[i + 1U] >= 0xDC00U && units[i + 1U] <= 0xDFFFU) {
        bytes += 4U;
        i++;
        continue;
      }
      *out = v_of(V_UNITS);
      out->units = units;
      out->len = n;
      return true;
    }
    if (u >= 0xDC00U && u <= 0xDFFFU) {
      *out = v_of(V_UNITS);
      out->units = units;
      out->len = n;
      return true;
    }
    bytes += utf8_width(u);
  }
  uint8_t *text = (uint8_t *)ev_alloc(ev, bytes);
  if (text == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint32_t c = units[i];
    if (c >= 0xD800U && c <= 0xDBFFU) {
      c = 0x10000U + ((c - 0xD800U) << 10) + ((uint32_t)units[i + 1U] - 0xDC00U);
      i++;
    }
    w += utf8_put(text + w, c);
  }
  *out = v_str(text, w);
  return true;
}

/* --- Numbers --- */

size_t femu_rtdb_rules_number_text(double n, char out[32]) {
  if (isnan(n)) return (size_t)snprintf(out, 32U, "NaN");
  if (isinf(n)) return (size_t)snprintf(out, 32U, "%s", n > 0.0 ? "Infinity" : "-Infinity");
  /* Java's (and Rust's) saturating cast to a 64-bit integer. */
  int64_t whole;
  if (n >= 9223372036854775807.0) {
    whole = INT64_MAX;
  } else if (n <= -9223372036854775808.0) {
    whole = INT64_MIN;
  } else {
    whole = (int64_t)n;
  }
  if ((double)whole == n) return (size_t)snprintf(out, 32U, "%lld", (long long)whole);
  return femu_rtdb_java_double(n, out);
}

/* --- Java's characters --- */

/* `Character.digit(c, 10)`, -1 when it is no decimal digit. */
static int decimal_digit(uint32_t c) {
  size_t lo = 0U, hi = sizeof(kFemuRtdbRulesDecimalDigit) / sizeof(kFemuRtdbRulesDecimalDigit[0]);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (kFemuRtdbRulesDecimalDigit[mid][1] < c) {
      lo = mid + 1U;
    } else if (kFemuRtdbRulesDecimalDigit[mid][0] > c) {
      hi = mid;
    } else {
      return (int)((c - kFemuRtdbRulesDecimalDigit[mid][0]) % 10U);
    }
  }
  return -1;
}

bool femu_rtdb_rules_java_int(const uint8_t *text, size_t len, int32_t *out) {
  size_t at = 0U;
  bool negative = false;
  if (len > 0U && (text[0] == '-' || text[0] == '+')) {
    negative = text[0] == '-';
    at = 1U;
  }
  if (at == len) return false;
  int64_t value = 0;
  while (at < len) {
    int digit = decimal_digit(utf8_next(text, len, &at));
    if (digit < 0) return false;
    if (value > (INT64_MAX - digit) / 10) return false;
    value = value * 10 + digit;
  }
  if (negative) value = -value;
  if (value < INT32_MIN || value > INT32_MAX) return false;
  *out = (int32_t)value;
  return true;
}

/* Code points whose case Java 21 maps otherwise than the reference's newer tables (eval.rs:588 `CASE_DIFFERS`): a
 * case change of a string holding one is an error. */
static const uint32_t kCaseDiffers[22][2] = {
    {0x019B, 0x019B}, {0x0264, 0x0264}, {0x0277, 0x0277}, {0x027C, 0x027C}, {0x1C89, 0x1C8A},
    {0xA7CB, 0xA7CF}, {0xA7D2, 0xA7D5}, {0xA7DA, 0xA7DD}, {0xA7E2, 0xA7E2}, {0xAB4B, 0xAB4C},
    {0xAB6C, 0xAB6D}, {0x10D50, 0x10D65}, {0x10D70, 0x10D85}, {0x16EA0, 0x16EB8}, {0x16EBB, 0x16ED3},
    {0x1DF40, 0x1DF41}, {0x1DF48, 0x1DF4B}, {0x1DF4D, 0x1DF4E}, {0x1DF51, 0x1DF52}, {0x1DF68, 0x1DF6F},
    {0x1DF72, 0x1DF7F}, {0x1DF95, 0x1DF95},
};

static bool case_differs(uint32_t c) {
  for (size_t i = 0U; i < 22U; i++) {
    if (c >= kCaseDiffers[i][0] && c <= kCaseDiffers[i][1]) return true;
  }
  return false;
}

static const femu_rtdb_rules_case_entry_t *case_find(const femu_rtdb_rules_case_entry_t *table, size_t count,
                                                     uint32_t c) {
  size_t lo = 0U, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (table[mid].cp < c) {
      lo = mid + 1U;
    } else if (table[mid].cp > c) {
      hi = mid;
    } else {
      return &table[mid];
    }
  }
  return NULL;
}

#define LOWER_COUNT (sizeof(kFemuRtdbRulesStringLower) / sizeof(kFemuRtdbRulesStringLower[0]))
#define UPPER_COUNT (sizeof(kFemuRtdbRulesStringUpper) / sizeof(kFemuRtdbRulesStringUpper[0]))

static bool java_alphabetic(uint32_t c) {
  size_t lo = 0U, hi = sizeof(kFemuRtdbRulesJavaAlphabetic) / sizeof(kFemuRtdbRulesJavaAlphabetic[0]);
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2U;
    if (kFemuRtdbRulesJavaAlphabetic[mid].b < c) {
      lo = mid + 1U;
    } else if (kFemuRtdbRulesJavaAlphabetic[mid].a > c) {
      hi = mid;
    } else {
      return true;
    }
  }
  return false;
}

/* A Latin, Greek or Cyrillic letter that changes case (eval.rs `plain_sigma_neighbour`, the letter half). */
static bool plain_letter(uint32_t c) {
  bool block = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= 0x00C0U && c <= 0x024FU) ||
               (c >= 0x0370U && c <= 0x04FFU);
  return block && java_alphabetic(c) &&
         (case_find(kFemuRtdbRulesStringLower, LOWER_COUNT, c) != NULL ||
          case_find(kFemuRtdbRulesStringUpper, UPPER_COUNT, c) != NULL);
}

/* What `c` (at `i` of `n`) becomes; `*out` holds up to 3 code points; the count. */
static size_t case_map(const uint32_t *cps, size_t n, size_t i, bool lower, uint32_t out[3]) {
  uint32_t c = cps[i];
  if (lower && c == 0x03A3U) {
    /* The neighbours are plain (checked before): final after a letter and before the end or a space. */
    bool after_letter = i > 0U && cps[i - 1U] != ' ';
    bool before_end = i + 1U == n || cps[i + 1U] == ' ';
    out[0] = after_letter && before_end ? 0x03C2U : 0x03C3U;
    return 1U;
  }
  const femu_rtdb_rules_case_entry_t *entry =
      lower ? case_find(kFemuRtdbRulesStringLower, LOWER_COUNT, c) : case_find(kFemuRtdbRulesStringUpper, UPPER_COUNT, c);
  if (entry == NULL) {
    out[0] = c;
    return 1U;
  }
  for (size_t k = 0U; k < entry->count; k++) out[k] = entry->to[k];
  return entry->count;
}

/* `java_case_within` over code points: whether the reference changes their case, and the size of the result (UTF-8
 * bytes, or UTF-16 units when `utf16`) within `room`, with the number of code points it has. */
static bool case_measure(const uint32_t *cps, size_t n, bool lower, size_t room, bool utf16, size_t *size,
                         size_t *count) {
  for (size_t i = 0U; i < n; i++) {
    if (case_differs(cps[i])) return false;
    if (lower && cps[i] == 0x03A3U) {
      bool before = i == 0U || cps[i - 1U] == ' ' || plain_letter(cps[i - 1U]);
      bool after = i + 1U == n || cps[i + 1U] == ' ' || plain_letter(cps[i + 1U]);
      if (!before || !after) return false;
    }
  }
  size_t total = 0U, points = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint32_t mapped[3];
    size_t m = case_map(cps, n, i, lower, mapped);
    for (size_t k = 0U; k < m; k++) total += utf16 ? (mapped[k] >= 0x10000U ? 2U : 1U) : utf8_width(mapped[k]);
    points += m;
    if (total > room) return false;
  }
  *size = total;
  *count = points;
  return true;
}

bool femu_rtdb_rules_java_case(const uint8_t *text, size_t len, bool lower, size_t room, uint8_t **out,
                               size_t *out_len) {
  uint32_t *cps = (uint32_t *)malloc((len + 1U) * sizeof(uint32_t));
  if (cps == NULL) return false;
  size_t n = 0U;
  for (size_t at = 0U; at < len;) cps[n++] = utf8_next(text, len, &at);
  size_t size = 0U, count = 0U;
  bool ok = case_measure(cps, n, lower, room, false, &size, &count);
  uint8_t *result = ok ? (uint8_t *)malloc(size + 1U) : NULL;
  if (result != NULL) {
    size_t w = 0U;
    for (size_t i = 0U; i < n; i++) {
      uint32_t mapped[3];
      size_t m = case_map(cps, n, i, lower, mapped);
      for (size_t k = 0U; k < m; k++) w += utf8_put(result + w, mapped[k]);
    }
    *out = result;
    *out_len = w;
  }
  free(cps);
  return result != NULL;
}

/* The case change of the code points `cps` into the arena: UTF-8 (`utf16` false) or UTF-16 units appended. */
static bool case_change(eval_t *ev, const uint32_t *cps, size_t n, bool lower, size_t room, bool utf16, void **out,
                        size_t *out_len) {
  size_t size = 0U, count = 0U;
  if (!case_measure(cps, n, lower, room, utf16, &size, &count)) return false;
  void *buf = ev_alloc(ev, utf16 ? size * sizeof(uint16_t) : size);
  if (buf == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint32_t mapped[3];
    size_t m = case_map(cps, n, i, lower, mapped);
    for (size_t k = 0U; k < m; k++) {
      uint32_t c = mapped[k];
      if (!utf16) {
        w += utf8_put((uint8_t *)buf + w, c);
      } else if (c >= 0x10000U) {
        ((uint16_t *)buf)[w++] = (uint16_t)(0xD800U + ((c - 0x10000U) >> 10));
        ((uint16_t *)buf)[w++] = (uint16_t)(0xDC00U + ((c - 0x10000U) & 0x3FFU));
      } else {
        ((uint16_t *)buf)[w++] = (uint16_t)c;
      }
    }
  }
  *out = buf;
  *out_len = w;
  return true;
}

/* --- Searching (Knuth, Morris and Pratt: linear in both lengths) --- */

#define DEFINE_SEARCH(NAME, T)                                                                         \
  static bool NAME(eval_t *ev, const T *hay, size_t hay_len, const T *needle, size_t needle_len,      \
                   size_t **table_io, size_t *at_out, bool *found) {                                  \
    *found = false;                                                                                    \
    if (needle_len == 0U) {                                                                            \
      *found = true;                                                                                   \
      *at_out = 0U;                                                                                    \
      return true;                                                                                     \
    }                                                                                                  \
    size_t *table = *table_io;                                                                         \
    if (table == NULL) {                                                                               \
      table = (size_t *)ev_alloc(ev, needle_len * sizeof(size_t));                                     \
      if (table == NULL) return false;                                                                 \
      table[0] = 0U;                                                                                   \
      size_t k = 0U;                                                                                   \
      for (size_t i = 1U; i < needle_len; i++) {                                                       \
        while (k > 0U && needle[i] != needle[k]) k = table[k - 1U];                                    \
        if (needle[i] == needle[k]) k++;                                                               \
        table[i] = k;                                                                                  \
      }                                                                                                \
      *table_io = table;                                                                               \
    }                                                                                                  \
    size_t matched = 0U;                                                                               \
    for (size_t i = 0U; i < hay_len; i++) {                                                            \
      while (matched > 0U && hay[i] != needle[matched]) matched = table[matched - 1U];                 \
      if (hay[i] == needle[matched]) matched++;                                                        \
      if (matched == needle_len) {                                                                     \
        *found = true;                                                                                 \
        *at_out = i + 1U - matched;                                                                    \
        return true;                                                                                   \
      }                                                                                                \
    }                                                                                                  \
    return true;                                                                                       \
  }

DEFINE_SEARCH(search_bytes, uint8_t)
DEFINE_SEARCH(search_units, uint16_t)

/* --- Snapshots --- */

typedef enum { LOC_ABSENT = 0, LOC_NODE, LOC_PRIORITY } loc_kind_t;

typedef struct {
  loc_kind_t kind;
  femu_rtdb_node_info_t info; /* NODE */
  femu_rtdb_leaf_t leaf;      /* PRIORITY */
} located_t;

/* The node at the first `len` bytes (`depth` keys) of a location; absent past what a path can hold. */
static bool node_at(const femu_rtdb_tree_t *tree, const uint8_t *text, size_t len, uint32_t depth,
                    femu_rtdb_node_info_t *info) {
  memset(info, 0, sizeof(*info));
  if (tree == NULL || len > FEMU_RTDB_PATH_CAP_BYTES || depth > UINT16_MAX) return false;
  femu_rtdb_path_t path;
  path.len = (uint16_t)len;
  path.depth = (uint16_t)depth;
  if (len > 0U) memcpy(path.text, text, len);
  return femu_rtdb_tree_get(tree, &path, info);
}

/* What a snapshot's location holds (eval.rs `Snapshot::locate`). */
static located_t locate(const eval_t *ev, const val_t *snap) {
  located_t out;
  memset(&out, 0, sizeof(out));
  const femu_rtdb_tree_t *tree = snap->version == 1U ? ev->after : ev->before;
  size_t at = 0U;
  for (uint32_t k = 0U; k < snap->depth; k++) {
    size_t end = at;
    while (end < snap->len && snap->text[end] != '/') end++;
    if (is_priority_key(snap->text + at, end - at)) {
      if (k + 1U < snap->depth) return out;
      femu_rtdb_node_info_t info;
      size_t prefix = at > 0U ? at - 1U : 0U;
      if (!node_at(tree, snap->text, prefix, k, &info)) return out;
      if (info.priority.kind == FEMU_RTDB_PRIORITY_NONE) return out;
      out.kind = LOC_PRIORITY;
      if (info.priority.kind == FEMU_RTDB_PRIORITY_NUMBER) {
        out.leaf.kind = FEMU_RTDB_LEAF_NUMBER;
        out.leaf.number = info.priority.number;
      } else {
        out.leaf.kind = FEMU_RTDB_LEAF_STRING;
        out.leaf.text = info.priority.text;
        out.leaf.text_len = info.priority.text_len;
      }
      return out;
    }
    at = end + 1U;
  }
  if (node_at(tree, snap->text, snap->len, snap->depth, &out.info)) out.kind = LOC_NODE;
  return out;
}

/* What copying a location costs: its keys' bytes, and one unit for each key. */
static uint64_t path_cost(const val_t *snap) { return (uint64_t)snap->len + snap->depth; }

/* The snapshot `path` below `snap`: its keys, empty ones dropped (eval.rs `Snapshot::child`). */
static bool snap_child(eval_t *ev, const val_t *snap, const uint8_t *path, size_t path_len, val_t *out) {
  if (!charge(ev, path_cost(snap) + path_len)) return false;
  uint8_t *text = (uint8_t *)ev_alloc(ev, snap->len + path_len + 1U);
  if (text == NULL) return false;
  size_t w = snap->len;
  if (w > 0U) memcpy(text, snap->text, w);
  uint32_t depth = snap->depth;
  size_t i = 0U;
  while (i < path_len) {
    size_t end = i;
    while (end < path_len && path[end] != '/') end++;
    if (end > i) {
      if (depth > 0U) text[w++] = '/';
      memcpy(text + w, path + i, end - i);
      w += end - i;
      depth++;
    }
    i = end + 1U;
  }
  *out = *snap;
  out->text = text;
  out->len = w;
  out->depth = depth;
  return true;
}

/* A path or key argument as text: a lone surrogate is written `$` and its four hex digits, which no stored key
 * holds (eval.rs `path_text`). */
static bool path_text(eval_t *ev, const val_t *v, const uint8_t **out, size_t *out_len) {
  if (v->kind == V_STR) {
    *out = v->text;
    *out_len = v->len;
    return true;
  }
  if (v->kind != V_UNITS) return false;
  uint8_t *text = (uint8_t *)ev_alloc(ev, v->len * 5U + 1U);
  if (text == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < v->len; i++) {
    uint32_t u = v->units[i];
    if (u >= 0xD800U && u <= 0xDBFFU && i + 1U < v->len && v->units[i + 1U] >= 0xDC00U && v->units[i + 1U] <= 0xDFFFU) {
      w += utf8_put(text + w, 0x10000U + ((u - 0xD800U) << 10) + ((uint32_t)v->units[i + 1U] - 0xDC00U));
      i++;
    } else if (u >= 0xD800U && u <= 0xDFFFU) {
      w += (size_t)snprintf((char *)text + w, 6U, "$%04X", u);
    } else {
      w += utf8_put(text + w, u);
    }
  }
  *out = text;
  *out_len = w;
  return true;
}

static val_t leaf_value(const femu_rtdb_leaf_t *leaf) {
  switch (leaf->kind) {
    case FEMU_RTDB_LEAF_BOOL:
      return v_bool(leaf->boolean);
    case FEMU_RTDB_LEAF_NUMBER:
      return v_num(femu_rtdb_number_as_f64(leaf->number));
    default:
      return v_str(leaf->text, leaf->text_len);
  }
}

/* Whether the official emulator takes the location as a path (eval.rs `is_valid_location`). */
static bool valid_location(const val_t *snap) {
  if (snap->depth > FEMU_RTDB_MAX_DEPTH || snap->len > FEMU_RTDB_MAX_PATH_BYTES) return false;
  for (uint32_t k = 0U; k < snap->depth; k++) {
    size_t start = 0U, len = 0U;
    key_at(snap->text, snap->len, k, &start, &len);
    bool last_priority = k + 1U == snap->depth && is_priority_key(snap->text + start, len);
    if (!last_priority && femu_rtdb_validate_key(snap->text + start, len) != FEMU_RTDB_OK) return false;
  }
  return true;
}

/* --- JSON (`auth`, query bounds) --- */

/* What copying `json` costs: one unit for each value and the bytes of each string and name (eval.rs `json_cost`),
 * counted without recursion. UINT64_MAX when memory ran out (no charge fits it). */
static uint64_t json_cost(const femu_rtdb_json_t *json) {
  size_t cap = 64U, n = 0U;
  const femu_rtdb_json_t **stack = (const femu_rtdb_json_t **)malloc(cap * sizeof(*stack));
  if (stack == NULL) return UINT64_MAX;
  uint64_t cost = 0U;
  stack[n++] = json;
  while (n > 0U) {
    const femu_rtdb_json_t *value = stack[--n];
    cost++;
    size_t more = value->kind == FEMU_RTDB_JSON_ARRAY || value->kind == FEMU_RTDB_JSON_OBJECT ? value->count : 0U;
    if (value->kind == FEMU_RTDB_JSON_STRING) cost += value->text_len;
    if (n + more > cap) {
      size_t grown = (n + more) * 2U;
      const femu_rtdb_json_t **bigger = (const femu_rtdb_json_t **)realloc(stack, grown * sizeof(*stack));
      if (bigger == NULL) {
        free(stack);
        return UINT64_MAX;
      }
      stack = bigger;
      cap = grown;
    }
    if (value->kind == FEMU_RTDB_JSON_ARRAY) {
      for (size_t i = 0U; i < value->count; i++) stack[n++] = value->items[i];
    } else if (value->kind == FEMU_RTDB_JSON_OBJECT) {
      for (size_t i = 0U; i < value->count; i++) {
        cost += value->members[i].key_len;
        stack[n++] = value->members[i].value;
      }
    }
  }
  free(stack);
  return cost;
}

static val_t from_json_uncharged(const femu_rtdb_json_t *json) {
  switch (json->kind) {
    case FEMU_RTDB_JSON_NULL:
      return v_of(V_NULL);
    case FEMU_RTDB_JSON_BOOL:
      return v_bool(json->boolean);
    case FEMU_RTDB_JSON_NUMBER:
      return v_num(femu_rtdb_number_as_f64(json->number));
    case FEMU_RTDB_JSON_STRING:
      return v_str(json->text, json->text_len);
    default: {
      val_t v = v_of(V_JSON);
      v.json = json;
      return v;
    }
  }
}

static bool from_json(eval_t *ev, const femu_rtdb_json_t *json, val_t *out) {
  if (!charge(ev, json_cost(json))) return false;
  *out = from_json_uncharged(json);
  return true;
}

static bool json_equal(const femu_rtdb_json_t *a, const femu_rtdb_json_t *b) {
  if (a->kind != b->kind) return false;
  switch (a->kind) {
    case FEMU_RTDB_JSON_NULL:
      return true;
    case FEMU_RTDB_JSON_BOOL:
      return a->boolean == b->boolean;
    case FEMU_RTDB_JSON_NUMBER:
      return femu_rtdb_number_eq(a->number, b->number);
    case FEMU_RTDB_JSON_STRING:
      return a->text_len == b->text_len && (a->text_len == 0U || memcmp(a->text, b->text, a->text_len) == 0);
    default:
      return a == b;
  }
}

/* --- Equality and order --- */

/* eval.rs `equal`: primitives and orderings by value, values of different kinds unequal, new objects equal nothing,
 * `auth`, `query` and `http` one object each, snapshots by version and location. */
static bool equal(const val_t *l, const val_t *r) {
  bool l_null = l->kind == V_NULL || l->kind == V_AUTH_EMPTY;
  bool r_null = r->kind == V_NULL || r->kind == V_AUTH_EMPTY;
  if (l_null || r_null) return l_null && r_null;
  if (l->kind == V_LONG && r->kind == V_NUM) return (double)l->l == r->num;
  if (l->kind == V_NUM && r->kind == V_LONG) return (double)r->l == l->num;
  if (l->kind != r->kind) return false;
  switch (l->kind) {
    case V_SNAP:
      return l->version == r->version && l->len == r->len && (l->len == 0U || memcmp(l->text, r->text, l->len) == 0);
    case V_AUTH:
    case V_QUERY:
    case V_HTTP:
      return true;
    case V_BOOL:
      return l->b == r->b;
    case V_NUM:
      return l->num == r->num;
    case V_LONG:
      return l->l == r->l;
    case V_STR:
    case V_ORDERING:
      return l->len == r->len && (l->len == 0U || memcmp(l->text, r->text, l->len) == 0);
    case V_UNITS:
      return l->len == r->len && (l->len == 0U || memcmp(l->units, r->units, l->len * sizeof(uint16_t)) == 0);
    default:
      return false;
  }
}

/* --- The text of a value added to a string --- */

/* `number_text` into the arena. */
static bool number_value_text(eval_t *ev, double n, const uint8_t **out, size_t *out_len) {
  char buf[32];
  size_t len = femu_rtdb_rules_number_text(n, buf);
  uint8_t *text = (uint8_t *)ev_alloc(ev, len);
  if (text == NULL) return false;
  memcpy(text, buf, len);
  *out = text;
  *out_len = len;
  return true;
}

/* `text`: only numbers and strings have one. */
static bool value_text(eval_t *ev, const val_t *v, const uint8_t **out, size_t *out_len) {
  if (v->kind == V_NUM) return number_value_text(ev, v->num, out, out_len);
  if (v->kind != V_STR) return false;
  *out = v->text;
  *out_len = v->len;
  return true;
}

/* `units_text`: a number's text, or a string's units. */
static bool value_units_text(eval_t *ev, const val_t *v, const uint16_t **out, size_t *out_len) {
  if (v->kind == V_NUM) {
    const uint8_t *text = NULL;
    size_t len = 0U;
    if (!number_value_text(ev, v->num, &text, &len)) return false;
    uint16_t *units = NULL;
    if (!units_of_utf8(ev, text, len, &units, out_len)) return false;
    *out = units;
    return true;
  }
  return units_of(ev, v, out, out_len);
}

/* --- Operators (eval.rs `combine`) --- */

static bool combine(eval_t *ev, femu_rtdb_rules_op_t op, const val_t *l, const val_t *r, val_t *out) {
  if (!charge(ev, (uint64_t)text_len(l) + text_len(r))) return false;
  switch (op) {
    case FEMU_RTDB_RULES_OP_EQ:
      *out = v_bool(equal(l, r));
      return true;
    case FEMU_RTDB_RULES_OP_NE:
      *out = v_bool(!equal(l, r));
      return true;
    case FEMU_RTDB_RULES_OP_LT:
    case FEMU_RTDB_RULES_OP_LE:
    case FEMU_RTDB_RULES_OP_GT:
    case FEMU_RTDB_RULES_OP_GE: {
      int ord;
      if (l->kind == V_NUM && r->kind == V_NUM) {
        if (isnan(l->num) || isnan(r->num)) {
          *out = v_bool(false);
          return true;
        }
        ord = l->num < r->num ? -1 : l->num > r->num ? 1 : 0;
      } else if (l->kind == V_STR && r->kind == V_STR) {
        ord = femu_rtdb_utf16_cmp(l->text, l->len, r->text, r->len);
      } else if ((l->kind == V_STR || l->kind == V_UNITS) && (r->kind == V_STR || r->kind == V_UNITS)) {
        const uint16_t *a = NULL, *b = NULL;
        size_t a_len = 0U, b_len = 0U;
        if (!units_of(ev, l, &a, &a_len) || !units_of(ev, r, &b, &b_len)) return false;
        ord = units_cmp(a, a_len, b, b_len);
      } else {
        return false;
      }
      bool result = op == FEMU_RTDB_RULES_OP_LT   ? ord < 0
                    : op == FEMU_RTDB_RULES_OP_LE ? ord <= 0
                    : op == FEMU_RTDB_RULES_OP_GT ? ord > 0
                                                  : ord >= 0;
      *out = v_bool(result);
      return true;
    }
    case FEMU_RTDB_RULES_OP_ADD: {
      if (l->kind == V_NUM && r->kind == V_NUM) {
        *out = v_num(l->num + r->num);
        return true;
      }
      if (l->kind == V_UNITS || r->kind == V_UNITS) {
        const uint16_t *a = NULL, *b = NULL;
        size_t a_len = 0U, b_len = 0U;
        if (!value_units_text(ev, l, &a, &a_len) || !value_units_text(ev, r, &b, &b_len)) return false;
        if (a_len + b_len > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
        uint16_t *units = (uint16_t *)ev_alloc(ev, (a_len + b_len) * sizeof(uint16_t));
        if (units == NULL) return false;
        if (a_len > 0U) memcpy(units, a, a_len * sizeof(uint16_t));
        if (b_len > 0U) memcpy(units + a_len, b, b_len * sizeof(uint16_t));
        return from_units(ev, units, a_len + b_len, out);
      }
      if (l->kind != V_STR && r->kind != V_STR) return false;
      const uint8_t *a = NULL, *b = NULL;
      size_t a_len = 0U, b_len = 0U;
      if (!value_text(ev, l, &a, &a_len) || !value_text(ev, r, &b, &b_len)) return false;
      if (a_len + b_len > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
      uint8_t *text = (uint8_t *)ev_alloc(ev, a_len + b_len);
      if (text == NULL) return false;
      if (a_len > 0U) memcpy(text, a, a_len);
      if (b_len > 0U) memcpy(text + a_len, b, b_len);
      *out = v_str(text, a_len + b_len);
      return true;
    }
    case FEMU_RTDB_RULES_OP_SUB:
    case FEMU_RTDB_RULES_OP_MUL:
    case FEMU_RTDB_RULES_OP_DIV:
    case FEMU_RTDB_RULES_OP_REM: {
      if (l->kind != V_NUM || r->kind != V_NUM) return false;
      double a = l->num, b = r->num;
      double result = op == FEMU_RTDB_RULES_OP_SUB   ? a - b
                      : op == FEMU_RTDB_RULES_OP_MUL ? a * b
                      : op == FEMU_RTDB_RULES_OP_DIV ? (b == 0.0 ? NAN : a / b)
                                                     : fmod(a, b);
      *out = v_num(result);
      return true;
    }
    default:
      return false;
  }
}

/* --- Members (eval.rs `member`) --- */

static bool name_is(const uint8_t *name, size_t len, const char *literal) {
  size_t n = strlen(literal);
  return name != NULL && len == n && memcmp(name, literal, n) == 0;
}

/* The method named `name`, FEMU_RTDB_RULES_M_NONE when none is. */
static femu_rtdb_rules_method_t method_named(const uint8_t *name, size_t len) {
  if (name == NULL) return FEMU_RTDB_RULES_M_NONE;
  for (int m = FEMU_RTDB_RULES_M_VAL; m < (int)FEMU_RTDB_RULES_M_COUNT; m++) {
    if (name_is(name, len, femu_rtdb_rules_method_name((femu_rtdb_rules_method_t)m))) {
      return (femu_rtdb_rules_method_t)m;
    }
  }
  return FEMU_RTDB_RULES_M_NONE;
}

static bool is_string_method(femu_rtdb_rules_method_t m) {
  return m == FEMU_RTDB_RULES_M_CONTAINS || m == FEMU_RTDB_RULES_M_BEGINS_WITH || m == FEMU_RTDB_RULES_M_ENDS_WITH ||
         m == FEMU_RTDB_RULES_M_REPLACE || m == FEMU_RTDB_RULES_M_TO_LOWER_CASE ||
         m == FEMU_RTDB_RULES_M_TO_UPPER_CASE || m == FEMU_RTDB_RULES_M_MATCHES;
}

static bool is_snapshot_method(femu_rtdb_rules_method_t m) {
  return m == FEMU_RTDB_RULES_M_VAL || m == FEMU_RTDB_RULES_M_CHILD || m == FEMU_RTDB_RULES_M_PARENT ||
         m == FEMU_RTDB_RULES_M_HAS_CHILD || m == FEMU_RTDB_RULES_M_HAS_CHILDREN || m == FEMU_RTDB_RULES_M_EXISTS ||
         m == FEMU_RTDB_RULES_M_GET_PRIORITY || m == FEMU_RTDB_RULES_M_IS_NUMBER || m == FEMU_RTDB_RULES_M_IS_STRING ||
         m == FEMU_RTDB_RULES_M_IS_BOOLEAN;
}

static bool method_value(eval_t *ev, const val_t *object, femu_rtdb_rules_method_t m, val_t *out) {
  val_t *receiver = (val_t *)ev_alloc(ev, sizeof(val_t));
  if (receiver == NULL) return false;
  *receiver = *object;
  *out = v_of(V_METHOD);
  out->inner = receiver;
  out->method = (uint8_t)m;
  return true;
}

static bool query_member(eval_t *ev, const uint8_t *name, size_t len, val_t *out);

/* A member of `object`; `name` NULL for a name that holds a lone surrogate, which no member bears. */
static bool member(eval_t *ev, const val_t *object, const uint8_t *name, size_t len, val_t *out) {
  switch (object->kind) {
    case V_AUTH_EMPTY:
      *out = v_of(V_AUTH_EMPTY);
      return true;
    case V_AUTH:
    case V_JSON: {
      const femu_rtdb_json_t *json = object->json;
      if (json->kind == FEMU_RTDB_JSON_OBJECT) {
        if (name != NULL) {
          for (size_t i = 0U; i < json->count; i++) {
            if (json->members[i].key_len == len && (len == 0U || memcmp(json->members[i].key, name, len) == 0)) {
              return from_json(ev, json->members[i].value, out);
            }
          }
        }
        *out = v_of(V_AUTH_EMPTY);
        return true;
      }
      /* An array is an object keyed by its indexes, read as `Integer.parseInt` reads them. */
      int32_t index = 0;
      if (name != NULL && femu_rtdb_rules_java_int(name, len, &index) && index >= 0 && (size_t)index < json->count) {
        return from_json(ev, json->items[index], out);
      }
      *out = v_of(V_AUTH_EMPTY);
      return true;
    }
    case V_STR:
      if (name_is(name, len, "length")) {
        if (!charge(ev, object->len)) return false;
        *out = v_num((double)utf16_count(object->text, object->len));
        return true;
      }
      if (!is_string_method(method_named(name, len))) return false;
      return method_value(ev, object, method_named(name, len), out);
    case V_UNITS:
      if (name_is(name, len, "length")) {
        *out = v_num((double)object->len);
        return true;
      }
      if (!is_string_method(method_named(name, len))) return false;
      return method_value(ev, object, method_named(name, len), out);
    case V_SNAP:
      if (!is_snapshot_method(method_named(name, len))) return false;
      return method_value(ev, object, method_named(name, len), out);
    case V_QUERY:
      if (name_is(name, len, "isOrderByChild")) return method_value(ev, object, FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD, out);
      return query_member(ev, name, name != NULL ? len : 0U, out);
    case V_HTTP:
      if (!name_is(name, len, "encodeURL")) return false;
      return method_value(ev, object, FEMU_RTDB_RULES_M_ENCODE_URL, out);
    default:
      return false;
  }
}

/* --- `query` (eval.rs:709-811) --- */

#define ORDER_BY_KEY "$key"
#define ORDER_BY_VALUE "$value"

static val_t ordering_of(femu_rtdb_order_t order) {
  const char *name = order == FEMU_RTDB_ORDER_KEY     ? ORDER_BY_KEY
                     : order == FEMU_RTDB_ORDER_VALUE ? ORDER_BY_VALUE
                                                      : FEMU_RTDB_PRIORITY_KEY;
  return v_ordering((const uint8_t *)name, strlen(name));
}

static bool query_bound(eval_t *ev, const femu_rtdb_bound_t *bound, val_t *out) {
  if (bound == NULL) {
    *out = v_of(V_NULL);
    return true;
  }
  if (!charge(ev, json_cost(bound->value))) return false;
  if (bound->value->kind == FEMU_RTDB_JSON_NUMBER && !bound->value->number.is_double) {
    *out = v_of(V_LONG);
    out->l = bound->value->number.i;
    return true;
  }
  *out = from_json_uncharged(bound->value);
  return true;
}

static bool query_member(eval_t *ev, const uint8_t *name, size_t len, val_t *out) {
  const femu_rtdb_query_t *q = ev->query;
  if (q == NULL) {
    if (name_is(name, len, "orderByKey")) {
      *out = v_bool(ev->kind == FEMU_RTDB_READ_GET);
    } else if (name_is(name, len, "orderByPriority")) {
      *out = v_bool(ev->kind == FEMU_RTDB_READ_STREAM);
    } else if (name_is(name, len, "orderByValue")) {
      *out = v_bool(false);
    } else if (name_is(name, len, "orderBy")) {
      *out = ev->kind == FEMU_RTDB_READ_CHECK  ? v_of(V_NULL)
             : ev->kind == FEMU_RTDB_READ_GET ? ordering_of(FEMU_RTDB_ORDER_KEY)
                                              : ordering_of(FEMU_RTDB_ORDER_PRIORITY);
    } else {
      *out = v_of(V_NULL);
    }
    return true;
  }
  const femu_rtdb_bound_t *start = q->start.present ? &q->start : NULL;
  const femu_rtdb_bound_t *end = q->end.present && q->end.inclusive ? &q->end : NULL;
  const femu_rtdb_bound_t *before = q->end.present && !q->end.inclusive ? &q->end : NULL;
  const femu_rtdb_bound_t *equal_to = start != NULL && end != NULL && json_equal(start->value, end->value) ? start : NULL;
  if (name_is(name, len, "orderByKey")) {
    *out = v_bool(q->order == FEMU_RTDB_ORDER_KEY);
  } else if (name_is(name, len, "orderByValue")) {
    *out = v_bool(q->order == FEMU_RTDB_ORDER_VALUE);
  } else if (name_is(name, len, "orderByPriority")) {
    *out = v_bool(q->order == FEMU_RTDB_ORDER_PRIORITY);
  } else if (name_is(name, len, "orderByChild") || name_is(name, len, "orderBy")) {
    if (q->order == FEMU_RTDB_ORDER_CHILD) {
      if (!charge(ev, (uint64_t)q->child.len + q->child.depth)) return false;
      *out = v_ordering(q->child.text, q->child.len);
    } else {
      *out = name_is(name, len, "orderBy") ? ordering_of(q->order) : v_of(V_NULL);
    }
  } else if (name_is(name, len, "equalTo")) {
    return query_bound(ev, equal_to, out);
  } else if (name_is(name, len, "startAt")) {
    return query_bound(ev, start, out);
  } else if (name_is(name, len, "endAt")) {
    return query_bound(ev, end, out);
  } else if (name_is(name, len, "endBefore")) {
    return query_bound(ev, before, out);
  } else if (name_is(name, len, "limitToFirst")) {
    *out = q->limit_kind == FEMU_RTDB_LIMIT_FIRST ? v_num((double)q->limit) : v_of(V_NULL);
  } else if (name_is(name, len, "limitToLast")) {
    *out = q->limit_kind == FEMU_RTDB_LIMIT_LAST ? v_num((double)q->limit) : v_of(V_NULL);
  } else {
    *out = v_of(V_NULL);
  }
  return true;
}

/* The keys of a path `isOrderByChild()` names: segments between slashes, empty ones dropped, each a valid key; none,
 * `.info` first, more than the depth limit or an invalid key is an error (eval.rs `ordering_path`). */
static bool ordering_path(eval_t *ev, const uint8_t *text, size_t len, val_t *out, uint32_t *depth) {
  uint8_t *joined = (uint8_t *)ev_alloc(ev, len + 1U);
  if (joined == NULL) return false;
  size_t w = 0U;
  uint32_t keys = 0U;
  for (size_t i = 0U; i < len;) {
    size_t end = i;
    while (end < len && text[end] != '/') end++;
    if (end > i) {
      if (keys == 0U && end - i == 5U && memcmp(text + i, FEMU_RTDB_INFO_KEY, 5U) == 0) return false;
      if (keys > 0U) joined[w++] = '/';
      memcpy(joined + w, text + i, end - i);
      w += end - i;
      keys++;
    }
    i = end + 1U;
  }
  if (keys == 0U || keys > FEMU_RTDB_MAX_DEPTH) return false;
  femu_rtdb_limits_t limits = femu_rtdb_limits_production();
  femu_rtdb_path_t path;
  if (femu_rtdb_path_parse(joined, w, &limits, &path) != FEMU_RTDB_OK) return false;
  *out = v_ordering(joined, w);
  *depth = keys;
  return true;
}

/* --- Calls (eval.rs `call`, `units_call`, `snapshot_call`) --- */

/* Whether a method called through a value takes `n` arguments (eval.rs `takes_arguments`). */
static bool takes_arguments(femu_rtdb_rules_method_t m, size_t n) {
  switch (m) {
    case FEMU_RTDB_RULES_M_REPLACE:
      return n == 2U;
    case FEMU_RTDB_RULES_M_HAS_CHILDREN:
      return n <= 1U;
    case FEMU_RTDB_RULES_M_VAL:
    case FEMU_RTDB_RULES_M_PARENT:
    case FEMU_RTDB_RULES_M_EXISTS:
    case FEMU_RTDB_RULES_M_GET_PRIORITY:
    case FEMU_RTDB_RULES_M_IS_NUMBER:
    case FEMU_RTDB_RULES_M_IS_STRING:
    case FEMU_RTDB_RULES_M_IS_BOOLEAN:
    case FEMU_RTDB_RULES_M_TO_LOWER_CASE:
    case FEMU_RTDB_RULES_M_TO_UPPER_CASE:
      return n == 0U;
    default:
      return n == 1U;
  }
}

static bool snapshot_call(eval_t *ev, const val_t *snap, femu_rtdb_rules_method_t m, const val_t *args, size_t n,
                          val_t *out) {
  const uint8_t *path = NULL;
  size_t path_len = 0U;
  switch (m) {
    case FEMU_RTDB_RULES_M_VAL: {
      located_t at = locate(ev, snap);
      if (at.kind == LOC_ABSENT) {
        *out = v_of(V_NULL);
      } else if (at.kind == LOC_PRIORITY) {
        *out = leaf_value(&at.leaf);
      } else if (!at.info.has_children) {
        *out = leaf_value(&at.info.leaf);
      } else {
        *out = v_of(V_SENTINEL);
      }
      return charge(ev, text_len(out));
    }
    case FEMU_RTDB_RULES_M_CHILD:
      if (n < 1U || !path_text(ev, &args[0], &path, &path_len)) return false;
      return snap_child(ev, snap, path, path_len, out);
    case FEMU_RTDB_RULES_M_PARENT: {
      if (!charge(ev, path_cost(snap))) return false;
      if (snap->depth == 0U) return false;
      size_t cut = snap->len;
      while (cut > 0U && snap->text[cut - 1U] != '/') cut--;
      *out = *snap;
      out->len = cut > 0U ? cut - 1U : 0U;
      out->depth = snap->depth - 1U;
      return true;
    }
    case FEMU_RTDB_RULES_M_EXISTS:
      *out = v_bool(locate(ev, snap).kind != LOC_ABSENT);
      return true;
    case FEMU_RTDB_RULES_M_HAS_CHILD: {
      val_t child;
      if (n < 1U || !path_text(ev, &args[0], &path, &path_len) || !snap_child(ev, snap, path, path_len, &child)) {
        return false;
      }
      *out = v_bool(locate(ev, &child).kind != LOC_ABSENT);
      return true;
    }
    case FEMU_RTDB_RULES_M_HAS_CHILDREN: {
      if (n == 0U) {
        located_t at = locate(ev, snap);
        *out = v_bool(at.kind == LOC_NODE && at.info.has_children);
        return true;
      }
      if (args[0].kind != V_ARRAY) return false;
      for (size_t i = 0U; i < args[0].len; i++) {
        val_t child;
        if (!path_text(ev, &args[0].inner[i], &path, &path_len) || !snap_child(ev, snap, path, path_len, &child)) {
          return false;
        }
        if (locate(ev, &child).kind == LOC_ABSENT) {
          *out = v_bool(false);
          return true;
        }
      }
      *out = v_bool(true);
      return true;
    }
    case FEMU_RTDB_RULES_M_GET_PRIORITY: {
      if (!valid_location(snap)) return false;
      located_t at = locate(ev, snap);
      if (at.kind != LOC_NODE || at.info.priority.kind == FEMU_RTDB_PRIORITY_NONE) {
        *out = v_of(V_NULL);
        return true;
      }
      const femu_rtdb_priority_t *priority = &at.info.priority;
      if (priority->kind == FEMU_RTDB_PRIORITY_STRING) {
        if (!charge(ev, priority->text_len)) return false;
        *out = v_str(priority->text, priority->text_len);
      } else if (!priority->number.is_double) {
        *out = v_of(V_LONG);
        out->l = priority->number.i;
      } else {
        *out = v_num(priority->number.d);
      }
      return true;
    }
    case FEMU_RTDB_RULES_M_IS_NUMBER:
    case FEMU_RTDB_RULES_M_IS_STRING:
    case FEMU_RTDB_RULES_M_IS_BOOLEAN: {
      located_t at = locate(ev, snap);
      const femu_rtdb_leaf_t *leaf = at.kind == LOC_PRIORITY                      ? &at.leaf
                                     : at.kind == LOC_NODE && !at.info.has_children ? &at.info.leaf
                                                                                    : NULL;
      femu_rtdb_leaf_kind_t want = m == FEMU_RTDB_RULES_M_IS_NUMBER   ? FEMU_RTDB_LEAF_NUMBER
                                   : m == FEMU_RTDB_RULES_M_IS_STRING ? FEMU_RTDB_LEAF_STRING
                                                                      : FEMU_RTDB_LEAF_BOOL;
      *out = v_bool(leaf != NULL && leaf->kind == want);
      return true;
    }
    default:
      return false;
  }
}

/* `http.encodeURL(s)`: Java's `URLEncoder.encode(s, "UTF-8")` with `%20` for a space; a lone surrogate as `?`. */
static bool encode_url(eval_t *ev, const uint16_t *units, size_t n, val_t *out) {
  if (!charge(ev, n)) return false;
  size_t size = 0U;
  for (int pass = 0; pass < 2; pass++) {
    uint8_t *text = NULL;
    if (pass == 1) {
      if (size > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
      text = (uint8_t *)ev_alloc(ev, size);
      if (text == NULL) return false;
    }
    size_t w = 0U;
    for (size_t i = 0U; i < n; i++) {
      uint32_t c = units[i];
      if (c >= 0xD800U && c <= 0xDBFFU && i + 1U < n && units[i + 1U] >= 0xDC00U && units[i + 1U] <= 0xDFFFU) {
        c = 0x10000U + ((c - 0xD800U) << 10) + ((uint32_t)units[i + 1U] - 0xDC00U);
        i++;
      } else if (c >= 0xD800U && c <= 0xDFFFU) {
        c = '?';
      }
      bool kept = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' ||
                  c == '-' || c == '*' || c == '_';
      if (kept) {
        if (text != NULL) text[w] = (uint8_t)c;
        w++;
      } else if (c == ' ') {
        if (text != NULL) memcpy(text + w, "%20", 3U);
        w += 3U;
      } else {
        uint8_t bytes[4];
        size_t nb = utf8_put(bytes, c);
        for (size_t k = 0U; k < nb; k++) {
          if (text != NULL) {
            static const char hex[] = "0123456789ABCDEF";
            text[w] = '%';
            text[w + 1U] = (uint8_t)hex[bytes[k] >> 4];
            text[w + 2U] = (uint8_t)hex[bytes[k] & 15U];
          }
          w += 3U;
        }
      }
    }
    if (pass == 0) {
      size = w;
    } else {
      if (!charge(ev, w)) return false;
      *out = v_str(text, w);
    }
  }
  return true;
}

/* `replace` by UTF-16 unit: an empty target puts the replacement before every unit and after the last. */
static bool units_replace(eval_t *ev, const uint16_t *s, size_t n, const uint16_t *from, size_t from_len,
                          const uint16_t *to, size_t to_len, val_t *out) {
  if (from_len == 0U) {
    if ((n + 1U) * to_len + n > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
    size_t total = (n + 1U) * to_len + n;
    uint16_t *result = (uint16_t *)ev_alloc(ev, total * sizeof(uint16_t));
    if (result == NULL) return false;
    size_t w = 0U;
    for (size_t i = 0U; i <= n; i++) {
      if (to_len > 0U) memcpy(result + w, to, to_len * sizeof(uint16_t));
      w += to_len;
      if (i < n) result[w++] = s[i];
    }
    if (!charge(ev, w)) return false;
    return from_units(ev, result, w, out);
  }
  /* Two passes: the size, then the copy. */
  size_t *table = NULL;
  size_t total = 0U;
  for (int pass = 0; pass < 2; pass++) {
    uint16_t *result = NULL;
    if (pass == 1) {
      result = (uint16_t *)ev_alloc(ev, total * sizeof(uint16_t));
      if (result == NULL) return false;
    }
    size_t w = 0U, rest = 0U;
    for (;;) {
      size_t at = 0U;
      bool found = false;
      if (!search_units(ev, s + rest, n - rest, from, from_len, &table, &at, &found)) return false;
      if (!found) break;
      if (w + at + to_len > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
      if (result != NULL) {
        if (at > 0U) memcpy(result + w, s + rest, at * sizeof(uint16_t));
        if (to_len > 0U) memcpy(result + w + at, to, to_len * sizeof(uint16_t));
      }
      w += at + to_len;
      rest += at + from_len;
    }
    if (w + (n - rest) > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
    if (result != NULL && n > rest) memcpy(result + w, s + rest, (n - rest) * sizeof(uint16_t));
    w += n - rest;
    if (pass == 0) {
      total = w;
    } else {
      if (!charge(ev, w)) return false;
      return from_units(ev, result, w, out);
    }
  }
  return false;
}

/* The case change of units, run by run between lone surrogates (eval.rs `units_call`). */
static bool units_case(eval_t *ev, const uint16_t *s, size_t n, bool lower, val_t *out) {
  uint16_t *result = (uint16_t *)ev_alloc(ev, 1U);
  uint32_t *run = (uint32_t *)ev_alloc(ev, (n + 1U) * sizeof(uint32_t));
  if (result == NULL || run == NULL) return false;
  /* The pieces are gathered in a list of (units, length) and joined at the end. */
  size_t piece_cap = 8U, pieces = 0U, total = 0U;
  const uint16_t **piece_units = (const uint16_t **)ev_alloc(ev, piece_cap * sizeof(*piece_units));
  size_t *piece_len = (size_t *)ev_alloc(ev, piece_cap * sizeof(size_t));
  if (piece_units == NULL || piece_len == NULL) return false;
  size_t run_len = 0U;
  for (size_t i = 0U; i <= n; i++) {
    bool lone = false;
    if (i < n) {
      uint32_t u = s[i];
      if (u >= 0xD800U && u <= 0xDBFFU && i + 1U < n && s[i + 1U] >= 0xDC00U && s[i + 1U] <= 0xDFFFU) {
        run[run_len++] = 0x10000U + ((u - 0xD800U) << 10) + ((uint32_t)s[i + 1U] - 0xDC00U);
        i++;
        continue;
      }
      if (u < 0xD800U || u > 0xDFFFU) {
        run[run_len++] = u;
        continue;
      }
      lone = true;
    }
    /* The run ends: at a lone surrogate (which is then kept as it is) or at the end. */
    size_t reserved = lone ? 1U : 0U;
    if (total + reserved > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
    size_t room = FEMU_RTDB_RULES_MAX_STRING_UNITS - total - reserved;
    void *converted = NULL;
    size_t converted_len = 0U;
    if (!case_change(ev, run, run_len, lower, room, true, &converted, &converted_len)) return false;
    if (pieces + 2U > piece_cap) {
      size_t grown = piece_cap * 2U;
      const uint16_t **u2 = (const uint16_t **)ev_alloc(ev, grown * sizeof(*u2));
      size_t *l2 = (size_t *)ev_alloc(ev, grown * sizeof(size_t));
      if (u2 == NULL || l2 == NULL) return false;
      memcpy(u2, piece_units, pieces * sizeof(*u2));
      memcpy(l2, piece_len, pieces * sizeof(size_t));
      piece_units = u2;
      piece_len = l2;
      piece_cap = grown;
    }
    piece_units[pieces] = (const uint16_t *)converted;
    piece_len[pieces++] = converted_len;
    total += converted_len;
    if (lone) {
      piece_units[pieces] = &s[i];
      piece_len[pieces++] = 1U;
      total += 1U;
    }
    run_len = 0U;
  }
  result = (uint16_t *)ev_alloc(ev, total * sizeof(uint16_t));
  if (result == NULL) return false;
  size_t w = 0U;
  for (size_t k = 0U; k < pieces; k++) {
    if (piece_len[k] > 0U) memcpy(result + w, piece_units[k], piece_len[k] * sizeof(uint16_t));
    w += piece_len[k];
  }
  if (!charge(ev, w)) return false;
  return from_units(ev, result, w, out);
}

/* The string methods read by UTF-16 unit, on a receiver or an argument holding a lone surrogate. */
static bool units_call(eval_t *ev, const uint16_t *s, size_t n, femu_rtdb_rules_method_t m, const val_t *args,
                       size_t count, val_t *out) {
  const uint16_t *a = NULL, *b = NULL;
  size_t a_len = 0U, b_len = 0U;
  switch (m) {
    case FEMU_RTDB_RULES_M_CONTAINS: {
      if (count < 1U || !units_of(ev, &args[0], &a, &a_len)) return false;
      size_t *table = NULL, at = 0U;
      bool found = false;
      if (!search_units(ev, s, n, a, a_len, &table, &at, &found)) return false;
      *out = v_bool(found);
      return true;
    }
    case FEMU_RTDB_RULES_M_BEGINS_WITH:
      if (count < 1U || !units_of(ev, &args[0], &a, &a_len)) return false;
      *out = v_bool(a_len <= n && (a_len == 0U || memcmp(s, a, a_len * sizeof(uint16_t)) == 0));
      return true;
    case FEMU_RTDB_RULES_M_ENDS_WITH:
      if (count < 1U || !units_of(ev, &args[0], &a, &a_len)) return false;
      *out = v_bool(a_len <= n && (a_len == 0U || memcmp(s + n - a_len, a, a_len * sizeof(uint16_t)) == 0));
      return true;
    case FEMU_RTDB_RULES_M_REPLACE:
      if (count < 2U || !units_of(ev, &args[0], &a, &a_len) || !units_of(ev, &args[1], &b, &b_len)) return false;
      return units_replace(ev, s, n, a, a_len, b, b_len, out);
    case FEMU_RTDB_RULES_M_TO_LOWER_CASE:
    case FEMU_RTDB_RULES_M_TO_UPPER_CASE:
      return units_case(ev, s, n, m == FEMU_RTDB_RULES_M_TO_LOWER_CASE, out);
    default:
      return false;
  }
}

/* `s.replace(from, to)` on UTF-8 text (eval.rs `java_replace`); `from` is not empty, or `s` holds no character
 * beyond the Basic Multilingual Plane. */
static bool str_replace(eval_t *ev, const uint8_t *s, size_t n, const uint8_t *from, size_t from_len,
                        const uint8_t *to, size_t to_len, val_t *out) {
  if (from_len == 0U) {
    size_t chars = 0U;
    for (size_t i = 0U; i < n; i++) {
      if ((s[i] & 0xC0U) != 0x80U) chars++;
    }
    if ((chars + 1U) * to_len + n > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
    size_t total = (chars + 1U) * to_len + n;
    uint8_t *result = (uint8_t *)ev_alloc(ev, total);
    if (result == NULL) return false;
    size_t w = 0U;
    for (size_t at = 0U; at <= n;) {
      if (to_len > 0U) memcpy(result + w, to, to_len);
      w += to_len;
      if (at == n) break;
      size_t next = at;
      (void)utf8_next(s, n, &next);
      memcpy(result + w, s + at, next - at);
      w += next - at;
      at = next;
    }
    if (!charge(ev, w)) return false;
    *out = v_str(result, w);
    return true;
  }
  size_t *table = NULL;
  size_t found_count = 0U;
  for (size_t rest = 0U;;) {
    size_t at = 0U;
    bool found = false;
    if (!search_bytes(ev, s + rest, n - rest, from, from_len, &table, &at, &found)) return false;
    if (!found) break;
    found_count++;
    rest += at + from_len;
  }
  /* (found * to + n) - found * from, saturating at 0: from_len <= n here when anything was found. */
  uint64_t grown = (uint64_t)found_count * to_len + n;
  uint64_t removed = (uint64_t)found_count * from_len;
  if (grown - (removed < grown ? removed : grown) > FEMU_RTDB_RULES_MAX_STRING_UNITS) return false;
  size_t total = (size_t)(grown - removed);
  uint8_t *result = (uint8_t *)ev_alloc(ev, total);
  if (result == NULL) return false;
  size_t w = 0U, rest = 0U;
  for (;;) {
    size_t at = 0U;
    bool found = false;
    if (!search_bytes(ev, s + rest, n - rest, from, from_len, &table, &at, &found)) return false;
    if (!found) break;
    if (at > 0U) memcpy(result + w, s + rest, at);
    if (to_len > 0U) memcpy(result + w + at, to, to_len);
    w += at + to_len;
    rest += at + from_len;
  }
  if (n > rest) memcpy(result + w, s + rest, n - rest);
  w += n - rest;
  if (!charge(ev, w)) return false;
  *out = v_str(result, w);
  return true;
}

static bool call(eval_t *ev, const val_t *object, femu_rtdb_rules_method_t m, const val_t *args, size_t count,
                 val_t *out) {
  if (object->kind == V_STR || object->kind == V_UNITS) {
    uint64_t amount = text_len(object);
    for (size_t i = 0U; i < count; i++) amount += text_len(&args[i]);
    if (!charge(ev, amount)) return false;
    if (m == FEMU_RTDB_RULES_M_MATCHES) {
      if (count != 1U || args[0].kind != V_REGEX || !args[0].node) return false;
      const femu_rtdb_rules_expr_t *pattern = args[0].node;
      const uint8_t *src = args[0].text;
      size_t len = pattern->text_len;
      if (len > SIZE_MAX / sizeof(uint32_t) - 1U || !charge(ev, len)) return false;
      uint32_t *codepoints = ev_alloc(ev, (len + 1U) * sizeof(uint32_t));
      if (!codepoints) return false;
      size_t count_cp = 0;
      bool escaped = false, in_class = false;
      for (size_t i = 0; i < len;) {
        uint32_t c = utf8_next(src, len, &i);
        /* The strict profile has no emulator-specific escapes, literal operators
         * at the start of alternatives, POSIX classes or non-ASCII folding. */
        if (!ev->who->jar_dialect) {
          if (pattern->boolean && c > 127U) return false;
          if (escaped) {
            if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                (c >= 'a' && c <= 'z' && c != 'd' && c != 'w') || (in_class && c == '\\')) return false;
            escaped = false;
          } else if (c == '\\') escaped = true;
          else if (c == '[') {
            if (i + 1U < len && src[i] == '[' && src[i+1] == ':') return false;
            in_class = true;
          } else if (c == ']') in_class = false;
        } else {
          if (escaped && (c == '\r' || c == 0x2028U || c == 0x2029U)) c = '\n';
          escaped = !escaped && c == '\\';
        }
        codepoints[count_cp++] = c;
      }
      const uint16_t *units = NULL;
      size_t n = 0;
      bool matched = false;
      uint64_t work = 0;
      if (!units_of(ev, object, &units, &n) ||
          !femu_rtdb_rules_regex_match(codepoints, count_cp, pattern->boolean, !ev->who->jar_dialect,
                                       units, n, &matched, &work) ||
          !charge(ev, work)) return false;
      *out = v_bool(matched);
      return true;
    }
  }
  switch (object->kind) {
    case V_SNAP:
      return snapshot_call(ev, object, m, args, count, out);
    case V_QUERY: {
      if (m != FEMU_RTDB_RULES_M_IS_ORDER_BY_CHILD || count < 1U) return false;
      const uint8_t *text = NULL;
      size_t len = 0U;
      val_t keys;
      uint32_t depth = 0U;
      if (!path_text(ev, &args[0], &text, &len) || !ordering_path(ev, text, len, &keys, &depth)) return false;
      if (!charge(ev, (uint64_t)keys.len - (depth - 1U) + depth)) return false;
      val_t ordering;
      if (!query_member(ev, (const uint8_t *)"orderBy", 7U, &ordering)) return false;
      *out = v_bool(equal(&ordering, &keys));
      return true;
    }
    case V_HTTP: {
      const uint16_t *units = NULL;
      size_t n = 0U;
      if (m != FEMU_RTDB_RULES_M_ENCODE_URL || count < 1U || !units_of(ev, &args[0], &units, &n)) return false;
      return encode_url(ev, units, n, out);
    }
    case V_UNITS:
      return units_call(ev, object->units, object->len, m, args, count, out);
    case V_STR: {
      bool units_argument = false;
      for (size_t i = 0U; i < count; i++) units_argument |= args[i].kind == V_UNITS;
      bool split_pair = m == FEMU_RTDB_RULES_M_REPLACE && count >= 2U && args[0].kind == V_STR &&
                        args[1].kind == V_STR && args[0].len == 0U && has_astral(object->text, object->len);
      if (units_argument || split_pair) {
        const uint16_t *units = NULL;
        size_t n = 0U;
        if (!units_of(ev, object, &units, &n)) return false;
        return units_call(ev, units, n, m, args, count, out);
      }
      const uint8_t *s = object->text;
      size_t n = object->len;
      switch (m) {
        case FEMU_RTDB_RULES_M_CONTAINS: {
          if (count < 1U || args[0].kind != V_STR) return false;
          size_t *table = NULL, at = 0U;
          bool found = false;
          if (!search_bytes(ev, s, n, args[0].text, args[0].len, &table, &at, &found)) return false;
          *out = v_bool(found);
          return true;
        }
        case FEMU_RTDB_RULES_M_BEGINS_WITH:
          if (count < 1U || args[0].kind != V_STR) return false;
          *out = v_bool(args[0].len <= n && (args[0].len == 0U || memcmp(s, args[0].text, args[0].len) == 0));
          return true;
        case FEMU_RTDB_RULES_M_ENDS_WITH:
          if (count < 1U || args[0].kind != V_STR) return false;
          *out = v_bool(args[0].len <= n &&
                        (args[0].len == 0U || memcmp(s + n - args[0].len, args[0].text, args[0].len) == 0));
          return true;
        case FEMU_RTDB_RULES_M_REPLACE:
          if (count < 2U || args[0].kind != V_STR || args[1].kind != V_STR) return false;
          return str_replace(ev, s, n, args[0].text, args[0].len, args[1].text, args[1].len, out);
        case FEMU_RTDB_RULES_M_TO_LOWER_CASE:
        case FEMU_RTDB_RULES_M_TO_UPPER_CASE: {
          uint32_t *cps = (uint32_t *)ev_alloc(ev, (n + 1U) * sizeof(uint32_t));
          if (cps == NULL) return false;
          size_t points = 0U;
          for (size_t at = 0U; at < n;) cps[points++] = utf8_next(s, n, &at);
          void *converted = NULL;
          size_t converted_len = 0U;
          if (!case_change(ev, cps, points, m == FEMU_RTDB_RULES_M_TO_LOWER_CASE, FEMU_RTDB_RULES_MAX_STRING_UNITS,
                           false, &converted, &converted_len)) {
            return false;
          }
          if (!charge(ev, converted_len)) return false;
          *out = v_str((const uint8_t *)converted, converted_len);
          return true;
        }
        default:
          return false;
      }
    }
    default:
      return false;
  }
}

/* --- Expressions (eval.rs `eval_inner`) --- */

static const femu_rtdb_rules_expr_t *node_at_index(const eval_t *ev, uint32_t index) {
  return &ev->rule->nodes[index];
}

static const uint8_t *node_text(const eval_t *ev, const femu_rtdb_rules_expr_t *node) {
  return ev->rule->pool + node->text_off;
}

static bool eval(eval_t *ev, uint32_t index, val_t *out);

static bool variable(eval_t *ev, const uint8_t *name, size_t len, val_t *out) {
  if (name_is(name, len, "auth")) {
    const femu_rtdb_json_t *auth = ev->who->auth;
    if (auth == NULL || auth->kind == FEMU_RTDB_JSON_NULL) {
      *out = v_of(V_AUTH_EMPTY);
      return true;
    }
    if (auth->kind == FEMU_RTDB_JSON_OBJECT || auth->kind == FEMU_RTDB_JSON_ARRAY) {
      if (!charge(ev, ev->auth_cost)) return false;
      *out = v_of(V_AUTH);
      out->json = auth;
      return true;
    }
    return from_json(ev, auth, out);
  }
  if (name_is(name, len, "now")) {
    *out = v_num((double)ev->who->now);
    return true;
  }
  if (name_is(name, len, "root") || name_is(name, len, "data") || name_is(name, len, "newData")) {
    bool is_new = name_is(name, len, "newData");
    if (is_new && !ev->has_new) return false;
    *out = v_of(V_SNAP);
    out->version = is_new ? 1U : 0U;
    if (!name_is(name, len, "root")) {
      out->text = ev->at;
      out->len = ev->at_len;
      out->depth = ev->at_depth;
    }
    return true;
  }
  if (name_is(name, len, "query")) {
    *out = v_of(V_QUERY);
    return true;
  }
  if (name_is(name, len, "http")) {
    *out = v_of(V_HTTP);
    return true;
  }
  if (name_is(name, len, "OrderByKey")) {
    *out = ordering_of(FEMU_RTDB_ORDER_KEY);
    return true;
  }
  if (name_is(name, len, "OrderByValue")) {
    *out = ordering_of(FEMU_RTDB_ORDER_VALUE);
    return true;
  }
  if (name_is(name, len, "OrderByPriority")) {
    *out = ordering_of(FEMU_RTDB_ORDER_PRIORITY);
    return true;
  }
  for (size_t i = ev->binding_count; i > 0U; i--) {
    const binding_t *b = &ev->bindings[i - 1U];
    if (b->name_len == len && memcmp(b->name, name, len) == 0) {
      *out = v_str(b->key, b->key_len);
      return true;
    }
  }
  return false;
}

/* The arguments of a call: the siblings after `callee`, evaluated in order. */
static bool eval_arguments(eval_t *ev, const femu_rtdb_rules_expr_t *call_node, uint32_t callee, val_t **args,
                           size_t *count) {
  size_t n = call_node->child_count > 0U ? call_node->child_count - 1U : 0U;
  val_t *values = (val_t *)ev_alloc(ev, (n + 1U) * sizeof(val_t));
  if (values == NULL) return false;
  size_t i = 0U;
  for (uint32_t a = node_at_index(ev, callee)->next_sibling; a != FEMU_RTDB_RULES_NONE && i < n;
       a = node_at_index(ev, a)->next_sibling) {
    if (!eval(ev, a, &values[i])) return false;
    i++;
  }
  *args = values;
  *count = i;
  return true;
}

static bool same_result(const femu_rtdb_json_t *a, const femu_rtdb_json_t *b) {
  if (a->kind != b->kind) return false;
  if (a->kind == FEMU_RTDB_JSON_NUMBER) return femu_rtdb_number_eq(a->number, b->number);
  if (a->kind == FEMU_RTDB_JSON_STRING)
    return a->text_len == b->text_len && (a->text_len == 0 || !memcmp(a->text, b->text, a->text_len));
  return a->boolean == b->boolean;
}

static void record_result(histogram_t *h, const femu_rtdb_json_t *value) {
  coverage_entry_t **slot = &h->first;
  for (; *slot != NULL; slot = &(*slot)->next) {
    if (same_result(&(*slot)->value, value)) {
      increment_count(&(*slot)->count);
      return;
    }
  }
  size_t bytes = value->text_len;
  if (bytes > UINT32_MAX || !femu_rtdb_coverage_fits(h->count, h->bytes, (uint32_t)bytes)) {
    increment_count(&h->omitted);
    return;
  }
  coverage_entry_t *entry = malloc(sizeof(*entry) + bytes);
  if (entry == NULL) {
    increment_count(&h->omitted);
    return;
  }
  entry->value = *value;
  if (bytes != 0) memcpy(entry->bytes, value->text, bytes);
  entry->value.text = entry->bytes;
  entry->count = 1;
  entry->next = NULL;
  *slot = entry;
  h->bytes += (uint32_t)bytes;
  h->count++;
}

/* Only named opaque variables share an identity within a single evaluation. */
static uint64_t opaque_id(eval_t *ev, const femu_rtdb_rules_expr_t *node) {
  static _Atomic uint64_t next = 1;
  if (node != NULL && node->kind == FEMU_RTDB_RULES_EXPR_NAME) {
    static const char *const names[] = {"data", "newData", "root", "auth", "query", "http"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
      if (node->text_len == strlen(names[i]) && !memcmp(node_text(ev, node), names[i], node->text_len)) {
        if (!ev->identities[i]) ev->identities[i] = next++;
        return ev->identities[i];
      }
    }
  }
  return next++;
}

static void observe(eval_t *ev, histogram_t *h, const femu_rtdb_rules_expr_t *node, const val_t *v) {
  if (ev->suppressed) return;
  femu_rtdb_json_t result = {0};
  char buf[32];
  uint8_t *owned = NULL;
  switch (v->kind) {
    case V_NULL: case V_AUTH_EMPTY: break;
    case V_BOOL:
      result.kind = FEMU_RTDB_JSON_BOOL;
      result.boolean = v->b;
      break;
    case V_LONG:
      result.kind = FEMU_RTDB_JSON_NUMBER;
      result.number = femu_rtdb_number_int(v->l);
      break;
    case V_NUM:
      if (femu_rtdb_number_from_f64(v->num, &result.number)) {
        result.kind = FEMU_RTDB_JSON_NUMBER;
      } else {
        result.kind = FEMU_RTDB_JSON_STRING;
        result.text_len = femu_rtdb_rules_number_text(v->num, buf);
        result.text = (const uint8_t *)buf;
      }
      break;
    case V_STR: case V_ORDERING:
      result.kind = FEMU_RTDB_JSON_STRING;
      result.text = v->text;
      result.text_len = v->len;
      break;
    case V_UNITS:
      if (v->len > 65536U) {
        increment_count(&h->omitted);
        return;
      }
      owned = malloc(3U * v->len + 1U);
      if (owned == NULL) {
        increment_count(&h->omitted);
        return;
      }
      for (size_t i = 0; i < v->len; i++) {
        uint32_t u = v->units[i];
        if (u >= 0xD800U && u <= 0xDBFFU && i + 1 < v->len && v->units[i+1] >= 0xDC00U && v->units[i+1] <= 0xDFFFU)
          u = 0x10000U + ((u - 0xD800U) << 10) + (v->units[++i] - 0xDC00U);
        else if (u >= 0xD800U && u <= 0xDFFFU) u = 0xFFFDU;
        result.text_len += utf8_put(owned + result.text_len, u);
      }
      result.kind = FEMU_RTDB_JSON_STRING;
      result.text = owned;
      break;
    default:
      result.kind = FEMU_RTDB_JSON_STRING;
      result.text_len = (size_t)snprintf(buf, sizeof(buf), "hash@%llu", (unsigned long long)opaque_id(ev, node));
      result.text = (const uint8_t *)buf;
  }
  record_result(h, &result);
  free(owned);
}

static void observe_name(eval_t *ev, uint32_t index, const femu_rtdb_rules_expr_t *node) {
  if (!ev->rule->observations) return;
  val_t name = v_str(node_text(ev, node), node->text_len);
  observe(ev, &ev->rule->observations[index].name, NULL, &name);
}

static bool eval_inner(eval_t *ev, uint32_t index, val_t *out);

static bool eval(eval_t *ev, uint32_t index, val_t *out) {
  if (!eval_inner(ev, index, out)) return false;
  if (ev->rule->observations)
    observe(ev, &ev->rule->observations[index].result, node_at_index(ev, index), out);
  return true;
}

static bool eval_inner(eval_t *ev, uint32_t index, val_t *out) {
  const femu_rtdb_rules_expr_t *node = node_at_index(ev, index);
  switch ((femu_rtdb_rules_expr_kind_t)node->kind) {
    case FEMU_RTDB_RULES_EXPR_BOOL:
      *out = v_bool(node->boolean != 0U);
      return true;
    case FEMU_RTDB_RULES_EXPR_NUMBER:
      *out = v_num(node->number);
      return true;
    case FEMU_RTDB_RULES_EXPR_STR:
      *out = v_str(node_text(ev, node), node->text_len);
      return true;
    case FEMU_RTDB_RULES_EXPR_UNITS: {
      uint16_t *units = NULL;
      size_t n = 0U;
      if (!units_of_utf8(ev, node_text(ev, node), node->text_len, &units, &n)) return false;
      *out = v_of(V_UNITS);
      out->units = units;
      out->len = n;
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_NULL:
      *out = v_of(V_NULL);
      return true;
    case FEMU_RTDB_RULES_EXPR_ORDERING:
      *out = v_ordering(node_text(ev, node), node->text_len);
      return true;
    case FEMU_RTDB_RULES_EXPR_REGEX:
      *out = v_of(V_REGEX);
      out->text = node_text(ev, node);
      out->node = node;
      return true;
    case FEMU_RTDB_RULES_EXPR_ARRAY: {
      val_t *items = (val_t *)ev_alloc(ev, (node->child_count + 1U) * sizeof(val_t));
      if (items == NULL) return false;
      size_t n = 0U;
      for (uint32_t c = node->first_child; c != FEMU_RTDB_RULES_NONE && n < node->child_count;
           c = node_at_index(ev, c)->next_sibling) {
        if (!eval(ev, c, &items[n])) return false;
        n++;
      }
      *out = v_of(V_ARRAY);
      out->inner = items;
      out->len = n;
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_NAME:
      return variable(ev, node_text(ev, node), node->text_len, out);
    case FEMU_RTDB_RULES_EXPR_MEMBER: {
      val_t object;
      if (!eval(ev, node->first_child, &object)) return false;
      observe_name(ev, index, node);
      return member(ev, &object, node_text(ev, node), node->text_len, out);
    }
    case FEMU_RTDB_RULES_EXPR_INDEX: {
      val_t object, key;
      if (!eval(ev, node->first_child, &object)) return false;
      if (!eval(ev, node_at_index(ev, node->first_child)->next_sibling, &key)) return false;
      if (key.kind == V_STR) return member(ev, &object, key.text, key.len, out);
      if (key.kind == V_NUM) {
        const uint8_t *text = NULL;
        size_t len = 0U;
        if (!number_value_text(ev, key.num, &text, &len)) return false;
        return member(ev, &object, text, len, out);
      }
      if (key.kind == V_UNITS) return member(ev, &object, NULL, 0U, out);
      return false;
    }
    case FEMU_RTDB_RULES_EXPR_CALL: {
      uint32_t callee = node->first_child;
      const femu_rtdb_rules_expr_t *callee_node = node_at_index(ev, callee);
      val_t *args = NULL;
      size_t count = 0U;
      if (callee_node->kind != FEMU_RTDB_RULES_EXPR_MEMBER) {
        /* Any other callee is called when it evaluates to a method, with the arguments that method takes. */
        val_t method;
        if (!eval(ev, callee, &method) || method.kind != V_METHOD) return false;
        if (!eval_arguments(ev, node, callee, &args, &count)) return false;
        femu_rtdb_rules_method_t m = (femu_rtdb_rules_method_t)method.method;
        if (!takes_arguments(m, count)) return false;
        return call(ev, method.inner, m, args, count, out);
      }
      val_t object;
      if (!eval(ev, callee_node->first_child, &object)) return false;
      observe_name(ev, callee, callee_node);
      bool callable = object.kind == V_SNAP || object.kind == V_STR || object.kind == V_UNITS ||
                      object.kind == V_QUERY || object.kind == V_HTTP;
      if (callable && ev->rule->observations) {
        val_t method = {.kind = V_METHOD};
        observe(ev, &ev->rule->observations[callee].result, NULL, &method);
      }
      if (!callable) ev->suppressed++;
      bool ok = eval_arguments(ev, node, callee, &args, &count);
      if (!callable) ev->suppressed--;
      if (!ok) return false;
      return call(ev, &object, method_named(node_text(ev, callee_node), callee_node->text_len), args, count, out);
    }
    case FEMU_RTDB_RULES_EXPR_NOT: {
      val_t operand;
      if (!eval(ev, node->first_child, &operand) || operand.kind != V_BOOL) return false;
      *out = v_bool(!operand.b);
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_NEG: {
      val_t operand;
      if (!eval(ev, node->first_child, &operand) || operand.kind != V_NUM) return false;
      *out = v_num(-operand.num);
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_BINARY: {
      val_t l, r;
      if (!eval(ev, node->first_child, &l)) return false;
      if (!eval(ev, node_at_index(ev, node->first_child)->next_sibling, &r)) return false;
      return combine(ev, (femu_rtdb_rules_op_t)node->op, &l, &r, out);
    }
    case FEMU_RTDB_RULES_EXPR_CHAIN: {
      femu_rtdb_rules_op_t op = (femu_rtdb_rules_op_t)node->op;
      uint32_t c = node->first_child;
      if (c == FEMU_RTDB_RULES_NONE) return false;
      val_t value;
      if (!eval(ev, c, &value)) return false;
      if (op == FEMU_RTDB_RULES_OP_AND || op == FEMU_RTDB_RULES_OP_OR) {
        if (value.kind != V_BOOL) return false;
        for (c = node_at_index(ev, c)->next_sibling; c != FEMU_RTDB_RULES_NONE; c = node_at_index(ev, c)->next_sibling) {
          bool decided = op == FEMU_RTDB_RULES_OP_AND ? !value.b : value.b;
          if (decided && !ev->rule->observations) break;
          if (!decided && (!eval(ev, c, &value) || value.kind != V_BOOL)) return false;
          if (ev->rule->observations && c != node->last_child)
            observe(ev, &ev->rule->observations[c].prefix, NULL, &value);
        }
        *out = value;
        return true;
      }
      for (c = node_at_index(ev, c)->next_sibling; c != FEMU_RTDB_RULES_NONE; c = node_at_index(ev, c)->next_sibling) {
        val_t next, sum;
        if (!eval(ev, c, &next) || !combine(ev, op, &value, &next, &sum)) return false;
        value = sum;
        if (ev->rule->observations && c != node->last_child)
          observe(ev, &ev->rule->observations[c].prefix, NULL, &value);
      }
      *out = value;
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_TERNARY: {
      val_t condition;
      if (!eval(ev, node->first_child, &condition) || condition.kind != V_BOOL) return false;
      uint32_t then = node_at_index(ev, node->first_child)->next_sibling;
      uint32_t chosen = condition.b ? then : node_at_index(ev, then)->next_sibling;
      return eval(ev, chosen, out);
    }
    default:
      return false;
  }
}

/* --- Rules (rules/mod.rs) --- */

/* The scope of one rule evaluation. */
typedef struct {
  const femu_rtdb_tree_t *before;
  const femu_rtdb_tree_t *after;
  bool has_new;
  const femu_rtdb_query_t *query;
  femu_rtdb_read_kind_t kind;
  const femu_rtdb_requester_t *who;
  uint64_t auth_cost;
  const binding_t *bindings;
  size_t binding_count;
} scope_t;

#ifdef CBMC_RTDB_RULES_ABSTRACT_RUN
/* verification/cbmc/verify_rtdb_rules_eval.c: the result of each rule, chosen by the harness, so that the proof of
 * the cascades does not have to unroll the expression evaluator (covered by the recorded tests and the fuzz target). */
bool cbmc_rtdb_rules_result(const femu_rtdb_rules_rule_t *rule, uint32_t at_depth);
#endif

/* Whether `rule` is true at the location `at` (the first `at_len` bytes of joined keys, `at_depth` of them). */
static bool run(const femu_rtdb_rules_rule_t *rule, const scope_t *scope, const uint8_t *at, size_t at_len,
                uint32_t at_depth) {
  if (rule->nodes == NULL || rule->root == FEMU_RTDB_RULES_NONE) return false;
#ifdef CBMC_RTDB_RULES_ABSTRACT_RUN
  (void)scope, (void)at, (void)at_len;
  return cbmc_rtdb_rules_result(rule, at_depth);
#endif
  eval_t ev;
  memset(&ev, 0, sizeof(ev));
  if (!femu_arena_init_bounded(&ev.arena, 4096U, EVAL_ARENA_MAX_BYTES)) return false;
  ev.rule = rule;
  ev.before = scope->before;
  ev.after = scope->after;
  ev.at = at;
  ev.at_len = at_len;
  ev.at_depth = at_depth;
  ev.has_new = scope->has_new;
  ev.query = scope->query;
  ev.kind = scope->kind;
  ev.bindings = scope->bindings;
  ev.binding_count = scope->binding_count;
  ev.who = scope->who;
  ev.auth_cost = scope->auth_cost;
  val_t value;
  bool allowed = eval(&ev, rule->root, &value) && value.kind == V_BOOL && value.b;
  if (ev.work > g_high_water) g_high_water = ev.work;
  femu_arena_destroy(&ev.arena);
  return allowed;
}

/* The cost of copying the requester's `auth`, once per decision (an object or array only). */
static uint64_t auth_cost_of(const femu_rtdb_requester_t *who) {
  const femu_rtdb_json_t *auth = who->auth;
  if (auth == NULL || (auth->kind != FEMU_RTDB_JSON_OBJECT && auth->kind != FEMU_RTDB_JSON_ARRAY)) return 0U;
  return json_cost(auth);
}

/* The rules level for the key at `key` below `level`: the exact key, else the wildcard, which binds (pushed on
 * `bindings`). */
static const femu_rtdb_rules_level_t *descend(const femu_rtdb_rules_level_t *level, const uint8_t *key, size_t len,
                                              binding_t *bindings, size_t *count) {
  const femu_rtdb_rules_child_t *wildcard = NULL;
  const femu_rtdb_rules_level_t *next = femu_rtdb_rules_descend(level, key, len, &wildcard);
  if (next != NULL && wildcard != NULL) {
    binding_t *b = &bindings[(*count)++];
    b->name = wildcard->key;
    b->name_len = wildcard->key_len;
    b->key = key;
    b->key_len = len;
  }
  return next;
}

/* The keys of a path: where each starts and its length. */
static void path_key(const femu_rtdb_path_t *path, uint32_t index, const uint8_t **key, size_t *len) {
  size_t start = 0U;
  key_at(path->text, path->len, index, &start, len);
  *key = path->text + start;
}

/* The bytes of the first `depth` keys of `path`, joined. */
static size_t prefix_len(const femu_rtdb_path_t *path, uint32_t depth) {
  if (depth == 0U) return 0U;
  size_t start = 0U, len = 0U;
  key_at(path->text, path->len, depth - 1U, &start, &len);
  return start + len;
}

/* `.read` or `.write` on the way from the root to `path`: the first that is true allows. */
static bool cascade(const femu_rtdb_rules_t *rules, const femu_rtdb_path_t *path, bool write, scope_t *scope) {
  if (rules == NULL || !rules->ok || rules->root == NULL) return false;
  binding_t *bindings = (binding_t *)malloc(((size_t)path->depth + 1U) * sizeof(binding_t));
  if (bindings == NULL) return false;
  size_t count = 0U;
  const femu_rtdb_rules_level_t *level = rules->root;
  bool allowed = false;
  for (uint32_t k = 0U; level != NULL; k++) {
    const femu_rtdb_rules_rule_t *rule = write ? level->write : level->read;
    if (rule != NULL) {
      scope->bindings = bindings;
      scope->binding_count = count;
      if (run(rule, scope, path->text, prefix_len(path, k), k)) {
        allowed = true;
        break;
      }
    }
    if (k == path->depth) break;
    const uint8_t *key = NULL;
    size_t len = 0U;
    path_key(path, k, &key, &len);
    level = descend(level, key, len, bindings, &count);
  }
  free(bindings);
  return allowed;
}

bool femu_rtdb_rules_can_read(const femu_rtdb_rules_t *rules, const femu_rtdb_tree_t *tree,
                              const femu_rtdb_path_t *path, const femu_rtdb_query_t *query,
                              femu_rtdb_read_kind_t kind, const femu_rtdb_requester_t *who) {
  scope_t scope;
  memset(&scope, 0, sizeof(scope));
  scope.before = tree;
  scope.query = query;
  scope.kind = kind;
  scope.who = who;
  scope.auth_cost = auth_cost_of(who);
  return cascade(rules, path, false, &scope);
}

/* Whether the node at `at` (a stored path) exists in `tree`. */
static bool exists_in(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *at) {
  femu_rtdb_node_info_t info;
  return tree != NULL && femu_rtdb_tree_get(tree, at, &info);
}

/* `validate_here`: the level's `.validate` holds, or the write leaves nothing at `at`. */
static bool validate_here(const femu_rtdb_rules_level_t *level, scope_t *scope, const femu_rtdb_path_t *at,
                          binding_t *bindings, size_t count) {
  if (level->validate == NULL || !exists_in(scope->after, at)) return true;
  scope->bindings = bindings;
  scope->binding_count = count;
  return run(level->validate, scope, at->text, at->len, at->depth);
}

/* `validate_below`: the level here, then each child the new data holds that a level names. */
static bool validate_below(const femu_rtdb_rules_level_t *level, scope_t *scope, const femu_rtdb_path_t *at,
                           binding_t *bindings, size_t count) {
  if (!validate_here(level, scope, at, bindings, count)) return false;
  femu_rtdb_node_info_t info;
  if (scope->after == NULL || !femu_rtdb_tree_get(scope->after, at, &info) || !info.has_children) return true;
  if (level->child_count == 0U) return true;
  uint8_t key[FEMU_RTDB_MAX_PATH_BYTES + 1U];
  size_t key_len = 0U;
  bool has_previous = false;
  uint8_t previous[FEMU_RTDB_MAX_PATH_BYTES + 1U];
  size_t previous_len = 0U;
  femu_rtdb_path_t *child = (femu_rtdb_path_t *)malloc(sizeof(*child));
  if (child == NULL) return false;
  bool ok = true;
  while (femu_rtdb_tree_next_child(scope->after, at, has_previous ? previous : NULL, previous_len, key, sizeof(key),
                                   &key_len)) {
    memcpy(previous, key, key_len);
    previous_len = key_len;
    has_previous = true;
    size_t bound = count;
    if (femu_rtdb_path_child(at, key, key_len, child) != FEMU_RTDB_OK) continue;
    /* The binding points into `child`, which lives until the recursion returns. */
    const uint8_t *child_key = NULL;
    size_t child_key_len = 0U;
    path_key(child, child->depth - 1U, &child_key, &child_key_len);
    const femu_rtdb_rules_level_t *next = descend(level, child_key, child_key_len, bindings, &bound);
    if (next == NULL) continue;
    if (!validate_below(next, scope, child, bindings, bound)) {
      ok = false;
      break;
    }
  }
  free(child);
  return ok;
}

/* `validates`: the `.validate` rules on the way to `path` and in the new data below it. */
static bool validates(const femu_rtdb_rules_t *rules, const femu_rtdb_path_t *path, scope_t *scope) {
  /* Bindings: one per level on the way, and one per level below (the data is at most the depth limit deep). */
  binding_t *bindings = (binding_t *)malloc(((size_t)path->depth + FEMU_RTDB_MAX_DEPTH + 2U) * sizeof(binding_t));
  femu_rtdb_path_t *at = (femu_rtdb_path_t *)malloc(sizeof(*at));
  if (bindings == NULL || at == NULL) {
    free(bindings);
    free(at);
    return false;
  }
  size_t count = 0U;
  const femu_rtdb_rules_level_t *level = rules->root;
  femu_rtdb_path_root(at);
  bool ok = true;
  bool walked = true;
  for (uint32_t k = 0U; k < path->depth; k++) {
    if (!validate_here(level, scope, at, bindings, count)) {
      ok = false;
      walked = false;
      break;
    }
    const uint8_t *key = NULL;
    size_t len = 0U;
    path_key(path, k, &key, &len);
    const femu_rtdb_rules_level_t *next = descend(level, key, len, bindings, &count);
    if (next == NULL) {
      walked = false;
      break;
    }
    level = next;
    if (femu_rtdb_path_child(at, key, len, at) != FEMU_RTDB_OK) {
      ok = false;
      walked = false;
      break;
    }
  }
  if (walked) ok = validate_below(level, scope, at, bindings, count);
  free(bindings);
  free(at);
  return ok;
}

bool femu_rtdb_rules_can_write(const femu_rtdb_rules_t *rules, const femu_rtdb_tree_t *before,
                               const femu_rtdb_tree_t *after, const femu_rtdb_path_t *written, size_t count,
                               const femu_rtdb_requester_t *who) {
  if (rules == NULL || !rules->ok || rules->root == NULL) return false;
  scope_t scope;
  memset(&scope, 0, sizeof(scope));
  scope.before = before;
  scope.after = after;
  scope.has_new = true;
  scope.kind = FEMU_RTDB_READ_CHECK;
  scope.who = who;
  scope.auth_cost = auth_cost_of(who);
  femu_rtdb_path_t *paths = (femu_rtdb_path_t *)malloc((count + 1U) * sizeof(*paths));
  if (paths == NULL) return false;
  /* A priority belongs to its node: a write of `<path>/.priority` is judged as a write of `<path>`. */
  for (size_t i = 0U; i < count; i++) {
    paths[i] = written[i];
    if (femu_rtdb_path_is_priority(&written[i]) && !femu_rtdb_path_parent(&written[i], &paths[i])) {
      femu_rtdb_path_root(&paths[i]);
    }
  }
  bool allowed = true;
  for (size_t i = 0U; i < count && allowed; i++) allowed = cascade(rules, &paths[i], true, &scope);
  for (size_t i = 0U; i < count && allowed; i++) allowed = validates(rules, &paths[i], &scope);
  free(paths);
  return allowed;
}

const femu_rtdb_rules_name_t *femu_rtdb_rules_index_on(const femu_rtdb_rules_t *rules, const femu_rtdb_path_t *path,
                                                       size_t *count) {
  *count = 0U;
  if (rules == NULL || !rules->ok || rules->root == NULL) return NULL;
  const femu_rtdb_rules_level_t *level = rules->root;
  for (uint32_t k = 0U; k < path->depth; k++) {
    const uint8_t *key = NULL;
    size_t len = 0U;
    path_key(path, k, &key, &len);
    const femu_rtdb_rules_child_t *wildcard = NULL;
    level = femu_rtdb_rules_descend(level, key, len, &wildcard);
    if (level == NULL) return NULL;
  }
  if (level->index_on_count == 0U) return NULL;
  *count = level->index_on_count;
  return level->index_on;
}

#include "femu_rtdb_coverage.inc"

#endif
