/* Realtime Database Security Rules: the read and write decisions (fireemu-core-database/src/rules/mod.rs:267-547,
 * rules/eval.rs). See femu_rtdb_rules_eval.h.
 *
 * One rule is evaluated with an arena of its own and a counter of work; any error (a type the operation does not
 * take, a bound passed, an allocation that failed) makes the expression's value absent, and a rule is true only when
 * its value is the boolean `true`. */

#include "femu_rtdb_bytes.h"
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

/* key_end never passes the end of the text, or stays where it starts past it. */
_include_pulse(RtdbRulesKeyBounds,
  let rec key_end_within (s: FStar.Seq.seq FStar.UInt8.t) (len: nat) (at: nat)
    : Lemma (ensures RtdbRulesKeys.key_end s len at >= at /\ (at <= len ==> RtdbRulesKeys.key_end s len at <= len)
                     /\ (at > len ==> RtdbRulesKeys.key_end s len at = at))
            (decreases (if at < len then len - at else 0)) =
    if at >= len || at >= FStar.Seq.length s then ()
    else if FStar.UInt8.v (FStar.Seq.index s at) = 47 then ()
    else key_end_within s len (at + 1)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The bytes of the first `depth` keys of a location (`len` bytes of keys joined by `/`): where key `depth - 1` ends;
 * 0 for no key. */
static size_t prefix_len(_array const uint8_t *text, size_t len, uint32_t depth)
  _requires(len == text._length && len + (_specint)depth < 4294967295)
  _ensures(depth == 0 ==> return == 0)
  _ensures(depth > 0 ==>
           (_Bool)_inline_pulse(SizeT.v $(return) ==
                                RtdbRulesKeys.key_end (reveal val_text) (SizeT.v $(len))
                                  (RtdbRulesKeys.key_start (reveal val_text) (SizeT.v $(len)) 0 (UInt32.v $(depth) - 1))))
{
  if (depth == 0U) return 0U;
  size_t start = 0U, key_len = 0U;
  key_at(text, len, depth - 1U, &start, &key_len);
  _ghost_stmt(RtdbRulesKeyBounds.key_end_within (reveal val_text) (SizeT.v $(len)) (SizeT.v $(start)));
  return start + key_len;
}

#ifndef C2PULSE
#include "femu_rtdb_rules.h"
#include "femu_rtdb_coverage.h"
#include "femu_rtdb_rules_eval_scan.h"
#include "femu_rtdb_rules_access_scan.h"
#include "femu_rtdb_rules_location_scan.h"
#include "femu_rtdb_rules_match_scan.h"
#include "femu_rtdb_rules_transforms_scan.h"
#include "femu_rtdb_rules_datum_scan.h"
#include "femu_rtdb_rules_values_scan.h"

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

static inline size_t text_len(const val_t *v) {
  return v->kind == V_STR || v->kind == V_UNITS ? v->len : 0U;
}

static inline uint64_t path_cost(const val_t *snap) {
  return femu_rtdb_value_cost(snap->len, snap->depth);
}

static inline val_t v_of(vkind_t kind) {
  val_t v;
  v.b = false;
  v.version = 0U;
  v.method = 0U;
  v.num = 0.0;
  v.l = 0;
  v.text = NULL;
  v.len = 0U;
  v.depth = 0U;
  v.units = NULL;
  v.inner = NULL;
  v.json = NULL;
  v.node = NULL;
  v.kind = (uint8_t)kind;
  return v;
}

static inline val_t v_bool(bool b) {
  val_t v = v_of(V_BOOL);
  v.b = b;
  return v;
}

static inline val_t v_num(double n) {
  val_t v = v_of(V_NUM);
  v.num = n;
  return v;
}

static inline val_t v_str(const uint8_t *text, size_t len) {
  val_t v = v_of(V_STR);
  v.text = text;
  v.len = len;
  return v;
}

static inline val_t v_ordering(const uint8_t *text, size_t len) {
  val_t v = v_of(V_ORDERING);
  v.text = text;
  v.len = len;
  return v;
}

static inline val_t ordering_of(femu_rtdb_order_t order) {
  if (order == FEMU_RTDB_ORDER_KEY) return v_ordering((const uint8_t *)"$key", sizeof("$key") - 1U);
  if (order == FEMU_RTDB_ORDER_VALUE) return v_ordering((const uint8_t *)"$value", sizeof("$value") - 1U);
  return v_ordering((const uint8_t *)FEMU_RTDB_PRIORITY_KEY, sizeof(FEMU_RTDB_PRIORITY_KEY) - 1U);
}
#include "femu_rtdb_rules_attempt_scan.h"
#include "femu_rtdb_rules_decisions_scan.h"
#include "femu_rtdb_rules_flow_scan.h"
#include "femu_rtdb_rules_java_int_scan.h"
#include "femu_rtdb_rules_case_scan.h"
#include "femu_rtdb_rules_case_measure_scan.h"
#include "femu_rtdb_rules_method_scan.h"
#include "femu_rtdb_rules_index_scan.h"
#include "femu_rtdb_rules_state_scan.h"
#include "femu_rtdb_rules_output_scan.h"
#include "femu_rtdb_rules_lexer_scan.h"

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
static _Thread_local size_t g_fail_at;
static _Thread_local size_t g_allocs;

uint64_t femu_rtdb_rules_debug_work_high_water(void) { return g_high_water; }
void femu_rtdb_rules_debug_reset_work_high_water(void) { g_high_water = 0U; }
void femu_rtdb_rules_eval_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_allocs = 0U;
}

/* --- Values (eval.rs `Value`) --- */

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
  if (!alloc_allowed(&g_allocs, g_fail_at)) return NULL;
  return femu_arena_alloc(&ev->arena, size > 0U ? size : 1U);
}

/* --- Text --- */

/* The UTF-16 units of UTF-8 (or WTF-8) text, in the arena. */
static bool units_of_utf8(eval_t *ev, const uint8_t *s, size_t len, uint16_t **out, size_t *out_len) {
  size_t slots = femu_rtdb_transform_unit_slots(len, SIZE_MAX / sizeof(uint16_t));
  uint16_t *units = slots == 0U ? NULL : (uint16_t *)ev_alloc(ev, slots * sizeof(*units));
  if (units == NULL) return false;
  size_t n = 0U;
  for (size_t at = 0U; at < len;) {
    uint32_t c = femu_rtdb_eval_utf8_next(s, len, &at);
    uint32_t first, last;
    bool pair = femu_rtdb_lexer_split(c, &first, &last);
    units[n++] = (uint16_t)first;
    if (pair) units[n++] = (uint16_t)last;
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
    uint8_t kind = femu_rtdb_lexer_units(units, n, i);
    if (kind == FEMU_RTDB_LEX_PAIR) {
      if (!femu_rtdb_transform_fits(bytes, 4U, 0U, SIZE_MAX)) return false;
      bytes += 4U;
      i++;
      continue;
    }
    if (kind == FEMU_RTDB_LEX_LONE) {
      *out = v_of(V_UNITS);
      out->units = units;
      out->len = n;
      return true;
    }
    size_t width = utf8_width(u);
    if (!femu_rtdb_transform_fits(bytes, width, 0U, SIZE_MAX)) return false;
    bytes += width;
  }
  uint8_t *text = (uint8_t *)ev_alloc(ev, bytes);
  if (text == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint32_t c = units[i];
    if (c >= 0xD800U && c <= 0xDBFFU) {
      c = femu_rtdb_rules_surrogate_pair(c, units[i + 1U]);
      i++;
    }
    w += utf8_put(text + w, c);
  }
  *out = v_str(text, w);
  return true;
}

/* --- Numbers --- */

size_t femu_rtdb_rules_number_text(double n, char out[32]) {
  if (isnan(n)) return femu_rtdb_rules_printed(snprintf(out, 32U, "NaN"), 32U);
  if (isinf(n)) return femu_rtdb_rules_printed(snprintf(out, 32U, "%s", n > 0.0 ? "Infinity" : "-Infinity"), 32U);
  /* Java's (and Rust's) saturating cast to a 64-bit integer. */
  int64_t whole;
  if (n >= 9223372036854775807.0) {
    whole = INT64_MAX;
  } else if (n <= -9223372036854775808.0) {
    whole = INT64_MIN;
  } else {
    whole = (int64_t)n;
  }
  if ((double)whole == n) return femu_rtdb_rules_printed(snprintf(out, 32U, "%lld", (long long)whole), 32U);
  return femu_rtdb_java_double(n, out);
}

/* --- Java's characters --- */

#define LOWER_COUNT (sizeof(kFemuRtdbRulesStringLower) / sizeof(kFemuRtdbRulesStringLower[0]))
#define UPPER_COUNT (sizeof(kFemuRtdbRulesStringUpper) / sizeof(kFemuRtdbRulesStringUpper[0]))
/* The tables the proved femu_rtdb_rules_case_measure and femu_rtdb_rules_case_map read (argument lists). */
#define PLAIN_LETTER_TABLES                                                                                            \
  kFemuRtdbRulesJavaAlphabetic, sizeof(kFemuRtdbRulesJavaAlphabetic) / sizeof(kFemuRtdbRulesJavaAlphabetic[0]),        \
      kFemuRtdbRulesStringLower, LOWER_COUNT, kFemuRtdbRulesStringUpper, UPPER_COUNT
#define CASE_TABLE_OF(lower) \
  (lower) ? kFemuRtdbRulesStringLower : kFemuRtdbRulesStringUpper, (lower) ? LOWER_COUNT : UPPER_COUNT

bool femu_rtdb_rules_java_case(const uint8_t *text, size_t len, bool lower, size_t room, uint8_t **out,
                               size_t *out_len) {
  size_t slots = femu_rtdb_rules_terminated(len, 0U, SIZE_MAX / sizeof(uint32_t));
  uint32_t *cps = slots == 0U ? NULL : (uint32_t *)malloc(slots * sizeof(uint32_t));
  if (cps == NULL) return false;
  size_t n = 0U;
  for (size_t at = 0U; at < len;) cps[n++] = femu_rtdb_eval_utf8_next(text, len, &at);
  uint64_t size = 0U, points = 0U;
  bool ok = femu_rtdb_rules_case_measure(PLAIN_LETTER_TABLES, CASE_TABLE_OF(lower), cps, n, lower, room, false, &size, &points);
  uint8_t *result = ok && size < SIZE_MAX ? (uint8_t *)malloc((size_t)size + 1U) : NULL;
  if (result != NULL) {
    size_t w = 0U;
    for (size_t i = 0U; i < n; i++) {
      uint32_t mapped[3];
      size_t m = femu_rtdb_rules_case_map(cps, n, i, lower, CASE_TABLE_OF(lower), mapped);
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
  uint64_t size = 0U, points = 0U;
  if (!femu_rtdb_rules_case_measure(PLAIN_LETTER_TABLES, CASE_TABLE_OF(lower), cps, n, lower, room, utf16, &size, &points)) {
    return false;
  }
  size_t width = utf16 ? sizeof(uint16_t) : sizeof(uint8_t);
  if (size > SIZE_MAX / width) return false;
  void *buf = ev_alloc(ev, (size_t)size * width);
  if (buf == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < n; i++) {
    uint32_t mapped[3];
    size_t m = femu_rtdb_rules_case_map(cps, n, i, lower, CASE_TABLE_OF(lower), mapped);
    for (size_t k = 0U; k < m; k++) {
      uint32_t c = mapped[k];
      if (!utf16) {
        w += utf8_put((uint8_t *)buf + w, c);
      } else {
        uint32_t first, last;
        bool pair = femu_rtdb_lexer_split(c, &first, &last);
        ((uint16_t *)buf)[w++] = (uint16_t)first;
        if (pair) ((uint16_t *)buf)[w++] = (uint16_t)last;
      }
    }
  }
  *out = buf;
  *out_len = w;
  return true;
}

/* --- Snapshots --- */

typedef struct {
  loc_kind_t kind;
  femu_rtdb_node_info_t info; /* NODE */
  femu_rtdb_leaf_t leaf;      /* PRIORITY */
} located_t;

/* The node at the first `len` bytes (`depth` keys) of a location; absent past what a path can hold. */
static bool node_at(const femu_rtdb_tree_t *tree, const uint8_t *text, size_t len, uint32_t depth,
                    femu_rtdb_node_info_t *info) {
  memset(info, 0, sizeof(*info));
  if (tree == NULL || !femu_rtdb_access_path(len, depth)) return false;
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
    size_t end = key_end(snap->text, snap->len, at);
    if (is_priority_key(snap->text + at, end - at)) {
      size_t prefix;
      if (!femu_rtdb_access_priority(k, snap->depth, at, &prefix)) return out;
      femu_rtdb_node_info_t info;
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

/* The snapshot `path` below `snap`: its keys, empty ones dropped (eval.rs `Snapshot::child`). */
static bool snap_child(eval_t *ev, const val_t *snap, const uint8_t *path, size_t path_len, val_t *out) {
  if (!femu_rtdb_flow_charge(&ev->work, femu_rtdb_value_cost(path_cost(snap), path_len))) return false;
  size_t cap = femu_rtdb_rules_terminated(snap->len, path_len, SIZE_MAX);
  uint8_t *text = cap == 0U ? NULL : (uint8_t *)ev_alloc(ev, cap);
  if (text == NULL) return false;
  size_t w = snap->len;
  if (w > 0U) memcpy(text, snap->text, w);
  uint32_t depth = snap->depth;
  size_t i = 0U;
  while (i < path_len) {
    size_t end = key_end(path, path_len, i);
    if (end > i) {
      size_t next = femu_rtdb_access_join(w, depth, end - i, cap);
      if (next == 0U) return false;
      if (depth > 0U) text[w++] = '/';
      memcpy(text + w, path + i, end - i);
      w = next;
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
  size_t cap = femu_rtdb_access_key_capacity(v->len, SIZE_MAX);
  uint8_t *text = cap == 0U ? NULL : (uint8_t *)ev_alloc(ev, cap);
  if (text == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < v->len; i++) {
    uint32_t u = v->units[i];
    uint8_t kind = femu_rtdb_lexer_units(v->units, v->len, i);
    if (kind == FEMU_RTDB_LEX_PAIR) {
      w += utf8_put(text + w, femu_rtdb_rules_surrogate_pair(u, v->units[i + 1U]));
      i++;
    } else if (kind == FEMU_RTDB_LEX_LONE) {
      femu_rtdb_access_surrogate((uint16_t)u, text + w);
      w += 5U;
    } else {
      w += utf8_put(text + w, u);
    }
  }
  *out = text;
  *out_len = w;
  return true;
}

static val_t leaf_value(const femu_rtdb_leaf_t *leaf) {
  switch (femu_rtdb_value_leaf(leaf->kind)) {
    case V_BOOL:
      return v_bool(leaf->boolean);
    case V_NUM:
      return v_num(femu_rtdb_number_as_f64(leaf->number));
    default:
      return v_str(leaf->text, leaf->text_len);
  }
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
    cost = femu_rtdb_value_cost(cost, 1U);
    size_t more = femu_rtdb_value_children(value->kind, value->count);
    if (value->kind == FEMU_RTDB_JSON_STRING) cost = femu_rtdb_value_cost(cost, value->text_len);
    size_t grown = femu_rtdb_value_stack(n, more, cap, SIZE_MAX / sizeof(*stack));
    if (grown == 0U) {
      free(stack);
      return UINT64_MAX;
    }
    if (grown > cap) {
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
        cost = femu_rtdb_value_cost(cost, value->members[i].key_len);
        stack[n++] = value->members[i].value;
      }
    }
  }
  free(stack);
  return cost;
}

static val_t from_json_uncharged(const femu_rtdb_json_t *json) {
  switch (femu_rtdb_value_json(json->kind, false, false)) {
    case V_NULL:
      return v_of(V_NULL);
    case V_BOOL:
      return v_bool(json->boolean);
    case V_NUM:
      return v_num(femu_rtdb_number_as_f64(json->number));
    case V_STR:
      return v_str(json->text, json->text_len);
    default: {
      val_t v = v_of(V_JSON);
      v.json = json;
      return v;
    }
  }
}

static bool from_json(eval_t *ev, const femu_rtdb_json_t *json, val_t *out) {
  if (!femu_rtdb_flow_charge(&ev->work, json_cost(json))) return false;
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
  _Static_assert(V_NULL == 0 && V_BOOL == 1 && V_NUM == 2 && V_STR == 3 && V_UNITS == 4 && V_AUTH == 6 &&
                     V_AUTH_EMPTY == 7 && V_ORDERING == 9 && V_LONG == 10 && V_SNAP == 11 && V_QUERY == 12 && V_HTTP == 13,
                 "femu_rtdb_eval_equal_mode numbers the kinds so");
  switch (femu_rtdb_eval_equal_mode((uint32_t)l->kind, (uint32_t)r->kind)) {
    case 1: return true;
    case 2: return (double)l->l == r->num;
    case 3: return (double)r->l == l->num;
    case 4: break;
    default: return false;
  }
  switch (l->kind) {
    case V_SNAP:
      return l->version == r->version && l->len == r->len && (l->len == 0U || memcmp(l->text, r->text, l->len) == 0);
    case V_BOOL:
      return l->b == r->b;
    case V_NUM:
      return l->num == r->num;
    case V_LONG:
      return l->l == r->l;
    case V_UNITS:
      return l->len == r->len && (l->len == 0U || memcmp(l->units, r->units, l->len * sizeof(uint16_t)) == 0);
    default: /* V_STR, V_ORDERING */
      return l->len == r->len && (l->len == 0U || memcmp(l->text, r->text, l->len) == 0);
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
  if (!femu_rtdb_flow_charge(&ev->work, femu_rtdb_value_cost(text_len(l), text_len(r)))) return false;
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
      uint8_t mode = femu_rtdb_value_order(l->kind, r->kind);
      if (mode == FEMU_RTDB_VALUE_NUMBER) {
        if (isnan(l->num) || isnan(r->num)) {
          *out = v_bool(false);
          return true;
        }
        ord = l->num < r->num ? -1 : l->num > r->num ? 1 : 0;
      } else if (mode == FEMU_RTDB_VALUE_BYTES) {
        ord = femu_rtdb_utf16_cmp(l->text, l->len, r->text, r->len);
      } else if (mode == FEMU_RTDB_VALUE_UNITS) {
        const uint16_t *a = NULL, *b = NULL;
        size_t a_len = 0U, b_len = 0U;
        if (!units_of(ev, l, &a, &a_len) || !units_of(ev, r, &b, &b_len)) return false;
        ord = units_cmp(a, a_len, b, b_len);
      } else {
        return false;
      }
      *out = v_bool(femu_rtdb_value_relation(op, ord));
      return true;
    }
    case FEMU_RTDB_RULES_OP_ADD: {
      uint8_t mode = femu_rtdb_value_add(l->kind, r->kind);
      if (mode == FEMU_RTDB_VALUE_NUMBER) {
        *out = v_num(l->num + r->num);
        return true;
      }
      if (mode == FEMU_RTDB_VALUE_UNITS) {
        const uint16_t *a = NULL, *b = NULL;
        size_t a_len = 0U, b_len = 0U;
        if (!value_units_text(ev, l, &a, &a_len) || !value_units_text(ev, r, &b, &b_len)) return false;
        if (!femu_rtdb_transform_fits(a_len, b_len, 0U, FEMU_RTDB_RULES_MAX_STRING_UNITS)) return false;
        uint16_t *units = (uint16_t *)ev_alloc(ev, (a_len + b_len) * sizeof(uint16_t));
        if (units == NULL) return false;
        if (a_len > 0U) memcpy(units, a, a_len * sizeof(uint16_t));
        if (b_len > 0U) memcpy(units + a_len, b, b_len * sizeof(uint16_t));
        return from_units(ev, units, a_len + b_len, out);
      }
      if (mode != FEMU_RTDB_VALUE_BYTES) return false;
      const uint8_t *a = NULL, *b = NULL;
      size_t a_len = 0U, b_len = 0U;
      if (!value_text(ev, l, &a, &a_len) || !value_text(ev, r, &b, &b_len)) return false;
      if (!femu_rtdb_transform_fits(a_len, b_len, 0U, FEMU_RTDB_RULES_MAX_STRING_UNITS)) return false;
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

#define name_is(name, len, literal) ((name) != NULL && femu_rtdb_bytes_is((name), (len), FEMU_RTDB_LIT(literal)))

/* The method named `name`, FEMU_RTDB_RULES_M_NONE when none is or `name` is NULL. */
#define METHOD_NAMED(name, len) \
  ((femu_rtdb_rules_method_t)((name) == NULL ? 0U : femu_rtdb_rules_method_named((name), (len))))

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
            if (femu_rtdb_bytes_is(json->members[i].key, json->members[i].key_len, name, len)) {
              return from_json(ev, json->members[i].value, out);
            }
          }
        }
        *out = v_of(V_AUTH_EMPTY);
        return true;
      }
      /* An array is an object keyed by its indexes, read as `Integer.parseInt` reads them. */
      int32_t index = 0;
      if (name != NULL && femu_rtdb_rules_java_int(name, len, &index) && femu_rtdb_value_item(index, json->count)) {
        return from_json(ev, json->items[index], out);
      }
      *out = v_of(V_AUTH_EMPTY);
      return true;
    }
    case V_STR:
      if (name_is(name, len, "length")) {
        if (!femu_rtdb_flow_charge(&ev->work, object->len)) return false;
        *out = v_num((double)utf16_count(object->text, object->len));
        return true;
      }
      if (!femu_rtdb_eval_is_string_method(METHOD_NAMED(name, len))) return false;
      return method_value(ev, object, METHOD_NAMED(name, len), out);
    case V_UNITS:
      if (name_is(name, len, "length")) {
        *out = v_num((double)object->len);
        return true;
      }
      if (!femu_rtdb_eval_is_string_method(METHOD_NAMED(name, len))) return false;
      return method_value(ev, object, METHOD_NAMED(name, len), out);
    case V_SNAP:
      if (!femu_rtdb_eval_is_snapshot_method(METHOD_NAMED(name, len))) return false;
      return method_value(ev, object, METHOD_NAMED(name, len), out);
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

static bool query_bound(eval_t *ev, const femu_rtdb_bound_t *bound, val_t *out) {
  if (bound == NULL) {
    *out = v_of(V_NULL);
    return true;
  }
  if (!femu_rtdb_flow_charge(&ev->work, json_cost(bound->value))) return false;
  bool is_double = bound->value->kind == FEMU_RTDB_JSON_NUMBER && bound->value->number.is_double;
  if (femu_rtdb_value_json(bound->value->kind, true, is_double) == V_LONG) {
    *out = v_of(V_LONG);
    out->l = bound->value->number.i;
    return true;
  }
  *out = from_json_uncharged(bound->value);
  return true;
}

static bool query_member(eval_t *ev, const uint8_t *name, size_t len, val_t *out) {
  const femu_rtdb_query_t *q = ev->query;
  uint8_t member_id = name == NULL ? 0U : femu_rtdb_rules_query_name(name, len);
  if (q == NULL) {
    uint8_t mode = femu_rtdb_decision_default(member_id, ev->kind);
    if (mode == FEMU_RTDB_QUERY_KEY) *out = ordering_of(FEMU_RTDB_ORDER_KEY);
    else if (mode == FEMU_RTDB_QUERY_PRIORITY) *out = ordering_of(FEMU_RTDB_ORDER_PRIORITY);
    else if (mode == FEMU_RTDB_QUERY_NULL) *out = v_of(V_NULL);
    else *out = v_bool(mode == FEMU_RTDB_QUERY_TRUE);
    return true;
  }
  uint8_t order = femu_rtdb_decision_order(member_id, q->order);
  if (order != FEMU_RTDB_QUERY_NULL) {
    *out = v_bool(order == FEMU_RTDB_QUERY_TRUE);
  } else if (member_id == FEMU_RTDB_QNAME_ORDER_BY_CHILD || member_id == FEMU_RTDB_QNAME_ORDER_BY) {
    if (q->order == FEMU_RTDB_ORDER_CHILD) {
      if (!femu_rtdb_flow_charge(&ev->work, (uint64_t)q->child.len + q->child.depth)) return false;
      *out = v_ordering(q->child.text, q->child.len);
    } else {
      *out = member_id == FEMU_RTDB_QNAME_ORDER_BY ? ordering_of(q->order) : v_of(V_NULL);
    }
  } else if (femu_rtdb_decision_limit(member_id, q->limit_kind)) {
    *out = v_num((double)q->limit);
  } else {
    bool inclusive = q->end.present && q->end.inclusive;
    bool equal_to = member_id == FEMU_RTDB_QNAME_EQUAL_TO && q->start.present && inclusive && json_equal(q->start.value, q->end.value);
    uint8_t bound = femu_rtdb_decision_bound(member_id, q->start.present, q->end.present, inclusive, equal_to);
    if (bound == FEMU_RTDB_QUERY_BEGIN) return query_bound(ev, &q->start, out);
    if (bound == FEMU_RTDB_QUERY_END) return query_bound(ev, &q->end, out);
    *out = v_of(V_NULL);
  }
  return true;
}

/* The keys of a path `isOrderByChild()` names: segments between slashes, empty ones dropped, each a valid key; none,
 * `.info` first, more than the depth limit or an invalid key is an error (eval.rs `ordering_path`). */
static bool ordering_path(eval_t *ev, const uint8_t *text, size_t len, val_t *out, uint32_t *depth) {
  size_t cap = femu_rtdb_rules_terminated(len, 0U, SIZE_MAX);
  uint8_t *joined = cap == 0U ? NULL : (uint8_t *)ev_alloc(ev, cap);
  if (joined == NULL) return false;
  size_t w = 0U;
  uint32_t keys = 0U;
  for (size_t i = 0U; i < len;) {
    size_t end = key_end(text, len, i);
    if (end > i) {
      if (femu_rtdb_access_info(text + i, end - i, keys)) return false;
      size_t next = femu_rtdb_access_join(w, keys, end - i, cap);
      if (next == 0U) return false;
      if (keys > 0U) joined[w++] = '/';
      memcpy(joined + w, text + i, end - i);
      w = next;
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


static bool snapshot_call(eval_t *ev, const val_t *snap, femu_rtdb_rules_method_t m, const val_t *args, size_t n,
                          val_t *out) {
  const uint8_t *path = NULL;
  size_t path_len = 0U;
  switch (m) {
    case FEMU_RTDB_RULES_M_VAL: {
      located_t at = locate(ev, snap);
      uint8_t value = femu_rtdb_access_value(at.kind, at.info.has_children);
      if (value == FEMU_RTDB_ACCESS_EMPTY) {
        *out = v_of(V_NULL);
      } else if (value == FEMU_RTDB_ACCESS_PRIORITY) {
        *out = leaf_value(&at.leaf);
      } else if (value == FEMU_RTDB_ACCESS_LEAF) {
        *out = leaf_value(&at.info.leaf);
      } else {
        *out = v_of(V_SENTINEL);
      }
      return femu_rtdb_flow_charge(&ev->work, text_len(out));
    }
    case FEMU_RTDB_RULES_M_CHILD:
      if (n < 1U || !path_text(ev, &args[0], &path, &path_len)) return false;
      return snap_child(ev, snap, path, path_len, out);
    case FEMU_RTDB_RULES_M_PARENT: {
      if (!femu_rtdb_flow_charge(&ev->work, path_cost(snap))) return false;
      if (snap->depth == 0U) return false;
      *out = *snap;
      out->len = femu_rtdb_access_parent(snap->text, snap->len);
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
      if (!valid_location(snap->text, snap->len, snap->depth)) return false;
      located_t at = locate(ev, snap);
      if (at.kind != LOC_NODE || at.info.priority.kind == FEMU_RTDB_PRIORITY_NONE) {
        *out = v_of(V_NULL);
        return true;
      }
      const femu_rtdb_priority_t *priority = &at.info.priority;
      if (priority->kind == FEMU_RTDB_PRIORITY_STRING) {
        if (!femu_rtdb_flow_charge(&ev->work, priority->text_len)) return false;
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
      uint8_t value = femu_rtdb_access_value(at.kind, at.info.has_children);
      const femu_rtdb_leaf_t *leaf = value == FEMU_RTDB_ACCESS_PRIORITY ? &at.leaf :
                                     value == FEMU_RTDB_ACCESS_LEAF ? &at.info.leaf : NULL;
      *out = v_bool(leaf != NULL && femu_rtdb_access_type(m, leaf->kind));
      return true;
    }
    default:
      return false;
  }
}

/* `http.encodeURL(s)`: Java's `URLEncoder.encode(s, "UTF-8")` with `%20` for a space; a lone surrogate as `?`. */
static bool encode_url(eval_t *ev, const uint16_t *units, size_t n, val_t *out) {
  if (!femu_rtdb_flow_charge(&ev->work, n)) return false;
  size_t size = 0U;
  for (size_t i = 0U; i < n;) {
    size_t width;
    uint32_t c = femu_rtdb_eval_unit_point(units, n, i, &width);
    i += width;
    size_t extra = femu_rtdb_transform_url_width(c);
    if (!femu_rtdb_transform_fits(size, extra, 0U, FEMU_RTDB_RULES_MAX_STRING_UNITS)) return false;
    size += extra;
  }
  uint8_t *text = (uint8_t *)ev_alloc(ev, size);
  if (text == NULL) return false;
  size_t w = 0U;
  for (size_t i = 0U; i < n;) {
    size_t width;
    uint32_t c = femu_rtdb_eval_unit_point(units, n, i, &width);
    i += width;
    if (femu_rtdb_eval_url_kept(c)) {
      text[w++] = (uint8_t)c;
    } else {
      uint8_t bytes[4];
      size_t nb = utf8_put(bytes, c);
      for (size_t k = 0U; k < nb; k++) {
        femu_rtdb_transform_url_byte(bytes[k], text + w);
        w += 3U;
      }
    }
  }
  if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
  *out = v_str(text, w);
  return true;
}

/* `replace` by UTF-16 unit: an empty target puts the replacement before every unit and after the last. */
static bool units_replace(eval_t *ev, const uint16_t *s, size_t n, const uint16_t *from, size_t from_len,
                          const uint16_t *to, size_t to_len, val_t *out) {
  if (from_len == 0U) {
    size_t total;
    if (n == SIZE_MAX || !femu_rtdb_transform_size(n, n + 1U, to_len, FEMU_RTDB_RULES_MAX_STRING_UNITS, &total)) return false;
    uint16_t *result = (uint16_t *)ev_alloc(ev, total * sizeof(uint16_t));
    if (result == NULL) return false;
    size_t w = 0U;
    for (size_t i = 0U; i <= n; i++) {
      if (to_len > 0U) memcpy(result + w, to, to_len * sizeof(uint16_t));
      w += to_len;
      if (i < n) result[w++] = s[i];
    }
    if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
    return from_units(ev, result, w, out);
  }
  /* Two passes: the size, then the copy. */
  size_t bytes = femu_rtdb_file_array_bytes(from_len, sizeof(femu_rtdb_match_border_t), SIZE_MAX);
  femu_rtdb_match_border_t *table = bytes == 0U ? NULL : ev_alloc(ev, bytes);
  if (table == NULL) return false;
  femu_rtdb_match_units_table(from, from_len, table);
  size_t total = 0U;
  for (int pass = 0; pass < 2; pass++) {
    uint16_t *result = NULL;
    if (pass == 1) {
      result = (uint16_t *)ev_alloc(ev, total * sizeof(uint16_t));
      if (result == NULL) return false;
    }
    size_t w = 0U, rest = 0U;
    for (;;) {
      size_t at = search_units(s + rest, n - rest, from, from_len, table);
      if (at == n - rest) break;
      if (!femu_rtdb_transform_fits(w, at, to_len, FEMU_RTDB_RULES_MAX_STRING_UNITS)) return false;
      if (result != NULL) {
        if (at > 0U) memcpy(result + w, s + rest, at * sizeof(uint16_t));
        if (to_len > 0U) memcpy(result + w + at, to, to_len * sizeof(uint16_t));
      }
      w += at + to_len;
      rest += at + from_len;
    }
    if (!femu_rtdb_transform_fits(w, n - rest, 0U, FEMU_RTDB_RULES_MAX_STRING_UNITS)) return false;
    if (result != NULL && n > rest) memcpy(result + w, s + rest, (n - rest) * sizeof(uint16_t));
    w += n - rest;
    if (pass == 0) {
      total = w;
    } else {
      if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
      return from_units(ev, result, w, out);
    }
  }
  return false;
}

/* The case change of units, run by run between lone surrogates (eval.rs `units_call`). */
static bool units_case(eval_t *ev, const uint16_t *s, size_t n, bool lower, val_t *out) {
  uint16_t *result = (uint16_t *)ev_alloc(ev, 1U);
  size_t slots = femu_rtdb_rules_terminated(n, 0U, SIZE_MAX / sizeof(uint32_t));
  uint32_t *run = slots == 0U ? NULL : (uint32_t *)ev_alloc(ev, slots * sizeof(*run));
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
      uint8_t kind = femu_rtdb_lexer_units(s, n, i);
      if (kind == FEMU_RTDB_LEX_PAIR) {
        run[run_len++] = femu_rtdb_rules_surrogate_pair(u, s[i + 1U]);
        i++;
        continue;
      }
      if (kind == FEMU_RTDB_LEX_SCALAR) {
        run[run_len++] = u;
        continue;
      }
      lone = true;
    }
    /* The run ends: at a lone surrogate (which is then kept as it is) or at the end. */
    size_t room;
    if (!femu_rtdb_transform_room(total, lone, FEMU_RTDB_RULES_MAX_STRING_UNITS, &room)) return false;
    void *converted = NULL;
    size_t converted_len = 0U;
    if (!case_change(ev, run, run_len, lower, room, true, &converted, &converted_len)) return false;
    size_t slot_size = sizeof(*piece_units) > sizeof(*piece_len) ? sizeof(*piece_units) : sizeof(*piece_len);
    size_t grown = femu_rtdb_transform_pieces(pieces, piece_cap, SIZE_MAX / slot_size);
    if (grown == 0U) return false;
    if (grown > piece_cap) {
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
  if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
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
      if (a_len == 0U) {
        *out = v_bool(true);
        return true;
      }
      size_t bytes = femu_rtdb_file_array_bytes(a_len, sizeof(femu_rtdb_match_border_t), SIZE_MAX);
      femu_rtdb_match_border_t *table = bytes == 0U ? NULL : ev_alloc(ev, bytes);
      if (table == NULL) return false;
      femu_rtdb_match_units_table(a, a_len, table);
      *out = v_bool(search_units(s, n, a, a_len, table) < n);
      return true;
    }
    case FEMU_RTDB_RULES_M_BEGINS_WITH:
      if (count < 1U || !units_of(ev, &args[0], &a, &a_len)) return false;
      *out = v_bool(femu_rtdb_transform_units_edge(s, n, a, a_len, false));
      return true;
    case FEMU_RTDB_RULES_M_ENDS_WITH:
      if (count < 1U || !units_of(ev, &args[0], &a, &a_len)) return false;
      *out = v_bool(femu_rtdb_transform_units_edge(s, n, a, a_len, true));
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
    size_t chars = femu_rtdb_transform_starts(s, n);
    size_t total;
    if (chars == SIZE_MAX || !femu_rtdb_transform_size(n, chars + 1U, to_len, FEMU_RTDB_RULES_MAX_STRING_UNITS, &total)) return false;
    uint8_t *result = (uint8_t *)ev_alloc(ev, total);
    if (result == NULL) return false;
    size_t w = 0U;
    for (size_t at = 0U; at <= n;) {
      if (to_len > 0U) memcpy(result + w, to, to_len);
      w += to_len;
      if (at == n) break;
      size_t next = at;
      (void)femu_rtdb_eval_utf8_next(s, n, &next);
      memcpy(result + w, s + at, next - at);
      w += next - at;
      at = next;
    }
    if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
    *out = v_str(result, w);
    return true;
  }
  size_t bytes = femu_rtdb_file_array_bytes(from_len, sizeof(femu_rtdb_match_border_t), SIZE_MAX);
  femu_rtdb_match_border_t *table = bytes == 0U ? NULL : ev_alloc(ev, bytes);
  if (table == NULL) return false;
  femu_rtdb_match_bytes_table(from, from_len, table);
  size_t found_count = 0U;
  for (size_t rest = 0U;;) {
    size_t at = search_bytes(s + rest, n - rest, from, from_len, table);
    if (at == n - rest) break;
    found_count++;
    rest += at + from_len;
  }
  /* Each search resumes past its preceding match, so their removed spans never overlap. */
  if (found_count > n / from_len) return false;
  size_t keep = n - found_count * from_len;
  size_t total;
  if (!femu_rtdb_transform_size(keep, found_count, to_len, FEMU_RTDB_RULES_MAX_STRING_UNITS, &total)) return false;
  uint8_t *result = (uint8_t *)ev_alloc(ev, total);
  if (result == NULL) return false;
  size_t w = 0U, rest = 0U;
  for (;;) {
    size_t at = search_bytes(s + rest, n - rest, from, from_len, table);
    if (at == n - rest) break;
    if (at > 0U) memcpy(result + w, s + rest, at);
    if (to_len > 0U) memcpy(result + w + at, to, to_len);
    w += at + to_len;
    rest += at + from_len;
  }
  if (n > rest) memcpy(result + w, s + rest, n - rest);
  w += n - rest;
  if (!femu_rtdb_flow_charge(&ev->work, w)) return false;
  *out = v_str(result, w);
  return true;
}

static bool call(eval_t *ev, const val_t *object, femu_rtdb_rules_method_t m, const val_t *args, size_t count,
                 val_t *out) {
  if (object->kind == V_STR || object->kind == V_UNITS) {
    uint64_t amount = text_len(object);
    for (size_t i = 0U; i < count; i++) amount = femu_rtdb_value_cost(amount, text_len(&args[i]));
    if (!femu_rtdb_flow_charge(&ev->work, amount)) return false;
    if (m == FEMU_RTDB_RULES_M_MATCHES) {
      if (count != 1U || args[0].kind != V_REGEX || !args[0].node) return false;
      const femu_rtdb_rules_expr_t *pattern = args[0].node;
      const uint8_t *src = args[0].text;
      size_t len = pattern->text_len;
      size_t slots = femu_rtdb_rules_terminated(len, 0U, SIZE_MAX / sizeof(uint32_t));
      if (slots == 0U || !femu_rtdb_flow_charge(&ev->work, len)) return false;
      uint32_t *codepoints = ev_alloc(ev, slots * sizeof(*codepoints));
      if (!codepoints) return false;
      size_t count_cp = 0;
      bool escaped = false, in_class = false;
      for (size_t i = 0; i < len;) {
        uint32_t c = femu_rtdb_eval_utf8_next(src, len, &i);
        /* The strict profile has no emulator-specific escapes, literal operators
         * at the start of alternatives, POSIX classes or non-ASCII folding. */
        if (!ev->who->jar_dialect) {
          if (pattern->boolean && c > 127U) return false;
          if (escaped) {
            if (!femu_rtdb_transform_strict_escape(c, in_class)) return false;
            escaped = false;
          } else if (c == '\\') escaped = true;
          else if (c == '[') {
            if (femu_rtdb_transform_posix(src, len, i)) return false;
            in_class = true;
          } else if (c == ']') in_class = false;
        } else {
          c = femu_rtdb_transform_emulator(c, &escaped);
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
          !femu_rtdb_flow_charge(&ev->work, work)) return false;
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
      if (!femu_rtdb_flow_charge(&ev->work, (uint64_t)keys.len - (depth - 1U) + depth)) return false;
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
      bool split_pair = count >= 2U && femu_rtdb_value_split(m, args[0].kind, args[1].kind, args[0].len) &&
                        has_astral(object->text, object->len);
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
          if (args[0].len == 0U) {
            *out = v_bool(true);
            return true;
          }
          size_t bytes = femu_rtdb_file_array_bytes(args[0].len, sizeof(femu_rtdb_match_border_t), SIZE_MAX);
          femu_rtdb_match_border_t *table = bytes == 0U ? NULL : ev_alloc(ev, bytes);
          if (table == NULL) return false;
          femu_rtdb_match_bytes_table(args[0].text, args[0].len, table);
          *out = v_bool(search_bytes(s, n, args[0].text, args[0].len, table) < n);
          return true;
        }
        case FEMU_RTDB_RULES_M_BEGINS_WITH:
          if (count < 1U || args[0].kind != V_STR) return false;
          *out = v_bool(femu_rtdb_transform_bytes_edge(s, n, args[0].text, args[0].len, false));
          return true;
        case FEMU_RTDB_RULES_M_ENDS_WITH:
          if (count < 1U || args[0].kind != V_STR) return false;
          *out = v_bool(femu_rtdb_transform_bytes_edge(s, n, args[0].text, args[0].len, true));
          return true;
        case FEMU_RTDB_RULES_M_REPLACE:
          if (count < 2U || args[0].kind != V_STR || args[1].kind != V_STR) return false;
          return str_replace(ev, s, n, args[0].text, args[0].len, args[1].text, args[1].len, out);
        case FEMU_RTDB_RULES_M_TO_LOWER_CASE:
        case FEMU_RTDB_RULES_M_TO_UPPER_CASE: {
          size_t slots = femu_rtdb_rules_terminated(n, 0U, SIZE_MAX / sizeof(uint32_t));
          uint32_t *cps = slots == 0U ? NULL : (uint32_t *)ev_alloc(ev, slots * sizeof(*cps));
          if (cps == NULL) return false;
          size_t points = 0U;
          for (size_t at = 0U; at < n;) cps[points++] = femu_rtdb_eval_utf8_next(s, n, &at);
          void *converted = NULL;
          size_t converted_len = 0U;
          if (!case_change(ev, cps, points, m == FEMU_RTDB_RULES_M_TO_LOWER_CASE, FEMU_RTDB_RULES_MAX_STRING_UNITS,
                           false, &converted, &converted_len)) {
            return false;
          }
          if (!femu_rtdb_flow_charge(&ev->work, converted_len)) return false;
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

static bool eval(eval_t *ev, uint32_t index, val_t *out);

static bool variable(eval_t *ev, const uint8_t *name, size_t len, val_t *out) {
  uint8_t id = name == NULL ? 0U : femu_rtdb_rules_variable_name(name, len);
  if (id == FEMU_RTDB_VAR_AUTH) {
    const femu_rtdb_json_t *auth = ev->who->auth;
    uint8_t mode = femu_rtdb_value_auth(auth == NULL ? FEMU_RTDB_JSON_NULL : auth->kind);
    if (mode == V_AUTH_EMPTY) {
      *out = v_of(V_AUTH_EMPTY);
      return true;
    }
    if (mode == V_AUTH) {
      if (!femu_rtdb_flow_charge(&ev->work, ev->auth_cost)) return false;
      *out = v_of(V_AUTH);
      out->json = auth;
      return true;
    }
    return from_json(ev, auth, out);
  }
  if (id == FEMU_RTDB_VAR_NOW) {
    *out = v_num((double)ev->who->now);
    return true;
  }
  uint8_t snapshot = femu_rtdb_decision_snapshot(id, ev->has_new);
  if (snapshot == FEMU_RTDB_SNAPSHOT_INVALID) return false;
  if (snapshot != FEMU_RTDB_SNAPSHOT_OTHER) {
    *out = v_of(V_SNAP);
    out->version = snapshot == FEMU_RTDB_SNAPSHOT_AFTER ? 1U : 0U;
    if (snapshot != FEMU_RTDB_SNAPSHOT_ROOT) {
      out->text = ev->at;
      out->len = ev->at_len;
      out->depth = ev->at_depth;
    }
    return true;
  }
  if (id == FEMU_RTDB_VAR_QUERY) {
    *out = v_of(V_QUERY);
    return true;
  }
  if (id == FEMU_RTDB_VAR_HTTP) {
    *out = v_of(V_HTTP);
    return true;
  }
  if (id == FEMU_RTDB_VAR_ORDER_BY_KEY) {
    *out = ordering_of(FEMU_RTDB_ORDER_KEY);
    return true;
  }
  if (id == FEMU_RTDB_VAR_ORDER_BY_VALUE) {
    *out = ordering_of(FEMU_RTDB_ORDER_VALUE);
    return true;
  }
  if (id == FEMU_RTDB_VAR_ORDER_BY_PRIORITY) {
    *out = ordering_of(FEMU_RTDB_ORDER_PRIORITY);
    return true;
  }
  for (size_t i = ev->binding_count; i > 0U; i--) {
    const binding_t *b = &ev->bindings[i - 1U];
    if (femu_rtdb_bytes_is(b->name, b->name_len, name, len)) {
      *out = v_str(b->key, b->key_len);
      return true;
    }
  }
  return false;
}

/* The arguments of a call: the siblings after `callee`, evaluated in order. */
static bool eval_arguments(eval_t *ev, const femu_rtdb_rules_expr_t *call_node, uint32_t callee, val_t **args,
                           size_t *count) {
  size_t slots = femu_rtdb_flow_items(call_node->child_count, true, SIZE_MAX / sizeof(val_t));
  if (slots == 0U) return false;
  size_t n = slots - 1U;
  val_t *values = (val_t *)ev_alloc(ev, slots * sizeof(val_t));
  if (values == NULL) return false;
  size_t i = 0U;
  for (uint32_t a = node_at_index(ev->rule->nodes, callee)->next_sibling; a != FEMU_RTDB_RULES_NONE && i < n;
       a = node_at_index(ev->rule->nodes, a)->next_sibling) {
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
  size_t allocation = femu_rtdb_flow_entry(h->count, h->bytes, bytes, sizeof(coverage_entry_t), SIZE_MAX);
  if (allocation == 0U) {
    increment_count(&h->omitted);
    return;
  }
  coverage_entry_t *entry = malloc(allocation);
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
  femu_rtdb_flow_commit(&h->count, &h->bytes, (uint32_t)bytes);
}

/* Only named opaque variables share an identity within a single evaluation. */
static uint64_t opaque_id(eval_t *ev, const femu_rtdb_rules_expr_t *node) {
  static _Atomic uint64_t next = 1;
  if (node != NULL && node->kind == FEMU_RTDB_RULES_EXPR_NAME) {
    uint8_t id = femu_rtdb_rules_variable_name(node_text(ev->rule->pool, node->text_off), node->text_len);
    uint8_t slot = femu_rtdb_decision_identity(id);
    if (slot < sizeof(ev->identities) / sizeof(ev->identities[0])) {
      if (!ev->identities[slot]) ev->identities[slot] = next++;
      return ev->identities[slot];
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
      size_t cap = femu_rtdb_rules_lossy_cap(v->len, SIZE_MAX);
      owned = cap == 0U ? NULL : malloc(cap);
      if (owned == NULL) {
        increment_count(&h->omitted);
        return;
      }
      for (size_t i = 0; i < v->len;) {
        size_t width;
        uint32_t u = femu_rtdb_flow_observed_unit(v->units, v->len, i, &width);
        i += width;
        result.text_len += utf8_put(owned + result.text_len, u);
      }
      result.kind = FEMU_RTDB_JSON_STRING;
      result.text = owned;
      break;
    default:
      result.kind = FEMU_RTDB_JSON_STRING;
      result.text_len = femu_rtdb_rules_printed(snprintf(buf, sizeof(buf), "hash@%llu", (unsigned long long)opaque_id(ev, node)), sizeof(buf));
      result.text = (const uint8_t *)buf;
  }
  record_result(h, &result);
  free(owned);
}

static void observe_name(eval_t *ev, uint32_t index, const femu_rtdb_rules_expr_t *node) {
  if (!ev->rule->observations) return;
  val_t name = v_str(node_text(ev->rule->pool, node->text_off), node->text_len);
  observe(ev, &ev->rule->observations[index].name, NULL, &name);
}

static bool eval_inner(eval_t *ev, uint32_t index, val_t *out);

static bool eval(eval_t *ev, uint32_t index, val_t *out) {
  if (!eval_inner(ev, index, out)) return false;
  if (ev->rule->observations)
    observe(ev, &ev->rule->observations[index].result, node_at_index(ev->rule->nodes, index), out);
  return true;
}

static bool eval_inner(eval_t *ev, uint32_t index, val_t *out) {
  const femu_rtdb_rules_expr_t *node = node_at_index(ev->rule->nodes, index);
  switch ((femu_rtdb_rules_expr_kind_t)node->kind) {
    case FEMU_RTDB_RULES_EXPR_BOOL:
      *out = v_bool(node->boolean != 0U);
      return true;
    case FEMU_RTDB_RULES_EXPR_NUMBER:
      *out = v_num(node->number);
      return true;
    case FEMU_RTDB_RULES_EXPR_STR:
      *out = v_str(node_text(ev->rule->pool, node->text_off), node->text_len);
      return true;
    case FEMU_RTDB_RULES_EXPR_UNITS: {
      uint16_t *units = NULL;
      size_t n = 0U;
      if (!units_of_utf8(ev, node_text(ev->rule->pool, node->text_off), node->text_len, &units, &n)) return false;
      *out = v_of(V_UNITS);
      out->units = units;
      out->len = n;
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_NULL:
      *out = v_of(V_NULL);
      return true;
    case FEMU_RTDB_RULES_EXPR_ORDERING:
      *out = v_ordering(node_text(ev->rule->pool, node->text_off), node->text_len);
      return true;
    case FEMU_RTDB_RULES_EXPR_REGEX:
      *out = v_of(V_REGEX);
      out->text = node_text(ev->rule->pool, node->text_off);
      out->node = node;
      return true;
    case FEMU_RTDB_RULES_EXPR_ARRAY: {
      size_t slots = femu_rtdb_flow_items(node->child_count, false, SIZE_MAX / sizeof(val_t));
      val_t *items = slots == 0U ? NULL : (val_t *)ev_alloc(ev, slots * sizeof(val_t));
      if (items == NULL) return false;
      size_t n = 0U;
      for (uint32_t c = node->first_child; c != FEMU_RTDB_RULES_NONE && n < node->child_count;
           c = node_at_index(ev->rule->nodes, c)->next_sibling) {
        if (!eval(ev, c, &items[n])) return false;
        n++;
      }
      *out = v_of(V_ARRAY);
      out->inner = items;
      out->len = n;
      return true;
    }
    case FEMU_RTDB_RULES_EXPR_NAME:
      return variable(ev, node_text(ev->rule->pool, node->text_off), node->text_len, out);
    case FEMU_RTDB_RULES_EXPR_MEMBER: {
      val_t object;
      if (!eval(ev, node->first_child, &object)) return false;
      observe_name(ev, index, node);
      return member(ev, &object, node_text(ev->rule->pool, node->text_off), node->text_len, out);
    }
    case FEMU_RTDB_RULES_EXPR_INDEX: {
      val_t object, key;
      if (!eval(ev, node->first_child, &object)) return false;
      if (!eval(ev, node_at_index(ev->rule->nodes, node->first_child)->next_sibling, &key)) return false;
      uint8_t mode = femu_rtdb_value_key(key.kind);
      if (mode == FEMU_RTDB_VALUE_BYTES) return member(ev, &object, key.text, key.len, out);
      if (mode == FEMU_RTDB_VALUE_NUMBER) {
        const uint8_t *text = NULL;
        size_t len = 0U;
        if (!number_value_text(ev, key.num, &text, &len)) return false;
        return member(ev, &object, text, len, out);
      }
      if (mode == FEMU_RTDB_VALUE_UNITS) return member(ev, &object, NULL, 0U, out);
      return false;
    }
    case FEMU_RTDB_RULES_EXPR_CALL: {
      uint32_t callee = node->first_child;
      const femu_rtdb_rules_expr_t *callee_node = node_at_index(ev->rule->nodes, callee);
      val_t *args = NULL;
      size_t count = 0U;
      if (callee_node->kind != FEMU_RTDB_RULES_EXPR_MEMBER) {
        /* Any other callee is called when it evaluates to a method, with the arguments that method takes. */
        val_t method;
        if (!eval(ev, callee, &method) || method.kind != V_METHOD) return false;
        if (!eval_arguments(ev, node, callee, &args, &count)) return false;
        femu_rtdb_rules_method_t m = (femu_rtdb_rules_method_t)method.method;
        if (!femu_rtdb_eval_takes_arguments(m, count)) return false;
        return call(ev, method.inner, m, args, count, out);
      }
      val_t object;
      if (!eval(ev, callee_node->first_child, &object)) return false;
      observe_name(ev, callee, callee_node);
      bool callable = femu_rtdb_decision_callable(object.kind);
      if (callable && ev->rule->observations) {
        val_t method = {.kind = V_METHOD};
        observe(ev, &ev->rule->observations[callee].result, NULL, &method);
      }
      if (!callable) ev->suppressed++;
      bool ok = eval_arguments(ev, node, callee, &args, &count);
      if (!callable) ev->suppressed--;
      if (!ok) return false;
      return call(ev, &object, METHOD_NAMED(node_text(ev->rule->pool, callee_node->text_off), callee_node->text_len), args, count, out);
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
      if (!eval(ev, node_at_index(ev->rule->nodes, node->first_child)->next_sibling, &r)) return false;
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
        for (c = node_at_index(ev->rule->nodes, c)->next_sibling; c != FEMU_RTDB_RULES_NONE; c = node_at_index(ev->rule->nodes, c)->next_sibling) {
          uint8_t action = femu_rtdb_decision_chain(op, value.b, ev->rule->observations != NULL);
          if (action == FEMU_RTDB_CHAIN_STOP) break;
          if (action == FEMU_RTDB_CHAIN_TAKE && (!eval(ev, c, &value) || value.kind != V_BOOL)) return false;
          if (ev->rule->observations && c != node->last_child)
            observe(ev, &ev->rule->observations[c].prefix, NULL, &value);
        }
        *out = value;
        return true;
      }
      for (c = node_at_index(ev->rule->nodes, c)->next_sibling; c != FEMU_RTDB_RULES_NONE; c = node_at_index(ev->rule->nodes, c)->next_sibling) {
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
      uint32_t then = node_at_index(ev->rule->nodes, node->first_child)->next_sibling;
      uint32_t chosen = condition.b ? then : node_at_index(ev->rule->nodes, then)->next_sibling;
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
  val_t value = {0};
  bool succeeded = eval(&ev, rule->root, &value);
  bool allowed = femu_rtdb_decision_grants(succeeded, value.kind, value.b);
  if (ev.work > g_high_water) g_high_water = ev.work;
  femu_arena_destroy(&ev.arena);
  return allowed;
}

/* The cost of copying the requester's `auth`, once per decision (an object or array only). */
static uint64_t auth_cost_of(const femu_rtdb_requester_t *who) {
  const femu_rtdb_json_t *auth = who->auth;
  if (auth == NULL || femu_rtdb_value_auth(auth->kind) != V_AUTH) return 0U;
  return json_cost(auth);
}

/* The rules level for the key at `key` below `level`: the exact key, else the wildcard, which binds (pushed on
 * `bindings`). */
static const femu_rtdb_rules_level_t *descend(const femu_rtdb_rules_level_t *level, const uint8_t *key, size_t len,
                                              binding_t *bindings, size_t capacity, size_t *count) {
  const femu_rtdb_rules_child_t *wildcard = NULL;
  const femu_rtdb_rules_level_t *next = femu_rtdb_rules_descend(level, key, len, &wildcard);
  size_t slot;
  if (femu_rtdb_flow_bind(next != NULL, wildcard != NULL, capacity, count, &slot)) {
    binding_t *b = &bindings[slot];
    b->name = wildcard->key;
    b->name_len = wildcard->key_len;
    b->key = key;
    b->key_len = len;
  }
  return next;
}

/* `.read` or `.write` on the way from the root to `path`: the first that is true allows. */
static bool cascade(const femu_rtdb_rules_t *rules, const femu_rtdb_path_t *path, bool write, scope_t *scope) {
  if (rules == NULL || !femu_rtdb_flow_loaded(rules->ok, rules->root != NULL)) return false;
  size_t slots = femu_rtdb_flow_bindings(path->depth, false, SIZE_MAX / sizeof(binding_t));
  binding_t *bindings = slots == 0U ? NULL : (binding_t *)malloc(slots * sizeof(binding_t));
  if (bindings == NULL) return false;
  size_t count = 0U;
  const femu_rtdb_rules_level_t *level = rules->root;
  bool allowed = false;
  for (uint32_t k = 0U; level != NULL; k++) {
    const femu_rtdb_rules_rule_t *rule = write ? level->write : level->read;
    if (rule != NULL) {
      scope->bindings = bindings;
      scope->binding_count = count;
      allowed = run(rule, scope, path->text, prefix_len(path->text, path->len, k), k);
    }
    if (femu_rtdb_flow_cascade(allowed, k, path->depth) != FEMU_RTDB_CASCADE_NEXT) break;
    size_t key_start = 0U, len = 0U;
    key_at(path->text, path->len, k, &key_start, &len);
    const uint8_t *key = path->text + key_start;
    level = descend(level, key, len, bindings, slots, &count);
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
                           binding_t *bindings, size_t slots, size_t count) {
  if (!validate_here(level, scope, at, bindings, count)) return false;
  femu_rtdb_node_info_t info;
  bool exists = scope->after != NULL && femu_rtdb_tree_get(scope->after, at, &info);
  if (!femu_rtdb_flow_descendants(exists, exists && info.has_children, level->child_count)) return true;
  if (count >= slots) return false;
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
    size_t child_key_start = 0U, child_key_len = 0U;
    key_at(child->text, child->len, child->depth - 1U, &child_key_start, &child_key_len);
    const uint8_t *child_key = child->text + child_key_start;
    const femu_rtdb_rules_level_t *next = descend(level, child_key, child_key_len, bindings, slots, &bound);
    if (next == NULL) continue;
    if (!validate_below(next, scope, child, bindings, slots, bound)) {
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
  size_t slots = femu_rtdb_flow_bindings(path->depth, true, SIZE_MAX / sizeof(binding_t));
  binding_t *bindings = slots == 0U ? NULL : (binding_t *)malloc(slots * sizeof(binding_t));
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
    size_t key_start = 0U, len = 0U;
    key_at(path->text, path->len, k, &key_start, &len);
    const uint8_t *key = path->text + key_start;
    const femu_rtdb_rules_level_t *next = descend(level, key, len, bindings, slots, &count);
    bool appended = next != NULL && femu_rtdb_path_child(at, key, len, at) == FEMU_RTDB_OK;
    uint8_t action = femu_rtdb_flow_validation(next != NULL, appended);
    if (action != FEMU_RTDB_VALIDATION_WALK) {
      ok = action == FEMU_RTDB_VALIDATION_DONE;
      walked = false;
      break;
    }
    level = next;
  }
  if (walked) ok = validate_below(level, scope, at, bindings, slots, count);
  free(bindings);
  free(at);
  return ok;
}

bool femu_rtdb_rules_can_write(const femu_rtdb_rules_t *rules, const femu_rtdb_tree_t *before,
                               const femu_rtdb_tree_t *after, const femu_rtdb_path_t *written, size_t count,
                               const femu_rtdb_requester_t *who) {
  if (rules == NULL || !femu_rtdb_flow_loaded(rules->ok, rules->root != NULL)) return false;
  scope_t scope;
  memset(&scope, 0, sizeof(scope));
  scope.before = before;
  scope.after = after;
  scope.has_new = true;
  scope.kind = FEMU_RTDB_READ_CHECK;
  scope.who = who;
  scope.auth_cost = auth_cost_of(who);
  size_t slots = femu_rtdb_rules_terminated(count, 0U, SIZE_MAX / sizeof(femu_rtdb_path_t));
  femu_rtdb_path_t *paths = slots == 0U ? NULL : (femu_rtdb_path_t *)malloc(slots * sizeof(*paths));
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
  if (rules == NULL || !femu_rtdb_flow_loaded(rules->ok, rules->root != NULL)) return NULL;
  const femu_rtdb_rules_level_t *level = rules->root;
  for (uint32_t k = 0U; k < path->depth; k++) {
    size_t key_start = 0U, len = 0U;
    key_at(path->text, path->len, k, &key_start, &len);
    const uint8_t *key = path->text + key_start;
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
