#ifndef FEMU_RTDB_REGEX_PROBE_H
#define FEMU_RTDB_REGEX_PROBE_H

/* The CLI, unit tests and fuzz target share this adapter to the rules engine's literal admission check. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pal.h"
#include "femu_slice.h"
#include "femu_config_scan.h"
#include "femu_rtdb_rules.h"

typedef enum {
  RT12B_OK = 0,     /* admitted */
  RT12B_RESOURCE,   /* "Illegal regular expression, could not determinize efficiently" */
  RT12B_CASE_RANGE, /* "... case-insensitive range ends at U+FFFF" */
  RT12B_GRAMMAR,    /* "... admission grammar disagrees with the literal parser" */
  RT12B_INVARIANT,  /* "... admission invariant failed" */
  RT12B_LIMIT,      /* a bound of the C implementation, not an answer of the reference */
  RT12B_ENCODING,   /* the probe's own: the pattern is not UTF-8 */
  RT12B_OOM,        /* memory ran out */
  RT12B_UNKNOWN     /* a text this probe does not know */
} rt12b_answer_t;

/* Each contract gives the literal's bytes including the terminator. */
#define FEMU_RT12B_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

static inline const char *rt12b_name(rt12b_answer_t answer)
  _ensures(answer == 0 ==> return == FEMU_RT12B_LITERAL(111y :: 107y :: 0y :: []))
  _ensures(answer == 1 ==> return == FEMU_RT12B_LITERAL(114y :: 101y :: 115y :: 111y :: 117y :: 114y :: 99y :: 101y :: 0y :: []))
  _ensures(answer == 2 ==> return == FEMU_RT12B_LITERAL(99y :: 97y :: 115y :: 101y :: 45y :: 114y :: 97y :: 110y :: 103y :: 101y :: 0y :: []))
  _ensures(answer == 3 ==> return == FEMU_RT12B_LITERAL(103y :: 114y :: 97y :: 109y :: 109y :: 97y :: 114y :: 0y :: []))
  _ensures(answer == 4 ==> return == FEMU_RT12B_LITERAL(105y :: 110y :: 118y :: 97y :: 114y :: 105y :: 97y :: 110y :: 116y :: 0y :: []))
  _ensures(answer == 5 ==> return == FEMU_RT12B_LITERAL(108y :: 105y :: 109y :: 105y :: 116y :: 0y :: []))
  _ensures(answer == 6 ==> return == FEMU_RT12B_LITERAL(101y :: 110y :: 99y :: 111y :: 100y :: 105y :: 110y :: 103y :: 0y :: []))
  _ensures(answer == 7 ==> return == FEMU_RT12B_LITERAL(111y :: 111y :: 109y :: 0y :: []))
  _ensures((answer != 0 && answer != 1 && answer != 2 && answer != 3 && answer != 4 && answer != 5 && answer != 6 && answer != 7) ==> return == FEMU_RT12B_LITERAL(117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 0y :: []))
{
  if (answer == RT12B_OK) return "ok";
  if (answer == RT12B_RESOURCE) return "resource";
  if (answer == RT12B_CASE_RANGE) return "case-range";
  if (answer == RT12B_GRAMMAR) return "grammar";
  if (answer == RT12B_INVARIANT) return "invariant";
  if (answer == RT12B_LIMIT) return "limit";
  if (answer == RT12B_ENCODING) return "encoding";
  if (answer == RT12B_OOM) return "oom";
  return "unknown";
}

#undef FEMU_RT12B_LITERAL

/* Reserve one extra element even for an empty pattern. The byte limit includes that element. */
static inline size_t rt12b_scalar_slots(size_t len, size_t byte_limit)
  _ensures(return == (len < byte_limit / 4 ? len + 1 : 0))
  _ensures(return != 0 ==> return > len && (_specint)return * 4 <= byte_limit)
{
  if (len >= byte_limit / 4U) return 0;
  return len + 1U;
}

/* Missing bytes cannot be continuation bytes. Count Unicode scalar values, including U+0000, and return zero on malformed text. */
_include_pulse(FemuCliRegexUtf8,
  type bytes = Seq.seq FStar.UInt8.t
  let byte (s: bytes) (i: nat) = if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 256
  let cont (b: int) = b >= 128 && b <= 191
  let width (s: bytes) (i: nat) : nat =
    let a = byte s i in
    let b = byte s (i + 1) in
    if a < 128 then 1
    else if not (cont b) then 0
    else if a >= 194 && a <= 223 then 2
    else if not (cont (byte s (i + 2))) then 0
    else if a >= 224 && a <= 239 && (a <> 224 || b >= 160) && (a <> 237 || b <= 159) then 3
    else if a >= 240 && a <= 244 && (a <> 240 || b >= 144) && (a <> 244 || b <= 143) && cont (byte s (i + 3)) then 4
    else 0

  let rec count (s: bytes) (i acc: nat) : Tot nat (decreases (if i < Seq.length s then Seq.length s - i else 0)) =
    if i >= Seq.length s then acc
    else let w = width s i in
         if w = 0 then 0 else count s (i + w) (acc + 1)

  let suffix (s: bytes) (i acc w: nat) :
      Lemma (requires i < Seq.length s /\ w == width s i)
            (ensures count s i acc == (if w = 0 then 0 else count s (i + w) (acc + 1))) = ()

  let rec offset (s: bytes) (k: nat) : Tot nat (decreases k) =
    if k = 0 then 0 else let i = offset s (k - 1) in i + width s i

  let scalar (s: bytes) (k: nat) : int =
    let i = offset s k in
    let a = byte s i in
    let b = byte s (i + 1) - 128 in
    let c = byte s (i + 2) - 128 in
    let d = byte s (i + 3) - 128 in
    if a < 128 then a
    else if a < 224 then (a - 192) * 64 + b
    else if a < 240 then (a - 224) * 4096 + b * 64 + c
    else (a - 240) * 262144 + b * 4096 + c * 64 + d

  let advance (s: bytes) (i k w v: nat) :
      Lemma (requires i == offset s k /\ w == width s i /\ v == scalar s k)
            (ensures offset s (k + 1) == i + w /\ v == scalar s k) = ()
)

#define FEMU_RT12B_COUNT ((_specint)_inline_pulse(FemuCliRegexUtf8.count (reveal val_text) 0 0))
#define FEMU_RT12B_VALUE(k) ((_specint)_inline_pulse(FemuCliRegexUtf8.scalar (reveal val_text) (SizeT.v $(k))))

/* A failed read can write an initial segment but leaves the caller's count untouched. */
static inline bool rt12b_scalars(_array const uint8_t *text, size_t len, _array uint32_t *out, size_t *out_count)
  _requires(text._length == len && len <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == (len == 0 || FEMU_RT12B_COUNT > 0))
  _ensures((_specint)*out_count == (return ? FEMU_RT12B_COUNT : (_specint)_old(*out_count)))
  _ensures(return ==> *out_count <= len)
  _ensures(return ==> _forall(size_t k, k < *out_count ==> (_specint)out[k] == FEMU_RT12B_VALUE(k)))
  _ensures(return ==> _forall(size_t k, k < *out_count ==> out[k] <= 1114111 && (out[k] < 55296 || out[k] > 57343)))
{
  size_t i = 0, n = 0;
  while (i < len)
    _invariant(n <= i && i <= len && len == text._length && len <= out._length && (i == 0 || n > 0))
    _invariant(out._length == _old(out._length))
    _invariant(*out_count == _old(*out_count))
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) == FemuCliRegexUtf8.offset (reveal val_text) (SizeT.v $(n))))
    _invariant((_Bool)_inline_pulse(FemuCliRegexUtf8.count (reveal val_text) 0 0 == FemuCliRegexUtf8.count (reveal val_text) (SizeT.v $(i)) (SizeT.v $(n))))
    _invariant(_forall(size_t k, k < n ==> (_specint)out[k] == FEMU_RT12B_VALUE(k)))
    _invariant(_forall(size_t k, k < n ==> out[k] <= 1114111 && (out[k] < 55296 || out[k] > 57343)))
    _decreases(len - i)
  {
    size_t width = femu_utf8_step(text, len, i);
    _ghost_stmt(FemuCliRegexUtf8.suffix (reveal val_text) (SizeT.v $(i)) (SizeT.v $(n)) (SizeT.v $(width)));
    if (!width) return false;
    uint32_t value = width == 1U ? text[i] : femu_config_utf8_value(text, i, width);
    _ghost_stmt(FemuCliRegexUtf8.advance (reveal val_text) (SizeT.v $(i)) (SizeT.v $(n)) (SizeT.v $(width)) (UInt32.v $(value)));
    out[n] = value;
    ++n;
    i += width;
  }
  *out_count = n;
  return true;
}

#undef FEMU_RT12B_COUNT
#undef FEMU_RT12B_VALUE

/* Reset the work counter once per well-formed literal. The CBMC harness checks this boundary with symbolic engine answers. */
static inline rt12b_answer_t rt12b_admit(const uint8_t *pattern, size_t len, bool ignore_case) {
  size_t slots = rt12b_scalar_slots(len, SIZE_MAX);
  if (!slots) return RT12B_OOM;
  uint32_t *scalars = (uint32_t *)calloc(slots, sizeof(*scalars));
  if (scalars == NULL) return RT12B_OOM;
  size_t count = 0U;
  rt12b_answer_t answer = RT12B_ENCODING;
  if (rt12b_scalars(pattern, len, scalars, &count)) {
    bool oom = false;
    femu_rtdb_rules_regex_begin_load();
    const char *text = femu_rtdb_rules_regex_admit(scalars, count, ignore_case, &oom);
    if (oom) {
      answer = RT12B_OOM;
    } else if (text == NULL) {
      answer = RT12B_OK;
    } else if (strcmp(text, "Illegal regular expression, could not determinize efficiently") == 0) {
      answer = RT12B_RESOURCE;
    } else if (strcmp(text, "Could not check regular expression: case-insensitive range ends at U+FFFF") == 0) {
      answer = RT12B_CASE_RANGE;
    } else if (strcmp(text, "Could not check regular expression: admission grammar disagrees with the literal parser") == 0) {
      answer = RT12B_GRAMMAR;
    } else if (strcmp(text, "Could not check regular expression: admission invariant failed") == 0) {
      answer = RT12B_INVARIANT;
    } else if (strcmp(text, FEMU_RTDB_RULES_REGEX_UNDECIDED_TEXT) == 0) {
      answer = RT12B_LIMIT;
    } else {
      answer = RT12B_UNKNOWN;
    }
  }
  free(scalars);
  return answer;
}

#endif
