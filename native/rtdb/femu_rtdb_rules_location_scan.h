#ifndef FEMU_RTDB_RULES_LOCATION_SCAN_H
#define FEMU_RTDB_RULES_LOCATION_SCAN_H

#include "femu_rtdb_key.h"
#include "femu_rtdb_path.h"
#include "femu_slice.h"

/* Joined snapshot keys have a special final name. A missing byte has value 256 and cannot be a continuation. */
_include_pulse(RtdbRulesLocation,
  module S = FStar.Seq
  type bytes = S.seq FStar.UInt8.t
  let byte (s:bytes) (i:nat) = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let cont (c:int) = 128 <= c && c <= 191
  let width (s:bytes) (i:nat) : nat =
    let a = byte s i in
    let b = byte s (i + 1) in
    if a < 128 then 1
    else if not (cont b) then 0
    else if 194 <= a && a <= 223 then 2
    else if not (cont (byte s (i + 2))) then 0
    else if 224 <= a && a <= 239 && (a <> 224 || b >= 160) && (a <> 237 || b <= 159) then 3
    else if 240 <= a && a <= 244 && (a <> 240 || b >= 144) && (a <> 244 || b <= 143) && cont (byte s (i + 3)) then 4
    else 0
  let priority (s:bytes) (i:nat) =
    byte s i = 46 && byte s (i + 1) = 112 && byte s (i + 2) = 114 && byte s (i + 3) = 105 &&
    byte s (i + 4) = 111 && byte s (i + 5) = 114 && byte s (i + 6) = 105 &&
    byte s (i + 7) = 116 && byte s (i + 8) = 121 && (i + 9 = S.length s || byte s (i + 9) = 47)
  let rec valid (s:bytes) (i keys:nat) (start:int)
    : Tot int (decreases (if i < S.length s then S.length s - i else 0)) =
    if keys = 0 then 1
    else if i >= S.length s then (if start = 0 && keys = 1 then 1 else 0)
    else let c = byte s i in
         if c = 47 then (if start = 1 then 0 else valid s (i + 1) (keys - 1) 1)
         else if c = 46 then (if start = 1 && keys = 1 && priority s i then 1 else 0)
         else if c < 32 || c = 127 || c = 36 || c = 35 || c = 91 || c = 93 then 0
         else let step = width s i in if step = 0 then 0 else valid s (i + step) keys 0
  let valid_step (s:bytes) (i keys:nat) (start:int) (step:nat) (next_keys:nat) (next_start:int)
    : Lemma (requires i < S.length s
                      /\ keys > 0
                      /\ step > 0
                      /\ ((byte s i = 47 /\ start = 0 /\ keys > 1 /\ step = 1 /\ next_keys = keys - 1 /\ next_start = 1)
                          \/ (byte s i <> 47 /\ byte s i <> 46
                              /\ not (byte s i < 32 || byte s i = 127 || byte s i = 36 || byte s i = 35 || byte s i = 91 || byte s i = 93)
                              /\ step = width s i /\ next_keys = keys /\ next_start = 0)))
            (ensures valid s i keys start == valid s (i + step) next_keys next_start) = ()
);

/* Only the full name is special. An application can ask about a prefix ending at the next separator. */
static inline bool femu_rtdb_location_priority(_array const uint8_t *s, size_t n, size_t i)
  _requires(s._length == n && i < n)
  _ensures((_Bool)_inline_pulse($(return) == RtdbRulesLocation.priority (reveal val_s) (SizeT.v $(i))))
{
  if (n - i < 9U || (n - i > 9U && s[i + 9U] != '/')) return false;
  if (s[i] != '.' || s[i + 1U] != 'p' || s[i + 2U] != 'r') return false;
  if (s[i + 3U] != 'i' || s[i + 4U] != 'o' || s[i + 5U] != 'r') return false;
  return s[i + 6U] == 'i' && s[i + 7U] == 't' && s[i + 8U] == 'y';
}

#define FEMU_RTDB_LOCATION(i, keys, start) ((_specint)_inline_pulse(RtdbRulesLocation.valid (reveal val_s) (SizeT.v $(i)) (UInt32.v $(keys)) (if $(start) then 1 else 0)))

/* Read each requested key once, rejecting empty components, invalid UTF-8 and any forbidden byte except in a final .priority. */
static inline bool valid_location(_array const uint8_t *s, size_t n, uint32_t depth)
  _requires(s._length == n)
  _ensures(return == (depth <= 32 && n <= 768 && (_specint)_inline_pulse(RtdbRulesLocation.valid (reveal val_s) 0 (UInt32.v $(depth)) 1) == 1))
{
  if (depth > FEMU_RTDB_MAX_DEPTH || n > FEMU_RTDB_MAX_PATH_BYTES) return false;
  if (depth == 0U) return true;
  uint32_t keys = depth;
  bool start = true;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == s._length && keys > 0 && keys <= depth)
    _invariant(FEMU_RTDB_LOCATION(i, keys, start) == (_specint)_inline_pulse(RtdbRulesLocation.valid (reveal val_s) 0 (UInt32.v $(depth)) 1))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (c == '/' && start) return false;
    if (c == '/' && keys == 1U) return true;
    if (c == '.') return start && keys == 1U && femu_rtdb_location_priority(s, n, i);
    if (c != '/' && FEMU_RTDB_KEY_FORBIDDEN_SPEC(c)) return false;
    uint32_t next_keys = c == '/' ? keys - 1U : keys;
    bool next_start = c == '/';
    _assert(next_keys > 0 && next_keys <= depth);
    size_t step = femu_utf8_step(s, n, i);
    if (step == 0U) return false;
    _ghost_stmt(RtdbRulesLocation.valid_step (reveal val_s) (SizeT.v $(i)) (UInt32.v $(keys)) (if $(start) then 1 else 0) (SizeT.v $(step)) (UInt32.v $(next_keys)) (if $(next_start) then 1 else 0));
    keys = next_keys;
    i = i + step;
    start = next_start;
  }
  return !start && keys == 1U;
}

#endif
