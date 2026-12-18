#include "femu_rtdb_tree.h"
#include "femu_rtdb_bytes.h"

#include <stdlib.h>
#include <string.h>

#include "femu_rtdb_key.h"

/* --- C-with-PAL verified kernels --- */

uint8_t femu_rtdb_tree_lead_encode(uint8_t b)
  _ensures(b < 238 ==> return == b)
  _ensures(b >= 240 && b <= 244 ==> return == b - 2)
  _ensures(b == 238 ==> return == 243)
  _ensures(b == 239 ==> return == 244)
  _ensures(b > 244 ==> return == b)
{
  if (b < 238U || b > 244U) {
    return b;
  }
  if (b >= 240U) {
    return (uint8_t)(b - 2U);
  }
  return (uint8_t)(b + 5U);
}

uint8_t femu_rtdb_tree_lead_decode(uint8_t b)
  _ensures(b < 238 ==> return == b)
  _ensures(b >= 238 && b <= 242 ==> return == b + 2)
  _ensures(b == 243 ==> return == 238)
  _ensures(b == 244 ==> return == 239)
  _ensures(b > 244 ==> return == b)
{
  if (b < 238U || b > 244U) {
    return b;
  }
  if (b <= 242U) {
    return (uint8_t)(b + 2U);
  }
  return (uint8_t)(b - 5U);
}

uint32_t femu_rtdb_tree_int_bias(int32_t value)
  _ensures((int64_t)return == (int64_t)value + 2147483648)
{
  int64_t wide = (int64_t)value + 2147483648;
  return (uint32_t)wide;
}

uint64_t femu_rtdb_tree_key_bound(uint64_t key_bytes, uint64_t depth)
  _requires(key_bytes <= 4294967296 && depth <= 4294967296)
  _ensures(return == 1 + key_bytes + 8 * depth)
{
  return 1U + key_bytes + 8U * depth;
}

/* --- Stored keys and numbers, proved (the rest of the file uses them) --- */

#define TREE_SEG_INT 0x01U
#define TREE_SEG_TEXT 0x02U
#define TREE_SEG_INT_HEAD 7U

/* FEMU_RTDB_TREE_INT_LEN and FEMU_RTDB_TREE_LEAD_DECODED are in femu_rtdb_tree.h. */

/* The decimal digits of a key from `from` to `to`, as a function for the contract of array_index. */
_include_pulse(RtdbTreeDigits,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (from: nat) (to: nat) : Tot int (decreases (if to > from then to - from else 0)) =
    if to <= from || to > S.length s then 0
    else value s from (to - 1) * 10 + (FStar.UInt8.v (S.index s (to - 1)) - 48)
  let rec pow10 (n: nat) : pos = if n = 0 then 1 else 10 * pow10 (n - 1)
  let rec pow10_mono (a b: nat) : Lemma (requires a <= b) (ensures pow10 a <= pow10 b) (decreases b) =
    if a = b then () else pow10_mono a (b - 1)
  let pow10_18 () : Lemma (pow10 18 == 1000000000000000000) = assert_norm (pow10 18 == 1000000000000000000)
  let pow10_succ (n: nat) : Lemma (pow10 (n + 1) == pow10 n * 10) = ()
  let div_step (x: nat) (n: nat) : Lemma ((x / pow10 n) / 10 == x / pow10 (n + 1)) =
    pow10_succ n;
    FStar.Math.Lemmas.division_multiplication_lemma x (pow10 n) 10
  let below_20 (x: nat) (n: nat) : Lemma (requires x < 18446744073709551616 /\ n >= 1 /\ x / pow10 n > 0)
                                          (ensures n < 20 /\ pow10 n <= x) =
    assert_norm (pow10 20 == 100000000000000000000);
    if n >= 20 then (pow10_mono 20 n; FStar.Math.Lemmas.small_div x (pow10 n)) else ();
    if x < pow10 n then FStar.Math.Lemmas.small_div x (pow10 n) else ()
  let zero_div (x: nat) (n: nat) : Lemma (requires x / pow10 n == 0) (ensures x < pow10 n) =
    FStar.Math.Lemmas.euclidean_division_definition x (pow10 n)
  let digit (x: nat) (n: nat) (j: nat) : nat = if j < n then (x / pow10 (n - j - 1)) % 10 else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Decodes the integer segment at the start of `seg` into `out`; its length, 0 when it is malformed. */
static size_t tree_decode_int_key(_array const uint8_t *seg, size_t seg_len, _array uint8_t *out, size_t *key_len)
  _requires(seg._length == seg_len && out._length >= seg_len && seg_len >= 3 && seg[0] == 1)
  _ensures(out._length == _old(out._length))
  _ensures(return == ((seg_len >= 9 && FEMU_RTDB_TREE_INT_LEN(seg) >= 1 && FEMU_RTDB_TREE_INT_LEN(seg) <= seg_len - 8 &&
                       seg[7 + FEMU_RTDB_TREE_INT_LEN(seg)] == 0) ? 8 + FEMU_RTDB_TREE_INT_LEN(seg) : 0))
  _ensures(return != 0 ==> (*key_len == FEMU_RTDB_TREE_INT_LEN(seg) &&
                            _forall(size_t j, j < *key_len ==> out[j] == seg[7 + j])))
  _ensures(_forall(size_t j, (j < out._length && (return == 0 || j >= *key_len)) ==> out[j] == _old(out[j])))
  _ensures(_forall(size_t j, (j + 8 >= seg_len && j < out._length) ==> out[j] == _old(out[j])))
{
  if (seg_len < TREE_SEG_INT_HEAD + 2U) {
    return 0U;
  }
  size_t len = (size_t)seg[5] * 256U + (size_t)seg[6];
  if (len == 0U || len > seg_len - TREE_SEG_INT_HEAD - 1U || seg[TREE_SEG_INT_HEAD + len] != 0U) {
    return 0U;
  }
  size_t j = 0U;
  while (j < len)
    _invariant(j <= len && len + 8 <= seg_len && seg_len == seg._length && out._length == _old(out._length) && out._length >= seg_len)
    _invariant(len == FEMU_RTDB_TREE_INT_LEN(seg) && len >= 1 && seg[7 + len] == 0)
    _invariant(_forall(size_t k, k < j ==> out[k] == seg[7 + k]))
    _invariant(_forall(size_t k, (k >= j && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(len - j)
  {
    out[j] = seg[TREE_SEG_INT_HEAD + j];
    j = j + 1U;
  }
  *key_len = len;
  return TREE_SEG_INT_HEAD + len + 1U;
}

/* Decodes the bytes of a text segment from `seg[1]` up to its terminator into `out`; their count. */
static size_t tree_decode_text_bytes(_array const uint8_t *seg, size_t seg_len, _array uint8_t *out)
  _requires(seg._length == seg_len && out._length >= seg_len && seg_len >= 1)
  _ensures(out._length == _old(out._length))
  _ensures(return + 1 <= seg_len)
  _ensures(return + 1 < seg_len ==> seg[return + 1] == 0)
  _ensures(_forall(size_t j, j < return ==> (seg[1 + j] != 0 && out[j] == FEMU_RTDB_TREE_LEAD_DECODED(seg[1 + j]))))
  _ensures(_forall(size_t j, (1 <= j && j <= return) ==> seg[j] != 0))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t len = 0U;
  while (1U + len < seg_len && seg[1U + len] != 0U)
    _invariant(len + 1 <= seg_len && seg_len == seg._length && out._length == _old(out._length) && out._length >= seg_len)
    _invariant(_forall(size_t j, (1 <= j && j <= len) ==> seg[j] != 0))
    _invariant(_forall(size_t j, j < len ==> (seg[1 + j] != 0 && out[j] == FEMU_RTDB_TREE_LEAD_DECODED(seg[1 + j]))))
    _invariant(_forall(size_t j, (j >= len && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(seg_len - len)
  {
    out[len] = femu_rtdb_tree_lead_decode(seg[1U + len]);
    len = len + 1U;
  }
  return len;
}

/* The key of the segment at the start of `seg`, decoded into `out`; the segment's length, 0 when it is malformed. */
static size_t tree_decode_key(_array const uint8_t *seg, size_t seg_len, _array uint8_t *out, size_t *key_len)
  _requires(seg._length == seg_len && out._length >= seg_len)
  _ensures(out._length == _old(out._length))
  _ensures(seg_len < 3 ==> return == 0)
  _ensures((seg_len >= 3 && seg[0] != 1 && seg[0] != 2) ==> return == 0)
  _ensures((seg_len >= 3 && seg[0] == 1) ==>
           return == ((seg_len >= 9 && FEMU_RTDB_TREE_INT_LEN(seg) >= 1 && FEMU_RTDB_TREE_INT_LEN(seg) <= seg_len - 8 &&
                       seg[7 + FEMU_RTDB_TREE_INT_LEN(seg)] == 0) ? 8 + FEMU_RTDB_TREE_INT_LEN(seg) : 0))
  _ensures((seg_len >= 3 && seg[0] == 1 && return != 0) ==>
           (*key_len == FEMU_RTDB_TREE_INT_LEN(seg) && _forall(size_t j, j < *key_len ==> out[j] == seg[7 + j])))
  _ensures((seg_len >= 3 && seg[0] == 2) ==>
           ((return == 0) == (seg[1] == 0 || _forall(size_t j, (1 <= j && j < seg_len) ==> seg[j] != 0))))
  _ensures((seg_len >= 3 && seg[0] == 2 && return != 0) ==>
           (return >= 3 && return <= seg_len && seg[return - 1] == 0 && *key_len == return - 2 &&
            _forall(size_t j, j < *key_len ==> (seg[1 + j] != 0 && out[j] == FEMU_RTDB_TREE_LEAD_DECODED(seg[1 + j])))))
  _ensures(return != 0 ==> _forall(size_t j, (j >= *key_len && j < out._length) ==> out[j] == _old(out[j])))
  _ensures(_forall(size_t j, (j + 1 >= seg_len && j < out._length) ==> out[j] == _old(out[j])))
{
  if (seg_len < 3U) {
    return 0U;
  }
  if (seg[0] == TREE_SEG_INT) {
    return tree_decode_int_key(seg, seg_len, out, key_len);
  }
  if (seg[0] != TREE_SEG_TEXT) {
    return 0U;
  }
  size_t len = tree_decode_text_bytes(seg, seg_len, out);
  if (len == 0U || 1U + len >= seg_len) {
    return 0U;
  }
  *key_len = len;
  return len + 2U;
}

/* What femu_rtdb_tree_lead_encode makes of a byte. */
#define TREE_LEAD_ENCODED(b) (((b) < 238 || (b) > 244) ? (b) : ((b) >= 240 ? (b) - 2 : (b) + 5))

/* The text segment of `key`: the tag, each byte lead-encoded, the terminator; its length. */
static size_t tree_encode_text(_array const uint8_t *key, size_t len, _array uint8_t *out)
  _requires(key._length == len && out._length >= len + 2)
  _ensures(out._length == _old(out._length))
  _ensures(return == len + 2 && out[0] == 2 && out[len + 1] == 0)
  _ensures(_forall(size_t j, j < len ==> out[1 + j] == TREE_LEAD_ENCODED(key[j])))
  _ensures(_forall(size_t j, (j >= len + 2 && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = 2U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && key._length == len && out._length == _old(out._length) && out[0] == 2)
    _invariant(_forall(size_t j, j < i ==> out[1 + j] == TREE_LEAD_ENCODED(key[j])))
    _invariant(_forall(size_t j, (j >= len + 2 && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    out[1U + i] = femu_rtdb_tree_lead_encode(key[i]);
    i = i + 1U;
  }
  out[1U + len] = 0U;
  return len + 2U;
}

/* The integer segment of `key` (biased value `biased`): the tag, the value and the length big-endian, the key's bytes,
 * the terminator; its length. */
static size_t tree_encode_int(_array const uint8_t *key, size_t len, uint32_t biased, _array uint8_t *out)
  _requires(key._length == len && len <= 65535 && out._length >= len + 8)
  _ensures(out._length == _old(out._length))
  _ensures(return == len + 8 && out[0] == 1 && out[len + 7] == 0)
  _ensures(out[1] == biased / 16777216 && out[2] == (biased / 65536) % 256 && out[3] == (biased / 256) % 256 &&
           out[4] == biased % 256 && out[5] == len / 256 && out[6] == len % 256)
  _ensures(_forall(size_t j, j < len ==> out[7 + j] == key[j]))
  _ensures(_forall(size_t j, (j >= len + 8 && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = 1U;
  out[1] = (uint8_t)(biased / 16777216U);
  out[2] = (uint8_t)((biased / 65536U) % 256U);
  out[3] = (uint8_t)((biased / 256U) % 256U);
  out[4] = (uint8_t)(biased % 256U);
  out[5] = (uint8_t)(len / 256U);
  out[6] = (uint8_t)(len % 256U);
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && key._length == len && out._length == _old(out._length) && len <= 65535)
    _invariant(out[0] == 1 && out[1] == biased / 16777216 && out[2] == (biased / 65536) % 256 &&
               out[3] == (biased / 256) % 256 && out[4] == biased % 256 && out[5] == len / 256 && out[6] == len % 256)
    _invariant(_forall(size_t j, j < i ==> out[7 + j] == key[j]))
    _invariant(_forall(size_t j, (j >= len + 8 && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(len - i)
  {
    out[7U + i] = key[i];
    i = i + 1U;
  }
  out[7U + len] = 0U;
  return len + 8U;
}

/* (The interface of femu_rtdb_tree.h; the proof is tree_decode_key's.) */
size_t femu_rtdb_tree_decode_key(_array const uint8_t *seg, size_t seg_len, _array uint8_t *out, size_t *key_len) {
  return tree_decode_key(seg, seg_len, out, key_len);
}

/* The length of the segment at the start of `seg` (a stored key, so well formed): an integer segment's from its
 * length bytes, a text segment's up to and with its terminator (or one past the end when none is there). */
static size_t seg_length(_array const uint8_t *seg, size_t seg_len)
  _requires(seg._length == seg_len && seg_len < 4294967295)
  _ensures((seg_len >= 7 && seg[0] == 1) ==> return == 8 + FEMU_RTDB_TREE_INT_LEN(seg))
  _ensures(!(seg_len >= 7 && seg[0] == 1) ==>
           (return >= 2 && (return <= seg_len + 1 || (seg_len == 0 && return == 2)) && _forall(size_t j, (1 <= j && j < return - 1) ==> seg[j] != 0) &&
            (return - 1 >= seg_len || seg[return - 1] == 0)))
{
  if (seg_len >= TREE_SEG_INT_HEAD && seg[0] == TREE_SEG_INT) {
    return TREE_SEG_INT_HEAD + ((size_t)seg[5] * 256U + (size_t)seg[6]) + 1U;
  }
  size_t len = 1U;
  while (len < seg_len && seg[len] != 0U)
    _invariant(len >= 1 && (len <= seg_len || (seg_len == 0 && len == 1)) && seg_len == seg._length)
    _invariant(!(seg_len >= 7 && seg[0] == 1))
    _invariant(_forall(size_t j, (1 <= j && j < len) ==> seg[j] != 0))
    _decreases(seg_len + 1 - len)
  {
    len = len + 1U;
  }
  return len + 1U;
}

static uint64_t sat_add(uint64_t a, uint64_t b)
  _ensures(a + (_specint)b > 18446744073709551615 ==> return == 18446744073709551615)
  _ensures(a + (_specint)b <= 18446744073709551615 ==> return == a + b)
{
  return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* The index a key spells when it is a canonical array index (`0|[1-9][0-9]*`) below `bound`; false otherwise. `*out`
 * gets the value whenever the key is a canonical index of at most 19 digits. */
static bool array_index(_array const uint8_t *key, size_t len, uint64_t bound, uint64_t *out)
  _requires(key._length == len)
  _ensures(return == (len >= 1 && len <= 19 && !(key[0] == 48 && len > 1) &&
                      _forall(size_t j, j < len ==> (key[j] >= 48 && key[j] <= 57)) &&
                      (_Bool)_inline_pulse(RtdbTreeDigits.value (reveal val_key) 0 (SizeT.v $(len)) < UInt64.v $(bound))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*out) == RtdbTreeDigits.value (reveal val_key) 0 (SizeT.v $(len))))
{
  if (len == 0U || len > 19U || (key[0] == '0' && len > 1U)) {
    return false;
  }
  uint64_t value = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= 19 && len == key._length)
    _invariant(_forall(size_t j, j < i ==> (key[j] >= 48 && key[j] <= 57)))
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) == RtdbTreeDigits.value (reveal val_key) 0 (SizeT.v $(i))))
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) < RtdbTreeDigits.pow10 (SizeT.v $(i))))
    _decreases(len - i)
  {
    if (key[i] < '0' || key[i] > '9') {
      return false;
    }
    _ghost_stmt(RtdbTreeDigits.pow10_mono (SizeT.v $(i)) 18; RtdbTreeDigits.pow10_18 ());
    value = value * 10U + (uint64_t)(key[i] - '0');
    i = i + 1U;
  }
  *out = value;
  return value < bound;
}

static bool is_object(const femu_rtdb_json_t *json)
  _ensures(return == (json->kind == FEMU_RTDB_JSON_OBJECT))
{
  return json->kind == FEMU_RTDB_JSON_OBJECT;
}

bool femu_rtdb_tree_is_empty(const femu_rtdb_tree_t *tree) {
  return tree->store.entry_count == 0U;
}

/* The eight bytes of `v`, least significant first (a record's number). */
static void put_u64(_array uint8_t *out, uint64_t v)
  _requires(out._length >= 8)
  _ensures(out._length == _old(out._length))
  _ensures(out[0] == v % 256 && out[1] == (v / 256) % 256 && out[2] == (v / 65536) % 256 &&
           out[3] == (v / 16777216) % 256 && out[4] == (v / 4294967296) % 256 &&
           out[5] == (v / 1099511627776) % 256 && out[6] == (v / 281474976710656) % 256 &&
           out[7] == v / 72057594037927936)
  _ensures(_forall(size_t j, (j >= 8 && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = (uint8_t)(v % 256U);
  out[1] = (uint8_t)((v / 256U) % 256U);
  out[2] = (uint8_t)((v / 65536U) % 256U);
  out[3] = (uint8_t)((v / 16777216U) % 256U);
  out[4] = (uint8_t)((v / 4294967296U) % 256U);
  out[5] = (uint8_t)((v / 1099511627776U) % 256U);
  out[6] = (uint8_t)((v / 281474976710656U) % 256U);
  out[7] = (uint8_t)(v / 72057594037927936U);
}

/* The number of the eight bytes at `in`, least significant first. */
static uint64_t get_u64(_array const uint8_t *in)
  _requires(in._length >= 8)
  _ensures((_specint)return == (_specint)in[0] + 256 * (_specint)in[1] + 65536 * (_specint)in[2] +
                               16777216 * (_specint)in[3] + 4294967296 * (_specint)in[4] +
                               1099511627776 * (_specint)in[5] + 281474976710656 * (_specint)in[6] +
                               72057594037927936 * (_specint)in[7])
{
  return (uint64_t)in[0] + (uint64_t)in[1] * 256U + (uint64_t)in[2] * 65536U + (uint64_t)in[3] * 16777216U +
         (uint64_t)in[4] * 4294967296U + (uint64_t)in[5] * 1099511627776U + (uint64_t)in[6] * 281474976710656U +
         (uint64_t)in[7] * 72057594037927936U;
}

/* The number of decimal digits of `index`: the least n with index < 10^n (1 for 0). */
static size_t tree_index_digits(uint64_t index)
  _ensures(return >= 1 && return <= 20)
  _ensures((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_Bool)_inline_pulse(SizeT.v $(return) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(return) - 1) <= UInt64.v $(index)))
{
  size_t n = 1U;
  uint64_t rest = index / 10U;
  _ghost_stmt(RtdbTreeDigits.div_step (UInt64.v $(index)) 0);
  while (rest > 0U)
    _invariant(n >= 1 && n <= 20)
    _invariant((_Bool)_inline_pulse(UInt64.v $(rest) == UInt64.v $(index) / RtdbTreeDigits.pow10 (SizeT.v $(n))))
    _invariant(n == 1 || (_Bool)_inline_pulse(SizeT.v $(n) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(n) - 1) <= UInt64.v $(index)))
    _decreases(rest)
  {
    _ghost_stmt(RtdbTreeDigits.below_20 (UInt64.v $(index)) (SizeT.v $(n));
                RtdbTreeDigits.div_step (UInt64.v $(index)) (SizeT.v $(n)));
    rest = rest / 10U;
    n = n + 1U;
  }
  _ghost_stmt(RtdbTreeDigits.zero_div (UInt64.v $(index)) (SizeT.v $(n)));
  return n;
}

/* The decimal digits of `index` in `out` (at least 20 bytes), without leading zeros; the count. Digit j of an n-digit
 * index is (index / 10^(n-1-j)) % 10 (RtdbTreeDigits.digit). */
static size_t tree_index_key(uint64_t index, _array uint8_t *out)
  _requires(out._length >= 20)
  _ensures(out._length == _old(out._length))
  _ensures(return >= 1 && return <= 20)
  _ensures((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(return))))
  _ensures(return == 1 || (_Bool)_inline_pulse(SizeT.v $(return) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(return) - 1) <= UInt64.v $(index)))
  _ensures(_forall(size_t j, j < return ==>
                   (_specint)out[j] == 48 + (_specint)_inline_pulse(RtdbTreeDigits.digit (UInt64.v $(index)) (SizeT.v $(return)) (SizeT.v $(j)))))
  _ensures(_forall(size_t j, (j >= return && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t n = tree_index_digits(index);
  uint64_t rest = index;
  size_t i = n;
  while (i > 0U)
    _invariant(i <= n && n >= 1 && n <= 20 && out._length == _old(out._length))
    _invariant((_Bool)_inline_pulse(UInt64.v $(index) < RtdbTreeDigits.pow10 (SizeT.v $(n))))
    _invariant(n == 1 || (_Bool)_inline_pulse(SizeT.v $(n) >= 1 && RtdbTreeDigits.pow10 (SizeT.v $(n) - 1) <= UInt64.v $(index)))
    _invariant((_Bool)_inline_pulse(SizeT.v $(i) <= SizeT.v $(n) &&
                                    UInt64.v $(rest) == UInt64.v $(index) / RtdbTreeDigits.pow10 (SizeT.v $(n) - SizeT.v $(i))))
    _invariant(_forall(size_t j, (j >= i && j < n) ==>
                       (_specint)out[j] == 48 + (_specint)_inline_pulse(RtdbTreeDigits.digit (UInt64.v $(index)) (SizeT.v $(n)) (SizeT.v $(j)))))
    _invariant(_forall(size_t j, ((j < i || j >= n) && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(i)
  {
    _ghost_stmt(RtdbTreeDigits.div_step (UInt64.v $(index)) (SizeT.v $(n) - SizeT.v $(i)));
    out[i - 1U] = (uint8_t)(48U + rest % 10U);
    rest = rest / 10U;
    i = i - 1U;
  }
  return n;
}

/* Whether the segment of `key` at `l` ends right before `m` (seg_length's contract at that place). The arguments are
 * names or subscripts: PAL reads a parenthesized name before `-` or `+` as a cast. */
#define TREE_SEG_IS_INT(key, key_len, l) (key_len - l >= 7 && key[l] == 1)
#define TREE_NEXT_SEG(key, key_len, l, m)                                                                         \
  ((TREE_SEG_IS_INT(key, key_len, l) ==> (_specint)m == (_specint)l + 8 + key[l + 5] * 256 + key[l + 6]) && \
   (!TREE_SEG_IS_INT(key, key_len, l) ==>                                                                          \
    (m >= l + 2 && key[m - 1] == 0 && _forall(size_t j, (l < j && j + 1 < m) ==> key[j] != 0))))
/* Whether the segment of `key` at `l` reaches the end of `key` (its end is at or past `key_len`). */
#define TREE_LAST_SEG(key, key_len, l)                                                                            \
  ((TREE_SEG_IS_INT(key, key_len, l) ==> (_specint)l + 8 + key[l + 5] * 256 + key[l + 6] >= key_len) && \
   (!TREE_SEG_IS_INT(key, key_len, l) ==> _forall(size_t j, (l < j && j + 1 < key_len) ==> key[j] != 0)))

/* The lengths of the encoded paths of the proper ancestors of `key`, the root first; the count. Each is a prefix
 * length of `key`: the root's 1, then each further one past the next segment, all below `key_len` (so below
 * 2^32); the walk stops at `cap` or where the last segment reaches the end. */
static size_t ancestor_lengths(_array const uint8_t *key, size_t key_len, _array uint32_t *lengths, size_t cap)
  _requires(key._length == key_len && key_len < 4294967295 && lengths._length == cap)
  _ensures(lengths._length == cap)
  _ensures(return <= cap)
  _ensures(return > 0 || cap == 0 || key_len <= 1)
  _ensures(return == 0 || lengths[0] == 1)
  _ensures(_forall(size_t i, i < return ==> (lengths[i] >= 1 && lengths[i] < key_len)))
  _ensures(_forall(size_t i, (i + 1 < return) ==> lengths[i] < lengths[i + 1]))
  _ensures(_forall(size_t i, (i + 1 < return) ==> TREE_NEXT_SEG(key, key_len, lengths[i], lengths[i + 1])))
  _ensures((return > 0 && return < cap) ==> TREE_LAST_SEG(key, key_len, lengths[return - 1]))
{
  size_t count = 0U;
  size_t at = 1U;
  while (at < key_len && count < cap)
    _invariant(count <= cap && at >= 1 && lengths._length == cap && key._length == key_len)
    _invariant(count == 0 ==> at == 1)
    _invariant(count > 0 ==> (lengths[count - 1] < at && lengths[0] == 1))
    _invariant(_forall(size_t i, i < count ==> (lengths[i] >= 1 && lengths[i] < key_len)))
    _invariant(_forall(size_t i, (i + 1 < count) ==> lengths[i] < lengths[i + 1]))
    _invariant(_forall(size_t i, (i + 1 < count) ==> TREE_NEXT_SEG(key, key_len, lengths[i], lengths[i + 1])))
    _invariant((count > 0 && at < key_len) ==> TREE_NEXT_SEG(key, key_len, lengths[count - 1], at))
    _invariant((count > 0 && at >= key_len) ==> TREE_LAST_SEG(key, key_len, lengths[count - 1]))
    _decreases(key_len - at)
  {
    lengths[count] = (uint32_t)at;
    count = count + 1U;
    size_t step = seg_length(key + at, key_len - at);
    /* (Past the end the walk is over, as the sum would say.) */
    at = step > key_len - at ? key_len : at + step;
  }
  return count;
}

/* The size of a node's record: 2 tag bytes, the priority's payload (a number's 8 bytes, a string's 4 length bytes and
 * its bytes) and the value's (a number's 8 bytes, a string's bytes; none for a boolean or children). `prio_kind` and
 * `leaf_kind` as femu_rtdb_priority_kind_t and femu_rtdb_leaf_kind_t; `has_leaf` false for children. */
static uint64_t tree_rec_size(uint32_t prio_kind, uint64_t prio_len, bool has_leaf, uint32_t leaf_kind, uint64_t leaf_len)
  _requires(prio_len <= 4294967295 && leaf_len <= 4611686018427387904)
  _ensures(return == 2 + (prio_kind == 1 ? 8 : (prio_kind == 2 ? 4 + prio_len : 0)) +
                     (has_leaf && leaf_kind == 2 ? 8 : (has_leaf && leaf_kind == 3 ? leaf_len : 0)))
{
  uint64_t size = 2U;
  if (prio_kind == 1U) {
    size = size + 8U;
  } else if (prio_kind == 2U) {
    size = size + 4U + prio_len;
  }
  if (has_leaf && leaf_kind == 2U) {
    size = size + 8U;
  } else if (has_leaf && leaf_kind == 3U) {
    size = size + leaf_len;
  }
  return size;
}

/* --- Record and write decisions, proved --- */

/* The tag of a record's priority (byte 1): 0 none, 1 an integer, 2 a double, 3 a string; `kind` as
 * femu_rtdb_priority_kind_t (0 none, 1 number, 2 string). */
static uint8_t tree_rec_prio_tag(uint32_t kind, bool is_double)
  _requires(kind <= 2)
  _ensures(return == (kind == 0 ? 0 : (kind == 1 ? (is_double ? 2 : 1) : 3)))
{
  if (kind == 0U) return 0U;
  if (kind == 1U) return is_double ? 2U : 1U;
  return 3U;
}

/* The tag of a record's node (byte 0): 0 children, 1 false, 2 true, 3 an integer, 4 a double, 5 a string; `kind` as
 * femu_rtdb_leaf_kind_t (1 bool, 2 number, 3 string) when `has_leaf`. */
static uint8_t tree_rec_node_tag(bool has_leaf, uint32_t kind, bool boolean, bool is_double)
  _requires(!has_leaf || (kind >= 1 && kind <= 3))
  _ensures(return == (!has_leaf ? 0 : (kind == 1 ? (boolean ? 2 : 1) : (kind == 2 ? (is_double ? 4 : 3) : 5))))
{
  if (!has_leaf) return 0U;
  if (kind == 1U) return boolean ? 2U : 1U;
  if (kind == 2U) return is_double ? 4U : 3U;
  return 5U;
}

/* The priority kind a priority tag stands for (the inverse of tree_rec_prio_tag; an unknown tag is none). */
static uint32_t tree_rec_prio_kind(uint8_t tag)
  _ensures(return == (tag == 1 || tag == 2 ? 1 : (tag == 3 ? 2 : 0)))
{
  if (tag == 1U || tag == 2U) return 1U;
  return tag == 3U ? 2U : 0U;
}

/* The leaf kind a node tag stands for, 0 for children (the inverse of tree_rec_node_tag; past 4 a string). */
static uint32_t tree_rec_leaf_kind(uint8_t tag)
  _ensures(return == (tag == 0 ? 0 : (tag <= 2 ? 1 : (tag <= 4 ? 2 : 3))))
{
  if (tag == 0U) return 0U;
  if (tag <= 2U) return 1U;
  return tag <= 4U ? 2U : 3U;
}

/* The four bytes of `v`, least significant first (a record's priority string length). */
static void tree_put_u32(_array uint8_t *out, uint32_t v)
  _requires(out._length >= 4)
  _ensures(out._length == _old(out._length))
  _ensures(out[0] == v % 256 && out[1] == (v / 256) % 256 && out[2] == (v / 65536) % 256 && out[3] == v / 16777216)
  _ensures(_forall(size_t j, (j >= 4 && j < out._length) ==> out[j] == _old(out[j])))
{
  out[0] = (uint8_t)(v % 256U);
  out[1] = (uint8_t)((v / 256U) % 256U);
  out[2] = (uint8_t)((v / 65536U) % 256U);
  out[3] = (uint8_t)(v / 16777216U);
}

/* The number of the four bytes at `in`, least significant first. */
static uint32_t tree_get_u32(_array const uint8_t *in)
  _requires(in._length >= 4)
  _ensures((_specint)return == (_specint)in[0] + 256 * (_specint)in[1] + 65536 * (_specint)in[2] + 16777216 * (_specint)in[3])
{
  return (uint32_t)in[0] + (uint32_t)in[1] * 256U + (uint32_t)in[2] * 65536U + (uint32_t)in[3] * 16777216U;
}

/* How two records compare once their priorities are equal: 0 unequal, 1 equal (both have children), 2 by their
 * booleans, 3 by their numbers, 4 by their strings; kinds as tree_rec_leaf_kind gives them. */
static uint32_t tree_rec_compare_mode(uint32_t kind_a, uint32_t kind_b)
  _requires(kind_a <= 3 && kind_b <= 3)
  _ensures(return == (kind_a != kind_b ? 0 : kind_a + 1))
{
  if (kind_a != kind_b) return 0U;
  return kind_a + 1U;
}

/* What `Write::Priority` does at a location: 0 nothing (no node there, or children keep no priority they lack),
 * 1 the leaf rewritten with the priority, 2 the children's record rewritten with it, 3 the children's record removed
 * (its priority cleared). */
static uint32_t tree_priority_action(bool exists, bool has_children, bool prio_set, bool stored_prio_set)
  _ensures(return == (!exists ? 0 : (!has_children ? 1 : (prio_set ? 2 : (stored_prio_set ? 3 : 0)))))
{
  if (!exists) return 0U;
  if (!has_children) return 1U;
  if (prio_set) return 2U;
  return stored_prio_set ? 3U : 0U;
}

/* What a read of a path renders: 0 null (nothing there, or a `.priority` read of a node without one), 1 the
 * priority, 2 the node. */
static uint32_t tree_render_choice(bool found, bool priority, bool prio_set)
  _ensures(return == ((!found || (priority && !prio_set)) ? 0 : (priority ? 1 : 2)))
{
  if (!found || (priority && !prio_set)) return 0U;
  return priority ? 1U : 2U;
}

/* The bytes of `count` items of `size` bytes, false when they overflow 64 bits. */
static bool tree_array_bytes(uint64_t count, uint64_t size, _out uint64_t *bytes)
  _ensures(return == ((_specint)count * size <= 18446744073709551615))
  _ensures(return ==> (_specint)*bytes == (_specint)count * size)
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  if (size != 0U && count > 18446744073709551615U / size) return false;
  *bytes = count * size;
  return true;
}

/* The halves a bottom-up merge pass joins at `lo`: the first ends at `*mid`, the second at `*hi`, both clipped to
 * `count`. */
static void tree_merge_span(uint64_t lo, uint64_t width, uint64_t count, _out uint64_t *mid, _out uint64_t *hi)
  _requires(lo < count && width >= 1 && width <= count && count <= 4611686018427387904)
  _ensures(*mid == (lo + width < count ? lo + width : count))
  _ensures(*hi == (lo + 2 * width < count ? lo + 2 * width : count))
  _ensures(lo < *mid && *mid <= *hi && *hi <= count)
{
  *mid = lo + width < count ? lo + width : count;
  *hi = lo + 2U * width < count ? lo + 2U * width : count;
}

/* Whether `extra` bytes and then `pad` more fit after `used` bytes of a buffer of `cap` (a stored key's room). */
static bool tree_fits(uint64_t used, uint64_t extra, uint64_t pad, uint64_t cap)
  _ensures(return == ((_specint)used <= (_specint)cap && (_specint)used + extra + pad <= (_specint)cap))
{
  return used <= cap && extra <= cap - used && pad <= cap - used - extra;
}

/* Whether a merge of two sorted runs takes its next item from the left run: the right one is used up, or both have
 * items and the left one's is not greater (`cmp` the comparison of the two, so ties keep the left run first). */
static bool tree_merge_take_left(uint64_t i, uint64_t a_count, uint64_t j, uint64_t b_count, int32_t cmp)
  _ensures(return == (j >= b_count || (i < a_count && cmp <= 0)))
{
  return j >= b_count || (i < a_count && cmp <= 0);
}

/* How two priorities compare by their kinds (femu_rtdb_priority_kind_t): 0 unequal, 1 equal (both none), 2 by their
 * numbers, 3 by their strings. */
static uint32_t tree_prio_compare_mode(uint32_t kind_a, uint32_t kind_b)
  _requires(kind_a <= 2 && kind_b <= 2)
  _ensures(return == (kind_a != kind_b ? 0 : kind_a + 1))
{
  if (kind_a != kind_b) return 0U;
  return kind_a + 1U;
}

/* What closing an object's children does with its priority: 0 nothing (no priority), 1 the children's record written
 * with it, 2 refused (a priority on an object that ends up without children). */
static uint32_t tree_children_priority(bool has_children, bool prio_set)
  _ensures(return == (!prio_set ? 0 : (has_children ? 1 : 2)))
{
  if (!prio_set) return 0U;
  return has_children ? 1U : 2U;
}

/* Which stored number a server value increments: 0 none, 1 the node's priority, 2 its leaf. `of_priority` when the
 * value is a priority; the rest describe the record found (`found` false when there is none). */
static uint32_t tree_existing_number(bool found, bool of_priority, bool prio_number, bool has_children, bool leaf_number)
  _ensures(return == (!found ? 0 : (of_priority ? (prio_number ? 1 : 0) : ((!has_children && leaf_number) ? 2 : 0))))
{
  if (!found) return 0U;
  if (of_priority) return prio_number ? 1U : 0U;
  return !has_children && leaf_number ? 2U : 0U;
}

#ifndef C2PULSE

/* --- Allocation steps (the test hook fails a chosen one) --- */

#if defined(FEMU_TEST_ALLOC_COUNTERS)
static size_t g_fail_at = 0U;
static size_t g_steps = 0U;

void femu_rtdb_tree_debug_fail_at(size_t n) {
  g_fail_at = n;
  g_steps = 0U;
}

size_t femu_rtdb_tree_debug_steps(void) { return g_steps; }

static bool step_ok(void) {
  g_steps++;
  return g_fail_at == 0U || g_steps != g_fail_at;
}
#else
static bool step_ok(void) { return true; }
#endif

static void *step_alloc(size_t size) { return step_ok() ? malloc(size > 0U ? size : 1U) : NULL; }

/* An allocation step of `count` items of `size` bytes; NULL when their bytes overflow. */
static void *step_alloc_array(size_t count, size_t size) {
  uint64_t bytes = 0U;
  return tree_array_bytes((uint64_t)count, (uint64_t)size, &bytes) ? step_alloc((size_t)bytes) : NULL;
}

static femu_rtdb_err_t st_upsert(femu_cow_btree_t *store, const uint8_t *key, size_t key_len, const uint8_t *val,
                                 size_t val_len) {
  bool changed = false;
  if (!step_ok() || femu_btree_upsert(store, femu_slice_from_bytes(key, key_len), femu_slice_from_bytes(val, val_len),
                                      &changed) != FEMU_STORE_OK) {
    return FEMU_RTDB_ERR_OOM;
  }
  return FEMU_RTDB_OK;
}

static femu_rtdb_err_t st_remove(femu_cow_btree_t *store, const uint8_t *key, size_t key_len) {
  bool removed = false;
  if (!step_ok() || femu_btree_remove(store, femu_slice_from_bytes(key, key_len), &removed) != FEMU_STORE_OK) {
    return FEMU_RTDB_ERR_OOM;
  }
  return FEMU_RTDB_OK;
}

/* --- Key encoding --- */

#define KEY_ROOT 0x72U     /* the first byte of every encoded path */
#define SEG_INT 0x01U      /* an integer key: value, length, the key, terminator */
#define SEG_TEXT 0x02U     /* any other key: its bytes in UTF-16 order, terminator */
#define SEG_AFTER 0x03U    /* above every segment tag: closes the range of the keys below a prefix */
#define SEG_INT_HEAD 7U    /* tag, four bytes of value, two bytes of length */

#define bytes_equal(a, a_len, lit) femu_rtdb_bytes_is((a), (a_len), FEMU_RTDB_LIT(lit))

size_t femu_rtdb_tree_encode_key(const uint8_t *key, size_t len, uint8_t *out) {
  int32_t value = 0;
  if (femu_rtdb_key_as_int(key, len, &value)) {
    /* A stored key is within the path limit, so its length fits the two bytes of the segment. */
    return tree_encode_int(key, len, femu_rtdb_tree_int_bias(value), out);
  }
  return tree_encode_text(key, len, out);
}

/* Appends the segment of `key` to the encoded path `buf`; false for an invalid key or one that does not fit. */
static bool key_push(uint8_t *buf, size_t *len, const uint8_t *key, size_t key_len) {
  if (femu_rtdb_validate_key(key, key_len) != FEMU_RTDB_OK ||
      !tree_fits((uint64_t)*len, (uint64_t)key_len, 8U, FEMU_RTDB_TREE_KEY_CAP)) {
    return false;
  }
  *len += femu_rtdb_tree_encode_key(key, key_len, buf + *len);
  return true;
}

/* The encoded path of the first `depth` keys of `path`; false when a key is invalid or the path does not fit. */
static bool encode_path(const femu_rtdb_path_t *path, size_t depth, uint8_t *buf, size_t *len) {
  buf[0] = KEY_ROOT;
  *len = 1U;
  for (size_t i = 0U; i < depth; i++) {
    const uint8_t *key = NULL;
    size_t key_len = 0U;
    if (!femu_rtdb_path_key(path, i, &key, &key_len) || !key_push(buf, len, key, key_len)) {
      return false;
    }
  }
  return true;
}

/* The encoded path of a stored location, or false when `path` cannot hold anything: it is longer than the path limit
 * or has an invalid key. */
static bool stored_key(const femu_rtdb_limits_t *limits, const femu_rtdb_path_t *path, uint8_t *buf, size_t *len) {
  return femu_rtdb_check_path_bytes(femu_rtdb_path_byte_len(path), limits) == FEMU_RTDB_OK &&
         encode_path(path, femu_rtdb_path_depth(path), buf, len);
}

/* --- Records --- */

enum { REC_CHILDREN = 0, REC_FALSE, REC_TRUE, REC_INT, REC_DOUBLE, REC_STRING };
enum { REC_PRIO_NONE = 0, REC_PRIO_INT, REC_PRIO_DOUBLE, REC_PRIO_STRING };

static void put_number(uint8_t *out, femu_rtdb_number_t n) {
  uint64_t bits = 0U;
  if (n.is_double) {
    memcpy(&bits, &n.d, sizeof(bits));
  } else {
    bits = (uint64_t)n.i;
  }
  put_u64(out, bits);
}

static femu_rtdb_number_t get_number(const uint8_t *in, bool is_double) {
  uint64_t bits = get_u64(in);
  femu_rtdb_number_t n;
  n.is_double = is_double;
  n.i = 0;
  n.d = 0.0;
  if (is_double) {
    memcpy(&n.d, &bits, sizeof(bits));
  } else {
    n.i = (int64_t)bits;
  }
  return n;
}

/* The size of the record of a node: `leaf` NULL for a node with children. */
static size_t rec_size(const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *prio) {
  _Static_assert(FEMU_RTDB_PRIORITY_NUMBER == 1 && FEMU_RTDB_PRIORITY_STRING == 2 && FEMU_RTDB_LEAF_NUMBER == 2 &&
                     FEMU_RTDB_LEAF_STRING == 3,
                 "tree_rec_size numbers the kinds so");
  /* A priority string's length fits the record's 4 length bytes (rec_write), and a string in memory is far below
   * 2^62 bytes. */
  return (size_t)tree_rec_size((uint32_t)prio->kind, (uint64_t)prio->text_len, leaf != NULL,
                               leaf != NULL ? (uint32_t)leaf->kind : 0U, leaf != NULL ? (uint64_t)leaf->text_len : 0U);
}

static void rec_write(uint8_t *out, const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *prio) {
  _Static_assert(REC_PRIO_INT == 1 && REC_PRIO_DOUBLE == 2 && REC_PRIO_STRING == 3 && REC_FALSE == 1 && REC_TRUE == 2 &&
                     REC_INT == 3 && REC_DOUBLE == 4 && REC_STRING == 5,
                 "the record tags are numbered as tree_rec_prio_tag and tree_rec_node_tag give them");
  size_t at = 2U;
  femu_rtdb_priority_kind_t prio_kind = prio->kind; /* read once: stores through `out` would make the compiler read it again */
  out[1] = tree_rec_prio_tag((uint32_t)prio_kind, prio->number.is_double);
  if (prio_kind == FEMU_RTDB_PRIORITY_NUMBER) {
    put_number(out + at, prio->number);
    at += 8U;
  } else if (prio_kind == FEMU_RTDB_PRIORITY_STRING) {
    tree_put_u32(out + at, (uint32_t)prio->text_len); /* (a priority string is far below 4 GiB) */
    at += 4U;
    if (prio->text_len > 0U) memcpy(out + at, prio->text, prio->text_len);
    at += prio->text_len;
  }
  if (leaf == NULL) {
    out[0] = REC_CHILDREN;
    return;
  }
  femu_rtdb_leaf_kind_t leaf_kind = leaf->kind;
  out[0] = tree_rec_node_tag(true, (uint32_t)leaf_kind, leaf->boolean, leaf->number.is_double);
  if (leaf_kind == FEMU_RTDB_LEAF_NUMBER) {
    put_number(out + at, leaf->number);
  } else if (leaf_kind == FEMU_RTDB_LEAF_STRING && leaf->text_len > 0U) {
    memcpy(out + at, leaf->text, leaf->text_len);
  }
}

/* Reads a record written by rec_write. */
static void rec_read(femu_slice_t rec, femu_rtdb_node_info_t *out) {
  memset(out, 0, sizeof(*out));
  out->exists = true;
  size_t at = 2U;
  uint8_t prio = rec.ptr[1];
  out->priority.kind = (femu_rtdb_priority_kind_t)tree_rec_prio_kind(prio);
  if (out->priority.kind == FEMU_RTDB_PRIORITY_NUMBER) {
    out->priority.number = get_number(rec.ptr + at, prio == REC_PRIO_DOUBLE);
    at += 8U;
  } else if (out->priority.kind == FEMU_RTDB_PRIORITY_STRING) {
    out->priority.text_len = (size_t)tree_get_u32(rec.ptr + at);
    out->priority.text = rec.ptr + at + 4U;
    at += 4U + out->priority.text_len;
  }
  uint8_t kind = rec.ptr[0];
  uint32_t leaf_kind = tree_rec_leaf_kind(kind);
  out->has_children = leaf_kind == 0U;
  if (leaf_kind != 0U) out->leaf.kind = (femu_rtdb_leaf_kind_t)leaf_kind;
  if (leaf_kind == FEMU_RTDB_LEAF_BOOL) {
    out->leaf.boolean = kind == REC_TRUE;
  } else if (leaf_kind == FEMU_RTDB_LEAF_NUMBER) {
    out->leaf.number = get_number(rec.ptr + at, kind == REC_DOUBLE);
  } else if (leaf_kind == FEMU_RTDB_LEAF_STRING) {
    out->leaf.text = rec.ptr + at;
    out->leaf.text_len = rec.len - at;
  }
}

/* memcmp, not a byte loop: leaf strings run to megabytes. */
static bool text_equal(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
  return a_len == b_len && (a_len == 0U || memcmp(a, b, a_len) == 0);
}

static bool priority_equal(const femu_rtdb_priority_t *a, const femu_rtdb_priority_t *b) {
  switch (tree_prio_compare_mode((uint32_t)a->kind, (uint32_t)b->kind)) {
    case 1: return true;
    case 2: return femu_rtdb_number_eq(a->number, b->number);
    case 3: return text_equal(a->text, a->text_len, b->text, b->text_len);
    default: return false;
  }
}

/* Equality of two nodes as the reference's `Node` compares them, each given by its record: numbers by value. */
static bool rec_equal(femu_slice_t x, femu_slice_t y) {
  femu_rtdb_node_info_t a, b;
  rec_read(x, &a);
  rec_read(y, &b);
  if (!priority_equal(&a.priority, &b.priority)) return false;
  switch (tree_rec_compare_mode(a.has_children ? 0U : (uint32_t)a.leaf.kind, b.has_children ? 0U : (uint32_t)b.leaf.kind)) {
    case 1: return true;
    case 2: return a.leaf.boolean == b.leaf.boolean;
    case 3: return femu_rtdb_number_eq(a.leaf.number, b.leaf.number);
    case 4: return text_equal(a.leaf.text, a.leaf.text_len, b.leaf.text, b.leaf.text_len);
    default: return false;
  }
}

/* Stores the record of a node at `key`. */
static femu_rtdb_err_t put_node(femu_cow_btree_t *store, const uint8_t *key, size_t key_len,
                                const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *prio) {
  uint8_t small[128];
  size_t size = rec_size(leaf, prio);
  uint8_t *buf = small;
  if (size > sizeof(small)) {
    buf = (uint8_t *)step_alloc(size);
    if (buf == NULL) {
      return FEMU_RTDB_ERR_OOM;
    }
  }
  rec_write(buf, leaf, prio);
  femu_rtdb_err_t err = st_upsert(store, key, key_len, buf, size);
  if (buf != small) {
    free(buf);
  }
  return err;
}

/* --- Store lookups --- */

typedef struct {
  uint8_t *key; /* FEMU_RTDB_TREE_KEY_CAP bytes */
  size_t key_len;
  bool found;
} first_key_t;

static bool visit_first_key(femu_slice_t key, femu_slice_t val, void *user) {
  first_key_t *first = (first_key_t *)user;
  (void)val;
  if (tree_fits(0U, (uint64_t)key.len, 0U, FEMU_RTDB_TREE_KEY_CAP)) {
    memcpy(first->key, key.ptr, key.len);
    first->key_len = key.len;
    first->found = true;
  }
  return false;
}

/* The first key in the range from `lo` (included or not) to below `prefix` followed by SEG_AFTER, copied to `out`. */
static bool first_key_in(const femu_cow_btree_t *store, const uint8_t *lo, size_t lo_len, bool lo_included,
                         const uint8_t *prefix, size_t prefix_len, uint8_t *out, size_t *out_len) {
  uint8_t hi[FEMU_RTDB_TREE_KEY_CAP + 1U];
  memcpy(hi, prefix, prefix_len);
  hi[prefix_len] = SEG_AFTER;
  femu_range_bound_t start = {lo_included ? FEMU_BOUND_INCLUDED : FEMU_BOUND_EXCLUDED,
                              femu_slice_from_bytes(lo, lo_len)};
  femu_range_bound_t end = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(hi, prefix_len + 1U)};
  first_key_t first = {out, 0U, false};
  (void)femu_btree_range_scan(store, start, end, false, 0U, 1U, visit_first_key, &first);
  *out_len = first.key_len;
  return first.found;
}

/* Whether a record lies strictly below `key`. */
static bool has_descendants(const femu_cow_btree_t *store, const uint8_t *key, size_t key_len) {
  uint8_t found[FEMU_RTDB_TREE_KEY_CAP];
  size_t found_len = 0U;
  return first_key_in(store, key, key_len, false, key, key_len, found, &found_len);
}

/* What the location with the encoded path `key` holds. */
static bool info_at(const femu_cow_btree_t *store, const uint8_t *key, size_t key_len, femu_rtdb_node_info_t *out) {
  femu_slice_t rec;
  if (femu_btree_get(store, femu_slice_from_bytes(key, key_len), &rec)) {
    rec_read(rec, out);
    return true;
  }
  memset(out, 0, sizeof(*out));
  out->exists = has_descendants(store, key, key_len);
  out->has_children = out->exists;
  return out->exists;
}

/* The segment of the child of `key` that follows the child `after` (NULL: the first), copied to `seg`. */
static bool next_child_seg(const femu_cow_btree_t *store, const uint8_t *key, size_t key_len, const uint8_t *after,
                           size_t after_len, uint8_t *seg, size_t *seg_len) {
  uint8_t lo[FEMU_RTDB_TREE_KEY_CAP + 1U];
  uint8_t found[FEMU_RTDB_TREE_KEY_CAP];
  size_t lo_len = key_len;
  size_t found_len = 0U;
  memcpy(lo, key, key_len);
  if (after != NULL) {
    if (!tree_fits((uint64_t)key_len, (uint64_t)after_len, 0U, FEMU_RTDB_TREE_KEY_CAP)) {
      return false;
    }
    memcpy(lo + lo_len, after, after_len);
    lo_len += after_len;
    lo[lo_len++] = SEG_AFTER;
  }
  if (!first_key_in(store, lo, lo_len, after != NULL, key, key_len, found, &found_len)) {
    return false;
  }
  *seg_len = seg_length(found + key_len, found_len - key_len);
  memcpy(seg, found + key_len, *seg_len);
  return true;
}

/* --- Lifecycle --- */

bool femu_rtdb_tree_init(femu_rtdb_tree_t *tree, const femu_rtdb_limits_t *limits) {
  femu_btree_init(&tree->store);
  tree->limits = limits != NULL ? *limits : femu_rtdb_limits_production();
  return femu_rtdb_limits_valid(&tree->limits);
}

void femu_rtdb_tree_destroy(femu_rtdb_tree_t *tree) { femu_btree_destroy(&tree->store); }


/* --- Reads --- */

bool femu_rtdb_tree_get(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, femu_rtdb_node_info_t *out) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  if (!stored_key(&tree->limits, path, key, &key_len)) {
    memset(out, 0, sizeof(*out));
    return false;
  }
  return info_at(&tree->store, key, key_len, out);
}

bool femu_rtdb_tree_next_child(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, const uint8_t *after,
                               size_t after_len, uint8_t *key, size_t cap, size_t *key_len) {
  uint8_t prefix[FEMU_RTDB_TREE_KEY_CAP];
  uint8_t after_seg[FEMU_RTDB_MAX_PATH_BYTES + 8U];
  uint8_t seg[FEMU_RTDB_TREE_KEY_CAP];
  uint8_t name[FEMU_RTDB_TREE_KEY_CAP];
  size_t prefix_len = 0U, after_seg_len = 0U, seg_len = 0U, name_len = 0U;
  if (!stored_key(&tree->limits, path, prefix, &prefix_len)) {
    return false;
  }
  if (after != NULL) {
    if (after_len > FEMU_RTDB_MAX_PATH_BYTES || femu_rtdb_validate_key(after, after_len) != FEMU_RTDB_OK) {
      return false;
    }
    after_seg_len = femu_rtdb_tree_encode_key(after, after_len, after_seg);
  }
  if (!next_child_seg(&tree->store, prefix, prefix_len, after != NULL ? after_seg : NULL, after_seg_len, seg,
                      &seg_len) ||
      femu_rtdb_tree_decode_key(seg, seg_len, name, &name_len) == 0U || name_len > cap) {
    return false;
  }
  memcpy(key, name, name_len);
  *key_len = name_len;
  return true;
}

/* A walk over the children of the node at `key` (FEMU_RTDB_TREE_KEY_CAP bytes): `key` is extended by the segment of
 * each child in turn and restored after the last. */
typedef struct {
  const femu_cow_btree_t *store;
  uint8_t *key;
  size_t parent_len;
  size_t child_len; /* the length of `key` with the current child, 0 before the first */
} child_walk_t;

static bool child_walk_next(child_walk_t *walk) {
  uint8_t seg[FEMU_RTDB_TREE_KEY_CAP];
  size_t seg_len = 0U;
  bool first = walk->child_len == 0U;
  if (!next_child_seg(walk->store, walk->key, walk->parent_len, first ? NULL : walk->key + walk->parent_len,
                      first ? 0U : walk->child_len - walk->parent_len, seg, &seg_len) ||
      !tree_fits((uint64_t)walk->parent_len, (uint64_t)seg_len, 0U, FEMU_RTDB_TREE_KEY_CAP)) {
    return false;
  }
  memcpy(walk->key + walk->parent_len, seg, seg_len);
  walk->child_len = walk->parent_len + seg_len;
  return true;
}

size_t femu_rtdb_tree_child_count(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  size_t count = 0U;
  if (!stored_key(&tree->limits, path, key, &key_len)) {
    return 0U;
  }
  child_walk_t walk = {&tree->store, key, key_len, 0U};
  while (child_walk_next(&walk)) {
    count++;
  }
  return count;
}

static uint64_t retained_at(const femu_cow_btree_t *store, uint8_t *key, size_t key_len) {
  femu_rtdb_node_info_t info;
  if (!info_at(store, key, key_len, &info)) {
    return 0U;
  }
  uint64_t bytes = FEMU_RTDB_NODE_CHARGE_BYTES;
  if (info.priority.kind == FEMU_RTDB_PRIORITY_STRING) {
    bytes = sat_add(bytes, info.priority.text_len);
  }
  if (!info.has_children) {
    return info.leaf.kind == FEMU_RTDB_LEAF_STRING ? sat_add(bytes, info.leaf.text_len) : bytes;
  }
  child_walk_t walk = {store, key, key_len, 0U};
  while (child_walk_next(&walk)) {
    uint8_t name[FEMU_RTDB_TREE_KEY_CAP];
    size_t name_len = 0U;
    (void)femu_rtdb_tree_decode_key(key + key_len, walk.child_len - key_len, name, &name_len);
    bytes = sat_add(bytes, FEMU_RTDB_KEY_CHARGE_BYTES);
    bytes = sat_add(bytes, name_len);
    bytes = sat_add(bytes, retained_at(store, key, walk.child_len));
  }
  return bytes;
}

uint64_t femu_rtdb_tree_retained_bytes(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  return stored_key(&tree->limits, path, key, &key_len) ? retained_at(&tree->store, key, key_len) : 0U;
}

static size_t depth_at(const femu_cow_btree_t *store, uint8_t *key, size_t key_len) {
  size_t deepest = 0U;
  child_walk_t walk = {store, key, key_len, 0U};
  while (child_walk_next(&walk)) {
    size_t below = 1U + depth_at(store, key, walk.child_len);
    deepest = below > deepest ? below : deepest;
  }
  return deepest;
}

size_t femu_rtdb_tree_depth_below(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  return stored_key(&tree->limits, path, key, &key_len) ? depth_at(&tree->store, key, key_len) : 0U;
}

/* --- JSON out --- */

static femu_rtdb_json_t *json_new(femu_arena_t *arena, femu_rtdb_json_kind_t kind) {
  femu_rtdb_json_t *json = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*json));
  if (json != NULL) {
    json->kind = kind;
  }
  return json;
}

static const uint8_t *arena_copy(femu_arena_t *arena, const uint8_t *bytes, size_t len) {
  uint8_t *copy = (uint8_t *)femu_arena_alloc_aligned(arena, len > 0U ? len : 1U, 1U);
  if (copy != NULL && len > 0U) {
    memcpy(copy, bytes, len);
  }
  return copy;
}

static femu_rtdb_json_t *json_text(femu_arena_t *arena, const uint8_t *text, size_t len) {
  femu_rtdb_json_t *json = json_new(arena, FEMU_RTDB_JSON_STRING);
  if (json != NULL) {
    json->text = arena_copy(arena, text, len);
    json->text_len = len;
    if (json->text == NULL) {
      return NULL;
    }
  }
  return json;
}

static femu_rtdb_json_t *json_number(femu_arena_t *arena, femu_rtdb_number_t n) {
  femu_rtdb_json_t *json = json_new(arena, FEMU_RTDB_JSON_NUMBER);
  if (json != NULL) {
    json->number = n;
  }
  return json;
}

static femu_rtdb_json_t *json_leaf(femu_arena_t *arena, const femu_rtdb_leaf_t *leaf) {
  if (leaf->kind == FEMU_RTDB_LEAF_STRING) {
    return json_text(arena, leaf->text, leaf->text_len);
  }
  if (leaf->kind == FEMU_RTDB_LEAF_NUMBER) {
    return json_number(arena, leaf->number);
  }
  femu_rtdb_json_t *json = json_new(arena, FEMU_RTDB_JSON_BOOL);
  if (json != NULL) {
    json->boolean = leaf->boolean;
  }
  return json;
}

static femu_rtdb_json_t *json_priority(femu_arena_t *arena, const femu_rtdb_priority_t *prio) {
  if (prio->kind == FEMU_RTDB_PRIORITY_STRING) {
    return json_text(arena, prio->text, prio->text_len);
  }
  return json_number(arena, prio->number);
}

static int member_cmp(const void *x, const void *y) {
  const femu_rtdb_member_t *a = (const femu_rtdb_member_t *)x;
  const femu_rtdb_member_t *b = (const femu_rtdb_member_t *)y;
  return femu_slice_cmp(femu_slice_from_bytes(a->key, a->key_len), femu_slice_from_bytes(b->key, b->key_len));
}

/* `array_length` (node.rs:669): the length index-keyed children render as in the plain format, or 0 when they render
 * as an object: every key is a canonical index and the largest is below twice the number of children. */
static size_t array_length(const femu_rtdb_member_t *members, size_t count) {
  uint64_t largest = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint64_t index = 0U;
    if (!array_index(members[i].key, members[i].key_len, 2U * (uint64_t)count, &index)) {
      return 0U;
    }
    largest = index > largest ? index : largest;
  }
  return (size_t)largest + 1U;
}

static const femu_rtdb_json_t *render_at(const femu_cow_btree_t *store, uint8_t *key, size_t key_len,
                                         femu_rtdb_format_t format, bool shallow, femu_arena_t *arena);

/* The children of the node at `key` as members in byte order of their keys, `extra` free slots after them. */
static femu_rtdb_member_t *render_children(const femu_cow_btree_t *store, uint8_t *key, size_t key_len,
                                           femu_rtdb_format_t format, bool shallow, femu_arena_t *arena,
                                           size_t extra, size_t *out_count) {
  size_t count = 0U;
  child_walk_t counter = {store, key, key_len, 0U};
  while (child_walk_next(&counter)) {
    count++;
  }
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_calloc(arena, count + extra, sizeof(*members));
  if (members == NULL) {
    return NULL;
  }
  size_t at = 0U;
  child_walk_t walk = {store, key, key_len, 0U};
  while (at < count && child_walk_next(&walk)) {
    uint8_t name[FEMU_RTDB_TREE_KEY_CAP];
    size_t name_len = 0U;
    (void)femu_rtdb_tree_decode_key(key + key_len, walk.child_len - key_len, name, &name_len);
    members[at].key = arena_copy(arena, name, name_len);
    members[at].key_len = name_len;
    if (shallow) {
      femu_rtdb_json_t *yes = json_new(arena, FEMU_RTDB_JSON_BOOL);
      if (yes != NULL) {
        yes->boolean = true;
      }
      members[at].value = yes;
    } else {
      members[at].value = render_at(store, key, walk.child_len, format, false, arena);
    }
    if (members[at].key == NULL || members[at].value == NULL) {
      return NULL;
    }
    at++;
  }
  qsort(members, count, sizeof(*members), member_cmp);
  *out_count = count;
  return members;
}

/* `Node::to_json` (and `shallow`) of the node at `key`, which exists; NULL when the arena is exhausted. */
static const femu_rtdb_json_t *render_at(const femu_cow_btree_t *store, uint8_t *key, size_t key_len,
                                         femu_rtdb_format_t format, bool shallow, femu_arena_t *arena) {
  femu_rtdb_node_info_t info;
  (void)info_at(store, key, key_len, &info);
  bool with_priority = format == FEMU_RTDB_FORMAT_EXPORT && !shallow && info.priority.kind != FEMU_RTDB_PRIORITY_NONE;
  femu_rtdb_json_t *priority = with_priority ? json_priority(arena, &info.priority) : NULL;
  if (with_priority && priority == NULL) {
    return NULL;
  }
  if (!info.has_children) {
    femu_rtdb_json_t *leaf = json_leaf(arena, &info.leaf);
    if (!with_priority || leaf == NULL) {
      return leaf;
    }
    /* `.priority` sorts before `.value`. */
    femu_rtdb_json_t *wrapper = json_new(arena, FEMU_RTDB_JSON_OBJECT);
    femu_rtdb_member_t *pair = (femu_rtdb_member_t *)femu_arena_calloc(arena, 2U, sizeof(*pair));
    if (wrapper == NULL || pair == NULL) {
      return NULL;
    }
    pair[0].key = (const uint8_t *)FEMU_RTDB_PRIORITY_KEY;
    pair[0].key_len = sizeof(FEMU_RTDB_PRIORITY_KEY) - 1U;
    pair[0].value = priority;
    pair[1].key = (const uint8_t *)FEMU_RTDB_VALUE_KEY;
    pair[1].key_len = sizeof(FEMU_RTDB_VALUE_KEY) - 1U;
    pair[1].value = leaf;
    wrapper->members = pair;
    wrapper->count = 2U;
    return wrapper;
  }
  size_t count = 0U;
  femu_rtdb_member_t *members = render_children(store, key, key_len, format, shallow, arena, 1U, &count);
  if (members == NULL) {
    return NULL;
  }
  size_t length = format == FEMU_RTDB_FORMAT_PLAIN && !shallow ? array_length(members, count) : 0U;
  if (length > 0U) {
    femu_rtdb_json_t *array = json_new(arena, FEMU_RTDB_JSON_ARRAY);
    const femu_rtdb_json_t **items = (const femu_rtdb_json_t **)femu_arena_calloc(arena, length, sizeof(*items));
    femu_rtdb_json_t *nothing = json_new(arena, FEMU_RTDB_JSON_NULL);
    if (array == NULL || items == NULL || nothing == NULL) {
      return NULL;
    }
    for (size_t i = 0U; i < length; i++) {
      items[i] = nothing;
    }
    for (size_t i = 0U; i < count; i++) {
      uint64_t index = 0U;
      (void)array_index(members[i].key, members[i].key_len, length, &index);
      items[index] = members[i].value;
    }
    array->items = items;
    array->count = length;
    return array;
  }
  if (with_priority) {
    members[count].key = (const uint8_t *)FEMU_RTDB_PRIORITY_KEY;
    members[count].key_len = sizeof(FEMU_RTDB_PRIORITY_KEY) - 1U;
    members[count].value = priority;
    count++;
    qsort(members, count, sizeof(*members), member_cmp);
  }
  femu_rtdb_json_t *object = json_new(arena, FEMU_RTDB_JSON_OBJECT);
  if (object != NULL) {
    object->members = members;
    object->count = count;
  }
  return object;
}

static femu_rtdb_err_t render_path(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                   femu_rtdb_format_t format, bool shallow, femu_arena_t *arena,
                                   const femu_rtdb_json_t **out) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  femu_rtdb_node_info_t info;
  femu_rtdb_path_t parent;
  bool priority = !shallow && femu_rtdb_path_is_priority(path);
  if (priority) {
    (void)femu_rtdb_path_parent(path, &parent);
    path = &parent;
  }
  bool found = stored_key(&tree->limits, path, key, &key_len) && info_at(&tree->store, key, key_len, &info);
  switch (tree_render_choice(found, priority, found && info.priority.kind != FEMU_RTDB_PRIORITY_NONE)) {
    case 1: *out = json_priority(arena, &info.priority); break;
    case 2: *out = render_at(&tree->store, key, key_len, format, shallow, arena); break;
    default: *out = json_new(arena, FEMU_RTDB_JSON_NULL); break;
  }
  return *out != NULL ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
}

femu_rtdb_err_t femu_rtdb_tree_get_json(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                        femu_rtdb_format_t format, femu_arena_t *arena,
                                        const femu_rtdb_json_t **out) {
  return render_path(tree, path, format, false, arena, out);
}

femu_rtdb_err_t femu_rtdb_tree_shallow(const femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                       femu_arena_t *arena, const femu_rtdb_json_t **out) {
  return render_path(tree, path, FEMU_RTDB_FORMAT_PLAIN, true, arena, out);
}

/* --- JSON in --- */

static const femu_rtdb_json_t *find_member(const femu_rtdb_json_t *object, const uint8_t *name, size_t name_len) {
  for (size_t i = 0U; i < object->count; i++) {
    if (femu_rtdb_bytes_is(object->members[i].key, object->members[i].key_len, name, name_len)) {
      return object->members[i].value;
    }
  }
  return NULL;
}
#define find_member_lit(object, name) find_member((object), FEMU_RTDB_LIT(name))


bool femu_rtdb_json_has_server_value(const femu_rtdb_json_t *json) {
  /* The walk keeps its own stack of at most FEMU_RTDB_JSON_MAX_NESTING levels; deeper values are not read. */
  const femu_rtdb_json_t *stack[FEMU_RTDB_JSON_MAX_NESTING + 1U];
  size_t next[FEMU_RTDB_JSON_MAX_NESTING + 1U];
  size_t depth = 0U;
  stack[0] = json;
  next[0] = 0U;
  for (;;) {
    const femu_rtdb_json_t *top = stack[depth];
    bool container = top->kind == FEMU_RTDB_JSON_OBJECT || top->kind == FEMU_RTDB_JSON_ARRAY;
    if (next[depth] == 0U && is_object(top) && find_member_lit(top, FEMU_RTDB_SERVER_VALUE_KEY) != NULL) {
      return true;
    }
    if (!container || next[depth] >= top->count || depth >= FEMU_RTDB_JSON_MAX_NESTING) {
      if (depth == 0U) {
        return false;
      }
      depth--;
      continue;
    }
    size_t index = next[depth]++;
    stack[depth + 1U] = is_object(top) ? top->members[index].value : top->items[index];
    next[depth + 1U] = 0U;
    depth++;
  }
}

/* The placeholder a `.sv` member names. */
static femu_rtdb_err_t placeholder_of(const femu_rtdb_json_t *sv, femu_rtdb_sv_t *out) {
  femu_rtdb_sv_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.kind = sv->kind;
  spec.text = sv->text;
  spec.text_len = sv->text_len;
  if (is_object(sv)) {
    const femu_rtdb_json_t *increment = find_member_lit(sv, "increment");
    spec.members = sv->count;
    spec.has_increment = increment != NULL;
    if (increment != NULL) {
      spec.increment_kind = increment->kind;
      spec.increment = increment->number;
    }
  }
  return femu_rtdb_sv_parse(&spec, out);
}

/* What `resolve` (server_value.rs:26) refuses: a placeholder with a member besides `.sv` and `.priority`, or one
 * that names no server value, anywhere in `json`. A value nested deeper than the readers allow is invalid data. */
static femu_rtdb_err_t check_server_values(const femu_rtdb_json_t *json, size_t nesting) {
  if (nesting > FEMU_RTDB_JSON_MAX_NESTING) {
    return FEMU_RTDB_ERR_INVALID_DATA;
  }
  if (json->kind == FEMU_RTDB_JSON_ARRAY) {
    for (size_t i = 0U; i < json->count; i++) {
      femu_rtdb_err_t err = check_server_values(json->items[i], nesting + 1U);
      if (err != FEMU_RTDB_OK) {
        return err;
      }
    }
    return FEMU_RTDB_OK;
  }
  if (!is_object(json)) {
    return FEMU_RTDB_OK;
  }
  const femu_rtdb_json_t *sv = find_member_lit(json, FEMU_RTDB_SERVER_VALUE_KEY);
  if (sv != NULL) {
    femu_rtdb_sv_t parsed;
    for (size_t i = 0U; i < json->count; i++) {
      if (!femu_rtdb_sv_sibling_allowed(json->members[i].key, json->members[i].key_len)) {
        return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
      }
    }
    if (placeholder_of(sv, &parsed) != FEMU_RTDB_OK) {
      return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
    }
    const femu_rtdb_json_t *priority = find_member_lit(json, FEMU_RTDB_PRIORITY_KEY);
    return priority != NULL ? check_server_values(priority, nesting + 1U) : FEMU_RTDB_OK;
  }
  for (size_t i = 0U; i < json->count; i++) {
    femu_rtdb_err_t err = check_server_values(json->members[i].value, nesting + 1U);
    if (err != FEMU_RTDB_OK) {
      return err;
    }
  }
  return FEMU_RTDB_OK;
}

static bool fits_path_limit(const femu_rtdb_json_t *json, size_t depth, size_t bytes,
                            const femu_rtdb_limits_t *limits) {
  if (femu_rtdb_check_path_bytes(bytes, limits) != FEMU_RTDB_OK) {
    return false;
  }
  if (json->kind == FEMU_RTDB_JSON_ARRAY) {
    for (size_t i = 0U; i < json->count; i++) {
      size_t digits = tree_index_digits((uint64_t)i); /* the decimal digits of the index */
      if (!fits_path_limit(json->items[i], depth + 1U, bytes + (depth > 0U ? 1U : 0U) + digits, limits)) {
        return false;
      }
    }
    return true;
  }
  if (!is_object(json) || find_member_lit(json, FEMU_RTDB_SERVER_VALUE_KEY) != NULL) {
    return true;
  }
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_member_t *member = &json->members[i];
    if (bytes_equal(member->key, member->key_len, FEMU_RTDB_PRIORITY_KEY) ||
        bytes_equal(member->key, member->key_len, FEMU_RTDB_VALUE_KEY)) {
      continue;
    }
    if (!fits_path_limit(member->value, depth + 1U, bytes + (depth > 0U ? 1U : 0U) + member->key_len, limits)) {
      return false;
    }
  }
  return true;
}

bool femu_rtdb_json_within_path_limit(const femu_rtdb_json_t *json, size_t depth, size_t bytes,
                                      const femu_rtdb_limits_t *limits) {
  return json->kind == FEMU_RTDB_JSON_NULL || fits_path_limit(json, depth, bytes, limits);
}

static void merge_members(femu_rtdb_member_t *dst, const femu_rtdb_member_t *a, size_t a_count,
                          const femu_rtdb_member_t *b, size_t b_count) {
  size_t i = 0U, j = 0U, at = 0U;
  while (i < a_count || j < b_count) {
    /* On a tie the left run goes first: the sort is stable. */
    /* (member_cmp runs only when both runs have items, as before.) */
    bool both = i < a_count && j < b_count;
    if (tree_merge_take_left((uint64_t)i, (uint64_t)a_count, (uint64_t)j, (uint64_t)b_count,
                             both ? (int32_t)(member_cmp(&a[i], &b[j]) > 0) : 0)) {
      dst[at++] = a[i++];
    } else {
      dst[at++] = b[j++];
    }
  }
}

size_t femu_rtdb_json_sort_members(femu_rtdb_member_t *members, size_t count) {
  femu_rtdb_member_t *spare = count > 1U ? (femu_rtdb_member_t *)malloc(count * sizeof(*members)) : NULL;
  if (spare != NULL) {
    for (size_t width = 1U; width < count; width *= 2U) {
      for (size_t lo = 0U; lo < count; lo += 2U * width) {
        uint64_t mid = 0U, hi = 0U;
        tree_merge_span((uint64_t)lo, (uint64_t)width, (uint64_t)count, &mid, &hi);
        merge_members(spare + lo, members + lo, (size_t)mid - lo, members + mid, (size_t)(hi - mid));
      }
      memcpy(members, spare, count * sizeof(*members));
    }
    free(spare);
  } else {
    /* Without spare memory: a stable insertion sort. */
    for (size_t i = 1U; i < count; i++) {
      femu_rtdb_member_t moved = members[i];
      size_t at = i;
      while (at > 0U && member_cmp(&members[at - 1U], &moved) > 0) {
        members[at] = members[at - 1U];
        at--;
      }
      members[at] = moved;
    }
  }
  /* The last of each run of equal keys stands. */
  size_t kept = 0U;
  for (size_t i = 0U; i < count; i++) {
    if (i + 1U < count && member_cmp(&members[i], &members[i + 1U]) == 0) {
      continue;
    }
    members[kept++] = members[i];
  }
  return kept;
}

/* --- Building the records of a written value --- */

typedef struct {
  const femu_rtdb_limits_t *limits;
  const femu_cow_btree_t *base; /* the tree server values resolve against; NULL: a `.sv` member is refused */
  int64_t now_millis;
  femu_cow_btree_t *out; /* receives the records, keyed relative to the written location */
  uint8_t rel[FEMU_RTDB_TREE_KEY_CAP];
  size_t rel_len;
  uint8_t abs[FEMU_RTDB_TREE_KEY_CAP]; /* the same location in `base` */
  size_t abs_len;
} build_t;

static const femu_rtdb_priority_t k_no_priority = {FEMU_RTDB_PRIORITY_NONE, {false, 0, 0.0}, NULL, 0U};

/* The number a placeholder stands for at the current location: against the stored number, or against the stored
 * priority when `of_priority`. */
static femu_rtdb_number_t resolve_here(const build_t *b, const femu_rtdb_json_t *sv, bool of_priority) {
  femu_rtdb_sv_t parsed;
  femu_rtdb_node_info_t info;
  const femu_rtdb_number_t *existing = NULL;
  femu_slice_t rec;
  (void)placeholder_of(sv, &parsed);
  bool found = femu_btree_get(b->base, femu_slice_from_bytes(b->abs, b->abs_len), &rec);
  if (found) rec_read(rec, &info);
  switch (tree_existing_number(found, of_priority, found && info.priority.kind == FEMU_RTDB_PRIORITY_NUMBER,
                               found && info.has_children, found && info.leaf.kind == FEMU_RTDB_LEAF_NUMBER)) {
    case 1: existing = &info.priority.number; break;
    case 2: existing = &info.leaf.number; break;
    default: break;
  }
  return femu_rtdb_sv_resolve(&parsed, existing, b->now_millis);
}

/* A value read as a priority once its server values are resolved (`Priority::from_json`): `null` is none, numbers
 * and strings are priorities. `resolving`: a lone placeholder stands for its number. */
static femu_rtdb_err_t priority_of(const build_t *b, const femu_rtdb_json_t *json, bool resolving,
                                   femu_rtdb_priority_t *out) {
  *out = k_no_priority;
  if (json == NULL || json->kind == FEMU_RTDB_JSON_NULL) {
    return FEMU_RTDB_OK;
  }
  if (json->kind == FEMU_RTDB_JSON_NUMBER) {
    out->kind = FEMU_RTDB_PRIORITY_NUMBER;
    out->number = json->number;
    return FEMU_RTDB_OK;
  }
  if (json->kind == FEMU_RTDB_JSON_STRING) {
    out->kind = FEMU_RTDB_PRIORITY_STRING;
    out->text = json->text;
    out->text_len = json->text_len;
    return FEMU_RTDB_OK;
  }
  if (resolving && is_object(json) && json->count == 1U) {
    const femu_rtdb_json_t *sv = find_member_lit(json, FEMU_RTDB_SERVER_VALUE_KEY);
    if (sv != NULL) {
      out->kind = FEMU_RTDB_PRIORITY_NUMBER;
      out->number = resolve_here(b, sv, true);
      return FEMU_RTDB_OK;
    }
  }
  return FEMU_RTDB_ERR_INVALID_PRIORITY;
}

/* The priority a `.priority` member gives: its numbers are stored as doubles (node.rs:266-272). */
static femu_rtdb_err_t member_priority(const build_t *b, const femu_rtdb_json_t *json, femu_rtdb_priority_t *out) {
  femu_rtdb_err_t err = priority_of(b, json, b->base != NULL, out);
  if (err == FEMU_RTDB_OK && out->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    out->number = femu_rtdb_number_as_priority(out->number);
  }
  return err;
}

static femu_rtdb_err_t emit(build_t *b, const femu_rtdb_leaf_t *leaf, const femu_rtdb_priority_t *prio) {
  return put_node(b->out, b->rel, b->rel_len, leaf, prio);
}

static femu_rtdb_err_t emit_number(build_t *b, femu_rtdb_number_t n, const femu_rtdb_priority_t *prio) {
  femu_rtdb_leaf_t leaf;
  memset(&leaf, 0, sizeof(leaf));
  leaf.kind = FEMU_RTDB_LEAF_NUMBER;
  leaf.number = n;
  return emit(b, &leaf, prio);
}

/* Stores the leaf `json` (a boolean, number or string) with `prio` at the current location. */
static femu_rtdb_err_t emit_leaf(build_t *b, const femu_rtdb_json_t *json, const femu_rtdb_priority_t *prio) {
  femu_rtdb_leaf_t leaf;
  memset(&leaf, 0, sizeof(leaf));
  if (json->kind == FEMU_RTDB_JSON_BOOL) {
    leaf.kind = FEMU_RTDB_LEAF_BOOL;
    leaf.boolean = json->boolean;
  } else if (json->kind == FEMU_RTDB_JSON_NUMBER) {
    leaf.kind = FEMU_RTDB_LEAF_NUMBER;
    leaf.number = json->number;
  } else {
    if (femu_rtdb_check_string_bytes(json->text_len, b->limits) != FEMU_RTDB_OK) {
      return FEMU_RTDB_ERR_STRING_TOO_LONG;
    }
    leaf.kind = FEMU_RTDB_LEAF_STRING;
    leaf.text = json->text;
    leaf.text_len = json->text_len;
  }
  return emit(b, &leaf, prio);
}

static femu_rtdb_err_t build(build_t *b, const femu_rtdb_json_t *json, size_t depth, size_t bytes, bool *present);

/* `from_entries` (node.rs:292): the child `key` of the current location. */
static femu_rtdb_err_t build_child(build_t *b, const uint8_t *key, size_t key_len, const femu_rtdb_json_t *value,
                                   size_t depth, size_t bytes, size_t *children) {
  if (femu_rtdb_validate_key(key, key_len) != FEMU_RTDB_OK) {
    return FEMU_RTDB_ERR_INVALID_KEY;
  }
  size_t child_bytes = bytes + (depth > 0U ? 1U : 0U) + key_len;
  if (femu_rtdb_check_path_bytes(child_bytes, b->limits) != FEMU_RTDB_OK) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  size_t rel_len = b->rel_len;
  size_t abs_len = b->abs_len;
  bool present = false;
  if (!key_push(b->rel, &b->rel_len, key, key_len) || (b->base != NULL && !key_push(b->abs, &b->abs_len, key, key_len))) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  femu_rtdb_err_t err = build(b, value, depth + 1U, child_bytes, &present);
  b->rel_len = rel_len;
  b->abs_len = abs_len;
  *children += present ? 1U : 0U;
  return err;
}

/* A node with children: its record exists only for its priority; without children a priority is refused. */
static femu_rtdb_err_t finish_children(build_t *b, size_t children, const femu_rtdb_priority_t *prio, bool *present) {
  *present = children > 0U;
  switch (tree_children_priority(children > 0U, prio->kind != FEMU_RTDB_PRIORITY_NONE)) {
    case 1: return emit(b, NULL, prio);
    case 2: return FEMU_RTDB_ERR_INVALID_DATA;
    default: return FEMU_RTDB_OK;
  }
}

/* `from_object` (node.rs:255) with the server values of `resolve` read in place. */
static femu_rtdb_err_t build_object(build_t *b, const femu_rtdb_json_t *json, size_t depth, size_t bytes,
                                    bool *present) {
  const femu_rtdb_json_t *sv = find_member_lit(json, FEMU_RTDB_SERVER_VALUE_KEY);
  const femu_rtdb_json_t *priority_json = find_member_lit(json, FEMU_RTDB_PRIORITY_KEY);
  const femu_rtdb_json_t *value = find_member_lit(json, FEMU_RTDB_VALUE_KEY);
  femu_rtdb_priority_t prio;
  if (sv != NULL && b->base == NULL) {
    return FEMU_RTDB_ERR_INVALID_SERVER_VALUE;
  }
  femu_rtdb_err_t err = member_priority(b, priority_json, &prio);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  if (sv != NULL) {
    /* A placeholder stands for its number, with the priority beside it. */
    *present = true;
    return emit_number(b, resolve_here(b, sv, false), &prio);
  }
  if (value != NULL) {
    /* `.value` holds a leaf, with only `.priority` beside it. A placeholder there is a leaf unless it carries a
       priority of its own, which makes it an object once resolved. */
    const femu_rtdb_json_t *value_sv = is_object(value) && b->base != NULL
                                         ? find_member_lit(value, FEMU_RTDB_SERVER_VALUE_KEY) : NULL;
    bool lone_placeholder = value_sv != NULL && value->count == 1U;
    if (json->count != (priority_json != NULL ? 2U : 1U) ||
        ((is_object(value) || value->kind == FEMU_RTDB_JSON_ARRAY) && !lone_placeholder)) {
      return FEMU_RTDB_ERR_INVALID_DATA;
    }
    if (value->kind == FEMU_RTDB_JSON_NULL) {
      *present = false;
      return prio.kind == FEMU_RTDB_PRIORITY_NONE ? FEMU_RTDB_OK : FEMU_RTDB_ERR_INVALID_DATA;
    }
    *present = true;
    return lone_placeholder ? emit_number(b, resolve_here(b, value_sv, false), &prio) : emit_leaf(b, value, &prio);
  }
  size_t children = 0U;
  for (size_t i = 0U; i < json->count; i++) {
    const femu_rtdb_member_t *member = &json->members[i];
    if (bytes_equal(member->key, member->key_len, FEMU_RTDB_PRIORITY_KEY)) {
      continue;
    }
    err = build_child(b, member->key, member->key_len, member->value, depth, bytes, &children);
    if (err != FEMU_RTDB_OK) {
      return err;
    }
  }
  return finish_children(b, children, &prio, present);
}

/* `Node::build` (node.rs:221) at a location `depth` keys below the root whose path is `bytes` long. */
static femu_rtdb_err_t build(build_t *b, const femu_rtdb_json_t *json, size_t depth, size_t bytes, bool *present) {
  /* A null is held to the depth limit too. */
  if (femu_rtdb_check_depth(depth, b->limits) != FEMU_RTDB_OK) {
    return FEMU_RTDB_ERR_PATH_TOO_DEEP;
  }
  *present = false;
  if (json->kind == FEMU_RTDB_JSON_NULL) {
    return FEMU_RTDB_OK;
  }
  if (is_object(json)) {
    return build_object(b, json, depth, bytes, present);
  }
  if (json->kind == FEMU_RTDB_JSON_ARRAY) {
    size_t children = 0U;
    for (size_t i = 0U; i < json->count; i++) {
      uint8_t digits[20];
      size_t n = tree_index_key((uint64_t)i, digits);
      femu_rtdb_err_t err = build_child(b, digits, n, json->items[i], depth, bytes, &children);
      if (err != FEMU_RTDB_OK) {
        return err;
      }
    }
    return finish_children(b, children, &k_no_priority, present);
  }
  *present = true;
  return emit_leaf(b, json, &k_no_priority);
}

/* `Node::from_json_owned` into `out`, a fresh store: the records of the node `json` describes for a location of
 * `depth` keys and `bytes` bytes, keyed from the root. `base` and `abs`: where server values resolve (NULL: refused). */
static femu_rtdb_err_t build_node(const femu_rtdb_limits_t *limits, const femu_rtdb_json_t *json, size_t depth,
                                  size_t bytes, const femu_cow_btree_t *base, const uint8_t *abs, size_t abs_len,
                                  int64_t now_millis, femu_cow_btree_t *out) {
  /* A null writes nothing, so only a value is held to the path limit at its own location. */
  if (json->kind != FEMU_RTDB_JSON_NULL && femu_rtdb_check_path_bytes(bytes, limits) != FEMU_RTDB_OK) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  build_t *b = (build_t *)step_alloc(sizeof(*b));
  if (b == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  b->limits = limits;
  b->base = base;
  b->now_millis = now_millis;
  b->out = out;
  b->rel[0] = KEY_ROOT;
  b->rel_len = 1U;
  b->abs_len = abs_len;
  if (abs_len > 0U) {
    memcpy(b->abs, abs, abs_len);
  }
  bool present = false;
  femu_rtdb_err_t err = build(b, json, depth, bytes, &present);
  free(b);
  return err;
}

femu_rtdb_err_t femu_rtdb_node_from_json(const femu_rtdb_json_t *json, const femu_rtdb_path_t *at,
                                         const femu_rtdb_limits_t *limits, femu_rtdb_tree_t *out) {
  femu_cow_btree_t staging;
  femu_btree_init(&staging);
  femu_rtdb_err_t err = build_node(limits, json, femu_rtdb_path_depth(at), femu_rtdb_path_byte_len(at), NULL, NULL,
                                   0U, 0, &staging);
  if (err != FEMU_RTDB_OK) {
    femu_btree_destroy(&staging);
    return err;
  }
  femu_btree_adopt_fork(&out->store, &staging);
  return FEMU_RTDB_OK;
}

/* --- Applying a checked write to a store --- */

typedef struct {
  const femu_cow_btree_t *other;
  size_t prefix_len; /* the bytes of each visited key that the root byte replaces in `other` */
  size_t visited;
  bool differs;
} subtree_cmp_t;

static bool visit_subtree_cmp(femu_slice_t key, femu_slice_t val, void *user) {
  subtree_cmp_t *cmp = (subtree_cmp_t *)user;
  uint8_t rel[FEMU_RTDB_TREE_KEY_CAP];
  femu_slice_t other;
  rel[0] = KEY_ROOT;
  memcpy(rel + 1U, key.ptr + cmp->prefix_len, key.len - cmp->prefix_len);
  cmp->visited++;
  if (!femu_btree_get(cmp->other, femu_slice_from_bytes(rel, 1U + key.len - cmp->prefix_len), &other) ||
      !rec_equal(val, other)) {
    cmp->differs = true;
  }
  return !cmp->differs;
}

static void prefix_range(const uint8_t *key, size_t key_len, uint8_t *hi, femu_range_bound_t *start,
                         femu_range_bound_t *end) {
  memcpy(hi, key, key_len);
  hi[key_len] = SEG_AFTER;
  start->kind = FEMU_BOUND_INCLUDED;
  start->key = femu_slice_from_bytes(key, key_len);
  end->kind = FEMU_BOUND_EXCLUDED;
  end->key = femu_slice_from_bytes(hi, key_len + 1U);
}

/* Whether the node at `key` of `store` equals the node at the root of `node` (the reference's `Node` equality:
 * numbers by value), absent nodes being equal. */
static bool subtree_equals(const femu_cow_btree_t *store, const uint8_t *key, size_t key_len,
                           const femu_cow_btree_t *node) {
  uint8_t hi[FEMU_RTDB_TREE_KEY_CAP + 1U];
  femu_range_bound_t start, end;
  subtree_cmp_t cmp = {node, key_len, 0U, false};
  prefix_range(key, key_len, hi, &start, &end);
  (void)femu_btree_range_scan(store, start, end, false, 0U, 0U, visit_subtree_cmp, &cmp);
  return !cmp.differs && cmp.visited == node->entry_count;
}

/* Removes the node at `key` and everything below it; `*removed` counts the records. */
static femu_rtdb_err_t remove_subtree(femu_cow_btree_t *store, const uint8_t *key, size_t key_len, size_t *removed) {
  uint8_t found[FEMU_RTDB_TREE_KEY_CAP];
  size_t found_len = 0U;
  while (first_key_in(store, key, key_len, true, key, key_len, found, &found_len)) {
    if (st_remove(store, found, found_len) != FEMU_RTDB_OK) {
      return FEMU_RTDB_ERR_OOM;
    }
    *removed += 1U;
  }
  return FEMU_RTDB_OK;
}

typedef struct {
  femu_cow_btree_t *store;
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t prefix_len;
  femu_rtdb_err_t err;
} graft_t;

static bool visit_graft(femu_slice_t key, femu_slice_t val, void *user) {
  graft_t *graft = (graft_t *)user;
  size_t tail = key.len - 1U;
  if (!tree_fits((uint64_t)graft->prefix_len, (uint64_t)tail, 0U, FEMU_RTDB_TREE_KEY_CAP)) {
    graft->err = FEMU_RTDB_ERR_PATH_TOO_LONG;
    return false;
  }
  memcpy(graft->key + graft->prefix_len, key.ptr + 1U, tail);
  graft->err = st_upsert(graft->store, graft->key, graft->prefix_len + tail, val.ptr, val.len);
  return graft->err == FEMU_RTDB_OK;
}

#define MAX_ANCESTORS (FEMU_RTDB_MAX_PATH_BYTES / 2U + 2U)

/* `replace` (tree.rs:232): the location `key` of `store` holds the node at the root of `node` (nothing when `node`
 * is empty), pruned of empty parents. */
static femu_rtdb_err_t apply_value(femu_cow_btree_t *store, const uint8_t *key, size_t key_len,
                                   const femu_cow_btree_t *node) {
  uint32_t lengths[MAX_ANCESTORS]; /* (uint32_t: PAL's portable model has no size_t arrays) */
  size_t ancestors = ancestor_lengths(key, key_len, lengths, MAX_ANCESTORS);
  bool deleting = node->entry_count == 0U;
  femu_rtdb_err_t err = FEMU_RTDB_OK;
  for (size_t i = 0U; i < ancestors; i++) {
    femu_slice_t rec;
    femu_rtdb_node_info_t info;
    if (!femu_btree_get(store, femu_slice_from_bytes(key, lengths[i]), &rec)) {
      continue;
    }
    rec_read(rec, &info);
    if (info.has_children) {
      continue;
    }
    /* Nothing lives below a leaf, so a delete there changes nothing; a value replaces the leaf with children but
       keeps the location's priority. */
    if (deleting) {
      return FEMU_RTDB_OK;
    }
    err = info.priority.kind == FEMU_RTDB_PRIORITY_NONE ? st_remove(store, key, lengths[i])
                                                        : put_node(store, key, lengths[i], NULL, &info.priority);
    if (err != FEMU_RTDB_OK) {
      return err;
    }
    break;
  }
  size_t removed = 0U;
  err = remove_subtree(store, key, key_len, &removed);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  if (!deleting) {
    graft_t *graft = (graft_t *)step_alloc(sizeof(*graft));
    if (graft == NULL) {
      return FEMU_RTDB_ERR_OOM;
    }
    graft->store = store;
    graft->prefix_len = key_len;
    graft->err = FEMU_RTDB_OK;
    memcpy(graft->key, key, key_len);
    femu_range_bound_t all = {FEMU_BOUND_UNBOUNDED, {NULL, 0U}};
    (void)femu_btree_range_scan(node, all, all, false, 0U, 0U, visit_graft, graft);
    err = graft->err;
    free(graft);
    return err;
  }
  /* A parent left without children disappears, and its priority with it. */
  for (size_t i = ancestors; removed > 0U && i > 0U; i--) {
    if (has_descendants(store, key, lengths[i - 1U])) {
      break;
    }
    err = st_remove(store, key, lengths[i - 1U]);
    if (err != FEMU_RTDB_OK) {
      return err;
    }
  }
  return FEMU_RTDB_OK;
}

/* `Write::Priority` (tree.rs:190): the node at `key`, if it exists, carries `prio`. */
static femu_rtdb_err_t apply_priority(femu_cow_btree_t *store, const uint8_t *key, size_t key_len,
                                      const femu_rtdb_priority_t *prio) {
  femu_rtdb_node_info_t info;
  bool exists = info_at(store, key, key_len, &info);
  switch (tree_priority_action(exists, exists && info.has_children, prio->kind != FEMU_RTDB_PRIORITY_NONE,
                               exists && info.priority.kind != FEMU_RTDB_PRIORITY_NONE)) {
    case 1: return put_node(store, key, key_len, &info.leaf, prio);
    case 2: return put_node(store, key, key_len, NULL, prio);
    case 3: return st_remove(store, key, key_len);
    default: return FEMU_RTDB_OK;
  }
}

/* --- Writes --- */

/* A priority write checked against the tree before the update, applied after the values. */
typedef struct {
  bool active;
  femu_rtdb_priority_t priority;
} pending_priority_t;

/* What a path names for a write: the errors every write checks first (tree.rs:141-161). */
static femu_rtdb_err_t check_write_path(const femu_rtdb_path_t *path, bool *is_priority) {
  size_t depth = femu_rtdb_path_depth(path);
  *is_priority = femu_rtdb_path_is_priority(path);
  if (femu_rtdb_path_is_info(path)) {
    return FEMU_RTDB_ERR_READ_ONLY_PATH;
  }
  for (size_t i = 0U; i + 1U < depth; i++) {
    const uint8_t *key = NULL;
    size_t key_len = 0U;
    (void)femu_rtdb_path_key(path, i, &key, &key_len);
    if (bytes_equal(key, key_len, FEMU_RTDB_PRIORITY_KEY)) {
      return FEMU_RTDB_ERR_INVALID_PATH;
    }
  }
  for (size_t i = 0U; i < depth - (*is_priority ? 1U : 0U); i++) {
    const uint8_t *key = NULL;
    size_t key_len = 0U;
    (void)femu_rtdb_path_key(path, i, &key, &key_len);
    if (femu_rtdb_validate_key(key, key_len) != FEMU_RTDB_OK) {
      return FEMU_RTDB_ERR_INVALID_KEY;
    }
  }
  return FEMU_RTDB_OK;
}

/* A write to a path longer than the path limit, where nothing is stored: a value is refused, a null is held to the
 * depth limit and changes nothing (node.rs:174-179,224). */
static femu_rtdb_err_t write_beyond_limit(const femu_rtdb_limits_t *limits, const femu_rtdb_json_t *value,
                                          size_t depth) {
  femu_rtdb_err_t err = check_server_values(value, 0U);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  if (value->kind != FEMU_RTDB_JSON_NULL) {
    return FEMU_RTDB_ERR_PATH_TOO_LONG;
  }
  return femu_rtdb_check_depth(depth, limits);
}

/* `prepare` for a `.priority` path (tree.rs:162-176). */
static femu_rtdb_err_t prepare_priority(const femu_rtdb_tree_t *tree, const uint8_t *parent, size_t parent_len,
                                        bool parent_stored, const femu_rtdb_json_t *value,
                                        femu_rtdb_sv_context_t context, pending_priority_t *pending) {
  femu_rtdb_node_info_t info;
  build_t *b = NULL;
  if (!parent_stored || !info_at(&tree->store, parent, parent_len, &info)) {
    return FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE;
  }
  femu_rtdb_err_t err = check_server_values(value, 0U);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  b = (build_t *)step_alloc(sizeof(*b));
  if (b == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  b->base = &tree->store;
  b->now_millis = context.now_millis;
  b->abs_len = parent_len;
  memcpy(b->abs, parent, parent_len);
  /* A priority written to its own path keeps its type. */
  err = priority_of(b, value, true, &pending->priority);
  free(b);
  pending->active = err == FEMU_RTDB_OK && !priority_equal(&pending->priority, &info.priority);
  return err;
}

/* `prepare` and, for a value, `apply` on `fork` (tree.rs:140-197). A priority write is left in `pending`. */
static femu_rtdb_err_t write_entry(const femu_rtdb_tree_t *tree, femu_cow_btree_t *fork, const femu_rtdb_path_t *path,
                                   const femu_rtdb_json_t *value, femu_rtdb_sv_context_t context,
                                   femu_rtdb_tree_t *written, pending_priority_t *pending) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  bool is_priority = false;
  size_t depth = femu_rtdb_path_depth(path);
  pending->active = false;
  femu_rtdb_err_t err = check_write_path(path, &is_priority);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  if (is_priority) {
    femu_rtdb_path_t parent;
    (void)femu_rtdb_path_parent(path, &parent);
    bool stored = stored_key(&tree->limits, &parent, key, &key_len);
    return prepare_priority(tree, key, key_len, stored, value, context, pending);
  }
  if (!stored_key(&tree->limits, path, key, &key_len)) {
    return write_beyond_limit(&tree->limits, value, depth);
  }
  err = check_server_values(value, 0U);
  if (err != FEMU_RTDB_OK) {
    return err;
  }
  femu_cow_btree_t node;
  femu_btree_init(&node);
  err = build_node(&tree->limits, value, depth, femu_rtdb_path_byte_len(path), &tree->store, key, key_len,
                   context.now_millis, &node);
  /* A write of what is already stored keeps the stored form. */
  if (err == FEMU_RTDB_OK && !subtree_equals(&tree->store, key, key_len, &node)) {
    err = apply_value(fork, key, key_len, &node);
  }
  if (err == FEMU_RTDB_OK && written != NULL) {
    femu_btree_adopt_fork(&written->store, &node);
  } else {
    femu_btree_destroy(&node);
  }
  return err;
}

/* The priority write `pending` of the entry at `path`, applied to `fork`. */
static femu_rtdb_err_t write_pending(const femu_rtdb_tree_t *tree, femu_cow_btree_t *fork,
                                     const femu_rtdb_path_t *path, const pending_priority_t *pending) {
  uint8_t key[FEMU_RTDB_TREE_KEY_CAP];
  size_t key_len = 0U;
  femu_rtdb_path_t parent;
  if (!pending->active || !femu_rtdb_path_parent(path, &parent) ||
      !stored_key(&tree->limits, &parent, key, &key_len)) {
    return FEMU_RTDB_OK;
  }
  return apply_priority(fork, key, key_len, &pending->priority);
}

/* Publishes `fork` as the tree when `err` is OK and drops it otherwise. */
static femu_rtdb_err_t finish_write(femu_rtdb_tree_t *tree, femu_cow_btree_t *fork, femu_rtdb_err_t err) {
  if (err == FEMU_RTDB_OK) {
    femu_btree_adopt_fork(&tree->store, fork);
  } else {
    femu_btree_destroy(fork);
  }
  return err;
}

femu_rtdb_err_t femu_rtdb_tree_set(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path,
                                   const femu_rtdb_json_t *value, femu_rtdb_sv_context_t context,
                                   femu_rtdb_tree_t *written) {
  femu_cow_btree_t fork;
  pending_priority_t pending;
  femu_btree_fork_view(&tree->store, &fork);
  femu_rtdb_err_t err = write_entry(tree, &fork, path, value, context, written, &pending);
  if (err == FEMU_RTDB_OK) {
    err = write_pending(tree, &fork, path, &pending);
  }
  return finish_write(tree, &fork, err);
}

femu_rtdb_err_t femu_rtdb_tree_set_child(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *path, const uint8_t *key,
                                         size_t key_len, const femu_rtdb_json_t *value,
                                         femu_rtdb_sv_context_t context, femu_rtdb_tree_t *written) {
  femu_rtdb_path_t *child = (femu_rtdb_path_t *)step_alloc(sizeof(*child));
  if (child == NULL) {
    return FEMU_RTDB_ERR_OOM;
  }
  femu_rtdb_err_t err = FEMU_RTDB_ERR_INVALID_KEY;
  bool is_priority = false;
  if (femu_rtdb_path_child(path, key, key_len, child) == FEMU_RTDB_OK) {
    err = femu_rtdb_tree_set(tree, child, value, context, written);
  } else if (key_len > 0U && memchr(key, '/', key_len) == NULL) {
    /* The child path does not fit the buffer, so it is longer than any path limit. The keys of `path` are checked
       as those of a parent: none of them is the last key. */
    err = femu_rtdb_path_child(path, (const uint8_t *)"k", 1U, child) == FEMU_RTDB_OK
            ? check_write_path(child, &is_priority) : FEMU_RTDB_ERR_PATH_TOO_LONG;
    if (err == FEMU_RTDB_OK && bytes_equal(key, key_len, FEMU_RTDB_PRIORITY_KEY)) {
      err = FEMU_RTDB_ERR_PRIORITY_ON_ABSENT_NODE;
    } else if (err == FEMU_RTDB_OK || err == FEMU_RTDB_ERR_PATH_TOO_LONG) {
      err = write_beyond_limit(&tree->limits, value, femu_rtdb_path_depth(path) + 1U);
    }
  }
  free(child);
  return err;
}

femu_rtdb_err_t femu_rtdb_tree_update_parsed(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *const *paths,
                                             const femu_rtdb_json_t *const *values, size_t count,
                                             femu_rtdb_sv_context_t context) {
  if (count == 0U) {
    return FEMU_RTDB_OK;
  }
  const femu_rtdb_path_t **sorted = (const femu_rtdb_path_t **)step_alloc_array(count, sizeof(*sorted));
  pending_priority_t *pending = (pending_priority_t *)step_alloc_array(count, sizeof(*pending));
  femu_rtdb_err_t err = sorted != NULL && pending != NULL ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
  if (err == FEMU_RTDB_OK) {
    memcpy((void *)sorted, (const void *)paths, count * sizeof(*sorted));
    err = femu_rtdb_paths_check_disjoint(sorted, count);
  }
  if (err == FEMU_RTDB_OK) {
    femu_cow_btree_t fork;
    femu_btree_fork_view(&tree->store, &fork);
    for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
      err = write_entry(tree, &fork, paths[i], values[i], context, NULL, &pending[i]);
    }
    /* Priorities go last, after the values at their level; a node the update empties keeps no priority. */
    for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
      err = write_pending(tree, &fork, paths[i], &pending[i]);
    }
    err = finish_write(tree, &fork, err);
  }
  free((void *)sorted);
  free(pending);
  return err;
}

femu_rtdb_err_t femu_rtdb_tree_update(femu_rtdb_tree_t *tree, const femu_rtdb_path_t *base,
                                      const femu_rtdb_update_entry_t *entries, size_t count,
                                      femu_rtdb_sv_context_t context) {
  if (count == 0U) {
    return FEMU_RTDB_OK;
  }
  femu_rtdb_path_t *paths = (femu_rtdb_path_t *)step_alloc_array(count, sizeof(*paths));
  const femu_rtdb_path_t **joined = (const femu_rtdb_path_t **)step_alloc_array(count, sizeof(*joined));
  const femu_rtdb_json_t **values = (const femu_rtdb_json_t **)step_alloc_array(count, sizeof(*values));
  femu_rtdb_err_t err = paths != NULL && joined != NULL && values != NULL ? FEMU_RTDB_OK : FEMU_RTDB_ERR_OOM;
  for (size_t i = 0U; i < count && err == FEMU_RTDB_OK; i++) {
    err = femu_rtdb_path_join_parse(base, entries[i].path, entries[i].path_len, &tree->limits, &paths[i]);
    joined[i] = &paths[i];
    values[i] = entries[i].value;
  }
  if (err == FEMU_RTDB_OK) {
    err = femu_rtdb_tree_update_parsed(tree, joined, values, count, context);
  }
  free(paths);
  free((void *)joined);
  free((void *)values);
  return err;
}

femu_rtdb_err_t femu_rtdb_tree_replace_root(femu_rtdb_tree_t *tree, const femu_rtdb_tree_t *root) {
  static const uint8_t k_root[1] = {KEY_ROOT};
  if (!subtree_equals(&tree->store, k_root, 1U, &root->store)) {
    femu_cow_btree_t fork;
    femu_btree_fork_view(&root->store, &fork);
    femu_btree_adopt_fork(&tree->store, &fork);
  }
  return FEMU_RTDB_OK;
}

/* --- Snapshots --- */

void femu_rtdb_tree_save_scope(const femu_rtdb_tree_t *tree, femu_rtdb_tree_t *saved) {
  femu_btree_fork_view(&tree->store, &saved->store);
  saved->limits = tree->limits;
}

void femu_rtdb_tree_restore_scope(femu_rtdb_tree_t *tree, femu_rtdb_tree_t *saved) {
  femu_btree_adopt_fork(&tree->store, &saved->store);
}

femu_store_err_t femu_rtdb_tree_checkpoint(femu_rtdb_tree_t *tree, femu_slice_t name) {
  return femu_btree_checkpoint(&tree->store, name);
}

femu_store_err_t femu_rtdb_tree_restore(femu_rtdb_tree_t *tree, femu_slice_t name) {
  return femu_btree_restore(&tree->store, name);
}

femu_store_err_t femu_rtdb_tree_delete_checkpoint(femu_rtdb_tree_t *tree, femu_slice_t name) {
  return femu_btree_delete_checkpoint(&tree->store, name);
}

femu_store_err_t femu_rtdb_tree_rebaseline(femu_rtdb_tree_t *tree) { return femu_btree_rebaseline(&tree->store); }

femu_store_err_t femu_rtdb_tree_reset_state(femu_rtdb_tree_t *tree) { return femu_btree_reset_state(&tree->store); }

#endif /* !C2PULSE */
