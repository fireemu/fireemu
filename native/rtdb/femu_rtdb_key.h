#ifndef FEMU_RTDB_KEY_H
#define FEMU_RTDB_KEY_H

/* Keys of the Realtime Database: validation and the key order (fireemu-core-database/src/key.rs).
 *
 * A key is a non-empty UTF-8 string without `.`, `$`, `#`, `[`, `]`, `/` and the ASCII control characters U+0000 to
 * U+001F and U+007F. The reference takes `&str`, so its keys are always UTF-8; here a key is bytes, and bytes that
 * are not UTF-8 (UTF-8-encoded surrogates included) are refused as an invalid key.
 *
 * Keys are ordered as the SDKs order them (`nameCompare`): keys that parse as 32-bit integers come first, in numeric
 * order (equal numbers by length, then by string); every other key follows in UTF-16 code unit order. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"
#include "femu_rtdb_error.h"

/* --- C-with-PAL kernels --- */

/* The forbidden bytes as a specification: the ASCII controls, DEL, '.', '$', '#', '[', ']' and '/'. */
#define FEMU_RTDB_KEY_FORBIDDEN_SPEC(b) \
  ((b) < 32 || (b) == 127 || (b) == 46 || (b) == 36 || (b) == 35 || (b) == 91 || (b) == 93 || (b) == 47)

/* An ASCII decimal digit as a specification. */
#define FEMU_RTDB_DIGIT_SPEC(b) ((b) >= 48 && (b) <= 57)

/* Whether the byte `b` may not appear in a key (every forbidden character is ASCII). */
bool femu_rtdb_key_byte_forbidden(uint8_t b)
  _ensures(return == FEMU_RTDB_KEY_FORBIDDEN_SPEC(b))
  _ensures(b >= 128 ==> !return);

/* The index of the first forbidden byte of `key`, or `len` when there is none. */
size_t femu_rtdb_key_find_forbidden(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return <= len)
  _ensures(return < len ==> FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[return]))
  _ensures(_forall(size_t k, k < return ==> !FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[k])));

/* The value of the decimal digits of a key from `lo` up to `hi`, and where its digits start (after a `-`), as functions
 * for the contract of femu_rtdb_key_int_value. */
_include_pulse(RtdbKeyDecimal,
  module S = FStar.Seq
  let rec value (s: S.seq FStar.UInt8.t) (lo: nat) (hi: nat) : Tot int (decreases (if hi > lo then hi - lo else 0)) =
    if hi <= lo || hi > S.length s then 0
    else 10 * value s lo (hi - 1) + (FStar.UInt8.v (S.index s (hi - 1)) - 48)
  let sign_len (s: S.seq FStar.UInt8.t) : nat = if S.length s > 0 && FStar.UInt8.v (S.index s 0) = 45 then 1 else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Where the digits of a key start: after a leading `-`. */
#define FEMU_RTDB_KEY_SIGN_LEN(key, len) (((len) > 0 && (key)[0] == 45) ? 1 : 0)
/* The value of the digits of `key` up to `hi`. */
#define FEMU_RTDB_KEY_VALUE(hi) (_specint)_inline_pulse(RtdbKeyDecimal.value (reveal val_key) (RtdbKeyDecimal.sign_len (reveal val_key)) (SizeT.v $(hi)))

/* The integer `key` spells when it has the grammar `-?0*\d{1,10}` (leading zeros free, at most ten significant
 * digits: every prefix worth at most 9999999999), in `*out_value`; the caller still checks the 32-bit range. The
 * accumulation cannot overflow. */
bool femu_rtdb_key_int_value(_array const uint8_t *key, size_t len, _out int64_t *out_value)
  _requires(key._length == len)
  _ensures(return == (len >= 1 + FEMU_RTDB_KEY_SIGN_LEN(key, len) &&
                      _forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < len) ==> FEMU_RTDB_DIGIT_SPEC(key[k])) &&
                      _forall(size_t k, k <= len ==> FEMU_RTDB_KEY_VALUE(k) <= 9999999999)))
  _ensures(return ==> (_specint)*out_value == (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? -FEMU_RTDB_KEY_VALUE(len) : FEMU_RTDB_KEY_VALUE(len)))
  _ensures(return ==> FEMU_RTDB_KEY_VALUE(len) >= 0)
  _ensures(return ==> len >= 1)
  _ensures(return ==> *out_value >= -9999999999 && *out_value <= 9999999999)
  _ensures(return ==> _forall(size_t k, (k < len && !(k == 0 && key[0] == 45)) ==> FEMU_RTDB_DIGIT_SPEC(key[k])))
  _ensures(return && key[0] == 45 ==> len >= 2)
  _ensures(return && *out_value < 0 ==> key[0] == 45);

/* The 32-bit integer a key spells (`-?0*\d{1,10}` within the i32 range), in `*out`. */
bool femu_rtdb_key_int32(_array const uint8_t *key, size_t len, _out int32_t *out)
  _requires(key._length == len)
  _ensures(return == (len >= 1 + FEMU_RTDB_KEY_SIGN_LEN(key, len) &&
                      _forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < len) ==> FEMU_RTDB_DIGIT_SPEC(key[k])) &&
                      _forall(size_t k, k <= len ==> FEMU_RTDB_KEY_VALUE(k) <= 9999999999) &&
                      (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? FEMU_RTDB_KEY_VALUE(len) <= 2147483648 : FEMU_RTDB_KEY_VALUE(len) <= 2147483647)))
  _ensures(return ==> (_specint)*out == (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? -FEMU_RTDB_KEY_VALUE(len) : FEMU_RTDB_KEY_VALUE(len)));

/* The first two steps of the order of two integer keys: by value, then by length; 0 when both tie. */
int femu_rtdb_int_key_cmp(int64_t x, size_t x_len, int64_t y, size_t y_len)
  _ensures(x < y ==> return == -1)
  _ensures(x > y ==> return == 1)
  _ensures(x == y && x_len < y_len ==> return == -1)
  _ensures(x == y && x_len > y_len ==> return == 1)
  _ensures(x == y && x_len == y_len ==> return == 0);

/* A rank of the code point `cp` whose order is the UTF-16 code unit order of single code points: code points below
 * U+D800 first, then the supplementary planes (their high surrogates), then U+E000..U+FFFF. */
uint32_t femu_rtdb_utf16_rank(uint32_t cp)
  _requires(cp <= 1114111)
  _ensures(cp < 55296 ==> return == cp)
  _ensures(cp >= 65536 ==> return == cp - 10240)
  _ensures(cp >= 55296 && cp < 65536 ==> return == cp + 1048576);

/* --- Key API --- */

/* `validate_key`: FEMU_RTDB_OK, or FEMU_RTDB_ERR_INVALID_KEY for an empty key, bytes that are not UTF-8, or a
 * forbidden character. */
femu_rtdb_err_t femu_rtdb_validate_key(_array const uint8_t *key, size_t len)
  _requires(key._length == len)
  _ensures(return == FEMU_RTDB_OK || return == FEMU_RTDB_ERR_INVALID_KEY)
  _ensures((return == FEMU_RTDB_OK) == (len >= 1 && (_Bool)_inline_pulse(Utf16.valid (reveal val_key) 0) &&
           _forall(size_t k, k < len ==> !FEMU_RTDB_KEY_FORBIDDEN_SPEC(key[k]))));

/* `key_as_int`: whether `key` spells a 32-bit integer (`-?0*\d{1,10}` within the i32 range), in `*out`. */
bool femu_rtdb_key_as_int(const uint8_t *key, size_t len, int32_t *out);

/* The order femu_rtdb_utf16_cmp gives two strings whose first differing byte is `d`. `decoded s at`: the code point that
 * starts at `s[at]`, or -1 when the bytes there are not UTF-8 (RFC 3629, section 4); `rank`: femu_rtdb_utf16_rank;
 * `char_start s d`: where the character holding `s[d]` starts, back over at most three continuation bytes. */
_include_pulse(RtdbUtf16Order,
  let u8 (s: FStar.Seq.seq FStar.UInt8.t) (i: int) : int =
    if i >= 0 && i < FStar.Seq.length s then FStar.UInt8.v (FStar.Seq.index s i) else 0 - 1
  let cont (x: int) = x >= 128 && x <= 191
  let is2 (a b: int) = a >= 194 && a <= 223 && cont b
  let is3 (a b c: int) =
    a >= 224 && a <= 239 && cont b && cont c && (a <> 224 || b >= 160) && (a <> 237 || b <= 159)
  let is4 (a b c d: int) =
    a >= 240 && a <= 244 && cont b && cont c && cont d && (a <> 240 || b >= 144) && (a <> 244 || b <= 143)
  let decoded (s: FStar.Seq.seq FStar.UInt8.t) (at: int) : int =
    let a = u8 s at in
    let b = u8 s (at + 1) in
    let c = u8 s (at + 2) in
    let d = u8 s (at + 3) in
    if a < 128 then a
    else if is2 a b then (a % 32) * 64 + b % 64
    else if is3 a b c then (a % 16) * 4096 + (b % 64) * 64 + c % 64
    else if is4 a b c d then (a % 8) * 262144 + (b % 64) * 4096 + (c % 64) * 64 + d % 64
    else 0 - 1
  let rank (c: int) : int = if c < 55296 then c else if c >= 65536 then c - 10240 else c + 1048576
  let char_start (s: FStar.Seq.seq FStar.UInt8.t) (d: int) : int =
    if d <= 0 || not (cont (u8 s d)) then d
    else if d = 1 || not (cont (u8 s (d - 1))) then d - 1
    else if d = 2 || not (cont (u8 s (d - 2))) then d - 2
    else d - 3
  let order (a b: FStar.Seq.seq FStar.UInt8.t) (d: int) : int =
    let st = char_start a d in
    let ca = decoded a st in
    let cb = decoded b st in
    if ca < 0 || cb < 0 || ca = cb then (if u8 a d < u8 b d then 0 - 1 else 1)
    else if rank ca < rank cb then 0 - 1 else 1
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define FEMU_RTDB_UTF16_ORDER(d) \
  ((_specint)_inline_pulse(RtdbUtf16Order.order (reveal val_a) (reveal val_b) (SizeT.v $(d))))

/* UTF-16 code unit order of two UTF-8 strings: -1, 0 or 1. Where they first differ, the character holding that byte
 * decides by its UTF-16 code units; when that character is not UTF-8 in either string, or decodes the same in both
 * (a stray continuation byte after it), the differing bytes decide. */
int femu_rtdb_utf16_cmp(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures((return == 0) == (a_len == b_len && _forall(size_t k, k < a_len ==> a[k] == b[k])))
  _ensures((a_len < b_len && _forall(size_t k, k < a_len ==> a[k] == b[k])) ==> return == -1)
  _ensures((b_len < a_len && _forall(size_t k, k < b_len ==> a[k] == b[k])) ==> return == 1)
  _ensures(_forall(size_t d, (d < a_len && d < b_len && a[d] != b[d] && a[d] < 128 && b[d] < 128 &&
                              _forall(size_t k, k < d ==> a[k] == b[k])) ==> ((return == -1) == (a[d] < b[d]))))
  _ensures(_forall(size_t d, (d < a_len && d < b_len && a[d] != b[d] && _forall(size_t k, k < d ==> a[k] == b[k])) ==>
                             (_specint)return == FEMU_RTDB_UTF16_ORDER(d)));

/* Two byte strings with the same length and bytes are the same sequence (for the equal-keys fast path). */
_include_pulse(RtdbKeySame,
  let same_bytes (n: FStar.SizeT.t) (a b: FStar.Seq.seq FStar.UInt8.t)
    : Lemma (requires FStar.Seq.length a == FStar.SizeT.v n /\ FStar.Seq.length b == FStar.SizeT.v n
                      /\ (forall (j: FStar.SizeT.t). FStar.SizeT.v j < FStar.SizeT.v n
                            ==> FStar.UInt8.v (FStar.Seq.index a (FStar.SizeT.v j)) == FStar.UInt8.v (FStar.Seq.index b (FStar.SizeT.v j))))
            (ensures a == b) =
    let aux (i: nat{i < FStar.Seq.length a}) : Lemma (FStar.Seq.index a i == FStar.Seq.index b i) =
      FStar.SizeT.fits_lte i (FStar.SizeT.v n);
      let j = FStar.SizeT.uint_to_t i in
      FStar.UInt8.v_inj (FStar.Seq.index a (FStar.SizeT.v j)) (FStar.Seq.index b (FStar.SizeT.v j))
    in
    FStar.Classical.forall_intro aux;
    FStar.Seq.lemma_eq_intro a b;
    FStar.Seq.lemma_eq_elim a b
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The value of the digits of the key named `key` (a parameter) up to `hi`, its sign length, whether it is an integer
 * key (what femu_rtdb_key_int32 accepts) and the integer it spells, for contracts over keys of other names. */
#define FEMU_RTDB_KEY_VALUE_IN(key, hi) \
  (_specint)_inline_pulse(RtdbKeyDecimal.value (reveal val_##key) (RtdbKeyDecimal.sign_len (reveal val_##key)) (SizeT.v $(hi)))
#define FEMU_RTDB_KEY_IS_INT32(key, len) \
  ((len) >= 1 + FEMU_RTDB_KEY_SIGN_LEN(key, len) && \
   _forall(size_t k, (FEMU_RTDB_KEY_SIGN_LEN(key, len) <= k && k < (len)) ==> FEMU_RTDB_DIGIT_SPEC((key)[k])) && \
   _forall(size_t k, k <= (len) ==> FEMU_RTDB_KEY_VALUE_IN(key, k) <= 9999999999) && \
   (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? FEMU_RTDB_KEY_VALUE_IN(key, len) <= 2147483648 \
                                          : FEMU_RTDB_KEY_VALUE_IN(key, len) <= 2147483647))
#define FEMU_RTDB_KEY_INT_OF(key, len) \
  (FEMU_RTDB_KEY_SIGN_LEN(key, len) == 1 ? -FEMU_RTDB_KEY_VALUE_IN(key, len) : FEMU_RTDB_KEY_VALUE_IN(key, len))

/* `name_compare`, the key order: -1, 0 or 1. Integer keys come first, in the order of their values (then the shorter
 * spelling); other keys follow in UTF-16 code unit order (femu_rtdb_utf16_cmp). */
int femu_rtdb_name_compare(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures((return == 0) == (a_len == b_len && _forall(size_t k, k < a_len ==> a[k] == b[k])))
  _ensures(FEMU_RTDB_KEY_IS_INT32(a, a_len) && !FEMU_RTDB_KEY_IS_INT32(b, b_len) ==> return == -1)
  _ensures(!FEMU_RTDB_KEY_IS_INT32(a, a_len) && FEMU_RTDB_KEY_IS_INT32(b, b_len) ==> return == 1)
  _ensures(FEMU_RTDB_KEY_IS_INT32(a, a_len) && FEMU_RTDB_KEY_IS_INT32(b, b_len) &&
           FEMU_RTDB_KEY_INT_OF(a, a_len) < FEMU_RTDB_KEY_INT_OF(b, b_len) ==> return == -1)
  _ensures(FEMU_RTDB_KEY_IS_INT32(a, a_len) && FEMU_RTDB_KEY_IS_INT32(b, b_len) &&
           FEMU_RTDB_KEY_INT_OF(a, a_len) > FEMU_RTDB_KEY_INT_OF(b, b_len) ==> return == 1)
  _ensures(!FEMU_RTDB_KEY_IS_INT32(a, a_len) && !FEMU_RTDB_KEY_IS_INT32(b, b_len) ==>
           _forall(size_t d, (d < a_len && d < b_len && a[d] != b[d] && a[d] < 128 && b[d] < 128 &&
                              _forall(size_t k, k < d ==> a[k] == b[k])) ==> ((return == -1) == (a[d] < b[d]))))
  _ensures(!FEMU_RTDB_KEY_IS_INT32(a, a_len) && !FEMU_RTDB_KEY_IS_INT32(b, b_len) ==>
           _forall(size_t d, (d < a_len && d < b_len && a[d] != b[d] && _forall(size_t k, k < d ==> a[k] == b[k])) ==>
                             (_specint)return == FEMU_RTDB_UTF16_ORDER(d)));

#endif
