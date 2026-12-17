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
femu_rtdb_err_t femu_rtdb_validate_key(const uint8_t *key, size_t len);

/* `key_as_int`: whether `key` spells a 32-bit integer (`-?0*\d{1,10}` within the i32 range), in `*out`. */
bool femu_rtdb_key_as_int(const uint8_t *key, size_t len, int32_t *out);

/* UTF-16 code unit order of two UTF-8 strings: -1, 0 or 1. Bytes that are not UTF-8 compare by their bytes where
 * they differ. */
int femu_rtdb_utf16_cmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

/* `name_compare`, the key order: -1, 0 or 1. */
int femu_rtdb_name_compare(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

#endif
