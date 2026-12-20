#ifndef FEMU_RTDB_REQUEST_SCAN_H
#define FEMU_RTDB_REQUEST_SCAN_H
/* What the contracts of the request readers in femu_rtdb_request.c say: percent escapes, JSONP callback names and
 * signed decimal limits, as pure F* functions over the bytes. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The value of the hex digit `b`, 16 when it is none. */
#define FEMU_RTDB_REQ_HEXV(b) FEMU_RTDB_REQ_HEXI((_specint)(b))
#define FEMU_RTDB_REQ_HEXI(b)                                                                                    \
  (((b) >= 48 && (b) <= 57) ? (b) - 48 : (((b) >= 65 && (b) <= 70) ? (b) - 55 : (((b) >= 97 && (b) <= 102) ? (b) - 87 : (_specint)16)))

_include_pulse(RtdbRequestScan,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt8.t) (j: nat) : int = if j < S.length s then FStar.UInt8.v (S.index s j) else (-1)
  let hexv (b: int) : int =
    if 48 <= b && b <= 57 then b - 48 else if 65 <= b && b <= 70 then b - 55 else if 97 <= b && b <= 102 then b - 87 else 16
  (* Whether every percent sign from `i` on introduces two hex digits. *)
  (* 1 when it does, else 0. *)
  let rec escapes_ok (s: S.seq FStar.UInt8.t) (len i: nat) : Tot int (decreases (if i < len then len - i else 0)) =
    if i >= len then 1
    else if ch s i = 37 then (if len - i >= 3 && hexv (ch s (i + 1)) < 16 && hexv (ch s (i + 2)) < 16 then escapes_ok s len (i + 3) else 0)
    else escapes_ok s len (i + 1)
  let word (b: int) = (97 <= b && b <= 122) || (65 <= b && b <= 90) || b = 95 || b = 36
  let digit (b: int) = 48 <= b && b <= 57
  (* 1 when the bytes from `i` on continue an identifier path, else 0; `start` is 1 when the next byte begins an
     identifier. *)
  let rec callback_ok (s: S.seq FStar.UInt8.t) (len i: nat) (start: int) : Tot int (decreases (if i < len then len - i else 0)) =
    if i >= len then (if start = 1 then 0 else 1)
    else
      let b = ch s i in
      if b = 46 then (if start = 1 then 0 else callback_ok s len (i + 1) 1)
      else if word b || (digit b && start <> 1) then callback_ok s len (i + 1) 0
      else 0
  (* Whether the bytes from a up to b are all ASCII digits. *)
  let rec all_digits (s: S.seq FStar.UInt8.t) (a b: nat) : Tot int (decreases b) =
    if a >= b then 1 else if digit (ch s (b - 1)) then all_digits s a (b - 1) else 0
  (* The value of the digits from a up to b. *)
  let rec decimal (s: S.seq FStar.UInt8.t) (a b: nat) : Tot int (decreases b) =
    if a >= b then 0 else 10 * decimal s a (b - 1) + (ch s (b - 1) - 48)
  let sign_len (s: S.seq FStar.UInt8.t) (len: nat) : nat = if len > 0 && (ch s 0 = 43 || ch s 0 = 45) then 1 else 0
  let negative (s: S.seq FStar.UInt8.t) (len: nat) = len > 0 && ch s 0 = 45
  (* Rust i64 parsing: a sign, at least one digit, all digits, within the range. *)
  let i64_ok (s: S.seq FStar.UInt8.t) (len: nat) =
    sign_len s len < len && all_digits s (sign_len s len) len = 1 &&
    decimal s (sign_len s len) len <= (if negative s len then 9223372036854775808 else 9223372036854775807)
  let i64_value (s: S.seq FStar.UInt8.t) (len: nat) : int =
    if negative s len then 0 - decimal s (sign_len s len) len else decimal s (sign_len s len) len
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Rust's `char::is_whitespace` on the UTF-8 at `at`: the width of the character when it is white space, else 0. */
#define FEMU_RTDB_REQ_UNICODE_SPACE(t, n, at)                                                                    \
  ((((t)[at] >= 9 && (t)[at] <= 13) || (t)[at] == 32) ? (_specint)1 :                                                     \
   (((t)[at] == 194 && (at) + 2 <= (n) && ((t)[(at) + 1] == 133 || (t)[(at) + 1] == 160)) ? (_specint)2 :                  \
    (((at) + 3 <= (n) && FEMU_RTDB_REQ_WIDE_SPACE((t)[at], (t)[(at) + 1], (t)[(at) + 2], 1)) ? (_specint)3 : (_specint)0)))
/* Java's `Character.isWhitespace` on the UTF-8 at `at`. */
#define FEMU_RTDB_REQ_JAVA_SPACE(t, n, at)                                                                       \
  ((((t)[at] >= 9 && (t)[at] <= 13) || ((t)[at] >= 28 && (t)[at] <= 31) || (t)[at] == 32) ? (_specint)1 :                \
   (((at) + 3 <= (n) && FEMU_RTDB_REQ_WIDE_SPACE((t)[at], (t)[(at) + 1], (t)[(at) + 2], 0)) ? (_specint)3 : (_specint)0))
/* The three-byte white space both readers take: U+1680, U+2000..U+200A, U+2028, U+2029, U+205F, U+3000; Rust also
 * U+2007 and U+202F (`rust` 1), Java not. */
#define FEMU_RTDB_REQ_WIDE_SPACE(b, c, d, rust)                                                                   \
  (((b) == 225 && (c) == 154 && (d) == 128) ||                                                                   \
   ((b) == 226 && (c) == 128 && (((d) >= 128 && (d) <= 138 && ((rust) == 1 || (d) != 135)) || (d) == 168 ||     \
                                 (d) == 169 || ((rust) == 1 && (d) == 175))) ||                                   \
   ((b) == 226 && (c) == 129 && (d) == 159) || ((b) == 227 && (c) == 128 && (d) == 128))

/* Rust `Utf8Error::error_len` of the bytes at `b` (`n` of them, at least one): 0 when a well-formed sequence starts
 * there, else the length of the maximal prefix of one (at least 1). */
#define FEMU_RTDB_REQ_NEED(a) (((a) >= 194 && (a) <= 223) ? (_specint)2 : (((a) >= 224 && (a) <= 239) ? (_specint)3 : 4))
#define FEMU_RTDB_REQ_LO(a) ((a) == 224 ? 160 : ((a) == 240 ? 144 : 128))
#define FEMU_RTDB_REQ_HI(a) ((a) == 237 ? 159 : ((a) == 244 ? 143 : 191))
#define FEMU_RTDB_REQ_CONT(x) ((x) >= 128 && (x) <= 191)
#define FEMU_RTDB_REQ_ERROR_LEN(b, n)                                                                              \
  ((b)[0] < 128 ? (_specint)0 :                                                                                              \
   (((b)[0] < 194 || (b)[0] > 244 || (n) < 2 || (b)[1] < FEMU_RTDB_REQ_LO((b)[0]) || (b)[1] > FEMU_RTDB_REQ_HI((b)[0])) ? (_specint)1 : \
    (FEMU_RTDB_REQ_NEED((b)[0]) == 2 ? (_specint)0 :                                                                         \
     (((n) < 3 || !FEMU_RTDB_REQ_CONT((b)[2])) ? (_specint)2 :                                                               \
      (FEMU_RTDB_REQ_NEED((b)[0]) == 3 ? (_specint)0 : (((n) < 4 || !FEMU_RTDB_REQ_CONT((b)[3])) ? (_specint)3 : (_specint)0))))))

/* The length of the malformed part `bytes` begins with, as Rust's `Utf8Error::error_len` reports it (the maximal
 * prefix of a well-formed sequence, at least one byte); 0 when `bytes` begins with a well-formed sequence. A sequence
 * cut by the end of the text is malformed to the end. */
static inline size_t femu_rtdb_utf8_error_len(_array const uint8_t *bytes, size_t len)
  _requires(bytes._length == len && len >= 1)
  _ensures((_specint)return == FEMU_RTDB_REQ_ERROR_LEN(bytes, len))
{
  uint8_t lead = bytes[0];
  if (lead < 0x80U) return 0U;
  if (lead < 0xC2U || lead > 0xF4U || len < 2U) return 1U;
  uint8_t lo = lead == 0xE0U ? 0xA0U : (lead == 0xF0U ? 0x90U : 0x80U);
  uint8_t hi = lead == 0xEDU ? 0x9FU : (lead == 0xF4U ? 0x8FU : 0xBFU);
  if (bytes[1] < lo || bytes[1] > hi) return 1U;
  size_t need = lead <= 0xDFU ? 2U : (lead <= 0xEFU ? 3U : 4U);
  if (need == 2U) return 0U;
  if (len < 3U || bytes[2] < 0x80U || bytes[2] > 0xBFU) return 2U;
  if (need == 3U) return 0U;
  if (len < 4U || bytes[3] < 0x80U || bytes[3] > 0xBFU) return 3U;
  return 0U;
}

#endif
