#ifndef FEMU_PS_PUSH_SCAN_H
#define FEMU_PS_PUSH_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Byte scanning for reading a push endpoint's HTTP response (femu_ps_push.c). */

_include_pulse(PsPushScan,
  module S = FStar.Seq
  let digit (c: int) : int =
    if 48 <= c && c <= 57 then c - 48 else if 97 <= c && c <= 122 then c - 87 else if 65 <= c && c <= 90 then c - 55 else 36
  let start (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n > 1 && n <= S.length s && FStar.UInt8.v (S.index s 0) = 43 then 1 else 0
  let rec value (s: S.seq FStar.UInt8.t) (i j: nat) (radix: int) : Tot int (decreases (if j > i then j - i else 0)) =
    if j <= i || j > S.length s then 0 else value s i (j - 1) radix * radix + digit (FStar.UInt8.v (S.index s (j - 1)))
);

/* For the contracts: the digit a byte spells in bases up to 36 (36 when none), and optional whitespace. */
#define FEMU_PS_RADIX_DIGIT(c) ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 122) ? c - 87 : ((c >= 65 && c <= 90) ? c - 55 : 36)))
#define FEMU_PS_OWS(c) (c == 32 || c == 9)
#define FEMU_PS_ASCII_LOWER(c) ((c >= 65 && c <= 90) ? c + 32 : c)

static inline uint32_t femu_ps_digit_of(uint8_t c)
  _ensures(return == FEMU_PS_RADIX_DIGIT(c))
{
  if (c >= 48U && c <= 57U) return (uint32_t)(c - 48U);
  if (c >= 97U && c <= 122U) return (uint32_t)(c - 87U);
  if (c >= 65U && c <= 90U) return (uint32_t)(c - 55U);
  return 36U;
}

/* One more digit on `value`, refused when the number would pass `max`. */
static inline bool femu_ps_append_digit(uint64_t value, uint32_t radix, uint32_t digit, uint64_t max, _out uint64_t *next)
  _requires(2 <= radix && radix <= 36 && digit < radix)
  _ensures(return == ((_specint)value * (_specint)radix + (_specint)digit <= (_specint)max))
  _ensures((_specint)*next == (return ? (_specint)value * (_specint)radix + (_specint)digit : (_specint)value))
{
  if ((uint64_t)digit > max || value > (max - (uint64_t)digit) / (uint64_t)radix) {
    *next = value;
    return false;
  }
  *next = value * (uint64_t)radix + (uint64_t)digit;
  return true;
}

/* `p[0..n)` as an unsigned number in `radix` after an optional `+` (when more follows): true exactly when there is
 * a digit, every byte is a digit below `radix`, and no prefix of the number passes `max`; then `*out` is it. */
static inline bool femu_ps_parse_unsigned(_array const uint8_t *p, size_t n, uint32_t radix, uint64_t max, _out uint64_t *out)
  _requires(n <= p._length && 2 <= radix && radix <= 36)
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v (reveal $(*out)) ==
    PsPushScan.value (reveal val_p) (PsPushScan.start (reveal val_p) (SizeT.v $(n))) (SizeT.v $(n)) (UInt32.v $(radix))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v (reveal $(*out)) <= UInt64.v $(max)))
  _ensures(return ==> _forall(size_t j, ((n > 1 && p[0] == 43 ? 1 : 0) <= j && j < n) ==> FEMU_PS_RADIX_DIGIT(p[j]) < radix))
  _ensures(return ==> (n > 1 && p[0] == 43 ? 1 : 0) < n)
  _ensures(!return ==> ((n > 1 && p[0] == 43 ? 1 : 0) >= n ||
    _exists(size_t j, (n > 1 && p[0] == 43 ? 1 : 0) <= j && j < n &&
      (FEMU_PS_RADIX_DIGIT(p[j]) >= radix ||
       (_Bool)_inline_pulse(PsPushScan.value (reveal val_p) (PsPushScan.start (reveal val_p) (SizeT.v $(n))) (SizeT.v $(j) + 1) (UInt32.v $(radix)) > UInt64.v $(max))))))
{
  *out = 0U;
  size_t start = 0U;
  if (n > 1U && p[0] == 43U) start = 1U;
  if (start >= n) return false;
  uint64_t value = 0U;
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length && start == (n > 1 && p[0] == 43 ? 1 : 0))
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_PS_RADIX_DIGIT(p[j]) < radix))
    _invariant((_Bool)_inline_pulse(UInt64.v $(value) == PsPushScan.value (reveal val_p) (SizeT.v $(start)) (SizeT.v $(i)) (UInt32.v $(radix))))
    _invariant(value <= max)
    _decreases(n - i)
  {
    uint32_t digit = femu_ps_digit_of(p[i]);
    if (digit >= radix) return false;
    uint64_t next = 0U;
    if (!femu_ps_append_digit(value, radix, digit, max, &next)) return false;
    value = next;
    i++;
  }
  *out = value;
  return true;
}

/* The first byte of `p[0..n)` that is not optional whitespace (a space or a tab), or `n`. */
static inline size_t femu_ps_ows_start(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return <= n)
  _ensures(_forall(size_t j, j < return ==> FEMU_PS_OWS(p[j])))
  _ensures(return < n ==> !FEMU_PS_OWS(p[return]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_PS_OWS(p[j])))
    _decreases(n - i)
  {
    if (p[i] != 32U && p[i] != 9U) return i;
    i++;
  }
  return n;
}

/* Where `p[start..n)` ends once trailing optional whitespace is dropped. */
static inline size_t femu_ps_ows_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures(_forall(size_t j, (return <= j && j < n) ==> FEMU_PS_OWS(p[j])))
  _ensures(start < return ==> !FEMU_PS_OWS(p[return - 1]))
{
  size_t e = n;
  while (e > start)
    _invariant(start <= e && e <= n && n <= p._length)
    _invariant(_forall(size_t j, (e <= j && j < n) ==> FEMU_PS_OWS(p[j])))
    _decreases(e)
  {
    if (p[e - 1U] != 32U && p[e - 1U] != 9U) return e;
    e--;
  }
  return start;
}

/* Whether `p[0..n)` equals the lowercase `want[0..wn)` ignoring ASCII case. */
static inline bool femu_ps_name_eq(_array const uint8_t *p, size_t n, _array const uint8_t *want, size_t wn)
  _requires(n <= p._length && wn <= want._length)
  _ensures(return == (n == wn && _forall(size_t j, j < n ==> FEMU_PS_ASCII_LOWER(p[j]) == want[j])))
{
  if (n != wn) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == wn && n <= p._length && wn <= want._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_PS_ASCII_LOWER(p[j]) == want[j]))
    _decreases(n - i)
  {
    uint8_t c = p[i];
    if (c >= 65U && c <= 90U) c = (uint8_t)(c + 32U);
    if (c != want[i]) return false;
    i++;
  }
  return true;
}

/* The status of an HTTP status line after `HTTP/1.x `: three digits, then the end or a space. */
static inline bool femu_ps_status_code(_array const uint8_t *rest, size_t n, _out uint16_t *status)
  _requires(n <= rest._length)
  _ensures(return == (n >= 3 && rest[0] >= 48 && rest[0] <= 57 && rest[1] >= 48 && rest[1] <= 57 &&
                      rest[2] >= 48 && rest[2] <= 57 && (n == 3 || rest[3] == 32)))
  _ensures(return ==> *status == (rest[0] - 48) * 100 + (rest[1] - 48) * 10 + (rest[2] - 48))
{
  *status = 0U;
  if (n < 3U) return false;
  if (rest[0] < 48U || rest[0] > 57U || rest[1] < 48U || rest[1] > 57U || rest[2] < 48U || rest[2] > 57U) return false;
  if (n > 3U && rest[3] != 32U) return false;
  *status = (uint16_t)((rest[0] - 48U) * 100U + (rest[1] - 48U) * 10U + (rest[2] - 48U));
  return true;
}

/* --- Reading a reply that grows: where the next terminator is, and what one step of the reader decides --- */

/* A CR LF at `i` of `p[0..n)`; a blank line (CR LF CR LF) at `i` when `blank`. */
#define FEMU_PS_CRLF_AT(p, n, i) (i + 2 <= n && p[i] == 13 && p[i + 1] == 10)
#define FEMU_PS_TERM_AT(p, n, i, blank) (FEMU_PS_CRLF_AT(p, n, i) && (!(blank) || (i + 4 <= n && p[i + 2] == 13 && p[i + 3] == 10)))

/* Whether the terminator (CR LF, or CR LF CR LF when `blank`) starts at `i`. */
static inline bool femu_ps_term_at(_array const uint8_t *p, size_t n, size_t i, bool blank)
  _requires(i <= n && n <= p._length)
  _ensures(return == FEMU_PS_TERM_AT(p, n, i, blank))
{
  if (n - i < 2U || p[i] != 13U || p[i + 1U] != 10U) return false;
  if (!blank) return true;
  return n - i >= 4U && p[i + 2U] == 13U && p[i + 3U] == 10U;
}

/* The first position from `from` where the terminator starts, `n` when there is none. */
static inline size_t femu_ps_find_term(_array const uint8_t *p, size_t n, size_t from, bool blank)
  _requires(from <= n && n <= p._length)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> FEMU_PS_TERM_AT(p, n, return, blank))
  _ensures(_forall(size_t j, from <= j && j < return ==> !FEMU_PS_TERM_AT(p, n, j, blank)))
{
  for (size_t i = from; i < n; i++)
    _invariant(from <= i && i <= n && n <= p._length)
    _invariant(_forall(size_t j, from <= j && j < i ==> !FEMU_PS_TERM_AT(p, n, j, blank)))
  {
    if (femu_ps_term_at(p, n, i, blank)) return i;
  }
  return n;
}

/* Where the next search for a terminator of `width` bytes may start when `p[from..len)` holds none: only a match
 * that ends in bytes not yet received can be new. */
static inline size_t femu_ps_rescan_from(size_t from, size_t len, size_t width)
  _requires(from <= len && 1 <= width)
  _ensures(return == (len - from >= width ? len - (width - 1) : from))
  _ensures(from <= return && return <= len)
{
  return len - from >= width ? len - (width - 1U) : from;
}

/* After a 1xx response that ended at `at` of the `len` bytes received: 0 wait for more, 1 done (102 and the stream
 * closed there), 2 failed (closed after another 1xx), 3 read the next response's headers. */
static inline uint32_t femu_ps_after_informational(size_t at, size_t len, bool eof, uint16_t code)
  _ensures(return == (at != len ? 3 : (!eof ? 0 : (code == 102 ? 1 : 2))))
{
  if (at != len) return 3U;
  if (!eof) return 0U;
  return code == 102U ? 1U : 2U;
}

/* A body of `length` bytes from `at` of the `len` received: 1 done, 0 wait for more, 2 failed (closed short). */
static inline uint32_t femu_ps_length_step(size_t at, size_t len, uint64_t length, bool eof)
  _requires(at <= len)
  _ensures(return == ((_specint)len - (_specint)at >= (_specint)length ? 1 : (eof ? 2 : 0)))
{
  /* A uint64_t local keeps the comparison in 64 bits where uint64_t and size_t are the same type (Linux). */
  uint64_t have = (uint64_t)(len - at);
  if (have >= length) return 1U;
  return eof ? 2U : 0U;
}

/* A chunk of `size` bytes and its CR LF from `at` of `p[0..len)`: 0 wait for more, 1 failed (closed short), 2 failed
 * (no CR LF after the data), 3 read: the next chunk starts at `at + size + 2`. */
static inline uint32_t femu_ps_chunk_step(_array const uint8_t *p, size_t len, size_t at, uint64_t size, bool eof)
  _requires(at <= len && len <= p._length && size <= 18446744073709551613ULL)
  _ensures(return == ((_specint)len - (_specint)at < (_specint)size + 2 ? (eof ? 1 : 0) :
                      (FEMU_PS_CRLF_AT(p, len, at + size) ? 3 : 2)))
{
  uint64_t have = (uint64_t)(len - at);
  uint64_t need = size + 2U;
  if (have < need) return eof ? 1U : 0U;
  size_t end = at + (size_t)size;
  if (p[end] != 13U || p[end + 1U] != 10U) return 2U;
  return 3U;
}

/* How a push response's body is read after its final headers (push.rs:300-330): 0 none (204 and 304 carry no body),
 * 1 chunked, 2 a declared length, 3 refused (a declared length over `max`), 4 up to the close. */
static inline uint32_t femu_ps_push_body_mode(uint32_t code, bool chunked, bool has_length, uint64_t length,
                                              uint64_t max)
  _ensures(return == ((code == 204 || code == 304) ? 0 : (chunked ? 1 : (has_length ? (length > max ? 3 : 2) : 4))))
{
  if (code == 204U || code == 304U) return 0U;
  if (chunked) return 1U;
  if (has_length) return length > max ? 3U : 2U;
  return 4U;
}

#endif
