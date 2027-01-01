#include "femu_decimal_scan.h"
#include "femu_simd_scan.h"
#include "femu_wire.h"
#include "femu_wire_emit.h"

#if !defined(C2PULSE) && !defined(FEMU_NO_ZLIB)
#include <zlib.h>
#endif

/* --- C-with-PAL Verified Input Canonicalization & Wire Header Kernels --- */

/* RFC 9112 section 3.2.2. Slot zero is Host, slot one is the absolute URI authority. */
static inline uint8_t femu_http1_host_slot(bool absolute)
  _ensures(return <= 1)
  _ensures(absolute ==> return == 1)
  _ensures(!absolute ==> return == 0)
{
  return absolute ? 1U : 0U;
}

/* Framing errors take precedence over an unsupported coding (RFC 9112 sections 6.1 and 6.3). */
static inline bool femu_http1_unsupported_coding(uint64_t count, bool final_chunked, bool invalid,
                                                  bool has_length, uint8_t minor)
  _ensures(return ==> count > 1 && final_chunked && !invalid && !has_length && minor == 1)
  _ensures(count > 1 && final_chunked && !invalid && !has_length && minor == 1 ==> return)
{
  return count > 1U && final_chunked && !invalid && !has_length && minor == 1U;
}

/* Count only payload already present when the current chunk is incomplete. */
static inline uint64_t femu_http1_chunked_payload_progress(uint64_t decoded, uint64_t chunk,
                                                            uint64_t available, uint64_t cap)
  _requires(decoded <= cap && chunk <= cap - decoded)
  _ensures(decoded <= return && return <= cap)
  _ensures(available < chunk ==> return == decoded + available)
  _ensures(available >= chunk ==> return == decoded + chunk)
{
  (void)cap;
  uint64_t received = available < chunk ? available : chunk;
  return decoded + received;
}

bool femu_wire_has_strict_ctl(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(!return == _forall(size_t k, k < len ==> (buf[k] >= 32 && buf[k] != 127)))
{
  size_t i = 0U;
#ifndef C2PULSE
  while (len - i >= 16U) {
    if (femu_simd_any_strict_ctl16(buf + i)) {
      return true;
    }
    i += 16U;
  }
#endif
  while (i < len)
    _invariant(i <= len && buf._length == len)
    _invariant(_forall(size_t k, k < i ==> (buf[k] >= 32 && buf[k] != 127)))
    _decreases(len - i)
  {
    uint8_t b = buf[i];
    if (b < 32U || b == 127U) {
      return true;
    }
    i = i + 1U;
  }
  return false;
}

bool femu_wire_has_header_ctl(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(!return == _forall(size_t k, k < len ==> ((buf[k] >= 32 || buf[k] == 9) && buf[k] != 127)))
{
  size_t i = 0U;
#ifndef C2PULSE
  while (len - i >= 16U) {
    if (femu_simd_any_header_ctl16(buf + i)) {
      return true;
    }
    i += 16U;
  }
#endif
  while (i < len)
    _invariant(i <= len && buf._length == len)
    _invariant(_forall(size_t k, k < i ==> ((buf[k] >= 32 || buf[k] == 9) && buf[k] != 127)))
    _decreases(len - i)
  {
    uint8_t b = buf[i];
    if ((b < 32U && b != 9U) || b == 127U) {
      return true;
    }
    i = i + 1U;
  }
  return false;
}

bool femu_wire_is_h2_preface24(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(len < 24 ==> !return)
{
  if (len < 24U) {
    return false;
  }
  return buf[0] == 80U && buf[1] == 82U && buf[2] == 73U && buf[3] == 32U &&
         buf[4] == 42U && buf[5] == 32U && buf[6] == 72U && buf[7] == 84U &&
         buf[8] == 84U && buf[9] == 80U && buf[10] == 47U && buf[11] == 50U &&
         buf[12] == 46U && buf[13] == 48U && buf[14] == 13U && buf[15] == 10U &&
         buf[16] == 13U && buf[17] == 10U && buf[18] == 83U && buf[19] == 77U &&
         buf[20] == 13U && buf[21] == 10U && buf[22] == 13U && buf[23] == 10U;
}

void femu_h2_write_frame_header(_array uint8_t *out,
                                uint32_t len24,
                                uint8_t ftype,
                                uint8_t flags,
                                uint32_t stream_id31)
  _requires(out._length == 9 && len24 <= 16777215U && stream_id31 <= 2147483647U)
  _ensures(out[0] == len24 / 65536 && out[1] == len24 / 256 % 256 && out[2] == len24 % 256)
  _ensures(out[3] == ftype && out[4] == flags)
  _ensures(out[5] == stream_id31 / 16777216 && out[6] == stream_id31 / 65536 % 256)
  _ensures(out[7] == stream_id31 / 256 % 256 && out[8] == stream_id31 % 256)
{
  out[0] = (uint8_t)((len24 / 65536U) % 256U);
  out[1] = (uint8_t)((len24 / 256U) % 256U);
  out[2] = (uint8_t)(len24 % 256U);
  out[3] = ftype;
  out[4] = flags;
  out[5] = (uint8_t)((stream_id31 / 16777216U) % 128U);
  out[6] = (uint8_t)((stream_id31 / 65536U) % 256U);
  out[7] = (uint8_t)((stream_id31 / 256U) % 256U);
  out[8] = (uint8_t)(stream_id31 % 256U);
}

void femu_grpc_write_frame_header(_array uint8_t *out, uint8_t compressed, uint32_t msg_len)
  _requires(out._length == 5 && compressed <= 1U)
  _ensures(out[0] == compressed)
  _ensures(out[1] == (msg_len / 16777216) % 256)
  _ensures(out[2] == (msg_len / 65536) % 256)
  _ensures(out[3] == (msg_len / 256) % 256)
  _ensures(out[4] == msg_len % 256)
{
  out[0] = compressed;
  out[1] = (uint8_t)((msg_len / 16777216U) % 256U);
  out[2] = (uint8_t)((msg_len / 65536U) % 256U);
  out[3] = (uint8_t)((msg_len / 256U) % 256U);
  out[4] = (uint8_t)(msg_len % 256U);
}

uint32_t femu_grpc_unary_metadata_cap(uint64_t message_len, uint64_t header_count, bool has_body)
  _ensures(return != 0 ==> return == 160 + message_len)
  _ensures(return != 0 ==> message_len <= 16000 && header_count <= 2)
  _ensures(return != 0 ==> !has_body || header_count == 0)
  _ensures(message_len <= 16000 && header_count <= 2 && (!has_body || header_count == 0) ==> return != 0)
{
  if (message_len > 16000U || header_count > 2U || (has_body && header_count != 0U)) return 0U;
  return 160U + (uint32_t)message_len;
}

uint32_t femu_grpc_unary_add_metadata(uint32_t cap, uint64_t name_len, uint64_t value_len)
  _ensures(return != 0 ==> name_len <= 64 && value_len <= 8192)
  _ensures(return != 0 ==> return == cap + 7 + name_len + value_len && return <= 16384)
  _ensures(cap > 0 && name_len <= 64 && value_len <= 8192 && cap + 7 + name_len + value_len <= 16384 ==> return != 0)
{
  if (cap == 0U || cap > 16384U || name_len > 64U || value_len > 8192U) return 0U;
  uint32_t next = cap + 7U + (uint32_t)name_len + (uint32_t)value_len;
  if (next > 16384U) return 0U;
  return next;
}

uint32_t femu_grpc_read_nanos_class(uint32_t nanos)
  _ensures(nanos >= 1000000000 ==> return == 1)
  _ensures(nanos < 1000000000 && nanos % 1000 != 0 ==> return == 2)
  _ensures(nanos < 1000000000 && nanos % 1000 == 0 ==> return == 0)
{
  if (nanos >= 1000000000U) return 1U;
  return nanos % 1000U != 0U ? 2U : 0U;
}

static uint8_t ascii_tolower(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) ? c + 32 : c))
{
  return (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ? (uint8_t)(c + 32U) : c;
}

static bool host_hexdig(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)))
{
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* RFC 3986 section 2.3 unreserved and section 2.2 sub-delims. */
static bool host_reg_char(uint8_t c)
  _ensures(return == ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ||
                      c == 33 || c == 36 || (c >= 38 && c <= 46) || c == 59 || c == 61 || c == 95 || c == 126))
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
         c == '_' || c == '~' || c == '!' || c == '$' || c == '&' || c == '\'' || c == '(' || c == ')' || c == '*' ||
         c == '+' || c == ',' || c == ';' || c == '=';
}

#define FEMU_HTTP_TCHAR(c) \
  ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || \
   c == 33 || (c >= 35 && c <= 39) || c == 42 || c == 43 || c == 45 || c == 46 || \
   (c >= 94 && c <= 96) || c == 124 || c == 126)

static bool is_tchar(uint8_t c)
  _ensures(return == FEMU_HTTP_TCHAR(c))
{
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return true;
  }
  switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
      return true;
    default:
      return false;
  }
}

static int hex_digit_value(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return (int)(c - (uint8_t)'0');
  if (c >= (uint8_t)'a' && c <= (uint8_t)'f') return (int)(c - (uint8_t)'a') + 10;
  if (c >= (uint8_t)'A' && c <= (uint8_t)'F') return (int)(c - (uint8_t)'A') + 10;
  return -1;
}

static int hex_val(uint8_t c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
  return -1;
}

static inline size_t http1_skip_ows(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !(p[return] == 32 || p[return] == 9))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (p[j] == 32 || p[j] == 9)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (p[j] == 32 || p[j] == 9)))
    _decreases(n - i)
  {
    if (p[i] != 32U && p[i] != 9U) return i;
    i++;
  }
  return i;
}

static size_t http1_token_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> !FEMU_HTTP_TCHAR(p[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_HTTP_TCHAR(p[j])))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_HTTP_TCHAR(p[j])))
    _decreases(n - i)
  {
    if (!is_tchar(p[i])) return i;
    i++;
  }
  return i;
}

static inline bool wire_append_10(uint64_t value, uint64_t digit, _out uint64_t *next)
  _requires(digit <= 9)
  _ensures(return == ((_specint)value * 10 + (_specint)digit <= 18446744073709551615))
  _ensures((_specint)*next == (return ? (_specint)value * 10 + (_specint)digit : (_specint)value))
{
  if (value > (UINT64_MAX - digit) / 10ULL) {
    *next = value;
    return false;
  }
  *next = value * 10ULL + digit;
  return true;
}

static inline bool wire_append_16(uint64_t value, uint64_t digit, _out uint64_t *next)
  _requires(digit <= 15)
  _ensures(return == ((_specint)value * 16 + (_specint)digit <= 18446744073709551615))
  _ensures((_specint)*next == (return ? (_specint)value * 16 + (_specint)digit : (_specint)value))
{
  if (value > UINT64_MAX / 16ULL) {
    *next = value;
    return false;
  }
  *next = value * 16ULL + digit;
  return true;
}

static inline size_t wire_delimiter(_array const uint8_t *s, size_t n, size_t start, uint8_t delim)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] == delim))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] != delim)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] != delim)))
    _decreases(n - i)
  {
    if (s[i] == delim) return i;
    i++;
  }
  return i;
}

static inline size_t ipv6_group_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] == 58 || s[return] == 46))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] != 58 && s[j] != 46)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] != 58 && s[j] != 46)))
    _decreases(n - i)
  {
    if (s[i] == 58 || s[i] == 46) return i;
    i++;
  }
  return i;
}

static inline uint32_t ipv4_append(uint32_t prefix, uint8_t digit)
  _requires(prefix <= 99 && digit >= 48 && digit <= 57)
  _ensures(return == prefix * 10 + (digit - 48) && return <= 999)
{
  return prefix * 10U + (uint32_t)(digit - 48U);
}

static inline int percent_pair(int hi, int lo)
  _requires(hi >= -1 && hi <= 15 && lo >= -1 && lo <= 15)
  _ensures(return == ((hi < 0 || lo < 0) ? -1 : hi * 16 + lo))
{
  if (hi < 0 || lo < 0) return -1;
  return hi * 16 + lo;
}

/* --- HTTP/1 scans of the parser, proved against the specs below --- */

_include_pulse(FemuWireHttp1,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let ows (b: int) = b = 32 || b = 9
  let tchar (b: int) = (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b = 33 || (b >= 35 && b <= 39) ||
                       b = 42 || b = 43 || b = 45 || b = 46 || (b >= 94 && b <= 96) || b = 124 || b = 126
  let rec ows_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && ows (byte s i) then ows_end s n (i + 1) else i
  let rec token_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && tchar (byte s i) then token_end s n (i + 1) else i
  let rec ows_end_at (s: S.seq FStar.UInt8.t) (n i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> ows (byte s (FStar.SizeT.v j))) /\ (k = n \/ not (ows (byte s k))))
    (ensures ows_end s n i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (ows (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))); ows_end_at s n (i + 1) k)
  let rec token_end_at (s: S.seq FStar.UInt8.t) (n i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> tchar (byte s (FStar.SizeT.v j))) /\ (k = n \/ not (tchar (byte s k))))
    (ensures token_end s n i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (tchar (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)))); token_end_at s n (i + 1) k)
  (* RFC 9110 section 5.6.4: the bytes a quoted-string may hold and those a quoted-pair may escape. *)
  let not_qd (b: int) = (b < 32 && b <> 9) || b = 127
  (* The end of the quoted-string whose body starts at `i` (just past its closing quote), or 0. *)
  let rec qs_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then 0
    else let c = byte s i in
    if c = 34 then i + 1
    else if c = 92 then (if i + 1 >= n || not_qd (byte s (i + 1)) then 0 else qs_end s n (i + 2))
    else if not_qd c then 0
    else qs_end s n (i + 1)
  (* RFC 9112 section 7.1.1 parameters from `i`: `*( BWS ";" BWS name [ BWS "=" BWS value ] )`. *)
  let rec params (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (need_value: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i >= n then 1
    else let a = ows_end s n i in
    if a >= n || byte s a <> 59 then 0
    else let b = ows_end s n (a + 1) in
    let ne = token_end s n b in
    if ne = b then 0
    else let af = ows_end s n ne in
    if af < n && byte s af = 61 then
      (let v = ows_end s n (af + 1) in
       if v < n && byte s v = 34 then (let q = qs_end s n (v + 1) in if q <= i then 0 else params s n q need_value)
       else (let ve = token_end s n v in if ve <= i || ve = v then 0 else params s n ve need_value))
    else if need_value = 1 || ne <= i then 0
    else params s n ne need_value
  (* `params` on the bytes from `t` up to before `n`. *)
  let params_in (s: S.seq FStar.UInt8.t) (t: nat) (n: nat) (need_value: nat) : nat =
    if t <= n && n <= S.length s then params (S.slice s t (S.length s)) (n - t) 0 need_value else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_HTTP_NOT_QDTEXT(c) (((c) < 32 && (c) != 9) || (c) == 127)

/* The bytes from `start` that are spaces or tabs, as FemuWireHttp1.ows_end. */
static size_t wire_ows_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireHttp1.ows_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start))))
{
  size_t end = http1_skip_ows(p, n, start);
  _ghost_stmt(FemuWireHttp1.ows_end_at (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(end)));
  return end;
}

/* The token from `start`, as FemuWireHttp1.token_end. */
static size_t wire_token_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireHttp1.token_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start))))
{
  size_t end = http1_token_end(p, n, start);
  _ghost_stmt(FemuWireHttp1.token_end_at (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(end)));
  return end;
}

/* One step of the quoted-string at `k`: true and the next place to look, or false and the answer. */
static bool wire_qs_step(_array const uint8_t *p, size_t n, size_t k, _out size_t *next)
  _requires(k < n && n <= p._length)
  _ensures(*next <= n && (*next == 0 || k < *next))
  _ensures(return ==> (k < *next && (_Bool)_inline_pulse(FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) ==
                                                          FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(*next)))))
  _ensures(!return ==> (_Bool)_inline_pulse(FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k)) == SizeT.v $(*next)))
{
  uint8_t c = p[k];
  *next = 0U;
  if (c == 34U) {
    *next = k + 1U;
    return false;
  }
  if (c == 92U) {
    if (n - k < 2U || FEMU_HTTP_NOT_QDTEXT(p[k + 1U])) return false;
    *next = k + 2U;
    return true;
  }
  if (FEMU_HTTP_NOT_QDTEXT(c)) return false;
  *next = k + 1U;
  return true;
}

/* Index just past the RFC 9110 section 5.6.4 quoted-string that opens at `p[i]`, or 0 when it is not one. */
static size_t http1_quoted_string_end(_array const uint8_t *p, size_t n, size_t i)
  _requires(i < n && n <= p._length)
  _ensures(return == 0 || (i + 1 < return && return <= n))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i) + 1)))
{
  size_t k = i + 1U;
  size_t next = 0U;
  while (k < n)
    _invariant(i < k && k <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i) + 1) ==
                                    FemuWireHttp1.qs_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(k))))
    _decreases(n - k)
  {
    if (!wire_qs_step(p, n, k, &next)) return next;
    k = next;
  }
  return 0U;
}

/* One parameter of FemuWireHttp1.params at `i`: true and where the next one starts, or false when it is refused. */
static bool wire_param_step(_array const uint8_t *p, size_t n, size_t i, bool require_value, _out size_t *next)
  _requires(i < n && n <= p._length)
  _ensures(*next <= n)
  _ensures(return ==> (i < *next && (_Bool)_inline_pulse(FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(require_value) then 1 else 0) ==
                                                          FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) (SizeT.v $(*next)) (if $(require_value) then 1 else 0))))
  _ensures(!return ==> (_Bool)_inline_pulse(FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(require_value) then 1 else 0) == 0))
{
  *next = 0U;
  size_t semi = wire_ows_end(p, n, i);
  if (semi >= n || p[semi] != 59U) return false;
  size_t name = wire_ows_end(p, n, semi + 1U);
  size_t name_end = wire_token_end(p, n, name);
  if (name_end == name) return false;
  size_t after = wire_ows_end(p, n, name_end);
  if (after < n && p[after] == 61U) {
    size_t value = wire_ows_end(p, n, after + 1U);
    if (value < n && p[value] == 34U) {
      size_t close = http1_quoted_string_end(p, n, value);
      if (close == 0U) return false;
      *next = close;
      return true;
    }
    size_t value_end = wire_token_end(p, n, value);
    if (value_end == value) return false;
    *next = value_end;
    return true;
  }
  /* Whitespace after a name must lead to the next ";": trailing BWS is refused by the next step. */
  if (require_value) return false;
  *next = name_end;
  return true;
}

/* RFC 9112 section 7.1.1, the bytes after the chunk size:
 * `*( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`, a name being a token and a value a token or a
 * quoted-string. Transfer parameters require a value (section 7). */
static bool http1_parameters_valid(_array const uint8_t *p, size_t n, bool require_value)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) 0 (if $(require_value) then 1 else 0) = 1))
{
  size_t i = 0U;
  size_t next = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) 0 (if $(require_value) then 1 else 0) ==
                                    FemuWireHttp1.params (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (if $(require_value) then 1 else 0)))
    _decreases(n - i)
  {
    if (!wire_param_step(p, n, i, require_value, &next)) return false;
    i = next;
  }
  return true;
}

/* --- Numbers, lines and host literals of HTTP/1, proved against the specs below --- */

_include_pulse(FemuWireText,
  module S = FStar.Seq
  let byte (s: S.seq FStar.UInt8.t) (i: nat) : int = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let digit (b: int) = b >= 48 && b <= 57
  (* The bytes from i up to before j, empty when out of range. *)
  let sub (s: S.seq FStar.UInt8.t) (i j: nat) : S.seq FStar.UInt8.t = if i <= j && j <= S.length s then S.slice s i j else S.empty
  let hex (b: int) = digit b || (b >= 97 && b <= 102) || (b >= 65 && b <= 70)
  let dig (b: int) : nat = if digit b then b - 48 else if b >= 97 && b <= 102 then b - 87 else if b >= 65 && b <= 70 then b - 55 else 0
  (* The first `i` digits of `s` read in `base`, most significant first. *)
  let rec dval (s: S.seq FStar.UInt8.t) (base: pos) (i: nat) : nat = if i = 0 then 0 else base * dval s base (i - 1) + dig (byte s (i - 1))
  let rec dval_grows (s: S.seq FStar.UInt8.t) (base: pos) (i k: nat) : Lemma (requires i <= k) (ensures dval s base i <= dval s base k) (decreases k) =
    if i < k then dval_grows s base i (k - 1)
  let rec hex_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && hex (byte s i) then hex_end s n (i + 1) else i
  let rec digits_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && digit (byte s i) then digits_end s n (i + 1) else i
  let rec hex_all (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (k: nat) : Lemma
    (requires i <= k /\ k < hex_end s n i) (ensures hex (byte s k)) (decreases (k - i)) =
    if i < k then hex_all s n (i + 1) k
  let rec digits_all (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (k: nat) : Lemma
    (requires i <= k /\ k < digits_end s n i) (ensures digit (byte s k)) (decreases (k - i)) =
    if i < k then digits_all s n (i + 1) k
  let octet_value (s: S.seq FStar.UInt8.t) (i: nat) (e: nat) : nat =
    if e = i + 1 then dig (byte s i)
    else if e = i + 2 then 10 * dig (byte s i) + dig (byte s (i + 1))
    else 100 * dig (byte s i) + 10 * dig (byte s (i + 1)) + dig (byte s (i + 2))
  let digits_all_from (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Lemma
    (ensures forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < digits_end s n i ==> digit (byte s (FStar.SizeT.v j))) =
    FStar.Classical.forall_intro (FStar.Classical.move_requires (fun (j: FStar.SizeT.t) -> digits_all s n i (FStar.SizeT.v j)))
  (* The end of the IPv4 octet at `i`: one to three digits, no leading zero, at most 255; 0 when refused. *)
  let octet (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    let e = digits_end s n i in
    let v = octet_value s i e in
    if e = i || e > i + 3 || (e > i + 1 && byte s i = 48) || v > 255 then 0 else e
  (* `parts` dotted octets from `i` that end at `n`: 1, or 0 when refused. *)
  let rec ipv4_from (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (parts: nat) : Tot nat (decreases parts) =
    let e = octet s n i in
    if e = 0 || parts = 0 then 0
    else if parts = 1 then (if e = n then 1 else 0)
    else if e < n && byte s e = 46 then ipv4_from s n (e + 1) (parts - 1)
    else 0
  let rec group_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && byte s i <> 58 && byte s i <> 46 then group_end s n (i + 1) else i
  let rec group_end_at (s: S.seq FStar.UInt8.t) (n i k: nat) : Lemma
    (requires i <= k /\ k <= n /\ FStar.SizeT.fits k /\ (forall (j: FStar.SizeT.t). i <= FStar.SizeT.v j /\ FStar.SizeT.v j < k ==> (byte s (FStar.SizeT.v j) <> 58 && byte s (FStar.SizeT.v j) <> 46))
              /\ (k = n \/ byte s k = 58 \/ byte s k = 46))
    (ensures group_end s n i == k) (decreases (k - i)) =
    if i < k then (FStar.Pervasives.assert_spinoff (byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)) <> 58 && byte s (FStar.SizeT.v (FStar.SizeT.uint_to_t i)) <> 46); group_end_at s n (i + 1) k)
  let rec hex_run (s: S.seq FStar.UInt8.t) (i: nat) (e: nat) : Tot nat (decreases (if i < e then e - i else 0)) =
    if i >= e then 1 else if hex (byte s i) then hex_run s (i + 1) e else 0
  let v6_final (groups seen: nat) : nat = if seen = 1 then (if groups < 8 then 1 else 0) else (if groups = 8 then 1 else 0)
  (* The loop of an RFC 4291 text form from `pos`, with `groups` groups read and `seen` set after a double colon. *)
  let rec v6 (s: S.seq FStar.UInt8.t) (n: nat) (pos: nat) (groups: nat) (seen: nat) : Tot nat (decreases (if pos < n then n - pos else 0)) =
    if pos >= n then v6_final groups seen
    else if groups >= 8 then 0
    else let e = group_end s n pos in
    if e < n && byte s e = 46 then
      (if groups > 6 || (seen = 0 && groups <> 6) then 0
       else if ipv4_from s n pos 4 = 0 then 0
       else v6_final (groups + 2) seen)
    else if e <= pos || e > pos + 4 || hex_run s pos e = 0 then 0
    else if e = n then v6_final (groups + 1) seen
    else if e + 1 = n then 0
    else if byte s (e + 1) = 58 then
      (if seen = 1 then 0
       else if e + 2 = n then v6_final (groups + 1) 1
       else v6 s n (e + 2) (groups + 1) 1)
    else v6 s n (e + 1) (groups + 1) seen
  let ipv6 (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n < 2 || n > 45 then 0
    else if byte s 0 = 58 then (if byte s 1 <> 58 then 0 else if n = 2 then 1 else v6 s n 2 0 1)
    else v6 s n 0 0 0
  let rec zeros_or_colons (s: S.seq FStar.UInt8.t) (i: nat) (e: int) : Tot nat (decreases (if i < e then e - i else 0)) =
    if i >= e then 1 else if byte s i = 48 || byte s i = 58 then zeros_or_colons s (i + 1) e else 0
  (* The text `::1` written any way: zeros and colons, then a final `1`. *)
  let one_text (s: S.seq FStar.UInt8.t) (n: nat) : nat = if n > 0 && byte s (n - 1) = 49 && zeros_or_colons s 0 (n - 1) = 1 then 1 else 0
  let loop6 (s: S.seq FStar.UInt8.t) (n: nat) : nat = if ipv6 s n = 1 && one_text s n = 1 then 1 else 0
  let loop6_in (s: S.seq FStar.UInt8.t) (i j: nat) : nat = if i <= j && j <= S.length s then loop6 (S.slice s i (S.length s)) (j - i) else 0
  (* FemuWireText.ipv6 of the bytes from i up to before j. *)
  let ipv6_in (s: S.seq FStar.UInt8.t) (i j: nat) : nat = if i <= j && j <= S.length s then ipv6 (S.slice s i (S.length s)) (j - i) else 0
  (* The first byte `b` from `i` (or `n`). *)
  let rec find (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) (b: int) : Tot nat (decreases (if i < n then n - i else 0)) =
    if i < n && byte s i <> b then find s n (i + 1) b else i
  (* RFC 3986 unreserved and sub-delims. *)
  let reg_char (c: int) = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) ||
                          c = 33 || c = 36 || (c >= 38 && c <= 46) || c = 59 || c = 61 || c = 95 || c = 126
  let rec reg_or_colon (s: S.seq FStar.UInt8.t) (i: nat) (e: nat) : Tot nat (decreases (if i < e then e - i else 0)) =
    if i >= e then 1 else if reg_char (byte s i) || byte s i = 58 then reg_or_colon s (i + 1) e else 0
  (* IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" ) in the bytes from a up to before e. *)
  let ipvfuture (s: S.seq FStar.UInt8.t) (a: nat) (e: nat) : nat =
    if e < a + 4 || (byte s a <> 118 && byte s a <> 86) then 0
    else let k = hex_end s e (a + 1) in
    if k = a + 1 || k + 1 >= e || byte s k <> 46 then 0
    else reg_or_colon s (k + 1) e
  (* A reg-name with percent-encodings from `pos`: where it stops (a colon or `n`), or -1 when refused. *)
  let rec reg_name (s: S.seq FStar.UInt8.t) (n: nat) (pos: nat) : Tot int (decreases (if pos < n then n - pos else 0)) =
    if pos >= n then pos
    else let c = byte s pos in
    if c = 58 then pos
    else if c = 37 then (if pos + 3 > n || not (hex (byte s (pos + 1))) || not (hex (byte s (pos + 2))) then -1 else reg_name s n (pos + 3))
    else if reg_char c then reg_name s n (pos + 1)
    else -1
  (* After the host at `pos`: nothing, or a colon and digits to the end. *)
  let port_tail (s: S.seq FStar.UInt8.t) (n: nat) (pos: nat) : nat =
    if pos = n then 1 else if pos > n || byte s pos <> 58 then 0 else if digits_end s n (pos + 1) = n then 1 else 0
  (* A port from `i` up to before `j`: one or more digits worth at most 65535 (`origin_port_ok` on that part). *)
  let port_in (s: S.seq FStar.UInt8.t) (i j: nat) : nat =
    if i <= j && j <= S.length s then
      (let t = S.slice s i (S.length s) in
       if j - i > 0 && digits_end t (j - i) 0 = j - i && dval t 10 (j - i) <= 65535 then 1 else 0)
    else 0
  (* The DNS-rebinding guard on one Host value: 0 refused, 1 admitted as an IP literal, 2 a name to check (the bytes
     before the first colon). *)
  let guard (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if byte s 0 = 91 then
      (let e = find s n 1 93 in
       if e >= n || ipv6_in s 1 e <> 1 then 0
       else if e + 1 = n then 1
       else if byte s (e + 1) = 58 && port_in s (e + 2) n = 1 then 1
       else 0)
    else
      (let c = find s n 0 58 in
       if c < n && port_in s (c + 1) n <> 1 then 0
       else if ipv4_from s c 0 4 = 1 then 1
       else 2)
  let lower (b: int) : int = if b >= 65 && b <= 90 then b + 32 else b
  let is_localhost (s: S.seq FStar.UInt8.t) : nat =
    if lower (byte s 0) = 108 && lower (byte s 1) = 111 && lower (byte s 2) = 99 && lower (byte s 3) = 97 &&
       lower (byte s 4) = 108 && lower (byte s 5) = 104 && lower (byte s 6) = 111 && lower (byte s 7) = 115 &&
       lower (byte s 8) = 116 then 1 else 0
  (* The reference `authority_is_loopback` on the `n` bytes of `s`: `localhost`, 127.0.0.0/8 or `[::1]`, with an
     optional port and no userinfo. *)
  let authority (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n = 0 || find s n 0 64 < n then 0
    else if byte s 0 = 91 then
      (let e = find s n 1 93 in
       if e >= n || loop6_in s 1 e <> 1 then 0
       else if e + 1 = n then 1
       else if byte s (e + 1) = 58 && port_in s (e + 2) n = 1 then 1
       else 0)
    else
      (let c = find s n 0 58 in
       if c < n && port_in s (c + 1) n <> 1 then 0
       else if c = 9 && is_localhost s = 1 then 1
       else if ipv4_from s c 0 4 = 1 && c >= 4 && byte s 0 = 49 && byte s 1 = 50 && byte s 2 = 55 && byte s 3 = 46 then 1
       else 0)
  let authority_in (s: S.seq FStar.UInt8.t) (i j: nat) : nat = if i <= j && j <= S.length s then authority (S.slice s i (S.length s)) (j - i) else 0
  let rec no_path (s: S.seq FStar.UInt8.t) (i: nat) (e: nat) : Tot nat (decreases (if i < e then e - i else 0)) =
    if i >= e then 1 else if byte s i = 47 || byte s i = 63 || byte s i = 35 then 0 else no_path s (i + 1) e
  (* Where the authority starts after an http or https scheme and its colon and two slashes (either case for the letters), or 0. *)
  let scheme_end (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n >= 7 && lower (byte s 0) = 104 && lower (byte s 1) = 116 && lower (byte s 2) = 116 && lower (byte s 3) = 112 &&
       byte s 4 = 58 && byte s 5 = 47 && byte s 6 = 47 then 7
    else if n >= 8 && lower (byte s 0) = 104 && lower (byte s 1) = 116 && lower (byte s 2) = 116 && lower (byte s 3) = 112 &&
       lower (byte s 4) = 115 && byte s 5 = 58 && byte s 6 = 47 && byte s 7 = 47 then 8
    else 0
  (* An http or https scheme, a loopback authority and at most one final slash. *)
  let origin (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    let off = scheme_end s n in
    if n < 8 || off = 0 then 0
    else let e = (if n > off && byte s (n - 1) = 47 then n - 1 else n) in
    if no_path s off e <> 1 then 0 else authority_in s off e
  let rec field_ok (s: S.seq FStar.UInt8.t) (i: nat) (e: nat) : Tot nat (decreases (if i < e then e - i else 0)) =
    if i >= e then 1 else if (byte s i < 32 && byte s i <> 9) || byte s i = 127 then 0 else field_ok s (i + 1) e
  (* The last `b` from `lo` up to before `k`, or `hi`. *)
  let rec back_find (s: S.seq FStar.UInt8.t) (lo: nat) (k: nat) (hi: nat) (b: int) : Tot nat (decreases k) =
    if k <= lo then hi else if byte s (k - 1) = b then k - 1 else back_find s lo (k - 1) hi b
  let hexv (c: int) : int = if c >= 48 && c <= 57 then c - 48 else if c >= 97 && c <= 102 then c - 87 else if c >= 65 && c <= 70 then c - 55 else -1
  let is_chunked (s: S.seq FStar.UInt8.t) : nat =
    if lower (byte s 0) = 99 && lower (byte s 1) = 104 && lower (byte s 2) = 117 && lower (byte s 3) = 110 &&
       lower (byte s 4) = 107 && lower (byte s 5) = 101 && lower (byte s 6) = 100 then 1 else 0
  (* An IP-literal closed at `e` and its port. *)
  let bracket_host (s: S.seq FStar.UInt8.t) (n: nat) (e: nat) : nat =
    if ipv6_in s 1 e <> 1 && ipvfuture s 1 e <> 1 then 0 else port_tail s n (e + 1)
  (* RFC 9110 section 7.2 `uri-host [ ":" port ]`. *)
  let host_syntax (s: S.seq FStar.UInt8.t) (n: nat) : nat =
    if n > 0 && byte s 0 = 91 then
      (let e = find s n 1 93 in
       if e >= n then 0 else bracket_host s n e)
    else (let r = reg_name s n 0 in if r < 0 then 0 else port_tail s n r)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_WIRE_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_WIRE_HEX(c) (FEMU_WIRE_DIGIT(c) || ((c) >= 97 && (c) <= 102) || ((c) >= 65 && (c) <= 70))
#define FEMU_WIRE_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))
#define FEMU_WIRE_OWS(c) ((c) == 32 || (c) == 9)

/* The line from `p[0]` up to its CRLF, looked for in the first `max_line` bytes. `*stop` is the first CR or LF there
 * (or where the look stopped); the answer is `FEMU_WIRE_OK` (0) when a CRLF is there, `FEMU_WIRE_NEED_MORE` (1)
 * while it may still arrive, and `FEMU_WIRE_ERR_BAD_REQUEST` (5) for a bare CR or LF or a line too long. */
static uint32_t wire_crlf_line_from(_array const uint8_t *p, size_t len, size_t max_line, size_t start, _out size_t *stop)
  _requires(len <= p._length && start <= len && start <= max_line)
  _requires(_forall(size_t j, j < start ==> (p[j] != 13 && p[j] != 10)))
  _ensures(*stop <= len && *stop <= max_line)
  _ensures(_forall(size_t j, j < *stop ==> (p[j] != 13 && p[j] != 10)))
  _ensures((*stop < len && *stop < max_line) ==> (p[*stop] == 13 || p[*stop] == 10))
  _ensures(return == ((*stop < len && *stop < max_line)
                        ? (p[*stop] == 10 ? 5 : (*stop + 1 == len ? 1 : (p[*stop + 1] == 10 ? 0 : 5)))
                        : (len >= max_line ? 5 : 1)))
{
  size_t lim = len < max_line ? len : max_line;
  size_t i = start;
  *stop = 0U;
  while (i < lim)
    _invariant(i <= lim && lim == (len < max_line ? len : max_line) && len <= p._length)
    _invariant(_forall(size_t j, j < i ==> (p[j] != 13 && p[j] != 10)))
    _decreases(lim - i)
  {
    if (p[i] == 13U || p[i] == 10U) {
      *stop = i;
      if (p[i] == 10U) return 5U;
      if (len - i < 2U) return 1U;
      if (p[i + 1U] != 10U) return 5U;
      return 0U;
    }
    i = i + 1U;
  }
  *stop = i;
  return len >= max_line ? 5U : 1U;
}

static uint32_t wire_crlf_line(const uint8_t *p, size_t len, size_t max_line, size_t *stop) {
  size_t i = 0U;
#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)
  size_t lim = len < max_line ? len : max_line;
  while (lim - i >= 16U) {
    uint32_t hit = femu_simd_first_cr_or_lf16(p + i);
    i += hit;
    if (hit < 16U) break;
  }
#endif
  return wire_crlf_line_from(p, len, max_line, i, stop);
}

/* The hexadecimal digits from `start`, as FemuWireText.hex_end. */
static size_t wire_hex_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.hex_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.hex_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) == FemuWireText.hex_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
    _decreases(n - i)
  {
    if (!FEMU_WIRE_HEX(p[i])) return i;
    i = i + 1U;
  }
  return i;
}

/* The chunk size at the start of a line: `*digits` hexadecimal digits worth `*size`; false when the value passes 64
 * bits. */
static bool wire_chunk_size(_array const uint8_t *line, size_t len, _out size_t *digits, _out uint64_t *size)
  _requires(len <= line._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(*digits) == FemuWireText.hex_end (reveal val_line) (SizeT.v $(len)) 0))
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.dval (reveal val_line) 16 (FemuWireText.hex_end (reveal val_line) (SizeT.v $(len)) 0) <= 18446744073709551615))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*size) == FemuWireText.dval (reveal val_line) 16 (SizeT.v $(*digits))))
{
  size_t end = wire_hex_end(line, len, 0U);
  size_t i = 0U;
  uint64_t acc = 0U;
  *digits = end;
  *size = 0U;
  while (i < end)
    _invariant(i <= end && end <= len && len <= line._length)
    _invariant((_Bool)_inline_pulse(SizeT.v $(end) == FemuWireText.hex_end (reveal val_line) (SizeT.v $(len)) 0))
    _invariant(*digits == end)
    _invariant((_Bool)_inline_pulse(UInt64.v $(acc) == FemuWireText.dval (reveal val_line) 16 (SizeT.v $(i))))
    _decreases(end - i)
  {
    uint8_t c = line[i];
    _ghost_stmt(FemuWireText.hex_all (reveal val_line) (SizeT.v $(len)) 0 (SizeT.v $(i)));
    if (!wire_append_16(acc, (uint64_t)hex_digit_value(c), &acc)) {
      _ghost_stmt(FemuWireText.dval_grows (reveal val_line) 16 (SizeT.v $(i) + 1) (SizeT.v $(end)));
      return false;
    }
    i = i + 1U;
  }
  *size = acc;
  return true;
}

/* Where a chunked body's walk starts: the saved chunk-size line `line` when the resume was made for this same input
 * (`same_input`: the same first byte; no longer then than now; the body at the same offset; the same limit) and that
 * line lies within the body now, else 0, the body's start. */
static size_t wire_chunk_resume_line(bool same_input, size_t seen, size_t len, size_t body_at_then, size_t body_at,
                                     size_t max_then, size_t max_body, size_t line)
  _requires(body_at <= len)
  _ensures(return == ((same_input && seen <= len && body_at_then == body_at && max_then == max_body &&
                       line <= len - body_at) ? line : 0))
  _ensures(return <= len - body_at)
{
  if (!same_input || seen > len || body_at_then != body_at || max_then != max_body) return 0U;
  if (line > len - body_at) return 0U;
  return line;
}

/* The decimal digits from `start`, as FemuWireText.digits_end. */
static inline size_t wire_digits_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) == FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
    _decreases(n - i)
  {
    if (!FEMU_WIRE_DIGIT(p[i])) return i;
    i = i + 1U;
  }
  return i;
}

/* RFC 9110 section 8.6 `1*DIGIT` as a 64-bit number: true and the value when every byte is a digit and the value
 * fits. */
static inline bool wire_decimal_u64(_array const uint8_t *p, size_t n, _out uint64_t *value)
  _requires(n <= p._length)
  _ensures(return == (n > 0 && (_Bool)_inline_pulse(FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) 0 = SizeT.v $(n) &&
                                                    FemuWireText.dval (reveal val_p) 10 (SizeT.v $(n)) <= 18446744073709551615)))
  _ensures(return ==> (_Bool)_inline_pulse(UInt64.v $(*value) == FemuWireText.dval (reveal val_p) 10 (SizeT.v $(n))))
{
  *value = 0U;
  if (n == 0U || wire_digits_end(p, n, 0U) != n) return false;
  size_t i = 0U;
  uint64_t acc = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) 0 = SizeT.v $(n)))
    _invariant((_Bool)_inline_pulse(UInt64.v $(acc) == FemuWireText.dval (reveal val_p) 10 (SizeT.v $(i))))
    _decreases(n - i)
  {
    _ghost_stmt(FemuWireText.digits_all (reveal val_p) (SizeT.v $(n)) 0 (SizeT.v $(i)));
    if (!wire_append_10(acc, (uint64_t)(p[i] - 48U), &acc)) {
      _ghost_stmt(FemuWireText.dval_grows (reveal val_p) 10 (SizeT.v $(i) + 1) (SizeT.v $(n)));
      return false;
    }
    i = i + 1U;
  }
  *value = acc;
  return true;
}

/* The port of the reference's `authority_is_loopback` (`valid_port`, 6947f3617): one or more ASCII digits (any number
 * of leading zeros) whose value is at most 65535. A leading `+`, which `u16::from_str` alone takes, is refused as the
 * URL standard refuses it. */
static bool origin_port_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (n > 0 && (_Bool)_inline_pulse(FemuWireText.digits_end (reveal val_p) (SizeT.v $(n)) 0 = SizeT.v $(n) &&
                                                    FemuWireText.dval (reveal val_p) 10 (SizeT.v $(n)) <= 65535)))
{
  uint64_t value = 0U;
  if (!wire_decimal_u64(p, n, &value)) {
    _ghost_stmt(FemuWireText.dval_grows (reveal val_p) 10 0 0);
    return false;
  }
  return value <= 65535U;
}

/* The end of `p[start, end)` with trailing spaces and tabs dropped. */
static inline size_t wire_ows_trim_end(_array const uint8_t *p, size_t start, size_t end)
  _requires(start <= end && end <= p._length)
  _ensures(start <= return && return <= end)
  _ensures(return > start ==> !FEMU_WIRE_OWS(p[return - 1]))
  _ensures(_forall(size_t j, (return <= j && j < end) ==> FEMU_WIRE_OWS(p[j])))
{
  size_t e = end;
  while (e > start)
    _invariant(start <= e && e <= end && end <= p._length)
    _invariant(_forall(size_t j, (e <= j && j < end) ==> FEMU_WIRE_OWS(p[j])))
    _decreases(e - start)
  {
    if (!FEMU_WIRE_OWS(p[e - 1U])) return e;
    e = e - 1U;
  }
  return e;
}

/* Whether the first `n` bytes of `a` and `b` are equal once ASCII capitals are lowered. */
static inline bool wire_ascii_ieq(_array const uint8_t *a, _array const uint8_t *b, size_t n)
  _requires(n <= a._length && n <= b._length)
  _ensures(return == _forall(size_t j, j < n ==> FEMU_WIRE_LOWER(a[j]) == FEMU_WIRE_LOWER(b[j])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a._length && n <= b._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_WIRE_LOWER(a[j]) == FEMU_WIRE_LOWER(b[j])))
    _decreases(n - i)
  {
    if (ascii_tolower(a[i]) != ascii_tolower(b[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* The value of the one to three digits `p[i, e)`, as FemuWireText.octet_value. */
static uint32_t wire_octet_value(_array const uint8_t *p, size_t i, size_t e)
  _requires(i < e && e <= i + 3 && e <= p._length)
  _requires(_forall(size_t j, (i <= j && j < e) ==> FEMU_WIRE_DIGIT(p[j])))
  _ensures(return <= 999)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == FemuWireText.octet_value (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e))))
{
  uint32_t v0 = ipv4_append(0U, p[i]);
  if (e - i == 1U) return v0;
  uint32_t v1 = ipv4_append(v0, p[i + 1U]);
  if (e - i == 2U) return v1;
  return ipv4_append(v1, p[i + 2U]);
}

/* The IPv4 octet at `i`, as FemuWireText.octet: where it ends, or 0. */
static size_t wire_ipv4_octet(_array const uint8_t *p, size_t n, size_t i)
  _requires(i <= n && n <= p._length)
  _ensures(return == 0 || (i < return && return <= n))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.octet (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i))))
{
  size_t e = wire_digits_end(p, n, i);
  if (e == i || e - i > 3U) return 0U;
  _ghost_stmt(FemuWireText.digits_all (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (SizeT.v $(i)));
  _ghost_stmt(FemuWireText.digits_all_from (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)));
  uint32_t v = wire_octet_value(p, i, e);
  if ((e - i > 1U && p[i] == 48U) || v > 255U) return 0U;
  return e;
}

/* Strict Rust `std::net::Ipv4Addr::from_str` on `p[start, n)`: four decimal octets (no octal `010`, no hex `0x`). */
static bool wire_ipv4_ok(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.ipv4_from (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) 4 = 1))
{
  size_t pos = start;
  uint32_t parts = 4U;
  while (parts > 1U)
    _invariant(start <= pos && pos <= n && n <= p._length && parts >= 1 && parts <= 4)
    _invariant((_Bool)_inline_pulse(FemuWireText.ipv4_from (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) 4 ==
                                    FemuWireText.ipv4_from (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) (UInt32.v $(parts))))
    _decreases(parts)
  {
    size_t e = wire_ipv4_octet(p, n, pos);
    if (e == 0U || e >= n || p[e] != 46U) return false;
    pos = e + 1U;
    parts = parts - 1U;
  }
  return wire_ipv4_octet(p, n, pos) == n && n > pos;
}

/* Whether every byte of `p[i, e)` is a hexadecimal digit, as FemuWireText.hex_run. */
static bool wire_all_hex(_array const uint8_t *p, size_t i, size_t e)
  _requires(i <= e && e <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.hex_run (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) = 1))
{
  size_t k = i;
  while (k < e)
    _invariant(i <= k && k <= e && e <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.hex_run (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) == FemuWireText.hex_run (reveal val_p) (SizeT.v $(k)) (SizeT.v $(e))))
    _decreases(e - k)
  {
    if (!FEMU_WIRE_HEX(p[k])) return false;
    k = k + 1U;
  }
  return true;
}

/* The end of the IPv6 group at `start`, as FemuWireText.group_end. */
static size_t wire_ipv6_group_end(_array const uint8_t *p, size_t n, size_t start)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.group_end (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start))))
{
  size_t end = ipv6_group_end(p, n, start);
  _ghost_stmt(FemuWireText.group_end_at (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(end)));
  return end;
}

/* The answer of FemuWireText.v6_final. */
static uint32_t wire_ipv6_final(uint32_t groups, uint32_t seen)
  _requires(seen <= 1)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == FemuWireText.v6_final (UInt32.v $(groups)) (UInt32.v $(seen))))
{
  if (seen == 1U) return groups < 8U ? 1U : 0U;
  return groups == 8U ? 1U : 0U;
}

/* One group of an RFC 4291 text form at `pos`: the answer (0 or 1) of FemuWireText.v6, or 2 and the state to go on
 * from. */
static uint32_t wire_ipv6_step(_array const uint8_t *p, size_t n, size_t pos, uint32_t groups, uint32_t seen,
                               _out size_t *next, _out uint32_t *next_groups, _out uint32_t *next_seen)
  _requires(pos < n && n <= p._length && groups <= 8 && seen <= 1)
  _ensures(return <= 2 && *next_groups <= 8 && *next_seen <= 1 && *next <= n)
  _ensures(return == 2 ==> (pos < *next && (_Bool)_inline_pulse(FemuWireText.v6 (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) (UInt32.v $(groups)) (UInt32.v $(seen)) ==
                                                               FemuWireText.v6 (reveal val_p) (SizeT.v $(n)) (SizeT.v $(*next)) (UInt32.v $(*next_groups)) (UInt32.v $(*next_seen)))))
  _ensures(return < 2 ==> (_Bool)_inline_pulse(UInt32.v $(return) == FemuWireText.v6 (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) (UInt32.v $(groups)) (UInt32.v $(seen))))
{
  *next = 0U;
  *next_groups = 0U;
  *next_seen = 0U;
  if (groups >= 8U) return 0U;
  size_t e = wire_ipv6_group_end(p, n, pos);
  if (e < n && p[e] == 46U) {
    /* A dot starts the IPv4 case. The dotted quad must consume the entire tail. */
    if (groups > 6U || (seen == 0U && groups != 6U)) return 0U;
    if (!wire_ipv4_ok(p, n, pos)) return 0U;
    return wire_ipv6_final(groups + 2U, seen);
  }
  if (e == pos || e - pos > 4U || !wire_all_hex(p, pos, e)) return 0U;
  if (e == n) return wire_ipv6_final(groups + 1U, seen);
  /* `p[e]` is a colon; a trailing single colon is invalid. */
  if (n - e < 2U) return 0U;
  if (p[e + 1U] == 58U) {
    if (seen == 1U) return 0U;
    if (n - e == 2U) return wire_ipv6_final(groups + 1U, 1U);
    *next = e + 2U;
    *next_groups = groups + 1U;
    *next_seen = 1U;
    return 2U;
  }
  *next = e + 1U;
  *next_groups = groups + 1U;
  *next_seen = seen;
  return 2U;
}

/* Strict RFC 4291 IPv6 literal parser matching Rust `std::net::Ipv6Addr::from_str`, as FemuWireText.ipv6. */
static bool is_strict_ipv6(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.ipv6 (reveal val_p) (SizeT.v $(n)) = 1))
{
  if (n < 2U || n > 45U) return false;
  size_t pos = 0U;
  uint32_t groups = 0U;
  uint32_t seen = 0U;
  if (p[0] == 58U) {
    if (p[1] != 58U) return false;
    if (n == 2U) return true; /* `"::"` */
    pos = 2U;
    seen = 1U;
  }
  size_t next = 0U;
  uint32_t next_groups = 0U;
  uint32_t next_seen = 0U;
  while (pos < n)
    _invariant(pos <= n && n <= p._length && groups <= 8 && seen <= 1)
    _invariant((_Bool)_inline_pulse(FemuWireText.ipv6 (reveal val_p) (SizeT.v $(n)) ==
                                    FemuWireText.v6 (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) (UInt32.v $(groups)) (UInt32.v $(seen))))
    _decreases(n - pos)
  {
    uint32_t r = wire_ipv6_step(p, n, pos, groups, seen, &next, &next_groups, &next_seen);
    if (r != 2U) return r == 1U;
    pos = next;
    groups = next_groups;
    seen = next_seen;
  }
  return wire_ipv6_final(groups, seen) == 1U;
}

/* After `is_strict_ipv6`, whether the text is `::1` written any way: every byte but the last a `0` or a colon and the
 * last a `1`, so that every group is 0 but the last, which is 1 and stands at position 7. */
static bool wire_ipv6_text_is_one(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.one_text (reveal val_p) (SizeT.v $(n)) = 1))
{
  if (n == 0U || p[n - 1U] != 49U) return false;
  size_t i = 0U;
  while (i + 1U < n)
    _invariant(i < n && n <= p._length && p[n - 1] == 49)
    _invariant((_Bool)_inline_pulse(FemuWireText.zeros_or_colons (reveal val_p) 0 (SizeT.v $(n) - 1) == FemuWireText.zeros_or_colons (reveal val_p) (SizeT.v $(i)) (SizeT.v $(n) - 1)))
    _decreases(n - i)
  {
    if (p[i] != 48U && p[i] != 58U) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether an IPv6 literal is the loopback address `::1` (in any RFC 4291 text form, including `0:0:0:0:0:0:0:1`; a
 * dotted-quad tail such as `::ffff:127.0.0.1` is not, as in `Ipv6Addr::is_loopback`). */
static bool is_ipv6_loopback_literal(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.loop6 (reveal val_p) (SizeT.v $(n)) = 1))
{
  if (!is_strict_ipv6(p, n)) return false;
  return wire_ipv6_text_is_one(p, n);
}

#define FEMU_WIRE_REG_CHAR(c) (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || \
                               (c) == 33 || (c) == 36 || ((c) >= 38 && (c) <= 46) || (c) == 59 || (c) == 61 || (c) == 95 || (c) == 126)

/* The first `b` from `start`, as FemuWireText.find. */
static size_t wire_find(_array const uint8_t *p, size_t n, size_t start, uint8_t b)
  _requires(start <= n && n <= p._length)
  _ensures(start <= return && return <= n)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.find (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) (UInt8.v $(b))))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.find (reveal val_p) (SizeT.v $(n)) (SizeT.v $(start)) (UInt8.v $(b)) == FemuWireText.find (reveal val_p) (SizeT.v $(n)) (SizeT.v $(i)) (UInt8.v $(b))))
    _decreases(n - i)
  {
    if (p[i] == b) return i;
    i = i + 1U;
  }
  return i;
}

/* Whether every byte from `i` up to before `e` is unreserved, a sub-delim or a colon. */
static bool wire_reg_or_colon(_array const uint8_t *p, size_t i, size_t e)
  _requires(i <= e && e <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.reg_or_colon (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) = 1))
{
  size_t k = i;
  while (k < e)
    _invariant(i <= k && k <= e && e <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.reg_or_colon (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) == FemuWireText.reg_or_colon (reveal val_p) (SizeT.v $(k)) (SizeT.v $(e))))
    _decreases(e - k)
  {
    if (!FEMU_WIRE_REG_CHAR(p[k]) && p[k] != 58U) return false;
    k = k + 1U;
  }
  return true;
}

/* RFC 3986 IPvFuture in the bytes from `a` up to before `e`, as FemuWireText.ipvfuture. */
static bool wire_ipvfuture_ok(_array const uint8_t *p, size_t a, size_t e)
  _requires(a <= e && e <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.ipvfuture (reveal val_p) (SizeT.v $(a)) (SizeT.v $(e)) = 1))
{
  if (e - a < 4U || (p[a] != 118U && p[a] != 86U)) return false;
  size_t k = wire_hex_end(p, e, a + 1U);
  if (k == a + 1U || e - k < 2U || p[k] != 46U) return false;
  return wire_reg_or_colon(p, k + 1U, e);
}

/* One step of a reg-name at `pos`: 0 when refused, 1 when it stops here, 2 and the next place to look. */
static uint32_t wire_reg_name_step(_array const uint8_t *p, size_t n, size_t pos, _out size_t *next)
  _requires(pos < n && n <= p._length)
  _ensures(return <= 2 && *next <= n)
  _ensures(return == 2 ==> (pos < *next && (_Bool)_inline_pulse(FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) ==
                                                               FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) (SizeT.v $(*next)))))
  _ensures(return == 1 ==> (_Bool)_inline_pulse(FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) == SizeT.v $(pos)))
  _ensures(return == 0 ==> (_Bool)_inline_pulse(FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) < 0))
{
  uint8_t c = p[pos];
  *next = 0U;
  if (c == 58U) return 1U;
  if (c == 37U) {
    if (n - pos < 3U || !host_hexdig(p[pos + 1U]) || !host_hexdig(p[pos + 2U])) return 0U;
    *next = pos + 3U;
    return 2U;
  }
  if (!host_reg_char(c)) return 0U;
  *next = pos + 1U;
  return 2U;
}

/* After the host at `pos`: nothing, or a colon and digits to the end, as FemuWireText.port_tail. */
static bool wire_port_tail_ok(_array const uint8_t *p, size_t n, size_t pos)
  _requires(pos <= n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.port_tail (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos)) = 1))
{
  if (pos == n) return true;
  if (p[pos] != 58U) return false;
  return wire_digits_end(p, n, pos + 1U) == n;
}

/* A reg-name host and its port, as FemuWireText.host_syntax outside brackets. */
static bool wire_reg_host_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) 0 >= 0 &&
                                          FemuWireText.port_tail (reveal val_p) (SizeT.v $(n)) (FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) 0) = 1))
{
  size_t pos = 0U;
  size_t next = 0U;
  while (pos < n)
    _invariant(pos <= n && n <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) 0 == FemuWireText.reg_name (reveal val_p) (SizeT.v $(n)) (SizeT.v $(pos))))
    _decreases(n - pos)
  {
    uint32_t r = wire_reg_name_step(p, n, pos, &next);
    if (r == 0U) return false;
    if (r == 1U) return wire_port_tail_ok(p, n, pos);
    pos = next;
  }
  return wire_port_tail_ok(p, n, pos);
}

/* An IPv6 or IPvFuture literal from `p[1]` up to the `]` at `e`, then its port, as FemuWireText.bracket_host. */
static bool wire_bracket_host_ok(_array const uint8_t *p, size_t n, size_t e)
  _requires(1 <= e && e < n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.bracket_host (reveal val_p) (SizeT.v $(n)) (SizeT.v $(e)) = 1))
{
  bool literal = is_strict_ipv6(p + 1, e - 1U);
  if (!literal) literal = wire_ipvfuture_ok(p, 1U, e);
  if (!literal) return false;
  return wire_port_tail_ok(p, n, e + 1U);
}

/* RFC 9110 section 7.2 and RFC 3986 section 3.2.2: whether the bytes are `uri-host [ ":" port ]`, as
 * FemuWireText.host_syntax. */
static bool wire_host_syntax_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.host_syntax (reveal val_p) (SizeT.v $(n)) = 1))
{
  if (n == 0U || p[0] != 91U) return wire_reg_host_ok(p, n);
  size_t e = wire_find(p, n, 1U, 93U);
  if (e >= n) return false;
  return wire_bracket_host_ok(p, n, e);
}


/* After `]` at `e`: nothing, or a colon and a port up to 65535 (the bracketed case of FemuWireText.guard). */
static uint32_t wire_guard_bracket(_array const uint8_t *p, size_t n, size_t e)
  _requires(1 <= e && e < n && n <= p._length)
  _ensures(return <= 1)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) ==
             (if FemuWireText.ipv6_in (reveal val_p) 1 (SizeT.v $(e)) <> 1 then 0
              else if SizeT.v $(e) + 1 = SizeT.v $(n) then 1
              else if FemuWireText.byte (reveal val_p) (SizeT.v $(e) + 1) = 58 && FemuWireText.port_in (reveal val_p) (SizeT.v $(e) + 2) (SizeT.v $(n)) = 1 then 1
              else 0)))
{
  if (!is_strict_ipv6(p + 1, e - 1U)) return 0U;
  if (n - e == 1U) return 1U;
  if (p[e + 1U] != 58U) return 0U;
  return origin_port_ok(p + (e + 2U), n - e - 2U) ? 1U : 0U;
}

/* The unbracketed case of FemuWireText.guard, with the colon at `c` (or `n`). */
static uint32_t wire_guard_name(_array const uint8_t *p, size_t n, size_t c)
  _requires(c <= n && n <= p._length)
  _ensures(return <= 2)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) ==
             (if SizeT.v $(c) < SizeT.v $(n) && FemuWireText.port_in (reveal val_p) (SizeT.v $(c) + 1) (SizeT.v $(n)) <> 1 then 0
              else if FemuWireText.ipv4_from (reveal val_p) (SizeT.v $(c)) 0 4 = 1 then 1
              else 2)))
{
  if (c < n && !origin_port_ok(p + (c + 1U), n - c - 1U)) return 0U;
  if (wire_ipv4_ok(p, c, 0U)) return 1U;
  return 2U;
}

/* The DNS-rebinding guard on one Host value, as FemuWireText.guard: 0 refused, 1 admitted as an IP literal, 2 a name
 * whose `*host_len` bytes before the first colon the policy decides. */
static uint32_t wire_host_guard_literal(_array const uint8_t *p, size_t n, _out size_t *host_len)
  _requires(0 < n && n <= p._length)
  _ensures(return <= 2)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == FemuWireText.guard (reveal val_p) (SizeT.v $(n))))
  _ensures(return == 2 ==> (_Bool)_inline_pulse(SizeT.v $(*host_len) == FemuWireText.find (reveal val_p) (SizeT.v $(n)) 0 58))
{
  *host_len = 0U;
  if (p[0] == 91U) {
    size_t e = wire_find(p, n, 1U, 93U);
    if (e >= n) return 0U;
    return wire_guard_bracket(p, n, e);
  }
  size_t c = wire_find(p, n, 0U, 58U);
  *host_len = c;
  return wire_guard_name(p, n, c);
}


#define FEMU_WIRE_LOWER_IS(c, l) (FEMU_WIRE_LOWER(c) == (l))

/* Whether the first nine bytes are `localhost` in any case, as FemuWireText.is_localhost. */
static bool wire_is_localhost(_array const uint8_t *p)
  _requires(p._length >= 9)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.is_localhost (reveal val_p) = 1))
{
  return FEMU_WIRE_LOWER_IS(p[0], 108) && FEMU_WIRE_LOWER_IS(p[1], 111) && FEMU_WIRE_LOWER_IS(p[2], 99) &&
         FEMU_WIRE_LOWER_IS(p[3], 97) && FEMU_WIRE_LOWER_IS(p[4], 108) && FEMU_WIRE_LOWER_IS(p[5], 104) &&
         FEMU_WIRE_LOWER_IS(p[6], 111) && FEMU_WIRE_LOWER_IS(p[7], 115) && FEMU_WIRE_LOWER_IS(p[8], 116);
}

/* `[::1]` closed at `e`, then nothing or a port (the bracketed case of FemuWireText.authority). */
static bool wire_loopback_bracket(_array const uint8_t *p, size_t n, size_t e)
  _requires(1 <= e && e < n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(
             FemuWireText.loop6_in (reveal val_p) 1 (SizeT.v $(e)) = 1 &&
             (SizeT.v $(e) + 1 = SizeT.v $(n) ||
              (FemuWireText.byte (reveal val_p) (SizeT.v $(e) + 1) = 58 && FemuWireText.port_in (reveal val_p) (SizeT.v $(e) + 2) (SizeT.v $(n)) = 1))))
{
  if (!is_ipv6_loopback_literal(p + 1, e - 1U)) return false;
  if (n - e == 1U) return true;
  if (p[e + 1U] != 58U) return false;
  return origin_port_ok(p + (e + 2U), n - e - 2U);
}

/* `localhost` or 127.0.0.0/8 before the colon at `c` (or `n`), then nothing or a port. */
static bool wire_loopback_name(_array const uint8_t *p, size_t n, size_t c)
  _requires(c <= n && n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(
             (SizeT.v $(c) = SizeT.v $(n) || FemuWireText.port_in (reveal val_p) (SizeT.v $(c) + 1) (SizeT.v $(n)) = 1) &&
             ((SizeT.v $(c) = 9 && FemuWireText.is_localhost (reveal val_p) = 1) ||
              (FemuWireText.ipv4_from (reveal val_p) (SizeT.v $(c)) 0 4 = 1 && SizeT.v $(c) >= 4 &&
               FemuWireText.byte (reveal val_p) 0 = 49 && FemuWireText.byte (reveal val_p) 1 = 50 &&
               FemuWireText.byte (reveal val_p) 2 = 55 && FemuWireText.byte (reveal val_p) 3 = 46))))
{
  if (c < n && !origin_port_ok(p + (c + 1U), n - c - 1U)) return false;
  if (c == 9U && wire_is_localhost(p)) return true;
  if (!wire_ipv4_ok(p, c, 0U)) return false;
  return c >= 4U && p[0] == 49U && p[1] == 50U && p[2] == 55U && p[3] == 46U;
}

/* The reference's `authority_is_loopback`, as FemuWireText.authority. */
static bool authority_is_loopback_strict(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.authority (reveal val_p) (SizeT.v $(n)) = 1))
{
  if (n == 0U || wire_find(p, n, 0U, 64U) < n) return false;
  if (p[0] == 91U) {
    size_t e = wire_find(p, n, 1U, 93U);
    if (e >= n) return false;
    return wire_loopback_bracket(p, n, e);
  }
  return wire_loopback_name(p, n, wire_find(p, n, 0U, 58U));
}

/* Whether no byte from `i` up to before `e` is `/`, `?` or `#`. */
static bool wire_no_path(_array const uint8_t *p, size_t i, size_t e)
  _requires(i <= e && e <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.no_path (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) = 1))
{
  size_t k = i;
  while (k < e)
    _invariant(i <= k && k <= e && e <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.no_path (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) == FemuWireText.no_path (reveal val_p) (SizeT.v $(k)) (SizeT.v $(e))))
    _decreases(e - k)
  {
    if (p[k] == 47U || p[k] == 63U || p[k] == 35U) return false;
    k = k + 1U;
  }
  return true;
}

/* Where the authority of `http://` or `https://` starts, or 0, as FemuWireText.scheme_end. */
static size_t wire_scheme_end(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.scheme_end (reveal val_p) (SizeT.v $(n))))
{
  if (n < 7U || !FEMU_WIRE_LOWER_IS(p[0], 104) || !FEMU_WIRE_LOWER_IS(p[1], 116) || !FEMU_WIRE_LOWER_IS(p[2], 116) ||
      !FEMU_WIRE_LOWER_IS(p[3], 112)) return 0U;
  if (p[4] == 58U && p[5] == 47U && p[6] == 47U) return 7U;
  if (n >= 8U && FEMU_WIRE_LOWER_IS(p[4], 115) && p[5] == 58U && p[6] == 47U && p[7] == 47U) return 8U;
  return 0U;
}

/* `http(s)://<loopback authority>[/]`, as FemuWireText.origin. */
static bool wire_origin_loopback(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.origin (reveal val_p) (SizeT.v $(n)) = 1))
{
  size_t off = wire_scheme_end(p, n);
  if (n < 8U || off == 0U) return false;
  size_t e = (n > off && p[n - 1U] == 47U) ? n - 1U : n;
  if (!wire_no_path(p, off, e)) return false;
  return authority_is_loopback_strict(p + off, e - off);
}


/* Whether the first `n` bytes of `p` are the first `n` bytes of `pre`. */
static bool wire_prefix_matches(_array const uint8_t *p, size_t n, _array const uint8_t *pre)
  _requires(n <= p._length && n <= pre._length)
  _ensures(return == _forall(size_t j, j < n ==> p[j] == pre[j]))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= p._length && n <= pre._length)
    _invariant(_forall(size_t j, j < i ==> p[j] == pre[j]))
    _decreases(n - i)
  {
    if (p[i] != pre[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* What a connection's first bytes are (`femu_conn_proto_t`), given the 24-byte HTTP/2 preface `pre`: 0 when more
 * is needed (nothing yet, or still a prefix of the preface), 1 the preface, 3 a refused `PRI *` or a first byte that
 * is not an upper-case letter, 2 HTTP/1. */
static uint32_t wire_sniff_proto(_array const uint8_t *p, size_t n, _array const uint8_t *pre)
  _requires(n <= p._length && pre._length == 24)
  _ensures(return <= 3)
  _ensures(n == 0 ==> return == 0)
  _ensures((n > 0 && _forall(size_t j, (j < n && j < 24) ==> p[j] == pre[j])) ==> return == (n >= 24 ? 1 : 0))
  _ensures((n > 0 && !_forall(size_t j, (j < n && j < 24) ==> p[j] == pre[j])) ==>
           ((n >= 5 && _forall(size_t j, j < 5 ==> p[j] == pre[j])) ==> return == 3))
  _ensures((n > 0 && !_forall(size_t j, (j < n && j < 24) ==> p[j] == pre[j]) && n < 5) ==>
           return == ((p[0] < 65 || p[0] > 90) ? 3 : 2))
  _ensures((n >= 5 && !_forall(size_t j, (j < n && j < 24) ==> p[j] == pre[j]) && !_forall(size_t j, j < 5 ==> p[j] == pre[j])) ==>
           return == ((p[0] < 65 || p[0] > 90) ? 3 : 2))
{
  if (n == 0U) return 0U;
  size_t m = n < 24U ? n : 24U;
  if (wire_prefix_matches(p, m, pre)) return n >= 24U ? 1U : 0U;
  if (n >= 5U && wire_prefix_matches(p, 5U, pre)) return 3U;
  if (p[0] < 65U || p[0] > 90U) return 3U;
  return 2U;
}

/* Whether no byte from `i` up to before `e` is a control character other than tab (a field value, RFC 9110
 * section 5.5). */
static bool wire_field_value_ok(_array const uint8_t *p, size_t i, size_t e)
  _requires(i <= e && e <= p._length)
  _ensures(return == (_Bool)_inline_pulse(FemuWireText.field_ok (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) = 1))
{
  size_t k = i;
  while (k < e)
    _invariant(i <= k && k <= e && e <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.field_ok (reveal val_p) (SizeT.v $(i)) (SizeT.v $(e)) == FemuWireText.field_ok (reveal val_p) (SizeT.v $(k)) (SizeT.v $(e))))
    _decreases(e - k)
  {
    if ((p[k] < 32U && p[k] != 9U) || p[k] == 127U) return false;
    k = k + 1U;
  }
  return true;
}

/* Whether a trailer field line of `n` bytes is `token ":" value` with a value free of control characters. */
static bool wire_trailer_line_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(
             (let c = FemuWireText.find (reveal val_p) (SizeT.v $(n)) 0 58 in
              c < SizeT.v $(n) && c > 0 && FemuWireHttp1.token_end (reveal val_p) (SizeT.v $(n)) 0 = c &&
              FemuWireText.field_ok (reveal val_p) (c + 1) (SizeT.v $(n)) = 1)))
{
  size_t colon = wire_find(p, n, 0U, 58U);
  if (colon >= n || colon == 0U) return false;
  if (wire_token_end(p, n, 0U) != colon) return false;
  return wire_field_value_ok(p, colon + 1U, n);
}

/* The last `b` from `lo` up to before `hi`, searched from the end, or `hi` when there is none, as
 * FemuWireText.back_find. */
static size_t wire_back_find(_array const uint8_t *p, size_t lo, size_t hi, uint8_t b)
  _requires(lo <= hi && hi <= p._length)
  _ensures(return == hi || (lo <= return && return < hi && p[return] == b))
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireText.back_find (reveal val_p) (SizeT.v $(lo)) (SizeT.v $(hi)) (SizeT.v $(hi)) (UInt8.v $(b))))
{
  size_t k = hi;
  while (k > lo)
    _invariant(lo <= k && k <= hi && hi <= p._length)
    _invariant((_Bool)_inline_pulse(FemuWireText.back_find (reveal val_p) (SizeT.v $(lo)) (SizeT.v $(hi)) (SizeT.v $(hi)) (UInt8.v $(b)) ==
                                    FemuWireText.back_find (reveal val_p) (SizeT.v $(lo)) (SizeT.v $(k)) (SizeT.v $(hi)) (UInt8.v $(b))))
    _decreases(k)
  {
    if (p[k - 1U] == b) return k - 1U;
    k = k - 1U;
  }
  return hi;
}

/* One element of a path segment at `k` (before `e`): 0 with the byte and its width (1, or 3 for `%XX`), 10 for a
 * cut or non-hex escape, 11 for an escaped slash, 4 for an escaped NUL. */
static uint32_t wire_path_byte(_array const uint8_t *p, size_t k, size_t e, _out uint8_t *byte, _out size_t *width)
  _requires(k < e && e <= p._length)
  _ensures(return == 0 || return == 4 || return == 10 || return == 11)
  _ensures(p[k] != 37 ==> (return == 0 && *byte == p[k] && *width == 1))
  _ensures((p[k] == 37 && e - k <= 2) ==> return == 10)
  _ensures((p[k] == 37 && e - k > 2) ==>
           (_Bool)_inline_pulse(
             (let h = FemuWireText.hexv (FemuWireText.byte (reveal val_p) (SizeT.v $(k) + 1)) in
              let l = FemuWireText.hexv (FemuWireText.byte (reveal val_p) (SizeT.v $(k) + 2)) in
              if h < 0 || l < 0 then UInt32.v $(return) = 10
              else if h * 16 + l = 47 then UInt32.v $(return) = 11
              else if h * 16 + l = 0 then UInt32.v $(return) = 4
              else UInt32.v $(return) = 0 && UInt8.v $(*byte) = h * 16 + l && SizeT.v $(*width) = 3)))
{
  *byte = 0U;
  *width = 1U;
  uint8_t ch = p[k];
  if (ch != 37U) {
    *byte = ch;
    return 0U;
  }
  if (e - k <= 2U) return 10U;
  int decoded = percent_pair(hex_val(p[k + 1U]), hex_val(p[k + 2U]));
  if (decoded < 0) return 10U;
  if (decoded == 47) return 11U;
  if (decoded == 0) return 4U;
  *byte = (uint8_t)decoded;
  *width = 3U;
  return 0U;
}

/* RFC 9112 section 7.1: whether a transfer coding is `chunked` in any case. */
static bool wire_is_chunked(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (n == 7 && (_Bool)_inline_pulse(FemuWireText.is_chunked (reveal val_p) = 1)))
{
  return n == 7U && FEMU_WIRE_LOWER_IS(p[0], 99) && FEMU_WIRE_LOWER_IS(p[1], 104) && FEMU_WIRE_LOWER_IS(p[2], 117) &&
         FEMU_WIRE_LOWER_IS(p[3], 110) && FEMU_WIRE_LOWER_IS(p[4], 107) && FEMU_WIRE_LOWER_IS(p[5], 101) &&
         FEMU_WIRE_LOWER_IS(p[6], 100);
}

/* Whether one non-empty element of Transfer-Encoding is `token *( OWS ";" OWS transfer-parameter )` with parameters
 * only after a coding other than `chunked`. */
static bool wire_coding_ok(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (_Bool)_inline_pulse(
             (let t = FemuWireHttp1.token_end (reveal val_p) (SizeT.v $(n)) 0 in
              t > 0 && (t = SizeT.v $(n) ||
                        ((t <> 7 || FemuWireText.is_chunked (reveal val_p) <> 1) &&
                         FemuWireHttp1.params_in (reveal val_p) t (SizeT.v $(n)) 1 = 1)))))
{
  size_t token = wire_token_end(p, n, 0U);
  if (token == 0U) return false;
  if (token == n) return true;
  if (wire_is_chunked(p, token)) return false;
  return http1_parameters_valid(p + token, n - token, true);
}


/* Whether a request head cut at `limit` bytes is still its request line, as hyper decides 414 over 431: a first space,
 * no CR, and no second space. */
static bool wire_uri_too_long(_array const uint8_t *p, size_t limit)
  _requires(limit <= p._length)
  _ensures(return == (_Bool)_inline_pulse(
             (let sp = FemuWireText.find (reveal val_p) (SizeT.v $(limit)) 0 32 in
              sp < SizeT.v $(limit) && FemuWireText.find (reveal val_p) (SizeT.v $(limit)) 0 13 = SizeT.v $(limit) &&
              FemuWireText.find (reveal val_p) (SizeT.v $(limit)) (sp + 1) 32 = SizeT.v $(limit))))
{
  size_t space = wire_find(p, limit, 0U, 32U);
  if (space >= limit) return false;
  if (wire_find(p, limit, 0U, 13U) < limit) return false;
  return wire_find(p, limit, space + 1U, 32U) == limit;
}

static bool wire_target_over(_array const uint8_t *buf, size_t len, size_t limit)
  _requires(buf._length == len)
  _ensures(return ==> (_specint)limit + 1 < (_specint)len)
  _ensures(return == (_Bool)_inline_pulse(
             (let n = SizeT.v $(len) in
              let sp = FemuWireText.find (reveal val_buf) n 0 32 in
              sp < n &&
              FemuWireText.find (reveal val_buf) (FemuWireText.find (reveal val_buf) n (sp + 1) 32) (sp + 1) 13 - (sp + 1) >
                SizeT.v $(limit))))
{
  size_t space = wire_find(buf, len, 0U, 32U);
  if (space >= len) return false;
  size_t start = space + 1U;
  size_t end = wire_find(buf, wire_find(buf, len, start, 32U), start, 13U);
  return end - start > limit;
}

bool femu_http1_target_over(_array const uint8_t *buf, size_t len, size_t limit)
  _requires(buf._length == len)
  _ensures(return ==> (_specint)limit + 1 < (_specint)len)
{
  return wire_target_over(buf, len, limit);
}

/* The status of a refused request head: 500 when memory ran out, 501 for an unsupported coding, 414 or 431 for a head
 * too large, 400 for the rest. */
static uint32_t wire_error_status(femu_wire_err_t error, bool uri_too_long)
  _ensures(return == (error == 2 ? 500 : (error == 19 ? 501 : (error == 6 ? (uri_too_long ? 414 : 431) : 400))))
{
  if (error == FEMU_WIRE_ERR_OOM) return 500U;
  if (error == FEMU_WIRE_ERR_UNSUPPORTED_CODING) return 501U;
  if (error == FEMU_WIRE_ERR_HEADER_TOO_LARGE) return uri_too_long ? 414U : 431U;
  return 400U;
}

/* Which reason phrase goes with an error status: 0 Internal Server Error (500), 1 Not Implemented (501), 2 URI Too
 * Long (414), 3 Request Header Fields Too Large (431), 4 Bad Request (any other). */
static uint8_t wire_status_reason(uint32_t status)
  _ensures(return == (status == 500 ? 0 : (status == 501 ? 1 : (status == 414 ? 2 : (status == 431 ? 3 : 4)))))
{
  if (status == 500U) return 0U;
  if (status == 501U) return 1U;
  if (status == 414U) return 2U;
  if (status == 431U) return 3U;
  return 4U;
}

/* A symbol of the HPACK Huffman code: its code in the low `nbits` bits. */
typedef struct {
  uint32_t code;
  uint8_t nbits;
} hpack_huff_sym_t;

_include_pulse(FemuHpackHuff,
  module U = FStar.UInt
  module U32 = FStar.UInt32
  module U64 = FStar.UInt64
  (* The `s` bits of `b` that end `n` bits from the bottom: bits n-1 down to n-s. *)
  [@@"opaque_to_smt"]
  let top (b: nat) (n s: nat) : nat = if s <= n then (b / pow2 (n - s)) % pow2 s else 0
  let top_is (b n s: nat) : Lemma (requires s <= n) (ensures top b n s = (b / pow2 (n - s)) % pow2 s /\ top b n s < pow2 s) =
    reveal_opaque (`%top) top;
    FStar.Math.Lemmas.lemma_mod_lt (b / pow2 (n - s)) (pow2 s)
  let top_bits (b: U64.t) (n s: U32.t) : Lemma
    (requires U32.v s <= U32.v n /\ U32.v n < 64)
    (ensures U64.v (U64.logand (U64.shift_right b (Pulse.Lib.C.UInt32.sub_wrap n s)) (Pulse.Lib.C.UInt64.sub_wrap (U64.shift_left 1UL s) 1UL)) =
             top (U64.v b) (U32.v n) (U32.v s) /\ top (U64.v b) (U32.v n) (U32.v s) < pow2 (U32.v s)
             /\ (U32.v s <= 32 ==> top (U64.v b) (U32.v n) (U32.v s) < pow2 32)) =
    top_is (U64.v b) (U32.v n) (U32.v s);
    U.shift_right_value_lemma #64 (U64.v b) (U32.v (Pulse.Lib.C.UInt32.sub_wrap n s));
    (if U32.v s <= 32 then FStar.Math.Lemmas.pow2_le_compat 32 (U32.v s));
    U.shift_left_value_lemma #64 1 (U32.v s);
    FStar.Math.Lemmas.pow2_lt_compat 64 (U32.v s);
    FStar.Math.Lemmas.small_mod (pow2 (U32.v s)) (pow2 64);
    if U32.v s = 0 then U.logand_lemma_1 #64 (U64.v (U64.shift_right b (Pulse.Lib.C.UInt32.sub_wrap n s)))
    else U.logand_mask #64 (U64.v (U64.shift_right b (Pulse.Lib.C.UInt32.sub_wrap n s))) (U32.v s)
  let low_bits (b: U64.t) (n: U32.t) : Lemma
    (requires U32.v n < 64)
    (ensures U64.v (Pulse.Lib.C.UInt64.sub_wrap (U64.shift_left 1UL n) 1UL) = pow2 (U32.v n) - 1
             /\ U64.v (U64.logand b (Pulse.Lib.C.UInt64.sub_wrap (U64.shift_left 1UL n) 1UL)) = U64.v b % pow2 (U32.v n)) =
    U.shift_left_value_lemma #64 1 (U32.v n);
    FStar.Math.Lemmas.pow2_lt_compat 64 (U32.v n);
    FStar.Math.Lemmas.small_mod (pow2 (U32.v n)) (pow2 64);
    if U32.v n = 0 then U.logand_lemma_1 #64 (U64.v b) else U.logand_mask #64 (U64.v b) (U32.v n)
  (* The low `n` bits of `b` are all ones. *)
  let ones (b: nat) (n: nat) = b % pow2 n = pow2 n - 1
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The `slen` bits of `bitbuf` that end `nbits` bits from the bottom, as FemuHpackHuff.top. */
static uint32_t hpack_huff_top(uint64_t bitbuf, uint32_t nbits, uint32_t slen)
  _requires(slen <= nbits && nbits < 64 && slen <= 32)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == FemuHpackHuff.top (UInt64.v $(bitbuf)) (UInt32.v $(nbits)) (UInt32.v $(slen))))
{
  _ghost_stmt(FemuHpackHuff.top_bits $(bitbuf) $(nbits) $(slen));
  return (uint32_t)((bitbuf >> (nbits - slen)) & ((1ULL << slen) - 1ULL));
}

_include_pulse(FemuHpackLookup,
  module M = FStar.Math.Lemmas
  unfold let top = FemuHpackHuff.top
  let is = FemuHpackHuff.top_is
  (* The first `s` bits of the first `l` bits are the first `s` bits. *)
  let sub (b n l s: nat) : Lemma (requires s <= l /\ l <= n) (ensures top (top b n l) l s == top b n s)
    [SMTPat (top (top b n l) l s)] =
    let a = b / pow2 (n - l) in
    is b n l; is (top b n l) l s; is b n s;
    M.pow2_modulo_division_lemma_1 a (l - s) l;
    M.division_multiplication_lemma b (pow2 (n - l)) (pow2 (l - s));
    M.pow2_plus (n - l) (l - s);
    M.lemma_mod_twice (a / pow2 (l - s)) (pow2 s)
  let pad (c n s: nat) : Lemma (requires s <= n /\ n <= 8) (ensures top (c * pow2 (8 - n)) 8 s == top c n s) =
    is (c * pow2 (8 - n)) 8 s; is c n s;
    M.pow2_plus (8 - n) (n - s);
    M.division_multiplication_lemma (c * pow2 (8 - n)) (pow2 (8 - n)) (pow2 (n - s));
    M.cancel_mul_div c (pow2 (8 - n))
  (* The first eight of the `n` buffered bits, filled up with zeros when there are fewer. *)
  [@@"opaque_to_smt"]
  let window (b n: nat) : nat = if n >= 8 then top b n 8 else top b n n * pow2 (8 - n)
  let window_wide (b n: nat) : Lemma (requires n >= 8) (ensures window b n == top b n 8 /\ window b n < 256) =
    reveal_opaque (`%window) window; is b n 8; assert_norm (pow2 8 = 256)
  let window_narrow (b n: nat) : Lemma (requires n < 8) (ensures window b n == top b n n * pow2 (8 - n)) =
    reveal_opaque (`%window) window
  let window_top (b n s: nat) : Lemma (requires s <= n /\ s <= 8) (ensures top (window b n) 8 s == top b n s)
    [SMTPat (top (window b n) 8 s)] =
    reveal_opaque (`%window) window;
    if n >= 8 then sub b n 8 s else (pad (top b n n) n s; sub b n n s)
  (* Names the window in a statement on the buffered bits, so that the index of short codes applies to it. *)
  let window_at (b n s: nat) : Lemma (requires s <= n /\ s <= 8) (ensures top b n s == top (window b n) 8 s)
    [SMTPat (top b n s); SMTPat (window b n)] = window_top b n s
  (* The shift that fills the window up loses no bit. *)
  let shifted (b: nat) (n: FStar.UInt32.t) : Lemma (requires FStar.UInt32.v n < 8)
    (ensures (let t = top b (FStar.UInt32.v n) (FStar.UInt32.v n) in
              t < pow2 32 /\ t * pow2 (8 - FStar.UInt32.v n) < 256
              /\ FStar.UInt32.v (FStar.UInt32.shift_left (FStar.UInt32.uint_to_t t) (FStar.UInt32.sub 8ul n)) = t * pow2 (8 - FStar.UInt32.v n))) =
    let k = FStar.UInt32.v n in
    let t = top b k k in
    is b k k;
    M.lemma_mod_lt (b / pow2 0) (pow2 k);
    M.pow2_plus k (8 - k);
    M.lemma_mult_lt_right (pow2 (8 - k)) t (pow2 k);
    assert_norm (pow2 8 = 256);
    M.pow2_lt_compat 32 8;
    M.pow2_le_compat 8 k;
    FStar.UInt.shift_left_value_lemma #32 t (8 - k);
    M.small_mod (t * pow2 (8 - k)) (pow2 32)
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The code of symbol `k` starts the `nbits` buffered bits. */
#define HPACK_HUFF_AT(k) (tab[k].nbits <= nbits && \
  (_Bool)_inline_pulse(FemuHpackHuff.top (UInt64.v $(bitbuf)) (UInt32.v $(nbits)) (UInt8.v $(tab[k].nbits)) = UInt32.v $(tab[k].code)))
/* The code of symbol `k` starts the eight bits `p`. */
#define HPACK_HUFF_IN8(k, p) (tab[k].nbits <= 8 && \
  (_Bool)_inline_pulse(FemuHpackHuff.top (SizeT.v $(p)) 8 (UInt8.v $(tab[k].nbits)) = UInt32.v $(tab[k].code)))
/* What the index arrays hold: for every eight bits the short code that starts them, and for every length above eight
 * the run of consecutive codes with their symbols. */
#define HPACK_HUFF_SHORT_OK \
  (_forall(size_t p, p < 256 ==> (quick[p] <= 257 && (quick[p] < 257 ==> HPACK_HUFF_IN8(quick[p], p)))) && \
   _forall(size_t p, _forall(size_t k, (p < 256 && k < 257 && HPACK_HUFF_IN8(k, p)) ==> quick[p] == k)))
#define HPACK_HUFF_LONG_OK \
  (_forall(size_t l, _forall(size_t j, (l < 31 && j < count[l]) ==> \
     (start[l] + j < 183 && order[start[l] + j] < 257 && tab[order[start[l] + j]].nbits == l && \
      tab[order[start[l] + j]].code == first[l] + j))) && \
   _forall(size_t k, (k < 257 && tab[k].nbits > 8) ==> \
     (first[tab[k].nbits] <= tab[k].code && tab[k].code - first[tab[k].nbits] < count[tab[k].nbits])))

/* The first eight buffered bits, filled up with zeros when there are fewer, as FemuHpackLookup.window. */
static uint32_t hpack_huff_window(uint64_t bitbuf, uint32_t nbits)
  _requires(nbits < 64)
  _ensures(return < 256)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = FemuHpackLookup.window (UInt64.v $(bitbuf)) (UInt32.v $(nbits))))
{
  if (nbits >= 8U) {
    _ghost_stmt(FemuHpackLookup.window_wide (UInt64.v $(bitbuf)) (UInt32.v $(nbits)));
    return hpack_huff_top(bitbuf, nbits, 8U);
  }
  _ghost_stmt(FemuHpackLookup.window_narrow (UInt64.v $(bitbuf)) (UInt32.v $(nbits)));
  _ghost_stmt(FemuHpackLookup.shifted (UInt64.v $(bitbuf)) $(nbits));
  return hpack_huff_top(bitbuf, nbits, nbits) << (8U - nbits);
}

/* The symbol of at most eight bits that starts the buffered bits, or 257. */
static uint32_t hpack_huff_short(_array const hpack_huff_sym_t *tab, _array const uint16_t *quick, uint64_t bitbuf, uint32_t nbits)
  _requires(tab._length == 257 && quick._length == 256 && nbits < 64)
  _requires(HPACK_HUFF_SHORT_OK)
  _ensures(return <= 257)
  _ensures(return < 257 ==> HPACK_HUFF_AT(return))
  _ensures(_forall(size_t k, (k < 257 && tab[k].nbits <= 8 && HPACK_HUFF_AT(k)) ==> return == k))
{
  uint32_t sym = quick[hpack_huff_window(bitbuf, nbits)];
  if (sym >= 257U) return 257U;
  if (tab[sym].nbits > nbits) return 257U;
  return sym;
}

/* The symbol of more than eight bits that starts the buffered bits, or 257: one comparison for each code length. */
static uint32_t hpack_huff_long(_array const hpack_huff_sym_t *tab, _array const uint32_t *first, _array const uint16_t *count,
                                _array const uint16_t *start, _array const uint16_t *order, uint64_t bitbuf, uint32_t nbits)
  _requires(tab._length == 257 && first._length == 31 && count._length == 31 && start._length == 31 && order._length == 183)
  _requires(nbits < 64)
  _requires(_forall(size_t k, k < 257 ==> tab[k].nbits <= 30))
  _requires(HPACK_HUFF_LONG_OK)
  _ensures(return <= 257)
  _ensures(return < 257 ==> HPACK_HUFF_AT(return))
  _ensures(return == 257 ==> _forall(size_t k, (k < 257 && tab[k].nbits > 8) ==> !HPACK_HUFF_AT(k)))
{
  (void)tab; /* the contract alone reads it */
  uint32_t len = 9U;
  while (len <= 30U && len <= nbits)
    _invariant(len >= 9 && len <= 31)
    _invariant(_forall(size_t k, (k < 257 && tab[k].nbits > 8 && tab[k].nbits < len) ==> !HPACK_HUFF_AT(k)))
    _decreases(31 - len)
  {
    uint32_t code = hpack_huff_top(bitbuf, nbits, len);
    uint32_t low = first[len];
    if (code >= low && code - low < count[len]) {
      return order[(size_t)start[len] + (code - low)];
    }
    len = len + 1U;
  }
  return 257U;
}

/* The symbol of the 257-entry table whose code starts the `nbits` buffered bits, or 257 for none. */
static uint32_t hpack_huff_find(_array const hpack_huff_sym_t *tab, _array const uint16_t *quick, _array const uint32_t *first,
                                _array const uint16_t *count, _array const uint16_t *start, _array const uint16_t *order,
                                uint64_t bitbuf, uint32_t nbits)
  _requires(tab._length == 257 && quick._length == 256 && first._length == 31 && count._length == 31 && start._length == 31 &&
            order._length == 183)
  _requires(nbits < 64)
  _requires(_forall(size_t k, k < 257 ==> tab[k].nbits <= 30))
  _requires(HPACK_HUFF_SHORT_OK)
  _requires(HPACK_HUFF_LONG_OK)
  _ensures(return <= 257)
  _ensures(return < 257 ==> HPACK_HUFF_AT(return))
  _ensures(return == 257 ==> _forall(size_t k, k < 257 ==> !HPACK_HUFF_AT(k)))
{
  uint32_t sym = hpack_huff_short(tab, quick, bitbuf, nbits);
  if (sym < 257U) return sym;
  return hpack_huff_long(tab, first, count, start, order, bitbuf, nbits);
}

_include_pulse(FemuHpackStep,
  (* Names the index of EOS so that the prover applies what is known of every table entry to it. *)
  let at_index (i: FStar.SizeT.t) (n: nat) : prop = FStar.SizeT.v i == n
  let eos (_: unit) : Lemma (at_index 256sz 256) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Take the next symbol off the `nbits` buffered bits: its number, and the bits after it in `*rest` and `*left`. 257 when
 * another byte is needed, 256 to refuse: the EOS symbol itself, or more than 30 bits that start no symbol (RFC 7541
 * section 5.2). Then `*rest` and `*left` are what was given. */
static uint32_t hpack_huff_step(_array const hpack_huff_sym_t *tab, _array const uint16_t *quick, _array const uint32_t *first,
                                _array const uint16_t *count, _array const uint16_t *start, _array const uint16_t *order,
                                uint64_t bitbuf, uint32_t nbits, _out uint64_t *rest, _out uint32_t *left)
  _requires(tab._length == 257 && quick._length == 256 && first._length == 31 && count._length == 31 && start._length == 31 &&
            order._length == 183)
  _requires(nbits < 64)
  _requires(_forall(size_t k, k < 257 ==> (tab[k].nbits >= 5 && tab[k].nbits <= 30)))
  _requires(HPACK_HUFF_SHORT_OK)
  _requires(HPACK_HUFF_LONG_OK)
  _ensures(return <= 257)
  _ensures(return < 256 ==> (tab[return].nbits <= nbits && *left == nbits - tab[return].nbits &&
                             (_Bool)_inline_pulse(FemuHpackHuff.top (UInt64.v $(bitbuf)) (UInt32.v $(nbits)) (UInt8.v $(tab[return].nbits)) = UInt32.v $(tab[return].code)) &&
                             (_Bool)_inline_pulse(UInt64.v $(*rest) = UInt64.v $(bitbuf) % pow2 (UInt32.v $(*left)))))
  _ensures(return == 257 ==> _forall(size_t k, k < 257 ==> !HPACK_HUFF_AT(k)))
  _ensures(return >= 256 ==> (*rest == bitbuf && *left == nbits))
  _ensures(return == 257 ==> nbits <= 30)
  _ensures(return >= 256 ==> ((return == 256) == (nbits > 30 || (tab[256].nbits <= nbits &&
                             (_Bool)_inline_pulse(FemuHpackHuff.top (UInt64.v $(bitbuf)) (UInt32.v $(nbits)) (UInt8.v $(tab[256].nbits)) = UInt32.v $(tab[256].code))))))
{
  *rest = bitbuf;
  *left = nbits;
  _ghost_stmt(FemuHpackStep.eos ());
  if (nbits < 5U) return 257U;
  uint32_t sym = hpack_huff_find(tab, quick, first, count, start, order, bitbuf, nbits);
  if (sym >= 256U) {
    if (sym == 256U) return 256U;
    return nbits > 30U ? 256U : 257U;
  }
  uint32_t after = nbits - tab[sym].nbits;
  _ghost_stmt(FemuHpackHuff.low_bits $(bitbuf) $(after));
  *left = after;
  *rest = bitbuf & ((1ULL << after) - 1ULL);
  return sym;
}

/* Whether the bits left after the last symbol are valid padding (RFC 7541 section 5.2): at most 7 bits,
 * all ones, the start of EOS. */
static bool hpack_huff_padding_ok(uint64_t bitbuf, uint32_t nbits)
  _requires(nbits < 64)
  _ensures(return == (nbits <= 7 && (_Bool)_inline_pulse(FemuHpackHuff.ones (UInt64.v $(bitbuf)) (UInt32.v $(nbits)))))
{
  if (nbits > 7U) return false;
  _ghost_stmt(FemuHpackHuff.low_bits $(bitbuf) $(nbits));
  uint64_t ones = (1ULL << nbits) - 1ULL;
  return (bitbuf & ones) == ones;
}

_include_pulse(FemuHpackInt,
  (* RFC 7541 section 5.1 integers: the bytes after a full prefix carry 7 bits each, low groups first, and
     every byte but the last has its top bit set. *)
  let rec tail_len (v: nat) : Tot pos (decreases v) = if v < 128 then 1 else 1 + tail_len (v / 128)
  let tail_byte (v k: nat) : nat = (v / pow2 (7 * k)) % 128 + (if k + 1 < tail_len v then 128 else 0)
  (* The length of `v` with a 7-bit prefix. *)
  let len7 (v: nat) : nat = if v < 127 then 1 else 1 + tail_len (v - 127)
  let rec tail_len_bound (v: nat) (n: pos) : Lemma (requires v < pow2 (7 * n)) (ensures tail_len v <= n) (decreases n) =
    assert_norm (pow2 7 = 128);
    if v < 128 then ()
    else if n = 1 then ()
    else (FStar.Math.Lemmas.lemma_div_lt_nat v (7 * n) 7; tail_len_bound (v / 128) (n - 1))
  let step (r k: nat) : Lemma (r / pow2 (7 * k) / 128 = r / pow2 (7 * (k + 1))) =
    assert_norm (pow2 7 = 128);
    FStar.Math.Lemmas.division_multiplication_lemma r (pow2 (7 * k)) 128;
    FStar.Math.Lemmas.pow2_plus (7 * k) 7
  let start (r: nat) : Lemma (requires r < pow2 64) (ensures tail_len r <= 10 /\ r / pow2 0 = r) =
    FStar.Math.Lemmas.pow2_le_compat 70 64; tail_len_bound r 10
  (* Total forms for the C contracts, whose arguments are integers. *)
  let tl (v: int) : nat = if v >= 0 then tail_len v else 0
  let tb (v k: int) : nat = if v >= 0 && k >= 0 then tail_byte v k else 0
  let group (v k: int) : int = if v >= 0 && k >= 0 then v / pow2 (7 * k) else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Write `val` as an HPACK integer with a 7-bit prefix and the top bit clear (a string length without Huffman
 * coding), as FemuHpackInt: 1 to 11 bytes. */
static size_t hpack_write_int7(_array uint8_t *dst, size_t val)
  _requires(dst._length >= 11)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuHpackInt.len7 (SizeT.v $(val))))
  _ensures(dst[0] == (val < 127 ? val : 127))
  _ensures(_forall(size_t k, (k >= 1 && k < return) ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuHpackInt.tb (SizeT.v $(val) - 127) (SizeT.v $(k) - 1))))
  _ensures(_forall(size_t k, (k >= return && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  if (val < 127U) {
    dst[0] = (uint8_t)val;
    return 1U;
  }
  dst[0] = 127U;
  size_t rest = val - 127U;
  _ghost_stmt(FemuHpackInt.start (SizeT.v $(rest)));
  size_t pos = 1U;
  while (rest >= 128U)
    _invariant(pos >= 1 && pos <= 10 && dst._length >= 11 && dst[0] == 127 && val >= 127)
    _invariant((_Bool)_inline_pulse(SizeT.v $(rest) == FemuHpackInt.group (SizeT.v $(val) - 127) (SizeT.v $(pos) - 1)))
    _invariant((_Bool)_inline_pulse(FemuHpackInt.tl (SizeT.v $(val) - 127) == SizeT.v $(pos) - 1 + FemuHpackInt.tl (SizeT.v $(rest))))
    _invariant(_forall(size_t k, (k >= 1 && k < pos) ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuHpackInt.tb (SizeT.v $(val) - 127) (SizeT.v $(k) - 1))))
    _invariant(_forall(size_t k, (k >= pos && k < dst._length) ==> dst[k] == _old(dst[k])))
  {
    _ghost_stmt(FemuHpackInt.step (SizeT.v $(val) - 127) (SizeT.v $(pos) - 1));
    dst[pos] = (uint8_t)(128U + rest % 128U);
    rest = rest / 128U;
    pos = pos + 1U;
  }
  dst[pos] = (uint8_t)rest;
  return pos + 1U;
}

_include_pulse(FemuWireDec,
  let rec pow10 (k: nat) : pos = if k = 0 then 1 else 10 * pow10 (k - 1)
  (* The number of decimal digits of `v`. *)
  let rec dlen (v: nat) : Tot pos (decreases v) = if v < 10 then 1 else 1 + dlen (v / 10)
  (* The digit `k` places from the right. *)
  let digit (v k: nat) : nat = (v / pow10 k) % 10
  let rec dlen_bound (v: nat) (k: pos) : Lemma (requires v < pow10 k) (ensures dlen v <= k) (decreases k) =
    if v < 10 then () else if k = 1 then () else dlen_bound (v / 10) (k - 1)
  let shift (v k: nat) : Lemma (v / pow10 k / 10 = v / pow10 (k + 1)) =
    FStar.Math.Lemmas.division_multiplication_lemma v (pow10 k) 10
  let fits (v: nat) : Lemma (requires v < pow2 64) (ensures dlen v <= 20) =
    assert_norm (pow2 64 < pow10 20); dlen_bound v 20
  (* Total forms for the C contracts. *)
  let dg (v k: int) : int = if v >= 0 && k >= 0 then 48 + digit v k else 0
  let quot (v k: int) : int = if v >= 0 && k >= 0 then v / pow10 k else 0
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* The number of decimal digits of `val`, as FemuWireDec.dlen. */
static size_t wire_dec_len(uint64_t val)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireDec.dlen (UInt64.v $(val))))
  _ensures(return >= 1 && return <= 20)
{
  _ghost_stmt(FemuWireDec.fits (UInt64.v $(val)));
  size_t n = 1U;
  uint64_t v = val;
  while (v >= 10U)
    _invariant(n >= 1 && n <= 20)
    _invariant((_Bool)_inline_pulse(FemuWireDec.dlen (UInt64.v $(val)) == SizeT.v $(n) - 1 + FemuWireDec.dlen (UInt64.v $(v))))
  {
    v = v / 10U;
    n = n + 1U;
  }
  return n;
}

/* Write `val` in decimal without leading zeros: FemuWireDec.dlen bytes, the most significant digit first. */
static size_t wire_write_dec(_array uint8_t *dst, uint64_t val)
  _requires(dst._length >= 20)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == FemuWireDec.dlen (UInt64.v $(val))))
  _ensures(_forall(size_t k, k < return ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuWireDec.dg (UInt64.v $(val)) (SizeT.v $(return) - 1 - SizeT.v $(k)))))
  _ensures(_forall(size_t k, (k >= return && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  size_t n = wire_dec_len(val);
  size_t i = n;
  uint64_t v = val;
  while (i > 0U)
    _invariant(i <= n && n <= 20 && dst._length >= 20)
    _invariant((_Bool)_inline_pulse(SizeT.v $(n) == FemuWireDec.dlen (UInt64.v $(val))))
    _invariant((_Bool)_inline_pulse(UInt64.v $(v) == FemuWireDec.quot (UInt64.v $(val)) (SizeT.v $(n) - SizeT.v $(i))))
    _invariant(_forall(size_t k, (k >= i && k < n) ==>
                   (_Bool)_inline_pulse(UInt8.v $(dst[k]) == FemuWireDec.dg (UInt64.v $(val)) (SizeT.v $(n) - 1 - SizeT.v $(k)))))
    _invariant(_forall(size_t k, (k >= n && k < dst._length) ==> dst[k] == _old(dst[k])))
  {
    _ghost_stmt(FemuWireDec.shift (UInt64.v $(val)) (SizeT.v $(n) - SizeT.v $(i)));
    i = i - 1U;
    dst[i] = (uint8_t)(48U + v % 10U);
    v = v / 10U;
  }
  return n;
}

/* --- HPACK and HTTP/2 field decisions (RFC 7541, RFC 9113 section 8.2) --- */

/* The field representation a first byte starts (RFC 7541 section 6): 0 indexed, 1 dynamic table size update,
 * 2 literal with incremental indexing, 3 literal without indexing or never indexed. */
static uint32_t hpack_opcode(uint8_t b)
  _ensures(return == (b >= 128 ? 0 : (b >= 64 ? 2 : (b >= 32 ? 1 : 3))))
{
  if (b >= 128U) return 0U;
  if (b >= 64U) return 2U;
  if (b >= 32U) return 1U;
  return 3U;
}

/* The integer prefix of each representation: 7, 5, 6 and 4 bits. */
static uint8_t hpack_prefix_bits(uint32_t op)
  _ensures(return == (op == 0 ? 7 : (op == 1 ? 5 : (op == 2 ? 6 : 4))))
{
  if (op == 0U) return 7U;
  if (op == 1U) return 5U;
  if (op == 2U) return 6U;
  return 4U;
}

/* Where index `idx` points with `count` dynamic entries: 0 nowhere, 1 the static table (entry idx),
 * 2 the dynamic table (entry idx - 62). */
static uint32_t hpack_index_kind(uint32_t idx, size_t count)
  _ensures(return == (idx == 0 ? 0 : (idx <= 61 ? 1 : (idx - 62 < count ? 2 : 0))))
{
  if (idx == 0U) return 0U;
  if (idx <= 61U) return 1U;
  if ((size_t)(idx - 62U) < count) return 2U;
  return 0U;
}

/* The size an entry adds to the dynamic table (RFC 7541 section 4.4), or 0 when it is larger than
 * `max_bytes` (or than 4096 bytes, the entry buffer), which empties the table. */
static uint32_t hpack_entry_fit(size_t name_len, size_t val_len, uint32_t max_bytes)
  _ensures(return == ((name_len > 4096 || val_len > 4096 - name_len || 32 + name_len + val_len > max_bytes) ? 0 : 32 + name_len + val_len))
{
  if (name_len > 4096U || val_len > 4096U - name_len) return 0U;
  uint32_t size = 32U + (uint32_t)name_len + (uint32_t)val_len;
  if (size > max_bytes) return 0U;
  return size;
}

/* The table size after dropping an entry of `size` bytes, never below zero. */
static uint32_t hpack_drop_bytes(uint32_t used, uint32_t size)
  _ensures(return == (used >= size ? used - size : 0))
{
  return used >= size ? used - size : 0U;
}

/* The slot of entry `i` (0 the newest) in the ring of 128 entries whose newest entry is in slot `head`. */
static uint32_t hpack_ring_slot(uint32_t head, uint32_t i)
  _requires(head < 128 && i < 128)
  _ensures(return == (head + i) % 128)
{
  return (head + i) % 128U;
}

/* The slot a new entry takes: the one before the newest, so every retained entry moves one index up in place. */
static uint32_t hpack_ring_push(uint32_t head)
  _requires(head < 128)
  _ensures(return == (head == 0 ? 127 : head - 1))
  _ensures((return + 1) % 128 == head)
{
  return head == 0U ? 127U : head - 1U;
}

/* Whether a decoded field still fits the header list limit `max`: each field counts 32 bytes more than its
 * name and value (RFC 9113 section 6.5.2), so a small block cannot expand without bound. */
static bool h2_list_admits(size_t used, size_t name_len, size_t val_len, size_t max)
  _requires(used <= max && max <= 1048576)
  _ensures(return == (name_len <= max && val_len <= max && 32 + name_len + val_len <= max - used))
{
  if (name_len > max || val_len > max) return false;
  return 32U + name_len + val_len <= max - used;
}

/* Whether no byte of a field name is an uppercase letter (RFC 9113 section 8.2.1). */
static bool h2_name_lowercase(_array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures(return == _forall(size_t i, i < n ==> !(name[i] >= 65 && name[i] <= 90)))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= name._length)
    _invariant(_forall(size_t j, j < i ==> !(name[j] >= 65 && name[j] <= 90)))
  {
    if (name[i] >= 65U && name[i] <= 90U) return false;
    i = i + 1U;
  }
  return true;
}

/* Whether every byte of a regular field name is an HTTP token character. */
static bool h2_name_token(_array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures(return == _forall(size_t i, i < n ==> FEMU_HTTP_TCHAR(name[i])))
{
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= name._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_HTTP_TCHAR(name[j])))
  {
    if (!is_tchar(name[i])) return false;
    i = i + 1U;
  }
  return true;
}

/* The field names HTTP/2 request decoding treats apart. */
#define H2_NAME_METHOD(p, n) ((n) == 7 && (p)[0] == 58 && (p)[1] == 109 && (p)[2] == 101 && (p)[3] == 116 && (p)[4] == 104 && (p)[5] == 111 && (p)[6] == 100)
#define H2_NAME_SCHEME(p, n) ((n) == 7 && (p)[0] == 58 && (p)[1] == 115 && (p)[2] == 99 && (p)[3] == 104 && (p)[4] == 101 && (p)[5] == 109 && (p)[6] == 101)
#define H2_NAME_PATH(p, n) ((n) == 5 && (p)[0] == 58 && (p)[1] == 112 && (p)[2] == 97 && (p)[3] == 116 && (p)[4] == 104)
#define H2_NAME_AUTHORITY(p, n) ((n) == 10 && (p)[0] == 58 && (p)[1] == 97 && (p)[2] == 117 && (p)[3] == 116 && (p)[4] == 104 && (p)[5] == 111 && (p)[6] == 114 && (p)[7] == 105 && (p)[8] == 116 && (p)[9] == 121)
#define H2_NAME_CONNECTION(p, n) ((n) == 10 && (p)[0] == 99 && (p)[1] == 111 && (p)[2] == 110 && (p)[3] == 110 && (p)[4] == 101 && (p)[5] == 99 && (p)[6] == 116 && (p)[7] == 105 && (p)[8] == 111 && (p)[9] == 110)
#define H2_NAME_PROXY_CONNECTION(p, n) ((n) == 16 && (p)[0] == 112 && (p)[1] == 114 && (p)[2] == 111 && (p)[3] == 120 && (p)[4] == 121 && (p)[5] == 45 && (p)[6] == 99 && (p)[7] == 111 && (p)[8] == 110 && (p)[9] == 110 && (p)[10] == 101 && (p)[11] == 99 && (p)[12] == 116 && (p)[13] == 105 && (p)[14] == 111 && (p)[15] == 110)
#define H2_NAME_TRANSFER_ENCODING(p, n) ((n) == 17 && (p)[0] == 116 && (p)[1] == 114 && (p)[2] == 97 && (p)[3] == 110 && (p)[4] == 115 && (p)[5] == 102 && (p)[6] == 101 && (p)[7] == 114 && (p)[8] == 45 && (p)[9] == 101 && (p)[10] == 110 && (p)[11] == 99 && (p)[12] == 111 && (p)[13] == 100 && (p)[14] == 105 && (p)[15] == 110 && (p)[16] == 103)
#define H2_NAME_KEEP_ALIVE(p, n) ((n) == 10 && (p)[0] == 107 && (p)[1] == 101 && (p)[2] == 101 && (p)[3] == 112 && (p)[4] == 45 && (p)[5] == 97 && (p)[6] == 108 && (p)[7] == 105 && (p)[8] == 118 && (p)[9] == 101)
#define H2_NAME_UPGRADE(p, n) ((n) == 7 && (p)[0] == 117 && (p)[1] == 112 && (p)[2] == 103 && (p)[3] == 114 && (p)[4] == 97 && (p)[5] == 100 && (p)[6] == 101)
#define H2_NAME_TE(p, n) ((n) == 2 && (p)[0] == 116 && (p)[1] == 101)
#define H2_NAME_CONTENT_LENGTH(p, n) ((n) == 14 && (p)[0] == 99 && (p)[1] == 111 && (p)[2] == 110 && (p)[3] == 116 && (p)[4] == 101 && (p)[5] == 110 && (p)[6] == 116 && (p)[7] == 45 && (p)[8] == 108 && (p)[9] == 101 && (p)[10] == 110 && (p)[11] == 103 && (p)[12] == 116 && (p)[13] == 104)
#define H2_NAME_GRPC_ENCODING(p, n) ((n) == 13 && (p)[0] == 103 && (p)[1] == 114 && (p)[2] == 112 && (p)[3] == 99 && (p)[4] == 45 && (p)[5] == 101 && (p)[6] == 110 && (p)[7] == 99 && (p)[8] == 111 && (p)[9] == 100 && (p)[10] == 105 && (p)[11] == 110 && (p)[12] == 103)
#define H2_NAME_CONTENT_TYPE(p, n) ((n) == 12 && (p)[0] == 99 && (p)[1] == 111 && (p)[2] == 110 && (p)[3] == 116 && (p)[4] == 101 && (p)[5] == 110 && (p)[6] == 116 && (p)[7] == 45 && (p)[8] == 116 && (p)[9] == 121 && (p)[10] == 112 && (p)[11] == 101)
#define H2_NAME_AUTHORIZATION(p, n) ((n) == 13 && (p)[0] == 97 && (p)[1] == 117 && (p)[2] == 116 && (p)[3] == 104 && (p)[4] == 111 && (p)[5] == 114 && (p)[6] == 105 && (p)[7] == 122 && (p)[8] == 97 && (p)[9] == 116 && (p)[10] == 105 && (p)[11] == 111 && (p)[12] == 110)
#define H2_NAME_ORIGIN(p, n) ((n) == 6 && (p)[0] == 111 && (p)[1] == 114 && (p)[2] == 105 && (p)[3] == 103 && (p)[4] == 105 && (p)[5] == 110)

/* The pseudo-header a name is: 1 :method, 2 :scheme, 3 :path, 4 :authority, 0 another. */
static uint32_t h2_pseudo_kind(_array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures(return == (H2_NAME_METHOD(name, n) ? 1 : (H2_NAME_SCHEME(name, n) ? 2 : (H2_NAME_PATH(name, n) ? 3 : (H2_NAME_AUTHORITY(name, n) ? 4 : 0)))))
{
  if (n < 5U || n > 10U) return 0U;
  if (H2_NAME_METHOD(name, n)) return 1U;
  if (H2_NAME_SCHEME(name, n)) return 2U;
  if (H2_NAME_PATH(name, n)) return 3U;
  if (H2_NAME_AUTHORITY(name, n)) return 4U;
  return 0U;
}

/* The connection-specific field of RFC 9113 section 8.2.2 a name is: 5 connection, 6 proxy-connection,
 * 7 transfer-encoding, 8 keep-alive, 9 upgrade, 0 another. */
static uint32_t h2_hop_kind(_array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures(return == (H2_NAME_CONNECTION(name, n) ? 5 : (H2_NAME_PROXY_CONNECTION(name, n) ? 6 : (H2_NAME_TRANSFER_ENCODING(name, n) ? 7 : (H2_NAME_KEEP_ALIVE(name, n) ? 8 : (H2_NAME_UPGRADE(name, n) ? 9 : 0))))))
{
  if (n < 7U || n > 17U) return 0U;
  if (H2_NAME_CONNECTION(name, n)) return 5U;
  if (H2_NAME_PROXY_CONNECTION(name, n)) return 6U;
  if (H2_NAME_TRANSFER_ENCODING(name, n)) return 7U;
  if (H2_NAME_KEEP_ALIVE(name, n)) return 8U;
  if (H2_NAME_UPGRADE(name, n)) return 9U;
  return 0U;
}

/* The request field a call reads a name is: 10 te, 11 content-length, 12 grpc-encoding, 13 content-type,
 * 14 authorization, 15 origin, 0 another. */
static uint32_t h2_call_kind(_array const uint8_t *name, size_t n)
  _requires(n <= name._length)
  _ensures(return == (H2_NAME_TE(name, n) ? 10 : (H2_NAME_CONTENT_LENGTH(name, n) ? 11 : (H2_NAME_GRPC_ENCODING(name, n) ? 12 : (H2_NAME_CONTENT_TYPE(name, n) ? 13 : (H2_NAME_AUTHORIZATION(name, n) ? 14 : (H2_NAME_ORIGIN(name, n) ? 15 : 0)))))))
{
  if (n < 2U || n > 14U) return 0U;
  if (H2_NAME_TE(name, n)) return 10U;
  if (H2_NAME_CONTENT_LENGTH(name, n)) return 11U;
  if (H2_NAME_GRPC_ENCODING(name, n)) return 12U;
  if (H2_NAME_CONTENT_TYPE(name, n)) return 13U;
  if (H2_NAME_AUTHORIZATION(name, n)) return 14U;
  if (H2_NAME_ORIGIN(name, n)) return 15U;
  return 0U;
}

/* Whether a value is exactly `trailers`, the only value `te` may have. */
static bool h2_is_trailers(_array const uint8_t *val, size_t n)
  _requires(n <= val._length)
  _ensures(return == (n == 8 && val[0] == 116 && val[1] == 114 && val[2] == 97 && val[3] == 105 && val[4] == 108 && val[5] == 101 && val[6] == 114 && val[7] == 115))
{
  return n == 8U && val[0] == 116U && val[1] == 114U && val[2] == 97U && val[3] == 105U && val[4] == 108U &&
         val[5] == 101U && val[6] == 114U && val[7] == 115U;
}

/* A gRPC message frame from its header status `st` (FemuWireSpec_grpc_read_frame_header: 0 read, 2 compressed,
 * 3 bad flag, 4 too large, others incomplete), the bytes after the 5-byte header and the message length: 0 a whole
 * message, 1 need more bytes, 2 compressed (unimplemented), 3 bad flag, 4 too large. */
static inline uint8_t wire_grpc_frame(uint8_t st, size_t after_header, uint32_t mlen)
  _ensures(return <= 4)
  _ensures(st == 2 ==> return == 2)
  _ensures(st == 3 ==> return == 3)
  _ensures(st == 4 ==> return == 4)
  _ensures((st != 0 && st != 2 && st != 3 && st != 4) ==> return == 1)
  _ensures(st == 0 ==> return == (after_header < mlen ? 1 : 0))
{
  if (st == 2U) return 2U;
  if (st == 3U) return 3U;
  if (st == 4U) return 4U;
  if (st != 0U) return 1U;
  if (after_header < (size_t)mlen) return 1U;
  return 0U;
}

/* Whether an HPACK string literal of `slen` bytes starting at `next` lies inside the block (`limit`) after its length
 * prefix decoded (`st` 0). */
static inline bool wire_hpack_string_inside(uint8_t st, uint32_t limit, uint32_t next, uint32_t slen)
  _ensures(return == (st == 0 && next <= limit && slen <= limit - next))
{
  return st == 0U && next <= limit && slen <= limit - next;
}

/* Whether a decoded header block is complete: trailers need nothing, a request needs :method, :scheme and :path. */
static inline bool wire_h2_request_complete(bool trailers, bool method, bool scheme, bool path)
  _ensures(return == (trailers || (method && scheme && path)))
{
  return trailers || (method && scheme && path);
}

/* Every caller passes a table (a local, a struct member or a checked allocation). */
void femu_hpack_table_init(femu_hpack_table_t *tbl, uint32_t protocol_max_bytes) {
  uint32_t cap = protocol_max_bytes;
  if (cap > FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES) cap = FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES;
  tbl->protocol_max_bytes = cap;
  tbl->max_bytes = cap;
  tbl->used_bytes = 0U;
  tbl->count = 0U;
  tbl->head = 0U;
  tbl->write_off = 0U;
}

#ifndef C2PULSE
#include "femu_wire_scan.h"

#include <string.h>

#include "FemuWireSpec.h"
#include "femu_grpc_diag.h"

/* `wire_crlf_line` answers with these codes. */
_Static_assert(FEMU_WIRE_ERR_OOM == 2 && FEMU_WIRE_ERR_CONTROL_CHAR == 4 && FEMU_WIRE_ERR_HEADER_TOO_LARGE == 6 &&
               FEMU_WIRE_ERR_PERCENT_ENCODING == 10 && FEMU_WIRE_ERR_ENCODED_SLASH == 11 &&
               FEMU_WIRE_ERR_UNSUPPORTED_CODING == 19 && FEMU_CONN_PROTO_NEED_MORE == 0 && FEMU_CONN_PROTO_H2C == 1 &&
               FEMU_CONN_PROTO_HTTP1 == 2 && FEMU_CONN_PROTO_INVALID == 3, "proved kernels return these codes");
_Static_assert(FEMU_WIRE_OK == 0 && FEMU_WIRE_NEED_MORE == 1 && FEMU_WIRE_ERR_BAD_REQUEST == 5, "wire_crlf_line codes");

static const uint8_t kH2Preface[24] = {
    'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
    '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

static bool slice_ieq_cstr(femu_slice_t s, const char *lit) {
  size_t n = strlen(lit);
  return s.len == n && wire_ascii_ieq(s.ptr, (const uint8_t *)lit, n);
}

/* --- Connection Protocol Sniffer (`h2c` Prior Knowledge vs HTTP/1.x) --- */

femu_conn_proto_t femu_wire_sniff_connection_proto(femu_slice_t buf) {
  /* The preface, a prefix of it, `PRI *` refused while PRI stays an HTTP/1 method, or an upper-case first letter. */
  return (femu_conn_proto_t)wire_sniff_proto(buf.ptr, buf.len, kH2Preface);
}

/* --- DNS-Rebinding `Host` Guard (`fireemu_core_session::host_guard` exact parity) --- */

static bool femu_host_guard_admits_ex(bool is_http2,
                                      const femu_slice_t *host_headers,
                                      size_t host_count,
                                      bool allow_single_label,
                                      const femu_host_policy_t *policy) {
  if (is_http2 || host_count == 0U) {
    return true;
  }
  if (host_headers == NULL || host_count > 1U) {
    return false;
  }
  femu_slice_t raw = host_headers[0];
  if (raw.len == 0U || raw.ptr == NULL || !femu_utf8_validate(raw.ptr, raw.len)) {
    return false;
  }

  /* `[addr]` or `[addr]:port`, or `host` or `host:port`: an IP literal is decided here, a name goes to the policy. */
  size_t host_len = 0U;
  uint32_t literal = wire_host_guard_literal(raw.ptr, raw.len, &host_len);
  if (literal != 2U) return literal == 1U;
  const uint8_t *host_ptr = raw.ptr;

  char lower[256];
  size_t lower_len = 0U;
  if (!femu_host_normalize_name(host_ptr, host_len, lower, sizeof(lower), &lower_len)) {
    return false;
  }
  if (policy != NULL) {
    return femu_host_policy_admits_name(policy, lower, lower_len);
  }
  femu_host_policy_t fallback = {0};
  fallback.single_label = allow_single_label;
  return femu_host_policy_admits_name(&fallback, lower, lower_len);
}

bool femu_http1_host_syntax_ok(femu_slice_t value) {
  return !(value.len > 0U && value.ptr == NULL) && wire_host_syntax_ok(value.ptr, value.len);
}

bool femu_host_guard_admits(bool is_http2,
                            const femu_slice_t *host_headers,
                            size_t host_count,
                            bool allow_single_label) {
  return femu_host_guard_admits_ex(is_http2, host_headers, host_count, allow_single_label, NULL);
}


bool femu_origin_is_loopback(femu_slice_t origin) {
  return origin.ptr != NULL && femu_utf8_validate(origin.ptr, origin.len) && wire_origin_loopback(origin.ptr, origin.len);
}

/* --- Zero-Copy HTTP/1.1 Parser & Formatter --- */

static femu_slice_t trim_ows(const uint8_t *p, size_t n) {
  size_t start = http1_skip_ows(p, n, 0U);
  size_t end = wire_ows_trim_end(p, start, n);
  return femu_slice_from_bytes(p + start, end - start);
}

static bool parse_u64_strict(femu_slice_t s, uint64_t *out) {
  uint64_t value = 0U;
  if (s.len > 20U || !wire_decimal_u64(s.ptr, s.len, &value)) return false;
  *out = value;
  return true;
}

/* RFC 9110 section 8.6 `Content-Length = 1*DIGIT`: any number of leading zeros; refused only when the value does
 * not fit in 64 bits. */
static bool http1_parse_content_length(femu_slice_t s, uint64_t *out) {
  uint64_t value = 0U;
  if (!wire_decimal_u64(s.ptr, s.len, &value)) return false;
  *out = value;
  return true;
}

/* Count the transfer codings in one `Transfer-Encoding` field value (RFC 9110 section 5.6.1: empty list elements are
 * ignored) and tell whether the last one is a bare `chunked`. */
static size_t http1_transfer_codings(femu_slice_t value, bool *last_is_chunked, bool *invalid) {
  size_t count = 0U;
  size_t start = 0U;
  while (start <= value.len) {
    size_t end = start;
    while (end < value.len && value.ptr[end] != (uint8_t)',') {
      if (value.ptr[end] == (uint8_t)'"') {
        size_t after = http1_quoted_string_end(value.ptr, value.len, end);
        if (after == 0U) {
          *invalid = true;
          end = value.len;
          break;
        }
        end = after;
      } else {
        end++;
      }
    }
    femu_slice_t element = trim_ows(value.ptr + start, end - start);
    if (element.len > 0U) {
      if (*last_is_chunked) *invalid = true;
      count++;
      *last_is_chunked = wire_is_chunked(element.ptr, element.len);
      if (!wire_coding_ok(element.ptr, element.len)) *invalid = true;
    }
    start = end + 1U;
  }
  return count;
}

/* RFC 9112 section 3.2.2 absolute-form `http[s]://authority[path][?query]`: the authority, and the origin-form the
 * request is then routed by (`/` for an empty path). Userinfo is an error (RFC 9110 section 4.2.4), and the caller prepends a slash to a query-only suffix. */
static bool http1_absolute_form(const uint8_t *t, size_t n, femu_slice_t *authority, femu_slice_t *origin) {
  size_t scheme = wire_scheme_end(t, n);
  if (scheme == 0U) return false;
  size_t end = scheme;
#if defined(FEMU_SIMD_BACKEND_NEON)
  while (n - end >= 16U) {
    uint32_t hit = femu_simd_first_authority_end16(t + end);
    end += hit;
    if (hit < 16U) break;
  }
#endif
  end = wire_authority_end(t, n, end);
  if (end < n && t[end] == (uint8_t)'@') return false;
  *authority = femu_slice_from_bytes(t + scheme, end - scheme);
  if (end == n) {
    *origin = femu_slice_from_cstr("/");
    return true;
  }
  *origin = femu_slice_from_bytes(t + end, n - end);
  return true;
}

/* Longest chunk-size line (size, extensions, CRLF) accepted. */
#define FEMU_HTTP1_MAX_CHUNK_LINE_BYTES 256U

/* Walk RFC 9112 section 7.1 chunked framing in `p[0..len)`: `chunk-size [;ext] CRLF data CRLF` repeated, a zero
 * chunk, optional trailer fields, and a final CRLF. Decoded bytes go to `dst` when it is not NULL (`dst` may be `p`:
 * the write position never passes the read position). The decoded size is refused past `max_body` as soon as a
 * chunk declares it, before that chunk's bytes are awaited. The walk starts at the chunk-size line at `from`, after
 * `from_decoded` payload bytes: 0 and 0, or a line an earlier walk of a prefix of the same bytes reached. The last
 * chunk-size line reached, and the payload before it, go to `*out_line` and `*out_line_decoded`: on
 * FEMU_WIRE_NEED_MORE a walk of the same bytes grown at their end may start there. */
static femu_wire_err_t chunked_walk(const uint8_t *p, size_t len, size_t max_body, uint8_t *dst, size_t from,
                                    size_t from_decoded, size_t *out_consumed, size_t *out_decoded, size_t *out_line,
                                    size_t *out_line_decoded) {
  size_t pos = from, decoded = from_decoded;
  *out_decoded = decoded;
  for (;;) {
    *out_line = pos;
    *out_line_decoded = decoded;
    size_t line_len = 0U;
    femu_wire_err_t le = (femu_wire_err_t)wire_crlf_line(p + pos, len - pos, FEMU_HTTP1_MAX_CHUNK_LINE_BYTES, &line_len);
    if (le != FEMU_WIRE_OK) return le;
    const uint8_t *line = p + pos;
    uint64_t size = 0ULL;
    size_t digits = 0U;
    /* `1*HEXDIG`: leading zeros are allowed however many; a value past 64 bits is refused. */
    if (!wire_chunk_size(line, line_len, &digits, &size)) return FEMU_WIRE_ERR_BAD_REQUEST;
    if (digits == 0U) return FEMU_WIRE_ERR_BAD_REQUEST;
    /* Chunk extensions are checked against their grammar, then ignored. */
    if (!http1_parameters_valid(line + digits, line_len - digits, false)) return FEMU_WIRE_ERR_BAD_REQUEST;
    pos += line_len + 2U;
    if (size == 0ULL) break;
    if (size > (uint64_t)(max_body - decoded)) return FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE;
    size_t n = (size_t)size;
    size_t avail = len - pos;
    if (avail < n || avail - n < 2U) {
      /* Data and its CRLF are not all here yet; refuse already what can be seen to be wrong. */
      if (avail > n && p[pos + n] != (uint8_t)'\r') return FEMU_WIRE_ERR_BAD_REQUEST;
      *out_decoded = (size_t)femu_http1_chunked_payload_progress((uint64_t)decoded, size, (uint64_t)avail,
                                                                (uint64_t)max_body);
      return FEMU_WIRE_NEED_MORE;
    }
    if (p[pos + n] != (uint8_t)'\r' || p[pos + n + 1U] != (uint8_t)'\n') return FEMU_WIRE_ERR_BAD_REQUEST;
    if (dst != NULL) memmove(dst + decoded, p + pos, n);
    decoded += n;
    *out_decoded = decoded;
    pos += n + 2U;
  }
  /* Trailer section: field lines up to an empty line, bounded like a header block and then dropped. */
  size_t trailer_start = pos;
  for (;;) {
    size_t used = pos - trailer_start;
    if (used >= FEMU_HTTP1_MAX_HEADER_BYTES) return FEMU_WIRE_ERR_BAD_REQUEST;
    size_t line_len = 0U;
    femu_wire_err_t le = (femu_wire_err_t)wire_crlf_line(p + pos, len - pos, FEMU_HTTP1_MAX_HEADER_BYTES - used, &line_len);
    if (le != FEMU_WIRE_OK) return le;
    const uint8_t *line = p + pos;
    pos += line_len + 2U;
    if (line_len == 0U) break;
    if (!wire_trailer_line_ok(line, line_len)) return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  *out_consumed = pos;
  *out_decoded = decoded;
  return FEMU_WIRE_OK;
}

size_t femu_http1_dechunk(femu_slice_t raw, uint8_t *dst) {
  if (raw.ptr == NULL || dst == NULL) return 0U;
  size_t consumed = 0U, decoded = 0U, line = 0U, line_decoded = 0U;
  if (chunked_walk(raw.ptr, raw.len, raw.len, dst, 0U, 0U, &consumed, &decoded, &line, &line_decoded) != FEMU_WIRE_OK)
    return 0U;
  return decoded;
}

uint16_t femu_http1_parse_error_status(femu_wire_err_t error, femu_slice_t input, const char **reason) {
  /* Out of memory for an origin-form is not the client's fault. For a head too large only the prefix the parser
   * consumed is inspected, independently of socket read boundaries. */
  bool uri_too_long = error == FEMU_WIRE_ERR_HEADER_TOO_LARGE && input.len >= FEMU_HTTP1_MAX_HEADER_BYTES &&
                      wire_uri_too_long(input.ptr, FEMU_HTTP1_MAX_HEADER_BYTES);
  uint32_t status = wire_error_status(error, uri_too_long);
  static const char *const reasons[] = {"Internal Server Error", "Not Implemented", "URI Too Long",
                                        "Request Header Fields Too Large", "Bad Request"};
  *reason = reasons[wire_status_reason(status)];
  return (uint16_t)status;
}

static femu_wire_err_t http1_parse_request_impl(femu_slice_t buf,
                                                size_t max_body_bytes,
                                                bool allow_single_label_host,
                                                const femu_host_policy_t *host_policy,
                                                bool accept_chunked,
                                                femu_http1_origin_t *origin,
                                                femu_http1_chunk_resume_t *resume,
                                                femu_http1_req_t *out_req);

femu_wire_err_t femu_http1_parse_request(femu_slice_t buf,
                                         size_t max_body_bytes,
                                         bool allow_single_label_host,
                                         femu_http1_req_t *out_req) {
  return http1_parse_request_impl(buf, max_body_bytes, allow_single_label_host, NULL, false, NULL, NULL, out_req);
}

femu_wire_err_t femu_http1_parse_request_ex(femu_slice_t buf,
                                            size_t max_body_bytes,
                                            bool allow_single_label_host,
                                            bool accept_chunked,
                                            femu_http1_req_t *out_req) {
  return http1_parse_request_impl(buf, max_body_bytes, allow_single_label_host, NULL, accept_chunked, NULL, NULL,
                                  out_req);
}

femu_wire_err_t femu_http1_parse_request_with_policy(femu_slice_t buf,
                                                     size_t max_body_bytes,
                                                     const femu_host_policy_t *host_policy,
                                                     bool accept_chunked,
                                                     femu_http1_origin_t *origin,
                                                     femu_http1_req_t *out_req) {
  return http1_parse_request_impl(buf, max_body_bytes, false, host_policy, accept_chunked, origin, NULL, out_req);
}

femu_wire_err_t femu_http1_parse_request_resumable(femu_slice_t buf,
                                                   size_t max_body_bytes,
                                                   const femu_host_policy_t *host_policy,
                                                   bool accept_chunked,
                                                   femu_http1_origin_t *origin,
                                                   femu_http1_chunk_resume_t *resume,
                                                   femu_http1_req_t *out_req) {
  return http1_parse_request_impl(buf, max_body_bytes, false, host_policy, accept_chunked, origin, resume, out_req);
}

static femu_wire_err_t http1_parse_request_impl(femu_slice_t buf,
                                                size_t max_body_bytes,
                                                bool allow_single_label_host,
                                                const femu_host_policy_t *host_policy,
                                                bool accept_chunked,
                                                femu_http1_origin_t *origin,
                                                femu_http1_chunk_resume_t *resume,
                                                femu_http1_req_t *out_req) {
  /* Any answer but FEMU_WIRE_NEED_MORE from the chunked walk leaves the resume cleared. */
  femu_http1_chunk_resume_t saved = {NULL, 0U, 0U, 0U, 0U, 0U};
  if (resume != NULL) {
    saved = *resume;
    memset(resume, 0, sizeof(*resume));
  }
  if (out_req == NULL || (buf.len > 0U && buf.ptr == NULL)) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  memset(out_req, 0, sizeof(*out_req));
  if (origin != NULL) origin->needed = 0U;

  /* RFC 9112 section 2.2: empty lines before the request line are ignored. */
  size_t start = 0U;
  while (start + 1U < buf.len && buf.ptr[start] == '\r' && buf.ptr[start + 1U] == '\n') start += 2U;

  /* Locate `\r\n\r\n` within `FEMU_HTTP1_MAX_HEADER_BYTES`. Every line of the head ends in CRLF (section 2.2), so
   * a bare LF or a CR followed by anything else is refused as soon as it is seen. */
  size_t scan_lim = buf.len < FEMU_HTTP1_MAX_HEADER_BYTES ? buf.len : FEMU_HTTP1_MAX_HEADER_BYTES;
  size_t hdr_end = SIZE_MAX;
  for (size_t i = start; i < scan_lim; i++) {
    if (buf.ptr[i] == '\n') return FEMU_WIRE_ERR_BAD_REQUEST;
    if (buf.ptr[i] != '\r') continue;
    if (i + 1U >= scan_lim) break;
    if (buf.ptr[i + 1U] != '\n') return FEMU_WIRE_ERR_BAD_REQUEST;
    if (i + 3U < scan_lim && buf.ptr[i + 2U] == '\r' && buf.ptr[i + 3U] == '\n') {
      hdr_end = i;
      break;
    }
    i++;
  }
  if (hdr_end == SIZE_MAX) {
    if (buf.len >= FEMU_HTTP1_MAX_HEADER_BYTES) {
      return FEMU_WIRE_ERR_HEADER_TOO_LARGE;
    }
    return FEMU_WIRE_NEED_MORE;
  }

  /* Parse request-line: `METHOD SP request-target SP HTTP/1.{0|1}\r\n` */
  const uint8_t *p = buf.ptr + start;
  const uint8_t *line_end = (const uint8_t *)memchr(p, '\r', hdr_end - start + 1U);
  if (line_end == NULL || line_end[1] != '\n') {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  size_t rline_len = (size_t)(line_end - p);
  if (femu_wire_has_strict_ctl(p, rline_len)) {
    return FEMU_WIRE_ERR_CONTROL_CHAR;
  }

  const uint8_t *sp1 = (const uint8_t *)memchr(p, ' ', rline_len);
  if (sp1 == NULL || sp1 == p) {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  size_t method_len = (size_t)(sp1 - p);
  for (size_t i = 0U; i < method_len; i++) {
    if (!is_tchar(p[i])) return FEMU_WIRE_ERR_BAD_REQUEST;
  }

  const uint8_t *target_start = sp1 + 1U;
  size_t rem_line = rline_len - method_len - 1U;
  const uint8_t *sp2 = (const uint8_t *)memchr(target_start, ' ', rem_line);
  if (sp2 == NULL || sp2 == target_start) {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  size_t target_len = (size_t)(sp2 - target_start);
  /* Section 3.2: a request-target is US-ASCII. */
  for (size_t i = 0U; i < target_len; i++) {
    if (target_start[i] >= 0x80U || target_start[i] == (uint8_t)'#') return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  femu_slice_t target = femu_slice_from_bytes(target_start, target_len);
  femu_slice_t target_authority = femu_slice_from_bytes(NULL, 0U);
  bool absolute_form = false;
  if (target_start[0] != (uint8_t)'/' && !(method_len == 7U && memcmp(p, "OPTIONS", 7U) == 0 &&
                                           target_len == 1U && target_start[0] == (uint8_t)'*')) {
    /* Section 3.2.2: a server MUST accept the absolute-form. */
    if (!http1_absolute_form(target_start, target_len, &target_authority, &target)) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    /* The authority names the host as a Host value does, so a malformed one gets 400 like a malformed Host, and only a
     * well-formed one reaches the Host policy below. An http or https URI with an empty host is invalid (RFC 9110
     * section 4.2.1). */
    if (target_authority.len == 0U || target_authority.ptr[0] == (uint8_t)':' ||
        !femu_http1_host_syntax_ok(target_authority)) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    if (target.ptr[0] == (uint8_t)'?') {
      /* `/` and the query are not contiguous in the input, so the origin-form is built in the caller's bytes. The
       * request line fits in the head with the longer scheme prefix, so this never exceeds the head limit. */
      size_t needed = target.len + 1U;
      if (origin == NULL) return FEMU_WIRE_ERR_OOM;
      origin->needed = needed;
      if (origin->bytes == NULL || origin->cap < needed) return FEMU_WIRE_ERR_OOM;
      origin->bytes[0] = (uint8_t)'/';
      memcpy(origin->bytes + 1U, target.ptr, target.len);
      target = femu_slice_from_bytes(origin->bytes, needed);
    }
    absolute_form = true;
  }

  const uint8_t *ver = sp2 + 1U;
  size_t ver_len = (size_t)(line_end - ver);
  if (ver_len != 8U || memcmp(ver, "HTTP/1.", 7U) != 0 || (ver[7] != '0' && ver[7] != '1')) {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }

  out_req->method = femu_slice_from_bytes(p, method_len);
  out_req->target = target;
  out_req->http_minor = (uint8_t)(ver[7] - '0');
  out_req->keep_alive = (out_req->http_minor == 1U);

  const uint8_t *qmark = (const uint8_t *)memchr(target.ptr, '?', target.len);
  if (qmark == NULL) {
    out_req->path_raw = out_req->target;
    out_req->query_raw = femu_slice_from_bytes(NULL, 0U);
  } else {
    size_t plen = (size_t)(qmark - target.ptr);
    out_req->path_raw = femu_slice_from_bytes(target.ptr, plen);
    out_req->query_raw = femu_slice_from_bytes(qmark + 1U, target.len - plen - 1U);
  }

  /* Parse headers */
  size_t cur = start + rline_len + 2U;
  bool has_content_length = false;
  uint64_t content_length = 0ULL;
  bool connection_close = false;
  bool has_transfer_encoding = false;
  bool invalid_coding = false;
  size_t transfer_codings = 0U;
  bool last_coding_chunked = false;
  femu_slice_t *host = NULL;
  size_t host_count = 0U;

  while (cur < hdr_end) {
    const uint8_t *hp = buf.ptr + cur;
    size_t hrem = hdr_end - cur;
    const uint8_t *hend = (const uint8_t *)memchr(hp, '\r', hrem);
    size_t hlen = hend != NULL ? (size_t)(hend - hp) : hrem;
    if (hend != NULL && ((size_t)(hend - buf.ptr) + 1U >= buf.len || hend[1] != '\n')) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    /* Reject obs-fold (`SP`/`HTAB` continuation line) per RFC 9112 §5.2 */
    if (hlen == 0U || hp[0] == ' ' || hp[0] == '\t') {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    const uint8_t *colon = (const uint8_t *)memchr(hp, ':', hlen);
    if (colon == NULL || colon == hp) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    size_t nlen = (size_t)(colon - hp);
    for (size_t i = 0U; i < nlen; i++) {
      if (!is_tchar(hp[i])) return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    const uint8_t *raw_val = colon + 1U;
    size_t raw_vlen = hlen - nlen - 1U;
    if (femu_wire_has_header_ctl(raw_val, raw_vlen)) {
      return FEMU_WIRE_ERR_CONTROL_CHAR;
    }
    if (out_req->header_count >= FEMU_HTTP1_MAX_HEADERS) {
      return FEMU_WIRE_ERR_HEADER_TOO_LARGE;
    }
    femu_slice_t hname = femu_slice_from_bytes(hp, nlen);
    femu_slice_t hval = trim_ows(raw_val, raw_vlen);
    out_req->headers[out_req->header_count].name = hname;
    out_req->headers[out_req->header_count].value = hval;
    out_req->header_count += 1U;

    if (slice_ieq_cstr(hname, "host")) {
      host = &out_req->headers[out_req->header_count - 1U].value;
      host_count += 1U;
    } else if (slice_ieq_cstr(hname, "content-length")) {
      uint64_t cl = 0ULL;
      if (!http1_parse_content_length(hval, &cl)) {
        return FEMU_WIRE_ERR_SMUGGLING_HEADERS;
      }
      if (has_content_length && cl != content_length) {
        return FEMU_WIRE_ERR_SMUGGLING_HEADERS;
      }
      /* Reject duplicate `Content-Length` headers outright to eliminate CL/CL ambiguity */
      if (has_content_length) {
        return FEMU_WIRE_ERR_SMUGGLING_HEADERS;
      }
      has_content_length = true;
      content_length = cl;
    } else if (slice_ieq_cstr(hname, "transfer-encoding")) {
      /* The field lines together form one list (RFC 9110 section 5.3). */
      has_transfer_encoding = true;
      transfer_codings += http1_transfer_codings(hval, &last_coding_chunked, &invalid_coding);
    } else if (slice_ieq_cstr(hname, "expect")) {
      if (slice_ieq_cstr(hval, "100-continue")) {
        out_req->expects_100_continue = true;
      }
    } else if (slice_ieq_cstr(hname, "connection")) {
      size_t tp = 0U;
      while (tp < hval.len) {
        size_t te = wire_delimiter(hval.ptr, hval.len, tp, ',');
        femu_slice_t tok = trim_ows(hval.ptr + tp, te - tp);
        if (slice_ieq_cstr(tok, "close")) {
          connection_close = true;
        } else if (slice_ieq_cstr(tok, "keep-alive")) {
          out_req->keep_alive = true;
        }
        tp = te + 1U;
      }
    }

    cur += hlen + 2U;
  }

  /* RFC 9112 section 9.6: `close` ends the connection whatever else the list says. */
  if (connection_close) out_req->keep_alive = false;

  /* RFC 9112 section 3.2: an HTTP/1.1 request without `Host`, and any request with more than one `Host` field line,
   * gets 400. HTTP/1.0 may omit it. */
  if ((out_req->http_minor == 1U && host_count == 0U) || host_count > 1U) {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  if (host == NULL && absolute_form) {
    /* Handlers read the host of the request from this field. */
    if (out_req->header_count >= FEMU_HTTP1_MAX_HEADERS) return FEMU_WIRE_ERR_HEADER_TOO_LARGE;
    femu_http_header_t *field = &out_req->headers[out_req->header_count++];
    *field = (femu_http_header_t){femu_slice_from_cstr("host"), target_authority};
    host = &field->value;
  }
  /* The same section requires 400 for an invalid Host value. Only a well-formed one reaches the Host policy, whose
   * refusal is 403. */
  if (host != NULL) {
    if (!femu_http1_host_syntax_ok(*host)) return FEMU_WIRE_ERR_BAD_REQUEST;
    const femu_slice_t candidates[] = {*host, target_authority};
    *host = candidates[femu_http1_host_slot(absolute_form)];
    if (!femu_host_guard_admits_ex(false, host, 1U, allow_single_label_host, host_policy))
      return FEMU_WIRE_ERR_HOST_FORBIDDEN;
  }

  /* Section 6.3 requires 400 when chunked is not final. Section 6.1 applies to an
   * unsupported coding before final chunked, without a conflicting length. */
  if (femu_http1_unsupported_coding(transfer_codings, last_coding_chunked, invalid_coding, has_content_length,
                                    out_req->http_minor))
    return FEMU_WIRE_ERR_UNSUPPORTED_CODING;
  /* Smuggling defense: reject `Transfer-Encoding` + `Content-Length` or any coding list but a lone `chunked` */
  if (has_transfer_encoding &&
      (!accept_chunked || has_content_length || transfer_codings != 1U || !last_coding_chunked ||
       out_req->http_minor != 1U)) {
    return FEMU_WIRE_ERR_SMUGGLING_HEADERS;
  }
  out_req->headers_complete = true;
  if (has_transfer_encoding) {
    size_t chunked_offset = hdr_end + 4U;
    size_t chunked_consumed = 0U, chunked_decoded = 0U, line = 0U, line_decoded = 0U;
    size_t from = wire_chunk_resume_line(saved.input != NULL && saved.input == buf.ptr, saved.seen, buf.len,
                                         saved.body_at, chunked_offset, saved.max_body, max_body_bytes, saved.line);
    femu_wire_err_t ce = chunked_walk(buf.ptr + chunked_offset, buf.len - chunked_offset, max_body_bytes, NULL, from,
                                      from != 0U ? saved.decoded : 0U, &chunked_consumed, &chunked_decoded, &line,
                                      &line_decoded);
    out_req->chunked_decoded_len = chunked_decoded;
    out_req->body_chunked = true;
    if (ce == FEMU_WIRE_NEED_MORE && resume != NULL) {
      *resume = (femu_http1_chunk_resume_t){buf.ptr, buf.len, chunked_offset, max_body_bytes, line, line_decoded};
    }
    if (ce != FEMU_WIRE_OK) return ce;
    out_req->body = femu_slice_from_bytes(buf.ptr + chunked_offset, chunked_consumed);
    out_req->consumed_bytes = chunked_offset + chunked_consumed;
    return FEMU_WIRE_OK;
  }

  if (content_length > (uint64_t)max_body_bytes) {
    return FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE;
  }

  size_t body_offset = hdr_end + 4U;
  size_t want_body = (size_t)content_length;
  if (buf.len - body_offset < want_body) {
    /* Streaming limits count received bytes, even for an incomplete Content-Length body. */
    if (max_body_bytes == SIZE_MAX) out_req->body = femu_slice_from_bytes(buf.ptr + body_offset, buf.len - body_offset);
    return FEMU_WIRE_NEED_MORE;
  }

  out_req->body = femu_slice_from_bytes(buf.ptr + body_offset, want_body);
  out_req->consumed_bytes = body_offset + want_body;
  return FEMU_WIRE_OK;
}

bool femu_http1_get_header(const femu_http1_req_t *req,
                           const char *lower_name,
                           femu_slice_t *out_val) {
  if (req == NULL || lower_name == NULL) return false;
  size_t n = strlen(lower_name);
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t name = req->headers[i].name;
    if (name.len == n && wire_ascii_ieq(name.ptr, (const uint8_t *)lower_name, n)) {
      if (out_val != NULL) *out_val = req->headers[i].value;
      return true;
    }
  }
  return false;
}

static bool format_response(femu_arena_t *arena,
                                uint16_t status_code,
                                const char *reason_phrase,
                                const char *content_type,
                                const femu_http_header_t *extra_headers,
                                size_t extra_count,
                                femu_slice_t body, bool include_body,
                                bool keep_alive,
                                femu_slice_t *out_wire) {
  if (arena == NULL || reason_phrase == NULL || out_wire == NULL) {
    return false;
  }
  uint32_t length_rule = wire_length_rule(status_code, body.len > 0U);
  if (length_rule == 2U) return false;
  size_t extra_bytes = 0U;
  for (size_t i = 0U; i < extra_count; i++) {
    if (femu_wire_has_strict_ctl(extra_headers[i].name.ptr, extra_headers[i].name.len) ||
        femu_wire_has_header_ctl(extra_headers[i].value.ptr, extra_headers[i].value.len)) {
      return false;
    }
    extra_bytes += extra_headers[i].name.len + extra_headers[i].value.len + 4U;
  }
  size_t rlen = strlen(reason_phrase);
  size_t ct_len = content_type != NULL ? strlen(content_type) : 0U;
  size_t head_cap = 160U + rlen + ct_len + extra_bytes;
  size_t payload = include_body ? body.len : 0U;
  if (payload > SIZE_MAX - head_cap) return false;
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, head_cap + payload);
  if (dst == NULL) {
    return false;
  }
  size_t pos = 0U;
  memcpy(dst + pos, "HTTP/1.1 ", 9U);
  pos += 9U;
  pos += wire_write_dec(dst + pos, (uint64_t)status_code);
  dst[pos++] = ' ';
  memcpy(dst + pos, reason_phrase, rlen);
  pos += rlen;
  if (length_rule == 0U) {
    memcpy(dst + pos, "\r\nContent-Length: ", 18U);
    pos += 18U;
    pos += wire_write_dec(dst + pos, (uint64_t)body.len);
  }
  if (keep_alive) {
    memcpy(dst + pos, "\r\nConnection: keep-alive\r\n", 26U);
    pos += 26U;
  } else {
    memcpy(dst + pos, "\r\nConnection: close\r\n", 21U);
    pos += 21U;
  }
  if (content_type != NULL && ct_len > 0U) {
    memcpy(dst + pos, "Content-Type: ", 14U);
    pos += 14U;
    memcpy(dst + pos, content_type, ct_len);
    pos += ct_len;
    dst[pos++] = '\r';
    dst[pos++] = '\n';
  }
  for (size_t i = 0U; i < extra_count; i++) {
    if (extra_headers[i].name.len > 0U) memcpy(dst + pos, extra_headers[i].name.ptr, extra_headers[i].name.len);
    pos += extra_headers[i].name.len;
    dst[pos++] = ':';
    dst[pos++] = ' ';
    if (extra_headers[i].value.len > 0U) memcpy(dst + pos, extra_headers[i].value.ptr, extra_headers[i].value.len);
    pos += extra_headers[i].value.len;
    dst[pos++] = '\r';
    dst[pos++] = '\n';
  }
  dst[pos++] = '\r';
  dst[pos++] = '\n';
  if (payload > 0U) {
    memcpy(dst + pos, body.ptr, body.len);
    pos += body.len;
  }
  *out_wire = femu_slice_from_bytes(dst, pos);
  return true;
}

bool femu_http1_format_response(femu_arena_t *arena,
                                uint16_t status_code,
                                const char *reason_phrase,
                                const char *content_type,
                                const femu_http_header_t *extra_headers,
                                size_t extra_count,
                                femu_slice_t body,
                                bool keep_alive,
                                femu_slice_t *out_wire) {
  return format_response(arena, status_code, reason_phrase, content_type, extra_headers, extra_count,
                         body, true, keep_alive, out_wire);
}

bool femu_http1_format_response_head(femu_arena_t *arena,
                                uint16_t status_code,
                                const char *reason_phrase,
                                const char *content_type,
                                const femu_http_header_t *extra_headers,
                                size_t extra_count,
                                size_t body_len,
                                bool keep_alive,
                                femu_slice_t *out_wire) {
  return format_response(arena, status_code, reason_phrase, content_type, extra_headers, extra_count,
                         (femu_slice_t){NULL, body_len}, false, keep_alive, out_wire);
}

/* --- Firestore REST Path `:customMethod` Splitter & Segment Percent-Decoder --- */

femu_wire_err_t femu_rest_split_and_decode_path_into(femu_slice_t raw_path,
                                                     uint8_t *dec_slab,
                                                     size_t slab_cap,
                                                     femu_rest_path_t *out_path) {
  if (out_path == NULL || raw_path.len == 0U || raw_path.ptr == NULL) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  memset(out_path, 0, sizeof(*out_path));
  if (raw_path.ptr[0] != (uint8_t)'/') {
    return FEMU_WIRE_ERR_BAD_REQUEST;
  }
  if (femu_wire_has_strict_ctl(raw_path.ptr, raw_path.len)) {
    return FEMU_WIRE_ERR_CONTROL_CHAR;
  }

  /* Split `:customMethod` on the raw path's last segment BEFORE percent-decoding (`rest/mod.rs:2456`) */
  size_t slash = wire_back_find(raw_path.ptr, 0U, raw_path.len, (uint8_t)'/');
  size_t last_slash = slash == raw_path.len ? 0U : slash;
  size_t path_len = raw_path.len;
  size_t colon_idx = wire_back_find(raw_path.ptr, last_slash + 1U, raw_path.len, (uint8_t)':');
  if (colon_idx < raw_path.len) {
    size_t mlen = raw_path.len - colon_idx - 1U;
    if (mlen == 0U) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    out_path->custom_method = femu_slice_from_bytes(raw_path.ptr + colon_idx + 1U, mlen);
    path_len = colon_idx;
  }

  /* Decode `'/'`-delimited segments after leading `'/'` into one contiguous shrinking slab
   * (`sum(dlen) <= path_len`), eliminating per-segment alignment waste and O(segments) alloc calls. */
  if (path_len == 1U) {
    return FEMU_WIRE_OK;
  }
  if (dec_slab == NULL || slab_cap < path_len) {
    return FEMU_WIRE_ERR_OOM;
  }
  size_t slab_off = 0U;
  size_t pos = 1U;
  uint8_t byte = 0U;
  size_t width = 1U;
  while (pos <= path_len) {
    size_t seg_end = wire_delimiter(raw_path.ptr, path_len, pos, '/');
    if (out_path->segment_count >= FEMU_REST_MAX_SEGMENTS) {
      return FEMU_WIRE_ERR_BAD_REQUEST;
    }
    uint8_t *dec = dec_slab + slab_off;
    size_t dlen = 0U;
    /* `%XX` decodes; an encoded slash `%2F`/`%2f` inside a path segment is strictly refused (`rest/mod.rs:628`), and
     * `'+'` stays literal in path segments (not a space). */
    for (size_t k = pos; k < seg_end; k += width) {
      uint32_t st = wire_path_byte(raw_path.ptr, k, seg_end, &byte, &width);
      if (st != 0U) return (femu_wire_err_t)st;
      dec[dlen++] = byte;
    }
    if (!femu_utf8_validate(dec, dlen)) {
      return FEMU_WIRE_ERR_INVALID_UTF8;
    }
    out_path->segments[out_path->segment_count++] = femu_slice_from_bytes(dec, dlen);
    slab_off += dlen;
    if (seg_end == path_len) {
      break;
    }
    pos = seg_end + 1U;
  }
  return FEMU_WIRE_OK;
}

femu_wire_err_t femu_rest_split_and_decode_path(femu_slice_t raw_path,
                                                femu_arena_t *arena,
                                                femu_rest_path_t *out_path) {
  if (arena == NULL || out_path == NULL || raw_path.len == 0U || raw_path.ptr == NULL) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  uint8_t *dec_slab = (uint8_t *)femu_arena_alloc(arena, raw_path.len);
  if (dec_slab == NULL) {
    memset(out_path, 0, sizeof(*out_path));
    return FEMU_WIRE_ERR_OOM;
  }
  return femu_rest_split_and_decode_path_into(raw_path, dec_slab, raw_path.len, out_path);
}

/* --- Pulse-Backed HTTP/2 Frame, gRPC Frame, & `grpc-message` Percent-Encoding --- */

femu_wire_err_t femu_h2_parse_frame_header(femu_slice_t buf, femu_h2_frame_hdr_t *out_hdr) {
  if (out_hdr == NULL || (buf.len > 0U && buf.ptr == NULL)) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  if (buf.len < 9U) {
    return FEMU_WIRE_NEED_MORE;
  }
  uint32_t flen = 0U, fsid = 0U, next = 0U;
  uint8_t ftype = 0U, fflags = 0U;
  uint8_t st = FemuWireSpec_h2_read_frame_header(
      (uint8_t *)(uintptr_t)buf.ptr, 9U, 0U, 9U, &flen, &ftype, &fflags, &fsid, &next);
  if (st != 0U) {
    return FEMU_WIRE_NEED_MORE;
  }
  out_hdr->length = flen;
  out_hdr->type = ftype;
  out_hdr->flags = fflags;
  out_hdr->stream_id = fsid;
  return FEMU_WIRE_OK;
}

femu_wire_err_t femu_grpc_parse_message(femu_slice_t buf,
                                        femu_slice_t *out_payload,
                                        size_t *out_consumed) {
  if (out_payload == NULL || out_consumed == NULL || (buf.len > 0U && buf.ptr == NULL)) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  *out_payload = femu_slice_from_bytes(NULL, 0U);
  *out_consumed = 0U;
  if (buf.len < 5U) {
    return FEMU_WIRE_NEED_MORE;
  }
  uint32_t mlen = 0U, next = 0U;
  uint8_t st = FemuWireSpec_grpc_read_frame_header(
      (uint8_t *)(uintptr_t)buf.ptr, 5U, 0U, 5U, &mlen, &next);
  static const femu_wire_err_t frames[] = {FEMU_WIRE_OK, FEMU_WIRE_NEED_MORE, FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL,
                                           FEMU_WIRE_ERR_GRPC_BAD_FLAG, FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE};
  uint8_t frame = wire_grpc_frame(st, buf.len - 5U, mlen);
  if (frame != 0U) {
    return frames[frame];
  }
  *out_payload = femu_slice_from_bytes(buf.ptr + 5U, (size_t)mlen);
  *out_consumed = 5U + (size_t)mlen;
  return FEMU_WIRE_OK;
}

/* Judges the message at the head of `buf` without inflating it, so a stream can wait for the rest of it, or refuse it,
 * before it acts on the message. `*wire` is the payload's length on the wire. */
femu_wire_err_t femu_grpc_frame(femu_slice_t buf, uint8_t encoding, uint32_t *wire) {
  if (!wire || (buf.len && !buf.ptr)) return FEMU_WIRE_ERR_INVALID_INPUT;
  *wire = 0U;
  if (encoding >= FEMU_ENCODING_UNKNOWN) return FEMU_WIRE_ERR_ENCODING;
  if (!grpc_encoded_frame(buf.len, buf.len ? buf.ptr[0] : 0U, encoding)) {
    femu_slice_t payload;
    size_t consumed;
    femu_wire_err_t e = femu_grpc_parse_message(buf, &payload, &consumed);
    *wire = (uint32_t)payload.len;
    return e;
  }
  /* Reuse the verified length decoder without modifying the stream (a held write can retry). */
  uint8_t header[5] = {0};
  memcpy(header + 1, buf.ptr + 1, 4U);
  uint32_t next = 0U;
  if (FemuWireSpec_grpc_read_frame_header(header, 5U, 0U, 5U, wire, &next) != 0U) return FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE;
  return *wire > buf.len - 5U ? FEMU_WIRE_NEED_MORE : FEMU_WIRE_OK;
}

femu_wire_err_t femu_grpc_decode(femu_slice_t buf, uint8_t encoding, femu_arena_t *arena,
                                 femu_slice_t *out, size_t *consumed) {
  if (!out || !consumed) return FEMU_WIRE_ERR_INVALID_INPUT;
  *out = (femu_slice_t){0};
  *consumed = 0U;
  uint32_t len;
  femu_wire_err_t head = femu_grpc_frame(buf, encoding, &len);
  if (head != FEMU_WIRE_OK) return head;
  if (!grpc_encoded_frame(buf.len, buf.ptr[0], encoding)) {
    *out = femu_slice_from_bytes(buf.ptr + 5U, len);
    *consumed = 5U + (size_t)len;
    return FEMU_WIRE_OK;
  }
  if (!arena) return FEMU_WIRE_ERR_INVALID_INPUT;
#ifdef FEMU_NO_ZLIB
  return FEMU_WIRE_ERR_ENCODING;
#else
  _Static_assert(Z_BUF_ERROR == -5 && Z_OK == 0, "grpc_inflate_more reads zlib's codes.");
  z_stream zs = {0};
  zs.next_in = (Bytef *)(uintptr_t)(buf.ptr + 5U);
  zs.avail_in = len;
  if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return FEMU_WIRE_ERR_OOM;
  /* A probe byte distinguishes exact fits from overflow. Never allocate based on ISIZE. */
  const unsigned cap = FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U;
  unsigned room = 8192U;
  uint8_t *dst = femu_arena_alloc(arena, room);
  int rc = Z_MEM_ERROR;
  if (dst) {
    zs.next_out = dst;
    zs.avail_out = room;
    rc = inflate(&zs, Z_FINISH);
    if (grpc_inflate_more(rc, zs.avail_out)) {
      uint8_t *large = femu_arena_alloc(arena, cap);
      rc = Z_MEM_ERROR;
      if (large) {
        memcpy(large, dst, room);
        dst = large;
        zs.next_out = large + room;
        zs.avail_out = cap - room;
        rc = inflate(&zs, Z_FINISH);
      }
    }
  }
  uint8_t result = grpc_inflate_result(zs.total_out, cap - 1U, rc == Z_STREAM_END, zs.avail_in);
  size_t size = zs.total_out;
  inflateEnd(&zs);
  if (rc == Z_MEM_ERROR) return FEMU_WIRE_ERR_OOM;
  if (result == 8U) return FEMU_WIRE_ERR_INFLATED_LIMIT;
  if (result != 0U) return FEMU_WIRE_ERR_GZIP;
  *out = femu_slice_from_bytes(dst, size);
  *consumed = 5U + (size_t)len;
  return FEMU_WIRE_OK;
#endif
}

static bool grpc_encode_message(femu_slice_t msg, bool tonic,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_encoded) {
  if (arena == NULL || out_encoded == NULL || (msg.len > 0U && msg.ptr == NULL)) {
    return false;
  }
  if (msg.len > 1073741824U) return false;
  uint32_t len = wire_pct_len(msg.ptr, (uint32_t)msg.len, tonic);
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, len > 0U ? len : 1U);
  if (dst == NULL) {
    return false;
  }
  (void)wire_pct_write(dst, len, msg.ptr, (uint32_t)msg.len, tonic);
  *out_encoded = femu_slice_from_bytes(dst, len);
  return true;
}

bool femu_grpc_percent_encode_message(femu_slice_t msg, femu_arena_t *arena, femu_slice_t *out_encoded) {
  return grpc_encode_message(msg, false, arena, out_encoded);
}

/* --- RFC 7541 HPACK Static Table (61 Entries) + Huffman Decoder + Request Header Block --- */

typedef struct {
  const char *name;
  const char *value;
} hpack_static_entry_t;

static const hpack_static_entry_t kHpackStatic[62] = {
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""}};

#include "femu_hpack_huffman_tables.inc"

static bool hpack_huffman_decode(femu_slice_t src, femu_arena_t *arena, femu_slice_t *out_str) {
  /* Every HPACK Huffman symbol is >= 5 bits, so decoded length is at most `src.len * 8 / 5 + 1` */
  size_t max_out = (src.len * 8U) / 5U + 2U;
  uint8_t *dst = (uint8_t *)femu_arena_alloc(arena, max_out);
  if (dst == NULL) {
    return false;
  }
  uint64_t bitbuf = 0ULL;
  uint32_t nbits = 0U;
  size_t out_len = 0U;

  size_t at = 0U;
  for (;;) {
    /* With at least 32 bits buffered while input remains, 257 (no symbol starts them) means the end of the string. */
    while (nbits < 32U && at < src.len) {
      bitbuf = (bitbuf << 8U) | (uint64_t)src.ptr[at++];
      nbits += 8U;
    }
    uint32_t sym = hpack_huff_step(kHpackHuff, kHpackHuffShort, kHpackHuffFirst, kHpackHuffCount, kHpackHuffStart,
                                   kHpackHuffLong, bitbuf, nbits, &bitbuf, &nbits);
    if (sym == 256U) return false; /* EOS inside the string, or bits that start no symbol */
    if (sym > 256U) break;
    dst[out_len++] = (uint8_t)sym;
  }

  /* Remaining padding bits MUST be <= 7 bits and all `'1'`s (prefix of EOS) per RFC 7541 §5.2 */
  if (!hpack_huff_padding_ok(bitbuf, nbits)) {
    return false;
  }
  *out_str = femu_slice_from_bytes(dst, out_len);
  return true;
}

static femu_wire_err_t hpack_decode_string(const uint8_t *buf,
                                           uint32_t limit,
                                           uint32_t *pos,
                                           femu_arena_t *arena,
                                           femu_slice_t *out_s) {
  if (*pos >= limit) {
    return FEMU_WIRE_ERR_HPACK;
  }
  bool huffman = (buf[*pos] & 0x80U) != 0U;
  uint32_t slen = 0U, next = 0U;
  uint8_t st = FemuWireSpec_hpack_decode_prefix_u32(
      (uint8_t *)(uintptr_t)buf, limit, *pos, limit, 7U, &slen, &next);
  if (!wire_hpack_string_inside(st, limit, next, slen)) {
    return FEMU_WIRE_ERR_HPACK;
  }
  femu_slice_t raw = femu_slice_from_bytes(buf + next, (size_t)slen);
  *pos = next + slen;
  if (huffman) {
    if (!hpack_huffman_decode(raw, arena, out_s)) {
      return FEMU_WIRE_ERR_HPACK;
    }
  } else {
    *out_s = raw;
  }
  return FEMU_WIRE_OK;
}


/* The caller has checked that entry `i` exists. */
static femu_hpack_entry_t *hpack_dyn_entry(const femu_hpack_table_t *dyn, uint32_t i) {
  _Static_assert(FEMU_HPACK_MAX_ENTRIES == 128U, "hpack_ring_slot and hpack_ring_push wrap at 128 entries");
  return (femu_hpack_entry_t *)(uintptr_t)&dyn->entries[hpack_ring_slot(dyn->head, i)];
}

static void hpack_dyn_evict_oldest(femu_hpack_table_t *dyn) {
  const femu_hpack_entry_t *last = hpack_dyn_entry(dyn, dyn->count - 1U);
  dyn->used_bytes = hpack_drop_bytes(dyn->used_bytes, 32U + (uint32_t)last->name_len + (uint32_t)last->val_len);
  dyn->count -= 1U;
}

static void hpack_dyn_evict_to(femu_hpack_table_t *dyn, uint32_t target_bytes) {
  while (dyn->count > 0U && dyn->used_bytes > target_bytes) hpack_dyn_evict_oldest(dyn);
}

static bool hpack_lookup_index(uint32_t idx,
                               const femu_hpack_table_t *dyn,
                               femu_arena_t *arena,
                               femu_slice_t *out_name,
                               femu_slice_t *out_val) {
  uint32_t kind = hpack_index_kind(idx, dyn == NULL ? 0U : dyn->count);
  if (kind == 0U) {
    return false;
  }
  if (kind == 1U) {
    *out_name = femu_slice_from_cstr(kHpackStatic[idx].name);
    *out_val = femu_slice_from_cstr(kHpackStatic[idx].value);
    return true;
  }
  /* Copy out of `dyn` into `arena` so subsequent dynamic-table insertions/evictions in the same
   * header block can never invalidate returned slices! */
  const femu_hpack_entry_t *ent = hpack_dyn_entry(dyn, idx - 62U);
  size_t total = (size_t)ent->name_len + (size_t)ent->val_len;
  uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, total > 0U ? total : 1U);
  if (copy == NULL) {
    return false;
  }
  if (total > 0U) {
    uint32_t first = hpack_storage_span(ent->off, (uint32_t)total);
    memcpy(copy, dyn->storage + ent->off, first);
    if (first < total) memcpy(copy + first, dyn->storage, total - first);
  }
  *out_name = femu_slice_from_bytes(copy, ent->name_len);
  *out_val = femu_slice_from_bytes(copy + ent->name_len, ent->val_len);
  return true;
}

static void hpack_dyn_insert(femu_hpack_table_t *dyn, femu_slice_t name, femu_slice_t val) {
  if (dyn == NULL) return;
  _Static_assert(FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES == 4096U, "hpack_entry_fit assumes 4096-byte entries");
  uint32_t entry_sz = hpack_entry_fit(name.len, val.len, dyn->max_bytes);
  if (entry_sz == 0U) {
    /* Entry larger than `max_bytes`: RFC 7541 §4.4 empties dynamic table without error */
    dyn->count = 0U;
    dyn->used_bytes = 0U;
    return;
  }
  hpack_dyn_evict_to(dyn, dyn->max_bytes - entry_sz);
  if (dyn->count >= FEMU_HPACK_MAX_ENTRIES) hpack_dyn_evict_oldest(dyn);
  /* The table is a ring: an insert writes one slot and copies no retained entry. */
  dyn->head = hpack_ring_push(dyn->head);
  femu_hpack_entry_t *dst = hpack_dyn_entry(dyn, 0U);
  dst->name_len = (uint16_t)name.len;
  dst->val_len = (uint16_t)val.len;
  /* FIFO eviction leaves one contiguous live arc ending at write_off. The
   * charged size includes 32 bytes per entry, so both strings fit in the free arc. */
  dst->off = (uint16_t)dyn->write_off;
  femu_slice_t parts[] = {name, val};
  for (unsigned i = 0; i < 2; i++) {
    femu_slice_t part = parts[i];
    if (part.len == 0U) continue;
    uint32_t first = hpack_storage_span(dyn->write_off, (uint32_t)part.len);
    memcpy(dyn->storage + dyn->write_off, part.ptr, first);
    if (first < part.len) memcpy(dyn->storage, part.ptr + first, part.len - first);
    dyn->write_off = hpack_storage_advance(dyn->write_off, (uint32_t)part.len);
  }
  dyn->used_bytes += entry_sz;
  dyn->count += 1U;
}

typedef struct {
  bool is_trailers;
  bool protocol_err;
  bool seen_regular;
  bool seen_method;
  bool seen_scheme;
  bool seen_path;
  bool seen_authority;
  size_t field_count; /* Regular fields, and `:authority`, which becomes the host field */
  size_t decoded_list_bytes;
} h2_hdr_parse_state_t;

static femu_wire_err_t record_h2_header(femu_h2_req_headers_t *out,
                                        h2_hdr_parse_state_t *st,
                                        femu_slice_t name,
                                        femu_slice_t val) {
  if (name.len == 0U || femu_wire_has_strict_ctl(name.ptr, name.len) ||
      femu_wire_has_header_ctl(val.ptr, val.len)) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  /* Cap expanded header list size (`SETTINGS_MAX_HEADER_LIST_SIZE = 32 KiB`) against HPACK bombs */
  if (!h2_list_admits(st->decoded_list_bytes, name.len, val.len, FEMU_HTTP1_MAX_HEADER_BYTES)) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  st->decoded_list_bytes += 32U + name.len + val.len;

  /* RFC 9113 §8.2.1: HTTP/2 field names MUST be lowercase */
  if (!h2_name_lowercase(name.ptr, name.len)) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  if (name.ptr[0] == ':') {
    /* RFC 9113 §8.1.1: pseudo-headers MUST NOT appear in trailer sections or after regular fields */
    if (st->is_trailers || st->seen_regular) {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    uint32_t pseudo = h2_pseudo_kind(name.ptr, name.len);
    if (pseudo == 1U) {
      if (st->seen_method || val.len == 0U) return FEMU_WIRE_ERR_H2_PROTOCOL;
      st->seen_method = true;
      out->method = val;
    } else if (pseudo == 2U) {
      if (st->seen_scheme || val.len == 0U) return FEMU_WIRE_ERR_H2_PROTOCOL;
      st->seen_scheme = true;
      out->scheme = val;
    } else if (pseudo == 3U) {
      if (st->seen_path || val.len == 0U || femu_wire_has_strict_ctl(val.ptr, val.len)) {
        return FEMU_WIRE_ERR_H2_PROTOCOL;
      }
      st->seen_path = true;
      out->path = val;
    } else if (pseudo == 4U) {
      if (st->seen_authority) return FEMU_WIRE_ERR_H2_PROTOCOL;
      st->seen_authority = true;
      st->field_count += 1U;
      out->authority = val;
    } else {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    return FEMU_WIRE_OK;
  }

  st->seen_regular = true;
  /* RFC 9113 §8.2.1: regular field names MUST be lowercase HTTP `tchar` tokens */
  if (!h2_name_token(name.ptr, name.len)) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  /* RFC 9113 §8.2.2: connection-specific headers forbidden in HTTP/2 (`te` may only be `"trailers"`
   * on request headers, and `proxy-connection` is forbidden alongside `connection` / `upgrade`) */
  uint32_t kind = h2_hop_kind(name.ptr, name.len);
  if (kind == 0U) kind = h2_call_kind(name.ptr, name.len);
  if (kind >= 5U && kind <= 9U) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  if (!st->is_trailers) { /* Trailer fields are checked and not kept. */
    if (st->field_count >= FEMU_HTTP1_MAX_HEADERS) return FEMU_WIRE_ERR_HEADER_TOO_LARGE;
    st->field_count += 1U;
  }
  if (kind == 10U) {
    if (st->is_trailers || !h2_is_trailers(val.ptr, val.len)) {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    out->te = val;
    return FEMU_WIRE_OK;
  }
  if (st->is_trailers) {
    /* Disallow framing headers like `content-length` in trailer sections (`RFC 9110 §6.5.1`) */
    if (kind == 11U) {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    return FEMU_WIRE_OK;
  }
  if (kind == 12U) {
    if (!out->grpc_encoding.ptr) out->grpc_encoding = val;
    out->grpc_encoding_count += 1U;
  }
  if (kind == 13U) {
    out->content_type = val;
  } else if (kind == 11U) {
    uint64_t cl = 0ULL;
    if (!parse_u64_strict(trim_ows(val.ptr, val.len), &cl)) {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    if (out->has_content_length && out->content_length != cl) {
      return FEMU_WIRE_ERR_H2_PROTOCOL;
    }
    out->has_content_length = true;
    out->content_length = cl;
  } else if (kind == 14U) {
    out->authorization = val;
  } else if (kind == 15U) {
    /* Counted apart from `extras` so no number of other fields can hide one; with more than one the request is
     * refused, so which value is kept does not matter. */
    out->origin = val;
    out->origin_count += 1U;
  } else {
    out->extras[out->extra_count].name = name;
    out->extras[out->extra_count].value = val;
    out->extra_count += 1U;
  }
  return FEMU_WIRE_OK;
}

femu_wire_err_t femu_hpack_decode_fields(femu_slice_t block,
                                         femu_hpack_table_t *dyn,
                                         femu_arena_t *arena,
                                         bool retain_fields,
                                         femu_hpack_field_fn sink,
                                         void *ctx,
                                         bool *out_rejected) {
  if (dyn == NULL || arena == NULL || sink == NULL || out_rejected == NULL ||
      block.len > (size_t)FEMU_HTTP1_MAX_HEADER_BYTES || (block.len > 0U && block.ptr == NULL)) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  *out_rejected = false;
  uint32_t limit = (uint32_t)block.len;
  uint32_t pos = 0U;
  bool seen_any_header = false;

  /* Decode the ENTIRE HPACK block even if the sink rejects a field mid-block so the connection
   * dynamic table `dyn` remains 100% synchronized for sibling streams (`RFC 9113 §4.3 & §8.1.1`)!
   * Once a field is rejected or fields need not be retained, roll back per-field `arena`
   * allocations so repeated indexed opcodes cannot amplify memory. */
  while (pos < limit) {
    uint8_t b = block.ptr[pos];
    bool discard_slices = *out_rejected || !retain_fields;
    const uint32_t kHpackFieldCkpt = 0x48504B30U;
    bool has_cp = femu_arena_checkpoint(arena, kHpackFieldCkpt);
    femu_slice_t name, val;
    bool emit = true;

    uint32_t op = hpack_opcode(b);
    uint32_t idx = 0U, next = 0U;
    bool read = FemuWireSpec_hpack_decode_prefix_u32((uint8_t *)(uintptr_t)block.ptr, limit, pos, limit,
                                                     hpack_prefix_bits(op), &idx, &next) == 0U;
    uint32_t step = wire_hpack_step(op, read, idx, seen_any_header, dyn->protocol_max_bytes);
    if (step == 0U) return FEMU_WIRE_ERR_HPACK;
    pos = next;
    if (step == 1U) {
      if (!hpack_lookup_index(idx, dyn, arena, &name, &val)) return FEMU_WIRE_ERR_HPACK;
    } else if (step == 2U) {
      dyn->max_bytes = idx;
      hpack_dyn_evict_to(dyn, idx);
      emit = false;
    } else {
      femu_slice_t dummy;
      if (step == 3U) {
        femu_wire_err_t ne = hpack_decode_string(block.ptr, limit, &pos, arena, &name);
        if (ne != FEMU_WIRE_OK) return ne;
      } else if (!hpack_lookup_index(idx, dyn, arena, &name, &dummy)) {
        return FEMU_WIRE_ERR_HPACK;
      }
      femu_wire_err_t ve = hpack_decode_string(block.ptr, limit, &pos, arena, &val);
      if (ve != FEMU_WIRE_OK) return ve;
      if (op == 2U) hpack_dyn_insert(dyn, name, val); /* the other literals leave the table alone */
    }

    if (emit) {
      seen_any_header = true;
      if (!*out_rejected && !sink(ctx, name, val)) {
        *out_rejected = true;
        discard_slices = true;
      }
    }
    if (discard_slices && has_cp) {
      (void)femu_arena_restore(arena, kHpackFieldCkpt);
    }
  }
  return FEMU_WIRE_OK;
}

typedef struct {
  femu_h2_req_headers_t *out;
  h2_hdr_parse_state_t st;
  femu_wire_err_t refusal; /* Why the first refused field was refused */
} h2_request_sink_t;

static bool h2_request_field(void *ctx, femu_slice_t name, femu_slice_t val) {
  h2_request_sink_t *rs = (h2_request_sink_t *)ctx;
  rs->refusal = record_h2_header(rs->out, &rs->st, name, val);
  return rs->refusal == FEMU_WIRE_OK;
}

static femu_wire_err_t hpack_decode_block_impl(femu_slice_t block,
                                               femu_hpack_table_t *opt_dyn,
                                               femu_arena_t *arena,
                                               bool is_trailers,
                                               femu_h2_req_headers_t *out_headers) {
  if (arena == NULL || out_headers == NULL || block.len > (size_t)FEMU_HTTP1_MAX_HEADER_BYTES ||
      (block.len > 0U && block.ptr == NULL)) {
    return FEMU_WIRE_ERR_INVALID_INPUT;
  }
  memset(out_headers, 0, sizeof(*out_headers));
  femu_hpack_table_t local_dyn;
  femu_hpack_table_t *dyn = opt_dyn;
  if (dyn == NULL) {
    femu_hpack_table_init(&local_dyn, FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES);
    dyn = &local_dyn;
  }
  h2_request_sink_t rs;
  memset(&rs, 0, sizeof(rs));
  rs.out = out_headers;
  rs.st.is_trailers = is_trailers;
  bool rejected = false;
  femu_wire_err_t e = femu_hpack_decode_fields(block, dyn, arena, !is_trailers, h2_request_field, &rs, &rejected);
  if (e != FEMU_WIRE_OK) {
    return e;
  }
  if (rejected) {
    return rs.refusal;
  }
  if (!wire_h2_request_complete(is_trailers, rs.st.seen_method, rs.st.seen_scheme, rs.st.seen_path)) {
    return FEMU_WIRE_ERR_H2_PROTOCOL;
  }
  return FEMU_WIRE_OK;
}

femu_wire_err_t femu_hpack_decode_request_headers_ex(femu_slice_t block,
                                                     femu_hpack_table_t *opt_dyn,
                                                     femu_arena_t *arena,
                                                     femu_h2_req_headers_t *out_headers) {
  return hpack_decode_block_impl(block, opt_dyn, arena, false, out_headers);
}

femu_wire_err_t femu_hpack_decode_request_trailers(femu_slice_t block,
                                                   femu_hpack_table_t *opt_dyn,
                                                   femu_arena_t *arena) {
  femu_h2_req_headers_t dummy;
  return hpack_decode_block_impl(block, opt_dyn, arena, true, &dummy);
}

femu_wire_err_t femu_hpack_decode_request_headers(femu_slice_t block,
                                                  femu_arena_t *arena,
                                                  femu_h2_req_headers_t *out_headers) {
  return femu_hpack_decode_request_headers_ex(block, NULL, arena, out_headers);
}

/* --- gRPC HTTP/2 Unary Response Encoder (`HEADERS` + `DATA` + `TRAILERS`) --- */

static size_t hpack_write_literal_without_index(uint8_t *dst, femu_slice_t name, femu_slice_t val) {
  size_t pos = 0U;
  dst[pos++] = 0x00U; /* Literal header field without indexing -- new name */
  pos += hpack_write_int7(dst + pos, name.len);
  memcpy(dst + pos, name.ptr, name.len);
  pos += name.len;
  pos += hpack_write_int7(dst + pos, val.len);
  if (val.len > 0U) {
    memcpy(dst + pos, val.ptr, val.len);
    pos += val.len;
  }
  return pos;
}

/* The field block every gRPC response starts with: `:status: 200` (static index 8) and `content-type: application/grpc`
 * as a literal without indexing (static index 31). */
static const uint8_t kGrpcInitialBlock[] = {0x88U, 0x0FU, 0x10U, 16U,  'a', 'p', 'p', 'l', 'i', 'c',
                                            'a',   't',   'i',   'o', 'n', '/', 'g', 'r', 'p', 'c',
#ifndef FEMU_NO_ZLIB
    0U, 20U, 'g','r','p','c','-','a','c','c','e','p','t','-','e','n','c','o','d','i','n','g',
    13U, 'i','d','e','n','t','i','t','y',',','g','z','i','p',
#endif
};

static bool grpc_encode_unary_response(femu_arena_t *arena,
                                     uint32_t stream_id,
                                     uint32_t grpc_status,
                                     femu_slice_t grpc_message,
                                     const femu_slice_t *opt_pb_body,
                                     bool response_open, bool tonic,
                                     const femu_http_header_t *headers,
                                     size_t header_count,
                                     femu_slice_t *out_frames) {
  if (arena == NULL || out_frames == NULL || !wire_reply_stream_ok(stream_id) ||
      (grpc_message.len > 0U && grpc_message.ptr == NULL) ||
      (opt_pb_body != NULL && opt_pb_body->len > 0U && opt_pb_body->ptr == NULL)) {
    return false;
  }
  const bool has_body = opt_pb_body != NULL;
  const size_t body_len = has_body ? opt_pb_body->len : 0U;
  femu_slice_t pct_msg = femu_slice_from_bytes(NULL, 0U);
  if (grpc_message.len > 0U && !grpc_encode_message(grpc_message, tonic, arena, &pct_msg)) return false;
  uint32_t headers_cap = femu_grpc_unary_metadata_cap(pct_msg.len, header_count, has_body);
  if (headers_cap == 0U || (header_count != 0U && headers == NULL)) return false;
  for (size_t i = 0U; i < header_count; i++) {
    if (headers[i].name.ptr == NULL || headers[i].value.ptr == NULL) return false;
    /* Each HPACK literal costs at most seven bytes beyond the name and value. */
    headers_cap = femu_grpc_unary_add_metadata(headers_cap, headers[i].name.len, headers[i].value.len);
    if (headers_cap == 0U) return false;
  }
  uint32_t cap = wire_grpc_reply_room(headers_cap, (uint32_t)pct_msg.len, response_open && header_count == 0U,
                                      has_body, body_len);
  if (cap == 0U) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  if (buf == NULL) return false;

  static const femu_slice_t kGrpcStatusName = {(const uint8_t *)"grpc-status", 11U};
  static const femu_slice_t kGrpcMsgName = {(const uint8_t *)"grpc-message", 12U};
  uint8_t status_buf[20];
  femu_slice_t status_slice = femu_slice_from_bytes(status_buf, wire_write_dec(status_buf, (uint64_t)grpc_status));

  size_t pos = 0U;
  if (has_body) {
    /* The initial HEADERS, then one DATA frame with the 5-byte gRPC prefix and the payload. */
    const size_t n = sizeof(kGrpcInitialBlock);
    memcpy(buf + 9U, kGrpcInitialBlock, n);
    femu_h2_write_frame_header(buf, (uint32_t)n, FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, stream_id);
    pos = 9U + n;
    femu_h2_write_frame_header(buf + pos, (uint32_t)(5U + body_len), FEMU_H2_FRAME_DATA, 0U, stream_id);
    femu_grpc_write_frame_header(buf + pos + 9U, 0U, (uint32_t)body_len);
    pos += 14U;
    if (body_len > 0U) memcpy(buf + pos, opt_pb_body->ptr, body_len);
    pos += body_len;
  }
  /* The final HEADERS. A refusal without a body also carries the initial response fields. */
  size_t hstart = pos + 9U;
  size_t hp = hstart;
  if (!has_body && !response_open) {
    memcpy(buf + hp, kGrpcInitialBlock, sizeof(kGrpcInitialBlock));
    hp += sizeof(kGrpcInitialBlock);
  }
  hp += hpack_write_literal_without_index(buf + hp, kGrpcStatusName, status_slice);
  if (pct_msg.len > 0U) hp += hpack_write_literal_without_index(buf + hp, kGrpcMsgName, pct_msg);
  for (size_t i = 0U; i < header_count; i++) {
    hp += hpack_write_literal_without_index(buf + hp, headers[i].name, headers[i].value);
  }
  femu_h2_write_frame_header(buf + pos, (uint32_t)(hp - hstart), FEMU_H2_FRAME_HEADERS,
                             FEMU_H2_FLAG_END_HEADERS | FEMU_H2_FLAG_END_STREAM, stream_id);
  *out_frames = femu_slice_from_bytes(buf, hp);
  return true;
}

bool femu_grpc_encode_unary_response(femu_arena_t *arena, uint32_t stream_id, uint32_t grpc_status,
                                     femu_slice_t grpc_message, const femu_slice_t *opt_pb_body,
                                     femu_slice_t *out_frames) {
  return grpc_encode_unary_response(arena, stream_id, grpc_status, grpc_message, opt_pb_body, false, false, NULL, 0U, out_frames);
}

bool femu_grpc_encode_unary_refusal(femu_arena_t *arena, uint32_t stream_id, uint32_t grpc_status,
                                    femu_slice_t grpc_message, const femu_http_header_t *headers, size_t header_count,
                                    femu_slice_t *out_frames) {
  /* The emulator sends the rewritten recursion status directly. Production splits it into trailers and normalizes the message again. */
  static const char prefix[] = "failed to decode Protobuf message:";
  static const char suffix[] = "recursion limit reached";
  bool rewritten = grpc_status == FEMU_GRPC_INVALID_ARGUMENT && grpc_message.ptr &&
                   grpc_message.len >= sizeof prefix + sizeof suffix - 2U &&
                   !memcmp(grpc_message.ptr, prefix, sizeof prefix - 1U) &&
                   !memcmp(grpc_message.ptr + (grpc_message.len - (sizeof suffix - 1U)), suffix, sizeof suffix - 1U);
  return grpc_encode_unary_response(arena, stream_id, grpc_status, grpc_message, NULL, false, rewritten, headers, header_count, out_frames);
}

bool femu_h2_encode_status_response(femu_arena_t *arena,
                                    uint32_t stream_id,
                                    uint16_t status,
                                    femu_slice_t body,
                                    femu_slice_t *out_frames) {
  if (arena == NULL || out_frames == NULL || !wire_reply_stream_ok(stream_id) || status < 100U || status > 999U || body.len > 16384U ||
      (body.len > 0U && body.ptr == NULL)) {
    return false;
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, 9U + 5U + 9U + body.len);
  if (buf == NULL) return false;
  size_t pos = 9U + wire_status_field(buf + 9U, status, false);
  uint8_t flags = 0U;
  (void)wire_fragment(5U, 16384U, true, body.len == 0U, &flags);
  femu_h2_write_frame_header(buf, 5U, FEMU_H2_FRAME_HEADERS, flags, stream_id);
  if (body.len > 0U) {
    femu_h2_write_frame_header(buf + pos, (uint32_t)body.len, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, stream_id);
    pos += 9U;
    memcpy(buf + pos, body.ptr, body.len);
    pos += body.len;
  }
  *out_frames = femu_slice_from_bytes(buf, pos);
  return true;
}

bool femu_grpc_encode_response_headers_with_metadata(femu_arena_t *arena,
                                                     uint32_t stream_id,
                                                     const femu_http_header_t *headers,
                                                     size_t header_count,
                                                     femu_slice_t *out_frame) {
  if (arena == NULL || out_frame == NULL || !wire_reply_stream_ok(stream_id)) {
    return false;
  }
  size_t cap = 9U + sizeof(kGrpcInitialBlock);
  for (size_t i = 0U; i < header_count; i++) {
    if (!femu_bytes_budget_fits(headers[i].name.len, headers[i].value.len, cap, SIZE_MAX / 2U)) return false;
    cap += 24U + headers[i].name.len + headers[i].value.len;
  }
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, cap);
  if (buf == NULL) return false;
  size_t hp = 9U + sizeof(kGrpcInitialBlock);
  memcpy(buf + 9U, kGrpcInitialBlock, sizeof(kGrpcInitialBlock));
  for (size_t i = 0U; i < header_count; i++) {
    if (headers[i].name.len > 0U) hp += hpack_write_literal_without_index(buf + hp, headers[i].name, headers[i].value);
  }
  femu_h2_write_frame_header(
      buf, (uint32_t)(hp - 9U), FEMU_H2_FRAME_HEADERS, FEMU_H2_FLAG_END_HEADERS, stream_id);
  *out_frame = femu_slice_from_bytes(buf, hp);
  return true;
}

bool femu_grpc_encode_response_headers(femu_arena_t *arena,
                                       uint32_t stream_id,
                                       femu_slice_t *out_frame) {
  return femu_grpc_encode_response_headers_with_metadata(arena, stream_id, NULL, 0U, out_frame);
}

bool femu_grpc_encode_response_trailers(femu_arena_t *arena,
                                        uint32_t stream_id,
                                        uint32_t grpc_status,
                                        femu_slice_t grpc_message,
                                        femu_slice_t *out_frame) {
  return femu_grpc_encode_response_trailers_with_metadata(arena, stream_id, grpc_status, grpc_message, NULL, 0U, out_frame);
}

bool femu_grpc_encode_response_trailers_with_metadata(femu_arena_t *arena,
                                        uint32_t stream_id,
                                        uint32_t grpc_status,
                                        femu_slice_t grpc_message,
                                        const femu_http_header_t *headers,
                                        size_t header_count,
                                        femu_slice_t *out_frame) {
  return grpc_encode_unary_response(arena, stream_id, grpc_status, grpc_message, NULL, true, false, headers, header_count, out_frame);
}

#endif /* !C2PULSE */
