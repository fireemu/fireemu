#ifndef FEMU_STORAGE_CONFIG_ENCODING_H
#define FEMU_STORAGE_CONFIG_ENCODING_H
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_storage_base64_loose.h"
#include "femu_svc_ascii.h"

typedef enum { SC_KEY_OK = 0, SC_KEY_UNUSABLE, SC_KEY_SHORT, SC_KEY_UNSUPPORTED } sc_key_result_t;

/* DER cursors use offsets into one immutable input. A zero end always indicates failure. The reference accepts one to three length octets and ignores the optional algorithm parameters. */
_include_pulse(FemuStorageConfigDer,
  let der_octet (s: Seq.seq FStar.UInt8.t) (i: nat) : nat =
    if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  let first (s: Seq.seq FStar.UInt8.t) (at: nat) : nat =
    let c = der_octet s (at + 1) in if c < 128 then at + 2 else at + 2 + (c - 128)

  let size (s: Seq.seq FStar.UInt8.t) (at: nat) : nat =
    let c = der_octet s (at + 1) in
    if c < 128 then c else if c = 129 then der_octet s (at + 2)
    else if c = 130 then 256 * der_octet s (at + 2) + der_octet s (at + 3)
    else 65536 * der_octet s (at + 2) + 256 * der_octet s (at + 3) + der_octet s (at + 4)

  let stop (s: Seq.seq FStar.UInt8.t) (at limit tag: nat) : nat =
    let c = der_octet s (at + 1) in
    let last = first s at + size s at in
    if der_octet s at = tag && c <> 128 && c <= 131 && last <= limit then last else 0

  let integer (s: Seq.seq FStar.UInt8.t) (at limit: nat) : nat =
    let last = stop s at limit 2 in
    if first s at < last && der_octet s (first s at) < 128 then last else 0

  let oid (s: Seq.seq FStar.UInt8.t) (at limit: nat) : nat =
    if limit = at + 9 && der_octet s at = 42 && der_octet s (at + 1) = 134 && der_octet s (at + 2) = 72 &&
    der_octet s (at + 3) = 134 && der_octet s (at + 4) = 247 && der_octet s (at + 5) = 13 &&
    der_octet s (at + 6) = 1 && der_octet s (at + 7) = 1 && der_octet s (at + 8) = 1 then 1 else 0

  let algorithm (s: Seq.seq FStar.UInt8.t) (at limit: nat) : nat =
    let last = stop s at limit 48 in
    let child = first s at in
    if oid s (first s child) (stop s child last 6) = 1 then last else 0

  let fields (s: Seq.seq FStar.UInt8.t) (at limit priv: nat) : nat =
    let end_seq = stop s at limit 48 in
    let child = first s at in
    let p = if priv = 1 then integer s child limit else child in
    let e = integer s p limit in
    let last = integer s e limit in
    if end_seq = 0 || end_seq <> limit || p = 0 || e = 0 || (priv = 0 && last <> limit) then 0 else last

  let wrapper (s: Seq.seq FStar.UInt8.t) (len priv: nat) : nat =
    let end_seq = stop s 0 len 48 in
    let child = first s 0 in
    let p = if priv = 1 then integer s child len else child in
    let i = algorithm s p len in
    let last = stop s i len (if priv = 1 then 4 else 3) in
    if end_seq = 0 || end_seq <> len || p = 0 || i = 0 then 0
    else if priv = 1 then last
    else if last = len && first s i < last && der_octet s (first s i) = 0 then last else 0
)

#define SC_FIRST(s, at) ((_specint)_inline_pulse(FemuStorageConfigDer.first (reveal val_##s) $((_specint)(at))))
#define SC_STOP(s, at, lim, tag) ((_specint)_inline_pulse(FemuStorageConfigDer.stop (reveal val_##s) $((_specint)(at)) $((_specint)(lim)) $((_specint)(tag))))
#define SC_INT(s, at, lim) ((_specint)_inline_pulse(FemuStorageConfigDer.integer (reveal val_##s) $((_specint)(at)) $((_specint)(lim))))
#define SC_ALG(s, at, lim) ((_specint)_inline_pulse(FemuStorageConfigDer.algorithm (reveal val_##s) $((_specint)(at)) $((_specint)(lim))))

static inline size_t sc_der_take(_array const uint8_t *s, size_t at, size_t limit, uint8_t tag, _out size_t *body)
  _requires(at <= limit && limit <= s._length)
  _ensures((_specint)return == SC_STOP(s, at, limit, tag))
  _ensures(return == 0 ==> *body == 0)
  _ensures(return > 0 ==> (_specint)*body == SC_FIRST(s, at) && at < *body && *body <= return && return <= limit && s[at] == tag)
{
  *body = 0U;
  if (limit - at < 2U || s[at] != tag) return 0U;
  size_t start = at + 2U, n = s[at + 1U];
  if (n >= 128U) {
    size_t bytes = n - 128U;
    if (bytes == 0U || bytes > 3U || bytes > limit - start) return 0U;
    start += bytes;
    n = s[at + 2U];
    if (bytes >= 2U) n = 256U * n + s[at + 3U];
    if (bytes == 3U) {
      size_t low = s[at + 4U], room = limit - start;
      if (low > room || n > (room - low) / 256U) return 0U;
      n = 256U * n + low;
    }
  }
  if (n > limit - start) return 0U;
  *body = start;
  return start + n;
}

/* The sign octet is retained here. Both the DER and JSON representations drop leading zeroes in the same pass. */
static inline size_t sc_der_uint(_array const uint8_t *s, size_t at, size_t limit, _out size_t *body)
  _requires(at <= limit && limit <= s._length)
  _ensures((_specint)return == SC_INT(s, at, limit))
  _ensures(return == 0 ==> *body == 0)
  _ensures(return > 0 ==> (_specint)*body == SC_FIRST(s, at) && at < *body && *body < return && return <= limit && s[at] == 2 && s[*body] < 128)
{
  size_t start;
  size_t end = sc_der_take(s, at, limit, 2U, &start);
  if (start == end || s[start] >= 128U) {
    *body = 0U;
    return 0U;
  }
  *body = start;
  return end;
}

static inline size_t sc_strip(_array const uint8_t *s, size_t at, size_t end)
  _requires(at < end && end <= s._length)
  _ensures(at <= return && return < end && (return + 1 == end || s[return] != 0))
  _ensures(_forall(size_t j, (at <= j && j < return) ==> s[j] == 0))
{
  size_t i = at;
  while (i < end - 1U)
    _invariant(at <= i && i < end && end <= s._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> s[j] == 0))
    _decreases(end - i)
  {
    if (s[i] != 0U) return i;
    i++;
  }
  return i;
}

/* AlgorithmIdentifier must name rsaEncryption. The outer cursor skips the complete sequence. */
static inline size_t sc_rsa_algorithm(_array const uint8_t *s, size_t at, size_t limit)
  _requires(at <= limit && limit <= s._length)
  _ensures((_specint)return == SC_ALG(s, at, limit))
  _ensures(return > 0 ==> at < return && return <= limit && s[at] == 48)
{
  size_t seq, oid;
  size_t end = sc_der_take(s, at, limit, 48U, &seq);
  if (end == 0U) return 0U;
  size_t last = sc_der_take(s, seq, end, 6U, &oid);
  if (last - oid != 9U) return 0U;
  if (s[oid] != 42U || s[oid + 1U] != 134U || s[oid + 2U] != 72U || s[oid + 3U] != 134U ||
      s[oid + 4U] != 247U || s[oid + 5U] != 13U || s[oid + 6U] != 1U || s[oid + 7U] != 1U || s[oid + 8U] != 1U) return 0U;
  return end;
}

/* Only the two unsigned public fields are read. A private container has an additional version and may have trailing fields. */
static inline size_t sc_key_fields(_array const uint8_t *s, size_t at, size_t limit, bool private_form,
                                   _out size_t *n_first, _out size_t *n_end, _out size_t *e_first)
  _requires(at <= limit && limit <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuStorageConfigDer.fields (reveal val_s) $((_specint)at) $((_specint)limit) $((_specint)(private_form ? 1 : 0))))
  _ensures(return == 0 ==> *n_first == 0 && *n_end == 0 && *e_first == 0)
  _ensures(return > 0 ==> at < *n_first && *n_first < *n_end && *n_end < *e_first && *e_first < return && return <= limit)
  _ensures(return > 0 ==> (_specint)limit == SC_STOP(s, at, limit, 48) && (_specint)return == SC_INT(s, *n_end, limit))
  _ensures(return > 0 ==> (_specint)*e_first == SC_FIRST(s, *n_end) && s[*n_first] < 128 && s[*e_first] < 128)
  _ensures(return > 0 && !private_form ==> return == limit && (_specint)*n_end == SC_INT(s, SC_FIRST(s, at), limit))
  _ensures(return > 0 && private_form ==> (_specint)*n_end == SC_INT(s, SC_INT(s, SC_FIRST(s, at), limit), limit))
{
  *n_first = 0U;
  *n_end = 0U;
  *e_first = 0U;
  size_t p;
  size_t end = sc_der_take(s, at, limit, 48U, &p);
  if (end == 0U || end != limit) return 0U;
  if (private_form) {
    size_t version;
    p = sc_der_uint(s, p, end, &version);
    if (p == 0U) return 0U;
  }
  size_t n, e;
  size_t next = sc_der_uint(s, p, end, &n);
  if (next == 0U) return 0U;
  size_t last = sc_der_uint(s, next, end, &e);
  if (last == 0U || (!private_form && last != end)) return 0U;
  *n_first = n;
  *n_end = next;
  *e_first = e;
  return last;
}

/* SubjectPublicKeyInfo ends in a byte-aligned bit string. The private wrapper carries an octet string followed by optional fields. */
static inline size_t sc_key_wrapper(_array const uint8_t *s, size_t len, bool private_form, _out size_t *body)
  _requires(len <= s._length)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuStorageConfigDer.wrapper (reveal val_s) $((_specint)len) $((_specint)(private_form ? 1 : 0))))
  _ensures(return == 0 ==> *body == 0)
  _ensures(return > 0 ==> 0 < *body && *body <= return && return <= len && (_specint)len == SC_STOP(s, 0, len, 48))
  _ensures(return > 0 && !private_form ==> return == len && s[*body - 1] == 0 &&
           (_specint)return == SC_STOP(s, SC_ALG(s, SC_FIRST(s, 0), len), len, 3))
  _ensures(return > 0 && private_form ==> (_specint)return == SC_STOP(s, SC_ALG(s, SC_INT(s, SC_FIRST(s, 0), len), len), len, 4))
{
  *body = 0U;
  size_t at;
  size_t end = sc_der_take(s, 0U, len, 48U, &at);
  if (end == 0U || end != len) return 0U;
  if (private_form) {
    size_t version;
    at = sc_der_uint(s, at, len, &version);
    if (at == 0U) return 0U;
  }
  size_t p = sc_rsa_algorithm(s, at, len);
  if (p == 0U) return 0U;
  size_t start;
  size_t last = sc_der_take(s, p, len, private_form ? 4U : 3U, &start);
  if (last == 0U) return 0U;
  if (!private_form) {
    if (last != len || start == last || s[start] != 0U) return 0U;
    start++;
  }
  *body = start;
  return last;
}
#undef SC_FIRST
#undef SC_STOP
#undef SC_INT
#undef SC_ALG

/* The exponent has exactly three octets after stripping any sign or leading zero padding. */
static inline bool sc_exponent(_array const uint8_t *s, size_t at, size_t end)
  _requires(at <= end && end <= s._length)
  _ensures(return == (end - at == 3 && s[at] == 1 && s[at + 1] == 0 && s[at + 2] == 1))
{
  return end - at == 3U && s[at] == 1U && s[at + 1U] == 0U && s[at + 2U] == 1U;
}

/* Check the normalized magnitude before copying any bytes. The zero and short diagnostics take precedence over an unsupported exponent. */
static inline sc_key_result_t sc_key_from(_array const uint8_t *s, size_t at, size_t end, bool exponent, _array uint8_t *out)
  _requires(at < end && end <= s._length && out._length >= 256)
  _ensures(0 <= return && return <= 3 && out._length == _old(out._length))
  _ensures((return == 1) == (end - at == 1 && s[at] == 0))
  _ensures((return == 2) == (!(end - at == 1 && s[at] == 0) && (end - at < 256 || (end - at == 256 && s[at] < 128))))
  _ensures((return == 0) == (end - at == 256 && s[at] >= 128 && s[end - 1] % 2 == 1 && exponent))
  _ensures(return == 0 ==> _forall(size_t j, j < 256 ==> out[j] == s[at + j]))
  _ensures(_forall(size_t j, ((return != 0 || j >= 256) && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t n = end - at;
  if (n == 1U && s[at] == 0U) return SC_KEY_UNUSABLE;
  if (n < 256U || (n == 256U && s[at] < 128U)) return SC_KEY_SHORT;
  if (n != 256U || s[end - 1U] % 2U == 0U || !exponent) return SC_KEY_UNSUPPORTED;
  size_t i = 0U;
  while (i < 256U)
    _invariant(i <= 256 && at < end && end - at == 256 && end <= s._length)
    _invariant(out._length == _old(out._length) && out._length >= 256)
    _invariant(_forall(size_t j, j < i ==> out[j] == s[at + j]))
    _invariant(_forall(size_t j, (i <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(256 - i)
  {
    out[i] = s[at + i];
    i++;
  }
  return SC_KEY_OK;
}

static inline bool sc_starts(_array const uint8_t *s, size_t len, size_t at, _array const uint8_t *word, size_t n)
  _requires(len <= s._length && n <= word._length)
  _ensures(return == (at <= len && n <= len - at && _forall(size_t j, j < n ==> s[at + j] == word[j])))
{
  if (at > len || n > len - at) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(at <= len && n <= len - at && len <= s._length && i <= n && n <= word._length)
    _invariant(_forall(size_t j, j < i ==> s[at + j] == word[j]))
    _decreases(n - i)
  {
    if (s[at + i] != word[i]) return false;
    i++;
  }
  return true;
}

static inline bool sc_is_space(uint8_t b)
  _ensures(return == (b == 32 || (b >= 9 && b <= 13)))
{ return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == 0x0BU || b == 0x0CU; }

/* A PEM payload has ASCII whitespace interspersed between base64 characters. */
_include_pulse(FemuStorageConfigPayload,
  let keep (b: FStar.UInt8.t) : nat =
    let c = FStar.UInt8.v b in if c = 32 || (c >= 9 && c <= 13) then 0 else 1

  let rec count (s: Seq.seq FStar.UInt8.t) (lo hi: nat) : Tot nat (decreases hi) =
    if hi <= lo || hi > Seq.length s then 0
    else count s lo (hi - 1) + keep (Seq.index s (hi - 1))

  let step (s: Seq.seq FStar.UInt8.t) (lo i: nat)
    : Lemma (requires lo <= i /\ i < Seq.length s)
            (ensures count s lo (i + 1) == count s lo i + keep (Seq.index s i)) = ()
)
#define SC_COUNT(s, lo, hi) ((_specint)_inline_pulse((FemuStorageConfigPayload.count (reveal val_##s) $((_specint)(lo)) $((_specint)(hi)))))
#define SC_DATA(c) ((c) != 32 && ((c) < 9 || (c) > 13))
static inline size_t sc_pem_data(_array const uint8_t *s, size_t lo, size_t hi, _array uint8_t *out)
  _requires(lo <= hi && hi <= s._length && hi - lo <= out._length)
  _ensures(return <= hi - lo && (_specint)return == SC_COUNT(s, lo, hi) && out._length == _old(out._length))
  _ensures(_forall(size_t j, (lo <= j && j < hi && SC_DATA(s[j])) ==>
           SC_COUNT(s, lo, j) < (_specint)return && out[SC_COUNT(s, lo, j)] == s[j]))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  size_t i = lo, n = 0U;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && hi - lo <= out._length)
    _invariant(n <= i - lo && (_specint)n == SC_COUNT(s, lo, i) && out._length == _old(out._length))
    _invariant(_forall(size_t j, (lo <= j && j < i && SC_DATA(s[j])) ==>
               SC_COUNT(s, lo, j) < (_specint)n && out[SC_COUNT(s, lo, j)] == s[j]))
    _invariant(_forall(size_t j, (n <= j && j < out._length) ==> out[j] == _old(out[j])))
    _decreases(hi - i)
  {
    _ghost_stmt(FemuStorageConfigPayload.step (reveal val_s) (SizeT.v $(lo)) (SizeT.v $(i)));
    if (!sc_is_space(s[i])) {
      out[n] = s[i];
      n++;
    }
    i++;
  }
  return n;
}
#undef SC_COUNT
#undef SC_DATA

/* Ignore any number of trailing padding bytes. An embedded padding byte is still checked against the alphabet. */
static inline size_t sc_padding_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (return > 0 ==> s[return - 1] != 61))
  _ensures(_forall(size_t j, (return <= j && j < len) ==> s[j] == 61))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> s[j] == 61))
    _decreases(i)
  {
    if (s[i - 1U] != '=') return i;
    i--;
  }
  return 0U;
}

/* Only URL-safe digits may precede padding in a JWK. Zero denotes a malformed or empty decoded field. */
#define SC_URL_INPUT(s, n) (_forall(size_t j, j < n ==> FEMU_STORAGE_LOOSE_AT(s, j) < 64 && s[j] != 43 && s[j] != 47))
static inline size_t sc_b64url(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && len <= out._length)
  _ensures(out._length == _old(out._length) && return <= len)
  _ensures(SC_URL_INPUT(s, len) ==> (_specint)return == 6 * (_specint)len / 8)
  _ensures(return > 0 ==> SC_URL_INPUT(s, len))
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == FEMU_STORAGE_LOOSE_BYTE(s, j)))
  _ensures(_forall(size_t j, (return <= j && j < out._length) ==> out[j] == _old(out[j])))
{
  if (femu_storage_loose_end(s, len) != len) return 0U;
  if (femu_svc_find(s, 0U, len, '+') != len || femu_svc_find(s, 0U, len, '/') != len) return 0U;
  return femu_storage_loose_decode(s, len, out);
}
#undef SC_URL_INPUT

static inline bool sc_account_name(_array const uint8_t *s, size_t len, size_t limit)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= limit && _forall(size_t j, j < len ==> s[j] != 47 && s[j] != 13 && s[j] != 10)))
{
  if (len == 0U || len > limit) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] != 47 && s[j] != 13 && s[j] != 10))
    _decreases(len - i)
  {
    if (s[i] == '/' || s[i] == '\r' || s[i] == '\n') return false;
    i++;
  }
  return true;
}

/* Clear the specified prefix before releasing the owning storage. Volatile keeps every store observable in C. */
static inline void sc_wipe(_array volatile uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures(bytes._length == _old(bytes._length))
  _ensures(_forall(size_t j, j < len ==> bytes[j] == 0))
  _ensures(_forall(size_t j, (len <= j && j < bytes._length) ==> bytes[j] == _old(bytes[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= bytes._length && bytes._length == _old(bytes._length))
    _invariant(_forall(size_t j, j < i ==> bytes[j] == 0))
    _invariant(_forall(size_t j, (i <= j && j < bytes._length) ==> bytes[j] == _old(bytes[j])))
    _decreases(len - i)
  {
    bytes[i] = 0U;
    i++;
  }
}

/* Error text is selected by index so that it cannot contain any part of the input. */
static inline uint32_t sc_key_error(sc_key_result_t result, bool json)
  _ensures(return == (result == 0 ? 0 : result == 2 ? 1 : result == 3 ? 2 : json ? 3 : 4))
  _ensures(return <= 4)
{
  if (result == SC_KEY_OK) return 0U;
  if (result == SC_KEY_SHORT) return 1U;
  if (result == SC_KEY_UNSUPPORTED) return 2U;
  return json ? 3U : 4U;
}

static inline uint32_t sc_errno_kind(int e)
  _ensures(return == (e == ENOENT ? 1 : e == EACCES || e == EPERM ? 2 : e == EISDIR ? 3 : 0))
  _ensures(return <= 3)
{
  if (e == ENOENT) return 1U;
  if (e == EACCES || e == EPERM) return 2U;
  return e == EISDIR ? 3U : 0U;
}

/* Check the registration limit first, then file size and scratch capacity, in the order the CLI reports them. */
static inline uint32_t sc_file_limit(size_t count, size_t max_count, size_t len, size_t max_len, size_t available, _out size_t *scratch)
  _ensures(return == (count >= max_count ? 1 : len > max_len ? 2 : 2 * (_specint)len + 1024 > (_specint)available ? 3 : 0))
  _ensures((_specint)*scratch == (return == 0 ? 2 * (_specint)len + 1024 : 0))
  _ensures(*scratch <= available)
{
  *scratch = 0U;
  if (count >= max_count) return 1U;
  if (len > max_len) return 2U;
  if (available < 1024U || len > (available - 1024U) / 2U) return 3U;
  *scratch = 2U * len + 1024U;
  return 0U;
}
#endif
