#ifndef FEMU_HOST_GUARD_H
#define FEMU_HOST_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pal.h"
#include "femu_bytes_decide.h"

/* DNS-rebinding Host-header guard (`network.allowedHosts`, `network.allowNonLoopbackHosts`),
 * matching Rust `fireemu_core_session::host_guard`. */

#define FEMU_HOST_MAX_NAME_BYTES 253U
#define FEMU_HOST_MAX_ENTRIES 128U

typedef enum {
  FEMU_HOST_ANY = 0,
  FEMU_HOST_EXACT = 1,
  FEMU_HOST_SUFFIX = 2,
} femu_host_entry_kind_t;

typedef enum {
  FEMU_HOST_PARSE_OK = 0,
  FEMU_HOST_PARSE_ERR_SYNTAX = 1,
  FEMU_HOST_PARSE_ERR_IP = 2,
} femu_host_parse_err_t;

typedef struct {
  femu_host_entry_kind_t kind;
  char value[FEMU_HOST_MAX_NAME_BYTES + 2U]; /* NUL-terminated; leading '.' for SUFFIX */
  size_t len;
} femu_host_entry_t;

typedef struct {
  bool single_label;
  size_t count;
  size_t cap;
  femu_host_entry_t *entries;
} femu_host_policy_t;

static inline void femu_host_policy_destroy(femu_host_policy_t *p) {
  if (p == NULL) return;
  free(p->entries);
  p->entries = NULL;
  p->count = 0U;
  p->cap = 0U;
}

static inline bool femu_host_policy_push(femu_host_policy_t *p, const femu_host_entry_t *entry) {
  if (p->count == p->cap) {
    uint64_t ncap = 0U;
    if (!femu_cap_grow(p->cap, sizeof(femu_host_entry_t), &ncap) || ncap > SIZE_MAX / sizeof(femu_host_entry_t))
      return false;
    femu_host_entry_t *ne = (femu_host_entry_t *)realloc(p->entries, ncap * sizeof(*ne));
    if (ne == NULL) return false;
    p->entries = ne;
    p->cap = ncap;
  }
  p->entries[p->count++] = *entry;
  return true;
}

static inline bool femu_host_policy_clone(femu_host_policy_t *dst, const femu_host_policy_t *src) {
  memset(dst, 0, sizeof(*dst));
  dst->single_label = src->single_label;
  if (src->count == 0U) return true;
  dst->entries = (femu_host_entry_t *)malloc(src->count * sizeof(*dst->entries));
  if (dst->entries == NULL) return false;
  memcpy(dst->entries, src->entries, src->count * sizeof(*dst->entries));
  dst->count = src->count;
  dst->cap = src->count;
  return true;
}

/* Pure PAL kernel: validates an ASCII decimal TCP port string (`0..=65535`, non-empty, digits only;
 * leading zeros allowed as in Rust `u16::from_str`). */
_include_pulse(FemuHostGuard,
  (* The decimal value of the first n bytes of s, each read as a digit (a byte below 48 counts as 0). *)
  let rec dec (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > Seq.length s then 0
    else dec s (n - 1) * 10 + (let b = FStar.UInt8.v (Seq.index s (n - 1)) in if b >= 48 then b - 48 else 0)
  let dec_step (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures dec s (k + 1) == dec s k * 10 + (let b = FStar.UInt8.v (Seq.index s k) in if b >= 48 then b - 48 else 0)) = ()
  (* The value only grows with more bytes. *)
  let rec dec_grows (s: Seq.seq FStar.UInt8.t) (i: nat) (n: nat)
    : Lemma (requires i <= n /\ n <= Seq.length s) (ensures dec s i <= dec s n) (decreases n - i) =
    if i = n then () else dec_grows s i (n - 1)
  (* IPv4 (Rust Ipv4Addr::from_str). Results that are truth values are 1 or 0: the name of the boolean type is a C
     macro inside this block. *)
  let is_dig (b: FStar.UInt8.t) = 48 <= FStar.UInt8.v b && FStar.UInt8.v b <= 57
  (* The end of the run of digits that starts at i. *)
  let rec run_end (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases (if i >= Seq.length s then 0 else Seq.length s - i)) =
    if i >= Seq.length s then i else if is_dig (Seq.index s i) then run_end s (i + 1) else i
  (* The decimal value of the bytes from i up to j. *)
  let rec decr (s: Seq.seq FStar.UInt8.t) (i: nat) (j: nat) : Tot nat (decreases j) =
    if j <= i || j > Seq.length s then 0
    else decr s i (j - 1) * 10 + (let b = FStar.UInt8.v (Seq.index s (j - 1)) in if b >= 48 then b - 48 else 0)
  (* One octet from i up to j: 1 to 3 digits, no leading zero unless it is the only digit, at most 255. *)
  let octet_ok (s: Seq.seq FStar.UInt8.t) (i: nat) (j: nat) : int =
    if i + 1 <= j && j <= i + 3 && (j = i + 1 || (i < Seq.length s && FStar.UInt8.v (Seq.index s i) <> 48))
       && decr s i j <= 255 then 1 else 0
  (* k octets from i to the end, separated by dots. *)
  let rec ip_from (s: Seq.seq FStar.UInt8.t) (i: nat) (k: nat) : Tot int (decreases k) =
    if k = 0 then 0
    else let j = run_end s i in
      if octet_ok s i j <> 1 then 0
      else if k = 1 then (if j = Seq.length s then 1 else 0)
      else if j < Seq.length s && FStar.UInt8.v (Seq.index s j) = 46 then ip_from s (j + 1) (k - 1) else 0
  let ip_step (s: Seq.seq FStar.UInt8.t) (i: nat) (k: nat) (j: nat)
    : Lemma (requires k > 1 /\ j == run_end s i /\ octet_ok s i j == 1 /\ j < Seq.length s
                      /\ FStar.UInt8.v (Seq.index s j) == 46)
            (ensures ip_from s i k == ip_from s (j + 1) (k - 1)) = ()
  (* Host names: optional single trailing dot dropped, 1 to 253 bytes, non-empty labels of A-Z a-z 0-9 - _ . *)
  let name_char (b: FStar.UInt8.t) =
    let v = FStar.UInt8.v b in (65 <= v && v <= 90) || (97 <= v && v <= 122) || (48 <= v && v <= 57) || v = 45 || v = 95
  let good (s: Seq.seq FStar.UInt8.t) (k: nat{k < Seq.length s}) =
    name_char (Seq.index s k) || (FStar.UInt8.v (Seq.index s k) = 46 && k > 0 && FStar.UInt8.v (Seq.index s (k - 1)) <> 46)
  let rec all_good (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot int (decreases n) =
    if n = 0 then 1 else if n > Seq.length s then 0 else if all_good s (n - 1) = 1 && good s (n - 1) then 1 else 0
  let name_len (s: Seq.seq FStar.UInt8.t) : nat =
    if Seq.length s > 0 && FStar.UInt8.v (Seq.index s (Seq.length s - 1)) = 46 then Seq.length s - 1 else Seq.length s
  let name_valid (s: Seq.seq FStar.UInt8.t) : int =
    let n = name_len s in
    if 1 <= n && n <= 253 && all_good s n = 1 && FStar.UInt8.v (Seq.index s (n - 1)) <> 46 then 1 else 0
  let rec all_good_at (s: Seq.seq FStar.UInt8.t) (n: nat) (k: nat)
    : Lemma (requires all_good s n = 1 /\ k < n) (ensures k < Seq.length s /\ good s k) (decreases n) =
    if k = n - 1 then () else all_good_at s (n - 1) k
  let all_good_step (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires all_good s k = 1 /\ k < Seq.length s /\ good s k) (ensures all_good s (k + 1) = 1) = ()
  let all_good_stop (s: Seq.seq FStar.UInt8.t) (k: nat) (n: nat)
    : Lemma (requires k < n /\ n <= Seq.length s /\ not (good s k)) (ensures all_good s n = 0) =
    if all_good s n = 1 then all_good_at s n k else ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_HOST_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_HOST_DEC(s, n) ((_specint)_inline_pulse(FemuHostGuard.dec (reveal val_##s) (SizeT.v $(n))))

/* Pure PAL kernel: a decimal port 0..=65535 (leading zeros allowed, as Rust's u16 parse). */
static inline bool femu_host_port_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len > 0 && _forall(size_t j, j < len ==> FEMU_HOST_DIGIT(s[j])) && FEMU_HOST_DEC(s, len) <= 65535))
{
  if (len == 0U) return false;
  uint32_t v = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(s._length == len && i <= len)
    _invariant(_forall(size_t k, k < i ==> FEMU_HOST_DIGIT(s[k])))
    _invariant((_specint)v == FEMU_HOST_DEC(s, i) && v <= 65535)
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c < (uint8_t)'0' || c > (uint8_t)'9') return false;
    _ghost_stmt(FemuHostGuard.dec_step (reveal val_s) (SizeT.v $(i)));
    v = v * 10U + (uint32_t)(c - (uint8_t)'0');
    if (v > 65535U) {
      _ghost_stmt(FemuHostGuard.dec_grows (reveal val_s) (SizeT.v $(i) + 1) (SizeT.v $(len)));
      return false;
    }
    i = i + 1U;
  }
  return true;
}

#define FEMU_HOST_LOWER(b) ((b) >= 65 && (b) <= 90 ? (b) + 32 : (b))

/* The end of the run of ASCII digits that starts at `at`. */
static inline size_t femu_host_run_end(_array const uint8_t *s, size_t len, size_t at)
  _requires(s._length == len && at <= len)
  _ensures(at <= return && return <= len)
  _ensures((_specint)return == (_specint)_inline_pulse(FemuHostGuard.run_end (reveal val_s) (SizeT.v $(at))))
  _ensures(_forall(size_t t, at <= t && t < return ==> FEMU_HOST_DIGIT(s[t])))
{
  size_t k = at;
  while (k < len && s[k] >= 48U && s[k] <= 57U)
    _invariant(s._length == len && at <= k && k <= len)
    _invariant(_forall(size_t t, at <= t && t < k ==> FEMU_HOST_DIGIT(s[t])))
    _invariant((_specint)_inline_pulse(FemuHostGuard.run_end (reveal val_s) (SizeT.v $(at))) ==
               (_specint)_inline_pulse(FemuHostGuard.run_end (reveal val_s) (SizeT.v $(k))))
    _decreases(len - k)
  {
    k = k + 1U;
  }
  return k;
}

/* Whether the digits from `i` up to `j` form one IPv4 octet. */
static inline bool femu_host_octet_ok(_array const uint8_t *s, size_t i, size_t j)
  _requires(i <= j && j <= s._length)
  _requires(_forall(size_t t, i <= t && t < j ==> FEMU_HOST_DIGIT(s[t])))
  _ensures(return == ((_specint)_inline_pulse(FemuHostGuard.octet_ok (reveal val_s) (SizeT.v $(i)) (SizeT.v $(j))) == 1))
{
  if (j - i == 0U || j - i > 3U) return false;
  if (j - i > 1U && s[i] == 48U) return false;
  uint32_t v = 0U;
  size_t k = i;
  while (k < j)
    _invariant(i <= k && k <= j && j <= s._length && j - i <= 3)
    _invariant(_forall(size_t t, i <= t && t < j ==> FEMU_HOST_DIGIT(s[t])))
    _invariant((_specint)v == (_specint)_inline_pulse(FemuHostGuard.decr (reveal val_s) (SizeT.v $(i)) (SizeT.v $(k))))
    _invariant((_specint)v < (_specint)_inline_pulse(pow2 (4 * (SizeT.v $(k) - SizeT.v $(i)))))
    _decreases(j - k)
  {
    v = v * 10U + (uint32_t)(s[k] - 48U);
    k = k + 1U;
  }
  return v <= 255U;
}

/* Pure PAL kernel: Rust `std::net::Ipv4Addr::from_str`: exactly four dot-separated octets of 1 to 3 decimal digits,
 * no leading zero unless the octet is a single 0, each at most 255. */
static inline bool femu_host_is_ipv4(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == ((_specint)_inline_pulse(FemuHostGuard.ip_from (reveal val_s) 0 4) == 1))
{
  size_t pos = 0U;
  size_t j = 0U;
  uint32_t k = 0U;
  while (k < 4U)
    _invariant(s._length == len && pos <= len && k <= 4)
    _invariant((_specint)_inline_pulse(FemuHostGuard.ip_from (reveal val_s) 0 4) ==
               (_specint)_inline_pulse(FemuHostGuard.ip_from (reveal val_s) (SizeT.v $(pos)) (4 - UInt32.v $(k))))
    _decreases(4 - k)
  {
    j = femu_host_run_end(s, len, pos);
    if (!femu_host_octet_ok(s, pos, j)) return false;
    if (k == 3U) return j == len;
    if (j >= len || s[j] != 46U) return false;
    _ghost_stmt(FemuHostGuard.ip_step (reveal val_s) (SizeT.v $(pos)) (4 - UInt32.v $(k)) (SizeT.v $(j)));
    pos = j + 1U;
    k = k + 1U;
  }
  return false;
}

/* Pure PAL kernel: normalizes a DNS host name. True iff, after dropping one trailing dot, the name is 1..=253 bytes of
 * non-empty dot-separated labels of [A-Za-z0-9_-]; then out[0..n) is the input lowercased, out[n] is NUL and *out_len
 * is n. On false *out_len is 0. */
static inline bool femu_host_normalize_name(_array const uint8_t *in, size_t in_len, _array char *out, size_t out_cap,
                                            size_t *out_len)
  _requires(in._length == in_len)
  _requires(out._length == out_cap)
  _requires(out_cap > FEMU_HOST_MAX_NAME_BYTES)
  _ensures(return == ((_specint)_inline_pulse(FemuHostGuard.name_valid (reveal val_in)) == 1))
  _ensures(!return ==> *out_len == 0)
  _ensures(return ==> ((_specint)*out_len == (_specint)_inline_pulse(FemuHostGuard.name_len (reveal val_in))
                       && *out_len < out_cap && out[*out_len] == 0
                       && _forall(size_t k, k < *out_len ==> (_specint)out[k] == (_specint)FEMU_HOST_LOWER(in[k]))))
{
  *out_len = 0U;
  size_t n = in_len;
  if (n > 0U && in[n - 1U] == 46U) n--;
  if (n == 0U || n > FEMU_HOST_MAX_NAME_BYTES || n >= out_cap) return false;
  bool label_empty = true;
  size_t i = 0U;
  while (i < n)
    _invariant(in._length == in_len && out._length == out_cap && i <= n && n <= in_len && n < out_cap)
    _invariant(n >= 1 && n <= 253 && *out_len == 0)
    _invariant((_specint)n == (_specint)_inline_pulse(FemuHostGuard.name_len (reveal val_in)))
    _invariant((_specint)_inline_pulse(FemuHostGuard.all_good (reveal val_in) (SizeT.v $(i))) == 1)
    _invariant(label_empty == (i == 0 || in[i - 1] == 46))
    _invariant(_forall(size_t k, k < i ==> (_specint)out[k] == (_specint)FEMU_HOST_LOWER(in[k])))
    _decreases(n - i)
  {
    uint8_t b = in[i];
    if (b == 46U) {
      if (label_empty) {
        _ghost_stmt(FemuHostGuard.all_good_stop (reveal val_in) (SizeT.v $(i)) (SizeT.v $(n)));
        return false;
      }
      out[i] = '.';
      _ghost_stmt(FemuHostGuard.all_good_step (reveal val_in) (SizeT.v $(i)));
      label_empty = true;
    } else if (b >= 65U && b <= 90U) {
      out[i] = (char)(b + 32U);
      _ghost_stmt(FemuHostGuard.all_good_step (reveal val_in) (SizeT.v $(i)));
      label_empty = false;
    } else if ((b >= 97U && b <= 122U) || (b >= 48U && b <= 57U) || b == 45U || b == 95U) {
      out[i] = (char)b;
      _ghost_stmt(FemuHostGuard.all_good_step (reveal val_in) (SizeT.v $(i)));
      label_empty = false;
    } else {
      _ghost_stmt(FemuHostGuard.all_good_stop (reveal val_in) (SizeT.v $(i)) (SizeT.v $(n)));
      return false;
    }
    i = i + 1U;
  }
  if (label_empty) return false;
  out[n] = '\0';
  *out_len = n;
  return true;
}

static inline bool femu_host_ends_with(const char *name, size_t name_len, const char *suffix, size_t suffix_len) {
  return name_len > suffix_len && memcmp(name + (name_len - suffix_len), suffix, suffix_len) == 0;
}

static inline femu_host_parse_err_t femu_host_parse_entry(const uint8_t *in, size_t len, femu_host_entry_t *out) {
  memset(out, 0, sizeof(*out));
  if (len == 1U && in[0] == (uint8_t)'*') {
    out->kind = FEMU_HOST_ANY;
    out->value[0] = '*';
    out->value[1] = '\0';
    out->len = 1U;
    return FEMU_HOST_PARSE_OK;
  }
  bool suffix = false;
  const uint8_t *body = in;
  size_t body_len = len;
  if (body_len > 0U && body[0] == (uint8_t)'.') {
    suffix = true;
    body++;
    body_len--;
  }
  char norm[FEMU_HOST_MAX_NAME_BYTES + 1U];
  size_t norm_len = 0U;
  if (!femu_host_normalize_name(body, body_len, norm, sizeof(norm), &norm_len)) {
    return FEMU_HOST_PARSE_ERR_SYNTAX;
  }
  if (femu_host_is_ipv4((const uint8_t *)norm, norm_len)) {
    return FEMU_HOST_PARSE_ERR_IP;
  }
  if (suffix) {
    out->kind = FEMU_HOST_SUFFIX;
    out->value[0] = '.';
    memcpy(out->value + 1U, norm, norm_len + 1U);
    out->len = norm_len + 1U;
  } else {
    out->kind = FEMU_HOST_EXACT;
    memcpy(out->value, norm, norm_len + 1U);
    out->len = norm_len;
  }
  return FEMU_HOST_PARSE_OK;
}

/* Pure policy check on a normalized lowercase host name. */
static inline bool femu_host_policy_admits_name(const femu_host_policy_t *policy, const char *name, size_t name_len) {
  if (name_len == 9U && memcmp(name, "localhost", 9U) == 0) return true;
  static const struct {
    const char *s;
    size_t len;
  } k_default_suffixes[] = {
      {".localhost", 10U},
      {".internal", 9U},
      {".firebaseio.com", 15U},
      {".firebasedatabase.app", 21U},
      {".cloudworkstations.dev", 22U},
      {".test", 5U},
      {".local", 6U},
      {".home.arpa", 10U},
      {".app.github.dev", 15U},
  };
  for (size_t i = 0U; i < sizeof(k_default_suffixes) / sizeof(k_default_suffixes[0]); i++) {
    if (femu_host_ends_with(name, name_len, k_default_suffixes[i].s, k_default_suffixes[i].len)) return true;
  }
  if (policy != NULL && policy->single_label) {
    bool has_dot = false;
    for (size_t i = 0U; i < name_len; i++) {
      if (name[i] == '.') { has_dot = true; break; }
    }
    if (!has_dot) return true;
  }
  if (policy == NULL) return false;
  for (size_t i = 0U; i < policy->count; i++) {
    const femu_host_entry_t *e = &policy->entries[i];
    if (e->kind == FEMU_HOST_ANY) return true;
    if (e->kind == FEMU_HOST_EXACT) {
      if (name_len == e->len && memcmp(name, e->value, name_len) == 0) return true;
    } else if (e->kind == FEMU_HOST_SUFFIX) {
      if (femu_host_ends_with(name, name_len, e->value, e->len)) return true;
      if (e->len > 1U && name_len == e->len - 1U && memcmp(name, e->value + 1U, name_len) == 0) return true;
    }
  }
  return false;
}

/* Formats the exact Rust `HostRefusal::body()` JSON for a refused Host header (or malformed/duplicate Host). */
static inline void femu_host_format_refusal_json(const uint8_t *host_ptr, size_t host_len, size_t host_count,
                                                 char *out, size_t out_cap) {
  char refused_name[FEMU_HOST_MAX_NAME_BYTES + 1U];
  refused_name[0] = '\0';
  if (host_count == 1U && host_ptr != NULL && host_len > 0U && host_ptr[0] != (uint8_t)'[') {
    const uint8_t *colon = (const uint8_t *)memchr(host_ptr, ':', host_len);
    size_t hlen = colon != NULL ? (size_t)(colon - host_ptr) : host_len;
    bool port_ok = (colon == NULL) || femu_host_port_ok(colon + 1U, host_len - hlen - 1U);
    if (port_ok && !femu_host_is_ipv4(host_ptr, hlen)) {
      size_t nlen = 0U;
      if (!femu_host_normalize_name(host_ptr, hlen, refused_name, sizeof(refused_name), &nlen)) {
        refused_name[0] = '\0';
      }
    }
  }
  if (refused_name[0] != '\0') {
    (void)snprintf(
        out, out_cap,
        "{\"error\":{\"code\":403,\"message\":\"fireemu does not answer Host \\\"%s\\\": as a defence against DNS "
        "rebinding it answers localhost, IP addresses, names under .internal and the names listed in "
        "network.allowedHosts (allowedHosts in the [network] section of fireemu.toml, or \\\"network\\\": "
        "{\\\"allowedHosts\\\": [...]} in fireemu.json) (single-label names too with network.allowNonLoopbackHosts); "
        "see https://fireemu.github.io/fireemu/guides/ci-and-containers/#host-names-the-emulators-answer\","
        "\"status\":\"PERMISSION_DENIED\"}}",
        refused_name);
  } else {
    (void)snprintf(
        out, out_cap,
        "{\"error\":{\"code\":403,\"message\":\"fireemu does not answer this Host header: as a defence against DNS "
        "rebinding it answers localhost, IP addresses, names under .internal and the names listed in "
        "network.allowedHosts (allowedHosts in the [network] section of fireemu.toml, or \\\"network\\\": "
        "{\\\"allowedHosts\\\": [...]} in fireemu.json) (single-label names too with network.allowNonLoopbackHosts); "
        "see https://fireemu.github.io/fireemu/guides/ci-and-containers/#host-names-the-emulators-answer\","
        "\"status\":\"PERMISSION_DENIED\"}}");
  }
}

#endif
