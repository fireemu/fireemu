#ifndef FEMU_HOST_GUARD_H
#define FEMU_HOST_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"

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
  femu_host_entry_t entries[FEMU_HOST_MAX_ENTRIES];
} femu_host_policy_t;

/* Pure PAL kernel: validates an ASCII decimal TCP port string (`0..=65535`, non-empty, digits only). */
static inline bool femu_host_port_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len) {
  if (len == 0U || len > 5U) return false;
  uint32_t v = 0U;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = s[i];
    if (c < (uint8_t)'0' || c > (uint8_t)'9') return false;
    v = v * 10U + (uint32_t)(c - (uint8_t)'0');
    if (v > 65535U) return false;
  }
  return true;
}

/* Pure PAL kernel: matches Rust `std::net::Ipv4Addr::from_str` (4 decimal octets 0..255, no leading zeros). */
static inline bool femu_host_is_ipv4(_array const uint8_t *s, size_t len)
  _requires(s._length == len) {
  if (len < 7U || len > 15U) return false;
  size_t pos = 0U;
  for (uint32_t octet = 0U; octet < 4U; octet++) {
    if (octet > 0U) {
      if (pos >= len || s[pos] != (uint8_t)'.') return false;
      pos++;
    }
    if (pos >= len) return false;
    uint8_t first = s[pos];
    if (first < (uint8_t)'0' || first > (uint8_t)'9') return false;
    uint32_t val = (uint32_t)(first - (uint8_t)'0');
    pos++;
    uint32_t digits = 1U;
    while (pos < len && s[pos] >= (uint8_t)'0' && s[pos] <= (uint8_t)'9') {
      if (first == (uint8_t)'0') return false; /* leading zero forbidden by Rust Ipv4Addr */
      if (digits >= 3U) return false;
      val = val * 10U + (uint32_t)(s[pos] - (uint8_t)'0');
      pos++;
      digits++;
    }
    if (val > 255U) return false;
  }
  return pos == len;
}

/* Pure PAL kernel: normalizes a DNS host name (lowercase, optional single trailing dot stripped,
 * 1..=253 bytes, non-empty labels of [A-Za-z0-9_-]). */
static inline bool femu_host_normalize_name(_array const uint8_t *in, size_t in_len, _array char *out, size_t out_cap,
                                            size_t *out_len)
  _requires(in._length == in_len)
  _requires(out._length == out_cap)
  _requires(out_cap > FEMU_HOST_MAX_NAME_BYTES) {
  *out_len = 0U;
  size_t n = in_len;
  if (n > 0U && in[n - 1U] == (uint8_t)'.') n--;
  if (n == 0U || n > FEMU_HOST_MAX_NAME_BYTES || n >= out_cap) return false;
  bool label_empty = true;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= in_len && n < out_cap) {
    uint8_t b = in[i];
    if (b == (uint8_t)'.') {
      if (label_empty) return false;
      out[i] = '.';
      label_empty = true;
    } else if (b >= (uint8_t)'A' && b <= (uint8_t)'Z') {
      out[i] = (char)(b + 32U);
      label_empty = false;
    } else if ((b >= (uint8_t)'a' && b <= (uint8_t)'z') || (b >= (uint8_t)'0' && b <= (uint8_t)'9') ||
               b == (uint8_t)'-' || b == (uint8_t)'_') {
      out[i] = (char)b;
      label_empty = false;
    } else {
      return false;
    }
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

#endif
