/* Realtime Database REST requests (native/rtdb/femu_rtdb_namespace.c, femu_rtdb_request.c): the parts of a request
 * that choose a tenant or reach an answer unescaped, for every input up to a few bytes, against plain specifications.
 *
 * - The namespace a request addresses: `ns` wins, else the first label of a dotted host that is not an IP literal,
 *   else the fallback; a name is accepted exactly when it starts with a letter or digit and holds letters, digits and
 *   hyphens only, and the answer is the lowercased name, never longer than the room given.
 * - Percent escapes: well formed exactly when every `%` starts two hexadecimal digits.
 * - JSONP: a callback is echoed exactly when it is dot-separated identifiers (no empty part) of at most 128 bytes, so
 *   no byte of it can end the call or start another statement. */
#define FEMU_SCALAR_SCANS 1

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* CBMC's library has no body for memchr on this platform; the C standard's. */
void *memchr(const void *s, int c, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  for (size_t i = 0U; i < n; i++) {
    if (p[i] == (unsigned char)c) return (void *)(p + i);
  }
  return NULL;
}

#include "../../native/rtdb/femu_rtdb_namespace.c"
#include "../../native/rtdb/femu_rtdb_request.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);
bool nondet_bool(void);

#define N 5U

static bool spec_alnum(uint8_t b) { return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'); }
static bool spec_hex(uint8_t b) { return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F'); }

static bool spec_name_ok(const uint8_t *name, size_t len) {
  if (len == 0U || !spec_alnum(name[0])) return false;
  for (size_t i = 1U; i < len; i++) {
    if (!spec_alnum(name[i]) && name[i] != '-') return false;
  }
  return true;
}

/* Harness 1: `ns` decides alone, and the accepted name is the lowercased input within the room. */
void proof_rtdb_namespace_ns(void) {
  uint8_t ns[N], host[N], fallback[2] = {'f', 's'}, out[N];
  size_t ns_len = nondet_size(), host_len = nondet_size(), cap = nondet_size(), out_len = 99U;
  __CPROVER_assume(ns_len <= N && host_len <= N && cap <= N);
  for (size_t i = 0U; i < N; i++) {
    ns[i] = nondet_u8();
    host[i] = nondet_u8();
    out[i] = 0xEEU;
  }
  bool has_host = nondet_bool();
  bool ok = femu_rtdb_namespace_route(true, femu_slice_from_bytes(ns, ns_len), has_host,
                                      femu_slice_from_bytes(host, host_len), femu_slice_from_bytes(fallback, 2U), out, cap,
                                      &out_len);
  assert(ok == (spec_name_ok(ns, ns_len) && ns_len <= cap));
  if (ok) {
    assert(out_len == ns_len);
    for (size_t i = 0U; i < ns_len; i++) {
      uint8_t want = (ns[i] >= 'A' && ns[i] <= 'Z') ? (uint8_t)(ns[i] + 32U) : ns[i];
      assert(out[i] == want);
    }
  }
  for (size_t i = cap; i < N; i++) assert(out[i] == 0xEEU); /* nothing written past the room */
}

/* Harness 2: without `ns`, a host names a namespace only through a dotted name that is not all digits, and then only
 * its first label; anything else falls back. */
void proof_rtdb_namespace_host(void) {
  uint8_t host[N], fallback[2] = {'f', 's'}, out[N];
  size_t host_len = nondet_size(), out_len = 99U;
  __CPROVER_assume(host_len <= N);
  for (size_t i = 0U; i < N; i++) host[i] = nondet_u8();
  bool ok = femu_rtdb_namespace_route(false, femu_slice_from_bytes(NULL, 0U), true, femu_slice_from_bytes(host, host_len),
                                      femu_slice_from_bytes(fallback, 2U), out, N, &out_len);
  /* The name part: before the last `:`. */
  size_t name_len = host_len;
  for (size_t i = host_len; i > 0U; i--) {
    if (host[i - 1U] == ':') {
      name_len = i - 1U;
      break;
    }
  }
  size_t dot = name_len;
  for (size_t i = 0U; i < name_len; i++) {
    if (host[i] == '.') {
      dot = i;
      break;
    }
  }
  bool ipv4 = true;
  size_t part = 0U;
  for (size_t i = 0U; i <= name_len; i++) {
    if (i == name_len || host[i] == '.') {
      if (part == 0U) ipv4 = false;
      part = 0U;
    } else if (host[i] >= '0' && host[i] <= '9') {
      part++;
    } else {
      ipv4 = false;
    }
  }
  bool labelled = !(host_len > 0U && host[0] == '[') && dot < name_len && !ipv4;
  if (labelled) {
    assert(ok == spec_name_ok(host, dot));
    if (ok) assert(out_len == dot);
  } else {
    assert(ok && out_len == 2U && out[0] == 'f' && out[1] == 's');
  }
}

/* Harness 3: percent escapes. */
void proof_rtdb_escapes(void) {
  uint8_t text[N];
  size_t len = nondet_size();
  __CPROVER_assume(len <= N);
  for (size_t i = 0U; i < N; i++) text[i] = nondet_u8();
  bool want = true;
  for (size_t i = 0U; i < len; i++) {
    if (text[i] != '%') continue;
    if (i + 2U >= len || !spec_hex(text[i + 1U]) || !spec_hex(text[i + 2U])) {
      want = false;
      break;
    }
    i += 2U;
  }
  assert(femu_rtdb_escapes_well_formed(text, len) == want);
}

/* Harness 4: JSONP callbacks (the length bound is checked by the unit tests at 128 and 129). */
void proof_rtdb_callback(void) {
  uint8_t name[N];
  size_t len = nondet_size();
  __CPROVER_assume(len <= N);
  for (size_t i = 0U; i < N; i++) name[i] = nondet_u8();
  bool want = len > 0U;
  bool start = true;
  for (size_t i = 0U; i < len && want; i++) {
    uint8_t b = name[i];
    bool word = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$';
    if (b == '.') {
      if (start) want = false;
      start = true;
    } else if (word || (b >= '0' && b <= '9' && !start)) {
      start = false;
    } else {
      want = false;
    }
  }
  if (start) want = false; /* empty or ends with a dot */
  bool got = femu_rtdb_callback_is_safe(name, len);
  assert(got == want);
  /* What is echoed cannot close the call or the string: no quote, parenthesis, semicolon, slash, space or control. */
  if (got) {
    for (size_t i = 0U; i < len; i++) {
      assert(name[i] != '(' && name[i] != ')' && name[i] != ';' && name[i] != '"' && name[i] != '\'' &&
             name[i] != '/' && name[i] != '<' && name[i] > ' ' && name[i] < 0x7FU);
    }
  }
}
